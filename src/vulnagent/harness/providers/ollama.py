"""Ollama provider: a model executed locally, with no data leaving the machine.

This is the option the brief recommends. It costs nothing per token and keeps the CMDB
on the operator's hardware, which matters when the context window is being filled with
hostnames, IP addresses and open vulnerabilities.

Requires a model with tool-calling support (``qwen2.5``, ``llama3.1``, ``mistral-nemo``
and similar). ``POST /api/chat`` with ``stream: false`` returns the whole turn at once,
including ``message.tool_calls`` and the ``*_eval_count`` token counters.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

import httpx

from vulnagent.harness.providers.base import (
    LLMError,
    LLMProvider,
    LLMResponse,
    ToolCall,
    ToolSpec,
    Usage,
)

DEFAULT_BASE_URL = "http://127.0.0.1:11434"


class OllamaProvider(LLMProvider):
    name = "ollama"
    price_per_mtok = (0.0, 0.0)  # local execution: no marginal cost per token

    def __init__(
        self,
        model: str,
        *,
        base_url: str | None = None,
        temperature: float = 0.0,
        timeout: float = 180.0,
        num_ctx: int = 16384,
        **kwargs: Any,
    ) -> None:
        super().__init__(model, **kwargs)
        self.base_url = (base_url or DEFAULT_BASE_URL).rstrip("/")
        self.temperature = temperature
        self.timeout = timeout
        self.num_ctx = num_ctx

    @staticmethod
    def _tool_payload(tools: list[ToolSpec]) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.input_schema,
                },
            }
            for tool in tools
        ]

    @staticmethod
    def _serialise(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Translate internal messages into the Ollama chat format."""
        out: list[dict[str, Any]] = []
        for message in messages:
            role = message["role"]
            if role == "tool":
                out.append(
                    {
                        "role": "tool",
                        "content": message["content"],
                        # Ollama matches results to calls by tool name.
                        "tool_name": message.get("name", ""),
                    }
                )
            elif role == "assistant" and message.get("tool_calls"):
                out.append(
                    {
                        "role": "assistant",
                        "content": message.get("content") or "",
                        "tool_calls": [
                            {
                                "function": {
                                    "name": call.name,
                                    "arguments": call.arguments,
                                }
                            }
                            for call in message["tool_calls"]
                        ],
                    }
                )
            else:
                out.append({"role": role, "content": message.get("content") or ""})
        return out

    def list_models(self) -> list[str]:
        try:
            response = httpx.get(f"{self.base_url}/api/tags", timeout=30.0)
            response.raise_for_status()
        except httpx.HTTPError as exc:
            raise LLMError(
                f"cannot reach Ollama at {self.base_url}: {exc}. Is 'ollama serve' running?"
            ) from exc
        return sorted(item["name"] for item in response.json().get("models", []))

    def chat(
        self, messages: list[dict[str, Any]], tools: list[ToolSpec] | None = None
    ) -> LLMResponse:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": self._serialise(messages),
            "stream": False,
            "options": {"temperature": self.temperature, "num_ctx": self.num_ctx},
        }
        if tools:
            body["tools"] = self._tool_payload(tools)

        try:
            response = httpx.post(
                f"{self.base_url}/api/chat", json=body, timeout=self.timeout
            )
        except httpx.HTTPError as exc:
            raise LLMError(
                f"cannot reach Ollama at {self.base_url}: {exc}. Is 'ollama serve' running?",
                retryable=True,
            ) from exc

        if response.status_code == 404:
            raise LLMError(
                f"Ollama does not have the model '{self.model}'. Run: ollama pull {self.model}"
            )
        if response.status_code >= 400:
            raise LLMError(
                f"Ollama returned HTTP {response.status_code}: {response.text[:300]}",
                retryable=response.status_code >= 500,
            )

        payload = response.json()
        message = payload.get("message", {}) or {}

        calls: list[ToolCall] = []
        for raw in message.get("tool_calls") or []:
            function = raw.get("function", {}) or {}
            arguments = function.get("arguments", {})
            if isinstance(arguments, str):
                try:
                    arguments = json.loads(arguments)
                except json.JSONDecodeError:
                    arguments = {"__raw": arguments}
            calls.append(
                ToolCall(
                    id=raw.get("id") or f"call_{uuid.uuid4().hex[:8]}",
                    name=function.get("name", ""),
                    arguments=arguments if isinstance(arguments, dict) else {},
                )
            )

        return LLMResponse(
            text=(message.get("content") or None),
            tool_calls=calls,
            usage=Usage(
                prompt_tokens=int(payload.get("prompt_eval_count") or 0),
                completion_tokens=int(payload.get("eval_count") or 0),
            ),
            finish_reason=payload.get("done_reason"),
            raw={"model": payload.get("model"), "total_duration": payload.get("total_duration")},
        )
