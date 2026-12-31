"""Anthropic Messages API provider.

Included as the third vendor because its wire format is genuinely different from the
OpenAI dialect - the system prompt is a top-level field, and tool calls and tool
results are content blocks inside user and assistant messages rather than separate
roles. Supporting it is what demonstrates that the abstraction is a real seam and not
a thin wrapper around one vendor's shape.
"""

from __future__ import annotations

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

DEFAULT_BASE_URL = "https://api.anthropic.com/v1"
API_VERSION = "2023-06-01"


class AnthropicProvider(LLMProvider):
    name = "anthropic"
    price_per_mtok = (0.80, 4.00)  # indicative; verify against the current price list

    def __init__(
        self,
        model: str,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        temperature: float = 0.0,
        max_tokens: int = 2048,
        timeout: float = 120.0,
        **kwargs: Any,
    ) -> None:
        super().__init__(model, **kwargs)
        self.base_url = (base_url or DEFAULT_BASE_URL).rstrip("/")
        self.api_key = api_key
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.timeout = timeout
        if not api_key:
            raise LLMError("an API key is required for anthropic; set LLM_API_KEY.")

    @staticmethod
    def _tool_payload(tools: list[ToolSpec]) -> list[dict[str, Any]]:
        return [
            {
                "name": tool.name,
                "description": tool.description,
                "input_schema": tool.input_schema,
            }
            for tool in tools
        ]

    @staticmethod
    def _split(messages: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
        """Lift the system prompt out and fold tool traffic into content blocks."""
        system = ""
        converted: list[dict[str, Any]] = []

        for message in messages:
            role = message["role"]
            if role == "system":
                system = message.get("content") or ""
            elif role == "tool":
                block = {
                    "type": "tool_result",
                    "tool_use_id": message["tool_call_id"],
                    "content": message["content"],
                    "is_error": bool(message.get("is_error")),
                }
                # Consecutive tool results belong to one user message.
                if converted and converted[-1]["role"] == "user" and isinstance(
                    converted[-1]["content"], list
                ):
                    converted[-1]["content"].append(block)
                else:
                    converted.append({"role": "user", "content": [block]})
            elif role == "assistant" and message.get("tool_calls"):
                blocks: list[dict[str, Any]] = []
                if message.get("content"):
                    blocks.append({"type": "text", "text": message["content"]})
                for call in message["tool_calls"]:
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": call.id,
                            "name": call.name,
                            "input": call.arguments,
                        }
                    )
                converted.append({"role": "assistant", "content": blocks})
            else:
                converted.append({"role": role, "content": message.get("content") or ""})
        return system, converted

    def chat(
        self, messages: list[dict[str, Any]], tools: list[ToolSpec] | None = None
    ) -> LLMResponse:
        system, converted = self._split(messages)
        body: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
            "messages": converted,
        }
        if system:
            body["system"] = system
        if tools:
            body["tools"] = self._tool_payload(tools)

        try:
            response = httpx.post(
                f"{self.base_url}/messages",
                json=body,
                timeout=self.timeout,
                headers={
                    "x-api-key": self.api_key or "",
                    "anthropic-version": API_VERSION,
                    "Content-Type": "application/json",
                },
            )
        except httpx.HTTPError as exc:
            raise LLMError(f"cannot reach {self.base_url}: {exc}", retryable=True) from exc

        if response.status_code == 429:
            raise LLMError("Anthropic is rate limiting the request (HTTP 429)", retryable=True)
        if response.status_code >= 400:
            raise LLMError(
                f"Anthropic returned HTTP {response.status_code}: {response.text[:300]}",
                retryable=response.status_code >= 500,
            )

        payload = response.json()
        text_parts: list[str] = []
        calls: list[ToolCall] = []
        for block in payload.get("content", []):
            if block.get("type") == "text":
                text_parts.append(block.get("text", ""))
            elif block.get("type") == "tool_use":
                calls.append(
                    ToolCall(
                        id=block.get("id") or f"call_{uuid.uuid4().hex[:8]}",
                        name=block.get("name", ""),
                        arguments=block.get("input") or {},
                    )
                )

        usage_payload = payload.get("usage") or {}
        return LLMResponse(
            text="\n".join(p for p in text_parts if p) or None,
            tool_calls=calls,
            usage=Usage(
                prompt_tokens=int(usage_payload.get("input_tokens") or 0),
                completion_tokens=int(usage_payload.get("output_tokens") or 0),
            ),
            finish_reason=payload.get("stop_reason"),
            raw={"id": payload.get("id"), "model": payload.get("model")},
        )
