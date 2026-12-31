"""Provider for any service that speaks the OpenAI ``/v1/chat/completions`` dialect.

One implementation covers OpenAI, Groq, OpenRouter, Together and most self-hosted
gateways, which is the practical payoff of the abstraction layer: the free tiers the
brief suggests are reachable by changing two environment variables.

The completions endpoint is used deliberately rather than a higher-level "agents" or
"responses" API with built-in tool execution. The brief requires the agent loop to be
the student's own work, and an API that runs the loop for you would hand that over to
the vendor.
"""

from __future__ import annotations

import json
import time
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

FLAVOUR_BASE_URL = {
    "openai": "https://api.openai.com/v1",
    "groq": "https://api.groq.com/openai/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "together": "https://api.together.xyz/v1",
}

# Fallback list prices in USD per million tokens, used only for the cost report and
# deliberately pessimistic about their own accuracy: vendor prices change, and a figure
# written here in December is wrong by March. Set LLM_PRICE_PROMPT and
# LLM_PRICE_COMPLETION to the current list price before quoting a cost anywhere that
# matters - the report, an invoice, a business case. Zero means "unknown", not "free".
#: A free tier answers 429 for a few seconds at a time. These bound how long the
#: provider will wait it out before giving up and letting the loop see the failure.
MAX_RATE_LIMIT_RETRIES = 5
RATE_LIMIT_BASE_WAIT_S = 2.0
MAX_RATE_LIMIT_WAIT_S = 30.0

FLAVOUR_PRICE = {
    "openai": (0.15, 0.60),
    "groq": (0.0, 0.0),
    "openrouter": (0.0, 0.0),
    "together": (0.0, 0.0),
}


class OpenAICompatibleProvider(LLMProvider):
    name = "openai_compatible"

    def __init__(
        self,
        model: str,
        *,
        base_url: str | None = None,
        api_key: str | None = None,
        flavour: str = "openai",
        temperature: float = 0.0,
        timeout: float = 120.0,
        price_per_mtok: tuple[float, float] | None = None,
        max_tokens: int | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(model, **kwargs)
        self.max_tokens = max_tokens
        self.flavour = flavour if flavour in FLAVOUR_BASE_URL else "openai"
        self.name = f"openai_compatible:{self.flavour}"
        self.base_url = (base_url or FLAVOUR_BASE_URL[self.flavour]).rstrip("/")
        self.api_key = api_key
        self.temperature = temperature
        self.timeout = timeout
        self.price_per_mtok = price_per_mtok or FLAVOUR_PRICE.get(self.flavour, (0.0, 0.0))
        if not api_key:
            raise LLMError(
                f"an API key is required for {self.flavour}; set LLM_API_KEY, or use "
                "LLM_PROVIDER=ollama to run a local model instead."
            )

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
        out: list[dict[str, Any]] = []
        for message in messages:
            role = message["role"]
            if role == "tool":
                out.append(
                    {
                        "role": "tool",
                        "tool_call_id": message["tool_call_id"],
                        "content": message["content"],
                    }
                )
            elif role == "assistant" and message.get("tool_calls"):
                out.append(
                    {
                        "role": "assistant",
                        "content": message.get("content"),
                        "tool_calls": [
                            {
                                "id": call.id,
                                "type": "function",
                                "function": {
                                    "name": call.name,
                                    "arguments": json.dumps(call.arguments),
                                },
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
            response = httpx.get(
                f"{self.base_url}/models",
                timeout=30.0,
                headers={"Authorization": f"Bearer {self.api_key}"},
            )
            response.raise_for_status()
        except httpx.HTTPError as exc:
            raise LLMError(f"cannot list the models of {self.flavour}: {exc}") from exc
        return sorted(item["id"] for item in response.json().get("data", []) if "id" in item)

    def _sleep_for_rate_limit(self, response: httpx.Response, attempt: int) -> float:
        """How long to wait after a 429, honouring Retry-After when the vendor sends it.

        A free tier answers 429 for a few seconds at a time, so retrying immediately -
        which is what the agent loop's own retry budget does - burns that budget without
        ever succeeding. Waiting belongs here, at the transport, not in the loop.
        """
        header = response.headers.get("Retry-After")
        if header:
            try:
                return min(float(header), MAX_RATE_LIMIT_WAIT_S)
            except ValueError:
                pass
        return min(RATE_LIMIT_BASE_WAIT_S * (2**attempt), MAX_RATE_LIMIT_WAIT_S)

    def chat(
        self, messages: list[dict[str, Any]], tools: list[ToolSpec] | None = None
    ) -> LLMResponse:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": self._serialise(messages),
            "temperature": self.temperature,
        }
        if self.max_tokens:
            # A metered tier reserves this against the per-minute budget, so an
            # unset value can make every request too large on its own.
            body["max_tokens"] = self.max_tokens
        if tools:
            body["tools"] = self._tool_payload(tools)
            body["tool_choice"] = "auto"

        waited = 0.0
        for attempt in range(MAX_RATE_LIMIT_RETRIES + 1):
            try:
                response = httpx.post(
                    f"{self.base_url}/chat/completions",
                    json=body,
                    timeout=self.timeout,
                    headers={
                        "Authorization": f"Bearer {self.api_key}",
                        "Content-Type": "application/json",
                    },
                )
            except httpx.HTTPError as exc:
                raise LLMError(f"cannot reach {self.base_url}: {exc}", retryable=True) from exc

            if response.status_code != 429:
                break
            if attempt == MAX_RATE_LIMIT_RETRIES:
                raise LLMError(
                    f"{self.flavour} is still rate limiting after {MAX_RATE_LIMIT_RETRIES} "
                    f"retries over {waited:.0f}s (HTTP 429). Lower the request rate, or "
                    f"pace the run with --delay.",
                    retryable=True,
                )
            pause = self._sleep_for_rate_limit(response, attempt)
            waited += pause
            time.sleep(pause)

        if response.status_code == 413:
            # Counter-intuitive but documented: on Groq a 413 is not about bytes. It
            # means this ONE request is larger than the whole tokens-per-minute
            # allowance, so no amount of waiting lets it through - unlike a 429, which
            # is traffic over time. Every token counts towards it: the history, the
            # tool definitions, and the max_tokens reserved for the answer.
            raise LLMError(
                f"{self.flavour} refused the request as too large (HTTP 413). On a "
                f"metered tier this means the single request exceeds the whole "
                f"tokens-per-minute allowance, so retrying cannot help. Shorten the "
                f"conversation (lower HARNESS_MAX_ITERATIONS), lower LLM_MAX_TOKENS, "
                f"or use a model or plan with a higher ceiling. "
                f"Vendor said: {response.text[:200]}",
                retryable=False,
            )
        if response.status_code >= 400:
            raise LLMError(
                f"{self.flavour} returned HTTP {response.status_code}: {response.text[:300]}",
                retryable=response.status_code >= 500,
            )

        payload = response.json()
        choice = (payload.get("choices") or [{}])[0]
        message = choice.get("message", {}) or {}

        calls: list[ToolCall] = []
        for raw in message.get("tool_calls") or []:
            function = raw.get("function", {}) or {}
            try:
                arguments = json.loads(function.get("arguments") or "{}")
            except json.JSONDecodeError:
                # A model that emits malformed JSON must still reach the validator,
                # which turns it into a correctable error rather than a crash.
                arguments = {"__malformed_json": function.get("arguments")}
            calls.append(
                ToolCall(
                    id=raw.get("id") or f"call_{uuid.uuid4().hex[:8]}",
                    name=function.get("name", ""),
                    arguments=arguments if isinstance(arguments, dict) else {},
                )
            )

        usage_payload = payload.get("usage") or {}
        return LLMResponse(
            text=message.get("content"),
            tool_calls=calls,
            usage=Usage(
                prompt_tokens=int(usage_payload.get("prompt_tokens") or 0),
                completion_tokens=int(usage_payload.get("completion_tokens") or 0),
            ),
            finish_reason=choice.get("finish_reason"),
            raw={"id": payload.get("id"), "model": payload.get("model")},
        )
