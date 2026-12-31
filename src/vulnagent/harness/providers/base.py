"""Vendor abstraction layer for language models.

The brief requires that the model can be replaced without touching the rest of the
code. The whole agent therefore sees exactly one interface, :class:`LLMProvider`, whose
contract is: given a conversation and a list of tool schemas, return either text or a
set of tool calls, plus the tokens consumed.

Everything vendor-specific - the wire format of a tool call, how a tool result is fed
back, where the token counters live - is confined to the concrete providers. Adding a
vendor means adding one file and one line in :func:`build_provider`; the agent loop,
the confirmation gate and the logger do not change.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ToolCall:
    """A tool invocation requested by the model."""

    id: str
    name: str
    arguments: dict[str, Any]

    def signature(self) -> str:
        """Stable key used by the loop detector to spot a repeated call."""
        import json

        return f"{self.name}:{json.dumps(self.arguments, sort_keys=True, default=str)}"


@dataclass
class Usage:
    prompt_tokens: int = 0
    completion_tokens: int = 0

    @property
    def total_tokens(self) -> int:
        return self.prompt_tokens + self.completion_tokens

    def __add__(self, other: "Usage") -> "Usage":
        return Usage(
            self.prompt_tokens + other.prompt_tokens,
            self.completion_tokens + other.completion_tokens,
        )


@dataclass
class LLMResponse:
    text: str | None
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: Usage = field(default_factory=Usage)
    raw: dict[str, Any] = field(default_factory=dict)
    finish_reason: str | None = None

    @property
    def wants_tools(self) -> bool:
        return bool(self.tool_calls)


@dataclass
class ToolSpec:
    """A tool as the model should see it, derived from the MCP ``tools/list`` result."""

    name: str
    description: str
    input_schema: dict[str, Any]
    destructive: bool = False
    read_only: bool = False


class LLMError(RuntimeError):
    def __init__(self, message: str, *, retryable: bool = False):
        super().__init__(message)
        self.retryable = retryable


class LLMProvider(ABC):
    """Port every concrete model client implements."""

    name: str = "abstract"
    #: USD per 1M tokens, ``(prompt, completion)``. Zero for a locally executed model.
    price_per_mtok: tuple[float, float] = (0.0, 0.0)

    def __init__(self, model: str, **kwargs: Any) -> None:
        self.model = model
        self.options = kwargs

    @abstractmethod
    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[ToolSpec] | None = None,
    ) -> LLMResponse:
        """One turn of conversation. Must not retry internally: the loop owns retries."""

    def estimate_cost(self, usage: Usage) -> float:
        prompt_price, completion_price = self.price_per_mtok
        return round(
            usage.prompt_tokens / 1_000_000 * prompt_price
            + usage.completion_tokens / 1_000_000 * completion_price,
            6,
        )

    def list_models(self) -> list[str]:
        """Model identifiers the configured credentials can actually reach.

        Not part of the agent loop: it exists because a model name is the one piece of
        configuration that silently rots. Vendors retire identifiers without notice, and
        the resulting 404 is indistinguishable from a bad key until you look. Returning
        an empty list means the provider cannot enumerate them.
        """
        return []

    def describe(self) -> dict[str, Any]:
        return {
            "provider": self.name,
            "model": self.model,
            "price_per_mtok": list(self.price_per_mtok),
        }


def approximate_tokens(text: str) -> int:
    """Rough token count for providers that report none.

    Four characters per token is the usual English/Italian approximation. Only used as
    a fallback so that cost reporting never silently shows zero.
    """
    return max(1, len(text) // 4)


def build_provider(
    name: str,
    model: str,
    *,
    base_url: str | None = None,
    api_key: str | None = None,
    price_per_mtok: tuple[float, float] | None = None,
    **kwargs: Any,
) -> LLMProvider:
    """Factory. The only place in the codebase that knows the set of vendors.

    ``price_per_mtok`` overrides whatever list price the provider carries built in.
    Those built-in values are indicative and go stale, so the cost report is only as
    honest as what the caller passes here.
    """
    provider = _construct(name, model, base_url=base_url, api_key=api_key, **kwargs)
    if price_per_mtok is not None:
        provider.price_per_mtok = price_per_mtok
    return provider


def _construct(
    name: str, model: str, *, base_url: str | None = None, api_key: str | None = None, **kwargs: Any
) -> LLMProvider:
    name = name.lower()
    if name == "ollama":
        from vulnagent.harness.providers.ollama import OllamaProvider

        return OllamaProvider(model, base_url=base_url, **kwargs)
    if name in {"openai", "openai_compatible", "groq", "openrouter", "together"}:
        from vulnagent.harness.providers.openai_compatible import OpenAICompatibleProvider

        return OpenAICompatibleProvider(
            model, base_url=base_url, api_key=api_key, flavour=name, **kwargs
        )
    if name == "anthropic":
        from vulnagent.harness.providers.anthropic import AnthropicProvider

        return AnthropicProvider(model, base_url=base_url, api_key=api_key, **kwargs)
    if name == "scripted":
        from vulnagent.harness.providers.scripted import ScriptedProvider

        return ScriptedProvider(model, **kwargs)
    raise LLMError(
        f"unknown LLM provider '{name}'. Available: ollama, openai, groq, openrouter, "
        "together, anthropic, scripted."
    )
