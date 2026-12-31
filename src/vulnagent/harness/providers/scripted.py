"""Scripted provider: a deterministic stand-in for a language model.

Its purpose is regression testing, not deception. Testing an agent against a real model
mixes two failure sources: the harness and the model's sampling. With a scripted
provider the harness can be exercised on its own, so a test that fails means the loop,
the validator, the confirmation gate or a tool is broken - never that the model had a
bad day.

Every transcript produced with this provider is labelled ``provider=scripted`` in the
log, and the functional test set in the report is executed twice: once scripted, for
reproducibility, and once against a real model, for realism.

A script is a list of steps. Each step is either a tool call or a final answer, and may
carry a guard so that a branch is only taken after a tool error:

.. code-block:: yaml

    - tool: vuln_sync_from_tenable
      arguments: {since_days: 7}
    - tool: vuln_sync_from_tenable      # retry, taken only if the call above failed
      arguments: {since_days: 7}
      when: last_error
    - text: "The scanner is unreachable; here is what the register already holds."
      when: last_error
    - text: "Imported 8 new findings."
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from vulnagent.harness.providers.base import (
    LLMError,
    LLMProvider,
    LLMResponse,
    ToolCall,
    ToolSpec,
    Usage,
    approximate_tokens,
)


@dataclass
class ScriptStep:
    tool: str | None = None
    arguments: dict[str, Any] = field(default_factory=dict)
    text: str | None = None
    #: ``last_error`` -> only when the previous tool result was an error;
    #: ``last_ok`` -> only when it was not; ``None`` -> always.
    when: str | None = None

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "ScriptStep":
        return cls(
            tool=raw.get("tool"),
            arguments=raw.get("arguments") or {},
            text=raw.get("text"),
            when=raw.get("when"),
        )


class ScriptedProvider(LLMProvider):
    name = "scripted"
    price_per_mtok = (0.0, 0.0)

    def __init__(self, model: str = "scripted-v1", *, script: list[Any] | None = None, **kwargs):
        super().__init__(model, **kwargs)
        self.steps: list[ScriptStep] = [
            step if isinstance(step, ScriptStep) else ScriptStep.from_dict(step)
            for step in (script or [])
        ]
        self._cursor = 0

    def reset(self) -> None:
        self._cursor = 0

    @staticmethod
    def _last_was_error(messages: list[dict[str, Any]]) -> bool:
        for message in reversed(messages):
            if message["role"] == "tool":
                return bool(message.get("is_error"))
        return False

    def _next_step(self, messages: list[dict[str, Any]]) -> ScriptStep:
        last_error = self._last_was_error(messages)
        while self._cursor < len(self.steps):
            step = self.steps[self._cursor]
            self._cursor += 1
            if step.when == "last_error" and not last_error:
                continue
            if step.when == "last_ok" and last_error:
                continue
            return step
        raise LLMError(
            "the script is exhausted: the harness asked for more turns than the scenario "
            "defines. Add a final 'text' step, or check why the loop is not stopping."
        )

    def chat(
        self, messages: list[dict[str, Any]], tools: list[ToolSpec] | None = None
    ) -> LLMResponse:
        step = self._next_step(messages)
        prompt_tokens = sum(
            approximate_tokens(str(message.get("content") or "")) for message in messages
        )
        # A tool schema costs context on every turn: count it, or the cost estimate in
        # the report understates the real bill by a wide margin.
        if tools:
            prompt_tokens += sum(
                approximate_tokens(tool.description + str(tool.input_schema)) for tool in tools
            )

        if step.tool:
            call = ToolCall(
                id=f"call_{uuid.uuid4().hex[:8]}", name=step.tool, arguments=dict(step.arguments)
            )
            return LLMResponse(
                text=step.text,
                tool_calls=[call],
                usage=Usage(prompt_tokens, approximate_tokens(step.tool + str(step.arguments))),
                finish_reason="tool_calls",
            )

        return LLMResponse(
            text=step.text or "",
            tool_calls=[],
            usage=Usage(prompt_tokens, approximate_tokens(step.text or "")),
            finish_reason="stop",
        )
