"""Structured logging and token accounting for the agent loop.

The brief asks for every step to be recorded: the requests to the model, the tools
invoked, their parameters, their results and the tokens consumed. Two sinks receive the
same records.

**JSONL file** - one object per line under ``logs/``, which is what the report quotes
and what ``vulnagent logs`` replays. Line-oriented so that ``grep`` and ``jq`` work on
a run while it is still in progress.

**Database** - ``agent_run`` and ``agent_step``, so that runs can be aggregated: cost
per scenario, error rate per tool, how often a confirmation is denied.

Arguments are redacted before they are written. The CMDB holds no personal data, but a
log that ships to a ticketing system should not carry API keys that a model echoed back
into a tool argument by mistake.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from vulnagent.harness.providers.base import LLMProvider, Usage
from vulnagent.sidb.database import session_scope
from vulnagent.sidb.models import AgentRun, AgentStep, StepType

SECRET_PATTERN = re.compile(
    r"(?i)(api[_-]?key|secret|token|password|accesskey|secretkey)\s*[=:]\s*[\"']?([^\s\"',}]{6,})"
)
MAX_FIELD_CHARS = 4000


def redact(value: Any) -> str:
    text = value if isinstance(value, str) else json.dumps(value, default=str, ensure_ascii=False)
    text = SECRET_PATTERN.sub(r"\1=***redacted***", text)
    if len(text) > MAX_FIELD_CHARS:
        text = text[:MAX_FIELD_CHARS] + f"... [truncated, {len(text)} chars]"
    return text


@dataclass
class TokenAccountant:
    """Running token and cost total for one run, and the per-iteration breakdown."""

    provider: LLMProvider
    total: Usage = field(default_factory=Usage)
    per_iteration: list[Usage] = field(default_factory=list)

    def add(self, usage: Usage) -> Usage:
        self.total = self.total + usage
        self.per_iteration.append(usage)
        return self.total

    @property
    def estimated_cost_usd(self) -> float:
        return self.provider.estimate_cost(self.total)

    def summary(self) -> dict[str, Any]:
        return {
            "prompt_tokens": self.total.prompt_tokens,
            "completion_tokens": self.total.completion_tokens,
            "total_tokens": self.total.total_tokens,
            "estimated_cost_usd": self.estimated_cost_usd,
            "model_calls": len(self.per_iteration),
            "tokens_per_call": [u.total_tokens for u in self.per_iteration],
        }


class StructuredLogger:
    """Writes one JSONL record per step, and mirrors the run into the database."""

    def __init__(
        self,
        *,
        log_dir: Path,
        user_request: str,
        provider: LLMProvider,
        scenario_id: str | None = None,
        run_id: str | None = None,
        persist: bool = True,
    ) -> None:
        self.run_id = run_id or str(uuid.uuid4())
        self.scenario_id = scenario_id
        self.provider = provider
        self.user_request = user_request
        self.persist = persist
        self.step_index = 0
        self.tool_calls = 0
        self.tool_errors = 0

        log_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        prefix = scenario_id or "run"
        self.path = log_dir / f"{stamp}_{prefix}_{self.run_id[:8]}.jsonl"
        self._handle = self.path.open("w", encoding="utf-8")

        self._write(
            {
                "event": "run_start",
                "run_id": self.run_id,
                "scenario_id": scenario_id,
                "user_request": user_request,
                **provider.describe(),
            }
        )
        if persist:
            with session_scope() as session:
                session.add(
                    AgentRun(
                        run_id=self.run_id,
                        user_request=user_request,
                        model_provider=provider.name,
                        model_name=provider.model,
                        scenario_id=scenario_id,
                    )
                )

    # -- low level ----------------------------------------------------------------

    def _write(self, record: dict[str, Any]) -> None:
        record.setdefault("ts", datetime.now(timezone.utc).isoformat())
        self._handle.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        self._handle.flush()

    def _persist_step(self, **kwargs: Any) -> None:
        if not self.persist:
            return
        with session_scope() as session:
            session.add(AgentStep(run_id=self.run_id, **kwargs))

    # -- events -------------------------------------------------------------------

    def llm_request(self, iteration: int, messages: list[dict[str, Any]], tools: int) -> None:
        self.step_index += 1
        self._write(
            {
                "event": "llm_request",
                "run_id": self.run_id,
                "step": self.step_index,
                "iteration": iteration,
                "messages": len(messages),
                "tools_offered": tools,
                "last_message_role": messages[-1]["role"] if messages else None,
            }
        )
        self._persist_step(
            step_index=self.step_index, iteration=iteration, step_type=StepType.LLM_REQUEST
        )

    def llm_response(
        self,
        iteration: int,
        *,
        text: str | None,
        tool_calls: list[Any],
        usage: Usage,
        latency_ms: int,
        finish_reason: str | None,
    ) -> None:
        self.step_index += 1
        self._write(
            {
                "event": "llm_response",
                "run_id": self.run_id,
                "step": self.step_index,
                "iteration": iteration,
                "text": redact(text) if text else None,
                "tool_calls": [{"name": c.name, "arguments": c.arguments} for c in tool_calls],
                "prompt_tokens": usage.prompt_tokens,
                "completion_tokens": usage.completion_tokens,
                "latency_ms": latency_ms,
                "finish_reason": finish_reason,
            }
        )
        self._persist_step(
            step_index=self.step_index,
            iteration=iteration,
            step_type=StepType.LLM_RESPONSE,
            latency_ms=latency_ms,
            prompt_tokens=usage.prompt_tokens,
            completion_tokens=usage.completion_tokens,
            tool_result=redact(text) if text else None,
        )

    def tool_call(self, iteration: int, name: str, arguments: dict[str, Any]) -> None:
        self.step_index += 1
        self.tool_calls += 1
        self._write(
            {
                "event": "tool_call",
                "run_id": self.run_id,
                "step": self.step_index,
                "iteration": iteration,
                "tool": name,
                "arguments": json.loads(redact(arguments)) if arguments else {},
            }
        )
        self._persist_step(
            step_index=self.step_index,
            iteration=iteration,
            step_type=StepType.TOOL_CALL,
            tool_name=name,
            tool_arguments=redact(arguments),
        )

    def tool_result(
        self,
        iteration: int,
        name: str,
        *,
        content: str,
        is_error: bool,
        latency_ms: int,
        error_type: str | None = None,
    ) -> None:
        self.step_index += 1
        if is_error:
            self.tool_errors += 1
        self._write(
            {
                "event": "tool_result",
                "run_id": self.run_id,
                "step": self.step_index,
                "iteration": iteration,
                "tool": name,
                "is_error": is_error,
                "error_type": error_type,
                "latency_ms": latency_ms,
                "result": redact(content),
            }
        )
        self._persist_step(
            step_index=self.step_index,
            iteration=iteration,
            step_type=StepType.TOOL_RESULT,
            tool_name=name,
            tool_result=redact(content),
            latency_ms=latency_ms,
            error_type=error_type,
            error_message=redact(content) if is_error else None,
        )

    def confirmation(self, iteration: int, name: str, outcome: str, reason: str | None) -> None:
        self.step_index += 1
        self._write(
            {
                "event": "confirmation",
                "run_id": self.run_id,
                "step": self.step_index,
                "iteration": iteration,
                "tool": name,
                "outcome": outcome,
                "reason": reason,
            }
        )
        self._persist_step(
            step_index=self.step_index,
            iteration=iteration,
            step_type=StepType.CONFIRMATION,
            tool_name=name,
            confirmation_outcome=outcome,
            tool_result=reason,
        )

    def error(self, iteration: int, error_type: str, message: str) -> None:
        self.step_index += 1
        self._write(
            {
                "event": "error",
                "run_id": self.run_id,
                "step": self.step_index,
                "iteration": iteration,
                "error_type": error_type,
                "message": redact(message),
            }
        )
        self._persist_step(
            step_index=self.step_index,
            iteration=iteration,
            step_type=StepType.ERROR,
            error_type=error_type,
            error_message=redact(message),
        )

    def run_end(
        self,
        *,
        iterations: int,
        stop_reason: str,
        final_answer: str | None,
        accountant: TokenAccountant,
    ) -> None:
        self.step_index += 1
        summary = accountant.summary()
        self._write(
            {
                "event": "run_end",
                "run_id": self.run_id,
                "step": self.step_index,
                "iterations": iterations,
                "stop_reason": stop_reason,
                "tool_calls": self.tool_calls,
                "tool_errors": self.tool_errors,
                "final_answer": redact(final_answer) if final_answer else None,
                **summary,
            }
        )
        if self.persist:
            with session_scope() as session:
                run = session.get(AgentRun, self.run_id)
                if run is not None:
                    run.ended_at = datetime.now(timezone.utc)
                    run.iterations = iterations
                    run.stop_reason = stop_reason
                    run.final_answer = final_answer
                    run.prompt_tokens = accountant.total.prompt_tokens
                    run.completion_tokens = accountant.total.completion_tokens
                    run.total_tokens = accountant.total.total_tokens
                    run.estimated_cost_usd = accountant.estimated_cost_usd
                    run.tool_calls = self.tool_calls
                    run.tool_errors = self.tool_errors
        self.close()

    def close(self) -> None:
        if not self._handle.closed:
            self._handle.close()
