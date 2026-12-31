"""The agent loop.

Written from first principles, as the brief requires: no agentic framework supplies the
cycle, the retries or the stop conditions. The only external machinery is the official
MCP SDK for the tool transport and the vendors' HTTP clients for the models.

One iteration is:

1. ask the model, given the conversation and the tool catalogue;
2. if it answered with text and no tool calls, the task is done;
3. otherwise, for each requested call: validate the arguments, ask a human if the tool
   is destructive, execute it, and append the result to the conversation;
4. check the stop conditions and go round again.

Seven conditions end a run, and each is reported explicitly in the log so a transcript
can always be explained:

====================== ==============================================================
``final_answer``       the model replied without asking for a tool
``max_iterations``     the iteration ceiling was reached
``token_budget``       the token budget for the run was exhausted
``tool_error_budget``  too many tool failures; continuing would only burn tokens
``loop_detected``      the same call was repeated with no new information
``user_abort``         the operator aborted at a confirmation prompt
``fatal_error``        the model itself is unreachable after a retry
====================== ==============================================================

The budget and the loop detector matter more than they look. Without them a model that
cannot satisfy a request does not stop: it retries the same call until the context
window fills, and on a metered API that failure mode has a price.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from mcp import Client

from vulnagent.harness.confirmation import (
    ConfirmationPolicy,
    ConfirmationRequest,
)
from vulnagent.harness.observability import StructuredLogger, TokenAccountant
from vulnagent.harness.providers.base import LLMError, LLMProvider, ToolCall
from vulnagent.harness.registry import ToolRegistry, ValidationProblem

SYSTEM_PROMPT = """
You are the vulnerability management assistant of Sintesi Digitale S.r.l., an ICT and
cybersecurity consultancy. You work for the SOC analysts and the infrastructure team.

You have tools over the company information system: the CMDB, the vulnerability register
fed by the Tenable scanner, a deterministic risk engine, and the remediation actions -
vendor patch, temporary Shirudo eBPF shield, or formal risk acceptance.

How to work:

- Use the tools. Never answer about assets, findings, priorities or scores from memory
  or from general knowledge: everything you state must come from a tool result in this
  conversation.
- Priorities and risk scores come from risk_prioritize. Report what it returns. Do not
  estimate, adjust or round a score yourself.
- Before acting on an asset, resolve it. If an identifier is ambiguous, stop and ask the
  user which host they mean. Never guess which production server was meant.
- A Shirudo shield is a mitigation, not a fix: afterwards the finding is 'mitigated',
  the vulnerable code is still installed, and the vendor patch still has to be
  scheduled. Say so whenever you propose or report one.
- Tools that change a running system need the operator's approval. Explain what will
  change before proposing one. If the operator declines, accept it, do not try again,
  and offer an alternative.
- If a tool fails, read the reason and the hint. Retry only if the message says the
  operation can be retried. Otherwise tell the user plainly what did not work and
  continue with the information you already have.
- Stay in scope. You handle assets, vulnerabilities, risk and remediation. For anything
  else, say it is outside your scope and name who can help.
- Answer in the language the user writes in. Be concise: hostname, CVE, priority,
  score, what you did or suggest.
""".strip()


class StopReason(str, Enum):
    FINAL_ANSWER = "final_answer"
    MAX_ITERATIONS = "max_iterations"
    TOKEN_BUDGET = "token_budget"
    TOOL_ERROR_BUDGET = "tool_error_budget"
    LOOP_DETECTED = "loop_detected"
    USER_ABORT = "user_abort"
    FATAL_ERROR = "fatal_error"


@dataclass
class LoopConfig:
    max_iterations: int = 8
    max_total_tokens: int = 60_000
    max_tool_errors: int = 3
    #: how many times the identical call may be repeated before the run is stopped
    max_repeated_calls: int = 2
    #: retries of a transient model failure before the run is declared fatal
    max_model_retries: int = 1
    system_prompt: str = SYSTEM_PROMPT


@dataclass
class AgentResult:
    run_id: str
    stop_reason: StopReason
    final_answer: str | None
    iterations: int
    tool_calls: int
    tool_errors: int
    confirmations: list[dict[str, Any]]
    usage: dict[str, Any]
    log_path: Path
    messages: list[dict[str, Any]] = field(default_factory=list)

    @property
    def succeeded(self) -> bool:
        return self.stop_reason is StopReason.FINAL_ANSWER


class AgentLoop:
    def __init__(
        self,
        *,
        client: Client,
        provider: LLMProvider,
        confirmation: ConfirmationPolicy,
        log_dir: Path,
        config: LoopConfig | None = None,
        persist_runs: bool = True,
    ) -> None:
        self.client = client
        self.provider = provider
        self.confirmation = confirmation
        self.log_dir = log_dir
        self.config = config or LoopConfig()
        self.persist_runs = persist_runs
        self.registry = ToolRegistry(client)

    # -- helpers ------------------------------------------------------------------

    def _tool_message(self, call: ToolCall, content: str, *, is_error: bool) -> dict[str, Any]:
        return {
            "role": "tool",
            "tool_call_id": call.id,
            "name": call.name,
            "content": content,
            "is_error": is_error,
        }

    def _ask_model(self, messages, tools, logger, iteration, accountant):
        """One model call, with a single retry for a transient failure."""
        attempt = 0
        while True:
            logger.llm_request(iteration, messages, len(tools))
            started = time.monotonic()
            try:
                response = self.provider.chat(messages, tools)
            except LLMError as exc:
                latency = int((time.monotonic() - started) * 1000)
                logger.error(iteration, "llm_error", f"{exc} (after {latency}ms)")
                if exc.retryable and attempt < self.config.max_model_retries:
                    attempt += 1
                    time.sleep(1.5 * attempt)
                    continue
                raise
            latency = int((time.monotonic() - started) * 1000)
            accountant.add(response.usage)
            logger.llm_response(
                iteration,
                text=response.text,
                tool_calls=response.tool_calls,
                usage=response.usage,
                latency_ms=latency,
                finish_reason=response.finish_reason,
            )
            return response

    # -- main loop ----------------------------------------------------------------

    async def run(
        self, user_request: str, *, scenario_id: str | None = None
    ) -> AgentResult:
        tools = await self.registry.discover()

        logger = StructuredLogger(
            log_dir=self.log_dir,
            user_request=user_request,
            provider=self.provider,
            scenario_id=scenario_id,
            persist=self.persist_runs,
        )
        accountant = TokenAccountant(self.provider)

        messages: list[dict[str, Any]] = [
            {"role": "system", "content": self.config.system_prompt},
            {"role": "user", "content": user_request},
        ]
        confirmations: list[dict[str, Any]] = []
        recent_signatures: list[str] = []
        stop_reason = StopReason.MAX_ITERATIONS
        final_answer: str | None = None
        iteration = 0

        try:
            for iteration in range(1, self.config.max_iterations + 1):
                if accountant.total.total_tokens >= self.config.max_total_tokens:
                    stop_reason = StopReason.TOKEN_BUDGET
                    final_answer = (
                        "I stopped before finishing: this run reached its token budget of "
                        f"{self.config.max_total_tokens}. Narrow the request and try again."
                    )
                    break

                try:
                    response = self._ask_model(messages, tools, logger, iteration, accountant)
                except LLMError as exc:
                    stop_reason = StopReason.FATAL_ERROR
                    final_answer = f"The language model is unreachable: {exc}"
                    break

                # 2. no tool calls -> the model has answered.
                if not response.wants_tools:
                    stop_reason = StopReason.FINAL_ANSWER
                    final_answer = response.text or ""
                    messages.append({"role": "assistant", "content": final_answer})
                    break

                messages.append(
                    {
                        "role": "assistant",
                        "content": response.text,
                        "tool_calls": response.tool_calls,
                    }
                )

                aborted = False
                for call in response.tool_calls:
                    logger.tool_call(iteration, call.name, call.arguments)

                    # 3a. validate before anything leaves the client
                    try:
                        self.registry.validate(call)
                    except ValidationProblem as problem:
                        logger.tool_result(
                            iteration,
                            call.name,
                            content=problem.message,
                            is_error=True,
                            latency_ms=0,
                            error_type="validation",
                        )
                        messages.append(
                            self._tool_message(call, problem.message, is_error=True)
                        )
                        continue

                    # 3b. human in the loop for anything that changes state
                    if self.registry.requires_confirmation(call.name):
                        decision = self.confirmation.confirm(
                            ConfirmationRequest(
                                call=call, spec=self.registry.specs[call.name], iteration=iteration
                            )
                        )
                        logger.confirmation(
                            iteration, call.name, decision.outcome, decision.reason
                        )
                        confirmations.append(
                            {
                                "tool": call.name,
                                "arguments": call.arguments,
                                "outcome": decision.outcome,
                                "reason": decision.reason,
                            }
                        )
                        if decision.abort_run:
                            aborted = True
                            break
                        if not decision.approved:
                            denial = (
                                f"[reason=user_denied] the operator did not authorise "
                                f"'{call.name}'. Reason: {decision.reason}. Do not call it "
                                "again. Acknowledge the decision and propose an alternative "
                                "that does not change the system."
                            )
                            logger.tool_result(
                                iteration,
                                call.name,
                                content=denial,
                                is_error=False,
                                latency_ms=0,
                                error_type="user_denied",
                            )
                            messages.append(self._tool_message(call, denial, is_error=False))
                            continue

                    # 3c. execute
                    started = time.monotonic()
                    outcome = await self.registry.call(call)
                    latency = int((time.monotonic() - started) * 1000)
                    logger.tool_result(
                        iteration,
                        call.name,
                        content=outcome.content,
                        is_error=outcome.is_error,
                        latency_ms=latency,
                        error_type=outcome.error_type,
                    )
                    messages.append(
                        self._tool_message(call, outcome.content, is_error=outcome.is_error)
                    )

                if aborted:
                    stop_reason = StopReason.USER_ABORT
                    final_answer = (
                        "Run aborted at your request. Nothing was changed beyond the "
                        "operations already completed."
                    )
                    break

                # 4. stop conditions evaluated once per iteration
                if logger.tool_errors >= self.config.max_tool_errors:
                    stop_reason = StopReason.TOOL_ERROR_BUDGET
                    final_answer = (
                        f"I stopped after {logger.tool_errors} tool failures. The last error "
                        "is in the log; the request could not be completed as asked."
                    )
                    break

                signatures = [c.signature() for c in response.tool_calls]
                recent_signatures.extend(signatures)
                if self._is_looping(recent_signatures):
                    stop_reason = StopReason.LOOP_DETECTED
                    final_answer = (
                        "I stopped: I was repeating the same call without making progress. "
                        "Rephrase the request or give me the exact hostname or CVE."
                    )
                    break
            else:
                final_answer = (
                    f"I reached the limit of {self.config.max_iterations} iterations without "
                    "completing the request. Here is what I established so far; try a "
                    "narrower question."
                )
        finally:
            logger.run_end(
                iterations=iteration,
                stop_reason=stop_reason.value,
                final_answer=final_answer,
                accountant=accountant,
            )

        return AgentResult(
            run_id=logger.run_id,
            stop_reason=stop_reason,
            final_answer=final_answer,
            iterations=iteration,
            tool_calls=logger.tool_calls,
            tool_errors=logger.tool_errors,
            confirmations=confirmations,
            usage=accountant.summary(),
            log_path=logger.path,
            messages=messages,
        )

    def _is_looping(self, signatures: list[str]) -> bool:
        """True when the last call has already been made ``max_repeated_calls`` times.

        Compares the full call signature, name plus arguments: calling the same tool
        with different arguments is progress, calling it twice with identical arguments
        is not.
        """
        if not signatures:
            return False
        last = signatures[-1]
        return signatures.count(last) > self.config.max_repeated_calls
