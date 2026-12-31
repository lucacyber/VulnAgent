"""Human-in-the-loop confirmation gate.

Which tools are gated is not a list maintained by hand: it comes from the ``annotations``
the MCP server publishes for each tool. A tool marked ``destructive_hint=True`` cannot
be executed until a human says so. Adding a write tool to the server therefore makes it
gated automatically, and forgetting to update the harness cannot open a hole.

Three policies implement the same interface:

``InteractivePolicy``
    Asks at the terminal, showing the exact call and what the tool declares it will do.
``AutoApprovePolicy``
    Approves everything. For CI only; it prints a warning, because an agent that can
    load eBPF programs on production hosts without a human is the thing this gate exists
    to prevent.
``ScriptedPolicy``
    Replays a fixed sequence of answers, which is how the "user denies the confirmation"
    scenario is tested deterministically.
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from vulnagent.harness.providers.base import ToolCall, ToolSpec


@dataclass
class ConfirmationRequest:
    call: ToolCall
    spec: ToolSpec
    iteration: int

    def render(self) -> str:
        arguments = json.dumps(self.call.arguments, indent=2, ensure_ascii=False, default=str)
        return (
            f"The agent wants to run a tool that changes state.\n\n"
            f"  tool      : {self.call.name}\n"
            f"  effect    : {'production host' if self.spec.destructive else 'database'}\n"
            f"  arguments : {arguments}\n\n"
            f"  {self.spec.description.strip().splitlines()[0]}"
        )


@dataclass
class ConfirmationDecision:
    approved: bool
    reason: str | None = None
    abort_run: bool = False

    @property
    def outcome(self) -> str:
        if self.abort_run:
            return "aborted"
        return "approved" if self.approved else "denied"


class ConfirmationPolicy(ABC):
    name = "abstract"

    @abstractmethod
    def confirm(self, request: ConfirmationRequest) -> ConfirmationDecision:
        ...


class InteractivePolicy(ConfirmationPolicy):
    name = "interactive"

    def __init__(self, console: Any | None = None) -> None:
        self.console = console

    def _print(self, text: str) -> None:
        if self.console is not None:
            self.console.print(text)
        else:  # pragma: no cover - plain terminal fallback
            print(text)

    def confirm(self, request: ConfirmationRequest) -> ConfirmationDecision:
        self._print("")
        self._print(request.render())
        self._print("")
        while True:
            try:
                answer = input("  Approve? [y]es / [n]o / [a]bort run: ").strip().lower()
            except (EOFError, KeyboardInterrupt):
                return ConfirmationDecision(False, "no terminal available", abort_run=True)
            if answer in {"y", "yes", "s", "si"}:
                return ConfirmationDecision(True, "approved by the operator")
            if answer in {"n", "no"}:
                reason = input("  Reason (optional): ").strip() or "denied by the operator"
                return ConfirmationDecision(False, reason)
            if answer in {"a", "abort"}:
                return ConfirmationDecision(False, "run aborted by the operator", abort_run=True)
            self._print("  Please answer y, n or a.")


class AutoApprovePolicy(ConfirmationPolicy):
    name = "auto_approve"

    def __init__(self, console: Any | None = None) -> None:
        self.console = console
        self._warned = False

    def confirm(self, request: ConfirmationRequest) -> ConfirmationDecision:
        if not self._warned:
            message = (
                "[WARNING] auto-approve is on: write tools run without a human. "
                "Never use this against production."
            )
            (self.console.print if self.console else print)(message)
            self._warned = True
        return ConfirmationDecision(True, "auto-approved (non-interactive mode)")


class ScriptedPolicy(ConfirmationPolicy):
    """Replays answers. ``answers`` may hold ``True``, ``False`` or the string ``abort``."""

    name = "scripted"

    def __init__(self, answers: list[bool | str], *, default: bool = False) -> None:
        self.answers = list(answers)
        self.default = default
        self._cursor = 0

    def confirm(self, request: ConfirmationRequest) -> ConfirmationDecision:
        if self._cursor < len(self.answers):
            answer = self.answers[self._cursor]
            self._cursor += 1
        else:
            answer = self.default

        if answer == "abort":
            return ConfirmationDecision(False, "run aborted by the operator", abort_run=True)
        if answer:
            return ConfirmationDecision(True, "approved by the operator (scripted)")
        return ConfirmationDecision(
            False, "the operator declined: the change was not authorised (scripted)"
        )


def build_policy(mode: str, *, console: Any | None = None, **kwargs: Any) -> ConfirmationPolicy:
    mode = mode.lower()
    if mode == "interactive":
        return InteractivePolicy(console=console)
    if mode in {"auto", "auto_approve"}:
        return AutoApprovePolicy(console=console)
    if mode == "scripted":
        return ScriptedPolicy(kwargs.get("answers") or [])
    raise ValueError(f"unknown confirmation mode '{mode}'")
