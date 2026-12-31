"""Structured tool errors.

A tool failure is not an exception for a human to read: it is a message the language
model has to act on. Every error therefore carries three parts:

``reason``
    a stable machine-readable code the harness can count and branch on;
``message``
    what went wrong, in one sentence;
``hint``
    what to try next, which is what turns a dead end into a self-correction.

Rendering them in a single predictable line measurably improves recovery: a model that
is told *"call cmdb_search_assets to list candidates"* retries correctly, whereas one
that receives a bare stack trace tends to repeat the same failing call.

Every class here derives from the SDK's ``ToolError``, which is the difference between
an *anticipated* failure and a *crash*. An anticipated failure comes back to the model
as ``isError=true`` carrying our text; anything else is reported as a bare
``Error executing tool <name>`` with the detail kept on the server. Deriving from the
SDK type is therefore what makes self-correction possible at all.
"""

from __future__ import annotations

from mcp.server.mcpserver.exceptions import ToolError as SDKToolError


class ToolError(SDKToolError):
    """Base class for every error a tool reports back to the agent."""

    reason = "tool_error"
    retryable = False

    def __init__(
        self,
        message: str,
        *,
        reason: str | None = None,
        hint: str | None = None,
        retryable: bool | None = None,
        **context: object,
    ) -> None:
        self.message = message
        self.hint = hint
        self.context = context
        if reason is not None:
            self.reason = reason
        if retryable is not None:
            self.retryable = retryable
        super().__init__(self.render())

    def render(self) -> str:
        parts = [f"[reason={self.reason}]", self.message]
        if self.context:
            rendered = ", ".join(f"{k}={v}" for k, v in self.context.items() if v is not None)
            if rendered:
                parts.append(f"({rendered})")
        if self.hint:
            parts.append(f"HINT: {self.hint}")
        if self.retryable:
            parts.append("This operation can be retried.")
        return " ".join(parts)


class AssetNotFoundError(ToolError):
    reason = "asset_not_found"


class AmbiguousAssetError(ToolError):
    """The identifier matches several assets.

    Deliberately *not* resolved by picking the first match: an agent that guesses which
    production server the user meant is an agent that eventually loads a shield on the
    wrong host. The error carries the candidates so the model can ask the user.
    """

    reason = "ambiguous_asset"


class FindingNotFoundError(ToolError):
    reason = "finding_not_found"


class ShieldNotFoundError(ToolError):
    reason = "shield_not_found"


class ShieldIncompatibleError(ToolError):
    reason = "shield_incompatible"


class UpstreamUnavailableError(ToolError):
    reason = "upstream_unavailable"
    retryable = True


class PolicyViolationError(ToolError):
    """The request is well formed but the information system refuses to perform it."""

    reason = "policy_violation"


class ValidationFailedError(ToolError):
    reason = "invalid_arguments"
