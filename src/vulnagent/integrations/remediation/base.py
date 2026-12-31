"""Abstraction over the remediation back-end (Shirudo).

Shirudo is an open-source runtime from Cisco and OpenAI that lets operators protect a
running Linux system *while* the vendor patch is being tested and rolled out. The
temporary protections are eBPF programs called shields, distributed as signed
``.upatch`` artifacts, loaded without a reboot and attested through the TPM.

Two consequences shape this interface:

* Shirudo does **not** patch. ``apply_shield`` installs a mitigation; the finding moves
  to ``MITIGATED``, never to ``FIXED``. The vendor patch still has to be scheduled.
* Every load is a change to a production host. The port therefore exposes ``dry_run``
  and returns an :class:`AttestationRecord` that the caller stores as audit evidence.
* Removal is not the inverse of loading: it needs a separate signed unload directive,
  which is why :class:`ShieldDescriptor` carries ``unload_ref`` alongside the shield.

The ``simulated`` implementation mirrors the same contract so the whole pipeline can be
demonstrated, and regression-tested, without a Shirudo host in the loop.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


class RemediationError(RuntimeError):
    def __init__(self, message: str, *, reason: str = "remediation_error", retryable: bool = False):
        super().__init__(message)
        self.reason = reason
        self.retryable = retryable


@dataclass
class ShieldDescriptor:
    """What the caller needs to identify a shield on the target host."""

    shield_id: int
    cve_id: str
    name: str
    upatch_ref: str
    version: str
    signature_key_id: str
    #: Signed unload directive. Shirudo removes a shield only with an artifact built
    #: against its payload digest, so without this the shield cannot be rolled back.
    unload_ref: str | None = None
    payload_sha256: str | None = None


@dataclass
class AttestationRecord:
    """Evidence that a shield is, or is not, loaded on a given host."""

    host: str
    upatch_ref: str
    loaded: bool
    verified: bool
    quote_digest: str | None = None
    kernel: str | None = None
    raw_output: str = ""
    collected_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def as_evidence(self) -> str:
        state = "loaded" if self.loaded else "absent"
        verdict = "verified" if self.verified else "unverified"
        digest = self.quote_digest or "n/a"
        return f"{self.host}:{self.upatch_ref} {state}/{verdict} quote={digest}"


@dataclass
class ShieldOperationResult:
    success: bool
    operation: str  # apply | rollback | status
    host: str
    shield: ShieldDescriptor | None
    attestation: AttestationRecord | None
    message: str
    dry_run: bool = False
    details: dict[str, Any] = field(default_factory=dict)


class RemediationProvider(ABC):
    name: str = "abstract"

    @abstractmethod
    def preflight(self, host: str, shield: ShieldDescriptor) -> ShieldOperationResult:
        """Check that the host can accept this shield, without changing anything."""

    @abstractmethod
    def apply_shield(
        self, host: str, shield: ShieldDescriptor, *, dry_run: bool = False
    ) -> ShieldOperationResult:
        """Load a signed shield on the host and return the attestation."""

    @abstractmethod
    def rollback_shield(self, host: str, shield: ShieldDescriptor) -> ShieldOperationResult:
        """Unload a previously applied shield."""

    @abstractmethod
    def list_shields(self, host: str) -> list[AttestationRecord]:
        """Enumerate the shields currently loaded on the host."""

    @abstractmethod
    def health(self) -> dict[str, Any]:
        ...


def build_remediation_provider(settings: Any | None = None) -> RemediationProvider:
    from vulnagent.config import get_settings

    cfg = (settings or get_settings()).shirudo
    if cfg.provider == "shirudo":
        from vulnagent.integrations.remediation.shirudo import ShirudoAdapter

        return ShirudoAdapter(cfg)
    if cfg.provider == "simulated":
        from vulnagent.integrations.remediation.simulated import SimulatedRemediationProvider

        return SimulatedRemediationProvider(cfg)
    raise RemediationError(
        f"unknown remediation provider '{cfg.provider}'", reason="bad_configuration"
    )
