"""Simulated remediation provider.

Implements the same contract as :class:`~vulnagent.integrations.remediation.shirudo.
ShirudoAdapter` against an in-memory state machine, so the full chain
*detect -> prioritise -> propose -> confirm -> apply -> attest* can be demonstrated and
regression-tested without a Shirudo host.

It is honest about what it is: every message it returns is prefixed ``[simulated]``, and
``health()`` reports ``simulated: true``. Nothing in the transcript of a demo can be
mistaken for a real TPM quote.

``VULNAGENT_SHIRUDO_FAULT`` injects failures on demand, which is how the "tool fails"
scenario in the functional test set is produced deterministically.
"""

from __future__ import annotations

import hashlib
import os
from typing import Any

from vulnagent.config import ShirudoSettings
from vulnagent.integrations.remediation.base import (
    AttestationRecord,
    RemediationError,
    RemediationProvider,
    ShieldDescriptor,
    ShieldOperationResult,
)

FAULTS = {
    "unreachable": ("the target host did not answer on port 22", "host_unreachable", True),
    "load_failed": (
        "the kernel eBPF verifier rejected the shield (program too large)",
        "verifier_rejected",
        False,
    ),
    "attestation_failed": ("the TPM quote could not be verified", "attestation_failed", False),
}


class SimulatedRemediationProvider(RemediationProvider):
    name = "simulated"

    def __init__(self, settings: ShirudoSettings) -> None:
        self.settings = settings
        # host -> {upatch_ref: AttestationRecord}
        self._state: dict[str, dict[str, AttestationRecord]] = {}

    # -- helpers ------------------------------------------------------------------

    @staticmethod
    def _fault() -> tuple[str, str, bool] | None:
        key = os.getenv("VULNAGENT_SHIRUDO_FAULT")
        return FAULTS.get(key) if key else None

    @staticmethod
    def _quote_digest(host: str, upatch_ref: str) -> str:
        return hashlib.sha256(f"{host}|{upatch_ref}".encode()).hexdigest()[:32]

    def _raise_if_faulty(self, operations: set[str], operation: str) -> None:
        fault = self._fault()
        if fault and operation in operations:
            message, reason, retryable = fault
            raise RemediationError(f"[simulated] {message}", reason=reason, retryable=retryable)

    # -- RemediationProvider ------------------------------------------------------

    def health(self) -> dict[str, Any]:
        return {
            "provider": self.name,
            "simulated": True,
            "reachable": True,
            "hosts_with_shields": {h: list(s) for h, s in self._state.items()},
        }

    def preflight(self, host: str, shield: ShieldDescriptor) -> ShieldOperationResult:
        self._raise_if_faulty({"preflight", "apply"}, "preflight")
        already = shield.upatch_ref in self._state.get(host, {})
        return ShieldOperationResult(
            success=not already,
            operation="preflight",
            host=host,
            shield=shield,
            attestation=None,
            message=(
                f"[simulated] shield {shield.upatch_ref} is already loaded on {host}"
                if already
                else f"[simulated] {host} can accept {shield.upatch_ref} "
                f"(signed by {shield.signature_key_id})"
            ),
            details={"already_loaded": already},
        )

    def apply_shield(
        self, host: str, shield: ShieldDescriptor, *, dry_run: bool = False
    ) -> ShieldOperationResult:
        fault = self._fault()
        if fault:
            message, reason, retryable = fault
            if reason in {"host_unreachable", "verifier_rejected"}:
                raise RemediationError(f"[simulated] {message}", reason=reason, retryable=retryable)

        if dry_run:
            return ShieldOperationResult(
                success=True,
                operation="apply",
                host=host,
                shield=shield,
                attestation=None,
                message=f"[simulated] dry run: {shield.upatch_ref} would load on {host} "
                "without a reboot",
                dry_run=True,
            )

        verified = not (fault and fault[1] == "attestation_failed")
        record = AttestationRecord(
            host=host,
            upatch_ref=shield.upatch_ref,
            loaded=True,
            verified=verified,
            quote_digest=self._quote_digest(host, shield.upatch_ref),
            kernel="6.8.0-simulated",
            raw_output=f"[simulated] upatch load {shield.upatch_ref} -> ok",
        )
        self._state.setdefault(host, {})[shield.upatch_ref] = record

        if not verified:
            return ShieldOperationResult(
                success=False,
                operation="apply",
                host=host,
                shield=shield,
                attestation=record,
                message="[simulated] shield loaded but attestation failed; the host must be "
                "treated as unprotected until the quote verifies",
            )

        return ShieldOperationResult(
            success=True,
            operation="apply",
            host=host,
            shield=shield,
            attestation=record,
            message=f"[simulated] shield '{shield.name}' active on {host} for "
            f"{shield.cve_id}; {record.as_evidence()}",
        )

    def rollback_shield(self, host: str, shield: ShieldDescriptor) -> ShieldOperationResult:
        self._raise_if_faulty({"rollback"}, "rollback")
        if not shield.unload_ref:
            return ShieldOperationResult(
                success=False,
                operation="rollback",
                host=host,
                shield=shield,
                attestation=None,
                message="[simulated] no signed unload directive is recorded for "
                f"{shield.name}; Shirudo cannot remove a shield without one",
            )
        present = self._state.get(host, {}).pop(shield.upatch_ref, None)
        if present is None:
            return ShieldOperationResult(
                success=False,
                operation="rollback",
                host=host,
                shield=shield,
                attestation=None,
                message=f"[simulated] {shield.upatch_ref} is not loaded on {host}",
            )
        record = AttestationRecord(
            host=host,
            upatch_ref=shield.upatch_ref,
            loaded=False,
            verified=True,
            quote_digest=self._quote_digest(host, shield.upatch_ref),
            kernel="6.8.0-simulated",
        )
        return ShieldOperationResult(
            success=True,
            operation="rollback",
            host=host,
            shield=shield,
            attestation=record,
            message=f"[simulated] shield '{shield.name}' unloaded from {host}",
        )

    def list_shields(self, host: str) -> list[AttestationRecord]:
        return list(self._state.get(host, {}).values())
