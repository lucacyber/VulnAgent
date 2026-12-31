"""Shirudo adapter: drives the ``shirudo`` CLI on a target host over SSH.

Shirudo is a one-shot CLI, not a daemon: nothing listens for connections on the target,
and every load or unload goes through a signed loader that the kernel verifies before
it runs. The adapter therefore opens an SSH session, runs one command, reads the result
and closes, which keeps the agent's reach over production hosts narrow and auditable.

Three details of the real tool shape this code, and each of them is a design constraint
rather than an implementation inconvenience.

**Unloading needs its own signed artifact.** A shield is not removed by naming it: the
operator builds an *unload directive*, a second signed ``.upatch`` bound to the payload
digest of the first (``shirudo build --unload <name> --payload-sha256 <digest>``). The
shield catalogue therefore stores the pair, and a shield without an unload directive
cannot be rolled back - which the adapter reports rather than hides.

**Attestation is a three-step protocol, not a flag.** The verifier generates a nonce,
the target produces evidence against it (``shirudo attest --nonce=... --output=...``),
and the verifier checks the evidence (``shirudo attest verify --evidence=... --nonce=...
--ak-name=...``). A target that verifies its own evidence proves nothing, so
verification runs on the operator side when a local ``shirudo`` is configured; when it
is not, the adapter marks the result unverified and says why.

**The project is pre-release.** Flags will drift. Every invocation goes through
:meth:`_run` and every parse is defensive: an unexpected payload degrades to
``verified=False`` instead of raising, so a Shirudo change breaks attestation reporting
rather than the whole agent.

Reference: https://docs.shirudo.dev
"""

from __future__ import annotations

import json
import logging
import secrets
import shlex
import subprocess
from dataclasses import dataclass
from typing import Any

from vulnagent.config import ShirudoSettings
from vulnagent.integrations.remediation.base import (
    AttestationRecord,
    RemediationError,
    RemediationProvider,
    ShieldDescriptor,
    ShieldOperationResult,
)

logger = logging.getLogger(__name__)


@dataclass
class CommandResult:
    exit_code: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    def json(self) -> Any | None:
        try:
            return json.loads(self.stdout)
        except (json.JSONDecodeError, ValueError):
            return None


class ShirudoAdapter(RemediationProvider):
    name = "shirudo"

    def __init__(self, settings: ShirudoSettings) -> None:
        self.settings = settings
        if not settings.ssh_host:
            raise RemediationError(
                "SHIRUDO_SSH_HOST must be set to use the shirudo provider; set "
                "VULNAGENT_REMEDIATION=simulated to run without a target host.",
                reason="bad_configuration",
            )

    # -- transport ----------------------------------------------------------------

    def _run(self, host: str, args: list[str]) -> CommandResult:
        """Run one ``shirudo`` invocation on ``host`` over SSH."""
        try:
            import paramiko
        except ImportError as exc:  # pragma: no cover
            raise RemediationError(
                "paramiko is required for the shirudo provider: pip install "
                "'vulnagent-mcp[shirudo]'",
                reason="missing_dependency",
            ) from exc

        command = [self.settings.binary, *args]
        if self.settings.sudo:
            command = ["sudo", "-n", *command]
        command_line = " ".join(shlex.quote(part) for part in command)

        client = paramiko.SSHClient()
        client.load_system_host_keys()
        # RejectPolicy, not AutoAddPolicy: an agent that silently trusts a new host key
        # is an agent that can be redirected to someone else's machine.
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        try:
            client.connect(
                hostname=host,
                port=self.settings.ssh_port,
                username=self.settings.ssh_user,
                key_filename=self.settings.ssh_key_path,
                timeout=15,
                auth_timeout=15,
            )
            logger.info("shirudo exec on %s: %s", host, command_line)
            _, stdout, stderr = client.exec_command(
                command_line, timeout=self.settings.command_timeout_s
            )
            out = stdout.read().decode("utf-8", errors="replace")
            err = stderr.read().decode("utf-8", errors="replace")
            code = stdout.channel.recv_exit_status()
            return CommandResult(code, out.strip(), err.strip())
        except Exception as exc:  # paramiko raises a wide family of errors
            raise RemediationError(
                f"cannot run shirudo on {host}: {exc}", reason="host_unreachable", retryable=True
            ) from exc
        finally:
            client.close()

    def _read_remote(self, host: str, path: str) -> str:
        """Read a small file from the target, used to collect attestation evidence."""
        import paramiko

        client = paramiko.SSHClient()
        client.load_system_host_keys()
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        try:
            client.connect(
                hostname=host,
                port=self.settings.ssh_port,
                username=self.settings.ssh_user,
                key_filename=self.settings.ssh_key_path,
                timeout=15,
            )
            with client.open_sftp() as sftp, sftp.open(path, "r") as handle:
                return handle.read().decode("utf-8", errors="replace")
        except Exception as exc:
            raise RemediationError(
                f"cannot read {path} from {host}: {exc}",
                reason="evidence_unreadable",
                retryable=True,
            ) from exc
        finally:
            client.close()

    # -- attestation --------------------------------------------------------------

    def _loaded_shields(self, host: str) -> tuple[list[dict[str, Any]], str | None]:
        listing = self._run(host, ["upatch", "list", "--json"])
        payload = listing.json()
        if isinstance(payload, dict):
            return list(payload.get("upatches") or payload.get("items") or []), payload.get(
                "kernel"
            )
        if isinstance(payload, list):
            return payload, None
        return [], None

    def _verify_evidence(self, evidence: str, nonce: str) -> tuple[bool, str | None, str]:
        """Verify the TPM evidence on the operator side.

        Returns ``(verified, quote_digest, note)``. When no local verifier is
        configured the evidence is collected and stored but *not* trusted: saying so
        is more useful than a green tick the operator cannot rely on.
        """
        try:
            document = json.loads(evidence)
        except json.JSONDecodeError:
            return False, None, "the evidence returned by the target is not valid JSON"

        digest = None
        if isinstance(document, dict):
            quote = document.get("quote") or {}
            digest = (
                document.get("quote_digest")
                or (quote.get("digest") if isinstance(quote, dict) else None)
            )

        verifier = self.settings.verifier_binary
        if not verifier:
            return (
                False,
                digest,
                "evidence collected but not verified: no local verifier is configured "
                "(set SHIRUDO_VERIFIER_BINARY). A target must not verify its own quote.",
            )

        ak_name = ""
        if isinstance(document, dict):
            ak_name = ((document.get("ak") or {}) or {}).get("name", "")

        try:
            completed = subprocess.run(  # the binary comes from configuration, not the model
                [
                    verifier,
                    "attest",
                    "verify",
                    "--evidence=-",
                    f"--nonce={nonce}",
                    f"--ak-name={ak_name}",
                ],
                input=evidence,
                capture_output=True,
                text=True,
                timeout=self.settings.command_timeout_s,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, digest, f"the local verifier could not be run: {exc}"

        if completed.returncode == 0:
            return True, digest, "verdict OK"
        return (
            False,
            digest,
            f"verification failed (exit {completed.returncode}): "
            f"{(completed.stderr or completed.stdout).strip()[:200]}",
        )

    def _attest(self, host: str, upatch_ref: str) -> AttestationRecord:
        entries, kernel = self._loaded_shields(host)
        loaded = any(
            upatch_ref in str(entry.get("ref") or entry.get("reference") or entry.get("name") or "")
            for entry in entries
        )

        nonce = secrets.token_hex(32)
        remote_path = f"/tmp/shirudo-evidence-{nonce[:12]}.json"
        collected = self._run(
            host, ["attest", f"--nonce={nonce}", f"--output={remote_path}"]
        )

        verified = False
        digest = None
        note = "the target did not produce attestation evidence"
        evidence = ""
        if collected.ok:
            evidence = self._read_remote(host, remote_path)
            verified, digest, note = self._verify_evidence(evidence, nonce)

        if self.settings.require_attestation and not verified:
            logger.warning("attestation on %s is not verified: %s", host, note)

        return AttestationRecord(
            host=host,
            upatch_ref=upatch_ref,
            loaded=loaded,
            verified=verified,
            quote_digest=digest,
            kernel=kernel,
            raw_output=(note + "\n" + evidence)[:4000],
        )

    # -- RemediationProvider ------------------------------------------------------

    def health(self) -> dict[str, Any]:
        host = self.settings.ssh_host or ""
        try:
            version = self._run(host, ["version"])
            status = self._run(host, ["status"])
            return {
                "provider": self.name,
                "reachable": version.ok,
                "host": host,
                "version": version.stdout.splitlines()[0] if version.stdout else None,
                "status_ok": status.ok,
                "local_verifier": bool(self.settings.verifier_binary),
            }
        except RemediationError as exc:
            return {"provider": self.name, "reachable": False, "host": host, "error": str(exc)}

    def preflight(self, host: str, shield: ShieldDescriptor) -> ShieldOperationResult:
        info = self._run(host, ["upatch", "info", "--json", shield.upatch_ref])
        if not info.ok:
            return ShieldOperationResult(
                success=False,
                operation="preflight",
                host=host,
                shield=shield,
                attestation=None,
                message=(
                    f"shield {shield.upatch_ref} is not resolvable on {host}: "
                    f"{info.stderr or info.stdout}"
                ),
            )
        payload = info.json() or {}
        digest = payload.get("payload_sha256") if isinstance(payload, dict) else None
        mismatch = (
            shield.payload_sha256
            and digest
            and digest != shield.payload_sha256
        )
        if mismatch:
            return ShieldOperationResult(
                success=False,
                operation="preflight",
                host=host,
                shield=shield,
                attestation=None,
                message=(
                    "the artifact on the target does not match the digest recorded in the "
                    f"catalogue (target {digest}, catalogue {shield.payload_sha256}). "
                    "Do not load it."
                ),
                details={"payload_sha256": digest},
            )
        return ShieldOperationResult(
            success=True,
            operation="preflight",
            host=host,
            shield=shield,
            attestation=None,
            message=f"shield {shield.upatch_ref} is resolvable and signed by "
            f"{shield.signature_key_id}",
            details=payload if isinstance(payload, dict) else {"raw": info.stdout},
        )

    def apply_shield(
        self, host: str, shield: ShieldDescriptor, *, dry_run: bool = False
    ) -> ShieldOperationResult:
        if dry_run:
            check = self.preflight(host, shield)
            return ShieldOperationResult(
                success=check.success,
                operation="apply",
                host=host,
                shield=shield,
                attestation=None,
                message=f"dry run on {host}: {check.message}",
                dry_run=True,
                details=check.details,
            )

        result = self._run(host, ["upatch", "load", shield.upatch_ref])
        if not result.ok:
            return ShieldOperationResult(
                success=False,
                operation="apply",
                host=host,
                shield=shield,
                attestation=None,
                message=f"shirudo upatch load failed (exit {result.exit_code}): "
                f"{result.stderr or result.stdout}",
            )

        attestation = self._attest(host, shield.upatch_ref)
        if not attestation.loaded:
            return ShieldOperationResult(
                success=False,
                operation="apply",
                host=host,
                shield=shield,
                attestation=attestation,
                message="load reported success but the shield is not in the loaded set; "
                "treat the host as unprotected",
            )
        if self.settings.require_attestation and not attestation.verified:
            return ShieldOperationResult(
                success=False,
                operation="apply",
                host=host,
                shield=shield,
                attestation=attestation,
                message=f"shield {shield.name} is loaded on {host} but the attestation is "
                f"not verified: {attestation.raw_output.splitlines()[0]}",
            )
        return ShieldOperationResult(
            success=True,
            operation="apply",
            host=host,
            shield=shield,
            attestation=attestation,
            message=f"shield {shield.name} active on {host}; {attestation.as_evidence()}",
        )

    def rollback_shield(self, host: str, shield: ShieldDescriptor) -> ShieldOperationResult:
        if not shield.unload_ref:
            return ShieldOperationResult(
                success=False,
                operation="rollback",
                host=host,
                shield=shield,
                attestation=None,
                message=(
                    f"no signed unload directive is recorded for {shield.name}. Shirudo "
                    "removes a shield only with an artifact built against its payload "
                    "digest; build one with 'shirudo build --unload' and add it to the "
                    "catalogue before attempting a rollback."
                ),
            )

        result = self._run(host, ["upatch", "unload", shield.unload_ref])
        if not result.ok:
            return ShieldOperationResult(
                success=False,
                operation="rollback",
                host=host,
                shield=shield,
                attestation=None,
                message=f"shirudo upatch unload failed (exit {result.exit_code}): "
                f"{result.stderr or result.stdout}",
            )
        attestation = self._attest(host, shield.upatch_ref)
        return ShieldOperationResult(
            success=not attestation.loaded,
            operation="rollback",
            host=host,
            shield=shield,
            attestation=attestation,
            message=f"shield {shield.name} unloaded from {host}; {attestation.as_evidence()}",
        )

    def list_shields(self, host: str) -> list[AttestationRecord]:
        entries, kernel = self._loaded_shields(host)
        return [
            AttestationRecord(
                host=host,
                upatch_ref=str(entry.get("ref") or entry.get("name") or "unknown"),
                loaded=True,
                verified=False,
                kernel=entry.get("kernel") or kernel,
                raw_output="listing only: run an attestation to verify",
            )
            for entry in entries
        ]
