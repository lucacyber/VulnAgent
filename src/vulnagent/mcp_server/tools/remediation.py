"""Remediation tools: ticketing, virtual patching with Shirudo, and rollback.

``apply_virtual_patch`` and ``rollback_virtual_patch`` are the only tools in the server
that change the state of a production host. Both are annotated
``destructive_hint=True``, which is the signal the harness uses to stop and ask a human
before the call leaves the client. The server records the outcome either way, so a
denied confirmation is as auditable as an executed one.

Shirudo applies a *mitigation*, not a fix. A successful shield therefore moves the
finding to ``MITIGATED`` and leaves a patch ticket to be scheduled: the vulnerable code
is still installed on the host.
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Annotated

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from pydantic import Field

from vulnagent.integrations.remediation.base import RemediationError, ShieldDescriptor
from vulnagent.mcp_server.context import get_context
from vulnagent.mcp_server.errors import (
    AmbiguousAssetError,
    AssetNotFoundError,
    FindingNotFoundError,
    PolicyViolationError,
    ShieldIncompatibleError,
    ShieldNotFoundError,
    ToolError,
    UpstreamUnavailableError,
)
from vulnagent.mcp_server.schemas import (
    ShieldLookupResult,
    ShieldOption,
    TicketResult,
    VirtualPatchResult,
)
from vulnagent.scoring import score_finding
from vulnagent.sidb import repository as repo
from vulnagent.sidb.database import session_scope
from vulnagent.sidb.models import ActionStatus, ActionType, FindingState

READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True)
WRITE_DB = ToolAnnotations(read_only_hint=False, destructive_hint=True, idempotent_hint=False)
WRITE_INFRA = ToolAnnotations(
    read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=True
)


def _get_finding(session, finding_id: int):
    finding = repo.get_finding(session, finding_id)
    if finding is None:
        raise FindingNotFoundError(
            f"no finding with id {finding_id}",
            hint="Call vuln_list_findings to get valid finding_id values.",
        )
    return finding


def register(server: MCPServer) -> None:
    @server.tool(
        name="shield_lookup",
        title="Check whether a virtual patch exists",
        description=(
            "Look up the catalogue of signed Shirudo shields (eBPF micro-patches) for a CVE "
            "and, optionally, check compatibility with a specific asset. A shield is a "
            "temporary mitigation that blocks the exploitable code path on a running host "
            "without a reboot; it does not fix the vulnerability. Call this before "
            "proposing a virtual patch."
        ),
        annotations=READ_ONLY,
    )
    def shield_lookup(
        cve_id: Annotated[str, Field(description="CVE identifier, e.g. CVE-2026-90001.")],
        asset_identifier: Annotated[
            str | None,
            Field(default=None, description="Check compatibility against this asset."),
        ] = None,
    ) -> ShieldLookupResult:
        with session_scope() as session:
            asset = None
            if asset_identifier:
                try:
                    asset = repo.resolve_asset(session, asset_identifier)
                except repo.AmbiguousAsset as exc:
                    raise AmbiguousAssetError(
                        f"'{asset_identifier}' matches {len(exc.candidates)} assets",
                        candidates=", ".join(exc.candidates[:8]),
                        hint="Ask the user which host they mean.",
                    ) from exc
                except repo.AssetNotFound as exc:
                    raise AssetNotFoundError(
                        str(exc), hint="Call cmdb_search_assets to list what exists."
                    ) from exc

            shields = repo.lookup_shields(session, cve_id)
            options: list[ShieldOption] = []
            any_compatible = False

            for shield in shields:
                compatible: bool | None = None
                reason: str | None = None
                if asset is not None:
                    if not asset.shirudo_enabled:
                        compatible, reason = False, (
                            f"{asset.hostname} is not enrolled in Shirudo"
                        )
                    elif shield.target_os_family.lower() not in asset.os_family.lower():
                        compatible, reason = False, (
                            f"shield targets {shield.target_os_family}, asset runs "
                            f"{asset.os_family}"
                        )
                    else:
                        compatible = True
                        any_compatible = True
                options.append(
                    ShieldOption(
                        shield_id=shield.shield_id,
                        name=shield.name,
                        cve_id=shield.cve_id,
                        upatch_ref=shield.upatch_ref,
                        unload_ref=shield.unload_ref,
                        version=shield.version,
                        target_os_family=shield.target_os_family,
                        signature_key_id=shield.signature_key_id,
                        validated_at=shield.validated_at.isoformat()
                        if shield.validated_at
                        else None,
                        tested_on=shield.tested_on,
                        compatible_with_asset=compatible,
                        incompatibility_reason=reason,
                        notes=shield.notes,
                    )
                )

            possible = any_compatible if asset is not None else bool(shields)
            if not shields:
                message = (
                    f"no signed shield exists for {cve_id.upper()}; virtual patching is not "
                    "an option, propose a patch ticket or a risk acceptance instead."
                )
            elif asset is not None and not any_compatible:
                message = (
                    f"{len(shields)} shield(s) exist for {cve_id.upper()} but none is "
                    f"compatible with {asset.hostname}."
                )
            else:
                message = f"{len(shields)} signed shield(s) available for {cve_id.upper()}."

            return ShieldLookupResult(
                cve_id=cve_id.upper(),
                shields=options,
                virtual_patching_possible=possible,
                message=message,
            )

    @server.tool(
        name="remediation_open_ticket",
        title="Open a remediation ticket",
        description=(
            "Create a remediation action for a finding and assign it to the owning team. "
            "action_type is 'patch' to schedule the vendor fix or 'risk_acceptance' to "
            "formally accept the risk until a date. Writes to the information system and "
            "notifies the owner, so it requires the user's confirmation."
        ),
        annotations=WRITE_DB,
    )
    def remediation_open_ticket(
        finding_id: Annotated[int, Field(description="Finding to remediate.")],
        action_type: Annotated[
            str, Field(description="One of: patch, risk_acceptance.")
        ] = "patch",
        due_date: Annotated[
            str | None,
            Field(default=None, description="ISO date; defaults to the SLA of the finding."),
        ] = None,
        notes: Annotated[str | None, Field(default=None, description="Free-text context.")] = None,
    ) -> TicketResult:
        allowed = {"patch", "risk_acceptance"}
        if action_type not in allowed:
            raise ToolError(
                f"'{action_type}' is not a ticketable action type",
                reason="invalid_arguments",
                hint="Use 'patch' or 'risk_acceptance'. To deploy a shield call "
                "apply_virtual_patch instead.",
            )

        parsed_due: date | None = None
        if due_date:
            try:
                parsed_due = date.fromisoformat(due_date)
            except ValueError as exc:
                raise ToolError(
                    f"'{due_date}' is not an ISO date",
                    reason="invalid_arguments",
                    hint="Use the YYYY-MM-DD format, for example 2027-01-15.",
                ) from exc

        with session_scope() as session:
            finding = _get_finding(session, finding_id)
            assessment = repo.latest_assessment(session, finding_id)
            if parsed_due is None and assessment is not None:
                parsed_due = assessment.sla_due_date

            if action_type == "risk_acceptance" and assessment and assessment.priority.value == "P1":
                raise PolicyViolationError(
                    "a P1 finding cannot be accepted as residual risk",
                    hint="Propose a patch ticket, or a virtual patch if a shield exists.",
                    finding_id=finding_id,
                    priority=assessment.priority.value,
                )

            action = repo.open_remediation_action(
                session,
                finding=finding,
                action_type=ActionType(action_type),
                requested_by="agent",
                due_date=parsed_due,
                notes=notes,
            )
            if action_type == "risk_acceptance":
                finding.state = FindingState.ACCEPTED

            repo.write_audit(
                session,
                actor_type="agent",
                actor_id=get_context().actor_id,
                action=f"remediation_open_ticket:{action_type}",
                outcome="success",
                target_type="finding",
                target_id=finding_id,
                details=f"action_id={action.action_id} due={parsed_due}",
            )

            return TicketResult(
                action_id=action.action_id,
                finding_id=finding_id,
                action_type=action_type,
                status=action.status.value,
                assigned_to=finding.asset.owner.name,
                owner_mailbox=finding.asset.owner.mailbox,
                due_date=parsed_due.isoformat() if parsed_due else None,
                cve_id=finding.vulnerability.cve_id,
                hostname=finding.asset.hostname,
                message=f"ticket {action.action_id} ({action_type}) opened for "
                f"{finding.vulnerability.cve_id} on {finding.asset.hostname}, assigned to "
                f"{finding.asset.owner.name}.",
            )

    @server.tool(
        name="apply_virtual_patch",
        title="Deploy a Shirudo shield on a host",
        description=(
            "Load a signed Shirudo shield on the affected host to block the exploitable "
            "code path without a reboot, and verify the TPM attestation. This CHANGES A "
            "RUNNING PRODUCTION SYSTEM and always requires the user's explicit "
            "confirmation. On success the finding becomes 'mitigated', not 'fixed': the "
            "vulnerable code is still installed and the vendor patch must still be "
            "scheduled. Use dry_run=true to validate without loading anything."
        ),
        annotations=WRITE_INFRA,
    )
    def apply_virtual_patch(
        finding_id: Annotated[int, Field(description="Finding to mitigate.")],
        shield_id: Annotated[
            int | None,
            Field(default=None, description="Shield to load; defaults to the only compatible one."),
        ] = None,
        dry_run: Annotated[
            bool, Field(default=False, description="Validate without loading the shield.")
        ] = False,
    ) -> VirtualPatchResult:
        context = get_context()
        with session_scope() as session:
            finding = _get_finding(session, finding_id)
            asset = finding.asset
            cve_id = finding.vulnerability.cve_id

            if not asset.shirudo_enabled:
                raise ShieldIncompatibleError(
                    f"{asset.hostname} is not enrolled in Shirudo",
                    hint="Open a patch ticket with remediation_open_ticket instead.",
                    hostname=asset.hostname,
                )

            candidates = repo.lookup_shields(session, cve_id, asset.os_family)
            if shield_id is not None:
                candidates = [s for s in candidates if s.shield_id == shield_id]
                if not candidates:
                    raise ShieldNotFoundError(
                        f"shield {shield_id} does not exist or does not target "
                        f"{asset.os_family} for {cve_id}",
                        hint="Call shield_lookup to list the valid shield_id values.",
                    )
            if not candidates:
                raise ShieldNotFoundError(
                    f"no signed shield for {cve_id} targets {asset.os_family}",
                    hint="Virtual patching is not possible here; open a patch ticket.",
                    cve_id=cve_id,
                )
            if len(candidates) > 1 and shield_id is None:
                raise ToolError(
                    f"{len(candidates)} shields match; choose one explicitly",
                    reason="ambiguous_shield",
                    hint="Call shield_lookup and pass the chosen shield_id.",
                    options=", ".join(f"{s.shield_id}:{s.name}" for s in candidates),
                )

            shield = candidates[0]
            descriptor = ShieldDescriptor(
                shield_id=shield.shield_id,
                cve_id=shield.cve_id,
                name=shield.name,
                upatch_ref=shield.upatch_ref,
                version=shield.version,
                signature_key_id=shield.signature_key_id,
                unload_ref=shield.unload_ref,
                payload_sha256=shield.payload_sha256,
            )

            try:
                result = context.remediation.apply_shield(
                    asset.hostname, descriptor, dry_run=dry_run
                )
            except RemediationError as exc:
                repo.write_audit(
                    session,
                    actor_type="agent",
                    actor_id=context.actor_id,
                    action="apply_virtual_patch",
                    outcome="failure",
                    target_type="finding",
                    target_id=finding_id,
                    details=str(exc),
                )
                raise UpstreamUnavailableError(
                    f"the shield could not be applied to {asset.hostname}: {exc}",
                    reason=exc.reason,
                    retryable=exc.retryable,
                    hint=(
                        "Retry once, then fall back to a patch ticket."
                        if exc.retryable
                        else "Do not retry. Tell the user the host is still exposed and "
                        "propose a patch ticket."
                    ),
                ) from exc

            if dry_run:
                return VirtualPatchResult(
                    action_id=None,
                    finding_id=finding_id,
                    cve_id=cve_id,
                    hostname=asset.hostname,
                    shield_name=shield.name,
                    upatch_ref=shield.upatch_ref,
                    applied=False,
                    dry_run=True,
                    attestation=None,
                    finding_state=finding.state.value,
                    new_risk_score=None,
                    new_priority=None,
                    message=result.message,
                )

            action = repo.open_remediation_action(
                session,
                finding=finding,
                action_type=ActionType.VIRTUAL_PATCH,
                requested_by="agent",
                shield_id=shield.shield_id,
                status=ActionStatus.COMPLETED if result.success else ActionStatus.FAILED,
                notes=result.message,
            )
            action.approved_by = "operator (human-in-the-loop)"
            action.executed_at = datetime.now(timezone.utc)
            if result.attestation:
                action.evidence_ref = result.attestation.as_evidence()

            if not result.success:
                repo.write_audit(
                    session,
                    actor_type="agent",
                    actor_id=context.actor_id,
                    action="apply_virtual_patch",
                    outcome="failure",
                    target_type="finding",
                    target_id=finding_id,
                    details=result.message,
                )
                return VirtualPatchResult(
                    action_id=action.action_id,
                    finding_id=finding_id,
                    cve_id=cve_id,
                    hostname=asset.hostname,
                    shield_name=shield.name,
                    upatch_ref=shield.upatch_ref,
                    applied=False,
                    dry_run=False,
                    attestation=result.attestation.as_evidence() if result.attestation else None,
                    finding_state=finding.state.value,
                    new_risk_score=None,
                    new_priority=None,
                    message=result.message,
                    warning="The host must be treated as unprotected. Propose a patch ticket.",
                )

            finding.state = FindingState.MITIGATED
            session.flush()
            _, risk = score_finding(session, finding)

            repo.write_audit(
                session,
                actor_type="agent",
                actor_id=context.actor_id,
                action="apply_virtual_patch",
                outcome="success",
                target_type="finding",
                target_id=finding_id,
                details=f"shield={shield.upatch_ref} evidence={action.evidence_ref}",
            )

            return VirtualPatchResult(
                action_id=action.action_id,
                finding_id=finding_id,
                cve_id=cve_id,
                hostname=asset.hostname,
                shield_name=shield.name,
                upatch_ref=shield.upatch_ref,
                applied=True,
                dry_run=False,
                attestation=result.attestation.as_evidence() if result.attestation else None,
                finding_state=finding.state.value,
                new_risk_score=risk.risk_score,
                new_priority=risk.priority.value,
                message=result.message,
                warning="This is a mitigation, not a fix: the vulnerable code is still "
                "installed. Schedule the vendor patch with remediation_open_ticket.",
            )

    @server.tool(
        name="rollback_virtual_patch",
        title="Remove a Shirudo shield from a host",
        description=(
            "Unload a previously applied shield, for example after the vendor patch has "
            "been installed or because the shield caused a regression. This CHANGES A "
            "RUNNING PRODUCTION SYSTEM and requires the user's explicit confirmation. The "
            "finding returns to 'open' and is re-scored at its full risk."
        ),
        annotations=WRITE_INFRA,
    )
    def rollback_virtual_patch(
        finding_id: Annotated[int, Field(description="Finding whose shield must be removed.")],
    ) -> VirtualPatchResult:
        context = get_context()
        with session_scope() as session:
            finding = _get_finding(session, finding_id)
            action = repo.active_virtual_patch(session, finding_id)
            if action is None or action.shield is None:
                raise ToolError(
                    f"finding {finding_id} has no active virtual patch",
                    reason="no_active_shield",
                    hint="Call vuln_list_findings with state='mitigated' to see which "
                    "findings carry a shield.",
                )

            shield = action.shield
            descriptor = ShieldDescriptor(
                shield_id=shield.shield_id,
                cve_id=shield.cve_id,
                name=shield.name,
                upatch_ref=shield.upatch_ref,
                version=shield.version,
                signature_key_id=shield.signature_key_id,
                unload_ref=shield.unload_ref,
                payload_sha256=shield.payload_sha256,
            )
            try:
                result = context.remediation.rollback_shield(finding.asset.hostname, descriptor)
            except RemediationError as exc:
                raise UpstreamUnavailableError(
                    f"the shield could not be removed from {finding.asset.hostname}: {exc}",
                    reason=exc.reason,
                    retryable=exc.retryable,
                ) from exc

            if result.success:
                action.status = ActionStatus.REJECTED
                action.notes = (action.notes or "") + " | rolled back"
                finding.state = FindingState.OPEN
                session.flush()
            _, risk = score_finding(session, finding)

            repo.write_audit(
                session,
                actor_type="agent",
                actor_id=context.actor_id,
                action="rollback_virtual_patch",
                outcome="success" if result.success else "failure",
                target_type="finding",
                target_id=finding_id,
                details=result.message,
            )

            return VirtualPatchResult(
                action_id=action.action_id,
                finding_id=finding_id,
                cve_id=finding.vulnerability.cve_id,
                hostname=finding.asset.hostname,
                shield_name=shield.name,
                upatch_ref=shield.upatch_ref,
                applied=False,
                dry_run=False,
                attestation=result.attestation.as_evidence() if result.attestation else None,
                finding_state=finding.state.value,
                new_risk_score=risk.risk_score,
                new_priority=risk.priority.value,
                message=result.message,
                warning="The host is exposed again at full risk until the vendor patch is "
                "installed.",
            )
