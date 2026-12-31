"""Vulnerability tools: ingestion from the scanner, querying and risk prioritisation.

``vuln_sync_from_tenable`` and ``risk_prioritize`` write to the information-system
database. They do not touch any production host, so they are marked
``destructive_hint=False``: the harness lets them run without a confirmation prompt,
which keeps the human-in-the-loop gate meaningful for the operations that really change
a server.
"""

from __future__ import annotations

from datetime import date
from typing import Annotated

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from pydantic import Field

from vulnagent.ingest import ingest_findings
from vulnagent.integrations.vuln_feed.base import VulnFeedError
from vulnagent.mcp_server.context import get_context
from vulnagent.mcp_server.errors import (
    AmbiguousAssetError,
    AssetNotFoundError,
    ToolError,
    UpstreamUnavailableError,
)
from vulnagent.mcp_server.schemas import (
    FindingLine,
    FindingListResult,
    PrioritisedFinding,
    PrioritiseResult,
    SyncResult,
)
from vulnagent.scoring import rescore_findings
from vulnagent.sidb import repository as repo
from vulnagent.sidb.database import session_scope
from vulnagent.sidb.models import Vulnerability

READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True)
WRITE_DB = ToolAnnotations(read_only_hint=False, destructive_hint=False, idempotent_hint=False)


def _resolve(session, identifier: str):
    try:
        return repo.resolve_asset(session, identifier)
    except repo.AmbiguousAsset as exc:
        raise AmbiguousAssetError(
            f"'{identifier}' matches {len(exc.candidates)} assets",
            candidates=", ".join(exc.candidates[:8]),
            hint="Ask the user which host they mean, then retry with the exact hostname.",
        ) from exc
    except repo.AssetNotFound as exc:
        raise AssetNotFoundError(
            str(exc), hint="Call cmdb_search_assets to list what exists."
        ) from exc


def register(server: MCPServer) -> None:
    @server.tool(
        name="vuln_sync_from_tenable",
        title="Import new findings from the vulnerability scanner",
        description=(
            "Pull the latest vulnerability findings from Tenable Vulnerability Management "
            "and merge them into the information system. Writes to the local database only; "
            "it never touches a production host. Returns how many findings were created or "
            "updated and the list of CVEs seen for the first time. Run this before "
            "answering questions about 'new' or 'latest' vulnerabilities."
        ),
        annotations=WRITE_DB,
    )
    def vuln_sync_from_tenable(
        since_days: Annotated[
            int, Field(default=7, ge=1, le=90, description="Look back this many days.")
        ] = 7,
        min_vpr: Annotated[
            float | None,
            Field(default=None, ge=0.0, le=10.0, description="Keep findings at or above this VPR."),
        ] = None,
        dry_run: Annotated[
            bool,
            Field(default=False, description="Fetch and report without writing to the database."),
        ] = False,
    ) -> SyncResult:
        context = get_context()
        try:
            findings = context.feed.fetch_findings(since_days=since_days, min_vpr=min_vpr)
        except VulnFeedError as exc:
            raise UpstreamUnavailableError(
                f"the vulnerability feed failed: {exc}",
                reason=exc.reason,
                retryable=exc.retryable,
                hint=(
                    "Retry once; if it fails again, tell the user the scanner is unreachable "
                    "and answer from the data already in the information system."
                    if exc.retryable
                    else "Do not retry. Report the failure to the user and continue with the "
                    "data already in the information system."
                ),
            ) from exc

        with session_scope() as session:
            known = {cve for (cve,) in session.query(Vulnerability.cve_id).all()}
            incoming = {f.cve_id for f in findings}
            new_cves = sorted(incoming - known)

            if dry_run:
                return SyncResult(
                    provider=context.feed.name,
                    dry_run=True,
                    findings_processed=len(findings),
                    vulnerabilities_created=0,
                    vulnerabilities_updated=0,
                    findings_created=0,
                    findings_updated=0,
                    unmatched_assets=0,
                    new_cves=new_cves,
                    message=f"dry run: {len(findings)} findings available, "
                    f"{len(new_cves)} CVEs not yet in the register; nothing written.",
                )

            counters = ingest_findings(session, findings, source=context.feed.name)
            repo.write_audit(
                session,
                actor_type="agent",
                actor_id=context.actor_id,
                action="vuln_sync_from_tenable",
                outcome="success",
                target_type="feed",
                target_id=context.feed.name,
                details=str(counters),
            )

            return SyncResult(
                provider=context.feed.name,
                dry_run=False,
                findings_processed=counters["findings_processed"],
                vulnerabilities_created=counters["vulnerabilities_created"],
                vulnerabilities_updated=counters["vulnerabilities_updated"],
                findings_created=counters["findings_created"],
                findings_updated=counters["findings_updated"],
                unmatched_assets=counters["unmatched_assets"],
                new_cves=new_cves,
                message=(
                    f"{counters['findings_created']} new findings and "
                    f"{counters['vulnerabilities_created']} new CVEs imported from "
                    f"{context.feed.name}. Call risk_prioritize next to score them."
                ),
            )

    @server.tool(
        name="vuln_list_findings",
        title="List vulnerability findings",
        description=(
            "List findings from the information system, filtered by asset, CVE, priority "
            "(P1-P4), state or minimum risk score, sorted by risk score descending. Use it "
            "to answer 'what should we fix first' and to find the finding_id that the "
            "remediation tools need."
        ),
        annotations=READ_ONLY,
    )
    def vuln_list_findings(
        asset_identifier: Annotated[
            str | None, Field(default=None, description="Restrict to one asset.")
        ] = None,
        cve_id: Annotated[
            str | None, Field(default=None, description="Restrict to one CVE, e.g. CVE-2026-90001.")
        ] = None,
        priority: Annotated[
            str | None, Field(default=None, description="One of: P1, P2, P3, P4.")
        ] = None,
        state: Annotated[
            str | None,
            Field(
                default=None,
                description="One of: open, mitigated, fixed, accepted, false_positive.",
            ),
        ] = None,
        min_risk_score: Annotated[
            float | None, Field(default=None, ge=0.0, le=100.0)
        ] = None,
        only_internet_facing: Annotated[bool, Field(default=False)] = False,
        limit: Annotated[int, Field(default=20, ge=1, le=100)] = 20,
    ) -> FindingListResult:
        if priority and priority.upper() not in {"P1", "P2", "P3", "P4"}:
            raise ToolError(
                f"'{priority}' is not a valid priority",
                reason="invalid_arguments",
                hint="priority must be one of P1, P2, P3, P4.",
            )
        valid_states = {"open", "mitigated", "fixed", "accepted", "false_positive"}
        if state and state.lower() not in valid_states:
            raise ToolError(
                f"'{state}' is not a valid finding state",
                reason="invalid_arguments",
                hint=f"state must be one of: {', '.join(sorted(valid_states))}.",
            )

        with session_scope() as session:
            asset_id = None
            if asset_identifier:
                asset_id = _resolve(session, asset_identifier).asset_id

            rows = repo.list_findings(
                session,
                asset_id=asset_id,
                cve_id=cve_id,
                priority=priority.upper() if priority else None,
                state=state.lower() if state else None,
                min_risk_score=min_risk_score,
                only_internet_facing=only_internet_facing,
                limit=limit,
            )

            filters = {
                k: str(v)
                for k, v in {
                    "asset": asset_identifier,
                    "cve_id": cve_id,
                    "priority": priority,
                    "state": state,
                    "min_risk_score": min_risk_score,
                    "only_internet_facing": only_internet_facing or None,
                }.items()
                if v
            }

            return FindingListResult(
                findings=[
                    FindingLine(
                        finding_id=f.finding_id,
                        cve_id=f.vulnerability.cve_id,
                        title=f.vulnerability.title,
                        hostname=f.asset.hostname,
                        environment=f.asset.environment.value,
                        exposure=f.asset.exposure.value,
                        owner_group=f.asset.owner.name,
                        state=f.state.value,
                        priority=a.priority.value if a else None,
                        risk_score=a.risk_score if a else None,
                        sla_due_date=a.sla_due_date.isoformat() if a else None,
                        vpr_v2=f.vulnerability.vpr_v2_score,
                        epss=f.vulnerability.epss_score,
                        is_kev=f.vulnerability.is_kev,
                        patch_available=f.vulnerability.patch_available,
                    )
                    for f, a in rows
                ],
                total=len(rows),
                filters_applied=filters,
            )

    @server.tool(
        name="risk_prioritize",
        title="Compute risk-based priorities",
        description=(
            "Run the deterministic risk engine over the findings in scope and store the "
            "result. The score combines threat (Tenable VPR v2, EPSS, CISA KEV), network "
            "exposure and business criticality from the CMDB, and yields a priority P1-P4 "
            "with a remediation SLA. The engine is deterministic: you must report the "
            "scores it returns and must never estimate a priority yourself. Call it after "
            "a sync, or when the user asks for the ranking of what to fix."
        ),
        annotations=WRITE_DB,
    )
    def risk_prioritize(
        asset_identifier: Annotated[
            str | None, Field(default=None, description="Score only this asset's findings.")
        ] = None,
        finding_ids: Annotated[
            list[int] | None, Field(default=None, description="Score only these findings.")
        ] = None,
        top_n: Annotated[
            int, Field(default=10, ge=1, le=50, description="How many findings to return.")
        ] = 10,
    ) -> PrioritiseResult:
        from vulnagent.risk.engine import ENGINE_VERSION

        with session_scope() as session:
            asset_id = None
            if asset_identifier:
                asset_id = _resolve(session, asset_identifier).asset_id

            scored = rescore_findings(
                session, asset_id=asset_id, finding_ids=finding_ids, today=date.today()
            )
            if not scored:
                raise ToolError(
                    "no open findings matched the requested scope",
                    reason="empty_scope",
                    hint="Run vuln_sync_from_tenable first, or widen the scope by omitting "
                    "asset_identifier and finding_ids.",
                )

            by_priority: dict[str, int] = {}
            for _, assessment in scored:
                key = assessment.priority.value
                by_priority[key] = by_priority.get(key, 0) + 1

            repo.write_audit(
                session,
                actor_type="agent",
                actor_id=get_context().actor_id,
                action="risk_prioritize",
                outcome="success",
                target_type="scope",
                target_id=asset_identifier or "all",
                details=f"scored={len(scored)} {by_priority}",
            )

            return PrioritiseResult(
                engine_version=ENGINE_VERSION,
                scored=len(scored),
                by_priority={k: by_priority.get(k, 0) for k in ("P1", "P2", "P3", "P4")},
                top_findings=[
                    PrioritisedFinding(
                        finding_id=f.finding_id,
                        cve_id=f.vulnerability.cve_id,
                        hostname=f.asset.hostname,
                        priority=a.priority.value,
                        risk_score=a.risk_score,
                        sla_due_date=a.sla_due_date.isoformat(),
                        threat_component=a.threat_component,
                        exposure_component=a.exposure_component,
                        business_component=a.business_component,
                        patch_available=f.vulnerability.patch_available,
                        shield_available=bool(
                            repo.lookup_shields(
                                session, f.vulnerability.cve_id, f.asset.os_family
                            )
                        ),
                        rationale=a.rationale,
                    )
                    for f, a in scored[:top_n]
                ],
                message=f"scored {len(scored)} findings with engine {ENGINE_VERSION}: "
                + ", ".join(f"{k}={by_priority.get(k, 0)}" for k in ("P1", "P2", "P3", "P4")),
            )
