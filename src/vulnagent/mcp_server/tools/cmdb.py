"""CMDB tools: read-only access to the configuration management database."""

from __future__ import annotations

from typing import Annotated

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from pydantic import Field

from vulnagent.mcp_server.errors import AmbiguousAssetError, AssetNotFoundError
from vulnagent.mcp_server.schemas import (
    AssetDetail,
    AssetFindingLine,
    AssetSearchResult,
    AssetSummary,
)
from vulnagent.risk.engine import business_component
from vulnagent.sidb import repository as repo
from vulnagent.sidb.database import session_scope
from vulnagent.sidb.models import Asset, FindingState

READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True)


def _summary(session, asset: Asset) -> AssetSummary:
    value, detail = business_component(asset)
    return AssetSummary(
        asset_id=asset.asset_id,
        hostname=asset.hostname,
        ip_address=asset.ip_address,
        os=f"{asset.os_family} {asset.os_version}",
        environment=asset.environment.value,
        exposure=asset.exposure.value,
        business_value=int(value),
        business_label=str(detail.get("service_label", "n/d")),
        business_service=asset.service.name,
        owner_group=asset.owner.name,
        open_findings=repo.count_open_findings(session, asset.asset_id),
        shirudo_enabled=asset.shirudo_enabled,
    )


def register(server: MCPServer) -> None:
    @server.tool(
        name="cmdb_search_assets",
        title="Search the CMDB",
        description=(
            "Search configuration items in the CMDB by hostname fragment, IP address, "
            "environment, network exposure, minimum business value, owning team or "
            "business service. Returns a summary of each match including how many open "
            "findings it carries. Use this first when the user names an asset vaguely, or "
            "when you need the inventory of a group of systems."
        ),
        annotations=READ_ONLY,
    )
    def cmdb_search_assets(
        hostname_contains: Annotated[
            str | None, Field(default=None, description="Case-insensitive substring of the hostname.")
        ] = None,
        ip_address: Annotated[
            str | None, Field(default=None, description="Exact IPv4 address.")
        ] = None,
        environment: Annotated[
            str | None,
            Field(default=None, description="One of: production, staging, development."),
        ] = None,
        exposure: Annotated[
            str | None, Field(default=None, description="One of: internet, dmz, internal.")
        ] = None,
        min_business_value: Annotated[
            int | None,
            Field(
                default=None,
                ge=1,
                le=10,
                description="Keep assets whose business value is at or above this level "
                "(1-10). The value comes from the RPO, RTO and MTD of the service the "
                "asset supports.",
            ),
        ] = None,
        owner_group: Annotated[
            str | None, Field(default=None, description="Substring of the owning team name.")
        ] = None,
        business_service: Annotated[
            str | None, Field(default=None, description="Substring of the business service name.")
        ] = None,
        limit: Annotated[int, Field(default=20, ge=1, le=100)] = 20,
    ) -> AssetSearchResult:
        for value, allowed, label in (
            (environment, {"production", "staging", "development"}, "environment"),
            (exposure, {"internet", "dmz", "internal"}, "exposure"),
        ):
            if value is not None and value not in allowed:
                raise AssetNotFoundError(
                    f"'{value}' is not a valid {label}",
                    reason="invalid_arguments",
                    hint=f"{label} must be one of: {', '.join(sorted(allowed))}",
                )

        with session_scope() as session:
            assets = repo.search_assets(
                session,
                hostname_contains=hostname_contains,
                ip_address=ip_address,
                environment=environment,
                exposure=exposure,
                min_business_value=min_business_value,
                owner_group=owner_group,
                business_service=business_service,
                limit=limit + 1,
            )
            truncated = len(assets) > limit
            assets = assets[:limit]
            return AssetSearchResult(
                matches=[_summary(session, a) for a in assets],
                total_matches=len(assets),
                truncated=truncated,
            )

    @server.tool(
        name="cmdb_get_asset",
        title="Get one asset with its findings",
        description=(
            "Return the full CMDB record of a single asset together with its vulnerability "
            "findings, their priority and SLA. Accepts a numeric asset id, an exact hostname, "
            "an IP address or a hostname fragment that matches exactly one asset. If the "
            "fragment matches several assets the tool refuses and lists the candidates: ask "
            "the user which one they mean rather than guessing."
        ),
        annotations=READ_ONLY,
    )
    def cmdb_get_asset(
        asset_identifier: Annotated[
            str,
            Field(description="Asset id, hostname, IP address or unambiguous hostname fragment."),
        ],
        include_closed: Annotated[
            bool, Field(default=False, description="Include fixed and accepted findings.")
        ] = False,
    ) -> AssetDetail:
        with session_scope() as session:
            try:
                asset = repo.resolve_asset(session, asset_identifier)
            except repo.AmbiguousAsset as exc:
                raise AmbiguousAssetError(
                    f"'{asset_identifier}' matches {len(exc.candidates)} assets",
                    candidates=", ".join(exc.candidates[:8]),
                    hint="Ask the user which host they mean, then call this tool again with "
                    "the exact hostname.",
                ) from exc
            except repo.AssetNotFound as exc:
                raise AssetNotFoundError(
                    str(exc),
                    hint="Call cmdb_search_assets with a shorter hostname fragment to list "
                    "what exists.",
                ) from exc

            rows = repo.list_findings(session, asset_id=asset.asset_id, limit=200)
            lines: list[AssetFindingLine] = []
            by_priority: dict[str, int] = {}
            for finding, assessment in rows:
                if not include_closed and finding.state in {
                    FindingState.FIXED,
                    FindingState.ACCEPTED,
                    FindingState.FALSE_POSITIVE,
                }:
                    continue
                shields = repo.lookup_shields(
                    session, finding.vulnerability.cve_id, asset.os_family
                )
                lines.append(
                    AssetFindingLine(
                        finding_id=finding.finding_id,
                        cve_id=finding.vulnerability.cve_id,
                        title=finding.vulnerability.title,
                        state=finding.state.value,
                        priority=assessment.priority.value if assessment else None,
                        risk_score=assessment.risk_score if assessment else None,
                        sla_due_date=assessment.sla_due_date.isoformat() if assessment else None,
                        patch_available=finding.vulnerability.patch_available,
                        shield_available=bool(shields),
                    )
                )
                if assessment:
                    key = assessment.priority.value
                    by_priority[key] = by_priority.get(key, 0) + 1

            return AssetDetail(
                asset=_summary(session, asset),
                kernel_version=asset.kernel_version,
                maintenance_window=asset.maintenance_window,
                patch_group=asset.patch_group,
                service_rpo_hours=asset.service.rpo_hours,
                service_rto_hours=asset.service.rto_hours,
                service_mtd_hours=asset.service.mtd_hours,
                criticality_adjustment=asset.criticality_adjustment,
                owner_mailbox=asset.owner.mailbox,
                last_seen=asset.last_seen.isoformat() if asset.last_seen else None,
                findings=lines,
                findings_by_priority=dict(sorted(by_priority.items())),
            )
