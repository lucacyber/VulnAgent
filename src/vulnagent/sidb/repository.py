"""Data-access layer.

The MCP tools never build SQL themselves: they go through these functions. That keeps
the tool modules thin enough to read in one screen and makes the query logic testable
without an MCP client.
"""

from __future__ import annotations

from datetime import date, datetime, timezone
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from vulnagent.sidb.models import (
    ActionStatus,
    ActionType,
    Asset,
    AuditLog,
    BusinessService,
    Environment,
    Exposure,
    Finding,
    FindingState,
    OwnerGroup,
    Priority,
    RemediationAction,
    RiskAssessment,
    ShieldCatalogEntry,
    Vulnerability,
)


class AssetNotFound(LookupError):
    """Raised when an asset identifier matches nothing in the CMDB."""


class AmbiguousAsset(LookupError):
    """Raised when an asset identifier matches more than one configuration item."""

    def __init__(self, identifier: str, candidates: list[str]) -> None:
        self.identifier = identifier
        self.candidates = candidates
        super().__init__(
            f"'{identifier}' matches {len(candidates)} assets: {', '.join(candidates[:10])}"
        )


# --------------------------------------------------------------------------------------
# Assets
# --------------------------------------------------------------------------------------


def resolve_asset(session: Session, identifier: str) -> Asset:
    """Resolve an asset by numeric id, exact hostname, IP address or unique prefix.

    Raising :class:`AmbiguousAsset` rather than silently picking the first match is a
    deliberate design choice: it is what turns a vague user request into a clarifying
    question instead of an action on the wrong server.
    """
    identifier = identifier.strip()
    if not identifier:
        raise AssetNotFound("empty asset identifier")

    if identifier.isdigit():
        asset = session.get(Asset, int(identifier))
        if asset is None:
            raise AssetNotFound(f"no asset with id {identifier}")
        return asset

    stmt = select(Asset).where(
        or_(Asset.hostname == identifier, Asset.ip_address == identifier)
    )
    exact = session.scalars(stmt).all()
    if len(exact) == 1:
        return exact[0]
    if len(exact) > 1:
        raise AmbiguousAsset(identifier, [a.hostname for a in exact])

    partial = session.scalars(
        select(Asset).where(Asset.hostname.ilike(f"%{identifier}%")).limit(25)
    ).all()
    if not partial:
        raise AssetNotFound(f"no asset matching '{identifier}'")
    if len(partial) > 1:
        raise AmbiguousAsset(identifier, [a.hostname for a in partial])
    return partial[0]


def search_assets(
    session: Session,
    *,
    hostname_contains: str | None = None,
    ip_address: str | None = None,
    environment: str | None = None,
    exposure: str | None = None,
    min_business_value: int | None = None,
    owner_group: str | None = None,
    business_service: str | None = None,
    limit: int = 20,
) -> list[Asset]:
    stmt = select(Asset).options(
        selectinload(Asset.owner), selectinload(Asset.service)
    )
    if hostname_contains:
        stmt = stmt.where(Asset.hostname.ilike(f"%{hostname_contains}%"))
    if ip_address:
        stmt = stmt.where(Asset.ip_address == ip_address)
    if environment:
        stmt = stmt.where(Asset.environment == Environment(environment))
    if exposure:
        stmt = stmt.where(Asset.exposure == Exposure(exposure))

    if owner_group:
        stmt = stmt.join(OwnerGroup).where(OwnerGroup.name.ilike(f"%{owner_group}%"))
    if business_service:
        stmt = stmt.join(BusinessService).where(BusinessService.name.ilike(f"%{business_service}%"))

    assets = list(session.scalars(stmt.order_by(Asset.hostname)).all())

    # The business value is derived from the service's BIA rather than stored on the
    # asset, so this filter and the ordering are applied in Python. The inventory of a
    # PMI is in the hundreds of rows: pushing it into SQL would buy nothing and would
    # duplicate the lookup table that lives in the risk engine.
    from vulnagent.risk.engine import business_component

    scored = [(asset, business_component(asset)[0]) for asset in assets]
    if min_business_value is not None:
        scored = [pair for pair in scored if pair[1] >= min_business_value]
    scored.sort(key=lambda pair: (-pair[1], pair[0].hostname))
    return [asset for asset, _ in scored[:limit]]


def count_open_findings(session: Session, asset_id: int) -> int:
    return (
        session.scalar(
            select(func.count())
            .select_from(Finding)
            .where(Finding.asset_id == asset_id, Finding.state == FindingState.OPEN)
        )
        or 0
    )


# --------------------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------------------


def latest_assessment(session: Session, finding_id: int) -> RiskAssessment | None:
    return session.scalars(
        select(RiskAssessment)
        .where(RiskAssessment.finding_id == finding_id)
        .order_by(RiskAssessment.computed_at.desc(), RiskAssessment.assessment_id.desc())
        .limit(1)
    ).first()


def list_findings(
    session: Session,
    *,
    asset_id: int | None = None,
    cve_id: str | None = None,
    priority: str | None = None,
    state: str | None = None,
    min_risk_score: float | None = None,
    only_internet_facing: bool = False,
    limit: int = 20,
) -> list[tuple[Finding, RiskAssessment | None]]:
    """Return findings with their most recent risk assessment attached."""
    stmt = (
        select(Finding)
        .options(
            selectinload(Finding.asset).selectinload(Asset.owner),
            selectinload(Finding.vulnerability),
        )
        .join(Vulnerability)
        .join(Asset)
    )
    if asset_id is not None:
        stmt = stmt.where(Finding.asset_id == asset_id)
    if cve_id:
        stmt = stmt.where(Vulnerability.cve_id == cve_id.upper())
    if state:
        stmt = stmt.where(Finding.state == FindingState(state))
    if only_internet_facing:
        stmt = stmt.where(Asset.exposure == Exposure.INTERNET)

    findings = list(session.scalars(stmt).all())

    rows: list[tuple[Finding, RiskAssessment | None]] = []
    for finding in findings:
        assessment = latest_assessment(session, finding.finding_id)
        if priority and (assessment is None or assessment.priority != Priority(priority)):
            continue
        if min_risk_score is not None and (
            assessment is None or assessment.risk_score < min_risk_score
        ):
            continue
        rows.append((finding, assessment))

    rows.sort(key=lambda r: (r[1].risk_score if r[1] else -1.0), reverse=True)
    return rows[:limit]


def get_finding(session: Session, finding_id: int) -> Finding | None:
    return session.get(Finding, finding_id)


def findings_for_scoring(
    session: Session, *, asset_id: int | None = None, finding_ids: list[int] | None = None
) -> list[Finding]:
    stmt = select(Finding).options(
        selectinload(Finding.asset).selectinload(Asset.service),
        selectinload(Finding.vulnerability),
    )
    if finding_ids:
        stmt = stmt.where(Finding.finding_id.in_(finding_ids))
    elif asset_id is not None:
        stmt = stmt.where(Finding.asset_id == asset_id)
    stmt = stmt.where(Finding.state.in_([FindingState.OPEN, FindingState.MITIGATED]))
    return list(session.scalars(stmt).all())


# --------------------------------------------------------------------------------------
# Vulnerabilities and shields
# --------------------------------------------------------------------------------------


def upsert_vulnerability(session: Session, payload: dict[str, Any]) -> tuple[Vulnerability, bool]:
    """Insert or update a vulnerability definition. Returns ``(row, created)``."""
    cve_id = payload["cve_id"].upper()
    vuln = session.scalars(select(Vulnerability).where(Vulnerability.cve_id == cve_id)).first()
    created = vuln is None
    if vuln is None:
        vuln = Vulnerability(cve_id=cve_id)
        session.add(vuln)

    for attr in (
        "plugin_id",
        "title",
        "description",
        "affected_product",
        "cvss_v3_score",
        "cvss_v4_score",
        "epss_score",
        "vpr_v2_score",
        "vpr_v2_severity",
        "is_kev",
        "patch_available",
        "patch_reference",
        "published_date",
    ):
        if attr in payload and payload[attr] is not None:
            setattr(vuln, attr, payload[attr])
    session.flush()
    return vuln, created


def upsert_finding(
    session: Session,
    *,
    asset: Asset,
    vuln: Vulnerability,
    tenable_finding_uuid: str | None = None,
    source: str = "tenable_vm",
) -> tuple[Finding, bool]:
    finding = session.scalars(
        select(Finding).where(Finding.asset_id == asset.asset_id, Finding.vuln_id == vuln.vuln_id)
    ).first()
    created = finding is None
    now = datetime.now(timezone.utc)
    if finding is None:
        finding = Finding(
            asset_id=asset.asset_id,
            vuln_id=vuln.vuln_id,
            first_seen=now,
            last_seen=now,
            source=source,
            tenable_finding_uuid=tenable_finding_uuid,
        )
        session.add(finding)
    else:
        finding.last_seen = now
        if tenable_finding_uuid:
            finding.tenable_finding_uuid = tenable_finding_uuid
    session.flush()
    return finding, created


def find_asset_by_tenable_uuid(session: Session, uuid: str) -> Asset | None:
    return session.scalars(select(Asset).where(Asset.tenable_asset_uuid == uuid)).first()


def find_asset_by_hostname_or_ip(session: Session, hostname: str | None, ip: str | None) -> Asset | None:
    clauses = []
    if hostname:
        clauses.append(Asset.hostname == hostname)
    if ip:
        clauses.append(Asset.ip_address == ip)
    if not clauses:
        return None
    return session.scalars(select(Asset).where(or_(*clauses))).first()


def lookup_shields(
    session: Session, cve_id: str, os_family: str | None = None
) -> list[ShieldCatalogEntry]:
    stmt = select(ShieldCatalogEntry).where(ShieldCatalogEntry.cve_id == cve_id.upper())
    if os_family:
        stmt = stmt.where(ShieldCatalogEntry.target_os_family.ilike(f"%{os_family}%"))
    return list(session.scalars(stmt.order_by(ShieldCatalogEntry.version.desc())).all())


# --------------------------------------------------------------------------------------
# Remediation
# --------------------------------------------------------------------------------------


def open_remediation_action(
    session: Session,
    *,
    finding: Finding,
    action_type: ActionType,
    requested_by: str,
    due_date: date | None = None,
    shield_id: int | None = None,
    notes: str | None = None,
    status: ActionStatus = ActionStatus.PROPOSED,
) -> RemediationAction:
    action = RemediationAction(
        finding_id=finding.finding_id,
        action_type=action_type,
        status=status,
        requested_by=requested_by,
        due_date=due_date,
        shield_id=shield_id,
        notes=notes,
    )
    session.add(action)
    session.flush()
    return action


def active_virtual_patch(session: Session, finding_id: int) -> RemediationAction | None:
    return session.scalars(
        select(RemediationAction)
        .where(
            RemediationAction.finding_id == finding_id,
            RemediationAction.action_type == ActionType.VIRTUAL_PATCH,
            RemediationAction.status == ActionStatus.COMPLETED,
        )
        .order_by(RemediationAction.action_id.desc())
        .limit(1)
    ).first()


# --------------------------------------------------------------------------------------
# Audit
# --------------------------------------------------------------------------------------


def write_audit(
    session: Session,
    *,
    actor_type: str,
    actor_id: str,
    action: str,
    outcome: str,
    target_type: str | None = None,
    target_id: str | int | None = None,
    run_id: str | None = None,
    details: str | None = None,
) -> AuditLog:
    entry = AuditLog(
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        outcome=outcome,
        target_type=target_type,
        target_id=str(target_id) if target_id is not None else None,
        run_id=run_id,
        details=details,
    )
    session.add(entry)
    session.flush()
    return entry
