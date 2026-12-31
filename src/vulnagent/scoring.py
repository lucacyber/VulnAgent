"""Scoring service: runs the risk engine over findings and persists the result."""

from __future__ import annotations

from datetime import date

from sqlalchemy.orm import Session

from vulnagent.risk.engine import RiskResult, assess
from vulnagent.sidb import repository as repo
from vulnagent.sidb.models import Finding, RiskAssessment


def score_finding(
    session: Session, finding: Finding, *, today: date | None = None
) -> tuple[RiskAssessment, RiskResult]:
    """Score one finding and store the assessment, including its component breakdown."""
    has_shield = repo.active_virtual_patch(session, finding.finding_id) is not None
    result = assess(finding, has_active_virtual_patch=has_shield, today=today)

    assessment = RiskAssessment(
        finding_id=finding.finding_id,
        risk_score=result.risk_score,
        max_score=result.max_score,
        priority=result.priority,
        sla_due_date=result.sla_due_date,
        threat_component=result.threat_component,
        exposure_component=result.exposure_component,
        business_component=result.business_component,
        mitigation_modifier=result.mitigation_modifier,
        threat_gate=result.threat_gate,
        rationale=result.rationale,
        engine_version=result.engine_version,
    )
    session.add(assessment)
    session.flush()
    return assessment, result


def rescore_findings(
    session: Session,
    *,
    asset_id: int | None = None,
    finding_ids: list[int] | None = None,
    today: date | None = None,
) -> list[tuple[Finding, RiskAssessment]]:
    """Score every open or mitigated finding in scope. Returns them sorted by risk."""
    findings = repo.findings_for_scoring(session, asset_id=asset_id, finding_ids=finding_ids)
    scored: list[tuple[Finding, RiskAssessment]] = []
    for finding in findings:
        assessment, _ = score_finding(session, finding, today=today)
        scored.append((finding, assessment))
    scored.sort(key=lambda pair: pair[1].risk_score, reverse=True)
    return scored
