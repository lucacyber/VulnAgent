"""Ingestion service: normalised findings in, information-system rows out.

Kept outside the MCP layer on purpose. The seed script and the ``vuln_sync_from_tenable``
tool both call :func:`ingest_findings`, so the state a demo starts from and the state a
sync produces are built by the same code.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable

from sqlalchemy.orm import Session

from vulnagent.integrations.vuln_feed.base import NormalisedFinding
from vulnagent.sidb import repository as repo

logger = logging.getLogger(__name__)


def ingest_findings(
    session: Session,
    findings: Iterable[NormalisedFinding],
    *,
    source: str = "tenable_vm",
) -> dict[str, int]:
    """Upsert vulnerabilities and findings. Returns counters for the caller to report.

    Findings whose asset is unknown to the CMDB are counted as ``unmatched_assets`` and
    skipped rather than silently creating a configuration item: an asset that the
    scanner sees and the CMDB does not is a governance problem for a human, not
    something an agent should paper over.
    """
    counters = {
        "findings_processed": 0,
        "vulnerabilities_created": 0,
        "vulnerabilities_updated": 0,
        "findings_created": 0,
        "findings_updated": 0,
        "unmatched_assets": 0,
    }
    unmatched: set[str] = set()

    for finding in findings:
        counters["findings_processed"] += 1

        asset = None
        if finding.asset_uuid:
            asset = repo.find_asset_by_tenable_uuid(session, finding.asset_uuid)
        if asset is None:
            asset = repo.find_asset_by_hostname_or_ip(
                session, finding.asset_hostname, finding.asset_ipv4
            )
        if asset is None:
            counters["unmatched_assets"] += 1
            unmatched.add(finding.asset_hostname or finding.asset_ipv4 or "unknown")
            continue

        vuln, created = repo.upsert_vulnerability(session, finding.vulnerability_payload())
        counters["vulnerabilities_created" if created else "vulnerabilities_updated"] += 1

        _, finding_created = repo.upsert_finding(
            session,
            asset=asset,
            vuln=vuln,
            tenable_finding_uuid=finding.finding_uuid,
            source=source,
        )
        counters["findings_created" if finding_created else "findings_updated"] += 1

    if unmatched:
        logger.warning(
            "%d findings reference assets that are not in the CMDB: %s",
            counters["unmatched_assets"],
            ", ".join(sorted(unmatched)[:10]),
        )
        counters["unmatched_hostnames"] = len(unmatched)

    return counters
