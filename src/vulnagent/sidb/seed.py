"""Populate the information system with the synthetic dataset.

Run with ``python -m vulnagent.sidb.seed --reset``. The seed writes the CMDB, the shield
catalogue and the baseline findings, then scores everything once so that the database a
demo starts from looks like a system that has been running for a while.
"""

from __future__ import annotations

import argparse
import json
from datetime import date, timedelta
from pathlib import Path

from sqlalchemy.orm import Session

from vulnagent.config import get_settings
from vulnagent.ingest import ingest_findings
from vulnagent.scoring import rescore_findings
from vulnagent.sidb import dataset
from vulnagent.sidb.database import create_schema, reset_business_data, session_scope
from vulnagent.sidb.models import (
    Asset,
    BusinessService,
    Environment,
    Exposure,
    OwnerGroup,
    ShieldCatalogEntry,
)


def _seed_cmdb(session: Session) -> None:
    services: dict[str, BusinessService] = {}
    for row in dataset.BUSINESS_SERVICES:
        service = BusinessService(**row)
        session.add(service)
        services[row["name"]] = service

    owners: dict[str, OwnerGroup] = {}
    for row in dataset.OWNER_GROUPS:
        owner = OwnerGroup(**row)
        session.add(owner)
        owners[row["name"]] = owner

    session.flush()

    last_seen = dataset.SCAN_REFERENCE - timedelta(hours=3)
    for row in dataset.ASSETS:
        payload = dict(row)
        service = services[payload.pop("service")]
        owner = owners[payload.pop("owner")]
        payload["environment"] = Environment(payload["environment"])
        payload["exposure"] = Exposure(payload["exposure"])
        session.add(
            Asset(
                **payload,
                service_id=service.service_id,
                owner_id=owner.owner_id,
                last_seen=last_seen,
                tenable_asset_uuid=_asset_uuid(row["hostname"]),
            )
        )
    session.flush()


def _asset_uuid(hostname: str) -> str:
    from uuid import NAMESPACE_URL, uuid5

    return str(uuid5(NAMESPACE_URL, f"asset|{hostname}"))


def _seed_shields(session: Session) -> None:
    for row in dataset.SHIELDS:
        session.add(ShieldCatalogEntry(**row))
    session.flush()


def _load_baseline(session: Session, fixture: Path) -> dict[str, int]:
    if not fixture.exists():
        raise FileNotFoundError(
            f"{fixture} not found. Run scripts/generate_fixtures.py first."
        )
    records = json.loads(fixture.read_text(encoding="utf-8"))
    from vulnagent.integrations.vuln_feed.tenable import normalise_tenable_record

    normalised = [f for record in records for f in normalise_tenable_record(record)]
    return ingest_findings(session, normalised, source="tenable_vm")


def seed(*, reset: bool = False, with_findings: bool = True) -> dict[str, int]:
    settings = get_settings()
    create_schema()
    if reset:
        reset_business_data()

    summary: dict[str, int] = {}
    with session_scope() as session:
        if session.query(Asset).count() > 0 and not reset:
            raise RuntimeError(
                "the database already contains assets; pass --reset to rebuild it"
            )
        _seed_cmdb(session)
        _seed_shields(session)
        summary["assets"] = len(dataset.ASSETS)
        summary["services"] = len(dataset.BUSINESS_SERVICES)
        summary["owner_groups"] = len(dataset.OWNER_GROUPS)
        summary["shields"] = len(dataset.SHIELDS)

        if with_findings:
            baseline = Path(settings.tenable.fixture_path).with_name(
                "tenable_export_baseline.json"
            )
            summary.update(_load_baseline(session, baseline))
            scored = rescore_findings(session, today=date.today())
            summary["scored"] = len(scored)

    return summary


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed the information system database.")
    parser.add_argument(
        "--reset",
        action="store_true",
        help="empty the business tables; the agent run history is kept",
    )
    parser.add_argument(
        "--recreate-schema",
        action="store_true",
        help="drop every table first; needed after a change to the data model, since the "
        "project has no migration tool",
    )
    parser.add_argument(
        "--no-findings", action="store_true", help="seed the CMDB only, without findings"
    )
    args = parser.parse_args()

    if args.recreate_schema:
        from vulnagent.sidb.database import drop_schema

        drop_schema()

    summary = seed(
        reset=args.reset or args.recreate_schema, with_findings=not args.no_findings
    )
    width = max(len(k) for k in summary)
    for key, value in summary.items():
        print(f"{key.ljust(width)} : {value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
