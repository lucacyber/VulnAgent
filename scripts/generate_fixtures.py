#!/usr/bin/env python3
"""Generate the Tenable export fixtures from the synthetic dataset.

Two files are produced under ``data/fixtures``:

``tenable_export_baseline.json``
    The findings the information system already knows about. Loaded by ``seed`` so that
    the demo starts from a populated, believable state.

``tenable_export.json``
    The full current export: baseline plus the findings from the most recent scan. A
    ``vuln_sync_from_tenable`` run against this file therefore discovers a real delta,
    which is what makes the first test scenario meaningful.

Both files use the record shape of
``GET /vulns/export/{export_uuid}/chunks/{chunk_id}`` so that the same normalisation
code path is exercised offline and against the live API.
"""

from __future__ import annotations

import json
import sys
from datetime import timedelta
from pathlib import Path
from uuid import NAMESPACE_URL, uuid5

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vulnagent.sidb import dataset

OUT_DIR = ROOT / "data" / "fixtures"
NOW = dataset.SCAN_REFERENCE


def _uuid(*parts: str) -> str:
    return str(uuid5(NAMESPACE_URL, "|".join(parts)))


def _record(host: str, cve: str, *, is_new: bool) -> dict:
    asset = dataset.asset_by_hostname(host)
    vuln = dataset.vulnerability_by_cve(cve)

    first_found = NOW - timedelta(days=2 if is_new else 45)
    last_found = NOW - timedelta(hours=3)

    severity = {
        "Critical": "critical",
        "High": "high",
        "Medium": "medium",
        "Low": "low",
    }.get(vuln.get("vpr_v2_severity") or "", "medium")

    return {
        "asset": {
            "uuid": _uuid("asset", host),
            "hostname": host,
            "ipv4": asset["ip_address"],
            "operating_system": [f"{asset['os_family']} {asset['os_version']}"],
        },
        "plugin": {
            "id": vuln["plugin_id"],
            "name": vuln["title"],
            "description": vuln["description"],
            "family": vuln["affected_product"],
            "cve": [vuln["cve_id"]],
            "cvss3_base_score": vuln["cvss_v3_score"],
            "cvss4_base_score": vuln["cvss_v4_score"],
            "vpr_v2": {
                "vpr_score": vuln["vpr_v2_score"],
                "vpr_severity": vuln["vpr_v2_severity"],
            },
            "epss": {"score": vuln["epss_score"]},
            "cisa_kev": vuln["is_kev"],
            "has_patch": vuln["patch_available"],
            "solution": vuln["patch_reference"],
            "publication_date": vuln["published_date"].isoformat(),
        },
        "severity": severity,
        "state": "OPEN",
        "first_found": first_found.isoformat(),
        "last_found": last_found.isoformat(),
        "finding_id": _uuid("finding", host, cve),
    }


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    baseline = [
        _record(f["host"], f["cve"], is_new=False)
        for f in dataset.FINDINGS
        if not f["new"]
    ]
    full = baseline + [
        _record(f["host"], f["cve"], is_new=True) for f in dataset.FINDINGS if f["new"]
    ]

    (OUT_DIR / "tenable_export_baseline.json").write_text(
        json.dumps(baseline, indent=2) + "\n", encoding="utf-8"
    )
    (OUT_DIR / "tenable_export.json").write_text(
        json.dumps(full, indent=2) + "\n", encoding="utf-8"
    )

    print(f"baseline records : {len(baseline)}")
    print(f"full export      : {len(full)} ({len(full) - len(baseline)} new)")
    print(f"written to       : {OUT_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
