"""Fixture provider: replays a recorded Tenable export from disk.

The fixture file uses the *same* record shape as a real
``GET /vulns/export/{uuid}/chunks/{id}`` response and is parsed by the very same
function, :func:`normalise_tenable_record`. Switching provider therefore changes where
the bytes come from and nothing else, which is what keeps the functional tests
reproducible and the demo alive after the Tenable trial expires.

A fault-injection hook (``VULNAGENT_FIXTURE_FAULT``) makes the feed fail on demand: that
is how the "tool error" scenario required by the brief is produced deterministically.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from vulnagent.config import TenableSettings
from vulnagent.integrations.vuln_feed.base import (
    NormalisedFinding,
    VulnFeedError,
    VulnFeedProvider,
)
from vulnagent.integrations.vuln_feed.tenable import normalise_tenable_record

FAULTS = {
    "unreachable": (
        "connection to the vulnerability feed timed out after 30s",
        "unreachable",
        True,
    ),
    "auth": ("the feed rejected the credentials (HTTP 401)", "missing_credentials", False),
    "rate_limit": ("the feed is rate limiting the export (HTTP 429)", "rate_limited", True),
}


class FixtureProvider(VulnFeedProvider):
    name = "fixture"

    def __init__(self, settings: TenableSettings) -> None:
        self.settings = settings
        self.path: Path = Path(settings.fixture_path)

    def health(self) -> dict[str, Any]:
        return {
            "provider": self.name,
            "reachable": self.path.exists(),
            "fixture_path": str(self.path),
        }

    def fetch_findings(
        self,
        *,
        since_days: int = 7,
        min_vpr: float | None = None,
        limit: int | None = None,
    ) -> list[NormalisedFinding]:
        fault = os.getenv("VULNAGENT_FIXTURE_FAULT")
        if fault in FAULTS:
            message, reason, retryable = FAULTS[fault]
            raise VulnFeedError(message, reason=reason, retryable=retryable)

        if not self.path.exists():
            raise VulnFeedError(f"fixture file not found: {self.path}", reason="fixture_missing")

        try:
            records: list[dict[str, Any]] = json.loads(self.path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise VulnFeedError(
                f"fixture file is not valid JSON: {exc}", reason="fixture_corrupt"
            ) from exc

        findings: list[NormalisedFinding] = []
        for raw in records:
            for finding in normalise_tenable_record(raw):
                if min_vpr is not None and (finding.vpr_v2_score or 0.0) < min_vpr:
                    continue
                findings.append(finding)
                if limit and len(findings) >= limit:
                    return findings
        return findings
