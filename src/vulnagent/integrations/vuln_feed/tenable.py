"""Tenable Vulnerability Management provider.

Implements the three-step asynchronous export documented by Tenable:

1. ``POST /vulns/export`` with the filters, which returns an ``export_uuid``;
2. ``GET /vulns/export/{uuid}/status`` polled until the job reports ``FINISHED`` and
   lists the available chunks;
3. ``GET /vulns/export/{uuid}/chunks/{chunk_id}`` for each chunk.

Authentication uses the ``X-ApiKeys: accessKey=...;secretKey=...`` header. The keys are
read from the environment and never written to the log: :func:`_redact` scrubs them
from any error surfaced to the agent.

Reference: https://developer.tenable.com/reference/exports-vulnerabilities
"""

from __future__ import annotations

import logging
import time
from datetime import date, datetime, timedelta, timezone
from typing import Any

import httpx

from vulnagent.config import TenableSettings
from vulnagent.integrations.vuln_feed.base import (
    NormalisedFinding,
    VulnFeedError,
    VulnFeedProvider,
)

logger = logging.getLogger(__name__)

# Only the properties we actually use, to keep the export small and fast.
EXPORT_PROPERTIES = [
    "asset.hostname",
    "asset.ipv4",
    "asset.uuid",
    "plugin.id",
    "plugin.name",
    "plugin.description",
    "plugin.cve",
    "plugin.cvss3_base_score",
    "plugin.cvss4_base_score",
    "plugin.vpr",
    "plugin.vpr_v2",
    "plugin.epss",
    "plugin.has_patch",
    "plugin.solution",
    "plugin.publication_date",
    "state",
    "severity",
    "first_found",
    "last_found",
]


def _redact(text: str, settings: TenableSettings) -> str:
    for secret in (settings.access_key, settings.secret_key):
        if secret:
            text = text.replace(secret, "***redacted***")
    return text


class TenableVMProvider(VulnFeedProvider):
    name = "tenable_vm"

    def __init__(self, settings: TenableSettings, client: httpx.Client | None = None) -> None:
        self.settings = settings
        if not settings.access_key or not settings.secret_key:
            raise VulnFeedError(
                "TENABLE_ACCESS_KEY and TENABLE_SECRET_KEY must be set to use the tenable "
                "provider; set VULNAGENT_VULN_FEED=fixture to run offline.",
                reason="missing_credentials",
            )
        self._client = client or httpx.Client(
            base_url=settings.base_url,
            timeout=60.0,
            headers={
                "X-ApiKeys": f"accessKey={settings.access_key};secretKey={settings.secret_key}",
                "Accept": "application/json",
                "Content-Type": "application/json",
                "User-Agent": "vulnagent-mcp/1.0 (Project Work)",
            },
        )

    # -- public API ---------------------------------------------------------------

    def health(self) -> dict[str, Any]:
        try:
            response = self._client.get("/scans", timeout=15.0)
            return {
                "provider": self.name,
                "reachable": response.status_code < 500,
                "status_code": response.status_code,
                "base_url": self.settings.base_url,
            }
        except httpx.HTTPError as exc:
            return {
                "provider": self.name,
                "reachable": False,
                "error": _redact(str(exc), self.settings),
            }

    def fetch_findings(
        self,
        *,
        since_days: int = 7,
        min_vpr: float | None = None,
        limit: int | None = None,
    ) -> list[NormalisedFinding]:
        export_uuid = self._request_export(since_days=since_days, min_vpr=min_vpr)
        chunks = self._wait_for_chunks(export_uuid)

        findings: list[NormalisedFinding] = []
        for chunk_id in chunks:
            for raw in self._download_chunk(export_uuid, chunk_id):
                findings.extend(self._normalise(raw))
                if limit and len(findings) >= limit:
                    return findings[:limit]
        return findings

    # -- export workflow ----------------------------------------------------------

    def _request_export(self, *, since_days: int, min_vpr: float | None) -> str:
        since = int((datetime.now(timezone.utc) - timedelta(days=since_days)).timestamp())
        filters: dict[str, Any] = {"since": since, "state": ["OPEN", "REOPENED"]}
        if min_vpr is not None:
            filters["vpr_score"] = {"gte": min_vpr}

        body = {"num_assets": 500, "filters": filters, "properties": EXPORT_PROPERTIES}
        try:
            response = self._client.post("/vulns/export", json=body)
            response.raise_for_status()
        except httpx.HTTPStatusError as exc:
            raise VulnFeedError(
                f"Tenable rejected the export request: HTTP {exc.response.status_code}",
                reason="export_rejected",
                retryable=exc.response.status_code in (429, 502, 503, 504),
            ) from exc
        except httpx.HTTPError as exc:
            raise VulnFeedError(
                f"cannot reach Tenable: {_redact(str(exc), self.settings)}",
                reason="unreachable",
                retryable=True,
            ) from exc

        uuid = response.json().get("export_uuid")
        if not uuid:
            raise VulnFeedError("Tenable returned no export_uuid", reason="bad_response")
        logger.info("tenable export started: %s", uuid)
        return uuid

    def _wait_for_chunks(self, export_uuid: str) -> list[int]:
        deadline = time.monotonic() + self.settings.export_timeout_s
        while time.monotonic() < deadline:
            response = self._client.get(f"/vulns/export/{export_uuid}/status")
            response.raise_for_status()
            payload = response.json()
            status = payload.get("status")
            if status == "FINISHED":
                return list(payload.get("chunks_available", []))
            if status in {"CANCELLED", "ERROR"}:
                raise VulnFeedError(
                    f"Tenable export {export_uuid} ended with status {status}",
                    reason="export_failed",
                )
            time.sleep(self.settings.export_poll_interval_s)
        raise VulnFeedError(
            f"Tenable export {export_uuid} did not finish within "
            f"{self.settings.export_timeout_s:.0f}s",
            reason="export_timeout",
            retryable=True,
        )

    def _download_chunk(self, export_uuid: str, chunk_id: int) -> list[dict[str, Any]]:
        response = self._client.get(f"/vulns/export/{export_uuid}/chunks/{chunk_id}")
        response.raise_for_status()
        return list(response.json())

    def _normalise(self, raw: dict[str, Any]) -> list[NormalisedFinding]:
        return normalise_tenable_record(raw)

    def close(self) -> None:
        self._client.close()


# -- normalisation ------------------------------------------------------------------


def _parse_date(value: Any) -> date | None:
    if not value:
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value, tz=timezone.utc).date()
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).date()
    except ValueError:
        return None


def normalise_tenable_record(raw: dict[str, Any]) -> list[NormalisedFinding]:
    """Explode one Tenable export record into one finding per CVE it references.

    Module-level on purpose: the fixture provider calls exactly this function, so the
    parsing exercised offline is the parsing that runs against the live API.
    """
    plugin = raw.get("plugin", {}) or {}
    asset = raw.get("asset", {}) or {}
    cves = plugin.get("cve") or []
    if isinstance(cves, str):
        cves = [cves]
    if not cves:
        # Findings without a CVE receive no VPR and are out of scope for this process.
        return []

    vpr_v2 = plugin.get("vpr_v2") or {}
    vpr_legacy = plugin.get("vpr") or {}
    epss = plugin.get("epss") or {}

    out: list[NormalisedFinding] = []
    for cve in cves:
        out.append(
            NormalisedFinding(
                cve_id=str(cve).upper(),
                asset_hostname=asset.get("hostname"),
                asset_ipv4=asset.get("ipv4"),
                asset_uuid=asset.get("uuid"),
                plugin_id=plugin.get("id"),
                title=plugin.get("name", ""),
                description=plugin.get("description"),
                affected_product=plugin.get("family"),
                cvss_v3_score=plugin.get("cvss3_base_score"),
                cvss_v4_score=plugin.get("cvss4_base_score"),
                epss_score=epss.get("score") if isinstance(epss, dict) else epss,
                vpr_v2_score=vpr_v2.get("vpr_score") or vpr_legacy.get("score"),
                vpr_v2_severity=vpr_v2.get("vpr_severity"),
                is_kev=bool(plugin.get("cisa_kev") or plugin.get("in_the_news")),
                patch_available=bool(plugin.get("has_patch")),
                patch_reference=plugin.get("solution"),
                published_date=_parse_date(plugin.get("publication_date")),
                finding_uuid=raw.get("finding_id") or raw.get("uuid"),
                raw=raw,
            )
        )
    return out
