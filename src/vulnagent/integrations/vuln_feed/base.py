"""Abstraction over the vulnerability feed.

Two implementations share this interface: :class:`~vulnagent.integrations.vuln_feed.
tenable.TenableVMProvider`, which calls the real Tenable Vulnerability Management API,
and :class:`~vulnagent.integrations.vuln_feed.fixture.FixtureProvider`, which replays a
recorded export. Nothing above this module knows which one is in use, which is what
makes the functional tests reproducible and keeps the demo usable after the Tenable
trial expires.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import date
from typing import Any


class VulnFeedError(RuntimeError):
    """Raised when the feed cannot be read. Carries a machine-readable reason."""

    def __init__(self, message: str, *, reason: str = "feed_error", retryable: bool = False):
        super().__init__(message)
        self.reason = reason
        self.retryable = retryable


@dataclass
class NormalisedFinding:
    """One vulnerability occurrence, normalised away from any vendor schema."""

    cve_id: str
    asset_hostname: str | None
    asset_ipv4: str | None
    asset_uuid: str | None
    plugin_id: int | None = None
    title: str = ""
    description: str | None = None
    affected_product: str | None = None
    cvss_v3_score: float | None = None
    cvss_v4_score: float | None = None
    epss_score: float | None = None
    vpr_v2_score: float | None = None
    vpr_v2_severity: str | None = None
    is_kev: bool = False
    patch_available: bool = False
    patch_reference: str | None = None
    published_date: date | None = None
    finding_uuid: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    def vulnerability_payload(self) -> dict[str, Any]:
        """Subset of fields that belong to the vulnerability definition, not the finding."""
        return {
            "cve_id": self.cve_id,
            "plugin_id": self.plugin_id,
            "title": self.title,
            "description": self.description,
            "affected_product": self.affected_product,
            "cvss_v3_score": self.cvss_v3_score,
            "cvss_v4_score": self.cvss_v4_score,
            "epss_score": self.epss_score,
            "vpr_v2_score": self.vpr_v2_score,
            "vpr_v2_severity": self.vpr_v2_severity,
            "is_kev": self.is_kev,
            "patch_available": self.patch_available,
            "patch_reference": self.patch_reference,
            "published_date": self.published_date,
        }


class VulnFeedProvider(ABC):
    """Port for anything that can hand us normalised findings."""

    name: str = "abstract"

    @abstractmethod
    def fetch_findings(
        self,
        *,
        since_days: int = 7,
        min_vpr: float | None = None,
        limit: int | None = None,
    ) -> list[NormalisedFinding]:
        """Return findings observed in the last ``since_days`` days."""

    @abstractmethod
    def health(self) -> dict[str, Any]:
        """Cheap readiness probe, surfaced by the MCP server for diagnostics."""


def build_vuln_feed(settings: Any | None = None) -> VulnFeedProvider:
    """Factory driven by configuration. Keeps the import of ``httpx`` lazy."""
    from vulnagent.config import get_settings

    cfg = (settings or get_settings()).tenable
    if cfg.provider == "tenable":
        from vulnagent.integrations.vuln_feed.tenable import TenableVMProvider

        return TenableVMProvider(cfg)
    if cfg.provider == "fixture":
        from vulnagent.integrations.vuln_feed.fixture import FixtureProvider

        return FixtureProvider(cfg)
    raise VulnFeedError(
        f"unknown vulnerability feed provider '{cfg.provider}'", reason="bad_configuration"
    )
