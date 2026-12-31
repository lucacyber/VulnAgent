"""Shared services available to every tool.

One place builds the feed and remediation providers, so a tool module never decides
whether it is talking to Tenable or to a fixture, and the test suite can swap either
one without touching the tools.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from functools import cached_property

from vulnagent.config import Settings, get_settings
from vulnagent.integrations.remediation.base import RemediationProvider, build_remediation_provider
from vulnagent.integrations.vuln_feed.base import VulnFeedProvider, build_vuln_feed


@dataclass
class ServerContext:
    settings: Settings = field(default_factory=get_settings)
    _feed: VulnFeedProvider | None = None
    _remediation: RemediationProvider | None = None

    @property
    def feed(self) -> VulnFeedProvider:
        if self._feed is None:
            self._feed = build_vuln_feed(self.settings)
        return self._feed

    @property
    def remediation(self) -> RemediationProvider:
        if self._remediation is None:
            self._remediation = build_remediation_provider(self.settings)
        return self._remediation

    @cached_property
    def actor_id(self) -> str:
        return "mcp-server"

    def health(self) -> dict[str, object]:
        return {
            "vuln_feed": self.feed.health(),
            "remediation": self.remediation.health(),
            "database": self.settings.database.url.split("://", 1)[0],
        }


_context: ServerContext | None = None


def get_context() -> ServerContext:
    global _context
    if _context is None:
        _context = ServerContext()
    return _context


def set_context(context: ServerContext | None) -> None:
    """Replace the process-wide context. Used by the test suite."""
    global _context
    _context = context
