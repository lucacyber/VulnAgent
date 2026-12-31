"""Central configuration, read from environment variables with sane defaults.

Everything that differs between the laptop, the EC2 demo and CI lives here, so that no
module has to know where it is running.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = PROJECT_ROOT / "data"
LOG_DIR = Path(os.getenv("VULNAGENT_LOG_DIR", PROJECT_ROOT / "logs"))


def _as_float(value: str | None) -> float | None:
    if value is None or not value.strip():
        return None
    try:
        return float(value)
    except ValueError:
        return None


def _as_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class DatabaseSettings:
    url: str = field(
        default_factory=lambda: os.getenv(
            "VULNAGENT_DB_URL", f"sqlite:///{DATA_DIR / 'vulnagent.db'}"
        )
    )
    echo: bool = field(default_factory=lambda: _as_bool(os.getenv("VULNAGENT_DB_ECHO")))


@dataclass(frozen=True)
class TenableSettings:
    """Credentials for Tenable Vulnerability Management.

    The provider is selected by ``VULNAGENT_VULN_FEED``: ``tenable`` hits
    ``cloud.tenable.com``, ``fixture`` replays a recorded export from ``data/fixtures``.
    """

    provider: str = field(default_factory=lambda: os.getenv("VULNAGENT_VULN_FEED", "fixture"))
    base_url: str = field(
        default_factory=lambda: os.getenv("TENABLE_BASE_URL", "https://cloud.tenable.com")
    )
    access_key: str | None = field(default_factory=lambda: os.getenv("TENABLE_ACCESS_KEY"))
    secret_key: str | None = field(default_factory=lambda: os.getenv("TENABLE_SECRET_KEY"))
    fixture_path: Path = field(
        default_factory=lambda: Path(
            os.getenv("VULNAGENT_FIXTURE_PATH", DATA_DIR / "fixtures" / "tenable_export.json")
        )
    )
    export_poll_interval_s: float = 2.0
    export_timeout_s: float = 300.0


@dataclass(frozen=True)
class ShirudoSettings:
    """Connection details for the Shirudo-enabled target host.

    ``VULNAGENT_REMEDIATION`` selects ``shirudo`` (real CLI over SSH) or ``simulated``.
    """

    provider: str = field(default_factory=lambda: os.getenv("VULNAGENT_REMEDIATION", "simulated"))
    ssh_host: str | None = field(default_factory=lambda: os.getenv("SHIRUDO_SSH_HOST"))
    ssh_port: int = field(default_factory=lambda: int(os.getenv("SHIRUDO_SSH_PORT", "22")))
    ssh_user: str = field(default_factory=lambda: os.getenv("SHIRUDO_SSH_USER", "ubuntu"))
    ssh_key_path: str | None = field(default_factory=lambda: os.getenv("SHIRUDO_SSH_KEY_PATH"))
    binary: str = field(default_factory=lambda: os.getenv("SHIRUDO_BINARY", "shirudo"))
    #: Path to a `shirudo` on the operator side, used to verify the TPM evidence the
    #: target produces. A target that verifies its own quote proves nothing, so when
    #: this is unset the adapter reports the attestation as unverified.
    verifier_binary: str | None = field(
        default_factory=lambda: os.getenv("SHIRUDO_VERIFIER_BINARY")
    )
    sudo: bool = field(default_factory=lambda: _as_bool(os.getenv("SHIRUDO_SUDO"), True))
    command_timeout_s: int = field(default_factory=lambda: int(os.getenv("SHIRUDO_TIMEOUT", "120")))
    require_attestation: bool = field(
        default_factory=lambda: _as_bool(os.getenv("SHIRUDO_REQUIRE_ATTESTATION"), True)
    )


@dataclass(frozen=True)
class MCPServerSettings:
    host: str = field(default_factory=lambda: os.getenv("MCP_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(os.getenv("MCP_PORT", "8765")))
    transport: str = field(default_factory=lambda: os.getenv("MCP_TRANSPORT", "stdio"))
    bearer_token: str | None = field(default_factory=lambda: os.getenv("MCP_BEARER_TOKEN"))


@dataclass(frozen=True)
class HarnessSettings:
    provider: str = field(default_factory=lambda: os.getenv("LLM_PROVIDER", "ollama"))
    model: str = field(default_factory=lambda: os.getenv("LLM_MODEL", "qwen2.5:7b"))
    base_url: str | None = field(default_factory=lambda: os.getenv("LLM_BASE_URL"))
    api_key: str | None = field(default_factory=lambda: os.getenv("LLM_API_KEY"))
    temperature: float = field(default_factory=lambda: float(os.getenv("LLM_TEMPERATURE", "0.0")))
    max_iterations: int = field(default_factory=lambda: int(os.getenv("AGENT_MAX_ITERATIONS", "8")))
    max_total_tokens: int = field(
        default_factory=lambda: int(os.getenv("AGENT_MAX_TOKENS", "60000"))
    )
    max_tool_errors: int = field(default_factory=lambda: int(os.getenv("AGENT_MAX_TOOL_ERRORS", "3")))
    request_timeout_s: float = field(default_factory=lambda: float(os.getenv("LLM_TIMEOUT", "120")))
    #: Upper bound on the completion, sent as max_tokens. On a metered free tier this
    #: is not a nicety: the vendor reserves the whole allowance against the
    #: tokens-per-minute budget, so leaving it unset can make every request too large.
    max_tokens: int = field(default_factory=lambda: int(os.getenv("LLM_MAX_TOKENS", "2048")))
    #: USD per million tokens, prompt and completion. Overrides whatever the provider
    #: has built in. Vendor price lists change and the built-in values are indicative,
    #: so set these before quoting a cost figure anywhere it matters.
    price_prompt: float | None = field(
        default_factory=lambda: _as_float(os.getenv("LLM_PRICE_PROMPT"))
    )
    price_completion: float | None = field(
        default_factory=lambda: _as_float(os.getenv("LLM_PRICE_COMPLETION"))
    )
    auto_approve: bool = field(default_factory=lambda: _as_bool(os.getenv("AGENT_AUTO_APPROVE")))


@dataclass(frozen=True)
class Settings:
    database: DatabaseSettings = field(default_factory=DatabaseSettings)
    tenable: TenableSettings = field(default_factory=TenableSettings)
    shirudo: ShirudoSettings = field(default_factory=ShirudoSettings)
    mcp: MCPServerSettings = field(default_factory=MCPServerSettings)
    harness: HarnessSettings = field(default_factory=HarnessSettings)
    log_dir: Path = field(default_factory=lambda: LOG_DIR)


def get_settings() -> Settings:
    """Build a fresh :class:`Settings` from the current environment.

    Not cached on purpose: the test suite rewrites environment variables between
    scenarios and expects the change to be picked up.
    """
    return Settings()
