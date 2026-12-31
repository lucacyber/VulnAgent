"""Relational model of the company information system (Sintesi Digitale S.r.l.).

The schema covers three concerns that the Project Work keeps deliberately separate:

1. the CMDB proper (``BusinessService``, ``OwnerGroup``, ``Asset``);
2. the vulnerability register fed by the scanner (``Vulnerability``, ``Finding``,
   ``RiskAssessment``, ``RemediationAction``, ``ShieldCatalogEntry``);
3. the observability of the agent itself (``AgentRun``, ``AgentStep``, ``AuditLog``).

All data is synthetic. No real personal data and no confidential company data is used,
as required by the Project Work brief.
"""

from __future__ import annotations

import enum
from datetime import date, datetime, timezone

from sqlalchemy import (
    Boolean,
    Date,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> datetime:
    """Timezone-aware UTC timestamp (``datetime.utcnow`` is deprecated in 3.12+)."""
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


# --------------------------------------------------------------------------------------
# Enumerations
# --------------------------------------------------------------------------------------


class Environment(str, enum.Enum):
    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"


class Exposure(str, enum.Enum):
    INTERNET = "internet"
    DMZ = "dmz"
    INTERNAL = "internal"


class FindingState(str, enum.Enum):
    OPEN = "open"
    MITIGATED = "mitigated"  # a virtual patch (shield) is active, the CVE is still present
    FIXED = "fixed"  # the vendor patch has been applied
    ACCEPTED = "accepted"  # formally accepted risk, with an expiry date
    FALSE_POSITIVE = "false_positive"


class Priority(str, enum.Enum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class ActionType(str, enum.Enum):
    PATCH = "patch"
    VIRTUAL_PATCH = "virtual_patch"
    RISK_ACCEPTANCE = "risk_acceptance"
    ROLLBACK = "rollback"


class ActionStatus(str, enum.Enum):
    PROPOSED = "proposed"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXECUTING = "executing"
    COMPLETED = "completed"
    FAILED = "failed"


class StepType(str, enum.Enum):
    LLM_REQUEST = "llm_request"
    LLM_RESPONSE = "llm_response"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    CONFIRMATION = "confirmation"
    ERROR = "error"
    STOP = "stop"


# --------------------------------------------------------------------------------------
# CMDB
# --------------------------------------------------------------------------------------


class BusinessService(Base):
    """A business service supported by one or more assets."""

    __tablename__ = "business_service"

    service_id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    #: Business impact analysis of the service. The risk engine derives the 1-10
    #: business value of every asset of this service from these three objectives.
    rpo_hours: Mapped[float] = mapped_column(Float)  # tolerated data loss
    rto_hours: Mapped[float] = mapped_column(Float)  # planned recovery time
    mtd_hours: Mapped[float] = mapped_column(Float)  # maximum tolerable downtime
    description: Mapped[str | None] = mapped_column(Text, default=None)

    assets: Mapped[list["Asset"]] = relationship(back_populates="service")


class OwnerGroup(Base):
    """Team accountable for an asset. Deliberately a *group*, never a natural person."""

    __tablename__ = "owner_group"

    owner_id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True)
    mailbox: Mapped[str] = mapped_column(String(160))  # functional mailbox, synthetic
    escalation_group: Mapped[str | None] = mapped_column(String(120), default=None)

    assets: Mapped[list["Asset"]] = relationship(back_populates="owner")


class Asset(Base):
    """A configuration item: server, appliance or container host."""

    __tablename__ = "asset"

    asset_id: Mapped[int] = mapped_column(primary_key=True)
    hostname: Mapped[str] = mapped_column(String(120), unique=True, index=True)
    ip_address: Mapped[str] = mapped_column(String(45), index=True)
    os_family: Mapped[str] = mapped_column(String(60))
    os_version: Mapped[str] = mapped_column(String(60))
    kernel_version: Mapped[str | None] = mapped_column(String(60), default=None)
    environment: Mapped[Environment] = mapped_column(Enum(Environment))
    exposure: Mapped[Exposure] = mapped_column(Enum(Exposure))
    #: How far this asset sits from the value of its service, to account for redundancy
    #: (one node of a cluster: -1) or for being a single point of failure (+1).
    #: Range -2 .. +2; 0 means the asset inherits the service value unchanged.
    criticality_adjustment: Mapped[int] = mapped_column(Integer, default=0)
    maintenance_window: Mapped[str | None] = mapped_column(String(120), default=None)
    patch_group: Mapped[str | None] = mapped_column(String(60), default=None)
    tenable_asset_uuid: Mapped[str | None] = mapped_column(String(64), default=None, index=True)
    shirudo_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)

    service_id: Mapped[int] = mapped_column(ForeignKey("business_service.service_id"))
    owner_id: Mapped[int] = mapped_column(ForeignKey("owner_group.owner_id"))

    service: Mapped[BusinessService] = relationship(back_populates="assets")
    owner: Mapped[OwnerGroup] = relationship(back_populates="assets")
    findings: Mapped[list["Finding"]] = relationship(back_populates="asset")


# --------------------------------------------------------------------------------------
# Vulnerability register
# --------------------------------------------------------------------------------------


class Vulnerability(Base):
    """A vulnerability definition, normalised from the scanner feed."""

    __tablename__ = "vulnerability"

    vuln_id: Mapped[int] = mapped_column(primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), unique=True, index=True)
    plugin_id: Mapped[int | None] = mapped_column(Integer, default=None)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text, default=None)
    affected_product: Mapped[str | None] = mapped_column(String(160), default=None)

    cvss_v3_score: Mapped[float | None] = mapped_column(Float, default=None)
    cvss_v4_score: Mapped[float | None] = mapped_column(Float, default=None)
    epss_score: Mapped[float | None] = mapped_column(Float, default=None)  # 0.0 - 1.0
    vpr_v2_score: Mapped[float | None] = mapped_column(Float, default=None)  # 0.1 - 10.0
    vpr_v2_severity: Mapped[str | None] = mapped_column(String(16), default=None)
    is_kev: Mapped[bool] = mapped_column(Boolean, default=False)

    patch_available: Mapped[bool] = mapped_column(Boolean, default=False)
    patch_reference: Mapped[str | None] = mapped_column(String(255), default=None)
    published_date: Mapped[date | None] = mapped_column(Date, default=None)

    findings: Mapped[list["Finding"]] = relationship(back_populates="vulnerability")


class Finding(Base):
    """The occurrence of a vulnerability on a specific asset."""

    __tablename__ = "finding"
    __table_args__ = (UniqueConstraint("asset_id", "vuln_id", name="uq_finding_asset_vuln"),)

    finding_id: Mapped[int] = mapped_column(primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("asset.asset_id"), index=True)
    vuln_id: Mapped[int] = mapped_column(ForeignKey("vulnerability.vuln_id"), index=True)

    state: Mapped[FindingState] = mapped_column(Enum(FindingState), default=FindingState.OPEN)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    source: Mapped[str] = mapped_column(String(40), default="tenable_vm")
    tenable_finding_uuid: Mapped[str | None] = mapped_column(String(64), default=None)

    asset: Mapped[Asset] = relationship(back_populates="findings")
    vulnerability: Mapped[Vulnerability] = relationship(back_populates="findings")
    assessments: Mapped[list["RiskAssessment"]] = relationship(
        back_populates="finding", order_by="RiskAssessment.computed_at.desc()"
    )
    actions: Mapped[list["RemediationAction"]] = relationship(back_populates="finding")


class RiskAssessment(Base):
    """Output of the deterministic risk engine for one finding.

    Stored rather than recomputed on the fly so that every priority shown to an operator
    can be audited after the fact, including the component scores that produced it.
    """

    __tablename__ = "risk_assessment"

    assessment_id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("finding.finding_id"), index=True)

    risk_score: Mapped[float] = mapped_column(Float)  # 0 - 30
    max_score: Mapped[float] = mapped_column(Float, default=30.0)
    priority: Mapped[Priority] = mapped_column(Enum(Priority))
    sla_due_date: Mapped[date] = mapped_column(Date)

    #: The three terms of the model, each on the 1-10 scale.
    threat_component: Mapped[float] = mapped_column(Float)
    exposure_component: Mapped[float] = mapped_column(Float)
    business_component: Mapped[float] = mapped_column(Float)
    #: Multiplicative corrections applied to their sum.
    threat_gate: Mapped[float] = mapped_column(Float, default=1.0)
    mitigation_modifier: Mapped[float] = mapped_column(Float, default=1.0)

    rationale: Mapped[str] = mapped_column(Text)
    engine_version: Mapped[str] = mapped_column(String(16))
    computed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    finding: Mapped[Finding] = relationship(back_populates="assessments")


class RemediationAction(Base):
    """A remediation decision and its lifecycle."""

    __tablename__ = "remediation_action"

    action_id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("finding.finding_id"), index=True)

    action_type: Mapped[ActionType] = mapped_column(Enum(ActionType))
    status: Mapped[ActionStatus] = mapped_column(Enum(ActionStatus), default=ActionStatus.PROPOSED)
    requested_by: Mapped[str] = mapped_column(String(80))  # "agent" or an operator handle
    approved_by: Mapped[str | None] = mapped_column(String(80), default=None)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    due_date: Mapped[date | None] = mapped_column(Date, default=None)

    shield_id: Mapped[int | None] = mapped_column(
        ForeignKey("shield_catalog.shield_id"), default=None
    )
    evidence_ref: Mapped[str | None] = mapped_column(String(255), default=None)
    notes: Mapped[str | None] = mapped_column(Text, default=None)

    finding: Mapped[Finding] = relationship(back_populates="actions")
    shield: Mapped["ShieldCatalogEntry | None"] = relationship()


class ShieldCatalogEntry(Base):
    """A pre-built, signed Shirudo micro-patch (``.upatch``) available for deployment.

    The agent never *writes* an eBPF shield: it selects one that the security team has
    already built, signed and validated, which keeps the blast radius of an agent
    mistake bounded by the catalogue.
    """

    __tablename__ = "shield_catalog"

    shield_id: Mapped[int] = mapped_column(primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), index=True)
    name: Mapped[str] = mapped_column(String(120))
    upatch_ref: Mapped[str] = mapped_column(String(255))  # OCI reference or path
    #: Shirudo removes a shield with a *signed unload directive*, a separate artifact
    #: built against the payload digest of the shield. Without it a loaded shield
    #: cannot be removed, so the catalogue stores the pair.
    unload_ref: Mapped[str | None] = mapped_column(String(255), default=None)
    payload_sha256: Mapped[str | None] = mapped_column(String(64), default=None)
    version: Mapped[str] = mapped_column(String(32))
    target_os_family: Mapped[str] = mapped_column(String(60))
    target_kernel_min: Mapped[str | None] = mapped_column(String(32), default=None)
    signature_key_id: Mapped[str] = mapped_column(String(80))
    validated_at: Mapped[date | None] = mapped_column(Date, default=None)
    tested_on: Mapped[str | None] = mapped_column(String(160), default=None)
    notes: Mapped[str | None] = mapped_column(Text, default=None)


# --------------------------------------------------------------------------------------
# Agent observability
# --------------------------------------------------------------------------------------


class AgentRun(Base):
    """One execution of the agent loop, from user request to stop condition."""

    __tablename__ = "agent_run"

    run_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    ended_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)

    user_request: Mapped[str] = mapped_column(Text)
    model_provider: Mapped[str] = mapped_column(String(40))
    model_name: Mapped[str] = mapped_column(String(80))

    iterations: Mapped[int] = mapped_column(Integer, default=0)
    stop_reason: Mapped[str | None] = mapped_column(String(40), default=None)
    final_answer: Mapped[str | None] = mapped_column(Text, default=None)

    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0)
    total_tokens: Mapped[int] = mapped_column(Integer, default=0)
    estimated_cost_usd: Mapped[float] = mapped_column(Float, default=0.0)

    tool_calls: Mapped[int] = mapped_column(Integer, default=0)
    tool_errors: Mapped[int] = mapped_column(Integer, default=0)
    scenario_id: Mapped[str | None] = mapped_column(String(40), default=None)

    steps: Mapped[list["AgentStep"]] = relationship(
        back_populates="run", order_by="AgentStep.step_index"
    )


class AgentStep(Base):
    """A single step inside an agent run. One row per model call, tool call or decision."""

    __tablename__ = "agent_step"

    step_id: Mapped[int] = mapped_column(primary_key=True)
    run_id: Mapped[str] = mapped_column(ForeignKey("agent_run.run_id"), index=True)
    step_index: Mapped[int] = mapped_column(Integer)
    iteration: Mapped[int] = mapped_column(Integer, default=0)
    step_type: Mapped[StepType] = mapped_column(Enum(StepType))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    latency_ms: Mapped[int | None] = mapped_column(Integer, default=None)

    tool_name: Mapped[str | None] = mapped_column(String(80), default=None)
    tool_arguments: Mapped[str | None] = mapped_column(Text, default=None)
    tool_result: Mapped[str | None] = mapped_column(Text, default=None)
    confirmation_outcome: Mapped[str | None] = mapped_column(String(24), default=None)

    error_type: Mapped[str | None] = mapped_column(String(60), default=None)
    error_message: Mapped[str | None] = mapped_column(Text, default=None)

    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0)

    run: Mapped[AgentRun] = relationship(back_populates="steps")


class AuditLog(Base):
    """Append-only record of every state change on the information system."""

    __tablename__ = "audit_log"

    log_id: Mapped[int] = mapped_column(primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor_type: Mapped[str] = mapped_column(String(16))  # agent | human | system
    actor_id: Mapped[str] = mapped_column(String(80))
    action: Mapped[str] = mapped_column(String(80))
    target_type: Mapped[str | None] = mapped_column(String(40), default=None)
    target_id: Mapped[str | None] = mapped_column(String(40), default=None)
    outcome: Mapped[str] = mapped_column(String(24))  # success | failure | denied
    run_id: Mapped[str | None] = mapped_column(String(36), default=None)
    details: Mapped[str | None] = mapped_column(Text, default=None)
