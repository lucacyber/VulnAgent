"""Pydantic output schemas for the MCP tools.

The SDK derives both the input JSON Schema (from the handler signature) and the output
JSON Schema (from these models), so the contract published in ``tools/list`` is
generated from the code and cannot drift away from it.

The models are deliberately flat and small. A tool result is consumed by a language
model with a finite context window: every field that is not needed to make the next
decision is a field that costs tokens on every iteration.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

# --------------------------------------------------------------------------------------
# CMDB
# --------------------------------------------------------------------------------------


class AssetSummary(BaseModel):
    asset_id: int
    hostname: str
    ip_address: str
    os: str
    environment: str
    exposure: str
    business_value: int = Field(
        description="1 (negligible) to 10 (vital), derived from the RPO, RTO and MTD of "
        "the business service and adjusted for the role of this asset within it."
    )
    business_label: str = Field(description="Italian label of the business value band.")
    business_service: str
    owner_group: str
    open_findings: int
    shirudo_enabled: bool


class AssetSearchResult(BaseModel):
    matches: list[AssetSummary]
    total_matches: int
    truncated: bool = False


class AssetFindingLine(BaseModel):
    finding_id: int
    cve_id: str
    title: str
    state: str
    priority: str | None = None
    risk_score: float | None = None
    sla_due_date: str | None = None
    patch_available: bool
    shield_available: bool


class AssetDetail(BaseModel):
    asset: AssetSummary
    kernel_version: str | None
    maintenance_window: str | None
    patch_group: str | None
    service_rpo_hours: float
    service_rto_hours: float
    service_mtd_hours: float
    criticality_adjustment: int
    owner_mailbox: str
    last_seen: str | None
    findings: list[AssetFindingLine]
    findings_by_priority: dict[str, int]


# --------------------------------------------------------------------------------------
# Vulnerabilities
# --------------------------------------------------------------------------------------


class SyncResult(BaseModel):
    provider: str
    dry_run: bool
    findings_processed: int
    vulnerabilities_created: int
    vulnerabilities_updated: int
    findings_created: int
    findings_updated: int
    unmatched_assets: int
    new_cves: list[str]
    message: str


class FindingLine(BaseModel):
    finding_id: int
    cve_id: str
    title: str
    hostname: str
    environment: str
    exposure: str
    owner_group: str
    state: str
    priority: str | None
    risk_score: float | None
    sla_due_date: str | None
    vpr_v2: float | None
    epss: float | None
    is_kev: bool
    patch_available: bool


class FindingListResult(BaseModel):
    findings: list[FindingLine]
    total: int
    filters_applied: dict[str, str]


class PrioritisedFinding(BaseModel):
    finding_id: int
    cve_id: str
    hostname: str
    priority: str
    risk_score: float
    sla_due_date: str
    threat_component: float
    exposure_component: float
    business_component: float
    patch_available: bool = Field(
        description="Whether the vendor has published a patch. Always present, both "
        "true and false, so that the absence of a remark in the rationale can never "
        "be read as a negative answer."
    )
    shield_available: bool = Field(
        description="Whether a validated Shirudo shield exists for this CVE and this "
        "host's OS family. Always present."
    )
    rationale: str


class PrioritiseResult(BaseModel):
    engine_version: str
    scored: int
    by_priority: dict[str, int]
    top_findings: list[PrioritisedFinding]
    message: str


# --------------------------------------------------------------------------------------
# Remediation
# --------------------------------------------------------------------------------------


class ShieldOption(BaseModel):
    shield_id: int
    name: str
    cve_id: str
    upatch_ref: str
    unload_ref: str | None = None
    version: str
    target_os_family: str
    signature_key_id: str
    validated_at: str | None
    tested_on: str | None
    compatible_with_asset: bool | None = None
    incompatibility_reason: str | None = None
    notes: str | None = None


class ShieldLookupResult(BaseModel):
    cve_id: str
    shields: list[ShieldOption]
    virtual_patching_possible: bool
    message: str


class TicketResult(BaseModel):
    action_id: int
    finding_id: int
    action_type: str
    status: str
    assigned_to: str
    owner_mailbox: str
    due_date: str | None
    cve_id: str
    hostname: str
    message: str


class VirtualPatchResult(BaseModel):
    action_id: int | None
    finding_id: int
    cve_id: str
    hostname: str
    shield_name: str
    upatch_ref: str
    applied: bool
    dry_run: bool
    attestation: str | None
    finding_state: str
    new_risk_score: float | None
    new_priority: str | None
    message: str
    warning: str | None = None
