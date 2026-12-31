"""Deterministic, auditable risk engine - model 2.0.

Design rule of the whole project: **the language model orchestrates, it does not score**.
Priority is computed here, in ordinary Python, from the CMDB and the scanner feed. The
agent can read the result and explain it, but it cannot invent it, cannot be talked into
raising it, and produces the same number on every run for the same inputs.

The model
---------

::

    SCORE = minaccia + esposizione + business          (3 - 30)

Each of the three terms is expressed on the same 1-10 scale, so the sum is directly
readable and no term silently dominates because of its units.

``minaccia`` (1-10)
    How likely and how damaging exploitation is. Built from two band tables: Tenable
    **VPR v2** and **EPSS**, combined 60/40. A vulnerability in the CISA KEV catalogue
    is raised to at least 9.0, because "being exploited right now" outranks any model.

``esposizione`` (1-10)
    Where the asset sits. Internet-facing 10, DMZ 6, private 3.

``business`` (1-10)
    How much the organisation loses if the asset is compromised. Derived from the
    business impact analysis of the service the asset supports - **RPO**, **RTO** and
    **MTD** - and adjusted by the role of the individual asset inside that service.

Two multiplicative corrections follow.

``threat gate`` (0.40 - 1.00)
    The pure sum has a defect that shows up immediately on a real inventory: a
    low-severity denial of service on an internet-facing, business-vital host sums to
    about 20 out of 30, the same neighbourhood as a wormable remote code execution,
    because the two context terms are identical for every finding on that host. The
    gate multiplies the sum by ``0.40 + 0.60 * minaccia/10``. No amount of asset
    context can turn a vulnerability nobody can exploit into an emergency, while a
    finding with no business context still cannot be ignored. Set
    ``THREAT_GATE_ENABLED = False`` to recover the plain additive sum.

``mitigation`` (0.40)
    An active Shirudo shield lowers, but never clears, the residual risk: the
    vulnerable code is still installed.

Note on the environment
-----------------------
There is no separate production/staging/development multiplier. It would double-count:
a development service already carries lax RPO, RTO and MTD values, so its business term
is low by construction. Environment stays in the CMDB as information, not as a factor.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, timedelta

from vulnagent.sidb.models import Asset, Exposure, Finding, Priority, Vulnerability

ENGINE_VERSION = "2.0.0"

# --------------------------------------------------------------------------------------
# Weights of the three terms. 1.0 each reproduces the plain sum of the specification.
# --------------------------------------------------------------------------------------

W_THREAT = 1.0
W_EXPOSURE = 1.0
W_BUSINESS = 1.0
MAX_SCORE = 10.0 * (W_THREAT + W_EXPOSURE + W_BUSINESS)

# --------------------------------------------------------------------------------------
# Threat: VPR v2 and EPSS band tables
# --------------------------------------------------------------------------------------

#: ``(upper bound inclusive, score)`` - Tenable VPR v2 runs 0.1 to 10.0.
VPR_BANDS: list[tuple[float, float]] = [
    (1.0, 1.0),
    (3.0, 3.0),
    (5.0, 3.5),
    (6.0, 5.5),
    (7.0, 6.5),
    (8.0, 7.5),
    (9.0, 8.5),
    (10.0, 10.0),
]

#: ``(upper bound inclusive, score)`` - EPSS is a probability in [0, 1], heavily skewed:
#: the large majority of published vulnerabilities sit below 0.01, so the bands are
#: logarithmic at the bottom and linear at the top.
EPSS_BANDS: list[tuple[float, float]] = [
    (0.001, 0.5),
    (0.010, 1.0),
    (0.050, 2.5),
    (0.100, 4.0),
    (0.300, 6.0),
    (0.600, 8.0),
    (0.900, 9.0),
    (1.000, 10.0),
]

W_VPR = 0.60
W_EPSS = 0.40

#: Membership of the CISA Known Exploited Vulnerabilities catalogue is evidence of
#: exploitation in the wild, which no score should be able to argue away.
KEV_FLOOR = 9.0

#: Used when a vulnerability carries no VPR at all; CVSS is rescaled onto the VPR bands.
DEFAULT_SEVERITY_WHEN_UNSCORED = 5.0

# --------------------------------------------------------------------------------------
# Exposure
# --------------------------------------------------------------------------------------

EXPOSURE_SCORE: dict[Exposure, float] = {
    Exposure.INTERNET: 10.0,
    Exposure.DMZ: 6.0,
    Exposure.INTERNAL: 3.0,
}

# --------------------------------------------------------------------------------------
# Business: value 1-10 derived from the business impact analysis of the service
# --------------------------------------------------------------------------------------

#: ``(business value, label, RPO <= h, RTO <= h, MTD <= h)``, strictest first.
#:
#: RPO  - Recovery Point Objective: the data loss the business tolerates.
#: RTO  - Recovery Time Objective: the downtime the business plans for.
#: MTD  - Maximum Tolerable Downtime: the point beyond which the damage is structural.
#:
#: The value of a service is the **maximum** of the three lookups: the strictest
#: objective defines the criticality. A service that must be back in one hour is vital
#: even if it can afford to lose a day of data.
BUSINESS_BANDS: list[tuple[int, str, float, float, float]] = [
    (10, "Vitale", 0.25, 1, 2),
    (9, "Critica", 0.5, 2, 4),
    (8, "Molto alta", 1, 4, 8),
    (7, "Alta", 2, 8, 12),
    (6, "Medio-alta", 4, 12, 24),
    (5, "Media", 8, 24, 48),
    (4, "Medio-bassa", 12, 48, 72),
    (3, "Bassa", 24, 72, 120),
    (2, "Molto bassa", 48, 120, 240),
    (1, "Trascurabile", float("inf"), float("inf"), float("inf")),
]

#: How far an individual asset may move away from the value of its service, to account
#: for redundancy (one node of a cluster) or for being a single point of failure.
ASSET_ADJUSTMENT_RANGE = (-2, 2)

# --------------------------------------------------------------------------------------
# Corrections
# --------------------------------------------------------------------------------------

THREAT_GATE_ENABLED = True
THREAT_GATE_FLOOR = 0.40
THREAT_GATE_SPAN = 0.60

MITIGATION_MODIFIER_VIRTUAL_PATCH = 0.40

# --------------------------------------------------------------------------------------
# Priority bands, on the native 0-30 scale
# --------------------------------------------------------------------------------------

#: Calibrated against the reference inventory. The thresholds are deliberately not
#: round fractions of the maximum: they were moved until the four bands matched the
#: capacity of a team that can realistically treat a handful of findings in 72 hours.
PRIORITY_BANDS: list[tuple[float, Priority, int]] = [
    (22.0, Priority.P1, 3),
    (16.0, Priority.P2, 7),
    (10.0, Priority.P3, 30),
    (0.0, Priority.P4, 90),
]


def _clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def _band(value: float, bands: list[tuple[float, float]]) -> float:
    for upper, score in bands:
        if value <= upper:
            return score
    return bands[-1][1]


# --------------------------------------------------------------------------------------
# Components
# --------------------------------------------------------------------------------------


def vpr_score(vuln: Vulnerability) -> tuple[float, str]:
    """Map VPR v2 onto the band table, falling back to CVSS when VPR is absent."""
    if vuln.vpr_v2_score is not None:
        return _band(vuln.vpr_v2_score, VPR_BANDS), "vpr_v2"
    if vuln.cvss_v4_score is not None:
        return _band(vuln.cvss_v4_score, VPR_BANDS), "cvss_v4"
    if vuln.cvss_v3_score is not None:
        return _band(vuln.cvss_v3_score, VPR_BANDS), "cvss_v3"
    return _band(DEFAULT_SEVERITY_WHEN_UNSCORED, VPR_BANDS), "default"


def epss_score(vuln: Vulnerability) -> float:
    return _band(vuln.epss_score if vuln.epss_score is not None else 0.0, EPSS_BANDS)


def threat_component(vuln: Vulnerability) -> tuple[float, dict[str, object]]:
    """Threat on the 1-10 scale, from the two band tables plus the KEV floor."""
    vpr_band, source = vpr_score(vuln)
    epss_band = epss_score(vuln)
    value = W_VPR * vpr_band + W_EPSS * epss_band

    kev_applied = False
    if vuln.is_kev and value < KEV_FLOOR:
        value = KEV_FLOOR
        kev_applied = True

    value = _clamp(value, 0.0, 10.0)
    return value, {
        "vpr_band": vpr_band,
        "vpr_source": source,
        "vpr_raw": vuln.vpr_v2_score,
        "epss_band": epss_band,
        "epss_raw": vuln.epss_score,
        "kev": vuln.is_kev,
        "kev_floor_applied": kev_applied,
    }


def exposure_component(asset: Asset) -> float:
    return EXPOSURE_SCORE.get(asset.exposure, EXPOSURE_SCORE[Exposure.INTERNAL])


def business_value_from_bia(
    rpo_hours: float, rto_hours: float, mtd_hours: float
) -> tuple[int, str, dict[str, int]]:
    """Derive the 1-10 business value of a service from its RPO, RTO and MTD.

    Returns ``(value, label, per-objective lookups)``. The value is the maximum of the
    three, because the strictest objective is the one that defines criticality.
    """
    per_objective: dict[str, int] = {}
    for index, hours in (("rpo", rpo_hours), ("rto", rto_hours), ("mtd", mtd_hours)):
        column = {"rpo": 2, "rto": 3, "mtd": 4}[index]
        chosen = 1
        for band in BUSINESS_BANDS:
            if hours <= band[column]:
                chosen = band[0]
                break
        per_objective[index] = chosen

    value = max(per_objective.values())
    label = next(band[1] for band in BUSINESS_BANDS if band[0] == value)
    return value, label, per_objective


def business_component(asset: Asset) -> tuple[float, dict[str, object]]:
    """Business term for an asset: its service's value, adjusted for its own role."""
    service = asset.service
    if service is None:
        return 1.0, {"reason": "asset has no business service"}

    value, label, per_objective = business_value_from_bia(
        service.rpo_hours, service.rto_hours, service.mtd_hours
    )
    adjustment = int(
        _clamp(asset.criticality_adjustment or 0, *ASSET_ADJUSTMENT_RANGE)
    )
    adjusted = _clamp(value + adjustment, 1.0, 10.0)
    return adjusted, {
        "service": service.name,
        "service_value": value,
        "service_label": label,
        "rpo_hours": service.rpo_hours,
        "rto_hours": service.rto_hours,
        "mtd_hours": service.mtd_hours,
        "per_objective": per_objective,
        "asset_adjustment": adjustment,
    }


def threat_gate(threat: float) -> float:
    """Multiplier in [0.40, 1.00] that keeps low-threat findings out of the top bands."""
    if not THREAT_GATE_ENABLED:
        return 1.0
    return THREAT_GATE_FLOOR + THREAT_GATE_SPAN * _clamp(threat / 10.0, 0.0, 1.0)


def classify(score: float) -> tuple[Priority, int]:
    for threshold, priority, sla_days in PRIORITY_BANDS:
        if score >= threshold:
            return priority, sla_days
    return Priority.P4, 90


# --------------------------------------------------------------------------------------
# Result
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class RiskResult:
    """Everything needed to justify a priority to an auditor."""

    risk_score: float  # 0 - 30
    max_score: float
    priority: Priority
    sla_due_date: date
    threat_component: float
    exposure_component: float
    business_component: float
    threat_gate: float
    mitigation_modifier: float
    rationale: str
    engine_version: str = ENGINE_VERSION
    detail: dict[str, object] = field(default_factory=dict)

    @property
    def percentage(self) -> float:
        return round(100.0 * self.risk_score / self.max_score, 1)


def assess(
    finding: Finding,
    *,
    has_active_virtual_patch: bool = False,
    today: date | None = None,
) -> RiskResult:
    """Score one finding. Pure function of the finding, its asset and its vulnerability."""
    asset = finding.asset
    vuln = finding.vulnerability
    today = today or date.today()

    threat, threat_detail = threat_component(vuln)
    exposure = exposure_component(asset)
    business, business_detail = business_component(asset)

    gate = threat_gate(threat)
    mitigation = MITIGATION_MODIFIER_VIRTUAL_PATCH if has_active_virtual_patch else 1.0

    raw = W_THREAT * threat + W_EXPOSURE * exposure + W_BUSINESS * business
    score = round(raw * gate * mitigation, 1)

    priority, sla_days = classify(score)

    return RiskResult(
        risk_score=score,
        max_score=MAX_SCORE,
        priority=priority,
        sla_due_date=today + timedelta(days=sla_days),
        threat_component=round(threat, 2),
        exposure_component=round(exposure, 2),
        business_component=round(business, 2),
        threat_gate=round(gate, 3),
        mitigation_modifier=mitigation,
        rationale=_explain(
            asset=asset,
            vuln=vuln,
            threat=threat,
            threat_detail=threat_detail,
            exposure=exposure,
            business=business,
            business_detail=business_detail,
            raw=raw,
            gate=gate,
            mitigation=mitigation,
            score=score,
            priority=priority,
            sla_days=sla_days,
        ),
        detail={
            "cve_id": vuln.cve_id,
            "hostname": asset.hostname,
            "threat": threat_detail,
            "business": business_detail,
            "exposure_class": asset.exposure.value,
            "raw_sum": round(raw, 2),
        },
    )


def _explain(
    *,
    asset: Asset,
    vuln: Vulnerability,
    threat: float,
    threat_detail: dict[str, object],
    exposure: float,
    business: float,
    business_detail: dict[str, object],
    raw: float,
    gate: float,
    mitigation: float,
    score: float,
    priority: Priority,
    sla_days: int,
) -> str:
    parts = [
        f"{vuln.cve_id} on {asset.hostname}: {score}/{MAX_SCORE:.0f} -> {priority.value} "
        f"(SLA {sla_days} days).",
        f"threat {threat:.1f} = 0.6x{threat_detail['vpr_band']} "
        f"({threat_detail['vpr_source']}={threat_detail['vpr_raw']}) + "
        f"0.4x{threat_detail['epss_band']} (EPSS={threat_detail['epss_raw']})"
        + (", raised to the KEV floor" if threat_detail["kev_floor_applied"] else "")
        + ".",
        f"exposure {exposure:.0f} ({asset.exposure.value}).",
    ]
    if "service" in business_detail:
        objectives = business_detail["per_objective"]
        parts.append(
            f"business {business:.0f} from service '{business_detail['service']}' "
            f"({business_detail['service_label']}, value {business_detail['service_value']}: "
            f"RPO {business_detail['rpo_hours']}h->{objectives['rpo']}, "
            f"RTO {business_detail['rto_hours']}h->{objectives['rto']}, "
            f"MTD {business_detail['mtd_hours']}h->{objectives['mtd']})"
            + (
                f", asset adjustment {business_detail['asset_adjustment']:+d}"
                if business_detail["asset_adjustment"]
                else ""
            )
            + "."
        )
    parts.append(f"sum {raw:.1f}, threat gate x{gate:.2f}.")
    if mitigation < 1.0:
        parts.append(
            f"residual risk modifier x{mitigation}: a virtual patch is active, the "
            "vulnerable code is still installed."
        )
    if not vuln.patch_available:
        parts.append("no vendor patch is available yet.")
    return " ".join(parts)
