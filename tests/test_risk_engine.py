"""Unit tests for the risk engine, model 2.0.

The engine is pure, so it is tested without a database: assemble a service, an asset and
a vulnerability in memory and assert the number. These tests are what make the claim
"the priority is deterministic and auditable" checkable rather than rhetorical.
"""

from __future__ import annotations

from datetime import date

import pytest

from vulnagent.risk.engine import (
    ENGINE_VERSION,
    MAX_SCORE,
    assess,
    business_component,
    business_value_from_bia,
    classify,
    epss_score,
    exposure_component,
    threat_component,
    threat_gate,
    vpr_score,
)
from vulnagent.sidb.models import (
    Asset,
    BusinessService,
    Environment,
    Exposure,
    Finding,
    Priority,
    Vulnerability,
)

TODAY = date(2026, 12, 20)


def make_service(*, rpo=1, rto=4, mtd=8, name="Test") -> BusinessService:
    return BusinessService(
        service_id=1, name=name, rpo_hours=rpo, rto_hours=rto, mtd_hours=mtd
    )


def make_asset(
    *,
    exposure: Exposure = Exposure.INTERNET,
    environment: Environment = Environment.PRODUCTION,
    adjustment: int = 0,
    service: BusinessService | None = None,
) -> Asset:
    asset = Asset(
        hostname="srv-test-01",
        ip_address="10.0.0.1",
        os_family="Ubuntu",
        os_version="22.04",
        environment=environment,
        exposure=exposure,
        criticality_adjustment=adjustment,
        service_id=1,
        owner_id=1,
    )
    asset.service = service or make_service()
    return asset


def make_vuln(
    *, vpr: float | None = 9.0, epss: float = 0.5, kev: bool = False, cvss: float | None = 9.0
) -> Vulnerability:
    return Vulnerability(
        cve_id="CVE-2026-90001",
        title="test",
        vpr_v2_score=vpr,
        epss_score=epss,
        is_kev=kev,
        cvss_v3_score=cvss,
        patch_available=False,
    )


def make_finding(asset: Asset, vuln: Vulnerability) -> Finding:
    finding = Finding(asset_id=1, vuln_id=1)
    finding.asset = asset
    finding.vulnerability = vuln
    return finding


# -- band tables ------------------------------------------------------------------


@pytest.mark.parametrize(
    "vpr,expected",
    [(0.5, 1.0), (1.0, 1.0), (2.9, 3.0), (3.0, 3.0), (4.2, 3.5), (5.5, 5.5),
     (6.4, 6.5), (7.9, 7.5), (8.6, 8.5), (9.7, 10.0), (10.0, 10.0)],
)
def test_vpr_bands(vpr, expected):
    assert vpr_score(make_vuln(vpr=vpr))[0] == expected


@pytest.mark.parametrize(
    "epss,expected",
    [(0.0, 0.5), (0.0005, 0.5), (0.008, 1.0), (0.03, 2.5), (0.08, 4.0),
     (0.25, 6.0), (0.42, 8.0), (0.84, 9.0), (0.95, 10.0)],
)
def test_epss_bands(epss, expected):
    assert epss_score(make_vuln(epss=epss)) == expected


def test_threat_is_the_weighted_sum_of_the_two_bands():
    value, detail = threat_component(make_vuln(vpr=8.4, epss=0.42))
    assert detail["vpr_band"] == 8.5
    assert detail["epss_band"] == 8.0
    assert value == pytest.approx(0.6 * 8.5 + 0.4 * 8.0)


def test_threat_falls_back_to_cvss_when_vpr_is_absent():
    assert threat_component(make_vuln(vpr=None, cvss=8.0))[1]["vpr_source"] == "cvss_v3"


def test_kev_membership_raises_the_threat_to_the_floor():
    value, detail = threat_component(make_vuln(vpr=2.0, epss=0.001, kev=True))
    assert value == 9.0
    assert detail["kev_floor_applied"] is True


def test_kev_never_lowers_a_higher_threat():
    without = threat_component(make_vuln(vpr=9.8, epss=0.9, kev=False))[0]
    with_kev = threat_component(make_vuln(vpr=9.8, epss=0.9, kev=True))[0]
    assert with_kev == without > 9.0


# -- exposure ---------------------------------------------------------------------


def test_exposure_is_ordered():
    internet = exposure_component(make_asset(exposure=Exposure.INTERNET))
    dmz = exposure_component(make_asset(exposure=Exposure.DMZ))
    internal = exposure_component(make_asset(exposure=Exposure.INTERNAL))
    assert internet == 10.0
    assert internet > dmz > internal == 3.0


# -- business from the BIA --------------------------------------------------------


@pytest.mark.parametrize(
    "rpo,rto,mtd,expected",
    [
        (0.25, 1, 2, 10),     # vital
        (1, 4, 8, 8),         # customer portal
        (4, 8, 24, 7),        # ERP
        (8, 12, 48, 6),       # collaboration
        (24, 24, 120, 5),     # public website
        (48, 72, 240, 3),     # development
        (720, 720, 720, 1),   # nothing tolerable is defined
    ],
)
def test_business_value_from_bia(rpo, rto, mtd, expected):
    assert business_value_from_bia(rpo, rto, mtd)[0] == expected


def test_the_strictest_objective_decides():
    """A one-hour RTO makes a service vital even if it tolerates a day of data loss."""
    value, _, per_objective = business_value_from_bia(rpo_hours=24, rto_hours=1, mtd_hours=48)
    assert per_objective == {"rpo": 3, "rto": 10, "mtd": 5}
    assert value == 10


def test_asset_adjustment_moves_the_value_within_bounds():
    service = make_service(rpo=1, rto=4, mtd=8)  # value 8
    assert business_component(make_asset(service=service, adjustment=0))[0] == 8
    assert business_component(make_asset(service=service, adjustment=-1))[0] == 7
    assert business_component(make_asset(service=service, adjustment=2))[0] == 10
    # clamped to the 1-10 range even with an out-of-range adjustment
    low = make_service(rpo=720, rto=720, mtd=720)  # value 1
    assert business_component(make_asset(service=low, adjustment=-5))[0] == 1


def test_a_staging_service_scores_low_without_an_environment_modifier():
    """Environment is not a factor: the development BIA already carries the answer."""
    dev = make_service(rpo=48, rto=72, mtd=240, name="Ambiente di Sviluppo")
    assert business_component(make_asset(service=dev))[0] == 3


# -- the gate ---------------------------------------------------------------------


def test_threat_gate_is_bounded():
    assert threat_gate(0.0) == pytest.approx(0.40)
    assert threat_gate(10.0) == pytest.approx(1.00)
    assert threat_gate(20.0) == pytest.approx(1.00)  # clamped


def test_the_gate_stops_a_trivial_finding_on_a_vital_asset_reaching_p1():
    """The defect of the plain additive sum, and the reason the gate exists."""
    finding = make_finding(
        make_asset(exposure=Exposure.INTERNET, service=make_service(rpo=0.25, rto=1, mtd=2)),
        make_vuln(vpr=3.9, epss=0.02, kev=False, cvss=5.3),
    )
    result = assess(finding, today=TODAY)
    # the plain sum would be about 3.1 + 10 + 10 = 23 out of 30, i.e. P1
    assert result.detail["raw_sum"] > 20
    assert result.risk_score < 16
    assert result.priority in {Priority.P3, Priority.P4}


# -- end to end -------------------------------------------------------------------


def test_determinism():
    finding = make_finding(make_asset(), make_vuln())
    first = assess(finding, today=TODAY)
    second = assess(finding, today=TODAY)
    assert first.risk_score == second.risk_score
    assert first.priority is second.priority
    assert first.engine_version == ENGINE_VERSION


def test_score_is_the_sum_of_the_three_terms_times_the_corrections():
    finding = make_finding(
        make_asset(exposure=Exposure.DMZ, service=make_service(rpo=1, rto=4, mtd=8)),
        make_vuln(vpr=9.7, epss=0.84, kev=True),
    )
    result = assess(finding, today=TODAY)
    expected_sum = result.threat_component + result.exposure_component + result.business_component
    assert result.detail["raw_sum"] == pytest.approx(expected_sum, abs=0.01)
    assert result.risk_score == pytest.approx(expected_sum * result.threat_gate, abs=0.05)
    assert result.max_score == MAX_SCORE == 30.0


def test_a_vital_internet_facing_kev_finding_is_p1():
    finding = make_finding(
        make_asset(exposure=Exposure.INTERNET, service=make_service(rpo=0.25, rto=1, mtd=2)),
        make_vuln(vpr=9.8, epss=0.9, kev=True),
    )
    result = assess(finding, today=TODAY)
    assert result.priority is Priority.P1
    assert result.sla_due_date == date(2026, 12, 23)


def test_an_active_shield_lowers_but_does_not_clear_the_risk():
    finding = make_finding(make_asset(), make_vuln(vpr=9.7, epss=0.84, kev=True))
    bare = assess(finding, today=TODAY)
    shielded = assess(finding, has_active_virtual_patch=True, today=TODAY)
    assert shielded.risk_score == pytest.approx(bare.risk_score * 0.40, rel=0.02)
    assert shielded.risk_score > 0
    assert "virtual patch is active" in shielded.rationale


def test_rationale_names_every_term_and_its_inputs():
    result = assess(make_finding(make_asset(), make_vuln()), today=TODAY)
    for fragment in ("threat", "exposure", "business", "RPO", "RTO", "MTD", "threat gate"):
        assert fragment in result.rationale


@pytest.mark.parametrize(
    "score,priority,sla",
    [(30.0, Priority.P1, 3), (22.0, Priority.P1, 3), (21.9, Priority.P2, 7),
     (16.0, Priority.P2, 7), (15.9, Priority.P3, 30), (10.0, Priority.P3, 30),
     (9.9, Priority.P4, 90), (0.0, Priority.P4, 90)],
)
def test_priority_bands(score, priority, sla):
    assert classify(score) == (priority, sla)
