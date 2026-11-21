"""Unit tests for the pure Domain Layer & Hexagonal Architecture allowlist boundaries."""

from __future__ import annotations

import ast
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cra_correlator.domain import (
    Article14Deadlines,
    CraIncident,
    CveId,
    EuvdId,
    ImageDigest,
    InvalidInputError,
    KevEntry,
    OsvMatch,
    ProductRelease,
    Purl,
    RiskTier,
    SbomComponent,
    SupportWindow,
    VexJustification,
    VexState,
    build_cyclonedx_vex,
    compute_sla_countdown,
    correlate_release_vulnerabilities,
)

SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "cra_correlator"
ALLOWED_STDLIB = sys.stdlib_module_names | {"__future__", "cra_correlator"}


def _assert_layer_imports(directory: Path, forbidden_prefixes: tuple[str, ...]) -> None:
    for py_file in directory.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top in ALLOWED_STDLIB, f"{py_file}: {alias.name}"
                    assert not alias.name.startswith(forbidden_prefixes)
            elif isinstance(node, ast.ImportFrom):
                assert node.level == 0 and node.module is not None
                top = node.module.split(".")[0]
                assert top in ALLOWED_STDLIB, f"{py_file}: {node.module}"
                assert not node.module.startswith(forbidden_prefixes)


def test_domain_and_application_enforce_stdlib_allowlist() -> None:
    _assert_layer_imports(
        SRC_ROOT / "domain",
        ("cra_correlator.application", "cra_correlator.infrastructure"),
    )
    _assert_layer_imports(SRC_ROOT / "application", ("cra_correlator.infrastructure",))


def test_value_objects_and_entities_validate_invariants() -> None:
    assert CveId("cve-2026-12345").value == "CVE-2026-12345"
    assert EuvdId("euvd-2026-9999").value == "EUVD-2026-9999"
    assert Purl("pkg:pypi/fastapi@0.115.0").value == "pkg:pypi/fastapi@0.115.0"
    assert ImageDigest("sha256:" + "A" * 64).value == "sha256:" + "a" * 64

    with pytest.raises(InvalidInputError, match="Invalid CVE"):
        CveId("NOT-A-CVE")
    with pytest.raises(InvalidInputError, match="Invalid ENISA EUVD"):
        EuvdId("BAD-EUVD")
    for bad_purl in ("not-a-purl", "pkg:pypi/fastapi", "pkg:pypi/bad pkg@1.0", "pkg:pypi/x@1\n"):
        with pytest.raises(InvalidInputError, match="Invalid versioned Package URL"):
            Purl(bad_purl)
    with pytest.raises(InvalidInputError, match="Invalid OCI image digest"):
        ImageDigest("sha256:short")

    t0 = datetime(2026, 11, 20, 0, 0, tzinfo=UTC)
    t1 = datetime(2028, 11, 20, 0, 0, tzinfo=UTC)
    win = SupportWindow(t0, t1)
    assert win.is_active(t0) is True
    assert win.is_active(t1 + timedelta(seconds=1)) is False

    with pytest.raises(InvalidInputError, match="timezone-aware"):
        SupportWindow(datetime(2026, 1, 1), t1)
    with pytest.raises(InvalidInputError, match="strictly after"):
        SupportWindow(t1, t0)
    with pytest.raises(InvalidInputError, match="timezone-aware"):
        Article14Deadlines.from_detection(datetime(2026, 11, 20))

    # ProductRelease invariants
    with pytest.raises(InvalidInputError, match="release_id"):
        ProductRelease(
            release_id="  ",
            product_name="svc",
            release_version="v1",
            image_digest=ImageDigest("sha256:" + "1" * 64),
            support_window=win,
            signature_verified=True,
            components=(),
            evidence_json={},
        )
    with pytest.raises(InvalidInputError, match="product_name"):
        ProductRelease(
            release_id="REL-1",
            product_name="  ",
            release_version="v1",
            image_digest=ImageDigest("sha256:" + "1" * 64),
            support_window=win,
            signature_verified=True,
            components=(),
            evidence_json={},
        )


def test_article14_deadlines_sla_states_and_cyclonedx_vex_structure() -> None:
    detected = datetime(2026, 11, 20, 12, 0, tzinfo=UTC)
    deadlines = Article14Deadlines.from_detection(detected)
    assert deadlines.early_warning_24h == datetime(2026, 11, 21, 12, 0, tzinfo=UTC)
    assert deadlines.notification_72h == datetime(2026, 11, 23, 12, 0, tzinfo=UTC)
    assert deadlines.final_report_14d == datetime(2026, 12, 4, 12, 0, tzinfo=UTC)

    assert compute_sla_countdown(deadlines, detected + timedelta(hours=1))["urgency"] == "ON_TRACK"
    assert (
        compute_sla_countdown(deadlines, detected + timedelta(hours=20))["urgency"]
        == "URGENT_LT_6H"
    )
    breached = compute_sla_countdown(deadlines, detected + timedelta(hours=25))
    assert breached["urgency"] == "BREACHED_24H"
    assert breached["remaining_24h_seconds"] == 0

    # Non-P0 incidents are NOT_APPLICABLE; closed P0 incidents are CLOSED
    p1_sla = compute_sla_countdown(
        deadlines, detected + timedelta(hours=1), risk_tier=RiskTier.P1_CRITICAL_NON_KEV
    )
    assert p1_sla["urgency"] == "NOT_APPLICABLE"
    assert p1_sla["remaining_24h_seconds"] is None

    closed_sla = compute_sla_countdown(
        deadlines,
        detected + timedelta(hours=1),
        risk_tier=RiskTier.P0_CRA_ART14_KEV,
        vex_state=VexState.NOT_AFFECTED,
    )
    assert closed_sla["urgency"] == "CLOSED"
    assert closed_sla["remaining_24h_seconds"] == 0

    # CycloneDX 1.6 VEX structure + severity buckets (critical/high/medium/low)
    for score, expected_sev in ((9.5, "critical"), (7.5, "high"), (5.0, "medium"), (2.1, "low")):
        vex = build_cyclonedx_vex(
            product_name="cra-shield-target-agent",
            release_version="v0.1.0",
            cve_id=CveId("CVE-2026-1111"),
            euvd_id=EuvdId("EUVD-2026-1111"),
            affected_purl=Purl("pkg:pypi/requests@2.31.0"),
            sources=("OSV", "ENISA_EUVD_KEV"),
            summary="Test vulnerability",
            cvss_score=score,
            vex_state=VexState.NOT_AFFECTED,
            justification=VexJustification.CODE_NOT_REACHABLE,
            detail="Not reachable",
            generated_at=detected,
        )
        assert vex["bomFormat"] == "CycloneDX"
        assert vex["specVersion"] == "1.6"
        assert vex["serialNumber"].startswith("urn:uuid:")
        assert vex["components"][0]["bom-ref"] == "pkg:pypi/requests@2.31.0"
        assert vex["vulnerabilities"][0]["affects"] == [{"ref": "pkg:pypi/requests@2.31.0"}]
        assert vex["vulnerabilities"][0]["ratings"][0]["severity"] == expected_sev
        assert vex["vulnerabilities"][0]["analysis"]["justification"] == "code_not_reachable"


def test_correlate_release_vex_invariants_and_reconcile_intelligence() -> None:
    now = datetime(2026, 11, 20, 12, 0, tzinfo=UTC)
    purl = Purl("pkg:pypi/requests@2.31.0")
    active_rel = ProductRelease(
        release_id="REL-ACTIVE",
        product_name="cra-shield-target-agent",
        release_version="v0.1.0",
        image_digest=ImageDigest("sha256:" + "1" * 64),
        support_window=SupportWindow(now - timedelta(days=10), now + timedelta(days=365)),
        signature_verified=True,
        components=(SbomComponent(purl, "requests", "2.31.0", purl.value),),
        evidence_json={},
    )
    eol_rel = ProductRelease(
        release_id="REL-EOL",
        product_name="cra-shield-legacy",
        release_version="v0.0.1",
        image_digest=ImageDigest("sha256:" + "2" * 64),
        support_window=SupportWindow(now - timedelta(days=400), now - timedelta(days=1)),
        signature_verified=True,
        components=(SbomComponent(purl, "requests", "2.31.0", purl.value),),
        evidence_json={},
    )

    osv_matches = [
        OsvMatch(purl, CveId("CVE-2026-0001"), "GHSA-1", 9.8, "Actively exploited RCE"),
        OsvMatch(purl, CveId("CVE-2026-0001"), "GHSA-1-DUP", 9.8, "Duplicate match"),
        OsvMatch(purl, CveId("CVE-2026-0002"), "GHSA-2", 9.4, "Critical non-KEV"),
        OsvMatch(purl, CveId("CVE-2026-0003"), "GHSA-3", 5.3, "Medium issue"),
    ]
    euvd_index = {
        "CVE-2026-0001": KevEntry(
            CveId("CVE-2026-0001"),
            EuvdId("EUVD-2026-0001"),
            "ENISA_EUVD_KEV",
            9.9,
            "ENISA confirmed exploitation",
        )
    }
    cisa_index = {
        "CVE-2026-0001": KevEntry(
            CveId("CVE-2026-0001"), None, "CISA_KEV", None, "CISA confirmed"
        )
    }

    assert (
        correlate_release_vulnerabilities(
            release=eol_rel,
            osv_matches=osv_matches,
            euvd_kev_index=euvd_index,
            cisa_kev_index=cisa_index,
            detected_at=now,
        )
        == []
    )

    incidents = correlate_release_vulnerabilities(
        release=active_rel,
        osv_matches=osv_matches,
        euvd_kev_index=euvd_index,
        cisa_kev_index=cisa_index,
        detected_at=now,
    )
    assert len(incidents) == 3
    by_cve = {i.cve_id.value: i for i in incidents}
    p0 = by_cve["CVE-2026-0001"]
    p1 = by_cve["CVE-2026-0002"]
    p2 = by_cve["CVE-2026-0003"]
    assert p0.risk_tier is RiskTier.P0_CRA_ART14_KEV
    assert p0.euvd_id == EuvdId("EUVD-2026-0001")
    assert p0.intel_sources == ("OSV", "ENISA_EUVD_KEV", "CISA_KEV")
    assert p1.risk_tier is RiskTier.P1_CRITICAL_NON_KEV
    assert p2.risk_tier is RiskTier.P2_STANDARD

    # CycloneDX VEX invariants enforced on construction AND triage
    with pytest.raises(InvalidInputError, match="requires an explicit justification"):
        p0.with_triage(
            vex_state=VexState.NOT_AFFECTED,
            justification=None,
            detail="no justification",
            vex_document={},
        )
    with pytest.raises(InvalidInputError, match="justification is forbidden"):
        p0.with_triage(
            vex_state=VexState.EXPLOITABLE,
            justification=VexJustification.CODE_NOT_REACHABLE,
            detail="invalid combo",
            vex_document={},
        )
    with pytest.raises(InvalidInputError, match="justification is forbidden"):
        CraIncident(
            incident_id=p0.incident_id,
            release_id=p0.release_id,
            product_name=p0.product_name,
            release_version=p0.release_version,
            cve_id=p0.cve_id,
            euvd_id=p0.euvd_id,
            affected_purl=p0.affected_purl,
            risk_tier=p0.risk_tier,
            intel_sources=p0.intel_sources,
            summary=p0.summary,
            cvss_score=p0.cvss_score,
            deadlines=p0.deadlines,
            vex_state=VexState.RESOLVED,
            vex_justification=VexJustification.PROTECTED_AT_RUNTIME,
            vex_detail="",
            github_issue_url=None,
            vex_document={},
        )

    triaged = p0.with_triage(
        vex_state=VexState.NOT_AFFECTED,
        justification=VexJustification.CODE_NOT_REACHABLE,
        detail="Vulnerable function unused",
        vex_document={"bomFormat": "CycloneDX"},
    )
    assert triaged.vex_state is VexState.NOT_AFFECTED
    assert triaged.vex_justification is VexJustification.CODE_NOT_REACHABLE

    # Escalation P1 -> P0 resets Art. 14 deadlines & triggers alert
    later = now + timedelta(days=3)
    incoming_kev = correlate_release_vulnerabilities(
        release=active_rel,
        osv_matches=[OsvMatch(purl, CveId("CVE-2026-0002"), "GHSA-2", 9.4, "Now exploited")],
        euvd_kev_index={
            "CVE-2026-0002": KevEntry(
                CveId("CVE-2026-0002"),
                EuvdId("EUVD-2026-0002"),
                "ENISA_EUVD_KEV",
                9.6,
                "ENISA KEV escalated",
            )
        },
        cisa_kev_index={},
        detected_at=later,
    )[0]
    reconciled, should_alert = p1.reconcile_intelligence(
        incoming=incoming_kev, observed_at=later, refreshed_vex={"bomFormat": "CycloneDX"}
    )
    assert reconciled.risk_tier is RiskTier.P0_CRA_ART14_KEV
    assert reconciled.euvd_id == EuvdId("EUVD-2026-0002")
    assert reconciled.deadlines.detected_at == later
    assert should_alert is True
