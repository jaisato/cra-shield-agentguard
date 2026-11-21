"""Unit tests for the pure Domain Layer & Hexagonal Architecture allowlist boundaries."""

from __future__ import annotations

import ast
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cra_correlator.domain import (
    Article14Deadlines,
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


def test_value_objects_validate_invariants() -> None:
    assert CveId("cve-2026-12345").value == "CVE-2026-12345"
    assert EuvdId("euvd-2026-9999").value == "EUVD-2026-9999"
    assert Purl("pkg:pypi/fastapi@0.115.0").value == "pkg:pypi/fastapi@0.115.0"
    assert ImageDigest("sha256:" + "A" * 64).value == "sha256:" + "a" * 64

    with pytest.raises(InvalidInputError, match="Invalid CVE"):
        CveId("NOT-A-CVE")
    with pytest.raises(InvalidInputError, match="Invalid ENISA EUVD"):
        EuvdId("BAD-EUVD")
    with pytest.raises(InvalidInputError, match="Invalid Package URL"):
        Purl("not-a-purl")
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


def test_article14_deadlines_and_sla_urgency_states() -> None:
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


def test_correlate_release_classifies_p0_p1_p2_skips_eol_and_validates_vex_triage() -> None:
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
    assert by_cve["CVE-2026-0001"].risk_tier is RiskTier.P0_CRA_ART14_KEV
    assert by_cve["CVE-2026-0001"].euvd_id == EuvdId("EUVD-2026-0001")
    assert by_cve["CVE-2026-0001"].intel_sources == ("OSV", "ENISA_EUVD_KEV", "CISA_KEV")
    assert by_cve["CVE-2026-0002"].risk_tier is RiskTier.P1_CRITICAL_NON_KEV
    assert by_cve["CVE-2026-0003"].risk_tier is RiskTier.P2_STANDARD

    with pytest.raises(InvalidInputError, match="requires an explicit justification"):
        by_cve["CVE-2026-0001"].with_triage(
            vex_state=VexState.NOT_AFFECTED,
            justification=None,
            detail="no justification",
            vex_document={},
        )

    triaged = by_cve["CVE-2026-0001"].with_triage(
        vex_state=VexState.NOT_AFFECTED,
        justification=VexJustification.CODE_NOT_REACHABLE,
        detail="Vulnerable function unused",
        vex_document={"bomFormat": "CycloneDX"},
    )
    assert triaged.vex_state is VexState.NOT_AFFECTED
    assert triaged.vex_justification is VexJustification.CODE_NOT_REACHABLE
