"""Tests for cra-evidence-cli (Hexagonal boundaries, SARIF 2.1.0, AIBOM, fail-closed CLI)."""

from __future__ import annotations

import ast
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from cra_evidence_cli.application import (
    BuildAibomUseCase,
    GenerateCraEvidenceUseCase,
    ParseSarifSummaryUseCase,
)
from cra_evidence_cli.domain import (
    AibomMetadata,
    CraEvidenceBundle,
    SbomMetadata,
    ScanSummary,
    add_calendar_months,
)
from cra_evidence_cli.infrastructure.cli import _load_sarif_strict, main
from cra_evidence_cli.infrastructure.schema_validator import JsonSchemaEvidenceValidator

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_PATH = REPO_ROOT / "schemas" / "cra-evidence.schema.json"
SRC_ROOT = Path(__file__).resolve().parents[1] / "src" / "cra_evidence_cli"
ALLOWED_STDLIB = sys.stdlib_module_names | {"__future__", "cra_evidence_cli"}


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


def test_hexagonal_dependency_boundaries_for_domain_and_application() -> None:
    _assert_layer_imports(
        SRC_ROOT / "domain",
        ("cra_evidence_cli.application", "cra_evidence_cli.infrastructure"),
    )
    _assert_layer_imports(SRC_ROOT / "application", ("cra_evidence_cli.infrastructure",))


def test_add_calendar_months_clamps_month_end_leap_years_and_bounds() -> None:
    assert add_calendar_months(datetime(2026, 1, 31, 12, 0, tzinfo=UTC), 1) == datetime(
        2026, 2, 28, 12, 0, tzinfo=UTC
    )
    assert add_calendar_months(datetime(2028, 1, 31, 12, 0, tzinfo=UTC), 1) == datetime(
        2028, 2, 29, 12, 0, tzinfo=UTC
    )
    assert add_calendar_months(datetime(2026, 11, 20, 0, 0, tzinfo=UTC), 24) == datetime(
        2028, 11, 20, 0, 0, tzinfo=UTC
    )
    with pytest.raises(ValueError, match="between 1 and 120"):
        add_calendar_months(datetime(2026, 1, 1, tzinfo=UTC), 0)
    with pytest.raises(ValueError, match="between 1 and 120"):
        add_calendar_months(datetime(2026, 1, 1, tzinfo=UTC), 121)


def test_domain_value_objects_and_aggregate_enforce_invariants() -> None:
    with pytest.raises(ValueError, match="must be >= 0"):
        ScanSummary(critical=-1)
    with pytest.raises(ValueError, match="Unsupported CycloneDX"):
        SbomMetadata(spec_version="1.4", sha256="a" * 64, component_count=1)
    with pytest.raises(ValueError, match="Invalid SBOM sha256"):
        SbomMetadata(spec_version="1.6", sha256="bad", component_count=1)
    with pytest.raises(ValueError, match="component_count"):
        SbomMetadata(spec_version="1.6", sha256="a" * 64, component_count=-1)
    with pytest.raises(ValueError, match="Invalid AIBOM sha256"):
        AibomMetadata(sha256="short", models=(), prompt_hashes=())
    with pytest.raises(ValueError, match="Invalid prompt hash"):
        AibomMetadata(sha256="a" * 64, models=("m",), prompt_hashes=("not-sha",))

    valid_sbom = SbomMetadata("1.6", "b" * 64, 5)
    base_kwargs = {
        "product_name": "cra-svc",
        "release_version": "v1.0.0",
        "released_at": datetime(2026, 11, 20, tzinfo=UTC),
        "support_months": 24,
        "contact_email": "sec@jasato.com",
        "oci_reference": "ghcr.io/jaisato/svc:v1.0.0",
        "digest": "sha256:" + "a" * 64,
        "platforms": ("linux/amd64",),
        "sbom": valid_sbom,
        "aibom": None,
        "oidc_issuer": "https://token.actions.githubusercontent.com",
        "certificate_identity": "https://github.com/jaisato/cra-shield-agentguard",
        "rekor_log_id": None,
        "signature_verified": True,
        "sarif_generated": True,
        "semgrep": ScanSummary(),
        "checkov": ScanSummary(),
        "trivy": ScanSummary(),
    }

    for field, bad_val, err_match in (
        ("product_name", "x", "between 2 and 120"),
        ("release_version", "invalid", "release_version"),
        ("released_at", datetime(2026, 11, 20), "timezone-aware"),
        ("support_months", 121, "between 1 and 120"),
        ("digest", "md5:1234", "Invalid OCI digest"),
        ("platforms", (), "at least one architecture"),
        ("platforms", ("windows/amd64",), "Unsupported platform"),
    ):
        with pytest.raises(ValueError, match=err_match):
            CraEvidenceBundle(**{**base_kwargs, field: bad_val})


def test_parse_sarif_summary_handles_scores_nan_default_config_and_malformed() -> None:
    parser = ParseSarifSummaryUseCase()
    assert parser.execute({"runs": "not-a-list"}) == ScanSummary()

    sarif = {
        "runs": [
            "skip-non-dict",
            {"results": "not-a-list"},
            {
                "tool": {
                    "driver": {
                        "rules": [
                            "not-a-dict",
                            {"id": 123},
                            {"id": "R-CRIT", "properties": {"security-severity": "9.8"}},
                            {"id": "R-HIGH", "properties": {"security-severity": "7.5"}},
                            {"id": "R-MED", "properties": {"security-severity": "5.0"}},
                            {"id": "R-LOW", "properties": {"security-severity": "2.1"}},
                            {
                                "id": "R-DEFAULT-ERR",
                                "defaultConfiguration": {"level": "error"},
                            },
                            {
                                "id": "R-NAN",
                                "properties": {"security-severity": "nan"},
                                "defaultConfiguration": {"level": "error"},
                            },
                            {"id": "R-BOOL", "properties": {"security-severity": True}},
                        ]
                    }
                },
                "results": [
                    "skip-non-dict",
                    {"ruleId": "R-CRIT"},
                    {"ruleId": "R-HIGH"},
                    {"ruleId": "R-MED"},
                    {"ruleId": "R-LOW"},
                    {"ruleId": "R-DEFAULT-ERR"},
                    {"ruleId": "R-NAN"},
                    {"ruleId": "INLINE", "properties": {"security-severity": "9.1"}},
                    {
                        "ruleId": "BADPROP",
                        "properties": {"security-severity": "bad"},
                        "level": "error",
                    },
                    {"ruleId": "WARN-ONLY", "level": "warning"},
                    {"ruleId": "NOTE-ONLY", "level": "note"},
                ],
            },
        ]
    }
    # critical: R-CRIT + INLINE = 2
    # high: R-HIGH + R-DEFAULT-ERR + R-NAN (falls back to error) + BADPROP = 4
    # medium: R-MED + WARN-ONLY = 2
    # low: R-LOW + NOTE-ONLY = 2
    assert parser.execute(sarif) == ScanSummary(critical=2, high=4, medium=2, low=2)


def test_build_aibom_and_generate_evidence_fail_closed_via_cli(tmp_path: Path) -> None:
    manifest_src = REPO_ROOT / "services" / "target-agent" / "aibom-manifest.yaml"
    aibom_out = tmp_path / "nested" / "aibom.cdx.json"

    assert (
        main(
            [
                "build-aibom",
                "--manifest",
                str(manifest_src),
                "--release-version",
                "v0.1.0",
                "--output",
                str(aibom_out),
            ]
        )
        == 0
    )
    aibom_doc = json.loads(aibom_out.read_text(encoding="utf-8"))
    assert aibom_doc["bomFormat"] == "CycloneDX"
    assert aibom_doc["specVersion"] == "1.6"

    # Empty/null YAML sections handled safely
    empty_aibom = BuildAibomUseCase().execute(
        {"service": "svc", "models": None, "ml_libraries": None, "prompts": None},
        release_version="v1.0.0",
    )
    assert empty_aibom["components"] == []

    # Invalid YAML manifest raises ValueError
    bad_manifest = tmp_path / "bad.yaml"
    bad_manifest.write_text("- list-not-map\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Expected YAML mapping"):
        main(
            [
                "build-aibom",
                "--manifest",
                str(bad_manifest),
                "--release-version",
                "v0.1.0",
                "--output",
                str(aibom_out),
            ]
        )

    # Strict SARIF loader fails closed on missing or non-dict files
    assert _load_sarif_strict(None) is None
    with pytest.raises(FileNotFoundError):
        _load_sarif_strict(str(tmp_path / "missing.sarif"))
    non_dict_sarif = tmp_path / "list.sarif"
    non_dict_sarif.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="Expected JSON object"):
        _load_sarif_strict(str(non_dict_sarif))

    sbom_path = tmp_path / "sbom.cdx.json"
    sbom_path.write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "a"}]}),
        encoding="utf-8",
    )
    semgrep_path = tmp_path / "semgrep.sarif"
    checkov_path = tmp_path / "checkov.sarif"
    trivy_path = tmp_path / "trivy.sarif"
    semgrep_path.write_text(
        json.dumps({"runs": [{"results": [{"ruleId": "py.sec", "level": "warning"}]}]}),
        encoding="utf-8",
    )
    checkov_path.write_text(json.dumps({"runs": []}), encoding="utf-8")
    trivy_path.write_text(json.dumps({"runs": []}), encoding="utf-8")

    # Missing explicit --aibom fails closed
    with pytest.raises(FileNotFoundError, match="AIBOM file not found"):
        main(
            [
                "generate-evidence",
                "--schema",
                str(SCHEMA_PATH),
                "--product-name",
                "cra-shield-target-agent",
                "--release-version",
                "v0.1.0",
                "--contact-email",
                "security@jasato.com",
                "--oci-reference",
                "ghcr.io/jaisato/cra-shield-target-agent:v0.1.0",
                "--digest",
                "sha256:" + "1" * 64,
                "--sbom",
                str(sbom_path),
                "--aibom",
                str(tmp_path / "missing-aibom.json"),
                "--certificate-identity",
                "https://github.com/jaisato/cra-shield-agentguard/.github/workflows/reusable-cra-supply-chain.yml@refs/tags/v0.1.0",
                "--output",
                str(tmp_path / "out.json"),
            ]
        )

    # Valid full CLI execution with all 3 SARIF files + AIBOM + Rekor log ID
    ev_out = tmp_path / "nested" / "cra-evidence.json"
    assert (
        main(
            [
                "generate-evidence",
                "--schema",
                str(SCHEMA_PATH),
                "--product-name",
                "cra-shield-target-agent",
                "--release-version",
                "v0.1.0",
                "--support-months",
                "24",
                "--contact-email",
                "security@jasato.com",
                "--oci-reference",
                "ghcr.io/jaisato/cra-shield-target-agent:v0.1.0",
                "--digest",
                "sha256:" + "1" * 64,
                "--platforms",
                "linux/amd64,linux/arm64",
                "--sbom",
                str(sbom_path),
                "--aibom",
                str(aibom_out),
                "--certificate-identity",
                "https://github.com/jaisato/cra-shield-agentguard/.github/workflows/reusable-cra-supply-chain.yml@refs/tags/v0.1.0",
                "--rekor-log-id",
                "rekor-entry-123",
                "--signature-verified",
                "--semgrep-sarif",
                str(semgrep_path),
                "--checkov-sarif",
                str(checkov_path),
                "--trivy-sarif",
                str(trivy_path),
                "--output",
                str(ev_out),
            ]
        )
        == 0
    )
    evidence = json.loads(ev_out.read_text(encoding="utf-8"))
    assert evidence["security_scans"]["sarif_generated"] is True
    assert evidence["security_scans"]["semgrep"]["medium"] == 1
    assert evidence["signature"]["rekor_log_id"] == "rekor-entry-123"


def test_generate_evidence_rejects_bad_sbom_aibom_and_reports_sarif_false() -> None:
    validator = JsonSchemaEvidenceValidator(SCHEMA_PATH)
    use_case = GenerateCraEvidenceUseCase(validator)

    null_comp_sbom = json.dumps(
        {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": None}
    ).encode()
    res = use_case.execute(
        product_name="cra-shield-mcp-server",
        release_version="v0.1.0",
        support_months=24,
        contact_email="security@jasato.com",
        oci_reference="ghcr.io/jaisato/cra-shield-mcp-server:v0.1.0",
        digest="sha256:" + "2" * 64,
        platforms=["linux/amd64"],
        sbom_bytes=null_comp_sbom,
        aibom_bytes=None,
        oidc_issuer="https://token.actions.githubusercontent.com",
        certificate_identity="https://github.com/jaisato/cra-shield-agentguard",
        rekor_log_id=None,
        signature_verified=False,
        semgrep_sarif=None,
        checkov_sarif=None,
        trivy_sarif=None,
    )
    assert res["sbom"]["spec_version"] == "1.5"
    assert res["sbom"]["component_count"] == 0
    assert res["security_scans"]["sarif_generated"] is False

    # Unsupported SBOM specVersion (1.4) MUST NOT be silently coerced
    bad_spec_sbom = json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.4"}).encode()
    with pytest.raises(ValueError, match="Unsupported CycloneDX spec_version"):
        use_case.execute(
            product_name="cra-shield-mcp-server",
            release_version="v0.1.0",
            support_months=24,
            contact_email="security@jasato.com",
            oci_reference="ghcr.io/jaisato/cra-shield-mcp-server:v0.1.0",
            digest="sha256:" + "2" * 64,
            platforms=["linux/amd64"],
            sbom_bytes=bad_spec_sbom,
            aibom_bytes=None,
            oidc_issuer="https://token.actions.githubusercontent.com",
            certificate_identity="https://github.com/jaisato/cra-shield-agentguard",
            rekor_log_id=None,
            signature_verified=True,
            semgrep_sarif={"runs": []},
            checkov_sarif={"runs": []},
            trivy_sarif={"runs": []},
        )

    # Non-CycloneDX SBOM, non-list components, bad AIBOM, and schema error
    for bad_sbom, bad_aibom, email, err_match in (
        (b'{"bomFormat": "SPDX"}', None, "sec@jasato.com", "bomFormat == 'CycloneDX'"),
        (
            b'{"bomFormat": "CycloneDX", "specVersion": "1.6", "components": "bad"}',
            None,
            "sec@jasato.com",
            "JSON array or null",
        ),
        (null_comp_sbom, b'{"bomFormat": "OTHER"}', "sec@jasato.com", "AIBOM must be"),
        (null_comp_sbom, None, "not-an-email", "failed schema validation"),
    ):
        with pytest.raises(ValueError, match=err_match):
            use_case.execute(
                product_name="cra-shield-mcp-server",
                release_version="v0.1.0",
                support_months=24,
                contact_email=email,
                oci_reference="ghcr.io/jaisato/cra-shield-mcp-server:v0.1.0",
                digest="sha256:" + "2" * 64,
                platforms=["linux/amd64"],
                sbom_bytes=bad_sbom,
                aibom_bytes=bad_aibom,
                oidc_issuer="https://token.actions.githubusercontent.com",
                certificate_identity="https://github.com/jaisato/cra-shield-agentguard",
                rekor_log_id=None,
                signature_verified=True,
                semgrep_sarif={"runs": []},
                checkov_sarif={"runs": []},
                trivy_sarif={"runs": []},
            )
