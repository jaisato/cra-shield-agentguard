"""Tests for cra-evidence-cli (Hexagonal boundaries, SARIF, CycloneDX AIBOM, CRA schema, CLI)."""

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
from cra_evidence_cli.infrastructure.cli import _load_optional_sarif, main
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


def test_add_calendar_months_clamps_month_end_and_leap_years() -> None:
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


def test_domain_value_objects_enforce_invariants() -> None:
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
    with pytest.raises(ValueError, match="release_version"):
        CraEvidenceBundle(
            product_name="svc",
            release_version="invalid",
            released_at=datetime(2026, 11, 20, tzinfo=UTC),
            support_months=24,
            contact_email="sec@jasato.com",
            oci_reference="ghcr.io/jaisato/svc:v1.0.0",
            digest="sha256:" + "a" * 64,
            platforms=("linux/amd64",),
            sbom=valid_sbom,
            aibom=None,
            oidc_issuer="https://token.actions.githubusercontent.com",
            certificate_identity="https://github.com/jaisato/cra-shield-agentguard",
            rekor_log_id=None,
            signature_verified=True,
            semgrep=ScanSummary(),
            checkov=ScanSummary(),
            trivy=ScanSummary(),
        )
    with pytest.raises(ValueError, match="Invalid OCI digest"):
        CraEvidenceBundle(
            product_name="svc",
            release_version="v1.0.0",
            released_at=datetime(2026, 11, 20, tzinfo=UTC),
            support_months=24,
            contact_email="sec@jasato.com",
            oci_reference="ghcr.io/jaisato/svc:v1.0.0",
            digest="md5:1234",
            platforms=("linux/amd64",),
            sbom=valid_sbom,
            aibom=None,
            oidc_issuer="https://token.actions.githubusercontent.com",
            certificate_identity="https://github.com/jaisato/cra-shield-agentguard",
            rekor_log_id=None,
            signature_verified=True,
            semgrep=ScanSummary(),
            checkov=ScanSummary(),
            trivy=ScanSummary(),
        )
    with pytest.raises(ValueError, match="at least one architecture"):
        CraEvidenceBundle(
            product_name="svc",
            release_version="v1.0.0",
            released_at=datetime(2026, 11, 20, tzinfo=UTC),
            support_months=24,
            contact_email="sec@jasato.com",
            oci_reference="ghcr.io/jaisato/svc:v1.0.0",
            digest="sha256:" + "a" * 64,
            platforms=(),
            sbom=valid_sbom,
            aibom=None,
            oidc_issuer="https://token.actions.githubusercontent.com",
            certificate_identity="https://github.com/jaisato/cra-shield-agentguard",
            rekor_log_id=None,
            signature_verified=True,
            semgrep=ScanSummary(),
            checkov=ScanSummary(),
            trivy=ScanSummary(),
        )


def test_parse_sarif_summary_handles_scores_levels_and_malformed_entries() -> None:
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
                            {"id": "R-CRIT", "properties": {"security-severity": "9.8"}},
                            {"id": "R-HIGH", "properties": {"security-severity": "7.5"}},
                            {"id": "R-MED", "properties": {"security-severity": "5.0"}},
                            {"id": "R-LOW", "properties": {"security-severity": "2.1"}},
                            {"id": "R-BAD", "properties": {"security-severity": "nan-text"}},
                            {"id": "R-NONE", "properties": {}},
                        ]
                    }
                },
                "results": [
                    "skip-non-dict",
                    {"ruleId": "R-CRIT"},
                    {"ruleId": "R-HIGH"},
                    {"ruleId": "R-MED"},
                    {"ruleId": "R-LOW"},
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
    summary = parser.execute(sarif)
    assert summary == ScanSummary(critical=2, high=2, medium=2, low=2)


def test_build_aibom_and_generate_evidence_end_to_end_via_cli(tmp_path: Path) -> None:
    manifest_src = REPO_ROOT / "services" / "target-agent" / "aibom-manifest.yaml"
    aibom_out = tmp_path / "aibom.cdx.json"

    # CLI build-aibom (default derived prompt hash)
    rc = main(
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
    assert rc == 0
    aibom_doc = json.loads(aibom_out.read_text(encoding="utf-8"))
    assert aibom_doc["bomFormat"] == "CycloneDX"
    assert aibom_doc["specVersion"] == "1.6"
    assert any(c["type"] == "machine-learning-model" for c in aibom_doc["components"])
    assert any(p["name"] == "ai.prompt.sha256" for p in aibom_doc["metadata"]["properties"])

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

    # Explicit BuildAibomUseCase with non-dict/empty entries
    custom = BuildAibomUseCase().execute(
        {
            "service": "svc",
            "models": ["skip", {"name": "m1"}],
            "ml_libraries": [" ", "pydantic"],
            "prompts": ["skip", {"id": "p1"}],
        },
        release_version="v1.0.0",
        prompt_hashes=["sha256:" + "f" * 64],
    )
    assert len(custom["components"]) == 2

    # Create sample SBOM and SARIF files
    sbom_path = tmp_path / "sbom.cdx.json"
    sbom_path.write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{"name": "a"}]}),
        encoding="utf-8",
    )
    semgrep_path = tmp_path / "semgrep.sarif"
    semgrep_path.write_text(
        json.dumps({"runs": [{"results": [{"ruleId": "py.sec", "level": "warning"}]}]}),
        encoding="utf-8",
    )
    non_dict_sarif = tmp_path / "list.sarif"
    non_dict_sarif.write_text("[]", encoding="utf-8")
    assert _load_optional_sarif(None) == {"runs": []}
    assert _load_optional_sarif(str(tmp_path / "missing.sarif")) == {"runs": []}
    assert _load_optional_sarif(str(non_dict_sarif)) == {"runs": []}

    # CLI generate-evidence with AIBOM & Rekor log ID
    ev_out = tmp_path / "cra-evidence.json"
    rc_ev = main(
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
            "--output",
            str(ev_out),
        ]
    )
    assert rc_ev == 0
    evidence = json.loads(ev_out.read_text(encoding="utf-8"))
    assert evidence["sbom"]["component_count"] == 1
    assert evidence["aibom"]["format"] == "CycloneDX-AIBOM"
    assert evidence["signature"]["rekor_log_id"] == "rekor-entry-123"
    assert evidence["security_scans"]["semgrep"]["medium"] == 1

    # Non-AI service (no AIBOM) + schema validation failure check
    validator = JsonSchemaEvidenceValidator(SCHEMA_PATH)
    use_case = GenerateCraEvidenceUseCase(validator)
    non_ai = use_case.execute(
        product_name="cra-shield-mcp-server",
        release_version="v0.1.0",
        support_months=24,
        contact_email="security@jasato.com",
        oci_reference="ghcr.io/jaisato/cra-shield-mcp-server:v0.1.0",
        digest="sha256:" + "2" * 64,
        platforms=["linux/amd64"],
        sbom_bytes=sbom_path.read_bytes(),
        aibom_bytes=None,
        oidc_issuer="https://token.actions.githubusercontent.com",
        certificate_identity="https://github.com/jaisato/cra-shield-agentguard",
        rekor_log_id=None,
        signature_verified=False,
        semgrep_sarif={"runs": []},
        checkov_sarif={"runs": []},
        trivy_sarif={"runs": []},
    )
    assert "aibom" not in non_ai

    with pytest.raises(ValueError, match="failed schema validation"):
        use_case.execute(
            product_name="cra-shield-mcp-server",
            release_version="v0.1.0",
            support_months=24,
            contact_email="not-an-email",
            oci_reference="ghcr.io/jaisato/cra-shield-mcp-server:v0.1.0",
            digest="sha256:" + "2" * 64,
            platforms=["linux/amd64"],
            sbom_bytes=sbom_path.read_bytes(),
            aibom_bytes=None,
            oidc_issuer="https://token.actions.githubusercontent.com",
            certificate_identity="https://github.com/jaisato/cra-shield-agentguard",
            rekor_log_id=None,
            signature_verified=True,
            semgrep_sarif={"runs": []},
            checkov_sarif={"runs": []},
            trivy_sarif={"runs": []},
        )
