"""End-to-End Supply-Chain Benchmark: CRA Art. 14 <60s VEX + Kyverno 100% Tamper Rejection."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "services" / "cra-correlator" / "src"))
sys.path.insert(0, str(REPO_ROOT / "tests" / "k8s_security" / "src"))

from cra_correlator.application.dtos import RegisterReleaseCommand  # noqa: E402
from cra_correlator.application.use_cases import (  # noqa: E402
    ExportIncidentVexUseCase,
    GetPostureSummaryUseCase,
    RegisterReleaseUseCase,
    RunCorrelationUseCase,
)
from cra_correlator.domain import (  # noqa: E402
    CveId,
    EuvdId,
    KevEntry,
    OsvMatch,
    Purl,
)
from cra_correlator.infrastructure.persistence import (  # noqa: E402
    SqlAlchemyIncidentRepository,
    SqlAlchemyReleaseRepository,
    create_correlator_engine,
)
from k8s_security_validator.application import (  # noqa: E402
    AuditClusterSecurityUseCase,
    EvaluateAdmissionFixtureUseCase,
)
from k8s_security_validator.infrastructure import (  # noqa: E402
    FilesystemManifestRepository,
    InMemoryAttestationRegistry,
)


class _BenchmarkEuvdFeed:
    def fetch_kev_entries(self) -> list[KevEntry]:
        return [
            KevEntry(
                cve_id=CveId("CVE-2026-44102"),
                euvd_id=EuvdId("EUVD-2026-44102"),
                source="ENISA_EUVD",
                cvss_score=9.8,
                summary="Actively exploited X.509 certificate chain validation bypass",
            )
        ]


class _BenchmarkCisaFeed:
    def fetch_kev_entries(self) -> list[KevEntry]:
        return [
            KevEntry(
                cve_id=CveId("CVE-2026-44102"),
                euvd_id=None,
                source="CISA_KEV",
                cvss_score=9.8,
                summary="Confirmed active exploitation in CISA KEV catalog",
            )
        ]


class _BenchmarkOsvFeed:
    def query_batch(self, purls: list[Purl]) -> list[OsvMatch]:
        matches: list[OsvMatch] = []
        for purl in purls:
            if "cryptography@43.0.0" in purl.value:
                matches.append(
                    OsvMatch(
                        purl=purl,
                        cve_id=CveId("CVE-2026-44102"),
                        osv_id="GHSA-bench-44102",
                        cvss_score=9.8,
                        summary="Actively exploited cryptography dependency vulnerability",
                    )
                )
        return matches


class _BenchmarkIssueTracker:
    def __init__(self) -> None:
        self.opened: list[str] = []

    def open_article14_issue(self, incident: Any) -> str:
        url = (
            f"https://github.com/jaisato/cra-shield-agentguard/issues/art14-{incident.cve_id.value}"
        )
        self.opened.append(url)
        return url


def run_benchmark(output_path: Path) -> dict[str, Any]:
    """Time CRA Art. 14 correlation + VEX generation and audit all Kyverno fixtures."""
    now = datetime.now(UTC)

    # 1. Measure CRA Correlator pipeline (SBOM -> Dual-Intel KEV -> Art. 14 Alert -> VEX)
    with tempfile.TemporaryDirectory(prefix="cra-supply-chain-bench-") as tmp_dir:
        db_url = f"sqlite:///{Path(tmp_dir) / 'bench.db'}"
        engine = create_correlator_engine(db_url)
        release_repo = SqlAlchemyReleaseRepository(engine)
        incident_repo = SqlAlchemyIncidentRepository(engine)
        tracker = _BenchmarkIssueTracker()

        try:
            started = time.perf_counter()
            RegisterReleaseUseCase(release_repo).execute(
                RegisterReleaseCommand(
                    product_name="cra-shield-target-agent",
                    release_version="v1.0.0",
                    image_digest="sha256:" + "a" * 64,
                    released_at_iso="2026-09-11T00:00:00Z",
                    support_until_iso="2029-09-11T00:00:00Z",
                    signature_verified=True,
                    sbom_document={
                        "bomFormat": "CycloneDX",
                        "specVersion": "1.6",
                        "components": [
                            {
                                "name": "cryptography",
                                "version": "43.0.0",
                                "purl": "pkg:pypi/cryptography@43.0.0",
                            },
                            {
                                "name": "fastapi",
                                "version": "0.115.0",
                                "purl": "pkg:pypi/fastapi@0.115.0",
                            },
                        ],
                    },
                    evidence_json={
                        "cosign_verified": True,
                        "rekor_log_index": 14829012,
                        "sbom_format": "CycloneDX-1.6",
                    },
                )
            )
            corr_report = RunCorrelationUseCase(
                release_repo=release_repo,
                incident_repo=incident_repo,
                euvd_intel=_BenchmarkEuvdFeed(),
                cisa_intel=_BenchmarkCisaFeed(),
                osv_intel=_BenchmarkOsvFeed(),
                issue_tracker=tracker,
            ).execute(now=now)
            incident_id = corr_report.incident_ids[0]
            vex_doc = ExportIncidentVexUseCase(incident_repo).execute(incident_id)
            posture = GetPostureSummaryUseCase(release_repo, incident_repo).execute(now=now)
            correlator_elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
        finally:
            engine.dispose()

    # 2. Measure real Kyverno admission policy enforcement across all 6 Pod fixtures
    manifest_repo = FilesystemManifestRepository(REPO_ROOT / "infra" / "k8s")
    cluster_violations = AuditClusterSecurityUseCase(manifest_repo).execute()
    good_image = (
        "ghcr.io/jaisato/cra-shield-target-agent:v0.1.0@"
        "sha256:3333333333333333333333333333333333333333333333333333333333333333"
    )
    registry = InMemoryAttestationRegistry(
        signed_images={good_image},
        attested_images={good_image},
    )
    evaluator = EvaluateAdmissionFixtureUseCase(manifest_repo, registry)

    adverse_fixtures = [
        "bad-unsigned-pod.yaml",
        "bad-unsigned-ghcr-pod.yaml",
        "bad-root-pod.yaml",
        "bad-container-override-pod.yaml",
        "bad-mutable-tag-pod.yaml",
    ]
    fixture_results: dict[str, dict[str, Any]] = {}
    rejected_adverse = 0
    for fname in adverse_fixtures:
        verdict = evaluator.execute(fname)
        fixture_results[fname] = {
            "admitted": verdict.admitted,
            "violations": list(verdict.violations),
        }
        if not verdict.admitted:
            rejected_adverse += 1

    good_verdict = evaluator.execute("good-signed-pod.yaml")
    fixture_results["good-signed-pod.yaml"] = {
        "admitted": good_verdict.admitted,
        "violations": list(good_verdict.violations),
    }

    rejection_rate_pct = round((rejected_adverse / len(adverse_fixtures)) * 100.0, 2)
    sla_passed = (
        correlator_elapsed_ms < 60_000.0
        and corr_report.art14_kev_alerts_triggered == 1
        and vex_doc.get("bomFormat") == "CycloneDX"
        and vex_doc.get("specVersion") == "1.6"
        and rejection_rate_pct == 100.0
        and good_verdict.admitted
        and len(cluster_violations) == 0
    )

    result = {
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sla_passed": sla_passed,
        "cra_art14_pipeline": {
            "elapsed_ms": correlator_elapsed_ms,
            "sla_max_seconds": 60,
            "art14_alerts_triggered": corr_report.art14_kev_alerts_triggered,
            "open_art14_kev_count": posture.open_art14_kev_count,
            "vex_bom_format": vex_doc.get("bomFormat"),
            "vex_spec_version": vex_doc.get("specVersion"),
            "vex_vulnerability_id": vex_doc["vulnerabilities"][0]["id"],
            "github_issue_url": tracker.opened[0] if tracker.opened else None,
        },
        "kyverno_admission_control": {
            "cluster_manifest_violations": len(cluster_violations),
            "adverse_fixtures_tested": len(adverse_fixtures),
            "adverse_fixtures_rejected": rejected_adverse,
            "tamper_rejection_rate_pct": rejection_rate_pct,
            "good_signed_pod_admitted": good_verdict.admitted,
            "fixtures": fixture_results,
        },
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Supply-Chain E2E & Kyverno Benchmark")
    parser.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "benchmarks" / "supply-chain-e2e" / "results.json",
    )
    args = parser.parse_args()
    res = run_benchmark(args.output)
    elapsed_ms = res["cra_art14_pipeline"]["elapsed_ms"]
    rej_pct = res["kyverno_admission_control"]["tamper_rejection_rate_pct"]
    print(
        f"Supply-Chain E2E Benchmark: "
        f"CRA Art.14 + CycloneDX 1.6 VEX={elapsed_ms:.3f}ms (<60s) | "
        f"Kyverno Tamper Rejection={rej_pct:.1f}% | "
        f"SLA={'PASS' if res['sla_passed'] else 'FAIL'}"
    )
    return 0 if res["sla_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
