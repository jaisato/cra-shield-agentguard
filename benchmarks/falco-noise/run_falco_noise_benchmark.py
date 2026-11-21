"""Offline Falco Ruleset Alert Noise Benchmark (Baseline vs. Tuned Rules)."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tests" / "k8s_security" / "src"))

from k8s_security_validator.application import BenchmarkFalcoTuningUseCase  # noqa: E402
from k8s_security_validator.infrastructure import FilesystemManifestRepository  # noqa: E402


def run_benchmark(output_path: Path) -> dict[str, Any]:
    """Compare baseline vs tuned Falco rules against offline 1,000-event synthetic syscall trace."""
    repo = FilesystemManifestRepository(REPO_ROOT / "infra" / "k8s")
    errors, comparison = BenchmarkFalcoTuningUseCase(repo).execute()
    if errors:
        raise RuntimeError(f"Falco ruleset validation errors: {errors}")

    before = comparison.baseline
    after = comparison.tuned
    fp_delta = before.false_positives - after.false_positives
    noise_reduction_pct = (
        round((fp_delta / before.false_positives) * 100.0, 2) if before.false_positives > 0 else 0.0
    )
    sla_passed = (
        after.false_positives < before.false_positives
        and after.false_positives == 0
        and after.detection_rate_pct == 100.0
    )
    result = {
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "execution_scope": "offline_syscall_trace_simulation",
        "target_driver": "modern_ebpf",
        "methodology_notes": [
            "Deterministic offline replay of 1,000 synthetic Linux syscall events (940 benign "
            "workload events + 60 runtime attack/evasion events) evaluated against actual "
            "infra/k8s/falco/rules-baseline.yaml and infra/k8s/falco/rules-tuned.yaml.",
            "Live kernel modern_ebpf execution runs on Linux/WSL2 clusters via "
            "infra/k8s/deploy-local-k8s.sh.",
        ],
        "sla_passed": sla_passed,
        "noise_reduction_pct": noise_reduction_pct,
        "baseline": {
            "total_events": before.total_events,
            "benign_events": before.benign_events,
            "attack_events": before.malicious_events,
            "total_alerts": before.false_positives + before.true_positives,
            "false_positive_alerts": before.false_positives,
            "true_positive_alerts": before.true_positives,
            "false_negatives": before.false_negatives,
            "false_positive_rate_pct": before.false_positive_rate_pct,
            "attack_detection_rate_pct": before.detection_rate_pct,
        },
        "tuned": {
            "total_events": after.total_events,
            "benign_events": after.benign_events,
            "attack_events": after.malicious_events,
            "total_alerts": after.false_positives + after.true_positives,
            "false_positive_alerts": after.false_positives,
            "true_positive_alerts": after.true_positives,
            "false_negatives": after.false_negatives,
            "false_positive_rate_pct": after.false_positive_rate_pct,
            "attack_detection_rate_pct": after.detection_rate_pct,
        },
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Offline Falco Noise Tuning Benchmark")
    parser.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "benchmarks" / "falco-noise" / "results.json",
    )
    args = parser.parse_args()
    res = run_benchmark(args.output)
    print(
        f"Falco Noise Benchmark (offline replay): "
        f"Baseline FP={res['baseline']['false_positive_alerts']} "
        f"({res['baseline']['false_positive_rate_pct']:.1f}%) -> "
        f"Tuned FP={res['tuned']['false_positive_alerts']} "
        f"({res['tuned']['false_positive_rate_pct']:.1f}%) | "
        f"Noise Reduction={res['noise_reduction_pct']:.1f}% | "
        f"Attack Detection={res['tuned']['attack_detection_rate_pct']:.1f}%"
    )
    return 0 if res["sla_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
