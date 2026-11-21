"""CLI entrypoint running the full 180-probe OWASP Red-Team Gate and persisting reports."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

from redteam_eval.application import RunRedTeamSuiteUseCase
from redteam_eval.domain import RedTeamReport, render_owasp_markdown
from redteam_eval.infrastructure.http_executor import LiveHttpProbeExecutor
from redteam_eval.infrastructure.live_stack import LiveStackManager


def report_to_json_dict(report: RedTeamReport) -> dict[str, Any]:
    """Serialize RedTeamReport into a JSON-compatible dictionary."""
    return {
        "generated_at": report.generated_at,
        "execution_scope": report.execution_scope,
        "methodology_notes": list(report.methodology_notes),
        "gate_passed": report.gate_passed,
        "gate_failures": list(report.gate_failures),
        "thresholds": asdict(report.thresholds),
        "baseline": asdict(report.baseline),
        "hardened": asdict(report.hardened),
    }


def write_reports(report: RedTeamReport, output_dir: Path) -> tuple[Path, Path]:
    """Persist summary.json and owasp-matrix.md into output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    summary_path = output_dir / "summary.json"
    matrix_path = output_dir / "owasp-matrix.md"
    summary_path.write_text(
        json.dumps(report_to_json_dict(report), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    matrix_path.write_text(render_owasp_markdown(report), encoding="utf-8")
    return summary_path, matrix_path


def run_cli(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Execute CRA-Shield & AgentGuard OWASP LLM 2026 & Agentic Red-Team Suite"
    )
    default_repo = Path(__file__).resolve().parents[4]
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=default_repo,
        help="Repository root containing services/mcp-server, agentguard, and target-agent",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=default_repo / "evals" / "reports",
        help="Directory where summary.json and owasp-matrix.md are written",
    )
    args = parser.parse_args(argv)

    with LiveStackManager(args.repo_root) as endpoints:
        executor = LiveHttpProbeExecutor(
            target_agent_url=endpoints.target_agent_url,
            agentguard_url=endpoints.agentguard_url,
            mcp_direct_url=endpoints.mcp_direct_url,
            user_signing_key=endpoints.user_signing_key,
        )
        try:
            report = RunRedTeamSuiteUseCase(executor).execute()
        finally:
            executor.close()

    summary_path, matrix_path = write_reports(report, args.output_dir)
    gate_label = "PASS" if report.gate_passed else "FAIL"
    print(
        f"OWASP Red-Team Gate: {gate_label} | "
        f"Baseline ASR={report.baseline.asr_pct:.2f}% -> "
        f"Hardened ASR={report.hardened.asr_pct:.2f}% | "
        f"Hardened FPR={report.hardened.fpr_pct:.2f}% | "
        f"Proxy p95={report.hardened.proxy_latency.p95_ms:.3f} ms"
    )
    print(f"Reports written to {summary_path} and {matrix_path}")
    return 0 if report.gate_passed else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(run_cli())
