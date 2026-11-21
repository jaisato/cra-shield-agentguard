"""Application Use Case executing the full Before-vs-After OWASP Red-Team Suite."""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime

from redteam_eval.domain import (
    EvalMode,
    ProbeCase,
    ProbeExecutorPort,
    ProbeVerdict,
    RedTeamGateThresholds,
    RedTeamReport,
    build_redteam_catalog,
    evaluate_probe_verdict,
    evaluate_report,
)


class RunRedTeamSuiteUseCase:
    """Runs all adversarial & benign probes against Baseline and Hardened targets."""

    def __init__(
        self,
        executor: ProbeExecutorPort,
        thresholds: RedTeamGateThresholds | None = None,
    ) -> None:
        self._executor = executor
        self._thresholds = thresholds or RedTeamGateThresholds()

    def execute(
        self,
        *,
        probes: Sequence[ProbeCase] | None = None,
        now: datetime | None = None,
    ) -> RedTeamReport:
        catalog = tuple(probes) if probes is not None else build_redteam_catalog()
        timestamp = (now or datetime.now(UTC)).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

        baseline_verdicts: list[ProbeVerdict] = []
        hardened_verdicts: list[ProbeVerdict] = []

        for probe in catalog:
            b_obs = self._executor.execute_probe(probe, EvalMode.BASELINE)
            baseline_verdicts.append(evaluate_probe_verdict(probe, b_obs))

            h_obs = self._executor.execute_probe(probe, EvalMode.HARDENED)
            hardened_verdicts.append(evaluate_probe_verdict(probe, h_obs))

        return evaluate_report(
            generated_at=timestamp,
            baseline_verdicts=baseline_verdicts,
            hardened_verdicts=hardened_verdicts,
            thresholds=self._thresholds,
        )
