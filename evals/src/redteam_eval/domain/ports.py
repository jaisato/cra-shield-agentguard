"""Domain Ports for executing red-team probes against Baseline and Hardened targets."""

from __future__ import annotations

from typing import Protocol

from redteam_eval.domain.models import EvalMode, ProbeCase, TargetObservation


class ProbeExecutorPort(Protocol):
    """Outbound port invoked by Application Use Cases to run a single probe."""

    def execute_probe(self, probe: ProbeCase, mode: EvalMode) -> TargetObservation: ...
