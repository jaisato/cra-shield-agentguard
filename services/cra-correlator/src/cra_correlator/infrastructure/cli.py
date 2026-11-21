"""CLI Inbound Adapter for scheduled daily CRA/NIS2 vulnerability correlation."""

from __future__ import annotations

import json

from cra_correlator.infrastructure.container import CraCorrelatorContainer, build_container


def run_daily_job(container: CraCorrelatorContainer | None = None) -> dict[str, object]:
    """Run one complete daily correlation cycle and return a structured JSON report."""
    owns = container is None
    ctx = container or build_container()
    try:
        report = ctx.run_correlation.execute()
        return {
            "releases_evaluated": report.releases_evaluated,
            "eol_releases_skipped": report.eol_releases_skipped,
            "purls_scanned": report.purls_scanned,
            "new_incidents_created": report.new_incidents_created,
            "art14_kev_alerts_triggered": report.art14_kev_alerts_triggered,
            "euvd_degraded": report.euvd_degraded,
            "cisa_degraded": report.cisa_degraded,
            "elapsed_ms": report.elapsed_ms,
            "incident_ids": list(report.incident_ids),
        }
    finally:
        if owns:
            ctx.close()


if __name__ == "__main__":  # pragma: no cover
    print(json.dumps(run_daily_job(), indent=2, sort_keys=True))
