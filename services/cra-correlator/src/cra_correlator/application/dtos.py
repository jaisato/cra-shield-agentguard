"""Application DTOs decoupled from HTTP and database models."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class RegisterReleaseCommand:
    """Inbound command registering a shipped release's SBOM and CRA evidence."""

    product_name: str
    release_version: str
    image_digest: str
    released_at_iso: str
    support_until_iso: str
    signature_verified: bool
    sbom_document: dict[str, Any]
    evidence_json: dict[str, Any]


@dataclass(frozen=True, slots=True)
class CorrelationRunReport:
    """Summary returned after correlating active supported releases against EUVD/OSV/KEV."""

    releases_evaluated: int
    eol_releases_skipped: int
    purls_scanned: int
    new_incidents_created: int
    escalated_to_art14_kev: int
    art14_kev_alerts_triggered: int
    alert_failures: int
    euvd_degraded: bool
    cisa_degraded: bool
    elapsed_ms: float
    incident_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class TriageVexCommand:
    """Inbound command updating VEX exploitability status for a CRA incident."""

    incident_id: str
    vex_state: str
    justification: str | None
    detail: str


@dataclass(frozen=True, slots=True)
class PostureSummaryDto:
    """Live CRA compliance posture snapshot for dashboards and API consumers."""

    generated_at: str
    active_release_count: int
    eol_release_count: int
    open_art14_kev_count: int
    releases: list[dict[str, Any]]
    incidents: list[dict[str, Any]]
