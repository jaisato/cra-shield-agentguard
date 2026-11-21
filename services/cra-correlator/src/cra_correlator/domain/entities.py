"""Domain Entities & Aggregate Roots for CRA/NIS2 Surveillance & VEX Governance."""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from typing import Any

from cra_correlator.domain.exceptions import InvalidInputError
from cra_correlator.domain.value_objects import (
    Article14Deadlines,
    CveId,
    EuvdId,
    ImageDigest,
    Purl,
    RiskTier,
    SbomComponent,
    SupportWindow,
    VexJustification,
    VexState,
)


@dataclass(frozen=True, slots=True)
class ProductRelease:
    """Aggregate root representing a shipped software release and its SBOM inventory."""

    release_id: str
    product_name: str
    release_version: str
    image_digest: ImageDigest
    support_window: SupportWindow
    signature_verified: bool
    components: tuple[SbomComponent, ...]
    evidence_json: dict[str, Any]

    def is_supported(self, now: datetime) -> bool:
        return self.support_window.is_active(now)


@dataclass(frozen=True, slots=True)
class KevEntry:
    """Normalized Known Exploited Vulnerability record from ENISA EUVD or CISA KEV."""

    cve_id: CveId
    euvd_id: EuvdId | None
    source: str
    cvss_score: float | None
    summary: str


@dataclass(frozen=True, slots=True)
class OsvMatch:
    """Exact package-version vulnerability match resolved by OSV via PURL."""

    purl: Purl
    cve_id: CveId
    osv_id: str
    cvss_score: float | None
    summary: str


@dataclass(frozen=True, slots=True)
class CraIncident:
    """Aggregate root tracking an active CRA vulnerability finding, Art. 14 SLA, and VEX state."""

    incident_id: str
    release_id: str
    product_name: str
    release_version: str
    cve_id: CveId
    euvd_id: EuvdId | None
    affected_purl: Purl
    risk_tier: RiskTier
    intel_sources: tuple[str, ...]
    summary: str
    cvss_score: float | None
    deadlines: Article14Deadlines
    vex_state: VexState
    vex_justification: VexJustification | None
    vex_detail: str
    github_issue_url: str | None
    vex_document: dict[str, Any]

    def with_triage(
        self,
        *,
        vex_state: VexState,
        justification: VexJustification | None,
        detail: str,
        vex_document: dict[str, Any],
    ) -> CraIncident:
        if vex_state is VexState.NOT_AFFECTED and justification is None:
            raise InvalidInputError(
                "CycloneDX VEX state 'not_affected' requires an explicit justification"
            )
        return replace(
            self,
            vex_state=vex_state,
            vex_justification=justification,
            vex_detail=detail.strip(),
            vex_document=vex_document,
        )
