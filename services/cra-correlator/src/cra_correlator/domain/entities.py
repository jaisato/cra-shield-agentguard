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


def _validate_vex_invariants(
    vex_state: VexState, justification: VexJustification | None
) -> None:
    if vex_state is VexState.NOT_AFFECTED and justification is None:
        raise InvalidInputError(
            "CycloneDX VEX state 'not_affected' requires an explicit justification"
        )
    if vex_state is not VexState.NOT_AFFECTED and justification is not None:
        raise InvalidInputError(
            f"CycloneDX VEX justification is forbidden when state is {vex_state.value!r}"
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

    def __post_init__(self) -> None:
        if not self.release_id.strip():
            raise InvalidInputError("release_id must be non-empty")
        if not self.product_name.strip() or not self.release_version.strip():
            raise InvalidInputError("product_name and release_version must be non-empty")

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

    def __post_init__(self) -> None:
        _validate_vex_invariants(self.vex_state, self.vex_justification)

    def with_triage(
        self,
        *,
        vex_state: VexState,
        justification: VexJustification | None,
        detail: str,
        vex_document: dict[str, Any],
    ) -> CraIncident:
        _validate_vex_invariants(vex_state, justification)
        return replace(
            self,
            vex_state=vex_state,
            vex_justification=justification,
            vex_detail=detail.strip(),
            vex_document=vex_document,
        )

    def reconcile_intelligence(
        self,
        *,
        incoming: CraIncident,
        observed_at: datetime,
        refreshed_vex: dict[str, Any],
    ) -> tuple[CraIncident, bool]:
        """Reconcile fresh intelligence against an existing incident.

        Returns (updated_incident, should_open_art14_issue):
        - Upgrades P1/P2 -> P0_CRA_ART14_KEV if CVE enters KEV, resetting Art. 14 clock to
          active-exploitation awareness and triggering an Art. 14 alert unless already closed.
        - Enriches recovered ENISA EUVD ID / intel sources / CVSS without duplicating open issues.
        """
        escalated_to_kev = (
            self.risk_tier is not RiskTier.P0_CRA_ART14_KEV
            and incoming.risk_tier is RiskTier.P0_CRA_ART14_KEV
        )
        merged_sources = tuple(dict.fromkeys((*self.intel_sources, *incoming.intel_sources)))
        merged_euvd = self.euvd_id or incoming.euvd_id
        merged_cvss = incoming.cvss_score if incoming.cvss_score is not None else self.cvss_score
        new_tier = RiskTier.P0_CRA_ART14_KEV if escalated_to_kev else self.risk_tier
        new_deadlines = (
            Article14Deadlines.from_detection(observed_at) if escalated_to_kev else self.deadlines
        )

        # Preserve existing triage; only open an Art. 14 issue if P0, no issue yet, and not closed
        is_closed = self.vex_state in {VexState.NOT_AFFECTED, VexState.RESOLVED}
        should_alert = (
            new_tier is RiskTier.P0_CRA_ART14_KEV
            and self.github_issue_url is None
            and not is_closed
        )
        updated = replace(
            self,
            euvd_id=merged_euvd,
            risk_tier=new_tier,
            intel_sources=merged_sources,
            cvss_score=merged_cvss,
            deadlines=new_deadlines,
            vex_document=refreshed_vex,
        )
        return updated, should_alert
