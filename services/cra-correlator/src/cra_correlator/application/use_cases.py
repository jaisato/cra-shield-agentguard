"""Application Use Cases for CRA Release Registry, Daily Dual-Intel Correlation, and VEX Triage."""

from __future__ import annotations

import copy
import hashlib
import logging
import time
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

from cra_correlator.application.dtos import (
    CorrelationRunReport,
    PostureSummaryDto,
    RegisterReleaseCommand,
    TriageVexCommand,
)
from cra_correlator.domain import (
    CisaKevIntelPort,
    CraIncident,
    EuvdIntelPort,
    ImageDigest,
    IncidentNotFoundError,
    IncidentRepositoryPort,
    IntelFeedError,
    IntelFeedUnavailableError,
    InvalidInputError,
    IssueTrackerError,
    IssueTrackerPort,
    KevEntry,
    OsvIntelPort,
    ProductRelease,
    Purl,
    ReleaseRepositoryPort,
    RiskTier,
    SbomComponent,
    SupportWindow,
    VexJustification,
    VexState,
    build_cyclonedx_vex,
    compute_sla_countdown,
    correlate_release_vulnerabilities,
)

logger = logging.getLogger(__name__)


def _parse_iso_datetime(raw: str, field_name: str) -> datetime:
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise InvalidInputError(f"Invalid ISO-8601 timestamp for {field_name}: {raw!r}") from exc
    if dt.tzinfo is None:
        raise InvalidInputError(f"{field_name} must include a timezone offset or 'Z'")
    return dt.astimezone(UTC)


def _extract_sbom_components(sbom_doc: dict[str, Any]) -> tuple[SbomComponent, ...]:
    if sbom_doc.get("bomFormat") != "CycloneDX":
        raise InvalidInputError("SBOM document must have bomFormat == 'CycloneDX'")
    raw_components = sbom_doc.get("components")
    if raw_components is None:
        return ()
    if not isinstance(raw_components, list):
        raise InvalidInputError("SBOM 'components' field must be a list or null")

    parsed: list[SbomComponent] = []
    seen_purls: set[str] = set()
    for comp in raw_components:
        if not isinstance(comp, dict):
            continue
        raw_purl = comp.get("purl")
        if not isinstance(raw_purl, str) or not raw_purl.strip():
            continue
        purl = Purl(raw_purl)
        if purl.value in seen_purls:
            continue
        seen_purls.add(purl.value)
        parsed.append(
            SbomComponent(
                purl=purl,
                name=str(comp.get("name", purl.value)),
                version=str(comp.get("version", "unknown")),
                bom_ref=str(comp.get("bom-ref", purl.value)),
            )
        )
    return tuple(parsed)


class RegisterReleaseUseCase:
    """Registers a software release, its CycloneDX SBOM PURLs, and CRA support window."""

    def __init__(self, release_repo: ReleaseRepositoryPort) -> None:
        self._release_repo = release_repo

    def execute(self, cmd: RegisterReleaseCommand) -> ProductRelease:
        product = cmd.product_name.strip()
        version = cmd.release_version.strip()
        if not product or not version:
            raise InvalidInputError("product_name and release_version must be non-empty")

        digest = ImageDigest(cmd.image_digest)
        window = SupportWindow(
            released_at=_parse_iso_datetime(cmd.released_at_iso, "released_at"),
            support_until=_parse_iso_datetime(cmd.support_until_iso, "support_until"),
        )
        components = _extract_sbom_components(cmd.sbom_document)
        rel_hash = hashlib.sha256(f"{product}:{version}:{digest.value}".encode()).hexdigest()[:12]
        release = ProductRelease(
            release_id=f"REL-{rel_hash.upper()}",
            product_name=product,
            release_version=version,
            image_digest=digest,
            support_window=window,
            signature_verified=cmd.signature_verified,
            components=components,
            evidence_json=copy.deepcopy(cmd.evidence_json),
        )
        self._release_repo.save(release)
        return release


class RunCorrelationUseCase:
    """Correlates active supported releases against ENISA EUVD + CISA KEV + OSV with escalation."""

    def __init__(
        self,
        release_repo: ReleaseRepositoryPort,
        incident_repo: IncidentRepositoryPort,
        euvd_intel: EuvdIntelPort,
        cisa_intel: CisaKevIntelPort,
        osv_intel: OsvIntelPort,
        issue_tracker: IssueTrackerPort,
    ) -> None:
        self._release_repo = release_repo
        self._incident_repo = incident_repo
        self._euvd_intel = euvd_intel
        self._cisa_intel = cisa_intel
        self._osv_intel = osv_intel
        self._issue_tracker = issue_tracker

    def execute(self, *, now: datetime | None = None) -> CorrelationRunReport:
        started = time.perf_counter()
        current_time = (now or datetime.now(UTC)).astimezone(UTC)

        euvd_degraded = False
        cisa_degraded = False
        euvd_index: dict[str, KevEntry] = {}
        cisa_index: dict[str, KevEntry] = {}

        try:
            for entry in self._euvd_intel.fetch_kev_entries():
                euvd_index[entry.cve_id.value] = entry
        except IntelFeedError as exc:
            logger.warning("ENISA EUVD KEV degraded; falling back to CISA KEV: %s", exc)
            euvd_degraded = True

        try:
            for entry in self._cisa_intel.fetch_kev_entries():
                cisa_index[entry.cve_id.value] = entry
        except IntelFeedError as exc:
            logger.warning("CISA KEV degraded; relying on ENISA EUVD KEV: %s", exc)
            cisa_degraded = True

        if euvd_degraded and cisa_degraded:
            raise IntelFeedUnavailableError(
                "Both ENISA EUVD and CISA KEV feeds failed; aborting fail-closed"
            )

        all_releases = self._release_repo.list_all()
        active_releases = [r for r in all_releases if r.is_supported(current_time)]
        eol_count = len(all_releases) - len(active_releases)

        new_incidents = 0
        escalated_count = 0
        art14_alerts = 0
        alert_failures = 0
        total_purls = 0
        tracked_ids: list[str] = []

        for release in active_releases:
            purls = [c.purl for c in release.components]
            total_purls += len(purls)
            if not purls:
                continue
            osv_matches = self._osv_intel.query_batch(purls)
            candidates = correlate_release_vulnerabilities(
                release=release,
                osv_matches=osv_matches,
                euvd_kev_index=euvd_index,
                cisa_kev_index=cisa_index,
                detected_at=current_time,
            )
            for candidate in candidates:
                existing = self._incident_repo.get_by_id(candidate.incident_id)
                if existing is not None:
                    merged_sources = tuple(
                        dict.fromkeys((*existing.intel_sources, *candidate.intel_sources))
                    )
                    refreshed_vex = build_cyclonedx_vex(
                        product_name=existing.product_name,
                        release_version=existing.release_version,
                        cve_id=existing.cve_id,
                        euvd_id=existing.euvd_id or candidate.euvd_id,
                        affected_purl=existing.affected_purl,
                        sources=merged_sources,
                        summary=existing.summary,
                        cvss_score=(
                            candidate.cvss_score
                            if candidate.cvss_score is not None
                            else existing.cvss_score
                        ),
                        vex_state=existing.vex_state,
                        justification=existing.vex_justification,
                        detail=existing.vex_detail,
                        generated_at=current_time,
                    )
                    reconciled, should_alert = existing.reconcile_intelligence(
                        incoming=candidate,
                        observed_at=current_time,
                        refreshed_vex=refreshed_vex,
                    )
                    if (
                        existing.risk_tier is not RiskTier.P0_CRA_ART14_KEV
                        and reconciled.risk_tier is RiskTier.P0_CRA_ART14_KEV
                    ):
                        escalated_count += 1

                    # Persist state BEFORE calling external issue tracker for fault isolation
                    self._incident_repo.save(reconciled)
                    if should_alert:
                        reconciled, alerted, failed = self._try_alert_issue(reconciled)
                        art14_alerts += alerted
                        alert_failures += failed
                        if alerted:
                            self._incident_repo.save(reconciled)
                    tracked_ids.append(reconciled.incident_id)
                    continue

                # Brand-new incident: persist first, then open Art. 14 issue if P0 KEV
                self._incident_repo.save(candidate)
                new_incidents += 1
                saved = candidate
                if candidate.risk_tier is RiskTier.P0_CRA_ART14_KEV:
                    saved, alerted, failed = self._try_alert_issue(candidate)
                    art14_alerts += alerted
                    alert_failures += failed
                    if alerted:
                        self._incident_repo.save(saved)
                tracked_ids.append(saved.incident_id)

        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 3)
        return CorrelationRunReport(
            releases_evaluated=len(active_releases),
            eol_releases_skipped=eol_count,
            purls_scanned=total_purls,
            new_incidents_created=new_incidents,
            escalated_to_art14_kev=escalated_count,
            art14_kev_alerts_triggered=art14_alerts,
            alert_failures=alert_failures,
            euvd_degraded=euvd_degraded,
            cisa_degraded=cisa_degraded,
            elapsed_ms=elapsed_ms,
            incident_ids=tuple(tracked_ids),
        )

    def _try_alert_issue(self, incident: CraIncident) -> tuple[CraIncident, int, int]:
        try:
            issue_url = self._issue_tracker.open_article14_issue(incident)
            return replace(incident, github_issue_url=issue_url), 1, 0
        except IssueTrackerError as exc:
            logger.error("Failed opening CRA Art. 14 issue for %s: %s", incident.incident_id, exc)
            return incident, 0, 1


class TriageIncidentVexUseCase:
    """Updates CycloneDX VEX exploitability assessment for a tracked CRA incident."""

    def __init__(self, incident_repo: IncidentRepositoryPort) -> None:
        self._incident_repo = incident_repo

    def execute(self, cmd: TriageVexCommand, *, now: datetime | None = None) -> CraIncident:
        incident = self._incident_repo.get_by_id(cmd.incident_id)
        if incident is None:
            raise IncidentNotFoundError(f"CRA incident not found: {cmd.incident_id!r}")

        try:
            vex_state = VexState(cmd.vex_state.strip().lower())
        except ValueError as exc:
            raise InvalidInputError(f"Unsupported VEX state: {cmd.vex_state!r}") from exc

        justification: VexJustification | None = None
        if cmd.justification is not None and cmd.justification.strip():
            try:
                justification = VexJustification(cmd.justification.strip().lower())
            except ValueError as exc:
                raise InvalidInputError(
                    f"Unsupported VEX justification: {cmd.justification!r}"
                ) from exc

        updated_vex = build_cyclonedx_vex(
            product_name=incident.product_name,
            release_version=incident.release_version,
            cve_id=incident.cve_id,
            euvd_id=incident.euvd_id,
            affected_purl=incident.affected_purl,
            sources=incident.intel_sources,
            summary=incident.summary,
            cvss_score=incident.cvss_score,
            vex_state=vex_state,
            justification=justification,
            detail=cmd.detail.strip() or incident.vex_detail,
            generated_at=now or datetime.now(UTC),
        )
        updated = incident.with_triage(
            vex_state=vex_state,
            justification=justification,
            detail=cmd.detail.strip() or incident.vex_detail,
            vex_document=updated_vex,
        )
        self._incident_repo.save(updated)
        return updated


class ExportIncidentVexUseCase:
    """Retrieves a defensive copy of the CycloneDX 1.6 VEX JSON document for a CRA incident."""

    def __init__(self, incident_repo: IncidentRepositoryPort) -> None:
        self._incident_repo = incident_repo

    def execute(self, incident_id: str) -> dict[str, Any]:
        incident = self._incident_repo.get_by_id(incident_id)
        if incident is None:
            raise IncidentNotFoundError(f"CRA incident not found: {incident_id!r}")
        return copy.deepcopy(incident.vex_document)


class GetPostureSummaryUseCase:
    """Builds the live CRA posture overview including Article 14 24h/72h/14d countdowns."""

    def __init__(
        self,
        release_repo: ReleaseRepositoryPort,
        incident_repo: IncidentRepositoryPort,
    ) -> None:
        self._release_repo = release_repo
        self._incident_repo = incident_repo

    def execute(self, *, now: datetime | None = None) -> PostureSummaryDto:
        current = (now or datetime.now(UTC)).astimezone(UTC)
        releases = self._release_repo.list_all()
        incidents = self._incident_repo.list_all()

        active_count = 0
        release_rows: list[dict[str, Any]] = []
        for rel in releases:
            supported = rel.is_supported(current)
            if supported:
                active_count += 1
            release_rows.append(
                {
                    "release_id": rel.release_id,
                    "product_name": rel.product_name,
                    "release_version": rel.release_version,
                    "image_digest": rel.image_digest.value,
                    "released_at": rel.support_window.released_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "support_until": rel.support_window.support_until.strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    ),
                    "in_support": supported,
                    "signature_verified": rel.signature_verified,
                    "component_count": len(rel.components),
                }
            )

        open_art14 = 0
        incident_rows: list[dict[str, Any]] = []
        for inc in incidents:
            if (
                inc.risk_tier is RiskTier.P0_CRA_ART14_KEV
                and inc.vex_state not in {VexState.NOT_AFFECTED, VexState.RESOLVED}
            ):
                open_art14 += 1
            sla = compute_sla_countdown(
                inc.deadlines, current, risk_tier=inc.risk_tier, vex_state=inc.vex_state
            )
            incident_rows.append(
                {
                    "incident_id": inc.incident_id,
                    "release_id": inc.release_id,
                    "product_name": inc.product_name,
                    "release_version": inc.release_version,
                    "cve_id": inc.cve_id.value,
                    "euvd_id": inc.euvd_id.value if inc.euvd_id else None,
                    "affected_purl": inc.affected_purl.value,
                    "risk_tier": inc.risk_tier.value,
                    "intel_sources": list(inc.intel_sources),
                    "cvss_score": inc.cvss_score,
                    "summary": inc.summary,
                    "vex_state": inc.vex_state.value,
                    "vex_justification": (
                        inc.vex_justification.value if inc.vex_justification else None
                    ),
                    "github_issue_url": inc.github_issue_url,
                    "sla": sla,
                }
            )

        return PostureSummaryDto(
            generated_at=current.strftime("%Y-%m-%dT%H:%M:%SZ"),
            active_release_count=active_count,
            eol_release_count=len(releases) - active_count,
            open_art14_kev_count=open_art14,
            releases=release_rows,
            incidents=incident_rows,
        )
