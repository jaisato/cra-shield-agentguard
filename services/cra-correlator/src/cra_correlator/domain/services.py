"""Pure Domain Services: CRA Art. 14 SLA Calculator, Dual-Intel Correlator, and CycloneDX VEX."""

from __future__ import annotations

import hashlib
import uuid
from datetime import UTC, datetime
from typing import Any

from cra_correlator.domain.entities import CraIncident, KevEntry, OsvMatch, ProductRelease
from cra_correlator.domain.value_objects import (
    Article14Deadlines,
    CveId,
    EuvdId,
    Purl,
    RiskTier,
    VexJustification,
    VexState,
)


def _cvss_severity_label(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def compute_sla_countdown(
    deadlines: Article14Deadlines,
    now: datetime,
    *,
    risk_tier: RiskTier = RiskTier.P0_CRA_ART14_KEV,
    vex_state: VexState = VexState.IN_TRIAGE,
) -> dict[str, Any]:
    """Calculate remaining seconds and urgency status for CRA Article 14 deadlines."""
    base = {
        "early_warning_24h": deadlines.early_warning_24h.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "notification_72h": deadlines.notification_72h.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "final_report_14d": deadlines.final_report_14d.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if risk_tier is not RiskTier.P0_CRA_ART14_KEV:
        return {
            **base,
            "urgency": "NOT_APPLICABLE",
            "remaining_24h_seconds": None,
            "remaining_72h_seconds": None,
            "remaining_14d_seconds": None,
        }
    if vex_state in {VexState.NOT_AFFECTED, VexState.RESOLVED}:
        return {
            **base,
            "urgency": "CLOSED",
            "remaining_24h_seconds": 0,
            "remaining_72h_seconds": 0,
            "remaining_14d_seconds": 0,
        }

    now_utc = now.astimezone(UTC)
    rem_24h = int((deadlines.early_warning_24h - now_utc).total_seconds())
    rem_72h = int((deadlines.notification_72h - now_utc).total_seconds())
    rem_14d = int((deadlines.final_report_14d - now_utc).total_seconds())

    if rem_24h <= 0:
        urgency = "BREACHED_24H"
    elif rem_24h <= 6 * 3600:
        urgency = "URGENT_LT_6H"
    else:
        urgency = "ON_TRACK"

    return {
        **base,
        "urgency": urgency,
        "remaining_24h_seconds": max(0, rem_24h),
        "remaining_72h_seconds": max(0, rem_72h),
        "remaining_14d_seconds": max(0, rem_14d),
    }


def build_cyclonedx_vex(
    *,
    product_name: str,
    release_version: str,
    cve_id: CveId,
    euvd_id: EuvdId | None,
    affected_purl: Purl,
    sources: tuple[str, ...],
    summary: str,
    cvss_score: float | None,
    vex_state: VexState,
    justification: VexJustification | None,
    detail: str,
    generated_at: datetime,
) -> dict[str, Any]:
    """Build a standards-compliant CycloneDX 1.6 VEX document with resolved component refs."""
    analysis: dict[str, Any] = {
        "state": vex_state.value,
        "detail": detail,
    }
    if vex_state is VexState.NOT_AFFECTED and justification is not None:
        analysis["justification"] = justification.value

    comp_name = affected_purl.value.split("/", 1)[-1].split("@", 1)[0]
    comp_ver = affected_purl.value.rsplit("@", 1)[-1]
    bom_ref = affected_purl.value

    vuln_entry: dict[str, Any] = {
        "id": cve_id.value,
        "source": {"name": "+".join(sources) if sources else "OSV"},
        "description": summary,
        "analysis": analysis,
        "affects": [{"ref": bom_ref}],
    }
    if euvd_id is not None:
        vuln_entry["references"] = [{"id": euvd_id.value, "source": {"name": "ENISA-EUVD"}}]
    if cvss_score is not None:
        vuln_entry["ratings"] = [
            {
                "score": cvss_score,
                "severity": _cvss_severity_label(cvss_score),
                "method": "CVSSv31",
            }
        ]

    serial_seed = f"{product_name}:{release_version}:{cve_id.value}:{affected_purl.value}"
    serial_uuid = uuid.uuid5(uuid.NAMESPACE_URL, serial_seed)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial_uuid}",
        "version": 1,
        "metadata": {
            "timestamp": generated_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {
                "type": "application",
                "name": product_name,
                "version": release_version,
            },
        },
        "components": [
            {
                "type": "library",
                "bom-ref": bom_ref,
                "name": comp_name,
                "version": comp_ver,
                "purl": affected_purl.value,
            }
        ],
        "vulnerabilities": [vuln_entry],
    }


def deterministic_incident_id(release_id: str, cve_id: CveId, purl: Purl) -> str:
    """Stable idempotency key preventing duplicate CRA Art. 14 incidents across daily runs."""
    digest = hashlib.sha256(f"{release_id}:{cve_id.value}:{purl.value}".encode()).hexdigest()
    return f"CRA-{digest[:12].upper()}"


def correlate_release_vulnerabilities(
    *,
    release: ProductRelease,
    osv_matches: list[OsvMatch],
    euvd_kev_index: dict[str, KevEntry],
    cisa_kev_index: dict[str, KevEntry],
    detected_at: datetime,
) -> list[CraIncident]:
    """Correlate a supported release's OSV PURL matches against ENISA EUVD KEV & CISA KEV."""
    if not release.is_supported(detected_at):
        return []

    seen: set[tuple[str, str]] = set()
    incidents: list[CraIncident] = []

    for match in osv_matches:
        key = (match.cve_id.value, match.purl.value)
        if key in seen:
            continue
        seen.add(key)

        euvd_hit = euvd_kev_index.get(match.cve_id.value)
        cisa_hit = cisa_kev_index.get(match.cve_id.value)

        sources: list[str] = ["OSV"]
        euvd_id: EuvdId | None = None
        if euvd_hit is not None:
            sources.append("ENISA_EUVD_KEV")
            euvd_id = euvd_hit.euvd_id
        if cisa_hit is not None:
            sources.append("CISA_KEV")

        cvss = (
            euvd_hit.cvss_score
            if euvd_hit and euvd_hit.cvss_score is not None
            else match.cvss_score
        )
        summary = (
            euvd_hit.summary
            if euvd_hit and euvd_hit.summary
            else cisa_hit.summary
            if cisa_hit and cisa_hit.summary
            else match.summary
        )

        is_actively_exploited = euvd_hit is not None or cisa_hit is not None
        if is_actively_exploited:
            risk_tier = RiskTier.P0_CRA_ART14_KEV
            default_detail = (
                "Actively exploited vulnerability detected in supported release. "
                "CRA Article 14 mandatory 24h early warning / 72h notification SLA triggered."
            )
        elif cvss is not None and cvss >= 9.0:
            risk_tier = RiskTier.P1_CRITICAL_NON_KEV
            default_detail = (
                "Critical CVSS vulnerability without active KEV exploitation evidence. "
                "Prioritized for patch backlog and reachability triage."
            )
        else:
            risk_tier = RiskTier.P2_STANDARD
            default_detail = "Standard vulnerability tracked in release security backlog."

        deadlines = Article14Deadlines.from_detection(detected_at)
        vex_doc = build_cyclonedx_vex(
            product_name=release.product_name,
            release_version=release.release_version,
            cve_id=match.cve_id,
            euvd_id=euvd_id,
            affected_purl=match.purl,
            sources=tuple(sources),
            summary=summary,
            cvss_score=cvss,
            vex_state=VexState.IN_TRIAGE,
            justification=None,
            detail=default_detail,
            generated_at=detected_at,
        )

        incidents.append(
            CraIncident(
                incident_id=deterministic_incident_id(release.release_id, match.cve_id, match.purl),
                release_id=release.release_id,
                product_name=release.product_name,
                release_version=release.release_version,
                cve_id=match.cve_id,
                euvd_id=euvd_id,
                affected_purl=match.purl,
                risk_tier=risk_tier,
                intel_sources=tuple(sources),
                summary=summary,
                cvss_score=cvss,
                deadlines=deadlines,
                vex_state=VexState.IN_TRIAGE,
                vex_justification=None,
                vex_detail=default_detail,
                github_issue_url=None,
                vex_document=vex_doc,
            )
        )

    return incidents
