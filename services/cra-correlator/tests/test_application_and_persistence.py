"""Application & SQLAlchemy Persistence tests (dual-intel failover, escalation, fault isolation)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cra_correlator.application import (
    ExportIncidentVexUseCase,
    GetPostureSummaryUseCase,
    RegisterReleaseCommand,
    RegisterReleaseUseCase,
    RunCorrelationUseCase,
    TriageIncidentVexUseCase,
    TriageVexCommand,
)
from cra_correlator.domain import (
    CraIncident,
    CveId,
    EuvdId,
    IncidentNotFoundError,
    IntelFeedError,
    IntelFeedUnavailableError,
    InvalidInputError,
    IssueTrackerError,
    KevEntry,
    OsvMatch,
    Purl,
    RiskTier,
)
from cra_correlator.infrastructure.github_issues import DryRunIssueTrackerAdapter
from cra_correlator.infrastructure.persistence import (
    SqlAlchemyIncidentRepository,
    SqlAlchemyReleaseRepository,
    create_correlator_engine,
    ping_database,
)


class _StubEuvd:
    def __init__(self, entries: list[KevEntry] | None = None, *, fail: bool = False) -> None:
        self._entries = entries or []
        self._fail = fail

    def fetch_kev_entries(self) -> list[KevEntry]:
        if self._fail:
            raise IntelFeedError("ENISA EUVD 503 Service Unavailable")
        return self._entries


class _StubCisa:
    def __init__(self, entries: list[KevEntry] | None = None, *, fail: bool = False) -> None:
        self._entries = entries or []
        self._fail = fail

    def fetch_kev_entries(self) -> list[KevEntry]:
        if self._fail:
            raise IntelFeedError("CISA KEV unreachable")
        return self._entries


class _StubOsv:
    def __init__(self, matches: list[OsvMatch]) -> None:
        self._matches = matches

    def query_batch(self, purls: list[Purl]) -> list[OsvMatch]:
        purl_set = {p.value for p in purls}
        return [m for m in self._matches if m.purl.value in purl_set]


class _FailingTracker:
    def open_article14_issue(self, incident: CraIncident) -> str:
        raise IssueTrackerError(f"GitHub outage while alerting {incident.incident_id}")


def _sample_sbom(purls: list[str]) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"name": f"pkg-{i}", "version": "1.0.0", "purl": p, "bom-ref": p}
            for i, p in enumerate(purls)
        ],
    }


def test_register_correlate_failover_enrichment_escalation_and_vex_triage() -> None:
    engine = create_correlator_engine("sqlite:///:memory:")
    try:
        assert ping_database(engine) is True
        rel_repo = SqlAlchemyReleaseRepository(engine)
        inc_repo = SqlAlchemyIncidentRepository(engine)
        reg_uc = RegisterReleaseUseCase(rel_repo)
        now = datetime(2026, 11, 20, 12, 0, tzinfo=UTC)

        # Active release + atomic upsert overwrite + empty-components + EOL release
        active = reg_uc.execute(
            RegisterReleaseCommand(
                product_name="cra-shield-target-agent",
                release_version="v0.1.0",
                image_digest="sha256:" + "a" * 64,
                released_at_iso="2026-11-01T00:00:00Z",
                support_until_iso="2028-11-01T00:00:00Z",
                signature_verified=True,
                sbom_document=_sample_sbom(
                    ["pkg:pypi/vulnerable-lib@1.0.0", "pkg:pypi/vulnerable-lib@1.0.0"]
                ),
                evidence_json={"schema_version": "1.0.0"},
            )
        )
        reg_uc.execute(
            RegisterReleaseCommand(
                product_name="cra-shield-target-agent",
                release_version="v0.1.0",
                image_digest="sha256:" + "a" * 64,
                released_at_iso="2026-11-01T00:00:00Z",
                support_until_iso="2028-11-01T00:00:00Z",
                signature_verified=True,
                sbom_document={
                    "bomFormat": "CycloneDX",
                    "components": [
                        "skip-non-dict",
                        {"name": "no-purl"},
                        {
                            "name": "vuln",
                            "version": "1.0.0",
                            "purl": "pkg:pypi/vulnerable-lib@1.0.0",
                        },
                        {
                            "name": "escalate-me",
                            "version": "2.0.0",
                            "purl": "pkg:pypi/escalate-lib@2.0.0",
                        },
                    ],
                },
                evidence_json={"schema_version": "1.0.0"},
            )
        )
        assert rel_repo.get_by_id(active.release_id) is not None
        assert rel_repo.get_by_id("REL-MISSING") is None

        reg_uc.execute(
            RegisterReleaseCommand(
                product_name="cra-shield-empty",
                release_version="v0.1.0",
                image_digest="sha256:" + "b" * 64,
                released_at_iso="2026-11-01T00:00:00Z",
                support_until_iso="2028-11-01T00:00:00Z",
                signature_verified=True,
                sbom_document={"bomFormat": "CycloneDX", "components": None},
                evidence_json={},
            )
        )
        reg_uc.execute(
            RegisterReleaseCommand(
                product_name="cra-shield-legacy",
                release_version="v0.0.1",
                image_digest="sha256:" + "c" * 64,
                released_at_iso="2024-01-01T00:00:00Z",
                support_until_iso="2025-01-01T00:00:00Z",
                signature_verified=True,
                sbom_document=_sample_sbom(["pkg:pypi/vulnerable-lib@1.0.0"]),
                evidence_json={},
            )
        )

        tracker = DryRunIssueTrackerAdapter("jaisato/cra-shield-agentguard")
        osv = _StubOsv(
            [
                OsvMatch(
                    Purl("pkg:pypi/vulnerable-lib@1.0.0"),
                    CveId("CVE-2026-4242"),
                    "GHSA-4242",
                    9.8,
                    "Remote code execution",
                ),
                OsvMatch(
                    Purl("pkg:pypi/escalate-lib@2.0.0"),
                    CveId("CVE-2026-7777"),
                    "GHSA-7777",
                    9.2,
                    "Initially non-KEV critical bug",
                ),
            ]
        )

        # Day 1: ENISA EUVD down -> CISA KEV flags CVE-2026-4242 (P0), CVE-2026-7777 is P1
        run1 = RunCorrelationUseCase(
            release_repo=rel_repo,
            incident_repo=inc_repo,
            euvd_intel=_StubEuvd(fail=True),
            cisa_intel=_StubCisa(
                [KevEntry(CveId("CVE-2026-4242"), None, "CISA_KEV", None, "Exploited in wild")]
            ),
            osv_intel=osv,
            issue_tracker=tracker,
        ).execute(now=now)
        assert run1.releases_evaluated == 2
        assert run1.eol_releases_skipped == 1
        assert run1.new_incidents_created == 2
        assert run1.escalated_to_art14_kev == 0
        assert run1.art14_kev_alerts_triggered == 1
        assert run1.alert_failures == 0
        assert run1.euvd_degraded is True
        assert run1.cisa_degraded is False
        assert run1.elapsed_ms < 60_000
        assert len(tracker.created_issues) == 1

        # Day 2: ENISA EUVD recovers with EUVD-2026-4242 AND escalates CVE-2026-7777 to KEV!
        day2 = now + timedelta(days=1)
        run2 = RunCorrelationUseCase(
            release_repo=rel_repo,
            incident_repo=inc_repo,
            euvd_intel=_StubEuvd(
                [
                    KevEntry(
                        CveId("CVE-2026-4242"),
                        EuvdId("EUVD-2026-4242"),
                        "ENISA_EUVD_KEV",
                        9.9,
                        "ENISA confirmed",
                    ),
                    KevEntry(
                        CveId("CVE-2026-7777"),
                        EuvdId("EUVD-2026-7777"),
                        "ENISA_EUVD_KEV",
                        9.5,
                        "Newly actively exploited",
                    ),
                ]
            ),
            cisa_intel=_StubCisa([]),
            osv_intel=osv,
            issue_tracker=tracker,
        ).execute(now=day2)
        assert run2.new_incidents_created == 0
        assert run2.escalated_to_art14_kev == 1
        assert run2.art14_kev_alerts_triggered == 1  # Only escalated CVE-2026-7777 alerted!
        assert len(tracker.created_issues) == 2

        by_cve = {i.cve_id.value: i for i in inc_repo.list_all()}
        assert by_cve["CVE-2026-4242"].euvd_id == EuvdId("EUVD-2026-4242")
        assert "ENISA_EUVD_KEV" in by_cve["CVE-2026-4242"].intel_sources
        assert by_cve["CVE-2026-7777"].risk_tier is RiskTier.P0_CRA_ART14_KEV
        assert by_cve["CVE-2026-7777"].deadlines.detected_at == day2

        # Day 3: Re-run is completely idempotent (zero new issues)
        run3 = RunCorrelationUseCase(
            release_repo=rel_repo,
            incident_repo=inc_repo,
            euvd_intel=_StubEuvd(
                [
                    KevEntry(
                        CveId("CVE-2026-4242"), EuvdId("EUVD-2026-4242"), "ENISA_EUVD_KEV", 9.9, ""
                    ),
                    KevEntry(
                        CveId("CVE-2026-7777"), EuvdId("EUVD-2026-7777"), "ENISA_EUVD_KEV", 9.5, ""
                    ),
                ]
            ),
            cisa_intel=_StubCisa([]),
            osv_intel=osv,
            issue_tracker=tracker,
        ).execute(now=day2)
        assert run3.art14_kev_alerts_triggered == 0
        assert len(tracker.created_issues) == 2

        inc_id = by_cve["CVE-2026-4242"].incident_id
        posture = GetPostureSummaryUseCase(rel_repo, inc_repo).execute(now=day2)
        assert posture.active_release_count == 2
        assert posture.eol_release_count == 1
        assert posture.open_art14_kev_count == 2

        # Export CycloneDX 1.6 VEX returns defensive copy
        vex = ExportIncidentVexUseCase(inc_repo).execute(inc_id)
        assert vex["bomFormat"] == "CycloneDX"
        assert vex["vulnerabilities"][0]["id"] == "CVE-2026-4242"

        # Triage VEX to not_affected -> open Art. 14 count drops by 1
        triage_uc = TriageIncidentVexUseCase(inc_repo)
        triaged = triage_uc.execute(
            TriageVexCommand(
                incident_id=inc_id,
                vex_state="not_affected",
                justification="protected_at_runtime",
                detail="Mitigated by AgentGuard PEP + Kyverno",
            ),
            now=day2,
        )
        assert triaged.vex_document["vulnerabilities"][0]["analysis"]["state"] == "not_affected"
        posture_after = GetPostureSummaryUseCase(rel_repo, inc_repo).execute(now=day2)
        assert posture_after.open_art14_kev_count == 1

        # Error paths on triage/export
        with pytest.raises(IncidentNotFoundError):
            ExportIncidentVexUseCase(inc_repo).execute("CRA-MISSING")
        with pytest.raises(IncidentNotFoundError):
            triage_uc.execute(TriageVexCommand("CRA-MISSING", "resolved", None, ""))
        with pytest.raises(InvalidInputError, match="Unsupported VEX state"):
            triage_uc.execute(TriageVexCommand(inc_id, "invalid", None, ""))
        with pytest.raises(InvalidInputError, match="Unsupported VEX justification"):
            triage_uc.execute(TriageVexCommand(inc_id, "not_affected", "invalid_just", ""))
    finally:
        engine.dispose()


def test_fault_isolation_on_issue_tracker_failure_and_file_sqlite(tmp_path: Path) -> None:
    db_file = tmp_path / "cra.db"
    engine = create_correlator_engine(f"sqlite:///{db_file}")
    try:
        rel_repo = SqlAlchemyReleaseRepository(engine)
        inc_repo = SqlAlchemyIncidentRepository(engine)
        now = datetime(2026, 11, 20, 12, 0, tzinfo=UTC)

        RegisterReleaseUseCase(rel_repo).execute(
            RegisterReleaseCommand(
                product_name="cra-shield-agent",
                release_version="v1.0.0",
                image_digest="sha256:" + "d" * 64,
                released_at_iso="2026-11-01T00:00:00Z",
                support_until_iso="2028-11-01T00:00:00Z",
                signature_verified=True,
                sbom_document=_sample_sbom(["pkg:pypi/fail-alert@1.0.0"]),
                evidence_json={},
            )
        )
        osv = _StubOsv(
            [
                OsvMatch(
                    Purl("pkg:pypi/fail-alert@1.0.0"),
                    CveId("CVE-2026-8888"),
                    "GHSA-8888",
                    9.8,
                    "Active RCE",
                )
            ]
        )
        euvd = _StubEuvd(
            [KevEntry(CveId("CVE-2026-8888"), EuvdId("EUVD-2026-8888"), "ENISA_EUVD_KEV", 9.8, "")]
        )

        # First run: issue tracker fails, yet incident IS persisted cleanly (alert_failures=1)
        rep1 = RunCorrelationUseCase(
            release_repo=rel_repo,
            incident_repo=inc_repo,
            euvd_intel=euvd,
            cisa_intel=_StubCisa([]),
            osv_intel=osv,
            issue_tracker=_FailingTracker(),
        ).execute(now=now)
        assert rep1.new_incidents_created == 1
        assert rep1.art14_kev_alerts_triggered == 0
        assert rep1.alert_failures == 1
        saved = inc_repo.get_by_id(rep1.incident_ids[0])
        assert saved is not None and saved.github_issue_url is None

        # Next run when GitHub recovers: existing unalerted P0 retries & succeeds!
        dry = DryRunIssueTrackerAdapter("jaisato/cra-shield-agentguard")
        rep2 = RunCorrelationUseCase(
            release_repo=rel_repo,
            incident_repo=inc_repo,
            euvd_intel=euvd,
            cisa_intel=_StubCisa([]),
            osv_intel=osv,
            issue_tracker=dry,
        ).execute(now=now)
        assert rep2.new_incidents_created == 0
        assert rep2.art14_kev_alerts_triggered == 1
        assert rep2.alert_failures == 0
        saved2 = inc_repo.get_by_id(rep1.incident_ids[0])
        assert saved2 is not None and saved2.github_issue_url is not None
    finally:
        engine.dispose()


def test_correlator_handles_cisa_degraded_and_dual_failure_fail_closed() -> None:
    engine = create_correlator_engine("sqlite:///:memory:")
    try:
        rel_repo = SqlAlchemyReleaseRepository(engine)
        inc_repo = SqlAlchemyIncidentRepository(engine)
        tracker = DryRunIssueTrackerAdapter("jaisato/cra-shield-agentguard")

        # CISA down, EUVD up -> succeeds with cisa_degraded=True
        cisa_down = RunCorrelationUseCase(
            release_repo=rel_repo,
            incident_repo=inc_repo,
            euvd_intel=_StubEuvd(
                [
                    KevEntry(
                        CveId("CVE-2026-0009"),
                        EuvdId("EUVD-2026-0009"),
                        "ENISA_EUVD_KEV",
                        9.1,
                        "x",
                    )
                ]
            ),
            cisa_intel=_StubCisa(fail=True),
            osv_intel=_StubOsv([]),
            issue_tracker=tracker,
        )
        rep = cisa_down.execute()
        assert rep.euvd_degraded is False and rep.cisa_degraded is True

        # Both down -> fail closed with IntelFeedUnavailableError
        both_down = RunCorrelationUseCase(
            release_repo=rel_repo,
            incident_repo=inc_repo,
            euvd_intel=_StubEuvd(fail=True),
            cisa_intel=_StubCisa(fail=True),
            osv_intel=_StubOsv([]),
            issue_tracker=tracker,
        )
        with pytest.raises(IntelFeedUnavailableError):
            both_down.execute()
    finally:
        engine.dispose()


def test_register_release_validation_errors() -> None:
    engine = create_correlator_engine("sqlite:///:memory:")
    try:
        uc = RegisterReleaseUseCase(SqlAlchemyReleaseRepository(engine))
        for bad_kwargs, match in (
            ({"product_name": "  "}, "non-empty"),
            ({"released_at_iso": "not-a-date"}, "Invalid ISO-8601"),
            ({"released_at_iso": "2026-11-20T00:00:00"}, "timezone offset"),
            ({"sbom_document": {"bomFormat": "SPDX"}}, "CycloneDX"),
            ({"sbom_document": {"bomFormat": "CycloneDX", "components": "bad"}}, "list or null"),
        ):
            base = {
                "product_name": "svc",
                "release_version": "v1.0.0",
                "image_digest": "sha256:" + "a" * 64,
                "released_at_iso": "2026-11-01T00:00:00Z",
                "support_until_iso": "2028-11-01T00:00:00Z",
                "signature_verified": True,
                "sbom_document": {"bomFormat": "CycloneDX", "components": []},
                "evidence_json": {},
            }
            base.update(bad_kwargs)
            with pytest.raises(InvalidInputError, match=match):
                uc.execute(RegisterReleaseCommand(**base))
    finally:
        engine.dispose()
