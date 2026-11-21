"""Application & SQLAlchemy Persistence tests (dual-intel failover, idempotency, <60s SLA)."""

from __future__ import annotations

from datetime import UTC, datetime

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
    CveId,
    EuvdId,
    IncidentNotFoundError,
    IntelFeedUnavailableError,
    InvalidInputError,
    KevEntry,
    OsvMatch,
    Purl,
)
from cra_correlator.infrastructure.github_issues import DryRunIssueTrackerAdapter
from cra_correlator.infrastructure.persistence import (
    SqlAlchemyIncidentRepository,
    SqlAlchemyReleaseRepository,
    create_correlator_engine,
)


class _StubEuvd:
    def __init__(self, entries: list[KevEntry] | None = None, *, fail: bool = False) -> None:
        self._entries = entries or []
        self._fail = fail

    def fetch_kev_entries(self) -> list[KevEntry]:
        if self._fail:
            raise RuntimeError("ENISA EUVD 503 Service Unavailable")
        return self._entries


class _StubCisa:
    def __init__(self, entries: list[KevEntry] | None = None, *, fail: bool = False) -> None:
        self._entries = entries or []
        self._fail = fail

    def fetch_kev_entries(self) -> list[KevEntry]:
        if self._fail:
            raise RuntimeError("CISA KEV unreachable")
        return self._entries


class _StubOsv:
    def __init__(self, matches: list[OsvMatch]) -> None:
        self._matches = matches

    def query_batch(self, purls: list[Purl]) -> list[OsvMatch]:
        purl_set = {p.value for p in purls}
        return [m for m in self._matches if m.purl.value in purl_set]


def _sample_sbom(purls: list[str]) -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"name": f"pkg-{i}", "version": "1.0.0", "purl": p, "bom-ref": p}
            for i, p in enumerate(purls)
        ],
    }


def test_register_release_correlate_e2e_idempotency_and_vex_triage() -> None:
    engine = create_correlator_engine("sqlite:///:memory:")
    try:
        rel_repo = SqlAlchemyReleaseRepository(engine)
        inc_repo = SqlAlchemyIncidentRepository(engine)
        reg_uc = RegisterReleaseUseCase(rel_repo)
        now = datetime(2026, 11, 20, 12, 0, tzinfo=UTC)

        # Active release + empty-components release + EOL release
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
        # Re-saving same release updates cleanly (upsert branch)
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
                    ],
                },
                evidence_json={"schema_version": "1.0.0"},
            )
        )
        assert rel_repo.get_by_id(active.release_id) is not None
        assert rel_repo.get_by_id("REL-MISSING") is None

        # Active release with null components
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
        # EOL release (should be skipped)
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
                )
            ]
        )

        # Simulate ENISA EUVD outage -> graceful fallback to CISA KEV + OSV!
        correlate_uc = RunCorrelationUseCase(
            release_repo=rel_repo,
            incident_repo=inc_repo,
            euvd_intel=_StubEuvd(fail=True),
            cisa_intel=_StubCisa(
                [KevEntry(CveId("CVE-2026-4242"), None, "CISA_KEV", None, "Exploited in wild")]
            ),
            osv_intel=osv,
            issue_tracker=tracker,
        )
        report = correlate_uc.execute(now=now)
        assert report.releases_evaluated == 2
        assert report.eol_releases_skipped == 1
        assert report.new_incidents_created == 1
        assert report.art14_kev_alerts_triggered == 1
        assert report.euvd_degraded is True
        assert report.cisa_degraded is False
        assert report.elapsed_ms < 60_000  # Mandatory CRA Art. 14 <60s trigger SLA
        assert len(tracker.created_issues) == 1

        # Second run is idempotent: zero duplicate issues!
        report2 = correlate_uc.execute(now=now)
        assert report2.new_incidents_created == 0
        assert report2.art14_kev_alerts_triggered == 0
        assert len(tracker.created_issues) == 1

        inc_id = report.incident_ids[0]
        posture = GetPostureSummaryUseCase(rel_repo, inc_repo).execute(now=now)
        assert posture.active_release_count == 2
        assert posture.eol_release_count == 1
        assert posture.open_art14_kev_count == 1

        # Export CycloneDX 1.6 VEX
        vex = ExportIncidentVexUseCase(inc_repo).execute(inc_id)
        assert vex["bomFormat"] == "CycloneDX"
        assert vex["vulnerabilities"][0]["id"] == "CVE-2026-4242"

        # Triage VEX to not_affected -> open Art. 14 count drops to 0
        triage_uc = TriageIncidentVexUseCase(inc_repo)
        triaged = triage_uc.execute(
            TriageVexCommand(
                incident_id=inc_id,
                vex_state="not_affected",
                justification="protected_at_runtime",
                detail="Mitigated by AgentGuard PEP + Kyverno",
            ),
            now=now,
        )
        assert triaged.vex_document["vulnerabilities"][0]["analysis"]["state"] == "not_affected"
        posture_after = GetPostureSummaryUseCase(rel_repo, inc_repo).execute(now=now)
        assert posture_after.open_art14_kev_count == 0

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
