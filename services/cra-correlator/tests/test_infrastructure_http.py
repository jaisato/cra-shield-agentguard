"""Infrastructure tests for EUVD/OSV/CISA HTTP clients, GitHub Issues, FastAPI API, and CLI."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx
import pytest
from fastapi.testclient import TestClient

from cra_correlator.domain import (
    Article14Deadlines,
    CraIncident,
    CveId,
    EuvdId,
    IntelFeedError,
    InvalidInputError,
    IssueTrackerError,
    Purl,
    RiskTier,
    VexState,
)
from cra_correlator.infrastructure.cli import run_daily_job
from cra_correlator.infrastructure.container import build_container
from cra_correlator.infrastructure.github_issues import (
    DryRunIssueTrackerAdapter,
    HttpGitHubIssueAdapter,
)
from cra_correlator.infrastructure.http_app import create_app
from cra_correlator.infrastructure.intel_clients import (
    HttpCisaKevClient,
    HttpEnisaEuvdClient,
    HttpOsvClient,
    _compute_cvss31_base_score,
    _estimate_cvss_from_osv_severity,
    _safe_float,
)


def _mock_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def _sample_incident() -> CraIncident:
    now = datetime(2026, 11, 20, 12, 0, tzinfo=UTC)
    return CraIncident(
        incident_id="CRA-TEST1234",
        release_id="REL-TEST",
        product_name="cra-shield-target-agent",
        release_version="v0.1.0",
        cve_id=CveId("CVE-2026-9001"),
        euvd_id=EuvdId("EUVD-2026-9001"),
        affected_purl=Purl("pkg:pypi/demo@1.0.0"),
        risk_tier=RiskTier.P0_CRA_ART14_KEV,
        intel_sources=("OSV", "ENISA_EUVD_KEV"),
        summary="RCE",
        cvss_score=9.8,
        deadlines=Article14Deadlines.from_detection(now),
        vex_state=VexState.IN_TRIAGE,
        vex_justification=None,
        vex_detail="Triage pending",
        github_issue_url=None,
        vex_document={},
    )


def test_cvss31_calculator_and_safe_float() -> None:
    assert _safe_float(None) is None
    assert _safe_float(True) is None
    assert _safe_float("bad") is None
    assert _safe_float("nan") is None
    assert _safe_float(11.0) is None
    assert _safe_float("9.8") == 9.8

    assert _compute_cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert _compute_cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert _compute_cvss31_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert _compute_cvss31_base_score("CVSS:3.1/AV:N/MALFORMED") is None

    assert _estimate_cvss_from_osv_severity("not-a-list") is None
    assert _estimate_cvss_from_osv_severity(["skip", {"score": "not-cvss"}]) is None
    assert _estimate_cvss_from_osv_severity([{"score": 8.2}]) == 8.2
    assert (
        _estimate_cvss_from_osv_severity(
            [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]
        )
        == 9.8
    )


def test_http_intel_clients_real_schemas_retry_pagination_and_hydration() -> None:
    # 1. Real ENISA EUVD /api/kev/dump schema (retries once on 429, parses cveId + euvdId + sources)
    euvd_attempts = [0]

    def _euvd_kev_dump(req: httpx.Request) -> httpx.Response:
        euvd_attempts[0] += 1
        if euvd_attempts[0] == 1:
            return httpx.Response(429, text="rate limited")
        assert str(req.url).endswith("/kev/dump")
        return httpx.Response(
            200,
            json=[
                "skip-non-dict",
                {"cveId": "NO-CVE-HERE"},
                {
                    "cveId": "CVE-2026-4242",
                    "euvdId": "EUVD-2026-4242",
                    "dateAdded": "2026-11-19",
                    "sources": ["CISA", "ENISA"],
                },
            ],
        )

    euvd = HttpEnisaEuvdClient("https://euvd.example.invalid/api", _mock_client(_euvd_kev_dump))
    entries = euvd.fetch_kev_entries()
    assert len(entries) == 1
    assert entries[0].cve_id.value == "CVE-2026-4242"
    assert entries[0].euvd_id == EuvdId("EUVD-2026-4242")
    assert "CISA, ENISA" in entries[0].summary

    # 2. EUVD falls back from failing /kev/dump -> /exploitedvulnerabilities
    def _euvd_fallback(req: httpx.Request) -> httpx.Response:
        if str(req.url).endswith("/kev/dump"):
            return httpx.Response(404, text="not found")
        return httpx.Response(
            200,
            json={
                "items": [
                    {
                        "id": "EUVD-2026-5555",
                        "aliases": "CVE-2026-5555\nGHSA-5555",
                        "baseScore": 9.1,
                        "description": "Fallback exploited item",
                    }
                ]
            },
        )

    fb_entries = HttpEnisaEuvdClient(
        "https://euvd.example.invalid/api", _mock_client(_euvd_fallback)
    ).fetch_kev_entries()
    assert len(fb_entries) == 1 and fb_entries[0].cve_id.value == "CVE-2026-5555"

    # 3. Unparseable non-empty EUVD list raises IntelFeedError (no silent zero-entry success)
    bad_euvd_items = HttpEnisaEuvdClient(
        "https://euvd.example.invalid/api",
        _mock_client(lambda _: httpx.Response(200, json=[{"unknown_schema": True}])),
    )
    with pytest.raises(IntelFeedError, match="zero parseable CVEs"):
        bad_euvd_items.fetch_kev_entries()

    bad_euvd_shape = HttpEnisaEuvdClient(
        "https://euvd.example.invalid/api",
        _mock_client(lambda _: httpx.Response(200, json={"items": "not-list"})),
    )
    with pytest.raises(IntelFeedError, match="Unexpected ENISA EUVD"):
        bad_euvd_shape.fetch_kev_entries()

    # 4. Permanent 4xx fails fast (no retry); network error & invalid JSON raise IntelFeedError
    perm_calls = [0]

    def _perm_400(req: httpx.Request) -> httpx.Response:
        perm_calls[0] += 1
        return httpx.Response(400, text="bad request")

    cisa_400 = HttpCisaKevClient(
        "https://cisa.example.invalid/kev.json", _mock_client(_perm_400)
    )
    with pytest.raises(IntelFeedError, match="Permanent HTTP 400"):
        cisa_400.fetch_kev_entries()
    assert perm_calls[0] == 1

    def _net_err(req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("dns fail", request=req)

    cisa_net = HttpCisaKevClient(
        "https://cisa.example.invalid/kev.json", _mock_client(_net_err)
    )
    with pytest.raises(IntelFeedError, match="Failed fetching intelligence feed"):
        cisa_net.fetch_kev_entries()

    with pytest.raises(IntelFeedError, match="Invalid JSON"):
        HttpCisaKevClient(
            "https://cisa.example.invalid/kev.json",
            _mock_client(lambda _: httpx.Response(200, text="<html>not json</html>")),
        ).fetch_kev_entries()

    # 5. CISA KEV happy + malformed + 500
    cisa = HttpCisaKevClient(
        "https://cisa.example.invalid/kev.json",
        _mock_client(
            lambda _: httpx.Response(
                200,
                json={
                    "vulnerabilities": [
                        "skip",
                        {"cveID": "INVALID"},
                        {"cveID": "CVE-2026-4242", "shortDescription": "Exploited in wild"},
                    ]
                },
            )
        ),
    )
    cisa_entries = cisa.fetch_kev_entries()
    assert len(cisa_entries) == 1 and cisa_entries[0].cve_id.value == "CVE-2026-4242"

    with pytest.raises(IntelFeedError, match="Unexpected CISA KEV"):
        HttpCisaKevClient(
            "https://cisa.example.invalid/kev.json",
            _mock_client(lambda _: httpx.Response(200, json={"vulnerabilities": "bad"})),
        ).fetch_kev_entries()

    # 6. Real OSV /v1/querybatch minimal records + /v1/vulns hydration + pagination + chunking
    hydrated_calls: list[str] = []

    def _osv_handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if url.endswith("/querybatch"):
            payload = json.loads(req.content.decode())
            queries = payload["queries"]
            results = []
            for q in queries:
                purl_str = q["package"]["purl"]
                if purl_str == "pkg:pypi/paginated@1.0":
                    if q.get("page_token") == "page-2":
                        results.append({"vulns": [{"id": "GHSA-PAGE2", "modified": "2026-11-20Z"}]})
                    else:
                        results.append(
                            {
                                "vulns": [
                                    "skip",
                                    {"id": ""},
                                    {"id": "GHSA-MINIMAL", "modified": "2026-11-20Z"},
                                ],
                                "next_page_token": "page-2",
                            }
                        )
                elif purl_str == "pkg:pypi/cached@1.0":
                    # Reuses GHSA-MINIMAL to exercise per-run hydration cache + inline non-CVE
                    results.append(
                        {
                            "vulns": [
                                {"id": "GHSA-MINIMAL", "modified": "2026-11-20Z"},
                                {"id": "GHSA-NO-CVE", "aliases": []},
                            ]
                        }
                    )
                else:
                    results.append("skip-non-dict")
            return httpx.Response(200, json={"results": results})
        if "/vulns/GHSA-MINIMAL" in url:
            hydrated_calls.append("GHSA-MINIMAL")
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-MINIMAL",
                    "aliases": ["CVE-2026-4242", "CVE-2026-4243"],
                    "severity": [
                        {
                            "type": "CVSS_V3",
                            "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        }
                    ],
                    "summary": "Hydrated multi-CVE RCE",
                },
            )
        if "/vulns/GHSA-PAGE2" in url:
            hydrated_calls.append("GHSA-PAGE2")
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-PAGE2",
                    "aliases": ["CVE-2026-9999"],
                    "summary": "Page 2 vulnerability",
                },
            )
        return httpx.Response(404)

    osv = HttpOsvClient(
        "https://osv.example.invalid/v1/querybatch",
        _mock_client(_osv_handler),
        batch_limit=2,  # forces 2 chunks across 3 PURLs
    )
    assert osv.query_batch([]) == []
    matches = osv.query_batch(
        [
            Purl("pkg:pypi/paginated@1.0"),
            Purl("pkg:pypi/cached@1.0"),
            Purl("pkg:pypi/clean@1.0"),
        ]
    )
    # paginated gets CVE-2026-4242, CVE-2026-4243, CVE-2026-9999; cached gets 4242 + 4243
    assert len(matches) == 5
    assert hydrated_calls == ["GHSA-MINIMAL", "GHSA-PAGE2"]  # GHSA-MINIMAL hydrated only ONCE
    assert matches[0].cvss_score == 9.8

    for bad_osv_resp in (
        httpx.Response(500, text="boom"),
        httpx.Response(200, json={"results": "not-list"}),
    ):
        bad_osv = HttpOsvClient(
            "https://osv.example.invalid/v1/querybatch",
            _mock_client(lambda _, r=bad_osv_resp: r),
        )
        with pytest.raises(IntelFeedError):
            bad_osv.query_batch([Purl("pkg:pypi/a@1")])


def test_github_issue_adapter_validation_retry_and_error_paths() -> None:
    inc = _sample_incident()

    with pytest.raises(InvalidInputError, match="Invalid GitHub repository"):
        DryRunIssueTrackerAdapter("invalid/repo/extra")
    with pytest.raises(InvalidInputError, match="Invalid GitHub repository"):
        DryRunIssueTrackerAdapter("org/..")
    with pytest.raises(InvalidInputError, match="Invalid GitHub repository"):
        HttpGitHubIssueAdapter(
            repository="../traversal",
            token="ghp_test",
            http_client=_mock_client(lambda _: httpx.Response(201)),
        )

    # Retries on 503 then succeeds
    gh_attempts = [0]

    def _gh_retry(req: httpx.Request) -> httpx.Response:
        gh_attempts[0] += 1
        if gh_attempts[0] == 1:
            return httpx.Response(503)
        return httpx.Response(201, json={"html_url": "https://github.com/org/repo/issues/1"})

    gh_ok = HttpGitHubIssueAdapter(
        repository="org/repo", token="ghp_test", http_client=_mock_client(_gh_retry)
    )
    assert gh_ok.open_article14_issue(inc) == "https://github.com/org/repo/issues/1"

    # Permanent 403, invalid JSON, bad html_url, and network error all raise IssueTrackerError
    for handler, match in (
        (lambda _: httpx.Response(403), "HTTP 403"),
        (lambda _: httpx.Response(201, text="not-json"), "invalid JSON"),
        (lambda _: httpx.Response(201, json={"html_url": "http://insecure"}), "html_url"),
        (
            lambda req: (_ for _ in ()).throw(httpx.ConnectError("down", request=req)),
            "failed after retries",
        ),
    ):
        adapter = HttpGitHubIssueAdapter(
            repository="org/repo", token="ghp_test", http_client=_mock_client(handler)
        )
        with pytest.raises(IssueTrackerError, match=match):
            adapter.open_article14_issue(inc)


def test_fastapi_endpoints_auth_strict_payloads_and_cli_lifecycle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _mock_feeds(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "/kev/dump" in url:
            return httpx.Response(
                200,
                json=[{"cveId": "CVE-2026-9001", "euvdId": "EUVD-2026-9001", "sources": ["ENISA"]}],
            )
        if "known_exploited_vulnerabilities" in url:
            return httpx.Response(200, json={"vulnerabilities": []})
        if "/querybatch" in url:
            return httpx.Response(
                200,
                json={"results": [{"vulns": [{"id": "GHSA-9001", "modified": "2026-11-20Z"}]}]},
            )
        if "/vulns/GHSA-9001" in url:
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-9001",
                    "aliases": ["CVE-2026-9001"],
                    "summary": "RCE in demo pkg",
                },
            )
        if "api.github.com/repos/" in url:
            return httpx.Response(
                201, json={"html_url": "https://github.com/jaisato/cra-shield-agentguard/issues/99"}
            )
        return httpx.Response(404)

    monkeypatch.setenv("GITHUB_ISSUE_TOKEN", "ghp_synthetic_test_token")
    mock_http = _mock_client(_mock_feeds)
    ctx = build_container(
        database_url="sqlite:///:memory:",
        http_client=mock_http,
        api_key="test-secret-key",
    )
    auth = {"X-API-Key": "test-secret-key"}

    with TestClient(create_app(ctx)) as client:
        assert client.get("/healthz").status_code == 200
        assert client.get("/readyz").json() == {"status": "ready", "database": "ok"}

        # Missing / wrong X-API-Key rejected with 401 on mutating routes
        assert client.post("/v1/correlate").status_code == 401
        assert client.post("/v1/correlate", headers={"X-API-Key": "wrong"}).status_code == 401

        # Extra unexpected payload field rejected with 422 (extra="forbid")
        extra_rel = client.post(
            "/v1/releases",
            headers=auth,
            json={
                "product_name": "svc",
                "release_version": "v1.0.0",
                "image_digest": "sha256:" + "a" * 64,
                "released_at": "2026-11-01T00:00:00Z",
                "support_until": "2028-11-01T00:00:00Z",
                "sbom_document": {"bomFormat": "CycloneDX", "components": []},
                "rogue_field": True,
            },
        )
        assert extra_rel.status_code == 422

        # Domain validation failure (invalid hex in 71-char digest) -> 400
        bad_rel = client.post(
            "/v1/releases",
            headers=auth,
            json={
                "product_name": "svc",
                "release_version": "v1.0.0",
                "image_digest": "sha256:" + "z" * 64,
                "released_at": "2026-11-01T00:00:00Z",
                "support_until": "2028-11-01T00:00:00Z",
                "sbom_document": {"bomFormat": "CycloneDX", "components": []},
            },
        )
        assert bad_rel.status_code == 400

        # Valid release registration -> 201
        rel_resp = client.post(
            "/v1/releases",
            headers=auth,
            json={
                "product_name": "cra-shield-target-agent",
                "release_version": "v0.1.0",
                "image_digest": "sha256:" + "a" * 64,
                "released_at": "2026-11-01T00:00:00Z",
                "support_until": "2028-11-01T00:00:00Z",
                "sbom_document": {
                    "bomFormat": "CycloneDX",
                    "components": [
                        {"name": "demo-pkg", "version": "1.0", "purl": "pkg:pypi/demo-pkg@1.0"}
                    ],
                },
            },
        )
        assert rel_resp.status_code == 201

        # Trigger correlation -> opens GitHub issue via HttpGitHubIssueAdapter
        corr = client.post("/v1/correlate", headers=auth)
        assert corr.status_code == 200
        corr_data = corr.json()
        assert corr_data["art14_kev_alerts_triggered"] == 1
        assert corr_data["alert_failures"] == 0
        inc_id = corr_data["incident_ids"][0]

        posture = client.get("/v1/posture").json()
        assert posture["open_art14_kev_count"] == 1
        assert posture["incidents"][0]["github_issue_url"].endswith("/issues/99")

        # Export & triage VEX + 404/400 checks
        assert client.get(f"/v1/incidents/{inc_id}/vex").status_code == 200
        assert client.get("/v1/incidents/CRA-404/vex").status_code == 404
        assert (
            client.patch(
                f"/v1/incidents/{inc_id}/vex", headers=auth, json={"vex_state": "not_affected"}
            ).status_code
            == 400
        )
        assert (
            client.patch(
                "/v1/incidents/CRA-404/vex", headers=auth, json={"vex_state": "resolved"}
            ).status_code
            == 404
        )
        triaged = client.patch(
            f"/v1/incidents/{inc_id}/vex",
            headers=auth,
            json={
                "vex_state": "not_affected",
                "justification": "code_not_reachable",
                "detail": "Patched",
            },
        )
        assert triaged.status_code == 200
        assert triaged.json()["vex_state"] == "not_affected"

        # CLI daily runner reuses container cleanly
        cli_out = run_daily_job(ctx)
        assert cli_out["releases_evaluated"] == 1
        assert cli_out["escalated_to_art14_kev"] == 0

    ctx.close()

    # Error responses 503 (both KEV down) and 502 (OSV failure) with sanitized messages
    down_ctx = build_container(
        database_url="sqlite:///:memory:",
        http_client=_mock_client(lambda _: httpx.Response(500)),
    )
    with TestClient(create_app(down_ctx)) as c_down:
        r503 = c_down.post("/v1/correlate")
        assert r503.status_code == 503
        assert "http" not in r503.json()["detail"].lower()
    down_ctx.close()

    osv_fail_http = _mock_client(
        lambda req: (
            httpx.Response(500)
            if "/querybatch" in str(req.url)
            else httpx.Response(200, json={"items": [], "vulnerabilities": []})
        )
    )
    osv_fail_ctx = build_container(database_url="sqlite:///:memory:", http_client=osv_fail_http)
    with TestClient(create_app(osv_fail_ctx)) as c_osv:
        c_osv.post(
            "/v1/releases",
            json={
                "product_name": "svc",
                "release_version": "v1.0.0",
                "image_digest": "sha256:" + "f" * 64,
                "released_at": "2026-11-01T00:00:00Z",
                "support_until": "2028-11-01T00:00:00Z",
                "sbom_document": {
                    "bomFormat": "CycloneDX",
                    "components": [{"name": "x", "purl": "pkg:pypi/x@1"}],
                },
            },
        )
        r502 = c_osv.post("/v1/correlate")
        assert r502.status_code == 502
        assert "http" not in r502.json()["detail"].lower()
    osv_fail_ctx.close()

    # Production feed URL validation enforces https://
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("ENISA_EUVD_BASE_URL", "http://insecure.example.invalid/api")
    with pytest.raises(ValueError, match="Invalid URL scheme"):
        build_container(database_url="sqlite:///:memory:")
    monkeypatch.delenv("APP_ENV", raising=False)
    monkeypatch.delenv("ENISA_EUVD_BASE_URL", raising=False)

    # Default create_app(None) and run_daily_job(None) own & close their containers cleanly
    monkeypatch.delenv("GITHUB_ISSUE_TOKEN", raising=False)
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    with TestClient(create_app()) as owned_client:
        assert owned_client.get("/healthz").status_code == 200

    monkeypatch.setattr(
        "cra_correlator.infrastructure.cli.build_container",
        lambda: build_container(database_url="sqlite:///:memory:", http_client=osv_fail_http),
    )
    assert run_daily_job()["releases_evaluated"] == 0
