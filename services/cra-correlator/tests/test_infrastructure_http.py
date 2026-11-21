"""Infrastructure tests for EUVD/OSV/CISA HTTP clients, GitHub Issues, FastAPI API, and CLI."""

from __future__ import annotations

import httpx
import pytest
from fastapi.testclient import TestClient

from cra_correlator.domain import Purl
from cra_correlator.infrastructure.cli import run_daily_job
from cra_correlator.infrastructure.container import build_container
from cra_correlator.infrastructure.github_issues import HttpGitHubIssueAdapter
from cra_correlator.infrastructure.http_app import create_app
from cra_correlator.infrastructure.intel_clients import (
    HttpCisaKevClient,
    HttpEnisaEuvdClient,
    HttpOsvClient,
    _safe_float,
)


def _mock_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_http_intel_clients_parse_real_formats_retry_and_handle_errors() -> None:
    assert _safe_float(None) is None
    assert _safe_float(True) is None
    assert _safe_float("bad") is None
    assert _safe_float("nan") is None
    assert _safe_float(11.0) is None
    assert _safe_float("9.8") == 9.8

    # ENISA EUVD retries once on 503 then succeeds (with missing CWE/CPE fields)
    attempts = [0]

    def _euvd_handler(req: httpx.Request) -> httpx.Response:
        attempts[0] += 1
        if attempts[0] == 1:
            return httpx.Response(503, text="overloaded")
        return httpx.Response(
            200,
            json={
                "items": [
                    "skip-non-dict",
                    {"id": "EUVD-2026-0001", "aliases": "no-cve-here"},
                    {
                        "id": "EUVD-2026-4242",
                        "aliases": "CVE-2026-4242\nGHSA-xxxx",
                        "baseScore": 9.8,
                        "description": "Active RCE",
                    },
                ]
            },
        )

    euvd = HttpEnisaEuvdClient("https://euvd.example.invalid/api", _mock_client(_euvd_handler))
    euvd_entries = euvd.fetch_kev_entries()
    assert len(euvd_entries) == 1
    assert euvd_entries[0].cve_id.value == "CVE-2026-4242"
    assert euvd_entries[0].euvd_id and euvd_entries[0].euvd_id.value == "EUVD-2026-4242"

    bad_euvd = HttpEnisaEuvdClient(
        "https://euvd.example.invalid/api",
        _mock_client(lambda _: httpx.Response(200, json={"items": "not-list"})),
    )
    with pytest.raises(RuntimeError, match="Unexpected ENISA EUVD"):
        bad_euvd.fetch_kev_entries()

    # CISA KEV client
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
    assert len(cisa_entries) == 1
    assert cisa_entries[0].cve_id.value == "CVE-2026-4242"

    bad_cisa = HttpCisaKevClient(
        "https://cisa.example.invalid/kev.json",
        _mock_client(lambda _: httpx.Response(200, json={"vulnerabilities": "bad"})),
    )
    with pytest.raises(RuntimeError, match="Unexpected CISA KEV"):
        bad_cisa.fetch_kev_entries()

    # Persistent HTTP 500 exhausts retries
    down_cisa = HttpCisaKevClient(
        "https://cisa.example.invalid/kev.json",
        _mock_client(lambda _: httpx.Response(500, text="down")),
    )
    with pytest.raises(RuntimeError, match="Failed fetching intelligence feed"):
        down_cisa.fetch_kev_entries()

    # OSV querybatch client
    osv = HttpOsvClient(
        "https://osv.example.invalid/v1/querybatch",
        _mock_client(
            lambda _: httpx.Response(
                200,
                json={
                    "results": [
                        "skip",
                        {"vulns": "not-list"},
                        {
                            "vulns": [
                                "skip",
                                {"id": "GHSA-NO-CVE", "aliases": []},
                                {
                                    "id": "GHSA-4242",
                                    "aliases": ["CVE-2026-4242"],
                                    "cvss_score": 9.8,
                                    "summary": "Critical bug",
                                },
                            ]
                        },
                    ]
                },
            )
        ),
    )
    assert osv.query_batch([]) == []
    matches = osv.query_batch(
        [Purl("pkg:pypi/a@1"), Purl("pkg:pypi/b@1"), Purl("pkg:pypi/vuln@1.0.0")]
    )
    assert len(matches) == 1
    assert matches[0].cve_id.value == "CVE-2026-4242"

    for bad_osv_resp in (
        httpx.Response(500, text="boom"),
        httpx.Response(200, json={"results": "not-list"}),
    ):
        bad_osv = HttpOsvClient(
            "https://osv.example.invalid/v1/querybatch",
            _mock_client(lambda _, r=bad_osv_resp: r),
        )
        with pytest.raises(RuntimeError):
            bad_osv.query_batch([Purl("pkg:pypi/a@1")])


def test_fastapi_endpoints_github_issue_adapter_and_daily_cli(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _mock_feeds(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if "/kev/dump" in url:
            return httpx.Response(
                200,
                json=[
                    {
                        "id": "EUVD-2026-9001",
                        "aliases": "CVE-2026-9001",
                        "baseScore": 9.8,
                        "description": "Zero-day active exploitation",
                    }
                ],
            )
        if "known_exploited_vulnerabilities" in url:
            return httpx.Response(200, json={"vulnerabilities": []})
        if "/querybatch" in url:
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "vulns": [
                                {
                                    "id": "GHSA-9001",
                                    "aliases": ["CVE-2026-9001"],
                                    "summary": "RCE in demo pkg",
                                }
                            ]
                        }
                    ]
                },
            )
        if "api.github.com/repos/" in url:
            return httpx.Response(
                201, json={"html_url": "https://github.com/jaisato/cra-shield-agentguard/issues/99"}
            )
        return httpx.Response(404)

    monkeypatch.setenv("GITHUB_ISSUE_TOKEN", "ghp_synthetic_test_token")
    mock_http = _mock_client(_mock_feeds)
    ctx = build_container(database_url="sqlite:///:memory:", http_client=mock_http)

    with TestClient(create_app(ctx)) as client:
        assert client.get("/healthz").status_code == 200
        assert client.get("/readyz").json()["status"] == "ready"

        # Invalid release -> 400
        bad_rel = client.post(
            "/v1/releases",
            json={
                "product_name": "svc",
                "release_version": "v1.0.0",
                "image_digest": "invalid",
                "released_at": "2026-11-01T00:00:00Z",
                "support_until": "2028-11-01T00:00:00Z",
                "sbom_document": {"bomFormat": "CycloneDX", "components": []},
            },
        )
        assert bad_rel.status_code == 400

        # Valid release registration -> 201
        rel_resp = client.post(
            "/v1/releases",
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
        corr = client.post("/v1/correlate")
        assert corr.status_code == 200
        corr_data = corr.json()
        assert corr_data["art14_kev_alerts_triggered"] == 1
        inc_id = corr_data["incident_ids"][0]

        posture = client.get("/v1/posture").json()
        assert posture["open_art14_kev_count"] == 1
        assert posture["incidents"][0]["github_issue_url"].endswith("/issues/99")

        # Export & triage VEX + 404/400 checks
        assert client.get(f"/v1/incidents/{inc_id}/vex").status_code == 200
        assert client.get("/v1/incidents/CRA-404/vex").status_code == 404
        assert (
            client.patch(
                f"/v1/incidents/{inc_id}/vex", json={"vex_state": "not_affected"}
            ).status_code
            == 400
        )
        assert (
            client.patch(
                "/v1/incidents/CRA-404/vex", json={"vex_state": "resolved"}
            ).status_code
            == 404
        )
        triaged = client.patch(
            f"/v1/incidents/{inc_id}/vex",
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

    # Error responses 503 (both KEV down) and 502 (OSV failure)
    down_ctx = build_container(
        database_url="sqlite:///:memory:",
        http_client=_mock_client(lambda _: httpx.Response(500)),
    )
    with TestClient(create_app(down_ctx)) as c_down:
        assert c_down.post("/v1/correlate").status_code == 503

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
        assert c_osv.post("/v1/correlate").status_code == 502

    # Verify default owned-client container closes cleanly
    monkeypatch.delenv("GITHUB_ISSUE_TOKEN", raising=False)
    monkeypatch.setenv("DATABASE_URL", "sqlite:///:memory:")
    default_ctx = build_container()
    assert default_ctx.http_client is not None
    default_ctx.close()
    assert default_ctx.http_client.is_closed is True
    assert HttpGitHubIssueAdapter is not None
