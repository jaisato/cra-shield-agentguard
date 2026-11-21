"""Composition Root wiring CRA Correlator Domain Ports to Infrastructure Adapters."""

from __future__ import annotations

import os
from dataclasses import dataclass
from urllib.parse import urlparse

import httpx
from sqlalchemy import Engine

from cra_correlator.application import (
    ExportIncidentVexUseCase,
    GetPostureSummaryUseCase,
    RegisterReleaseUseCase,
    RunCorrelationUseCase,
    TriageIncidentVexUseCase,
)
from cra_correlator.domain import IssueTrackerPort
from cra_correlator.infrastructure.github_issues import (
    DryRunIssueTrackerAdapter,
    HttpGitHubIssueAdapter,
)
from cra_correlator.infrastructure.intel_clients import (
    HttpCisaKevClient,
    HttpEnisaEuvdClient,
    HttpOsvClient,
)
from cra_correlator.infrastructure.persistence import (
    SqlAlchemyIncidentRepository,
    SqlAlchemyReleaseRepository,
    create_correlator_engine,
)

USER_AGENT = "CRA-Shield-Correlator/0.1.0 (+https://cra-shield-agentguard.jasato.com)"


def _validate_feed_url(url: str, name: str, *, require_https: bool) -> str:
    parsed = urlparse(url.strip())
    allowed = {"https"} if require_https else {"http", "https"}
    if parsed.scheme not in allowed or not parsed.hostname:
        raise ValueError(f"Invalid URL scheme/host for {name}: {url!r}")
    return url.strip()


@dataclass(frozen=True, slots=True)
class CraCorrelatorContainer:
    """Dependency injection container with managed HTTP & SQLAlchemy lifecycles."""

    register_release: RegisterReleaseUseCase
    run_correlation: RunCorrelationUseCase
    get_posture: GetPostureSummaryUseCase
    triage_vex: TriageIncidentVexUseCase
    export_vex: ExportIncidentVexUseCase
    engine: Engine
    api_key: str | None = None
    http_client: httpx.Client | None = None

    def close(self) -> None:
        if self.http_client is not None:
            self.http_client.close()
        self.engine.dispose()


def build_container(
    *,
    database_url: str | None = None,
    http_client: httpx.Client | None = None,
    api_key: str | None = None,
) -> CraCorrelatorContainer:
    """Assemble and validate adapters from environment variables."""
    app_env = os.getenv("APP_ENV", "development").strip().lower()
    require_https = app_env == "production"

    db_url = database_url or os.getenv("DATABASE_URL", "sqlite:///:memory:")
    euvd_base = _validate_feed_url(
        os.getenv("ENISA_EUVD_BASE_URL", "https://euvdservices.enisa.europa.eu/api"),
        "ENISA_EUVD_BASE_URL",
        require_https=require_https,
    )
    osv_url = _validate_feed_url(
        os.getenv("OSV_API_URL", "https://api.osv.dev/v1/querybatch"),
        "OSV_API_URL",
        require_https=require_https,
    )
    cisa_url = _validate_feed_url(
        os.getenv(
            "CISA_KEV_URL",
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        ),
        "CISA_KEV_URL",
        require_https=require_https,
    )
    github_repo = os.getenv("GITHUB_REPOSITORY", "jaisato/cra-shield-agentguard")
    github_token = os.getenv("GITHUB_ISSUE_TOKEN", "").strip()
    env_api_key = os.getenv("CRA_CORRELATOR_API_KEY", "").strip() or None
    effective_api_key = api_key if api_key is not None else env_api_key

    engine = create_correlator_engine(db_url)
    release_repo = SqlAlchemyReleaseRepository(engine)
    incident_repo = SqlAlchemyIncidentRepository(engine)

    owned_client = http_client is None
    client = http_client or httpx.Client(
        timeout=15.0,
        follow_redirects=False,
        headers={"User-Agent": USER_AGENT},
    )

    issue_tracker: IssueTrackerPort
    if github_token:
        issue_tracker = HttpGitHubIssueAdapter(
            repository=github_repo, token=github_token, http_client=client
        )
    else:
        issue_tracker = DryRunIssueTrackerAdapter(repository=github_repo)

    return CraCorrelatorContainer(
        register_release=RegisterReleaseUseCase(release_repo),
        run_correlation=RunCorrelationUseCase(
            release_repo=release_repo,
            incident_repo=incident_repo,
            euvd_intel=HttpEnisaEuvdClient(euvd_base, client),
            cisa_intel=HttpCisaKevClient(cisa_url, client),
            osv_intel=HttpOsvClient(osv_url, client),
            issue_tracker=issue_tracker,
        ),
        get_posture=GetPostureSummaryUseCase(release_repo, incident_repo),
        triage_vex=TriageIncidentVexUseCase(incident_repo),
        export_vex=ExportIncidentVexUseCase(incident_repo),
        engine=engine,
        api_key=effective_api_key,
        http_client=client if owned_client else None,
    )
