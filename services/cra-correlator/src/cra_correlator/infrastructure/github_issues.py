"""Outbound Issue Tracker Adapters opening CRA Article 14 SLA alert issues."""

from __future__ import annotations

import re

import httpx

from cra_correlator.domain import CraIncident, InvalidInputError, IssueTrackerError

_REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9_.-]{1,100}\Z")


def _validate_repository(repository: str) -> str:
    if not _REPO_RE.match(repository):
        raise InvalidInputError(f"Invalid GitHub repository slug: {repository!r}")
    _, repo_name = repository.split("/", 1)
    if repo_name in {".", ".."} or ".." in repo_name:
        raise InvalidInputError(f"Invalid GitHub repository slug: {repository!r}")
    return repository


def format_article14_issue_body(incident: CraIncident) -> str:
    """Render an actionable GitHub Issue body containing CRA Article 14 deadlines & VEX status."""
    d = incident.deadlines
    t24 = d.early_warning_24h.strftime("%Y-%m-%dT%H:%M:%SZ")
    t72 = d.notification_72h.strftime("%Y-%m-%dT%H:%M:%SZ")
    t14d = d.final_report_14d.strftime("%Y-%m-%dT%H:%M:%SZ")
    euvd_line = incident.euvd_id.value if incident.euvd_id else "Pending EUVD assignment (CISA KEV)"
    return (
        f"## EU Cyber Resilience Act (CRA) Article 14 Alert\n\n"
        f"- **Incident ID**: `{incident.incident_id}`\n"
        f"- **Product / Release**: `{incident.product_name}` `{incident.release_version}`\n"
        f"- **CVE**: `{incident.cve_id.value}` | **ENISA EUVD**: `{euvd_line}`\n"
        f"- **Affected Component (PURL)**: `{incident.affected_purl.value}`\n"
        f"- **Intel Provenance**: `{', '.join(incident.intel_sources)}`\n"
        f"- **VEX Initial State**: `{incident.vex_state.value}`\n\n"
        f"### Statutory CRA Article 14 Reporting Deadlines (UTC)\n"
        f"| Milestone | Deadline (UTC) |\n"
        f"| :--- | :--- |\n"
        f"| **24h Early Warning** (CSIRT / ENISA) | `{t24}` |\n"
        f"| **72h Vulnerability Notification** | `{t72}` |\n"
        f"| **14-Day Final Report** | `{t14d}` |\n\n"
        f"### Summary\n{incident.summary}\n"
    )


class DryRunIssueTrackerAdapter:
    """Records CRA Art. 14 alerts locally when GITHUB_ISSUE_TOKEN is not configured."""

    def __init__(self, repository: str) -> None:
        self._repository = _validate_repository(repository)
        self.created_issues: list[dict[str, str]] = []

    def open_article14_issue(self, incident: CraIncident) -> str:
        title = (
            f"[CRA Art. 14 - 24h SLA] {incident.cve_id.value} in "
            f"{incident.product_name} {incident.release_version}"
        )
        url = f"https://github.com/{self._repository}/issues/dry-run-{incident.incident_id}"
        self.created_issues.append(
            {"title": title, "body": format_article14_issue_body(incident), "url": url}
        )
        return url


class HttpGitHubIssueAdapter:
    """Opens labeled CRA Art. 14 issues via GitHub REST API with validation and retry."""

    def __init__(self, *, repository: str, token: str, http_client: httpx.Client) -> None:
        self._repository = _validate_repository(repository)
        self._token = token
        self._client = http_client

    def open_article14_issue(self, incident: CraIncident) -> str:
        title = (
            f"[CRA Art. 14 - 24h SLA] {incident.cve_id.value} in "
            f"{incident.product_name} {incident.release_version}"
        )
        url = f"https://api.github.com/repos/{self._repository}/issues"
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        payload = {
            "title": title,
            "body": format_article14_issue_body(incident),
            "labels": ["cra-art14-kev", "security"],
        }

        last_err: Exception | None = None
        for _ in range(2):
            try:
                resp = self._client.post(url, headers=headers, json=payload)
            except httpx.HTTPError as exc:
                last_err = exc
                continue

            if resp.status_code == 429 or resp.status_code >= 500:
                last_err = IssueTrackerError(f"Transient GitHub API HTTP {resp.status_code}")
                continue
            if resp.status_code >= 400:
                raise IssueTrackerError(
                    f"GitHub API rejected issue creation: HTTP {resp.status_code}"
                )
            try:
                body = resp.json()
            except ValueError as exc:
                raise IssueTrackerError("GitHub API returned invalid JSON") from exc
            html_url = body.get("html_url") if isinstance(body, dict) else None
            if not isinstance(html_url, str) or not html_url.startswith("https://"):
                raise IssueTrackerError("GitHub API response missing valid 'html_url'")
            return html_url

        raise IssueTrackerError(
            f"GitHub issue creation failed after retries: {last_err}"
        ) from last_err
