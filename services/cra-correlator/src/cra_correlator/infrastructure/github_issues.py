"""Outbound Issue Tracker Adapters opening CRA Article 14 SLA alert issues."""

from __future__ import annotations

import httpx

from cra_correlator.domain import CraIncident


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
        self._repository = repository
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
    """Opens labeled CRA Art. 14 issues directly via the GitHub REST API."""

    def __init__(self, *, repository: str, token: str, http_client: httpx.Client) -> None:
        self._repository = repository
        self._token = token
        self._client = http_client

    def open_article14_issue(self, incident: CraIncident) -> str:
        title = (
            f"[CRA Art. 14 - 24h SLA] {incident.cve_id.value} in "
            f"{incident.product_name} {incident.release_version}"
        )
        resp = self._client.post(
            f"https://api.github.com/repos/{self._repository}/issues",
            headers={
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            json={
                "title": title,
                "body": format_article14_issue_body(incident),
                "labels": ["cra-art14-kev", "security"],
            },
        )
        resp.raise_for_status()
        body = resp.json()
        return str(body.get("html_url", ""))
