"""Resilient HTTP Intelligence Adapters for ENISA EUVD, OSV, and CISA KEV."""

from __future__ import annotations

import math
import re
from typing import Any

import httpx

from cra_correlator.domain import CveId, EuvdId, KevEntry, OsvMatch, Purl

_CVE_EXTRACT_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_EUVD_EXTRACT_RE = re.compile(r"EUVD-\d{4}-\d{4,}", re.IGNORECASE)


def _safe_float(raw: Any) -> float | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    return val if math.isfinite(val) and 0.0 <= val <= 10.0 else None


def _get_json_with_retry(
    client: httpx.Client,
    url: str,
    *,
    max_attempts: int = 2,
) -> Any:
    last_err: Exception | None = None
    for _ in range(max_attempts):
        try:
            resp = client.get(url)
            if resp.status_code >= 500 or resp.status_code == 429:
                last_err = RuntimeError(f"Transient HTTP {resp.status_code} from {url}")
                continue
            resp.raise_for_status()
            return resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            last_err = exc
    raise RuntimeError(f"Failed fetching intelligence feed {url}: {last_err}") from last_err


class HttpEnisaEuvdClient:
    """Queries the public keyless ENISA EUVD REST API (/api/kev/dump) with schema resilience.

    Because ENISA EUVD is actively maturing and may omit CWE/CPE fields or store CVE IDs
    inside newline/comma-separated 'aliases', this adapter extracts CVE/EUVD pairs defensively.
    """

    def __init__(self, base_url: str, http_client: httpx.Client) -> None:
        self._base_url = base_url.rstrip("/")
        self._client = http_client

    def fetch_kev_entries(self) -> list[KevEntry]:
        data = _get_json_with_retry(self._client, f"{self._base_url}/kev/dump")
        items = data.get("items", []) if isinstance(data, dict) else data
        if not isinstance(items, list):
            raise RuntimeError("Unexpected ENISA EUVD /kev/dump payload structure")

        entries: list[KevEntry] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            raw_id = str(item.get("id", ""))
            raw_aliases = str(item.get("aliases", ""))
            combined = f"{raw_id} {raw_aliases}"

            cve_match = _CVE_EXTRACT_RE.search(combined)
            if not cve_match:
                continue
            euvd_match = _EUVD_EXTRACT_RE.search(combined)
            euvd_id = EuvdId(euvd_match.group(0)) if euvd_match else None

            entries.append(
                KevEntry(
                    cve_id=CveId(cve_match.group(0)),
                    euvd_id=euvd_id,
                    source="ENISA_EUVD_KEV",
                    cvss_score=_safe_float(item.get("baseScore")),
                    summary=str(item.get("description") or "ENISA EUVD actively exploited CVE"),
                )
            )
        return entries


class HttpCisaKevClient:
    """Queries the public CISA Known Exploited Vulnerabilities JSON feed as dual-intel fallback."""

    def __init__(self, feed_url: str, http_client: httpx.Client) -> None:
        self._feed_url = feed_url
        self._client = http_client

    def fetch_kev_entries(self) -> list[KevEntry]:
        data = _get_json_with_retry(self._client, self._feed_url)
        vulns = data.get("vulnerabilities", []) if isinstance(data, dict) else None
        if not isinstance(vulns, list):
            raise RuntimeError("Unexpected CISA KEV JSON payload structure")

        entries: list[KevEntry] = []
        for item in vulns:
            if not isinstance(item, dict):
                continue
            raw_cve = item.get("cveID")
            if not isinstance(raw_cve, str) or not _CVE_EXTRACT_RE.fullmatch(raw_cve.strip()):
                continue
            entries.append(
                KevEntry(
                    cve_id=CveId(raw_cve),
                    euvd_id=None,
                    source="CISA_KEV",
                    cvss_score=None,
                    summary=str(
                        item.get("shortDescription")
                        or item.get("vulnerabilityName")
                        or "CISA KEV actively exploited vulnerability"
                    ),
                )
            )
        return entries


class HttpOsvClient:
    """Queries OSV /v1/querybatch by exact Package URL (PURL) to compensate for EUVD CPE gaps."""

    def __init__(self, querybatch_url: str, http_client: httpx.Client) -> None:
        self._url = querybatch_url
        self._client = http_client

    def query_batch(self, purls: list[Purl]) -> list[OsvMatch]:
        if not purls:
            return []

        payload = {"queries": [{"package": {"purl": p.value}} for p in purls]}
        try:
            resp = self._client.post(self._url, json=payload)
            resp.raise_for_status()
            body = resp.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise RuntimeError(f"OSV batch query failed: {exc}") from exc

        results = body.get("results", []) if isinstance(body, dict) else None
        if not isinstance(results, list):
            raise RuntimeError("Unexpected OSV /v1/querybatch payload structure")

        matches: list[OsvMatch] = []
        for purl, result_item in zip(purls, results, strict=False):
            if not isinstance(result_item, dict):
                continue
            vulns = result_item.get("vulns", [])
            if not isinstance(vulns, list):
                continue
            for vuln in vulns:
                if not isinstance(vuln, dict):
                    continue
                osv_id = str(vuln.get("id", "OSV-UNKNOWN"))
                aliases = vuln.get("aliases", [])
                alias_str = " ".join(str(a) for a in aliases) if isinstance(aliases, list) else ""
                cve_match = _CVE_EXTRACT_RE.search(f"{osv_id} {alias_str}")
                if not cve_match:
                    continue
                summary = str(vuln.get("summary") or f"Vulnerability {osv_id} in {purl.value}")
                matches.append(
                    OsvMatch(
                        purl=purl,
                        cve_id=CveId(cve_match.group(0)),
                        osv_id=osv_id,
                        cvss_score=_safe_float(vuln.get("cvss_score")),
                        summary=summary,
                    )
                )
        return matches
