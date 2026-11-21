"""Resilient HTTP Intelligence Adapters for real ENISA EUVD, OSV, and CISA KEV schemas."""

from __future__ import annotations

import math
import re
from typing import Any
from urllib.parse import quote

import httpx

from cra_correlator.domain import CveId, EuvdId, IntelFeedError, KevEntry, OsvMatch, Purl

_CVE_EXTRACT_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_EUVD_EXTRACT_RE = re.compile(r"EUVD-\d{4}-\d{4,}", re.IGNORECASE)
_OSV_BATCH_LIMIT = 1000


def _safe_float(raw: Any) -> float | None:
    if raw is None or isinstance(raw, bool):
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    return val if math.isfinite(val) and 0.0 <= val <= 10.0 else None


def _estimate_cvss_from_osv_severity(severity_list: Any) -> float | None:
    """Extract numeric CVSS score or compute approximate CVSS v3.1 base score from vector."""
    if not isinstance(severity_list, list):
        return None
    for entry in severity_list:
        if not isinstance(entry, dict):
            continue
        raw_score = entry.get("score")
        direct = _safe_float(raw_score)
        if direct is not None:
            return direct
        if isinstance(raw_score, str) and raw_score.startswith("CVSS:3."):
            return _compute_cvss31_base_score(raw_score)
    return None


def _compute_cvss31_base_score(vector: str) -> float | None:
    """Compute standard CVSS v3.1 base score from a vector string (zero external deps)."""
    metrics: dict[str, str] = {}
    for part in vector.split("/")[1:]:
        if ":" in part:
            k, v = part.split(":", 1)
            metrics[k] = v

    av_map = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
    ac_map = {"L": 0.77, "H": 0.44}
    ui_map = {"N": 0.85, "R": 0.62}
    cia_map = {"N": 0.0, "L": 0.22, "H": 0.56}
    scope = metrics.get("S")
    pr_map = (
        {"N": 0.85, "L": 0.68, "H": 0.50}
        if scope == "C"
        else {"N": 0.85, "L": 0.62, "H": 0.27}
    )

    try:
        av = av_map[metrics["AV"]]
        ac = ac_map[metrics["AC"]]
        pr = pr_map[metrics["PR"]]
        ui = ui_map[metrics["UI"]]
        c = cia_map[metrics["C"]]
        i = cia_map[metrics["I"]]
        a = cia_map[metrics["A"]]
    except KeyError:
        return None

    iss = 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
    impact = (
        7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15) if scope == "C" else 6.42 * iss
    )
    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    raw = (
        min(1.08 * (impact + exploitability), 10.0)
        if scope == "C"
        else min(impact + exploitability, 10.0)
    )
    return math.ceil(raw * 10.0) / 10.0


def _request_json_with_retry(
    client: httpx.Client,
    method: str,
    url: str,
    *,
    json_body: dict[str, Any] | None = None,
    max_attempts: int = 2,
) -> Any:
    """Retry ONLY transient network errors, HTTP 429, and HTTP 5xx; fail fast on permanent 4xx."""
    last_err: Exception | None = None
    for _ in range(max_attempts):
        try:
            resp = client.request(method, url, json=json_body)
        except httpx.HTTPError as exc:
            last_err = exc
            continue

        if resp.status_code == 429 or resp.status_code >= 500:
            last_err = IntelFeedError(f"Transient HTTP {resp.status_code} from {url}")
            continue
        if resp.status_code >= 400:
            raise IntelFeedError(f"Permanent HTTP {resp.status_code} from {url}")
        try:
            return resp.json()
        except ValueError as exc:
            raise IntelFeedError(f"Invalid JSON returned from {url}") from exc
    raise IntelFeedError(f"Failed fetching intelligence feed {url}: {last_err}") from last_err


class HttpEnisaEuvdClient:
    """Queries public keyless ENISA EUVD API supporting real /api/kev/dump & exploited fallback.

    Supports both:
    - Live `/api/kev/dump` objects: `{"cveId": "CVE-...", "euvdId": "EUVD-...", "sources": [...]}`
    - EUVD list/search objects (`/api/exploitedvulnerabilities`, `/api/criticalvulnerabilities`):
      `{"id": "EUVD-...", "aliases": "CVE-...\\nGHSA-...", "baseScore": 9.8, "description": "..."}`
    """

    def __init__(self, base_url: str, http_client: httpx.Client) -> None:
        self._base_url = base_url.rstrip("/")
        self._client = http_client

    def fetch_kev_entries(self) -> list[KevEntry]:
        try:
            data = _request_json_with_retry(self._client, "GET", f"{self._base_url}/kev/dump")
            return self._parse_euvd_items(data, endpoint="/kev/dump")
        except IntelFeedError:
            # EUVD-native fallback to /api/exploitedvulnerabilities before triggering CISA failover
            fallback = _request_json_with_retry(
                self._client, "GET", f"{self._base_url}/exploitedvulnerabilities"
            )
            return self._parse_euvd_items(fallback, endpoint="/exploitedvulnerabilities")

    @staticmethod
    def _parse_euvd_items(data: Any, *, endpoint: str) -> list[KevEntry]:
        items = data.get("items", []) if isinstance(data, dict) else data
        if not isinstance(items, list):
            raise IntelFeedError(f"Unexpected ENISA EUVD {endpoint} payload structure")

        entries: list[KevEntry] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            combined_parts = [
                str(item.get("cveId") or ""),
                str(item.get("euvdId") or ""),
                str(item.get("id") or ""),
                str(item.get("aliases") or ""),
            ]
            combined = " ".join(combined_parts)
            cve_matches = list(dict.fromkeys(m.upper() for m in _CVE_EXTRACT_RE.findall(combined)))
            if not cve_matches:
                continue

            euvd_match = _EUVD_EXTRACT_RE.search(combined)
            euvd_id = EuvdId(euvd_match.group(0)) if euvd_match else None
            cvss = _safe_float(item.get("baseScore"))
            sources_raw = item.get("sources")
            sources_note = (
                f" (sources: {', '.join(str(s) for s in sources_raw)})"
                if isinstance(sources_raw, list) and sources_raw
                else ""
            )
            summary = str(
                item.get("description")
                or f"ENISA EUVD actively exploited vulnerability{sources_note}"
            )
            for cve in cve_matches:
                entries.append(
                    KevEntry(
                        cve_id=CveId(cve),
                        euvd_id=euvd_id,
                        source="ENISA_EUVD_KEV",
                        cvss_score=cvss,
                        summary=summary,
                    )
                )

        if items and not entries:
            raise IntelFeedError(
                f"ENISA EUVD {endpoint} returned {len(items)} items but zero parseable CVEs"
            )
        return entries


class HttpCisaKevClient:
    """Queries the public CISA Known Exploited Vulnerabilities JSON feed as dual-intel fallback."""

    def __init__(self, feed_url: str, http_client: httpx.Client) -> None:
        self._feed_url = feed_url
        self._client = http_client

    def fetch_kev_entries(self) -> list[KevEntry]:
        data = _request_json_with_retry(self._client, "GET", self._feed_url)
        vulns = data.get("vulnerabilities", []) if isinstance(data, dict) else None
        if not isinstance(vulns, list):
            raise IntelFeedError("Unexpected CISA KEV JSON payload structure")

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
    """Queries OSV /v1/querybatch (chunked + paginated) and hydrates full records via /v1/vulns."""

    def __init__(
        self,
        querybatch_url: str,
        http_client: httpx.Client,
        *,
        batch_limit: int = _OSV_BATCH_LIMIT,
    ) -> None:
        self._url = querybatch_url
        self._vulns_base_url = querybatch_url.rsplit("/", 1)[0] + "/vulns"
        self._client = http_client
        self._batch_limit = batch_limit

    def query_batch(self, purls: list[Purl]) -> list[OsvMatch]:
        if not purls:
            return []

        raw_pairs: list[tuple[Purl, dict[str, Any]]] = []
        for offset in range(0, len(purls), self._batch_limit):
            chunk = purls[offset : offset + self._batch_limit]
            self._collect_chunk(chunk, raw_pairs)

        vuln_cache: dict[str, dict[str, Any]] = {}
        matches: list[OsvMatch] = []
        for purl, vuln in raw_pairs:
            osv_id = str(vuln.get("id", "")).strip()
            if not osv_id:
                continue
            hydrated = self._hydrate_if_minimal(osv_id, vuln, vuln_cache)
            aliases = hydrated.get("aliases", [])
            alias_str = " ".join(str(a) for a in aliases) if isinstance(aliases, list) else ""
            cve_ids = list(
                dict.fromkeys(m.upper() for m in _CVE_EXTRACT_RE.findall(f"{osv_id} {alias_str}"))
            )
            if not cve_ids:
                continue
            cvss = _estimate_cvss_from_osv_severity(hydrated.get("severity")) or _safe_float(
                hydrated.get("cvss_score")
            )
            summary = str(hydrated.get("summary") or f"Vulnerability {osv_id} in {purl.value}")
            for cve in cve_ids:
                matches.append(
                    OsvMatch(
                        purl=purl,
                        cve_id=CveId(cve),
                        osv_id=osv_id,
                        cvss_score=cvss,
                        summary=summary,
                    )
                )
        return matches

    def _collect_chunk(
        self, chunk: list[Purl], out: list[tuple[Purl, dict[str, Any]]]
    ) -> None:
        pending: list[tuple[Purl, str | None]] = [(p, None) for p in chunk]
        while pending:
            queries = [
                (
                    {"package": {"purl": p.value}, "page_token": token}
                    if token
                    else {"package": {"purl": p.value}}
                )
                for p, token in pending
            ]
            body = _request_json_with_retry(
                self._client, "POST", self._url, json_body={"queries": queries}
            )
            results = body.get("results", []) if isinstance(body, dict) else None
            if not isinstance(results, list):
                raise IntelFeedError("Unexpected OSV /v1/querybatch payload structure")

            next_pending: list[tuple[Purl, str | None]] = []
            for (purl, _), result_item in zip(pending, results, strict=False):
                if not isinstance(result_item, dict):
                    continue
                vulns = result_item.get("vulns", [])
                if isinstance(vulns, list):
                    for vuln in vulns:
                        if isinstance(vuln, dict):
                            out.append((purl, vuln))
                next_token = result_item.get("next_page_token")
                if isinstance(next_token, str) and next_token:
                    next_pending.append((purl, next_token))
            pending = next_pending

    def _hydrate_if_minimal(
        self,
        osv_id: str,
        vuln: dict[str, Any],
        cache: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        # Real /v1/querybatch returns minimal {id, modified} without aliases/summary/severity
        if "aliases" in vuln or "summary" in vuln or "severity" in vuln:
            return vuln
        if osv_id in cache:
            return cache[osv_id]
        detail = _request_json_with_retry(
            self._client, "GET", f"{self._vulns_base_url}/{quote(osv_id, safe='')}"
        )
        hydrated = detail if isinstance(detail, dict) else vuln
        cache[osv_id] = hydrated
        return hydrated
