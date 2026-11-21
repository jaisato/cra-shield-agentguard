# ADR-0003: Resilient Dual Vulnerability Intelligence (ENISA EUVD + OSV + CISA KEV Failover)

- **Status**: Accepted
- **Date**: 2026-11-21
- **Deciders**: Principal Security Architect (CRA-Shield & AgentGuard)
- **Technical Story**: Daily CRA Article 14 vulnerability surveillance (`services/cra-correlator/`) correlating active product SBOM PURLs without single-feed SPOFs.

## Context and Problem Statement

Under **EU CRA Article 14** (applicable from September 11, 2026), manufacturers must issue an early warning within **24 hours**, a formal notification within **72 hours**, and a final report within **14 days** upon becoming aware of an **actively exploited vulnerability** in a supported product release. Relying solely on a single public vulnerability API creates two operational hazards:

1. **False Negatives on Exact Package Versions**: KEV catalogs (ENISA EUVD and CISA KEV) index vulnerabilities by `CVE-YYYY-NNNN` / `EUVD-YYYY-NNNN` and prose descriptions—not exact ecosystem PURLs (`pkg:pypi/cryptography@43.0.0`).
2. **Feed Outage / Rate-Limit SPOF**: A temporary outage or schema drift in ENISA EUVD during a daily cron run must not blind European CRA Article 14 compliance monitoring—nor should a silent double outage produce a false "all clear" report.

## Decision Drivers

- **EU Regulatory Authority**: Prioritize the official **ENISA European Vulnerability Database (EUVD)** (`/api/kev/dump` with `/api/exploitedvulnerabilities` paginated fallback) to record canonical `EUVD-YYYY-NNNN` IDs alongside CVEs.
- **Exact PURL Package-Version Resolution**: Use **OSV** (`/v1/querybatch` with chunking/pagination + `/v1/vulns/{id}` hydration + deterministic CVSS v3.1 vector scoring) to map SBOM PURLs to exact affected CVEs with near-zero CPE fuzzy-matching false positives.
- **Failover with Fail-Closed Double-Outage Guard**: Cross-verify active exploitation with **CISA KEV** so either feed failing degrades gracefully with an explicit telemetry flag (`euvd_degraded` / `cisa_degraded`), while **both** failing aborts fail-closed (`IntelFeedUnavailableError`, HTTP 503).

## Considered Options

1. **Triple-Source Architecture: OSV (PURL resolution) + ENISA EUVD (Primary EU KEV) + CISA KEV (Failover KEV) (Chosen)**
2. **NVD API + CPE Matching Only**
3. **ENISA EUVD Only (No OSV / No CISA KEV)**

## Decision Outcome

**Chosen option: OSV PURL Resolution + ENISA EUVD Primary + CISA KEV Failover (`services/cra-correlator/`).**

### Consequences

- **Positive**:
  - **Deterministic Risk Tiering & Escalation**: `CraIncident.reconcile_intelligence` classifies CVEs into `P0_CRA_ART14_KEV` (in EUVD or CISA KEV -> 24h/72h/14d countdowns + GitHub Issue alert), `P1_CRITICAL_NON_KEV` (CVSS >= 9.0), and `P2_STANDARD`, and automatically escalates previously tracked `P1`/`P2` incidents to `P0_CRA_ART14_KEV` if active exploitation is later confirmed.
  - **Fault Isolation**: Incidents are persisted atomically via dialect-native SQLAlchemy `ON CONFLICT DO UPDATE` upserts **before** invoking the external GitHub Issue tracker, ensuring alert retries never lose state or duplicate issues.
  - **Zero EOL Alert Fatigue**: Only releases whose `support_until > now` are scanned against OSV; EOL releases are explicitly counted and skipped (`eol_releases_skipped`).
- **Negative / Trade-offs**:
  - Integrating three upstream APIs requires schema-resilient parsing and strict timeouts/retry bounds (implemented in `services/cra-correlator/src/cra_correlator/infrastructure/intel_clients.py` with **99.75%** branch coverage).
  - Live external feed latency depends on upstream response times; local CI benchmarks (`benchmarks/supply-chain-e2e/results.json`) isolate internal correlator + SQLite + VEX generation overhead at **46.302 ms** (well under the 60 s SLA).
