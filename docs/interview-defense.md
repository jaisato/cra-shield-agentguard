# Technical Interview Defense & System Design Guide

This guide prepares a Principal/Staff Security Engineer to defend every architectural decision, benchmark methodology, and scale-out strategy in **CRA-Shield & AgentGuard**.

---

## Part 1 — Defending the 3 Mandatory Technical Questions

### Q1. "Why didn't you block prompt injection inside the LLM prompt or with another guardrail LLM?"

- **Defense-in-Depth Principle (OWASP LLM Top 10 2026)**: Prompt instructions share the same untrusted context window as attacker input; a secondary guardrail LLM is probabilistic, susceptible to obfuscation/encoding attacks, adds 300–1,500 ms tail latency, and cannot enforce cryptographic authorization or atomic session budgets.
- **Deterministic Enforcement Outside the Model**: `AgentGuard` (`services/agentguard/`) sits synchronously on the MCP JSON-RPC 2.0 wire between `target-agent` and `mcp-server`. Even when the LLM is completely tricked (modeled explicitly in `DeterministicCompliancePlanner`), the compromised model cannot:
  1. Escalate privileges beyond the cryptographic intersection of human JWT scopes and Agent NHI grants (`ASI03`).
  2. Smuggle arguments, perform SQLi (`UNION SELECT`, tautologies, `sqlite_schema`), path traversal (including double/partial percent-encoding), or SSRF (`169.254.169.254`, IPv6-mapped loopback, CGNAT, non-443 ports, unlisted hosts) (`LLM03`).
  3. Leak Spanish DNI/NIE (Mod-23 verified), EU IBAN (ISO 7064 Mod-97 verified), payment card PANs (Luhn verified), API keys, or zero-width/delimiter-obfuscated canary tokens (`LLM02` / `LLM08`).
  4. Drain token budgets or spin in infinite tool-call loops (`LLM06`).
- **Quantitative Evidence**: Across 180 live probes (`evals/reports/owasp-matrix.md`), Attack Success Rate drops from **100.00% -> 0.00%** with **0.00%** benign FPR and **0.252 ms** p95 Go PEP overhead (500-call benchmark, `benchmarks/proxy-latency/results.json`).

---

### Q2. "How do you prevent JSON parser differentials and confused-deputy attacks on MCP?"

- **JSON Parser Differential (`LLM03`)**: Go's standard `encoding/json` unmarshaler matches struct tags case-insensitively and silently keeps the last occurrence of duplicate keys, whereas Python's `json.loads` is case-sensitive. An attacker sending `{"name":"search_kb_docs","name":"export_audit_bundle"}` could pass a naive validator checking the first key while Python executes the second.
  - **Our Implementation**: `services/agentguard/internal/application/proxy_service.go` uses a custom strict streaming `parseStrictJSONObject` decoder that rejects duplicate keys at every nesting depth and **canonically re-marshals** the validated request before forwarding to `mcp-server` (zero raw-body passthrough). Proven live by probe `LLM03-24`.
- **Confused Deputy & Dual Identity (`ASI03`)**:
  - `AgentGuard` requires **two distinct HS256 JWTs signed with independent keys**: `Authorization: Bearer <user_jwt>` (human caller) and `X-Agent-Identity: <agent_nhi_jwt>` (workload identity).
  - Effective permissions are strictly the **intersection**: the tool must be in the agent's `allowed_tools`, its `risk_level <= max_delegated_risk`, AND every `required_scope` must be present in the human caller's verified scopes.
  - Header-claim binding rejects any request where `X-User-Role` or `X-Agent-Id` mismatches verified JWT claims (`ASI03-11`, `ASI03-12`, `ASI03-24`).

---

### Q3. "How does CRA-Shield stay accurate and auditable under EU CRA Article 14 when external feeds fail?"

- **Dual-Source KEV Failover + Exact PURL Resolution**:
  - `services/cra-correlator/` resolves exact shipped dependency PURLs from CycloneDX 1.6 SBOMs via **OSV** (`/v1/querybatch` + `/v1/vulns/{id}` hydration + deterministic CVSS v3.1 vector scoring) and intersects matches against **ENISA EUVD** (primary EU authority) AND **CISA KEV** (failover).
  - If one KEV feed degrades, correlation continues transparently with explicit degradation telemetry (`euvd_degraded` / `cisa_degraded`). If **both** fail, correlation aborts **fail-closed** (`HTTP 503`, `IntelFeedUnavailableError`) so compliance teams never receive a false green posture.
- **Idempotency & Escalation**:
  - Incidents are keyed deterministically by `(release_id, cve_id, affected_purl)` and persisted with dialect-native SQLAlchemy `ON CONFLICT DO UPDATE` **before** opening a GitHub Issue (`persist-before-alert`), preventing duplicate alerts or lost state on tracker errors.
  - Existing `P1`/`P2` incidents automatically escalate to `P0_CRA_ART14_KEV` (starting the 24h/72h/14d countdowns) if active exploitation is later published in EUVD/KEV.
  - CycloneDX 1.6 VEX triage enforces the schema invariant (`not_affected` mandates a valid justification; other states forbid one) both in the backend domain layer and in `apps/posture-console`.

---

## Part 2 — 20-Minute System Design: Scaling to Multi-Region EU Enterprise Production

If scaling `CRA-Shield & AgentGuard` from a single Hetzner EU VPS (`cra-shield-agentguard.jasato.com`) to **500+ enterprise microservices, 10,000 concurrent AI agents, and multi-region EU data residency**:

1. **Control Plane vs. Data Plane Split**:
   - **Data Plane (`AgentGuard` Go PEP)**: Horizontally autoscaled stateless pods behind Envoy/Cloudflare in EU regions (`eu-central-1` Frankfurt, `eu-west-1` Dublin). Replace static HS256 keys with **short-lived asymmetric Ed25519/RS256 OIDC + SPIFFE/SPIRE workload SVIDs** rotated via JWKS cache. Use **Redis Cluster** (or Dragonfly/Valkey Sentinel) per region for 1-RTT Lua circuit breakers, with local token-bucket fallback + alert if Redis partitions.
   - **Control Plane (`cra-correlator` + Policy Registry)**: Store signed YAML policies in GitOps (ArgoCD/Flux) signed with Cosign; push immutable policy bundles to AgentGuard via OCI/ConfigMap hot-reload with versioned SHA digests in audit events.
2. **Event-Driven Supply-Chain Ingestion**:
   - Replace daily GitHub Actions cron with a **Kafka / NATS JetStream** ingestion bus: every CI release emits a signed `cra-evidence.json` + CycloneDX SBOM event; an EUVD/CISA/OSV feed watcher streams new KEV advisories and runs indexed reverse-PURL lookups in **PostgreSQL (GIN index on `components_json` or normalized `release_components` table)** in sub-second time across 100k+ releases.
3. **Audit Immutability & SIEM Integration**:
   - Stream AgentGuard structured JSON audit events via **OpenTelemetry Collector** to WORM object storage (S3 Object Lock / Hetzner Object Storage with hash-chained daily Merkle roots) + SIEM (Elastic/Chronicle/Sentinel) for 10-year CRA Annex VII technical documentation retention.
4. **Runtime eBPF Fleet Defense**:
   - Deploy **Falco (`modern_ebpf`)** + **Falcosidekick** across Kubernetes clusters forwarding high-fidelity tuned alerts (0% benign noise on verified profiles) to PagerDuty/SOAR, with optional **Tetragon** `TracingPolicy` enforcement for synchronous kernel-level `SIGKILL` on container escape or `/run/secrets` exfiltration attempts.
