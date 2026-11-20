# CRA-Shield & AgentGuard

**EU Cyber Resilience Act (CRA / NIS2) Supply-Chain Surveillance & Deterministic Go Runtime Firewall for AI Agents**

> Live Production Target: `https://cra-shield-agentguard.jasato.com` (Hetzner EU VPS + Cloudflare Tunnel / Origin TLS)
> Architecture: Microservices · Hexagonal Architecture (Ports & Adapters) · Clean Architecture · Domain-Driven Design (DDD)
> Quality Gate: Mandatory **>= 95% test coverage** across every Go, Python, and TypeScript microservice.

---

## Why This Exists (2026 EU Security Context)

European engineering teams face two simultaneous high-stakes compliance and security deadlines in 2026–2027:

1. **EU Cyber Resilience Act (CRA) & NIS2 / DORA**: Since **September 11, 2026**, manufacturers must notify actively exploited vulnerabilities under **CRA Article 14** within **24h (early warning) / 72h (notification) / 14 days (final report)**, maintain machine-readable **CycloneDX SBOMs** (mandatory by December 2027), and cryptographically verify artifact provenance.
2. **OWASP Top 10 for LLM Applications (Aug 2026) & Agentic Top 10**: Connecting AI agents to corporate MCP tools turns prompt injection into real privilege escalation (`LLM03` Excessive Agency, `LLM06` Unbounded Consumption, `LLM02`/`LLM08` PII & Hidden Context Exposure, `ASI03` Human + Non-Human Identity Abuse). **Containment must be enforced deterministically outside the LLM.**

`CRA-Shield & AgentGuard` solves both planes in a single, verifiable microservices platform.

---

## High-Level Architecture (C4 Container View)

```mermaid
flowchart TD
    Dev["Developer / Release Tag"] --> GHA["GitHub Actions Supply-Chain Pipeline"]
    GHA --> Scan["Semgrep + Checkov + Trivy + Syft (CycloneDX SBOM/AIBOM)"]
    Scan --> Sign["Sigstore Cosign Keyless OIDC + cra-evidence.json"]
    Sign --> GHCR["GHCR Multi-Arch OCI Images"]

    Cron["CRA Correlator (Python DDD)"] --> EUVD["ENISA EUVD API + OSV + CISA KEV"]
    Cron --> PG["PostgreSQL 16"]
    Cron --> Art14["CRA Art. 14 Alerts (24h/72h/14d) + CycloneDX VEX"]

    User["Reviewer / Operator"] --> CF["Cloudflare (cra-shield-agentguard.jasato.com)"]
    CF --> Console["Posture Console (TS/React Hexagonal)"]
    Console --> AG["AgentGuard PEP Proxy (Go Hexagonal/DDD)"]
    AG --> Redis["Redis 7 (Session Circuit Breakers)"]
    AG --> Agent["Target Agent (Python DDD)"]
    AG --> MCP["MCP Server (Python DDD)"]
    Agent --> AG

    GHCR --> K8s["Kubernetes (kind / k3s): Kyverno + Falco eBPF"]
```

---

## Microservices & Bounded Contexts

| Service | Tech Stack | Bounded Context | Architecture Pattern | Coverage Gate |
| :--- | :--- | :--- | :--- | :--- |
| `services/mcp-server` | Python 3.12 · FastAPI · JSON-RPC 2.0 MCP | Enterprise Tools & Compliance Data | Hexagonal · Clean · DDD | >= 95% |
| `services/target-agent` | Python 3.12 · FastAPI · Pydantic v2 | Agentic Orchestration (Baseline vs Hardened) | Hexagonal · Clean · DDD | >= 95% |
| `services/cra-correlator` | Python 3.12 · FastAPI · SQLAlchemy | CRA/NIS2 Surveillance & VEX Governance | Hexagonal · Clean · DDD | >= 95% |
| `services/agentguard` | Go 1.24+ · Prometheus · OTel | Deterministic Agentic PEP Firewall (`ASI03`/`LLM02-08`) | Hexagonal · Clean · DDD | >= 95% |
| `apps/posture-console` | TypeScript · React · Vite · Vitest | CRA Posture Dashboard & Live Red-Team Sandbox | Hexagonal · Clean · DDD | >= 95% |

---

## Quick Start (Local WSL2 Ubuntu / Native Docker)

```bash
cp .env.example .env
make dev          # Starts local Docker Compose stack (PostgreSQL, Redis, and active services)
make test         # Runs unit/contract tests with >=95% coverage gates
make compose-config # Validates local Docker Compose syntax and env interpolation
```

---

## Phased Delivery Roadmap (Separate Reviewed PRs)

- [x] **Phase 0 (`PR #1`)**: Repository foundation, DDD/Hexagonal `SPEC.md`, JSON Contract Schemas, WSL2 Native Docker Compose base, Hetzner/Cloudflare env templates, Makefile & PR Governance CI.
- [x] **Phase 1A (`PR #2`)**: `services/mcp-server` (Hexagonal + DDD, MCP JSON-RPC tools, synthetic EU datasets, >=95% cov).
- [ ] **Phase 1B (`PR #3`)**: `services/target-agent` (Hexagonal + DDD, baseline vs hardened modes, AIBOM manifest, >=95% cov).
- [ ] **Phase 1C (`PR #4`)**: Reusable GitHub Actions supply-chain pipeline (Semgrep, Checkov, Trivy, Syft SBOM/AIBOM, Cosign OIDC, `cra-evidence.json`, SARIF).
- [ ] **Phase 2 (`PR #5`)**: `services/cra-correlator` (ENISA EUVD + OSV + CISA KEV resilient dual intel, CRA Art. 14 24h/72h/14d alerts, CycloneDX VEX, >=95% cov).
- [ ] **Phase 3A (`PR #6`)**: `services/agentguard` in Go (Hexagonal + DDD, `ASI03`, `LLM02`, `LLM03`, `LLM06`, `LLM08`, proxy latency p95 < 15 ms, >=95% cov).
- [ ] **Phase 3B (`PR #7`)**: Kubernetes runtime containment (`kind`/k3s, Kyverno Cosign/SBOM/non-root admission policies, Falco eBPF rules & noise tuning).
- [ ] **Phase 4A (`PR #8`)**: Continuous red-teaming with Garak & Promptfoo (>=100 probes, OWASP 2026 matrix ASR < 2%, FPR < 3%) & E2E benchmarks.
- [ ] **Phase 4B (`PR #9`)**: `apps/posture-console` (TS/React Hexagonal dashboard, CRA Art. 14 timers, interactive attack sandbox, >=95% cov).
- [ ] **Phase 4C (`PR #10`)**: Hetzner VPS + Cloudflare (`cra-shield-agentguard.jasato.com`) production deployment, CD workflow, 4 MADR ADRs, C4 diagrams & final evidence table.

---

## Documentation & Governance

- [SPEC.md](SPEC.md) — Architectural blueprint, Bounded Context contracts, DDD/Hexagonal rules, and security invariants.
- [schemas/](schemas/) — Versioned JSON Schemas for `cra-evidence.json` and `AgentGuard` policies.
- `docs/adr/` — Mandatory MADR Architecture Decision Records (added in Phase 4C).
