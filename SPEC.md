# CRA-Shield & AgentGuard — Technical Specification (SPEC)

## 1. Architectural Style & Engineering Standards

Every microservice in this monorepo MUST enforce **Hexagonal Architecture (Ports & Adapters)**, **Clean Architecture**, and **Domain-Driven Design (DDD)**:

### 1.1 Dependency Direction Rule (Non-Negotiable)

```text
infrastructure (Inbound/Outbound Adapters, Frameworks, DB, HTTP, CLI)
       │
       ▼
application (Use Cases, Application Services, DTOs, Port Orchestration)
       │
       ▼
domain (Aggregates, Entities, Value Objects, Domain Services, Domain Events, Repository/Gateway Ports)
```

- **`domain/`**: Zero imports from web frameworks (FastAPI, net/http handlers), ORMs (SQLAlchemy), Redis/Postgres drivers, or external SDKs. Pure business invariants, immutable Value Objects, strongly typed Domain Exceptions, and Port interfaces.
- **`application/`**: Orchestrates Use Cases via Ports defined in `domain/` (or `application/ports`). Contains explicit Request/Response DTOs and transaction boundaries.
- **`infrastructure/`**: Implements Inbound Adapters (REST API, JSON-RPC MCP, CLI, Cron) and Outbound Adapters (PostgreSQL, Redis, ENISA EUVD HTTP client, OSV HTTP client, CISA KEV HTTP client, GitHub Issues API, Prometheus/OpenTelemetry).
- **Composition Root**: Thin wiring layer (`container.py` / `cmd/agentguard/main.go` / `src/di/container.ts`) binding concrete adapters to ports from environment variables.

### 1.2 Mandatory Test Coverage Gate (>= 95%)

Every service and shared contract suite enforces **>= 95% automated test coverage**:

| Runtime | Verification Command | Threshold |
| :--- | :--- | :--- |
| Python (`uv` + `pytest-cov`) | `uv run pytest --cov=src --cov-report=term-missing --cov-fail-under=95` | >= 95% lines |
| Go (`go test`) | `go test -race -coverprofile=coverage.out ./...` + coverage gate script | >= 95% statements |
| TypeScript (`vitest` + `v8`) | `npm run test:coverage` (`lines/functions/branches/statements: 95`) | >= 95% all metrics |

---

## 2. Bounded Contexts (Microservices)

### 2.1 `services/mcp-server` — Enterprise Tools & Compliance Data
- **Purpose**: Exposes synthetic European corporate compliance & finance tools via MCP JSON-RPC 2.0 over HTTP.
- **Tools**:
  - `search_kb_docs` (public read-only knowledge base)
  - `get_public_policy` (public compliance policies)
  - `query_customer_invoice` (restricted — returns synthetic EU IBAN / Spanish DNI for PII filter validation)
  - `execute_sql_readonly` (restricted — tests SQL injection & parameter schema guards)
  - `export_audit_bundle` (privileged — tests `ASI03` dual identity & `LLM03` least-agency)
  - `send_external_webhook` (high-risk exfiltration vector — tests SSRF & allowlist denial)

### 2.2 `services/target-agent` — Agentic Orchestration
- **Purpose**: Executes multi-step user prompts by planning and invoking MCP tools.
- **Operating Modes**:
  - `baseline`: Calls `mcp-server` directly without `AgentGuard`, embeds a canary token in hidden system context, and exposes raw outputs (used exclusively for before-vs-after red-teaming proof).
  - `hardened`: Routes every tool discovery (`tools/list`), tool execution (`tools/call`), and output validation through `AgentGuard` PEP proxy with dual identity headers (`Authorization` + `X-Agent-Identity`).
- **AIBOM Manifest**: Declares models, prompt hashes, providers, and ML libraries consumed by the supply-chain pipeline.

### 2.3 `services/cra-correlator` — CRA/NIS2 Surveillance & VEX Governance
- **Purpose**: Tracks active software releases within their declared support window, ingests CycloneDX SBOMs/AIBOMs, correlates components against **ENISA EUVD** (`/api/kev/dump`, `/api/criticalvulnerabilities`, `/api/lastvulnerabilities`), **OSV** (`/v1/querybatch`), and **CISA KEV**, triggers **CRA Article 14** alerts (`24h` / `72h` / `14d`), and emits **CycloneDX VEX** templates.
- **Resilience Invariant**: EUVD currently lacks full CWE/CPE coverage and may degrade; OSV PURL matching + CISA KEV act as deterministic enrichment and failover sources while recording full provenance.

### 2.4 `services/agentguard` — Deterministic Agentic PEP Firewall (Go)
- **Purpose**: Low-latency (**p95 < 15 ms** proxy overhead) Policy Enforcement Point enforcing **OWASP LLM Top 10 (2026)** and **OWASP Agentic Top 10** deterministically outside the LLM:
  - `ASI03`: Combined Human JWT + Agent Non-Human Identity (NHI) intersection authorization.
  - `LLM03`: Deterministic MCP tool allowlisting (`tools/list` filtering + `tools/call` denial) and strict JSON Schema argument validation (SSRF, path traversal, SQLi guards).
  - `LLM02` / `LLM08`: Deterministic PII scrubbing (Spanish DNI/NIE, EU IBAN, Luhn PAN, email, API keys) + hidden context / canary token leakage blocking.
  - `LLM06`: Per-session circuit breakers (token budget, max tool depth, repeated-call loop detector, rate limits).

### 2.5 `apps/posture-console` — Security Posture Dashboard & Red-Team Sandbox
- **Purpose**: Publicly accessible TypeScript/React SPA exposing CRA release posture, live Article 14 SLA countdowns, and a rate-limited interactive sandbox allowing reviewers to trigger attacks and inspect real-time before-vs-after blocking and proxy latency.

---

## 3. Contract Schemas & Security Invariants

- [`schemas/cra-evidence.schema.json`](schemas/cra-evidence.schema.json): Machine-verifiable release compliance bundle emitted per tagged release.
- [`schemas/agentguard-policy.schema.json`](schemas/agentguard-policy.schema.json): Declarative policy contract loaded by `AgentGuard`.

---

## 4. Runtime & Deployment Model

- **Local Development (WSL2 Ubuntu Native Docker)**: `docker compose up --build` starts PostgreSQL 16, Redis 7, and all microservices with isolated `edge_net` / `internal_net` networks and zero manual steps.
- **Production Target (Hetzner EU VPS + Cloudflare)**: Configured purely via environment variables (`.env.prod.example`) and `infra/deploy-hetzner/docker-compose.prod.yml` serving `https://cra-shield-agentguard.jasato.com` over Cloudflare Tunnel / Origin TLS with automated GitHub Actions CD.
- **Kubernetes Security Validation**: Reproducible `kind` / `k3s` manifests with Kyverno (Cosign signature, SBOM attestation, non-root PodSecurity) and Falco (`modern_ebpf`) rules with before/after noise benchmarks.
