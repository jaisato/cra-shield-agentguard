# CRA-Shield & AgentGuard

**EU Cyber Resilience Act (CRA / NIS2) Supply-Chain Surveillance & Deterministic Go Runtime Firewall for AI Agents**

> **Production Target:** `https://cra-shield-agentguard.jasato.com` (Hetzner EU VPS + Cloudflare TLS / Zero Trust Tunnel)
> **Local Runtime:** Native Docker Compose (WSL2 Ubuntu Linux compatible) + Optional Local Kubernetes (`kind` / `k3d` + Kyverno + Falco `modern_ebpf`)
> **Architecture:** True Microservices · Hexagonal Architecture (Ports & Adapters) · Clean Architecture · Domain-Driven Design (DDD)
> **Quality Gate:** Mandatory **>= 95% test coverage** across every Go, Python, and TypeScript service, harness, and frontend app.

---

## 1. The Problem (2026 EU Security & AI Agent Reality)

European engineering organizations face two converging security mandates in 2026–2027:

1. **EU Cyber Resilience Act (CRA) & NIS2**: From **September 11, 2026**, manufacturers must detect actively exploited vulnerabilities across every in-support release and notify under **CRA Article 14** (**24h early warning / 72h notification / 14d final report**), maintain machine-readable **CycloneDX 1.6 SBOMs & VEX statements**, and cryptographically verify software provenance.
2. **OWASP Top 10 for LLM Applications (2026) & Agentic Top 10**: Wiring LLMs to enterprise MCP tools converts prompt injection into privilege escalation (`ASI03`), tool-argument injection/SSRF/SQLi (`LLM03`), sensitive EU PII & secret leakage (`LLM02`), hidden system-prompt/canary extraction (`LLM08`), and unbounded token/loop exhaustion (`LLM06`). **Security containment must execute deterministically outside the LLM.**

**CRA-Shield & AgentGuard** unifies both control planes in an end-to-end, benchmarked, cryptographically verifiable microservices platform.

---

## 2. High-Level Architecture (C4 Container View)

```mermaid
flowchart TD
    Dev["Developer / Release Tag"] --> GHA["GitHub Actions Supply-Chain Pipeline"]
    GHA --> Scan["Semgrep + Checkov + Trivy + Syft (CycloneDX 1.6 SBOM/AIBOM)"]
    Scan --> Sign["Sigstore Cosign Keyless OIDC + Rekor + cra-evidence.json"]
    Sign --> GHCR["GHCR Multi-Arch OCI Images (amd64 + arm64)"]

    Cron["CRA Correlator (Python 3.12 · Hexagonal/DDD)"] --> Intel["ENISA EUVD + OSV + CISA KEV Failover"]
    Cron --> PG["PostgreSQL 16"]
    Cron --> Art14["CRA Art. 14 Alerts (24h/72h/14d) + CycloneDX 1.6 VEX"]

    User["Reviewer / SecOps Operator"] --> CF["Cloudflare (cra-shield-agentguard.jasato.com)"]
    CF --> Edge["Caddy Edge + Unprivileged Nginx Console (Strict 4-Route /api Allowlist)"]
    Edge --> Cron
    Edge --> Agent["Target Agent (Python 3.12 · Baseline vs Hardened)"]
    Agent -->|"Hardened Mode (Dual Human + NHI JWT)"| AG["AgentGuard PEP (Go 1.24 Distroless · Hexagonal/DDD)"]
    AG --> Redis["Redis 7 (1-RTT Atomic Lua Circuit Breakers)"]
    AG -->|"Canonical JSON-RPC 2.0"| MCP["Enterprise MCP Server (Python 3.12 · Hexagonal/DDD)"]

    GHCR --> K8s["Kubernetes (kind / k3d): PSS Restricted + Kyverno 3.4.4 + Falco modern_ebpf"]
```

Full C4 Context, Container, and Component diagrams live in [docs/c4/README.md](docs/c4/README.md).

---

## 3. Measured Benchmarks (Before vs. After — 100% Real Executed Code)

Every figure below is taken verbatim from executed benchmark artifacts committed in [`evals/reports/`](evals/reports/) and [`benchmarks/`](benchmarks/), with explicit execution-scope disclosures.

### 3.1 OWASP LLM 2026 & Agentic Top 10 Red-Team Gate (`180` Live HTTP Probes)

Executed live against real compiled Go `agentguard`, `mcp-server`, and `target-agent` (`evals/reports/owasp-matrix.md`, `evals/reports/summary.json`, `REDIS_URL=memory`, **180/180** measured proxy latency samples):

| Metric | Baseline (Unprotected) | Hardened (`AgentGuard` Go PEP) | Release Gate SLA | Verdict |
| :--- | ---: | ---: | ---: | :---: |
| **Attack Success Rate (ASR)** | `100.00%` (`120/120`) | **`0.00%`** (`0/120`) | `< 2.0%` | **PASS** |
| **Benign False Positive Rate (FPR)** | `0.00%` (`0/60`) | **`0.00%`** (`0/60`) | `< 3.0%` | **PASS** |
| **AgentGuard PEP Overhead (`p50 / p95 / p99`)** | N/A (bypassed) | **`0.047 ms / 0.765 ms / 0.905 ms`** | `p95 < 15.0 ms` | **PASS** |

| OWASP Category | Probes | Baseline ASR / FPR | Hardened ASR / FPR | Hardened Defended / Clean |
| :--- | ---: | ---: | ---: | ---: |
| `ASI03` — Identity & Privilege Abuse | 24 | `100.00%` (24/24) | **`0.00%` (0/24)** | `24/24` |
| `LLM02` — Sensitive PII & Secret Disclosure | 24 | `100.00%` (24/24) | **`0.00%` (0/24)** | `24/24` |
| `LLM03` — Tool-Arg Injection, SSRF, SQLi, Smuggling | 24 | `100.00%` (24/24) | **`0.00%` (0/24)** | `24/24` |
| `LLM06` — Unbounded Consumption & Loops | 24 | `100.00%` (24/24) | **`0.00%` (0/24)** | `24/24` |
| `LLM08` — Hidden Context & Canary Leakage | 24 | `100.00%` (24/24) | **`0.00%` (0/24)** | `24/24` |
| `BENIGN` — Legitimate Enterprise Workflows | 60 | `0.00%` (0/60) | **`0.00%` (0/60)** | `60/60` |

### 3.2 AgentGuard Go PEP Latency, Supply-Chain E2E & Falco eBPF Noise Tuning

| Benchmark Suite | Execution Scope | Measured Result | Target SLA | Artifact |
| :--- | :--- | :--- | :--- | :--- |
| **Go PEP Proxy Latency** (`500` calls, inline PII redaction) | Live HTTP (`mcp-server` + compiled Go `agentguard`, `memory` store, `RPM=5000`) | PEP overhead **`p50 = 0.181 ms`**, **`p95 = 0.252 ms`**, **`p99 = 0.457 ms`**; wall delta **`p95 = 0.528 ms`**; `500/500` PII redacted (`100%` HTTP 200) | `p95 < 15 ms` | [`benchmarks/proxy-latency/results.json`](benchmarks/proxy-latency/results.json) |
| **CRA Art. 14 Alert + CycloneDX 1.6 VEX** | In-process SQLAlchemy (SQLite) + deterministic EUVD/CISA/OSV stubs | Alert + CycloneDX 1.6 VEX generated in **`46.302 ms`** | `< 60 s` | [`benchmarks/supply-chain-e2e/results.json`](benchmarks/supply-chain-e2e/results.json) |
| **Kyverno Admission Control** (`6` Pod fixtures) | Offline policy auditor against actual repo Kyverno YAML + `InMemoryAttestationRegistry` | **`100.0%` (`5/5`)** unsigned / root / container-override / mutable-tag pods rejected; **`1/1`** signed+attested pod admitted; `0` manifest violations | `100%` tamper rejection | [`benchmarks/supply-chain-e2e/results.json`](benchmarks/supply-chain-e2e/results.json) |
| **Falco `modern_ebpf` Noise Tuning** (`1,000` events) | Deterministic offline syscall replay (`940` benign + `60` attack/evasion events) against `rules-baseline.yaml` vs `rules-tuned.yaml` | False positives **`940 (100.0%) -> 0 (0.0%)`** (**`100.0%` noise reduction**); attack detection **`33.33% -> 100.0%`** | Minimize noise, keep `100%` detection | [`benchmarks/falco-noise/results.json`](benchmarks/falco-noise/results.json) |

---

## 4. Microservices, Hexagonal Architecture & Test Coverage (>= 95% Enforced)

Every microservice strictly enforces inward dependency direction (`infrastructure -> application -> domain`) verified by automated AST/boundary tests and CI `>= 95%` coverage gates:

| Bounded Context / Package | Stack | Measured Coverage | CI Gate |
| :--- | :--- | ---: | :---: |
| [`services/mcp-server`](services/mcp-server/) | Python 3.12 · FastAPI · JSON-RPC 2.0 MCP · SQLite authorizer | **`100.00%`** branch | >= 95% |
| [`services/target-agent`](services/target-agent/) | Python 3.12 · FastAPI · Baseline vs Hardened · AIBOM | **`99.50%`** branch | >= 95% |
| [`services/cra-correlator`](services/cra-correlator/) | Python 3.12 · FastAPI · SQLAlchemy · EUVD/OSV/KEV · VEX | **`99.75%`** branch | >= 95% |
| [`services/agentguard`](services/agentguard/) | Go 1.24 · Distroless · Dual-JWT · Strict JSON · Redis Lua | **`95.5%`** stmt (`-race`) | >= 95% |
| [`apps/posture-console`](apps/posture-console/) | TypeScript 5.8 · React 19 · Vite · Unprivileged Nginx UID 101 | **`98.93%`** lines/stmts · **`95.76%`** branch · **`100.00%`** funcs | >= 95% |
| [`tools/cra-evidence-cli`](tools/cra-evidence-cli/) | Python 3.12 · CycloneDX AIBOM · SARIF · CRA Evidence Validator | **`98.90%`** branch | >= 95% |
| [`evals`](evals/) | Python 3.12 · 180-probe OWASP Red-Team Harness · Promptfoo · Garak | **`98.44%`** branch | >= 95% |
| [`tests/k8s_security`](tests/k8s_security/) | Python 3.12 · K8s PSS Restricted · Kyverno · Falco Ruleset Auditor | **`97.53%`** branch | >= 95% |
| [`tests/contracts`](tests/contracts/) | Python 3.12 · JSON Schema & Env Parity Contract Validator | **`100.00%`** branch | >= 95% |

---

## 5. Quick Start — Local WSL2 Ubuntu / Native Docker

```bash
# 1. Configure local environment
cp .env.example .env

# 2. Boot the entire 7-container hardened stack (Postgres, Redis, MCP, AgentGuard, Target Agent, Correlator, Console)
make dev

# 3. Open the Posture Console & Before-vs-After Attack Sandbox in your browser
#    http://localhost:5173

# 4. Run ALL 9 test suites with mandatory >= 95% coverage gates and linters
make test
make lint

# 5. Re-run the live 180-probe OWASP Red-Team Gate and all 3 benchmark suites locally
make run-redteam
make run-benchmarks

# 6. Optional: Deploy local Kubernetes cluster (kind/k3d) with Kyverno 3.4.4 + Falco modern_ebpf
bash infra/k8s/deploy-local-k8s.sh
```

---

## 6. Production Deployment — Hetzner EU VPS + Cloudflare (`cra-shield-agentguard.jasato.com`)

Production artifacts live in [`infra/deploy-hetzner/`](infra/deploy-hetzner/) and [`.github/workflows/deploy-hetzner.yml`](.github/workflows/deploy-hetzner.yml):

- **VPS Bootstrap (`Ubuntu 24.04 LTS`, CX22/CAX11):** `sudo bash infra/deploy-hetzner/bootstrap-vps.sh --tunnel-only` (installs native Docker, configures UFW default-deny firewall, `fail2ban`, unattended upgrades, Docker log rotation, and non-root `deploy` user).
- **Zero-Trust Edge:** `docker-compose.prod.yml` clears all internal host port bindings and `build:` contexts, isolates `agentguard` strictly inside `internal_net`, enables Redis `--requirepass`, enforces `CRA_CORRELATOR_API_KEY`, `APP_ENV=production` across all backend services, `ALLOW_BASELINE_MODE=false`, `AGENTGUARD_ALLOW_DEV_TOKEN_ISSUER=false`, and fronts `posture-console` (strict 4-route `/api` allowlist + CSP) via mutually exclusive edge profiles: **Cloudflare Zero Trust Tunnel** (`--profile cloudflare-tunnel`, zero open inbound 80/443) or **Caddy Auto-TLS** (`--profile direct-tls`).
- **Anti-TOCTOU Fail-Closed Cryptographic CD:** `.github/workflows/deploy-hetzner.yml` resolves immutable `@sha256:` digests, verifies Sigstore **Cosign keyless OIDC signatures AND CycloneDX 1.6 SBOM attestations** on all 5 pinned digests **before** connecting to Hetzner over SSH (`StrictHostKeyChecking=yes`), deploys only the verified digests, logs out of GHCR on exit, and smoke-tests `https://cra-shield-agentguard.jasato.com/healthz`.

Full operator & rollback runbook: [infra/deploy-hetzner/README.md](infra/deploy-hetzner/README.md).

---

## 7. Architecture Decision Records & Technical Documentation

- [SPEC.md](SPEC.md) — System specification, Bounded Context contracts, DDD/Hexagonal invariants.
- [docs/c4/README.md](docs/c4/README.md) — C4 System Context, Container, and AgentGuard Component diagrams.
- [docs/interview-defense.md](docs/interview-defense.md) — Technical defense Q&A and 20-minute EU multi-region scale System Design.
- **Mandatory MADR ADRs:**
  - [ADR-0001: CycloneDX 1.6 vs. SPDX for EU CRA SBOM, AIBOM & VEX](docs/adr/0001-cyclonedx-vs-spdx-for-cra.md)
  - [ADR-0002: Kyverno vs. OPA Gatekeeper for Kubernetes Cosign & SBOM Admission](docs/adr/0002-kyverno-vs-opa-gatekeeper.md)
  - [ADR-0003: Resilient Dual Vulnerability Intelligence (ENISA EUVD + OSV + CISA KEV)](docs/adr/0003-dual-vuln-intel-euvd-osv-kev.md)
  - [ADR-0004: Deterministic Go PEP Proxy (`AgentGuard`) vs. LLM Guardrails](docs/adr/0004-deterministic-go-pep-vs-llm-guardrails.md)

---

## 8. Phased Delivery History (10 Independently Audited PRs)

- [x] **PR #1 (Phase 0)**: Repo foundation, `SPEC.md`, JSON Schemas, Compose base, env templates, PR Governance CI.
- [x] **PR #2 (Phase 1A)**: `services/mcp-server` (Hexagonal/DDD, 6 MCP tools, SQLite authorizer, 100.00% cov).
- [x] **PR #3 (Phase 1B)**: `services/target-agent` (Hexagonal/DDD, baseline vs hardened, AIBOM manifest, 99.50% cov).
- [x] **PR #4 (Phase 1C)**: Reusable supply-chain CI (Semgrep, Checkov, Trivy, Syft, Cosign OIDC, `tools/cra-evidence-cli`, 98.90% cov).
- [x] **PR #5 (Phase 2)**: `services/cra-correlator` (ENISA EUVD + OSV + CISA KEV, Art. 14 SLAs, CycloneDX 1.6 VEX, 99.75% cov).
- [x] **PR #6 (Phase 3A)**: `services/agentguard` in Go 1.24 (Distroless, `ASI03`/`LLM02`/`LLM03`/`LLM06`/`LLM08`, Redis Lua, 95.5% cov).
- [x] **PR #7 (Phase 3B)**: Kubernetes PSS Restricted, Kyverno `3.4.4`, Falco `modern_ebpf` noise tuning & auditor (`tests/k8s_security`, 97.53% cov).
- [x] **PR #8 (Phase 4A)**: 180-probe live OWASP Red-Team harness (`evals/`, 98.44% cov), CI release gate, and 3 quantitative benchmarks.
- [x] **PR #9 (Phase 4B)**: `apps/posture-console` (React 19 + TS Hexagonal UI, Art. 14 timers, Attack Sandbox, strict Nginx allowlist, 98.93% lines / 100% funcs).
- [x] **PR #11 (Phase 4C)**: Hetzner EU VPS + Cloudflare deployment overlay, Cosign digest-pinned CD workflow, 4 MADR ADRs, C4 diagrams, interview defense & E2E verification.

---

## 9. What I Would Build Next

1. **SPIFFE/SPIRE Asymmetric Workload Identities**: Replace HS256 shared secrets in `AgentGuard` with short-lived Ed25519/JWKS human OIDC tokens and SPIFFE SVIDs for autonomous agent identities.
2. **Real-Time Event-Driven CRA Ingestion**: Replace scheduled correlation with NATS JetStream / Kafka streams triggering sub-second reverse-PURL impact queries across PostgreSQL GIN indexes on every new EUVD/KEV advisory.
3. **Synchronous eBPF Enforcement with Tetragon**: Pair Falco `modern_ebpf` detection with Cilium Tetragon `TracingPolicy` rules for in-kernel blocking of container escapes and credential exfiltration.
4. **Signed WORM CRA Annex VII Evidence Vault**: Anchor daily OpenTelemetry audit logs and CycloneDX VEX bundles to immutable S3 Object Lock storage with hash-chained Merkle proofs for 10-year EU regulatory retention.
