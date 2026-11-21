# C4 Architecture Diagrams — CRA-Shield & AgentGuard

This document presents the **C4 Model** views (Level 1 System Context, Level 2 Container, and Level 3 Component) for **CRA-Shield & AgentGuard**, reflecting the actual microservices, trust boundaries, and Hexagonal layers implemented in this repository.

---

## Level 1 — System Context

```mermaid
flowchart LR
    Dev["Platform / Security Engineer"] -->|"Git push / Release Tag vX.Y.Z"| System["CRA-Shield & AgentGuard Platform"]
    Ops["Compliance Officer / SecOps Reviewer"] -->|"HTTPS via Cloudflare\n(cra-shield-agentguard.jasato.com)"| System
    System -->|"Verify & Sign OCI / SBOM / AIBOM"| Sigstore["Sigstore Fulcio OIDC & Rekor"]
    System -->|"Publish Multi-Arch OCI Images"| GHCR["GitHub Container Registry (GHCR)"]
    System -->|"Daily KEV & PURL Correlation"| Intel["ENISA EUVD + OSV + CISA KEV APIs"]
    System -->|"CRA Art. 14 Alerts (24h/72h/14d)"| Issues["GitHub Issues (Audit Tracker)"]
```

---

## Level 2 — Container Diagram (Runtime & Trust Boundaries)

```mermaid
flowchart TD
    User["Operator / Browser"] -->|"TLS 1.3"| CF["Cloudflare Edge / Zero Trust Tunnel"]
    CF -->|"HTTPS / Tunnel"| Caddy["Caddy Edge Proxy\n(HSTS, -Server, /metrics 403)"]

    subgraph EdgeNet["Docker edge_net"]
        Caddy --> Console["posture-console\n(React 19 + TS + Unprivileged Nginx UID 101)\nStrict 4-Route /api Allowlist + CSP"]
    end

    subgraph InternalNet["Docker internal_net (Zero Public Exposure)"]
        Console -->|"GET /v1/posture\nGET/PATCH /v1/incidents/{id}/vex"| Correlator["cra-correlator\n(Python 3.12 · FastAPI · Hexagonal/DDD)"]
        Console -->|"POST /v1/agent/turn"| Agent["target-agent\n(Python 3.12 · FastAPI · Hexagonal/DDD)"]
        Console -->|"POST /v1/tokens/issue (dev only)"| Guard["agentguard\n(Go 1.24 · Distroless · Hexagonal/DDD)"]

        Agent -->|"Hardened Mode:\nPOST /mcp & /v1/sanitize\n(Dual Human JWT + Agent NHI JWT)"| Guard
        Agent -.->|"Baseline Mode ONLY\n(ALLOW_BASELINE_MODE=true in dev)"| MCP["mcp-server\n(Python 3.12 · JSON-RPC 2.0 MCP · Hexagonal/DDD)"]
        Guard -->|"Canonical Re-Marshaled\nJSON-RPC 2.0 MCP"| MCP

        Guard -->|"1-RTT Atomic Lua EVAL\n(RPM, Turn Cap, Loop, Token Budget)"| Redis["Redis 7\n(requirepass in prod)"]
        Correlator -->|"Atomic ON CONFLICT Upserts"| PG["PostgreSQL 16"]
    end

    Correlator -->|"HTTPS"| Feeds["ENISA EUVD · OSV · CISA KEV"]
    Correlator -->|"Persist-Before-Alert"| GHI["GitHub Issues API"]
```

---

## Level 3 — Component Diagram: `services/agentguard` (Go Hexagonal PEP)

```mermaid
flowchart LR
    subgraph Inbound["Inbound Adapter (internal/infrastructure/httpapi)"]
        HTTP["net/http Server\nPOST /mcp · POST /v1/sanitize\nGET /healthz · /readyz · /metrics\nGET /v1/audit/events"]
    end

    subgraph App["Application Layer (internal/application)"]
        ProxyUC["ProxyMcpRequestUseCase\n(JSON-RPC Canonicalizer + PEP Pipeline)"]
        SanUC["SanitizeOutputUseCase\n(LLM02 / LLM08 Output Inspection)"]
    end

    subgraph Domain["Pure Domain Core (internal/domain — Zero Framework Imports)"]
        Identity["ResolveEffectiveIdentity\n(ASI03 Dual-JWT + Header Binding +\nLeast-Agency Scope Intersection)"]
        Validator["ValidateToolArguments\n(LLM03 Strict Schema, Traversal,\nSQLi, SSRF Allowlist)"]
        Sanitizer["SanitizeText / SanitizeJSONValue\n(LLM02 Mod-23 DNI, Mod-97 IBAN, Luhn PAN,\nSecrets · LLM08 Canary/ZWSP Block)"]
        Ports["Domain Ports\n(TokenVerifierPort, CircuitBreakerStorePort,\nMcpUpstreamPort, AuditLogPort, MetricsPort)"]
    end

    subgraph Outbound["Outbound Adapters (internal/infrastructure)"]
        JWT["jwtauth.HS256Verifier\n(Dual-Key, iat/nbf/crit)"]
        Policy["policy.LoadFromFile / ParseBytes"]
        Store["store.Redis / Memory\n(LLM06 Atomic Lua Circuit Breakers)"]
        Upstream["upstream.HttpMcpClient"]
        Tel["telemetry.AuditLog + Prometheus"]
    end

    HTTP --> ProxyUC
    HTTP --> SanUC
    ProxyUC --> Identity
    ProxyUC --> Validator
    ProxyUC --> Sanitizer
    SanUC --> Identity
    SanUC --> Sanitizer
    ProxyUC -.-> Ports
    SanUC -.-> Ports
    JWT -.->|implements| Ports
    Policy -.->|loads| Domain
    Store -.->|implements| Ports
    Upstream -.->|implements| Ports
    Tel -.->|implements| Ports
```

---

## Hexagonal Architecture Enforcement Across All Microservices

Every bounded context enforces strict inward dependency direction (`infrastructure -> application -> domain`) verified automatically in CI via AST/static import tests:

| Microservice / Package | Verification Test |
| :--- | :--- |
| `services/mcp-server` | `services/mcp-server/tests/test_domain.py` (Python AST check) |
| `services/target-agent` | `services/target-agent/tests/test_domain.py` (Python AST check) |
| `services/cra-correlator` | `services/cra-correlator/tests/test_domain.py` (Python AST check) |
| `services/agentguard` | Go package DAG (`internal/domain` uses stdlib only; verified via `go vet` & tests) |
| `tests/k8s_security` | `tests/k8s_security/tests/test_k8s_security.py` (Python AST check) |
| `evals` | `evals/tests/test_architecture_and_domain.py` (Python AST check + `node.level == 0`) |
| `apps/posture-console` | `apps/posture-console/src/test/architectureAndDomain.test.ts` (`domain`, `application`, `presentation` isolation) |
