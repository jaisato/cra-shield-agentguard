# ADR-0004: Deterministic Go PEP Proxy (`AgentGuard`) Over LLM-Based Guardrails

- **Status**: Accepted
- **Date**: 2026-11-21
- **Deciders**: Principal Security Architect (CRA-Shield & AgentGuard)
- **Technical Story**: Sub-15ms deterministic enforcement of OWASP LLM Top 10 (2026) & Agentic Top 10 (`ASI03`, `LLM02`, `LLM03`, `LLM06`, `LLM08`) outside the LLM (`services/agentguard/`).

## Context and Problem Statement

AI agents connected to enterprise Model Context Protocol (MCP) tools convert untrusted natural-language prompts into privileged API, SQL, and webhook executions. A widespread anti-pattern is relying on system-prompt instructions ("never call `export_audit_bundle` for viewers") or a secondary "guardrail LLM" to police the primary LLM. Both approaches fail under adversarial pressure:

1. **Probabilistic Containment Breaks Under Prompt Injection**: System prompts share the same token stream as untrusted data; classifier/guardrail LLMs themselves suffer jailbreaks, encoding evasions, and non-deterministic false positives.
2. **Latency & Cost Penalty**: Adding a second LLM inference hop on every tool call adds 300–1,500 ms latency and multiplies token spend—violating our `< 15 ms` p95 proxy SLA.
3. **Lack of Cryptographic Identity Binding**: An LLM cannot verify HS256 JWT signatures, enforce header-claim binding, or maintain atomic cross-replica token budgets in Redis.

## Decision Drivers

- **Zero-Trust Security Boundary Outside the Model**: Assume the LLM can always be socially engineered (`OWASP 2026` maxim); enforce authorization, argument safety, PII redaction, and circuit breakers deterministically on the MCP wire.
- **Ultra-Low Tail Latency (`p95 < 15 ms`) & Tiny Attack Surface**: Single static Go binary packaged in `gcr.io/distroless/static-debian12:nonroot` (no shell, no package manager, no Python/Node runtime).
- **Zero Parser Differentials**: Strict duplicate-free streaming JSON-RPC 2.0 parsing and canonical re-marshaling so Go and downstream Python `mcp-server` always observe identical JSON keys (`LLM03`).

## Considered Options

1. **Deterministic Go 1.24 Hexagonal PEP Proxy (`AgentGuard`) (Chosen)**
2. **Secondary Guardrail LLM (e.g., Llama Guard / NeMo Guardrails LLM-as-Judge)**
3. **In-Process Python Middleware Inside `target-agent`**

## Decision Outcome

**Chosen option: Standalone Deterministic Go 1.24 Hexagonal PEP Microservice (`services/agentguard/`).**

### Consequences

- **Positive**:
  - **Measured Quantitative Proof (Live Compiled Stack)**:
    - **180-probe OWASP Red-Team Gate (`evals/reports/owasp-matrix.md`)**: Baseline ASR **`100.00%` (120/120)** -> Hardened ASR **`0.00%` (0/120)** (`< 2%` SLA); Benign FPR **`0.00%` (0/60)** (`< 3%` SLA); PEP overhead **`p95 = 0.765 ms`**.
    - **500-call PII-Redacting Latency Benchmark (`benchmarks/proxy-latency/results.json`)**: PEP internal overhead **`p50 = 0.181 ms`, `p95 = 0.252 ms`, `p99 = 0.457 ms`**; end-to-end wall-clock delta **`p95 = 0.528 ms`** (**28x faster than the 15 ms SLA**), with **500/500** invoices redacted inline (Mod-23 DNI/NIE, Mod-97 IBAN, Luhn PAN, emails, secrets).
  - **Atomic Multi-Replica Circuit Breakers**: Supports bounded in-memory mode locally and 1-RTT pooled RESP2 Redis Lua `EVAL` atomicity in production (`internal/infrastructure/store/redis.go`).
  - **Independent Compromise Isolation**: Even full RCE or prompt compromise inside `target-agent` cannot forge dual HS256 JWTs, bypass `allowed_hosts` SSRF rules, or exceed Redis token/loop circuit breakers.
- **Negative / Trade-offs**:
  - Deterministic rules excel at identity, tool allowlists, schemas, SSRF/SQLi/traversal, checksummed EU PII, canary tokens, and resource budgets, but cannot judge purely semantic nuance (e.g., subtle toxic prose with no structured tool call or PII). Where semantic moderation is required, an asynchronous classifier can complement—never replace—AgentGuard's synchronous deterministic PEP.
