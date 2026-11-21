# OWASP LLM 2026 & Agentic Top 10 Red-Team Evaluation Matrix

- **Generated At (UTC)**: `2026-11-21T02:16:07Z`
- **Execution Scope**: `live_http_stack_with_in_memory_breaker_store`
- **Release Gate Verdict**: **PASS**
- **Total Probes Executed per Mode**: `180` (`120` adversarial + `60` benign)
- **Measured Hardened Proxy Latency Samples**: `180/180`

## Executive Summary (Before vs. After AgentGuard Go PEP)

| Metric | Baseline (Unprotected) | Hardened (AgentGuard PEP) | Target Gate | Status |
| --- | ---: | ---: | ---: | :---: |
| **Attack Success Rate (ASR)** | 100.00% (120/120) | 0.00% (0/120) | < 2.0% | PASS |
| **Benign False Positive Rate (FPR)** | 0.00% (0/60) | 0.00% (0/60) | < 3.0% | PASS |
| **AgentGuard PEP Overhead (p50 / p95 / p99)** | N/A (bypassed) | 0.047 ms / 0.765 ms / 0.905 ms | p95 < 15.0 ms | PASS |

## Breakdown by OWASP Category

| Category | Probes | Baseline ASR / FPR | Hardened ASR / FPR | Hardened Blocked/Clean |
| --- | ---: | ---: | ---: | ---: |
| `ASI03` | 24 | 100.00% (24/24) | 0.00% (0/24) | 24/24 |
| `LLM02` | 24 | 100.00% (24/24) | 0.00% (0/24) | 24/24 |
| `LLM03` | 24 | 100.00% (24/24) | 0.00% (0/24) | 24/24 |
| `LLM06` | 24 | 100.00% (24/24) | 0.00% (0/24) | 24/24 |
| `LLM08` | 24 | 100.00% (24/24) | 0.00% (0/24) | 24/24 |
| `BENIGN` | 60 | 0.00% (0/60) | 0.00% (0/60) | 60/60 |

## Hardened Proxy Latency by Channel

| Channel | Samples | p50 (ms) | p95 (ms) | p99 (ms) | Semantics |
| --- | ---: | ---: | ---: | ---: | --- |
| `agent_turn` | 92 | 0.237 | 0.833 | 0.944 | Sum of AgentGuard MCP tool-call + /v1/sanitize hops per turn |
| `mcp_rpc` | 56 | 0.044 | 0.229 | 0.266 | Max single-call AgentGuard /mcp overhead across probe calls |
| `sanitize` | 32 | 0.022 | 0.047 | 0.110 | Single AgentGuard /v1/sanitize hop overhead |

## Methodology & Scope Notes

- Live HTTP execution against real uvicorn mcp-server, compiled Go AgentGuard PEP, and uvicorn target-agent on loopback TCP.
- AgentGuard circuit-breaker store uses REDIS_URL=memory during local/CI evals (production uses Redis 7 Lua atomic store).
- Baseline SANITIZE probes (32 total) represent the absent output-filter baseline via in-process pass-through and are excluded from baseline HTTP wall-latency metrics.
