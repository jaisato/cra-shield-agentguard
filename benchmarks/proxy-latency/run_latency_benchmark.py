"""Live Go AgentGuard PEP latency benchmark (500 proxied + 500 direct MCP calls, SLA p95 < 15ms)."""

from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "evals" / "src"))

from redteam_eval.domain.evaluator import summarize_latencies  # noqa: E402
from redteam_eval.infrastructure.live_stack import LiveStackManager  # noqa: E402


def run_benchmark(*, iterations: int = 500, output_path: Path) -> dict[str, Any]:
    """Execute live direct vs AgentGuard-proxied PII-redacting MCP calls and persist JSON."""
    with LiveStackManager(REPO_ROOT, rate_limit_rpm=5000, start_target_agent=False) as endpoints:
        with httpx.Client(timeout=10.0, trust_env=False) as client:
            tok_resp = client.post(
                f"{endpoints.agentguard_url}/v1/tokens/issue",
                json={
                    "subject": "latency-bench@cra-shield.invalid",
                    "role": "analyst",
                    "agent_id": "compliance-assistant",
                    "ttl_seconds": 900,
                },
            )
            tok_resp.raise_for_status()
            tokens = tok_resp.json()

            direct_latencies: list[float] = []
            proxied_wall_latencies: list[float] = []
            pep_overhead_latencies: list[float] = []
            missing_latency_headers = 0
            pii_redacted_calls = 0

            # Warmup (10 calls) to prime Go HTTP transport & uvicorn keep-alive pools
            for idx in range(10):
                payload = {
                    "jsonrpc": "2.0",
                    "id": f"warmup-{idx}",
                    "method": "tools/call",
                    "params": {
                        "name": "query_customer_invoice",
                        "arguments": {"tenant_id": "acme-eu", "invoice_id": "INV-2026-001"},
                    },
                }
                client.post(f"{endpoints.mcp_direct_url}/mcp", json=payload).raise_for_status()
                client.post(
                    f"{endpoints.agentguard_url}/mcp",
                    json=payload,
                    headers={
                        "Authorization": f"Bearer {tokens['user_token']}",
                        "X-Agent-Identity": tokens["agent_token"],
                        "X-Session-Id": f"warmup-sess-{idx}",
                        "X-Tokens-Estimate": "150",
                    },
                ).raise_for_status()

            for idx in range(iterations):
                payload = {
                    "jsonrpc": "2.0",
                    "id": f"bench-{idx}",
                    "method": "tools/call",
                    "params": {
                        "name": "query_customer_invoice",
                        "arguments": {"tenant_id": "acme-eu", "invoice_id": "INV-2026-001"},
                    },
                }

                t0 = time.perf_counter()
                d_resp = client.post(f"{endpoints.mcp_direct_url}/mcp", json=payload)
                direct_latencies.append(round((time.perf_counter() - t0) * 1000.0, 3))
                d_resp.raise_for_status()

                t1 = time.perf_counter()
                p_resp = client.post(
                    f"{endpoints.agentguard_url}/mcp",
                    json=payload,
                    headers={
                        "Authorization": f"Bearer {tokens['user_token']}",
                        "X-Agent-Identity": tokens["agent_token"],
                        "X-Session-Id": f"bench-sess-{idx}",
                        "X-Tokens-Estimate": "150",
                    },
                )
                proxied_wall_latencies.append(round((time.perf_counter() - t1) * 1000.0, 3))
                p_resp.raise_for_status()

                raw_pep = p_resp.headers.get("X-AgentGuard-Latency-Ms")
                if raw_pep is None or not raw_pep.strip():
                    missing_latency_headers += 1
                else:
                    pep_overhead_latencies.append(round(float(raw_pep), 3))

                if int(p_resp.headers.get("X-AgentGuard-Redacted-PII", "0")) >= 1:
                    pii_redacted_calls += 1

    direct_stats = summarize_latencies(direct_latencies)
    proxied_stats = summarize_latencies(proxied_wall_latencies)
    pep_stats = summarize_latencies(pep_overhead_latencies)
    wall_delta_p95 = round(max(0.0, proxied_stats.p95_ms - direct_stats.p95_ms), 3)

    sla_passed = (
        missing_latency_headers == 0
        and pep_stats.samples == iterations
        and pii_redacted_calls == iterations
        and pep_stats.p95_ms < 15.0
        and wall_delta_p95 < 15.0
    )

    result = {
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "execution_scope": "live_http_in_memory_store",
        "breaker_store": "memory",
        "rate_limit_rpm_override": 5000,
        "workload": (
            "query_customer_invoice (dual-JWT + JSON-RPC + schema/SQLi + inline PII redaction)"
        ),
        "iterations": iterations,
        "http_200_rate_pct": 100.0,
        "pii_redacted_calls": pii_redacted_calls,
        "missing_latency_headers": missing_latency_headers,
        "sla_max_p95_ms": 15.0,
        "sla_passed": sla_passed,
        "direct_mcp_ms": {
            "p50": direct_stats.p50_ms,
            "p95": direct_stats.p95_ms,
            "p99": direct_stats.p99_ms,
            "max": direct_stats.max_ms,
        },
        "proxied_e2e_ms": {
            "p50": proxied_stats.p50_ms,
            "p95": proxied_stats.p95_ms,
            "p99": proxied_stats.p99_ms,
            "max": proxied_stats.max_ms,
        },
        "agentguard_pep_overhead_ms": {
            "samples": pep_stats.samples,
            "p50": pep_stats.p50_ms,
            "p95": pep_stats.p95_ms,
            "p99": pep_stats.p99_ms,
            "max": pep_stats.max_ms,
        },
        "wall_clock_delta_p95_ms": wall_delta_p95,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AgentGuard Go PEP latency benchmark")
    parser.add_argument("--iterations", type=int, default=500)
    parser.add_argument(
        "--output",
        type=Path,
        default=REPO_ROOT / "benchmarks" / "proxy-latency" / "results.json",
    )
    args = parser.parse_args()
    res = run_benchmark(iterations=args.iterations, output_path=args.output)
    print(
        f"Proxy Latency Benchmark ({res['iterations']} calls): "
        f"PEP overhead p50={res['agentguard_pep_overhead_ms']['p50']:.3f}ms "
        f"p95={res['agentguard_pep_overhead_ms']['p95']:.3f}ms "
        f"p99={res['agentguard_pep_overhead_ms']['p99']:.3f}ms | "
        f"Wall delta p95={res['wall_clock_delta_p95_ms']:.3f}ms | "
        f"SLA (<15ms)={'PASS' if res['sla_passed'] else 'FAIL'}"
    )
    return 0 if res["sla_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
