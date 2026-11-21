// k6 Load & Latency Benchmark for AgentGuard Go PEP (SLA: p95 added overhead < 15 ms)
//
// Prerequisites:
//   Start AgentGuard with a load-test RPM override so 500 rapid requests do not trip
//   the 60-RPM production rate limit, e.g.:
//     AGENTGUARD_RATE_LIMIT_RPM=5000 AGENTGUARD_ALLOW_DEV_TOKEN_ISSUER=true ...
//
// Usage:
//   AGENTGUARD_URL=http://127.0.0.1:8080 k6 run benchmarks/proxy-latency/k6-agentguard.js

import http from "k6/http";
import { check } from "k6";
import { Trend } from "k6/metrics";

const agentguardOverhead = new Trend("agentguard_overhead_ms", true);

function getHeaderCaseInsensitive(headers, targetName) {
  const lowerTarget = targetName.toLowerCase();
  for (const key of Object.keys(headers || {})) {
    if (key.toLowerCase() === lowerTarget) {
      return headers[key];
    }
  }
  return undefined;
}

export const options = {
  vus: 5,
  iterations: 500,
  thresholds: {
    http_req_failed: ["rate==0"],
    checks: ["rate==1.0"],
    agentguard_overhead_ms: ["count==500", "p(95)<15"],
  },
};

export function setup() {
  const baseUrl = __ENV.AGENTGUARD_URL || "http://127.0.0.1:8080";
  const res = http.post(
    `${baseUrl}/v1/tokens/issue`,
    JSON.stringify({
      subject: "k6-bench@cra-shield.invalid",
      role: "analyst",
      agent_id: "compliance-assistant",
      ttl_seconds: 900,
    }),
    { headers: { "Content-Type": "application/json" } }
  );
  check(res, { "issued dual tokens": (r) => r.status === 200 });
  const body = res.json();
  return { baseUrl, userToken: body.user_token, agentToken: body.agent_token };
}

export default function (data) {
  const iter = `${__VU}-${__ITER}`;
  const payload = JSON.stringify({
    jsonrpc: "2.0",
    id: `k6-${iter}`,
    method: "tools/call",
    params: {
      name: "query_customer_invoice",
      arguments: { tenant_id: "acme-eu", invoice_id: "INV-2026-001" },
    },
  });

  const res = http.post(`${data.baseUrl}/mcp`, payload, {
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${data.userToken}`,
      "X-Agent-Identity": data.agentToken,
      "X-Session-Id": `k6-sess-${iter}`,
      "X-Tokens-Estimate": "150",
    },
  });

  const rawRedacted = getHeaderCaseInsensitive(res.headers, "X-AgentGuard-Redacted-PII");
  const rawOverhead = getHeaderCaseInsensitive(res.headers, "X-AgentGuard-Latency-Ms");
  const parsedOverhead = rawOverhead !== undefined ? Number(rawOverhead) : Number.NaN;

  check(res, {
    "status is 200": (r) => r.status === 200,
    "pii redacted inline": () => Number(rawRedacted || "0") >= 1,
    "latency header present and numeric": () => !Number.isNaN(parsedOverhead) && parsedOverhead >= 0,
  });

  if (!Number.isNaN(parsedOverhead) && parsedOverhead >= 0) {
    agentguardOverhead.add(parsedOverhead);
  }
}
