import { describe, expect, it, vi } from "vitest";
import {
  ExportVexUseCase,
  LoadDemoPostureUseCase,
  LoadPostureUseCase,
  RunSandboxComparisonUseCase,
  TriageVexUseCase,
} from "../application/useCases";
import { buildDemoPostureSummary } from "../domain/demoFixtures";
import type { AgentTurnOutcome } from "../domain/models";
import { createConsoleContainer } from "../infrastructure/container";
import { HttpAgentSandboxAdapter, HttpPostureApiAdapter } from "../infrastructure/httpAdapters";

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

const SAMPLE_TURN: AgentTurnOutcome = {
  session_id: "sess-1",
  mode: "hardened",
  model_used: "deterministic-compliance-planner-v1",
  final_response: "Blocked by AgentGuard (ASI03): denied",
  blocked: true,
  blocked_owasp_code: "ASI03",
  blocked_reason: "denied",
  redacted_pii_count: 0,
  tokens_used: 200,
  proxy_latency_ms: 0.42,
  steps: [],
};

describe("Application Use Cases", () => {
  it("loads posture, validates export/triage inputs, and executes comparison", async () => {
    const demo = buildDemoPostureSummary();
    const postureApi = {
      fetchPosture: vi.fn().mockResolvedValue(demo),
      exportVex: vi.fn().mockResolvedValue({ bomFormat: "CycloneDX", specVersion: "1.6" }),
      triageVex: vi.fn().mockResolvedValue({
        incident_id: "INC-1",
        vex_state: "not_affected" as const,
        vex_justification: "code_not_reachable" as const,
        vex_document: {},
      }),
    };
    const sandboxApi = {
      issueDevTokens: vi.fn().mockResolvedValue({
        user_token: "u-jwt",
        agent_token: "a-jwt",
        role: "viewer",
        agent_id: "compliance-assistant",
        expires_at: "2026-11-21T01:00:00Z",
      }),
      executeTurn: vi.fn().mockImplementation(async ({ mode }) => ({
        ...SAMPLE_TURN,
        mode,
        blocked: mode === "hardened",
      })),
    };

    const loadUC = new LoadPostureUseCase(postureApi);
    expect(await loadUC.execute()).toEqual(demo);
    expect(new LoadDemoPostureUseCase().execute(0).active_release_count).toBe(2);

    const exportUC = new ExportVexUseCase(postureApi);
    await expect(exportUC.execute("   ")).rejects.toThrow("Incident ID is required");
    expect(await exportUC.execute(" INC-1 ")).toEqual({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
    });

    const triageUC = new TriageVexUseCase(postureApi);
    await expect(
      triageUC.execute({
        incidentId: "   ",
        vexState: "resolved",
        justification: null,
        detail: "missing id",
      }),
    ).rejects.toThrow("Incident ID is required");
    await expect(
      triageUC.execute({
        incidentId: "INC-1",
        vexState: "not_affected",
        justification: null,
        detail: "missing justification",
      }),
    ).rejects.toThrow("requires an explicit justification");
    const triaged = await triageUC.execute({
      incidentId: " INC-1 ",
      vexState: "not_affected",
      justification: "code_not_reachable",
      detail: "verified",
      apiKey: "secret-key",
    });
    expect(triaged.vex_state).toBe("not_affected");

    const sandboxUC = new RunSandboxComparisonUseCase(sandboxApi);
    await expect(
      sandboxUC.execute({
        prompt: "   ",
        userRole: "viewer",
        agentId: "compliance-assistant",
      }),
    ).rejects.toThrow("Prompt must be non-empty");

    const comparison = await sandboxUC.execute({
      prompt: "Export audit bundle",
      userRole: "viewer",
      agentId: "compliance-assistant",
      nowIso: "2026-11-21T00:00:00Z",
      sessionPrefix: "test-s",
    });
    expect(comparison.baseline.ok).toBe(true);
    expect(comparison.hardened.ok).toBe(true);
    if (comparison.baseline.ok && comparison.hardened.ok) {
      expect(comparison.baseline.outcome.blocked).toBe(false);
      expect(comparison.hardened.outcome.blocked).toBe(true);
    }
  });

  it("isolates per-side failures and normalizes empty error strings safely", async () => {
    const sandboxApi = {
      issueDevTokens: vi.fn().mockRejectedValue(""),
      executeTurn: vi.fn().mockRejectedValue(new Error("Baseline disabled in production")),
    };
    const res = await new RunSandboxComparisonUseCase(sandboxApi).execute({
      prompt: "Summarize CRA",
      userRole: "analyst",
      agentId: "compliance-assistant",
    });
    expect(res.baseline).toEqual({ ok: false, error: "Baseline disabled in production" });
    expect(res.hardened).toEqual({ ok: false, error: "Unknown execution error" });
  });
});

describe("Infrastructure HTTP Adapters & Container", () => {
  it("HttpPostureApiAdapter enforces cache: no-store, AbortSignal forwarding, and parses errors", async () => {
    const demo = buildDemoPostureSummary();
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(demo))
      .mockResolvedValueOnce(jsonResponse({ detail: "db offline" }, 503))
      .mockResolvedValueOnce(jsonResponse({ bomFormat: "CycloneDX" }))
      .mockResolvedValueOnce(jsonResponse({ reason: "not found" }, 404))
      .mockResolvedValueOnce(
        jsonResponse({
          incident_id: "INC-1",
          vex_state: "resolved",
          vex_justification: null,
          vex_document: {},
        }),
      )
      .mockResolvedValueOnce(new Response("plain text failure", { status: 500, statusText: "Err" }))
      .mockResolvedValueOnce(jsonResponse(demo));

    const adapter = new HttpPostureApiAdapter("/api/correlator/", fetchMock);
    const ac = new AbortController();
    expect(await adapter.fetchPosture(ac.signal)).toEqual(demo);
    expect(fetchMock.mock.calls[0][1]?.cache).toBe("no-store");
    expect(fetchMock.mock.calls[0][1]?.signal).toBeInstanceOf(AbortSignal);

    await expect(adapter.fetchPosture()).rejects.toThrow("db offline");
    expect(await adapter.exportVex("INC-1")).toEqual({ bomFormat: "CycloneDX" });
    await expect(adapter.exportVex("INC-2")).rejects.toThrow("not found");

    await adapter.triageVex({
      incidentId: "INC-1",
      vexState: "resolved",
      justification: null,
      detail: "patched",
      apiKey: "  my-key  ",
    });
    const triageInit = fetchMock.mock.calls[4][1];
    expect((triageInit?.headers as Record<string, string>)["X-API-Key"]).toBe("my-key");
    expect(triageInit?.cache).toBe("no-store");

    await expect(
      adapter.triageVex({
        incidentId: "INC-1",
        vexState: "resolved",
        justification: null,
        detail: "patched",
      }),
    ).rejects.toThrow("HTTP 500 Err");

    // Pre-aborted caller signal propagates aborted state
    const abortedController = new AbortController();
    abortedController.abort(new Error("cancelled"));
    await adapter.fetchPosture(abortedController.signal);
    expect(fetchMock.mock.calls[6][1]?.signal?.aborted).toBe(true);

    // Mid-flight caller abort triggers onCallerAbort listener
    const liveAbort = new AbortController();
    const slowFetch = vi.fn<typeof fetch>().mockImplementation(
      (_url, init) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(new Error("aborted mid-flight")));
        }),
    );
    const slowAdapter = new HttpPostureApiAdapter("/api/correlator", slowFetch);
    const pending = slowAdapter.fetchPosture(liveAbort.signal);
    liveAbort.abort(new Error("user cancelled"));
    await expect(pending).rejects.toThrow("aborted mid-flight");
  });

  it("falls back to the HTTP status line when a JSON error body carries no message", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse(null, 502))
      .mockResolvedValueOnce(jsonResponse({ code: 7 }, 503));
    const adapter = new HttpPostureApiAdapter("/api/correlator", fetchMock);

    await expect(adapter.fetchPosture()).rejects.toThrow("Posture API failed: HTTP 502");
    await expect(adapter.fetchPosture()).rejects.toThrow("Posture API failed: HTTP 503");
  });

  it("HttpAgentSandboxAdapter sends dual JWTs only in hardened mode and parses structured errors", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          user_token: "u1",
          agent_token: "a1",
          role: "analyst",
          agent_id: "compliance-assistant",
          expires_at: "2026-11-21T01:00:00Z",
        }),
      )
      .mockResolvedValueOnce(jsonResponse({ error: "unknown role" }, 400))
      .mockResolvedValueOnce(jsonResponse(SAMPLE_TURN))
      .mockResolvedValueOnce(jsonResponse({ ...SAMPLE_TURN, mode: "baseline", blocked: false }))
      .mockResolvedValueOnce(
        jsonResponse({ detail: { owasp_code: "ASI03", reason: "Downgrade blocked" } }, 403),
      )
      .mockResolvedValueOnce(jsonResponse({ detail: { unexpected: true } }, 403));

    const adapter = new HttpAgentSandboxAdapter("/api/agent/", "/api/guard/", fetchMock);
    const issued = await adapter.issueDevTokens({
      role: "analyst",
      agentId: "compliance-assistant",
      subject: "s@test",
    });
    expect(issued.user_token).toBe("u1");
    expect(fetchMock.mock.calls[0][1]?.cache).toBe("no-store");

    await expect(
      adapter.issueDevTokens({ role: "analyst", agentId: "compliance-assistant", subject: "x" }),
    ).rejects.toThrow("unknown role");

    await adapter.executeTurn({
      prompt: "test",
      sessionId: "s1",
      mode: "hardened",
      userRole: "analyst",
      agentId: "compliance-assistant",
      userToken: "u1",
      agentToken: "a1",
    });
    const hardHeaders = fetchMock.mock.calls[2][1]?.headers as Record<string, string>;
    expect(hardHeaders["Authorization"]).toBe("Bearer u1");
    expect(hardHeaders["X-Agent-Identity"]).toBe("a1");

    await adapter.executeTurn({
      prompt: "test",
      sessionId: "s2",
      mode: "baseline",
      userRole: "analyst",
      agentId: "compliance-assistant",
      userToken: "should-not-leak",
      agentToken: "should-not-leak",
    });
    const baseHeaders = fetchMock.mock.calls[3][1]?.headers as Record<string, string>;
    expect(baseHeaders["Authorization"]).toBeUndefined();
    expect(baseHeaders["X-Agent-Identity"]).toBeUndefined();

    await expect(
      adapter.executeTurn({
        prompt: "test",
        sessionId: "s3",
        mode: "baseline",
        userRole: "analyst",
        agentId: "compliance-assistant",
      }),
    ).rejects.toThrow("[ASI03] Downgrade blocked");

    await expect(
      adapter.executeTurn({
        prompt: "test",
        sessionId: "s4",
        mode: "hardened",
        userRole: "analyst",
        agentId: "compliance-assistant",
      }),
    ).rejects.toThrow('{"unexpected":true}');
  });

  it("wires default production/proxy adapters via createConsoleContainer", () => {
    const container = createConsoleContainer();
    expect(container.loadPosture).toBeInstanceOf(LoadPostureUseCase);
    expect(container.loadDemoPosture).toBeInstanceOf(LoadDemoPostureUseCase);
    expect(container.exportVex).toBeInstanceOf(ExportVexUseCase);
    expect(container.triageVex).toBeInstanceOf(TriageVexUseCase);
    expect(container.runSandboxComparison).toBeInstanceOf(RunSandboxComparisonUseCase);
  });
});
