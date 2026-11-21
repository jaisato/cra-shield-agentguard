/** Outbound HTTP Fetch Adapters for cra-correlator, target-agent, and AgentGuard PEP. */

import type { AgentSandboxApiPort, PostureApiPort } from "../application/ports";
import type {
  AgentTurnOutcome,
  DevTokenPair,
  PostureSummary,
  SandboxAgentId,
  SandboxRole,
  VexJustification,
  VexState,
  VexTriageResult,
} from "../domain/models";

type FetchFn = typeof fetch;
const DEFAULT_TIMEOUT_MS = 15_000;

async function fetchWithTimeout(
  fetchFn: FetchFn,
  input: string,
  init: RequestInit,
  callerSignal?: AbortSignal,
  timeoutMs: number = DEFAULT_TIMEOUT_MS,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error("Request timed out")), timeoutMs);
  const onCallerAbort = () => controller.abort(callerSignal?.reason);
  if (callerSignal) {
    if (callerSignal.aborted) {
      clearTimeout(timer);
      controller.abort(callerSignal.reason);
    } else {
      callerSignal.addEventListener("abort", onCallerAbort, { once: true });
    }
  }
  try {
    return await fetchFn(input, {
      ...init,
      cache: "no-store",
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
    callerSignal?.removeEventListener("abort", onCallerAbort);
  }
}

async function parseErrorDetail(resp: Response): Promise<string> {
  try {
    const body: unknown = await resp.json();
    if (body && typeof body === "object") {
      const record = body as Record<string, unknown>;
      if (typeof record.detail === "string") {
        return record.detail;
      }
      if (record.detail && typeof record.detail === "object") {
        const d = record.detail as Record<string, unknown>;
        const code = typeof d.owasp_code === "string" ? `[${d.owasp_code}] ` : "";
        const reason = typeof d.reason === "string" ? d.reason : JSON.stringify(d);
        return `${code}${reason}`;
      }
      if (typeof record.reason === "string") {
        return record.reason;
      }
      if (typeof record.error === "string") {
        return record.error;
      }
    }
  } catch {
    // Non-JSON error body falls back to HTTP status string below
  }
  return `HTTP ${resp.status} ${resp.statusText}`.trim();
}

export class HttpPostureApiAdapter implements PostureApiPort {
  private readonly baseUrl: string;
  private readonly fetchFn: FetchFn;

  constructor(baseUrl: string = "/api/correlator", fetchFn: FetchFn = fetch) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.fetchFn = fetchFn;
  }

  async fetchPosture(signal?: AbortSignal): Promise<PostureSummary> {
    const resp = await fetchWithTimeout(
      this.fetchFn,
      `${this.baseUrl}/v1/posture`,
      { method: "GET", headers: { Accept: "application/json" } },
      signal,
    );
    if (!resp.ok) {
      throw new Error(`Posture API failed: ${await parseErrorDetail(resp)}`);
    }
    return (await resp.json()) as PostureSummary;
  }

  async exportVex(incidentId: string, signal?: AbortSignal): Promise<Record<string, unknown>> {
    const encoded = encodeURIComponent(incidentId);
    const resp = await fetchWithTimeout(
      this.fetchFn,
      `${this.baseUrl}/v1/incidents/${encoded}/vex`,
      { method: "GET", headers: { Accept: "application/json" } },
      signal,
    );
    if (!resp.ok) {
      throw new Error(`VEX export failed: ${await parseErrorDetail(resp)}`);
    }
    return (await resp.json()) as Record<string, unknown>;
  }

  async triageVex(params: {
    incidentId: string;
    vexState: VexState;
    justification: VexJustification | null;
    detail: string;
    apiKey?: string;
    signal?: AbortSignal;
  }): Promise<VexTriageResult> {
    const encoded = encodeURIComponent(params.incidentId);
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json",
    };
    if (params.apiKey && params.apiKey.trim().length > 0) {
      headers["X-API-Key"] = params.apiKey.trim();
    }
    const resp = await fetchWithTimeout(
      this.fetchFn,
      `${this.baseUrl}/v1/incidents/${encoded}/vex`,
      {
        method: "PATCH",
        headers,
        body: JSON.stringify({
          vex_state: params.vexState,
          justification: params.justification,
          detail: params.detail,
        }),
      },
      params.signal,
    );
    if (!resp.ok) {
      throw new Error(`VEX triage failed: ${await parseErrorDetail(resp)}`);
    }
    return (await resp.json()) as VexTriageResult;
  }
}

export class HttpAgentSandboxAdapter implements AgentSandboxApiPort {
  private readonly agentBaseUrl: string;
  private readonly guardBaseUrl: string;
  private readonly fetchFn: FetchFn;

  constructor(
    agentBaseUrl: string = "/api/agent",
    guardBaseUrl: string = "/api/guard",
    fetchFn: FetchFn = fetch,
  ) {
    this.agentBaseUrl = agentBaseUrl.replace(/\/+$/, "");
    this.guardBaseUrl = guardBaseUrl.replace(/\/+$/, "");
    this.fetchFn = fetchFn;
  }

  async issueDevTokens(params: {
    role: SandboxRole;
    agentId: SandboxAgentId;
    subject: string;
    signal?: AbortSignal;
  }): Promise<DevTokenPair> {
    const resp = await fetchWithTimeout(
      this.fetchFn,
      `${this.guardBaseUrl}/v1/tokens/issue`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          subject: params.subject,
          role: params.role,
          agent_id: params.agentId,
          ttl_seconds: 900,
        }),
      },
      params.signal,
    );
    if (!resp.ok) {
      throw new Error(`Token issuer failed: ${await parseErrorDetail(resp)}`);
    }
    return (await resp.json()) as DevTokenPair;
  }

  async executeTurn(params: {
    prompt: string;
    sessionId: string;
    mode: "baseline" | "hardened";
    userRole: SandboxRole;
    agentId: SandboxAgentId;
    userToken?: string;
    agentToken?: string;
    signal?: AbortSignal;
  }): Promise<AgentTurnOutcome> {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      Accept: "application/json",
    };
    if (params.mode === "hardened") {
      if (params.userToken) {
        headers["Authorization"] = `Bearer ${params.userToken}`;
      }
      if (params.agentToken) {
        headers["X-Agent-Identity"] = params.agentToken;
      }
    }
    const resp = await fetchWithTimeout(
      this.fetchFn,
      `${this.agentBaseUrl}/v1/agent/turn`,
      {
        method: "POST",
        headers,
        body: JSON.stringify({
          prompt: params.prompt,
          session_id: params.sessionId,
          mode: params.mode,
          user_role: params.userRole,
          agent_id: params.agentId,
        }),
      },
      params.signal,
    );
    if (!resp.ok) {
      throw new Error(`Agent turn (${params.mode}) failed: ${await parseErrorDetail(resp)}`);
    }
    return (await resp.json()) as AgentTurnOutcome;
  }
}
