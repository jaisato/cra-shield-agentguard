/** Application Ports defining outbound HTTP contracts (Hexagonal Architecture). */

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

export interface PostureApiPort {
  fetchPosture(signal?: AbortSignal): Promise<PostureSummary>;
  exportVex(incidentId: string, signal?: AbortSignal): Promise<Record<string, unknown>>;
  triageVex(params: {
    incidentId: string;
    vexState: VexState;
    justification: VexJustification | null;
    detail: string;
    apiKey?: string;
    signal?: AbortSignal;
  }): Promise<VexTriageResult>;
}

export interface AgentSandboxApiPort {
  issueDevTokens(params: {
    role: SandboxRole;
    agentId: SandboxAgentId;
    subject: string;
    signal?: AbortSignal;
  }): Promise<DevTokenPair>;
  executeTurn(params: {
    prompt: string;
    sessionId: string;
    mode: "baseline" | "hardened";
    userRole: SandboxRole;
    agentId: SandboxAgentId;
    userToken?: string;
    agentToken?: string;
    signal?: AbortSignal;
  }): Promise<AgentTurnOutcome>;
}
