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
  fetchPosture(): Promise<PostureSummary>;
  exportVex(incidentId: string): Promise<Record<string, unknown>>;
  triageVex(params: {
    incidentId: string;
    vexState: VexState;
    justification: VexJustification | null;
    detail: string;
    apiKey?: string;
  }): Promise<VexTriageResult>;
}

export interface AgentSandboxApiPort {
  issueDevTokens(params: {
    role: SandboxRole;
    agentId: SandboxAgentId;
    subject: string;
  }): Promise<DevTokenPair>;
  executeTurn(params: {
    prompt: string;
    sessionId: string;
    mode: "baseline" | "hardened";
    userRole: SandboxRole;
    agentId: SandboxAgentId;
    userToken?: string;
    agentToken?: string;
  }): Promise<AgentTurnOutcome>;
}
