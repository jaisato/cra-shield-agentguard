/** Application Use Cases orchestrating CRA Posture, VEX Triage, and Attack Sandbox comparisons. */

import type {
  PostureSummary,
  SandboxAgentId,
  SandboxComparisonResult,
  SandboxRole,
  SideExecutionResult,
  VexJustification,
  VexState,
  VexTriageResult,
} from "../domain/models";
import { validateVexTriageInput } from "../domain/sla";
import type { AgentSandboxApiPort, PostureApiPort } from "./ports";

export class LoadPostureUseCase {
  constructor(private readonly postureApi: PostureApiPort) {}

  async execute(): Promise<PostureSummary> {
    return this.postureApi.fetchPosture();
  }
}

export class ExportVexUseCase {
  constructor(private readonly postureApi: PostureApiPort) {}

  async execute(incidentId: string): Promise<Record<string, unknown>> {
    const trimmed = incidentId.trim();
    if (!trimmed) {
      throw new Error("Incident ID is required to export CycloneDX VEX.");
    }
    return this.postureApi.exportVex(trimmed);
  }
}

export class TriageVexUseCase {
  constructor(private readonly postureApi: PostureApiPort) {}

  async execute(params: {
    incidentId: string;
    vexState: VexState;
    justification: VexJustification | null;
    detail: string;
    apiKey?: string;
  }): Promise<VexTriageResult> {
    const validationError = validateVexTriageInput(params.vexState, params.justification);
    if (validationError !== null) {
      throw new Error(validationError);
    }
    return this.postureApi.triageVex(params);
  }
}

function errorMessageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

export class RunSandboxComparisonUseCase {
  constructor(private readonly sandboxApi: AgentSandboxApiPort) {}

  async execute(params: {
    prompt: string;
    userRole: SandboxRole;
    agentId: SandboxAgentId;
    nowIso?: string;
    sessionPrefix?: string;
  }): Promise<SandboxComparisonResult> {
    const cleanPrompt = params.prompt.trim();
    if (!cleanPrompt) {
      throw new Error("Prompt must be non-empty.");
    }

    const prefix = params.sessionPrefix ?? `ui-${Date.now()}`;
    const subject = `console-${params.userRole}@cra-shield.invalid`;

    const baselinePromise: Promise<SideExecutionResult> = this.sandboxApi
      .executeTurn({
        prompt: cleanPrompt,
        sessionId: `${prefix}-base`,
        mode: "baseline",
        userRole: params.userRole,
        agentId: params.agentId,
      })
      .then((outcome) => ({ outcome, error: null }))
      .catch((err: unknown) => ({ outcome: null, error: errorMessageOf(err) }));

    const hardenedPromise: Promise<SideExecutionResult> = this.sandboxApi
      .issueDevTokens({
        role: params.userRole,
        agentId: params.agentId,
        subject,
      })
      .then((tokens) =>
        this.sandboxApi.executeTurn({
          prompt: cleanPrompt,
          sessionId: `${prefix}-hard`,
          mode: "hardened",
          userRole: params.userRole,
          agentId: params.agentId,
          userToken: tokens.user_token,
          agentToken: tokens.agent_token,
        }),
      )
      .then((outcome) => ({ outcome, error: null }))
      .catch((err: unknown) => ({ outcome: null, error: errorMessageOf(err) }));

    const [baseline, hardened] = await Promise.all([baselinePromise, hardenedPromise]);

    return {
      executedAt: params.nowIso ?? new Date().toISOString(),
      prompt: cleanPrompt,
      userRole: params.userRole,
      agentId: params.agentId,
      baseline,
      hardened,
    };
  }
}
