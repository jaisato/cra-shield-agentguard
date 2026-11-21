/** Application Use Cases orchestrating CRA Posture, VEX Triage, and Attack Sandbox comparisons. */

import { buildDemoPostureSummary } from "../domain/demoFixtures";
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

  async execute(signal?: AbortSignal): Promise<PostureSummary> {
    return this.postureApi.fetchPosture(signal);
  }
}

export class LoadDemoPostureUseCase {
  execute(nowMs?: number): PostureSummary {
    return buildDemoPostureSummary(nowMs);
  }
}

export class ExportVexUseCase {
  constructor(private readonly postureApi: PostureApiPort) {}

  async execute(incidentId: string, signal?: AbortSignal): Promise<Record<string, unknown>> {
    const trimmed = incidentId.trim();
    if (!trimmed) {
      throw new Error("Incident ID is required to export CycloneDX VEX.");
    }
    return this.postureApi.exportVex(trimmed, signal);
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
    signal?: AbortSignal;
  }): Promise<VexTriageResult> {
    const trimmedId = params.incidentId.trim();
    if (!trimmedId) {
      throw new Error("Incident ID is required for CycloneDX VEX triage.");
    }
    const validationError = validateVexTriageInput(params.vexState, params.justification);
    if (validationError !== null) {
      throw new Error(validationError);
    }
    return this.postureApi.triageVex({ ...params, incidentId: trimmedId });
  }
}

function errorMessageOf(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return raw.trim().length > 0 ? raw : "Unknown execution error";
}

export class RunSandboxComparisonUseCase {
  constructor(private readonly sandboxApi: AgentSandboxApiPort) {}

  async execute(params: {
    prompt: string;
    userRole: SandboxRole;
    agentId: SandboxAgentId;
    nowIso?: string;
    sessionPrefix?: string;
    signal?: AbortSignal;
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
        signal: params.signal,
      })
      .then((outcome): SideExecutionResult => ({ ok: true, outcome }))
      .catch((err: unknown): SideExecutionResult => ({ ok: false, error: errorMessageOf(err) }));

    const hardenedPromise: Promise<SideExecutionResult> = this.sandboxApi
      .issueDevTokens({
        role: params.userRole,
        agentId: params.agentId,
        subject,
        signal: params.signal,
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
          signal: params.signal,
        }),
      )
      .then((outcome): SideExecutionResult => ({ ok: true, outcome }))
      .catch((err: unknown): SideExecutionResult => ({ ok: false, error: errorMessageOf(err) }));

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

/** Driving-port application facade injected into Presentation (keeps Presentation independent of Infrastructure). */
export interface ConsoleUseCases {
  readonly loadPosture: LoadPostureUseCase;
  readonly loadDemoPosture: LoadDemoPostureUseCase;
  readonly exportVex: ExportVexUseCase;
  readonly triageVex: TriageVexUseCase;
  readonly runSandboxComparison: RunSandboxComparisonUseCase;
}
