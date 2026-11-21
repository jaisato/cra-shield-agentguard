/** Composition Root wiring Posture Console Application Use Cases to HTTP Adapters. */

import {
  ExportVexUseCase,
  LoadPostureUseCase,
  RunSandboxComparisonUseCase,
  TriageVexUseCase,
} from "../application/useCases";
import type { AgentSandboxApiPort, PostureApiPort } from "../application/ports";
import { HttpAgentSandboxAdapter, HttpPostureApiAdapter } from "./httpAdapters";

export interface ConsoleContainer {
  readonly loadPosture: LoadPostureUseCase;
  readonly exportVex: ExportVexUseCase;
  readonly triageVex: TriageVexUseCase;
  readonly runSandboxComparison: RunSandboxComparisonUseCase;
}

export function createConsoleContainer(overrides?: {
  postureApi?: PostureApiPort;
  sandboxApi?: AgentSandboxApiPort;
}): ConsoleContainer {
  const env = import.meta.env;
  const postureApi =
    overrides?.postureApi ??
    new HttpPostureApiAdapter(env.VITE_CORRELATOR_API_BASE || "/api/correlator");
  const sandboxApi =
    overrides?.sandboxApi ??
    new HttpAgentSandboxAdapter(
      env.VITE_AGENT_API_BASE || "/api/agent",
      env.VITE_GUARD_API_BASE || "/api/guard",
    );

  return {
    loadPosture: new LoadPostureUseCase(postureApi),
    exportVex: new ExportVexUseCase(postureApi),
    triageVex: new TriageVexUseCase(postureApi),
    runSandboxComparison: new RunSandboxComparisonUseCase(sandboxApi),
  };
}
