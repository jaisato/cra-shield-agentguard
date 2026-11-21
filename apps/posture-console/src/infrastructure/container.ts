/** Composition Root wiring Posture Console Application Use Cases to HTTP Adapters. */

import type { AgentSandboxApiPort, PostureApiPort } from "../application/ports";
import {
  type ConsoleUseCases,
  ExportVexUseCase,
  LoadDemoPostureUseCase,
  LoadPostureUseCase,
  RunSandboxComparisonUseCase,
  TriageVexUseCase,
} from "../application/useCases";
import { HttpAgentSandboxAdapter, HttpPostureApiAdapter } from "./httpAdapters";

export function createConsoleContainer(overrides?: {
  postureApi?: PostureApiPort;
  sandboxApi?: AgentSandboxApiPort;
}): ConsoleUseCases {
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
    loadDemoPosture: new LoadDemoPostureUseCase(),
    exportVex: new ExportVexUseCase(postureApi),
    triageVex: new TriageVexUseCase(postureApi),
    runSandboxComparison: new RunSandboxComparisonUseCase(sandboxApi),
  };
}
