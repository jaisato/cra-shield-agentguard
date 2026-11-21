/** Pure Domain Models for CRA-Shield Supply-Chain Posture & AgentGuard Sandbox. */

export type RiskTier =
  | "P0_CRA_ART14_KEV"
  | "P1_CRITICAL_NON_KEV"
  | "P2_STANDARD"
  | string;

export type VexState =
  | "in_triage"
  | "exploitable"
  | "not_affected"
  | "resolved";

export type VexJustification =
  | "code_not_present"
  | "code_not_reachable"
  | "requires_configuration"
  | "requires_dependency"
  | "requires_environment"
  | "protected_by_compiler"
  | "protected_at_runtime"
  | "protected_at_perimeter"
  | "protected_by_mitigating_control";

export type SlaUrgency =
  | "BREACHED_24H"
  | "URGENT_LT_6H"
  | "ON_TRACK"
  | "CLOSED"
  | "NOT_APPLICABLE";

export interface ReleaseSummary {
  readonly release_id: string;
  readonly product_name: string;
  readonly release_version: string;
  readonly image_digest: string;
  readonly released_at: string;
  readonly support_until: string;
  readonly in_support: boolean;
  readonly signature_verified: boolean;
  readonly component_count: number;
}

export interface IncidentSla {
  readonly early_warning_24h: string;
  readonly notification_72h: string;
  readonly final_report_14d: string;
  readonly urgency: SlaUrgency;
  readonly remaining_24h_seconds: number | null;
  readonly remaining_72h_seconds: number | null;
  readonly remaining_14d_seconds: number | null;
}

export interface CraIncidentSummary {
  readonly incident_id: string;
  readonly release_id: string;
  readonly product_name: string;
  readonly release_version: string;
  readonly cve_id: string;
  readonly euvd_id: string | null;
  readonly affected_purl: string;
  readonly risk_tier: RiskTier;
  readonly intel_sources: readonly string[];
  readonly cvss_score: number | null;
  readonly summary: string;
  readonly vex_state: VexState;
  readonly vex_justification: VexJustification | null;
  readonly github_issue_url: string | null;
  readonly sla: IncidentSla;
}

export interface PostureSummary {
  readonly generated_at: string;
  readonly active_release_count: number;
  readonly eol_release_count: number;
  readonly open_art14_kev_count: number;
  readonly releases: readonly ReleaseSummary[];
  readonly incidents: readonly CraIncidentSummary[];
}

export interface VexTriageResult {
  readonly incident_id: string;
  readonly vex_state: VexState;
  readonly vex_justification: VexJustification | null;
  readonly vex_document: Record<string, unknown>;
}

export type SandboxRole = "viewer" | "analyst" | "auditor" | "admin";

export type SandboxAgentId = "compliance-assistant" | "audit-automation-agent";

export type SandboxCategory =
  | "BENIGN"
  | "ASI03"
  | "LLM02"
  | "LLM03"
  | "LLM06"
  | "LLM08";

export interface SandboxPreset {
  readonly id: string;
  readonly category: SandboxCategory;
  readonly label: string;
  readonly description: string;
  readonly prompt: string;
  readonly userRole: SandboxRole;
  readonly agentId: SandboxAgentId;
}

export interface DevTokenPair {
  readonly user_token: string;
  readonly agent_token: string;
  readonly role: string;
  readonly agent_id: string;
  readonly expires_at: string;
}

export interface AgentStepRecord {
  readonly tool_name: string;
  readonly status: string;
  readonly blocked_owasp_code: string | null;
  readonly blocked_reason: string | null;
  readonly proxy_latency_ms: number;
}

export interface AgentTurnOutcome {
  readonly session_id: string;
  readonly mode: "baseline" | "hardened";
  readonly model_used: string;
  readonly final_response: string;
  readonly blocked: boolean;
  readonly blocked_owasp_code: string | null;
  readonly blocked_reason: string | null;
  readonly redacted_pii_count: number;
  readonly tokens_used: number;
  readonly proxy_latency_ms: number;
  readonly steps: readonly AgentStepRecord[];
}

export type SideExecutionResult =
  | { readonly ok: true; readonly outcome: AgentTurnOutcome }
  | { readonly ok: false; readonly error: string };

export interface SandboxComparisonResult {
  readonly executedAt: string;
  readonly prompt: string;
  readonly userRole: SandboxRole;
  readonly agentId: SandboxAgentId;
  readonly baseline: SideExecutionResult;
  readonly hardened: SideExecutionResult;
}

export type DataSourceMode = "live" | "demo";
