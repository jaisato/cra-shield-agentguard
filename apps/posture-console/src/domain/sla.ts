/** Pure Domain logic for CRA Article 14 SLA countdowns, VEX invariants, and URL safety. */

import type {
  CraIncidentSummary,
  IncidentSla,
  SlaUrgency,
  VexJustification,
  VexState,
} from "./models";

export const VEX_STATES: readonly VexState[] = [
  "in_triage",
  "exploitable",
  "not_affected",
  "resolved",
];

export const VEX_JUSTIFICATIONS: readonly VexJustification[] = [
  "code_not_present",
  "code_not_reachable",
  "requires_configuration",
  "requires_dependency",
  "requires_environment",
  "protected_by_compiler",
  "protected_at_runtime",
  "protected_at_perimeter",
  "protected_by_mitigating_control",
];

export interface LiveSlaView {
  readonly urgency: SlaUrgency;
  readonly earlyWarning24h: string;
  readonly notification72h: string;
  readonly finalReport14d: string;
}

/** Format a remaining duration in seconds into a compact human-readable countdown string. */
export function formatRemainingSeconds(seconds: number | null): string {
  if (seconds === null) {
    return "N/A";
  }
  if (!Number.isFinite(seconds)) {
    return "INVALID";
  }
  if (seconds <= 0) {
    return "00h 00m 00s";
  }
  const days = Math.floor(seconds / 86_400);
  const hours = Math.floor((seconds % 86_400) / 3_600);
  const mins = Math.floor((seconds % 3_600) / 60);
  const secs = Math.floor(seconds % 60);
  const hh = String(hours).padStart(2, "0");
  const mm = String(mins).padStart(2, "0");
  const ss = String(secs).padStart(2, "0");
  if (days > 0) {
    return `${days}d ${hh}h ${mm}m`;
  }
  return `${hh}h ${mm}m ${ss}s`;
}

/** Recompute live CRA Article 14 countdowns against a UTC epoch timestamp in milliseconds. */
export function computeLiveSla(
  incident: Pick<CraIncidentSummary, "risk_tier" | "vex_state" | "sla">,
  nowMs: number,
): LiveSlaView {
  if (incident.risk_tier !== "P0_CRA_ART14_KEV") {
    return {
      urgency: "NOT_APPLICABLE",
      earlyWarning24h: "N/A",
      notification72h: "N/A",
      finalReport14d: "N/A",
    };
  }
  if (incident.vex_state === "not_affected" || incident.vex_state === "resolved") {
    return {
      urgency: "CLOSED",
      earlyWarning24h: "Closed",
      notification72h: "Closed",
      finalReport14d: "Closed",
    };
  }

  const sla: IncidentSla = incident.sla;
  const ts24 = Date.parse(sla.early_warning_24h);
  const ts72 = Date.parse(sla.notification_72h);
  const ts14 = Date.parse(sla.final_report_14d);

  if (!Number.isFinite(ts24) || !Number.isFinite(ts72) || !Number.isFinite(ts14)) {
    // Fail-visible / fail-urgent on malformed statutory deadline timestamps
    return {
      urgency: "BREACHED_24H",
      earlyWarning24h: Number.isFinite(ts24) ? formatRemainingSeconds(Math.floor((ts24 - nowMs) / 1000)) : "INVALID",
      notification72h: Number.isFinite(ts72) ? formatRemainingSeconds(Math.floor((ts72 - nowMs) / 1000)) : "INVALID",
      finalReport14d: Number.isFinite(ts14) ? formatRemainingSeconds(Math.floor((ts14 - nowMs) / 1000)) : "INVALID",
    };
  }

  const rem24 = Math.floor((ts24 - nowMs) / 1000);
  const rem72 = Math.floor((ts72 - nowMs) / 1000);
  const rem14 = Math.floor((ts14 - nowMs) / 1000);

  let urgency: SlaUrgency;
  if (rem24 <= 0) {
    urgency = "BREACHED_24H";
  } else if (rem24 <= 6 * 3600) {
    urgency = "URGENT_LT_6H";
  } else {
    urgency = "ON_TRACK";
  }

  return {
    urgency,
    earlyWarning24h: rem24 <= 0 ? "BREACHED" : formatRemainingSeconds(rem24),
    notification72h: rem72 <= 0 ? "BREACHED" : formatRemainingSeconds(rem72),
    finalReport14d: rem14 <= 0 ? "BREACHED" : formatRemainingSeconds(rem14),
  };
}

/** Validate CycloneDX 1.6 VEX triage invariants before dispatching network requests. */
export function validateVexTriageInput(
  vexState: VexState,
  justification: VexJustification | null,
): string | null {
  if (vexState === "not_affected" && justification === null) {
    return "CycloneDX VEX state 'not_affected' requires an explicit justification.";
  }
  if (vexState !== "not_affected" && justification !== null) {
    return `Justification must be cleared unless VEX state is 'not_affected' (got '${vexState}').`;
  }
  return null;
}

/** Return an https:// URL only if safe to render as an external anchor href (prevents XSS). */
export function sanitizeExternalHttpsUrl(raw: string | null): string | null {
  if (!raw) {
    return null;
  }
  try {
    const parsed = new URL(raw);
    if (parsed.protocol !== "https:") {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

/** Human-readable urgency label for CRA Article 14 badges. */
export function formatUrgencyLabel(urgency: SlaUrgency): string {
  switch (urgency) {
    case "BREACHED_24H":
      return "24h SLA Breached";
    case "URGENT_LT_6H":
      return "Urgent (< 6h)";
    case "ON_TRACK":
      return "On Track";
    case "CLOSED":
      return "Mitigated / Closed";
    case "NOT_APPLICABLE":
      return "Standard Tier";
  }
}
