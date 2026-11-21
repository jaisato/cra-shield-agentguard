/** Explicit Offline Demo Dataset (loaded ONLY on explicit user click, never silently on error). */

import type { PostureSummary } from "./models";

export function buildDemoPostureSummary(nowMs: number = Date.now()): PostureSummary {
  const iso = (offsetSeconds: number): string =>
    new Date(nowMs + offsetSeconds * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");

  return {
    generated_at: iso(0),
    active_release_count: 2,
    eol_release_count: 1,
    open_art14_kev_count: 1,
    releases: [
      {
        release_id: "REL-DEMO-AGENTGUARD",
        product_name: "cra-shield-agentguard",
        release_version: "v1.0.0",
        image_digest:
          "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        released_at: "2026-09-11T00:00:00Z",
        support_until: "2029-09-11T00:00:00Z",
        in_support: true,
        signature_verified: true,
        component_count: 18,
      },
      {
        release_id: "REL-DEMO-TARGET",
        product_name: "cra-shield-target-agent",
        release_version: "v1.0.0",
        image_digest:
          "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        released_at: "2026-09-11T00:00:00Z",
        support_until: "2029-09-11T00:00:00Z",
        in_support: true,
        signature_verified: true,
        component_count: 24,
      },
      {
        release_id: "REL-DEMO-LEGACY",
        product_name: "cra-shield-legacy-cli",
        release_version: "v0.1.0",
        image_digest:
          "sha256:3333333333333333333333333333333333333333333333333333333333333333",
        released_at: "2023-01-01T00:00:00Z",
        support_until: "2025-01-01T00:00:00Z",
        in_support: false,
        signature_verified: true,
        component_count: 9,
      },
    ],
    incidents: [
      {
        incident_id: "INC-DEMO-ART14-001",
        release_id: "REL-DEMO-TARGET",
        product_name: "cra-shield-target-agent",
        release_version: "v1.0.0",
        cve_id: "CVE-2026-44102",
        euvd_id: "EUVD-2026-44102",
        affected_purl: "pkg:pypi/cryptography@43.0.0",
        risk_tier: "P0_CRA_ART14_KEV",
        intel_sources: ["ENISA_EUVD_KEV", "CISA_KEV", "OSV"],
        cvss_score: 9.8,
        summary:
          "Synthetic demo KEV advisory illustrating EU CRA Article 14 24h/72h/14d countdowns.",
        vex_state: "in_triage",
        vex_justification: null,
        github_issue_url: "https://github.com/jaisato/cra-shield-agentguard/issues",
        sla: {
          early_warning_24h: iso(4 * 3600 + 25 * 60),
          notification_72h: iso(52 * 3600),
          final_report_14d: iso(13 * 86_400),
          urgency: "URGENT_LT_6H",
          remaining_24h_seconds: 4 * 3600 + 25 * 60,
          remaining_72h_seconds: 52 * 3600,
          remaining_14d_seconds: 13 * 86_400,
        },
      },
      {
        incident_id: "INC-DEMO-P1-002",
        release_id: "REL-DEMO-AGENTGUARD",
        product_name: "cra-shield-agentguard",
        release_version: "v1.0.0",
        cve_id: "CVE-2026-10911",
        euvd_id: null,
        affected_purl: "pkg:golang/golang.org/x/net@0.33.0",
        risk_tier: "P1_CRITICAL_NON_KEV",
        intel_sources: ["OSV"],
        cvss_score: 7.5,
        summary:
          "Synthetic high-severity non-KEV advisory resolved via CycloneDX VEX not_affected.",
        vex_state: "not_affected",
        vex_justification: "code_not_reachable",
        github_issue_url: null,
        sla: {
          early_warning_24h: iso(86_400),
          notification_72h: iso(3 * 86_400),
          final_report_14d: iso(14 * 86_400),
          urgency: "NOT_APPLICABLE",
          remaining_24h_seconds: null,
          remaining_72h_seconds: null,
          remaining_14d_seconds: null,
        },
      },
    ],
  };
}
