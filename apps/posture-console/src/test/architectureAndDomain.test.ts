import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { buildDemoPostureSummary } from "../domain/demoFixtures";
import { SANDBOX_PRESETS, getOwaspMetadata } from "../domain/sandboxCatalog";
import {
  computeLiveSla,
  formatRemainingSeconds,
  formatUrgencyLabel,
  sanitizeExternalHttpsUrl,
  validateVexTriageInput,
} from "../domain/sla";

const SRC_ROOT = path.resolve(__dirname, "..");

function readSourceFilesRecursive(dirPath: string): Array<{ file: string; content: string }> {
  const results: Array<{ file: string; content: string }> = [];
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      results.push(...readSourceFilesRecursive(full));
    } else if (entry.name.endsWith(".ts") || entry.name.endsWith(".tsx")) {
      results.push({
        file: path.relative(SRC_ROOT, full),
        content: fs.readFileSync(full, "utf-8"),
      });
    }
  }
  return results;
}

describe("Hexagonal Architecture Boundaries (TypeScript Frontend)", () => {
  it("keeps src/domain strictly pure (zero React, DOM, fetch, application, or infrastructure imports)", () => {
    for (const { file, content } of readSourceFilesRecursive(path.join(SRC_ROOT, "domain"))) {
      expect(content, `${file} imports react`).not.toMatch(/from\s+["']react/);
      expect(content, `${file} imports application`).not.toMatch(/from\s+["']\.\.\/application/);
      expect(content, `${file} imports infrastructure`).not.toMatch(
        /from\s+["']\.\.\/infrastructure/,
      );
      expect(content, `${file} imports presentation`).not.toMatch(/from\s+["']\.\.\/presentation/);
      expect(content, `${file} references window/document/fetch`).not.toMatch(
        /\b(window|document|fetch)\b/,
      );
    }
  });

  it("keeps src/application free of React, DOM, infrastructure, and presentation imports", () => {
    for (const { file, content } of readSourceFilesRecursive(path.join(SRC_ROOT, "application"))) {
      expect(content, `${file} imports react`).not.toMatch(/from\s+["']react/);
      expect(content, `${file} imports infrastructure`).not.toMatch(
        /from\s+["']\.\.\/infrastructure/,
      );
      expect(content, `${file} imports presentation`).not.toMatch(/from\s+["']\.\.\/presentation/);
    }
  });

  it("keeps src/presentation decoupled from src/infrastructure (depends only on application & domain)", () => {
    for (const { file, content } of readSourceFilesRecursive(
      path.join(SRC_ROOT, "presentation"),
    )) {
      expect(content, `${file} imports infrastructure`).not.toMatch(
        /from\s+["'](?:\.\.\/)+infrastructure/,
      );
    }
  });
});

describe("Domain SLA, VEX Invariants, URL Sanitizer, and Sandbox Catalog", () => {
  it("formats remaining seconds across null, NaN, zero, hours, and multi-day ranges", () => {
    expect(formatRemainingSeconds(null)).toBe("N/A");
    expect(formatRemainingSeconds(Number.NaN)).toBe("INVALID");
    expect(formatRemainingSeconds(Number.POSITIVE_INFINITY)).toBe("INVALID");
    expect(formatRemainingSeconds(0)).toBe("00h 00m 00s");
    expect(formatRemainingSeconds(-5)).toBe("00h 00m 00s");
    expect(formatRemainingSeconds(3661)).toBe("01h 01m 01s");
    expect(formatRemainingSeconds(2 * 86_400 + 3 * 3_600 + 120)).toBe("2d 03h 02m");
  });

  it("computes live CRA Art. 14 urgency across all states including malformed timestamps", () => {
    const baseNow = Date.parse("2026-11-21T00:00:00Z");
    const makeIncident = (
      risk_tier: string,
      vex_state: "in_triage" | "exploitable" | "not_affected" | "resolved",
      offsetHours24: number,
      offsetHours72: number,
      offsetDays14: number,
    ) => ({
      risk_tier,
      vex_state,
      sla: {
        early_warning_24h: new Date(baseNow + offsetHours24 * 3_600_000).toISOString(),
        notification_72h: new Date(baseNow + offsetHours72 * 3_600_000).toISOString(),
        final_report_14d: new Date(baseNow + offsetDays14 * 86_400_000).toISOString(),
        urgency: "ON_TRACK" as const,
        remaining_24h_seconds: null,
        remaining_72h_seconds: null,
        remaining_14d_seconds: null,
      },
    });

    expect(
      computeLiveSla(makeIncident("P1_CRITICAL_NON_KEV", "in_triage", 10, 40, 10), baseNow),
    ).toEqual({
      urgency: "NOT_APPLICABLE",
      earlyWarning24h: "N/A",
      notification72h: "N/A",
      finalReport14d: "N/A",
    });
    expect(
      computeLiveSla(makeIncident("P0_CRA_ART14_KEV", "not_affected", 10, 40, 10), baseNow).urgency,
    ).toBe("CLOSED");
    expect(
      computeLiveSla(makeIncident("P0_CRA_ART14_KEV", "resolved", 10, 40, 10), baseNow).urgency,
    ).toBe("CLOSED");

    const malformed = computeLiveSla(
      {
        risk_tier: "P0_CRA_ART14_KEV",
        vex_state: "in_triage",
        sla: {
          early_warning_24h: "not-a-timestamp",
          notification_72h: new Date(baseNow + 36_000_000).toISOString(),
          final_report_14d: "also-invalid",
          urgency: "ON_TRACK",
          remaining_24h_seconds: null,
          remaining_72h_seconds: null,
          remaining_14d_seconds: null,
        },
      },
      baseNow,
    );
    expect(malformed.urgency).toBe("BREACHED_24H");
    expect(malformed.earlyWarning24h).toBe("INVALID");
    expect(malformed.notification72h).toBe("10h 00m 00s");
    expect(malformed.finalReport14d).toBe("INVALID");

    const malformedMiddle = computeLiveSla(
      {
        risk_tier: "P0_CRA_ART14_KEV",
        vex_state: "in_triage",
        sla: {
          early_warning_24h: new Date(baseNow + 3_600_000).toISOString(),
          notification_72h: "bad-72h",
          final_report_14d: new Date(baseNow + 86_400_000).toISOString(),
          urgency: "ON_TRACK",
          remaining_24h_seconds: null,
          remaining_72h_seconds: null,
          remaining_14d_seconds: null,
        },
      },
      baseNow,
    );
    expect(malformedMiddle.urgency).toBe("BREACHED_24H");
    expect(malformedMiddle.earlyWarning24h).toBe("01h 00m 00s");
    expect(malformedMiddle.notification72h).toBe("INVALID");
    expect(malformedMiddle.finalReport14d).toBe("1d 00h 00m");

    const breached = computeLiveSla(
      makeIncident("P0_CRA_ART14_KEV", "in_triage", -1, -2, -3),
      baseNow,
    );
    expect(breached).toEqual({
      urgency: "BREACHED_24H",
      earlyWarning24h: "BREACHED",
      notification72h: "BREACHED",
      finalReport14d: "BREACHED",
    });

    const urgent = computeLiveSla(
      makeIncident("P0_CRA_ART14_KEV", "exploitable", 3, 50, 12),
      baseNow,
    );
    expect(urgent.urgency).toBe("URGENT_LT_6H");
    expect(urgent.earlyWarning24h).toBe("03h 00m 00s");

    const onTrack = computeLiveSla(
      makeIncident("P0_CRA_ART14_KEV", "in_triage", 12, 60, 13),
      baseNow,
    );
    expect(onTrack.urgency).toBe("ON_TRACK");
  });

  it("enforces CycloneDX VEX justification invariants and labels all urgencies", () => {
    expect(validateVexTriageInput("not_affected", null)).toContain("requires");
    expect(validateVexTriageInput("not_affected", "code_not_reachable")).toBeNull();
    expect(validateVexTriageInput("resolved", "code_not_present")).toContain("cleared");
    expect(validateVexTriageInput("exploitable", null)).toBeNull();

    expect(formatUrgencyLabel("BREACHED_24H")).toBe("24h SLA Breached");
    expect(formatUrgencyLabel("URGENT_LT_6H")).toBe("Urgent (< 6h)");
    expect(formatUrgencyLabel("ON_TRACK")).toBe("On Track");
    expect(formatUrgencyLabel("CLOSED")).toBe("Mitigated / Closed");
    expect(formatUrgencyLabel("NOT_APPLICABLE")).toBe("Standard Tier");
  });

  it("sanitizes external URLs strictly to https://", () => {
    expect(sanitizeExternalHttpsUrl(null)).toBeNull();
    expect(sanitizeExternalHttpsUrl("javascript:alert(1)")).toBeNull();
    expect(sanitizeExternalHttpsUrl("http://example.com/issue")).toBeNull();
    expect(sanitizeExternalHttpsUrl("not a url")).toBeNull();
    expect(
      sanitizeExternalHttpsUrl("https://github.com/jaisato/cra-shield-agentguard/issues/1"),
    ).toBe("https://github.com/jaisato/cra-shield-agentguard/issues/1");
  });

  it("exposes all OWASP sandbox presets, metadata, and backend-aligned demo fixture", () => {
    expect(SANDBOX_PRESETS).toHaveLength(6);
    expect(getOwaspMetadata("ASI03").tone).toBe("danger");
    expect(getOwaspMetadata("LLM02").tone).toBe("warn");
    expect(getOwaspMetadata("LLM03").tone).toBe("danger");
    expect(getOwaspMetadata("LLM06").tone).toBe("warn");
    expect(getOwaspMetadata("LLM08").tone).toBe("danger");
    expect(getOwaspMetadata(null).code).toBe("BENIGN");

    const demo = buildDemoPostureSummary(Date.parse("2026-11-21T00:00:00Z"));
    expect(demo.active_release_count).toBe(2);
    expect(demo.open_art14_kev_count).toBe(1);
    expect(demo.incidents[0].intel_sources).toContain("ENISA_EUVD_KEV");
    expect(demo.incidents[1].risk_tier).toBe("P1_CRITICAL_NON_KEV");
  });
});
