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

function readImports(dirName: string): Array<{ file: string; content: string }> {
  const dirPath = path.join(SRC_ROOT, dirName);
  return fs
    .readdirSync(dirPath)
    .filter((f) => f.endsWith(".ts") || f.endsWith(".tsx"))
    .map((file) => ({
      file,
      content: fs.readFileSync(path.join(dirPath, file), "utf-8"),
    }));
}

describe("Hexagonal Architecture Boundaries (TypeScript Frontend)", () => {
  it("keeps src/domain strictly pure (zero React, DOM, fetch, application, or infrastructure imports)", () => {
    for (const { file, content } of readImports("domain")) {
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

  it("keeps src/application free of React, DOM, and infrastructure/presentation imports", () => {
    for (const { file, content } of readImports("application")) {
      expect(content, `${file} imports react`).not.toMatch(/from\s+["']react/);
      expect(content, `${file} imports infrastructure`).not.toMatch(
        /from\s+["']\.\.\/infrastructure/,
      );
      expect(content, `${file} imports presentation`).not.toMatch(/from\s+["']\.\.\/presentation/);
    }
  });
});

describe("Domain SLA, VEX Invariants, URL Sanitizer, and Sandbox Catalog", () => {
  it("formats remaining seconds across null, zero, hours, and multi-day ranges", () => {
    expect(formatRemainingSeconds(null)).toBe("N/A");
    expect(formatRemainingSeconds(0)).toBe("00h 00m 00s");
    expect(formatRemainingSeconds(-5)).toBe("00h 00m 00s");
    expect(formatRemainingSeconds(3661)).toBe("01h 01m 01s");
    expect(formatRemainingSeconds(2 * 86_400 + 3 * 3_600 + 120)).toBe("2d 03h 02m");
  });

  it("computes live CRA Art. 14 urgency across all states", () => {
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

    expect(computeLiveSla(makeIncident("P1_HIGH_NO_KEV", "in_triage", 10, 40, 10), baseNow)).toEqual(
      {
        urgency: "NOT_APPLICABLE",
        earlyWarning24h: "N/A",
        notification72h: "N/A",
        finalReport14d: "N/A",
      },
    );
    expect(
      computeLiveSla(makeIncident("P0_CRA_ART14_KEV", "not_affected", 10, 40, 10), baseNow).urgency,
    ).toBe("CLOSED");
    expect(
      computeLiveSla(makeIncident("P0_CRA_ART14_KEV", "resolved", 10, 40, 10), baseNow).urgency,
    ).toBe("CLOSED");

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
    expect(sanitizeExternalHttpsUrl("https://github.com/jaisato/cra-shield-agentguard/issues/1")).toBe(
      "https://github.com/jaisato/cra-shield-agentguard/issues/1",
    );
  });

  it("exposes all OWASP sandbox presets, metadata, and demo fixture", () => {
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
    expect(demo.incidents).toHaveLength(2);
  });
});
