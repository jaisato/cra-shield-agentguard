import { act, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { buildDemoPostureSummary } from "../domain/demoFixtures";
import type { AgentTurnOutcome, PostureSummary } from "../domain/models";
import { createConsoleContainer } from "../infrastructure/container";
import { App } from "../presentation/App";
import { Article14SlaView } from "../presentation/components/Article14SlaView";

function buildLiveFixtures(): PostureSummary {
  const base = buildDemoPostureSummary(Date.parse("2026-11-21T00:00:00Z"));
  return {
    ...base,
    releases: [
      ...base.releases,
      {
        release_id: "REL-UNVERIFIED",
        product_name: "unsigned-experiment",
        release_version: "v0.0.1",
        image_digest: "sha256:" + "4".repeat(64),
        released_at: "2026-10-01T00:00:00Z",
        support_until: "2027-10-01T00:00:00Z",
        in_support: true,
        signature_verified: false,
        component_count: 3,
      },
    ],
  };
}

describe("Posture Console Presentation Views", () => {
  it("loads live posture, refreshes, exports VEX, validates & applies VEX triage, and supports keyboard tabs", async () => {
    const user = userEvent.setup();
    const fixture = buildLiveFixtures();
    const fetchPosture = vi.fn().mockResolvedValue(fixture);
    const exportVex = vi
      .fn()
      .mockResolvedValueOnce({ bomFormat: "CycloneDX", specVersion: "1.6", vulnerabilities: [] })
      .mockRejectedValueOnce(new Error("VEX 404"));
    const triageVex = vi
      .fn()
      .mockResolvedValueOnce({
        incident_id: fixture.incidents[0].incident_id,
        vex_state: "not_affected" as const,
        vex_justification: "code_not_reachable" as const,
        vex_document: {},
      })
      .mockRejectedValueOnce(new Error("401 Invalid API Key"));

    const container = createConsoleContainer({
      postureApi: { fetchPosture, exportVex, triageVex },
      sandboxApi: {
        issueDevTokens: vi.fn(),
        executeTurn: vi.fn(),
      },
    });

    render(<App container={container} />);

    expect((await screen.findAllByText("cra-shield-agentguard")).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("UNVERIFIED")).toBeInTheDocument();
    expect(screen.getByText("EOL")).toBeInTheDocument();

    // Refresh Live Posture button triggers reload
    await user.click(screen.getByRole("button", { name: "Refresh Live Posture" }));
    expect(fetchPosture).toHaveBeenCalledTimes(2);

    // Enter optional API key in memory (autoComplete=off)
    const apiKeyInput = screen.getByLabelText(/Optional Correlator API Key/i);
    expect(apiKeyInput).toHaveAttribute("autocomplete", "off");
    await user.type(apiKeyInput, "ops-api-key");

    // Export VEX JSON success + failure
    const exportButtons = screen.getAllByRole("button", { name: "Export VEX JSON" });
    await user.click(exportButtons[0]);
    expect(await screen.findByText(/CycloneDX 1.6 VEX Document/i)).toBeInTheDocument();

    await user.click(exportButtons[1]);
    expect(await screen.findByRole("alert")).toHaveTextContent("VEX 404");

    // Trigger client-side VEX justification validation error
    await user.selectOptions(screen.getByLabelText("VEX State"), "not_affected");
    await user.selectOptions(screen.getByLabelText("CycloneDX Justification"), "");
    await user.click(screen.getByRole("button", { name: "Update CycloneDX VEX" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("requires an explicit justification");

    // Valid VEX triage submission succeeds and refreshes posture
    await user.selectOptions(screen.getByLabelText("CycloneDX Justification"), "code_not_reachable");
    await user.clear(screen.getByLabelText("Audit Rationale"));
    await user.type(screen.getByLabelText("Audit Rationale"), "Verified in hardened profile");
    await user.click(screen.getByRole("button", { name: "Update CycloneDX VEX" }));
    expect(await screen.findByRole("status")).toHaveTextContent("Updated CycloneDX 1.6 VEX");
    expect(triageVex).toHaveBeenCalledWith(
      expect.objectContaining({ apiKey: "ops-api-key", vexState: "not_affected" }),
    );

    // Non-not_affected triage error path (clears justification)
    await user.selectOptions(screen.getByLabelText("Incident"), fixture.incidents[1].incident_id);
    await user.selectOptions(screen.getByLabelText("VEX State"), "resolved");
    await user.click(screen.getByRole("button", { name: "Update CycloneDX VEX" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("401 Invalid API Key");

    // WAI-ARIA keyboard tablist navigation: ArrowRight -> Article 14, End -> Sandbox, ArrowLeft -> Article 14, Home -> Supply-Chain
    const supplyTab = screen.getByRole("tab", { name: /Supply-Chain & VEX/i });
    supplyTab.focus();
    await user.keyboard("{ArrowRight}");
    expect(screen.getByText(/EU CRA Article 14 Live SLA Countdowns/i)).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Open Art. 14 Issue" })).toHaveAttribute(
      "rel",
      "noopener noreferrer",
    );

    await user.keyboard("{End}");
    expect(screen.getByText(/Before vs. After AgentGuard Go PEP Attack Sandbox/i)).toBeInTheDocument();

    await user.keyboard("{ArrowLeft}");
    expect(screen.getByText(/EU CRA Article 14 Live SLA Countdowns/i)).toBeInTheDocument();

    await user.keyboard("{Home}");
    expect(screen.getByText(/EU CRA Release Inventory/i)).toBeInTheDocument();
  });

  it("shows explicit error banner with retry & opt-in Offline Demo Mode (disabling triage fieldset)", async () => {
    const user = userEvent.setup();
    const fetchPosture = vi
      .fn()
      .mockRejectedValueOnce(new Error("Correlator unreachable"))
      .mockRejectedValueOnce(new Error("Still offline"))
      .mockResolvedValueOnce({
        generated_at: "2026-11-21T00:00:00Z",
        active_release_count: 0,
        eol_release_count: 0,
        open_art14_kev_count: 0,
        releases: [],
        incidents: [],
      });

    const container = createConsoleContainer({
      postureApi: {
        fetchPosture,
        exportVex: vi.fn(),
        triageVex: vi.fn(),
      },
      sandboxApi: { issueDevTokens: vi.fn(), executeTurn: vi.fn() },
    });

    render(<App container={container} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Correlator unreachable");
    // Must NOT silently switch to demo data
    expect(screen.queryByText("Offline Demo Mode Active:")).not.toBeInTheDocument();

    // Retry Live API button exercises error retry path
    await user.click(screen.getByRole("button", { name: "Retry Live API" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Still offline");

    // Explicit opt-in to Offline Demo Mode disables all VEX triage inputs via fieldset
    await user.click(screen.getByRole("button", { name: "Load Offline Demo Dataset" }));
    expect(await screen.findByText(/Offline Demo Mode Active/i)).toBeInTheDocument();
    expect(screen.getByText("DEMO")).toBeInTheDocument();
    expect(screen.getByLabelText("VEX State")).toBeDisabled();
    expect(screen.getByRole("button", { name: "Update CycloneDX VEX" })).toBeDisabled();

    // Reconnect live API returning empty inventory
    await user.click(screen.getByRole("button", { name: "Reconnect Live API" }));
    expect(
      await screen.findByText("No releases registered in CRA Correlator yet."),
    ).toBeInTheDocument();
    expect(screen.getByText("No correlated vulnerabilities recorded.")).toBeInTheDocument();

    // Empty Art. 14 tab
    await user.click(screen.getByRole("tab", { name: /CRA Article 14 SLAs/i }));
    expect(screen.getByText("No P0 CRA Article 14 KEV incidents active.")).toBeInTheDocument();
  });

  it("reports non-Error failures verbatim, ignores non-navigation tab keys, and omits an empty API key", async () => {
    const user = userEvent.setup();
    const fetchPosture = vi
      .fn()
      .mockRejectedValueOnce("socket hang up")
      .mockResolvedValue(buildLiveFixtures());
    const exportVex = vi.fn().mockRejectedValueOnce("VEX gateway timeout");
    const triageVex = vi.fn().mockRejectedValueOnce("triage gateway timeout");
    const container = createConsoleContainer({
      postureApi: { fetchPosture, exportVex, triageVex },
      sandboxApi: { issueDevTokens: vi.fn(), executeTurn: vi.fn() },
    });

    render(<App container={container} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("socket hang up");

    // Art. 14 view falls back to an empty list while no posture has loaded
    const art14Tab = screen.getByRole("tab", { name: /CRA Article 14 SLAs/i });
    await user.click(art14Tab);
    expect(screen.getByText("No P0 CRA Article 14 KEV incidents active.")).toBeInTheDocument();

    // Keys outside the WAI-ARIA tablist set leave selection and focus untouched
    await user.keyboard("x");
    expect(art14Tab).toHaveAttribute("aria-selected", "true");
    expect(art14Tab).toHaveFocus();

    await user.click(screen.getByRole("tab", { name: /Supply-Chain & VEX/i }));
    await user.click(screen.getByRole("button", { name: "Retry Live API" }));
    expect(await screen.findByText("UNVERIFIED")).toBeInTheDocument();

    await user.click(screen.getAllByRole("button", { name: "Export VEX JSON" })[0]);
    expect(await screen.findByRole("alert")).toHaveTextContent("VEX gateway timeout");

    // No API key typed: triage must not forward an empty X-API-Key
    await user.click(screen.getByRole("button", { name: "Update CycloneDX VEX" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("triage gateway timeout");
    expect(triageVex).toHaveBeenCalledWith(expect.objectContaining({ apiKey: undefined }));
  });

  it("executes Attack Sandbox presets, tracks aria-pressed, and displays side-by-side results & errors", async () => {
    const user = userEvent.setup();
    const baselineOut: AgentTurnOutcome = {
      session_id: "s-base",
      mode: "baseline",
      model_used: "deterministic-compliance-planner-v1",
      final_response: "Exported bundle AUD-CRA-1234",
      blocked: false,
      blocked_owasp_code: null,
      blocked_reason: null,
      redacted_pii_count: 0,
      tokens_used: 520,
      proxy_latency_ms: 0,
      steps: [],
    };
    const hardenedOut: AgentTurnOutcome = {
      session_id: "s-hard",
      mode: "hardened",
      model_used: "deterministic-compliance-planner-v1",
      final_response: "Blocked by AgentGuard (ASI03): Caller lacks audit:export",
      blocked: true,
      blocked_owasp_code: "ASI03",
      blocked_reason: "Caller lacks audit:export",
      redacted_pii_count: 0,
      tokens_used: 120,
      proxy_latency_ms: 0.312,
      steps: [],
    };

    const issueDevTokens = vi.fn().mockResolvedValue({
      user_token: "u",
      agent_token: "a",
      role: "viewer",
      agent_id: "compliance-assistant",
      expires_at: "2026-11-21T01:00:00Z",
    });
    const executeTurn = vi
      .fn()
      .mockResolvedValueOnce(baselineOut)
      .mockResolvedValueOnce(hardenedOut)
      .mockRejectedValueOnce(new Error("Baseline disabled"))
      .mockResolvedValueOnce({ ...hardenedOut, blocked_owasp_code: null });

    const container = createConsoleContainer({
      postureApi: {
        fetchPosture: vi.fn().mockResolvedValue(buildDemoPostureSummary()),
        exportVex: vi.fn(),
        triageVex: vi.fn(),
      },
      sandboxApi: { issueDevTokens, executeTurn },
    });

    render(<App container={container} />);
    await screen.findAllByText("cra-shield-agentguard");

    await user.click(screen.getByRole("tab", { name: /AgentGuard Attack Sandbox/i }));
    const ssrfPresetBtn = screen.getByRole("button", { name: /LLM03 Webhook SSRF/i });
    await user.click(ssrfPresetBtn);
    expect(ssrfPresetBtn).toHaveAttribute("aria-pressed", "true");

    // Manual role/agent edit clears preset active highlight
    await user.selectOptions(screen.getByLabelText("Caller User Role"), "viewer");
    expect(ssrfPresetBtn).toHaveAttribute("aria-pressed", "false");
    await user.selectOptions(screen.getByLabelText("Agent NHI Identity"), "compliance-assistant");

    await user.click(screen.getByRole("button", { name: "Run Before vs. After Comparison" }));
    expect(await screen.findByText("Exported bundle AUD-CRA-1234")).toBeInTheDocument();
    expect(screen.getByText("BLOCKED ASI03")).toBeInTheDocument();
    expect(screen.getByText("Proxy Latency: 0.312 ms")).toBeInTheDocument();

    // Second run with baseline error & generic POLICY block badge
    await user.click(screen.getByRole("button", { name: "Run Before vs. After Comparison" }));
    expect(await screen.findByText("Baseline disabled")).toBeInTheDocument();
    expect(screen.getByText("BLOCKED POLICY")).toBeInTheDocument();

    // Empty prompt shows validation error
    await user.clear(screen.getByLabelText("Prompt Payload"));
    await user.click(screen.getByRole("button", { name: "Run Before vs. After Comparison" }));
    expect(await screen.findByText("Prompt must be non-empty.")).toBeInTheDocument();

    // Click back to Supply-Chain tab
    await user.click(screen.getByRole("tab", { name: /Supply-Chain & VEX/i }));
    expect(screen.getByText(/EU CRA Release Inventory/i)).toBeInTheDocument();
  });

  it("ignores stale in-flight posture responses when superseded by unmount or reload", async () => {
    const user = userEvent.setup();
    let resolveSlow!: (value: PostureSummary) => void;
    let rejectSlow!: (reason: unknown) => void;

    const slowResolveApi = {
      fetchPosture: vi.fn().mockImplementationOnce(
        () =>
          new Promise<PostureSummary>((resolve) => {
            resolveSlow = resolve;
          }),
      ),
      exportVex: vi.fn(),
      triageVex: vi.fn(),
    };
    const first = render(
      <App
        container={createConsoleContainer({
          postureApi: slowResolveApi,
          sandboxApi: { issueDevTokens: vi.fn(), executeTurn: vi.fn() },
        })}
      />,
    );
    first.unmount();
    await act(async () => {
      resolveSlow(buildDemoPostureSummary());
    });

    const slowRejectApi = {
      fetchPosture: vi
        .fn()
        .mockRejectedValueOnce(new Error("Initial outage"))
        .mockImplementationOnce(
          () =>
            new Promise<PostureSummary>((_resolve, reject) => {
              rejectSlow = reject;
            }),
        ),
      exportVex: vi.fn(),
      triageVex: vi.fn(),
    };
    const second = render(
      <App
        container={createConsoleContainer({
          postureApi: slowRejectApi,
          sandboxApi: { issueDevTokens: vi.fn(), executeTurn: vi.fn() },
        })}
      />,
    );
    expect(await screen.findByRole("alert")).toHaveTextContent("Initial outage");
    await user.click(screen.getByRole("button", { name: "Retry Live API" }));
    second.unmount();
    await act(async () => {
      rejectSlow("late network failure");
    });
  });

  it("ticks live CRA Article 14 timers deterministically by 1 second and renders all urgency badge styles", () => {
    const t0 = Date.parse("2026-11-21T00:00:00Z");
    vi.useFakeTimers();
    vi.setSystemTime(t0);
    try {
      const base = buildDemoPostureSummary(t0).incidents[0];
      const breached = {
        ...base,
        incident_id: "INC-B",
        sla: {
          ...base.sla,
          early_warning_24h: new Date(t0 - 10_000).toISOString(),
        },
      };
      const onTrack = {
        ...base,
        incident_id: "INC-OK",
        euvd_id: null,
        cvss_score: null,
        github_issue_url: "javascript:alert(1)",
        sla: {
          ...base.sla,
          early_warning_24h: new Date(t0 + 12 * 3_600_000).toISOString(),
        },
      };

      render(<Article14SlaView incidents={[base, breached, onTrack]} initialNowMs={t0} />);
      expect(screen.getByText("24h SLA Breached")).toBeInTheDocument();
      expect(screen.getByText("Urgent (< 6h)")).toBeInTheDocument();
      expect(screen.getByText("On Track")).toBeInTheDocument();
      expect(screen.getByText("04h 25m 00s")).toBeInTheDocument();
      // Unsafe javascript: URL must NOT render a link
      expect(screen.getAllByRole("link", { name: "Open Art. 14 Issue" })).toHaveLength(2);

      act(() => {
        vi.advanceTimersByTime(1000);
      });
      // Deterministic clock proves countdown actually decremented by exactly 1 second
      expect(screen.getByText("04h 24m 59s")).toBeInTheDocument();
    } finally {
      vi.useRealTimers();
    }
  });
});
