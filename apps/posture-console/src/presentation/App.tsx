import { useCallback, useEffect, useRef, useState } from "react";
import type { ConsoleUseCases } from "../application/useCases";
import type { DataSourceMode, PostureSummary } from "../domain/models";
import { Article14SlaView } from "./components/Article14SlaView";
import { AttackSandboxView } from "./components/AttackSandboxView";
import { SupplyChainView } from "./components/SupplyChainView";

type ActiveTab = "supply-chain" | "article-14" | "sandbox";

const TABS: readonly { readonly id: ActiveTab; readonly label: string }[] = [
  { id: "supply-chain", label: "Supply-Chain & VEX" },
  { id: "article-14", label: "CRA Article 14 SLAs" },
  { id: "sandbox", label: "AgentGuard Attack Sandbox" },
];

interface AppProps {
  readonly container: ConsoleUseCases;
}

export function App({ container }: AppProps) {
  const [activeTab, setActiveTab] = useState<ActiveTab>("supply-chain");
  const [posture, setPosture] = useState<PostureSummary | null>(null);
  const [sourceMode, setSourceMode] = useState<DataSourceMode>("live");
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [apiKey, setApiKey] = useState<string>("");

  const requestIdRef = useRef<number>(0);
  const abortRef = useRef<AbortController | null>(null);
  const tabRefs = useRef<Record<ActiveTab, HTMLButtonElement | null>>({
    "supply-chain": null,
    "article-14": null,
    sandbox: null,
  });

  const fetchLivePosture = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const reqId = ++requestIdRef.current;

    setLoading(true);
    setLoadError(null);
    try {
      const data = await container.loadPosture.execute(controller.signal);
      if (reqId !== requestIdRef.current) {
        return;
      }
      setPosture(data);
      setSourceMode("live");
    } catch (err: unknown) {
      if (reqId !== requestIdRef.current) {
        return;
      }
      setLoadError(err instanceof Error ? err.message : String(err));
    } finally {
      if (reqId === requestIdRef.current) {
        setLoading(false);
      }
    }
  }, [container]);

  useEffect(() => {
    void fetchLivePosture();
    return () => {
      requestIdRef.current += 1;
      abortRef.current?.abort();
    };
  }, [fetchLivePosture]);

  function handleLoadDemoDataset(): void {
    // Invalidate any in-flight live request so it cannot overwrite explicit Demo Mode
    requestIdRef.current += 1;
    abortRef.current?.abort();
    setLoading(false);
    setLoadError(null);
    setPosture(container.loadDemoPosture.execute());
    setSourceMode("demo");
  }

  function handleTabKeyDown(event: React.KeyboardEvent<HTMLButtonElement>, idx: number): void {
    let nextIdx: number | null = null;
    if (event.key === "ArrowRight") {
      nextIdx = (idx + 1) % TABS.length;
    } else if (event.key === "ArrowLeft") {
      nextIdx = (idx - 1 + TABS.length) % TABS.length;
    } else if (event.key === "Home") {
      nextIdx = 0;
    } else if (event.key === "End") {
      nextIdx = TABS.length - 1;
    }
    if (nextIdx !== null) {
      event.preventDefault();
      const target = TABS[nextIdx].id;
      setActiveTab(target);
      tabRefs.current[target]?.focus();
    }
  }

  return (
    <div className="console-shell">
      <header className="console-header">
        <div>
          <h1 className="brand-title">CRA-Shield &amp; AgentGuard</h1>
          <p className="brand-subtitle">
            EU Cyber Resilience Act (CRA/NIS2) Supply-Chain Surveillance &amp; Deterministic Go AI
            Firewall Console
          </p>
        </div>
        <div className="header-controls">
          <div className="field">
            <label htmlFor="correlator-api-key">Optional Correlator API Key (memory only)</label>
            <input
              id="correlator-api-key"
              type="password"
              autoComplete="off"
              spellCheck={false}
              placeholder="X-API-Key for VEX triage"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
            />
          </div>
          <button
            type="button"
            className="btn"
            disabled={loading}
            onClick={() => void fetchLivePosture()}
          >
            {loading ? "Syncing..." : "Refresh Live Posture"}
          </button>
        </div>
      </header>

      {loadError && (
        <div role="alert" className="banner banner-error">
          <div>
            <strong>Live Correlator API unavailable:</strong> {loadError}
          </div>
          <div className="banner-actions">
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => void fetchLivePosture()}
            >
              Retry Live API
            </button>
            <button type="button" className="btn" onClick={handleLoadDemoDataset}>
              Load Offline Demo Dataset
            </button>
          </div>
        </div>
      )}

      {sourceMode === "demo" && (
        <div role="status" className="banner banner-demo">
          <span>
            <strong>Offline Demo Mode Active:</strong> Displaying synthetic CRA posture dataset
            (VEX mutations disabled).
          </span>
          <button type="button" className="btn" onClick={() => void fetchLivePosture()}>
            Reconnect Live API
          </button>
        </div>
      )}

      <section aria-label="Security Posture KPIs" className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Active Supported Releases</div>
          <div className="kpi-value">{posture ? posture.active_release_count : "--"}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">End-of-Life Releases</div>
          <div className="kpi-value">{posture ? posture.eol_release_count : "--"}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Open CRA Art. 14 KEVs</div>
          <div className="kpi-value">{posture ? posture.open_art14_kev_count : "--"}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Data Source</div>
          <div className="kpi-value">{sourceMode === "live" ? "LIVE" : "DEMO"}</div>
        </div>
      </section>

      <nav aria-label="Posture Console Navigation">
        <div className="tablist" role="tablist" aria-label="Posture Console Views">
          {TABS.map((tab, idx) => (
            <button
              key={tab.id}
              ref={(el) => {
                tabRefs.current[tab.id] = el;
              }}
              type="button"
              role="tab"
              id={`tab-${tab.id}`}
              aria-selected={activeTab === tab.id}
              aria-controls={`panel-${tab.id}`}
              tabIndex={activeTab === tab.id ? 0 : -1}
              className="tab-btn"
              onClick={() => setActiveTab(tab.id)}
              onKeyDown={(e) => handleTabKeyDown(e, idx)}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </nav>

      <main>
        {activeTab === "supply-chain" && (
          <div id="panel-supply-chain" role="tabpanel" aria-labelledby="tab-supply-chain">
            <SupplyChainView
              key={sourceMode}
              releases={posture?.releases ?? []}
              incidents={posture?.incidents ?? []}
              readOnlyDemo={sourceMode === "demo"}
              onExportVex={(id) => container.exportVex.execute(id)}
              onTriageVex={async (params) => {
                await container.triageVex.execute({
                  ...params,
                  apiKey: apiKey || undefined,
                });
                await fetchLivePosture();
              }}
            />
          </div>
        )}

        {activeTab === "article-14" && (
          <div id="panel-article-14" role="tabpanel" aria-labelledby="tab-article-14">
            <Article14SlaView incidents={posture?.incidents ?? []} />
          </div>
        )}

        {activeTab === "sandbox" && (
          <div id="panel-sandbox" role="tabpanel" aria-labelledby="tab-sandbox">
            <AttackSandboxView
              onRunComparison={(params) => container.runSandboxComparison.execute(params)}
            />
          </div>
        )}
      </main>
    </div>
  );
}
