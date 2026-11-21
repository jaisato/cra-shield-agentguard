import { useCallback, useEffect, useState } from "react";
import { buildDemoPostureSummary } from "../domain/demoFixtures";
import type { DataSourceMode, PostureSummary } from "../domain/models";
import type { ConsoleContainer } from "../infrastructure/container";
import { Article14SlaView } from "./components/Article14SlaView";
import { AttackSandboxView } from "./components/AttackSandboxView";
import { SupplyChainView } from "./components/SupplyChainView";

type ActiveTab = "supply-chain" | "article-14" | "sandbox";

interface AppProps {
  readonly container: ConsoleContainer;
}

export function App({ container }: AppProps) {
  const [activeTab, setActiveTab] = useState<ActiveTab>("supply-chain");
  const [posture, setPosture] = useState<PostureSummary | null>(null);
  const [sourceMode, setSourceMode] = useState<DataSourceMode>("live");
  const [loading, setLoading] = useState<boolean>(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [apiKey, setApiKey] = useState<string>("");

  const fetchLivePosture = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const data = await container.loadPosture.execute();
      setPosture(data);
      setSourceMode("live");
    } catch (err: unknown) {
      setLoadError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [container]);

  useEffect(() => {
    void fetchLivePosture();
  }, [fetchLivePosture]);

  function handleLoadDemoDataset(): void {
    setLoadError(null);
    setPosture(buildDemoPostureSummary());
    setSourceMode("demo");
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
            <button type="button" className="btn btn-primary" onClick={() => void fetchLivePosture()}>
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

      <nav className="tablist" role="tablist" aria-label="Posture Console Views">
        <button
          type="button"
          role="tab"
          id="tab-supply-chain"
          aria-selected={activeTab === "supply-chain"}
          aria-controls="panel-supply-chain"
          className="tab-btn"
          onClick={() => setActiveTab("supply-chain")}
        >
          Supply-Chain &amp; VEX
        </button>
        <button
          type="button"
          role="tab"
          id="tab-article-14"
          aria-selected={activeTab === "article-14"}
          aria-controls="panel-article-14"
          className="tab-btn"
          onClick={() => setActiveTab("article-14")}
        >
          CRA Article 14 SLAs
        </button>
        <button
          type="button"
          role="tab"
          id="tab-sandbox"
          aria-selected={activeTab === "sandbox"}
          aria-controls="panel-sandbox"
          className="tab-btn"
          onClick={() => setActiveTab("sandbox")}
        >
          AgentGuard Attack Sandbox
        </button>
      </nav>

      <main>
        {activeTab === "supply-chain" && (
          <div id="panel-supply-chain" role="tabpanel" aria-labelledby="tab-supply-chain">
            <SupplyChainView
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
