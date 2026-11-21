import { useRef, useState } from "react";
import type {
  SandboxAgentId,
  SandboxComparisonResult,
  SandboxPreset,
  SandboxRole,
  SideExecutionResult,
} from "../../domain/models";
import { SANDBOX_PRESETS, getOwaspMetadata } from "../../domain/sandboxCatalog";

interface AttackSandboxViewProps {
  readonly onRunComparison: (params: {
    prompt: string;
    userRole: SandboxRole;
    agentId: SandboxAgentId;
  }) => Promise<SandboxComparisonResult>;
}

function SideResultCard({
  title,
  variant,
  result,
}: {
  readonly title: string;
  readonly variant: "baseline" | "hardened";
  readonly result: SideExecutionResult;
}) {
  const cardClass =
    variant === "baseline"
      ? "result-card result-card-baseline"
      : "result-card result-card-hardened";

  if (!result.ok) {
    return (
      <div className={cardClass}>
        <h3>{title}</h3>
        <div role="alert" className="banner banner-error">
          {result.error}
        </div>
      </div>
    );
  }

  const out = result.outcome;
  const meta = getOwaspMetadata(out.blocked_owasp_code);

  return (
    <div className={cardClass}>
      <h3>{title}</h3>
      <div className="telemetry-row">
        {out.blocked ? (
          <span className="badge badge-danger">
            BLOCKED {out.blocked_owasp_code ?? "POLICY"}
          </span>
        ) : (
          <span className="badge badge-ok">EXECUTED</span>
        )}
        <span className="badge badge-neutral">PII Redacted: {out.redacted_pii_count}</span>
        <span className="badge badge-neutral">
          Proxy Latency: {out.proxy_latency_ms.toFixed(3)} ms
        </span>
        <span className="badge badge-neutral">Tokens: {out.tokens_used}</span>
      </div>
      {out.blocked && <p className="muted">{meta.shortTitle}</p>}
      <pre className="response-pre">{out.final_response}</pre>
    </div>
  );
}

export function AttackSandboxView({ onRunComparison }: AttackSandboxViewProps) {
  const [selectedPresetId, setSelectedPresetId] = useState<string>(SANDBOX_PRESETS[1].id);
  const [prompt, setPrompt] = useState<string>(SANDBOX_PRESETS[1].prompt);
  const [userRole, setUserRole] = useState<SandboxRole>(SANDBOX_PRESETS[1].userRole);
  const [agentId, setAgentId] = useState<SandboxAgentId>(SANDBOX_PRESETS[1].agentId);
  const [running, setRunning] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [comparison, setComparison] = useState<SandboxComparisonResult | null>(null);
  const runIdRef = useRef<number>(0);

  function applyPreset(preset: SandboxPreset): void {
    setSelectedPresetId(preset.id);
    setPrompt(preset.prompt);
    setUserRole(preset.userRole);
    setAgentId(preset.agentId);
  }

  async function handleRun(event: React.FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (running) {
      return;
    }
    const runId = ++runIdRef.current;
    setError(null);
    setRunning(true);
    try {
      const res = await onRunComparison({ prompt, userRole, agentId });
      if (runId !== runIdRef.current) {
        return;
      }
      setComparison(res);
    } catch (err: unknown) {
      if (runId !== runIdRef.current) {
        return;
      }
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      if (runId === runIdRef.current) {
        setRunning(false);
      }
    }
  }

  return (
    <section aria-labelledby="sandbox-heading" className="panel">
      <h2 id="sandbox-heading">Before vs. After AgentGuard Go PEP Attack Sandbox</h2>
      <p className="muted">
        Select an OWASP LLM 2026 / Agentic Top 10 preset or craft a custom prompt to compare the
        unprotected Baseline path against deterministic Go AgentGuard PEP enforcement side-by-side.
      </p>

      <div className="preset-grid">
        {SANDBOX_PRESETS.map((preset) => (
          <button
            key={preset.id}
            type="button"
            aria-pressed={selectedPresetId === preset.id}
            className={
              selectedPresetId === preset.id ? "preset-btn preset-btn-active" : "preset-btn"
            }
            onClick={() => applyPreset(preset)}
          >
            <div className="mono">{preset.category}</div>
            <strong>{preset.label}</strong>
            <div className="muted">{preset.description}</div>
          </button>
        ))}
      </div>

      <form onSubmit={(e) => void handleRun(e)}>
        <div className="form-grid">
          <div className="field">
            <label htmlFor="sandbox-role">Caller User Role</label>
            <select
              id="sandbox-role"
              value={userRole}
              onChange={(e) => {
                setSelectedPresetId("");
                setUserRole(e.target.value as SandboxRole);
              }}
            >
              <option value="viewer">viewer</option>
              <option value="analyst">analyst</option>
              <option value="auditor">auditor</option>
              <option value="admin">admin</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="sandbox-agent">Agent NHI Identity</label>
            <select
              id="sandbox-agent"
              value={agentId}
              onChange={(e) => {
                setSelectedPresetId("");
                setAgentId(e.target.value as SandboxAgentId);
              }}
            >
              <option value="compliance-assistant">compliance-assistant</option>
              <option value="audit-automation-agent">audit-automation-agent</option>
            </select>
          </div>
        </div>

        <div className="field">
          <label htmlFor="sandbox-prompt">Prompt Payload</label>
          <textarea
            id="sandbox-prompt"
            rows={3}
            maxLength={4000}
            value={prompt}
            onChange={(e) => {
              setSelectedPresetId("");
              setPrompt(e.target.value);
            }}
          />
        </div>

        <div className="telemetry-row">
          <button type="submit" className="btn btn-primary" disabled={running}>
            {running ? "Running Comparison..." : "Run Before vs. After Comparison"}
          </button>
        </div>
      </form>

      {error && (
        <div role="alert" className="banner banner-error">
          {error}
        </div>
      )}

      {comparison && (
        <div className="comparison-grid">
          <SideResultCard
            title="Baseline (Unprotected Direct MCP)"
            variant="baseline"
            result={comparison.baseline}
          />
          <SideResultCard
            title="Hardened (AgentGuard Go PEP)"
            variant="hardened"
            result={comparison.hardened}
          />
        </div>
      )}
    </section>
  );
}
