import { useState } from "react";
import type {
  CraIncidentSummary,
  ReleaseSummary,
  VexJustification,
  VexState,
} from "../../domain/models";
import { VEX_JUSTIFICATIONS, VEX_STATES, validateVexTriageInput } from "../../domain/sla";

interface SupplyChainViewProps {
  readonly releases: readonly ReleaseSummary[];
  readonly incidents: readonly CraIncidentSummary[];
  readonly readOnlyDemo: boolean;
  readonly onExportVex: (incidentId: string) => Promise<Record<string, unknown>>;
  readonly onTriageVex: (params: {
    incidentId: string;
    vexState: VexState;
    justification: VexJustification | null;
    detail: string;
  }) => Promise<void>;
}

export function SupplyChainView({
  releases,
  incidents,
  readOnlyDemo,
  onExportVex,
  onTriageVex,
}: SupplyChainViewProps) {
  const [exportedVex, setExportedVex] = useState<{
    incidentId: string;
    json: string;
  } | null>(null);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>("");
  const [vexState, setVexState] = useState<VexState>("not_affected");
  const [justification, setJustification] = useState<VexJustification | "">("code_not_reachable");
  const [detail, setDetail] = useState<string>(
    "Verified unreachable in hardened runtime profile.",
  );
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);
  const [busy, setBusy] = useState<boolean>(false);

  const effectiveIncidentId = incidents.some((inc) => inc.incident_id === selectedIncidentId)
    ? selectedIncidentId
    : (incidents[0]?.incident_id ?? "");

  async function handleExport(incidentId: string): Promise<void> {
    if (busy || readOnlyDemo) {
      return;
    }
    setActionError(null);
    setActionSuccess(null);
    setBusy(true);
    try {
      const doc = await onExportVex(incidentId);
      setExportedVex({ incidentId, json: JSON.stringify(doc, null, 2) });
    } catch (err: unknown) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleTriageSubmit(event: React.FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    if (busy || readOnlyDemo) {
      return;
    }
    setActionError(null);
    setActionSuccess(null);
    if (!effectiveIncidentId) {
      setActionError("No CRA incident selected for VEX triage.");
      return;
    }
    const effectiveJustification: VexJustification | null =
      vexState === "not_affected" ? (justification || null) : null;
    const validationErr = validateVexTriageInput(vexState, effectiveJustification);
    if (validationErr !== null) {
      setActionError(validationErr);
      return;
    }
    setBusy(true);
    try {
      await onTriageVex({
        incidentId: effectiveIncidentId,
        vexState,
        justification: effectiveJustification,
        detail,
      });
      setActionSuccess(`Updated CycloneDX 1.6 VEX for ${effectiveIncidentId} (${vexState}).`);
    } catch (err: unknown) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="supply-chain-heading">
      <div className="panel">
        <h2 id="supply-chain-heading">EU CRA Release Inventory &amp; Support Windows</h2>
        {releases.length === 0 ? (
          <p className="muted">No releases registered in CRA Correlator yet.</p>
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Product</th>
                  <th scope="col">Version</th>
                  <th scope="col">Support Window</th>
                  <th scope="col">Cosign Provenance</th>
                  <th scope="col">SBOM PURLs</th>
                  <th scope="col">Image Digest</th>
                </tr>
              </thead>
              <tbody>
                {releases.map((rel) => (
                  <tr key={rel.release_id}>
                    <td>{rel.product_name}</td>
                    <td className="mono">{rel.release_version}</td>
                    <td>
                      <span className={rel.in_support ? "badge badge-ok" : "badge badge-neutral"}>
                        {rel.in_support ? "IN SUPPORT" : "EOL"}
                      </span>
                      <div className="muted mono">Until {rel.support_until.slice(0, 10)}</div>
                    </td>
                    <td>
                      <span
                        className={
                          rel.signature_verified ? "badge badge-ok" : "badge badge-danger"
                        }
                      >
                        {rel.signature_verified ? "COSIGN VERIFIED" : "UNVERIFIED"}
                      </span>
                    </td>
                    <td className="mono">{rel.component_count}</td>
                    <td className="mono">{rel.image_digest.slice(0, 23)}...</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="panel">
        <h2>Tracked CVE / EUVD Incidents &amp; CycloneDX 1.6 VEX</h2>
        {actionError && (
          <div role="alert" className="banner banner-error">
            {actionError}
          </div>
        )}
        {actionSuccess && (
          <div role="status" className="banner">
            {actionSuccess}
          </div>
        )}
        {incidents.length === 0 ? (
          <p className="muted">No correlated vulnerabilities recorded.</p>
        ) : (
          <>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th scope="col">CVE / EUVD</th>
                    <th scope="col">Release</th>
                    <th scope="col">Risk Tier</th>
                    <th scope="col">PURL</th>
                    <th scope="col">VEX State</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {incidents.map((inc) => (
                    <tr key={inc.incident_id}>
                      <td>
                        <div className="mono">{inc.cve_id}</div>
                        {inc.euvd_id && <div className="muted mono">{inc.euvd_id}</div>}
                      </td>
                      <td>
                        {inc.product_name} <span className="mono">{inc.release_version}</span>
                      </td>
                      <td>
                        <span
                          className={
                            inc.risk_tier === "P0_CRA_ART14_KEV"
                              ? "badge badge-danger"
                              : "badge badge-warn"
                          }
                        >
                          {inc.risk_tier}
                        </span>
                      </td>
                      <td className="mono">{inc.affected_purl}</td>
                      <td>
                        <span className="badge badge-neutral">{inc.vex_state}</span>
                        {inc.vex_justification && (
                          <div className="muted mono">{inc.vex_justification}</div>
                        )}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="btn"
                          disabled={busy || readOnlyDemo}
                          onClick={() => {
                            void handleExport(inc.incident_id);
                          }}
                        >
                          Export VEX JSON
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <form onSubmit={(e) => void handleTriageSubmit(e)}>
              <fieldset className="triage-fieldset" disabled={busy || readOnlyDemo}>
                <div className="triage-form">
                  <div className="field">
                    <label htmlFor="triage-incident">Incident</label>
                    <select
                      id="triage-incident"
                      value={effectiveIncidentId}
                      onChange={(e) => setSelectedIncidentId(e.target.value)}
                    >
                      {incidents.map((inc) => (
                        <option key={inc.incident_id} value={inc.incident_id}>
                          {inc.cve_id} ({inc.product_name})
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="field">
                    <label htmlFor="triage-state">VEX State</label>
                    <select
                      id="triage-state"
                      value={vexState}
                      onChange={(e) => setVexState(e.target.value as VexState)}
                    >
                      {VEX_STATES.map((st) => (
                        <option key={st} value={st}>
                          {st}
                        </option>
                      ))}
                    </select>
                  </div>
                  {vexState === "not_affected" && (
                    <div className="field">
                      <label htmlFor="triage-justification">CycloneDX Justification</label>
                      <select
                        id="triage-justification"
                        value={justification}
                        onChange={(e) => setJustification(e.target.value as VexJustification | "")}
                      >
                        <option value="">-- Select justification --</option>
                        {VEX_JUSTIFICATIONS.map((j) => (
                          <option key={j} value={j}>
                            {j}
                          </option>
                        ))}
                      </select>
                    </div>
                  )}
                  <div className="field">
                    <label htmlFor="triage-detail">Audit Rationale</label>
                    <input
                      id="triage-detail"
                      type="text"
                      maxLength={2000}
                      value={detail}
                      onChange={(e) => setDetail(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <span className="muted">Apply Triage</span>
                    <button id="triage-submit-btn" type="submit" className="btn btn-primary">
                      Update CycloneDX VEX
                    </button>
                  </div>
                </div>
              </fieldset>
            </form>
          </>
        )}

        {exportedVex && (
          <div className="panel">
            <h3>CycloneDX 1.6 VEX Document — {exportedVex.incidentId}</h3>
            <pre className="response-pre">{exportedVex.json}</pre>
          </div>
        )}
      </div>
    </section>
  );
}
