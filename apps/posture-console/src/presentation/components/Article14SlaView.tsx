import { useEffect, useState } from "react";
import type { CraIncidentSummary, SlaUrgency } from "../../domain/models";
import {
  computeLiveSla,
  formatUrgencyLabel,
  sanitizeExternalHttpsUrl,
} from "../../domain/sla";

interface Article14SlaViewProps {
  readonly incidents: readonly CraIncidentSummary[];
  readonly initialNowMs?: number;
}

function urgencyBadgeClass(urgency: SlaUrgency): string {
  switch (urgency) {
    case "BREACHED_24H":
      return "badge badge-danger";
    case "URGENT_LT_6H":
      return "badge badge-warn";
    case "ON_TRACK":
    case "CLOSED":
      return "badge badge-ok";
    case "NOT_APPLICABLE":
      return "badge badge-neutral";
  }
}

export function Article14SlaView({ incidents, initialNowMs }: Article14SlaViewProps) {
  const [nowMs, setNowMs] = useState<number>(() => initialNowMs ?? Date.now());

  useEffect(() => {
    const timer = setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => clearInterval(timer);
  }, []);

  const art14Incidents = incidents.filter((inc) => inc.risk_tier === "P0_CRA_ART14_KEV");

  return (
    <section aria-labelledby="art14-heading" className="panel">
      <h2 id="art14-heading">EU CRA Article 14 Live SLA Countdowns (24h / 72h / 14d)</h2>
      <p className="muted">
        Actively exploited vulnerabilities correlated across ENISA EUVD, CISA KEV, and OSV trigger
        mandatory statutory early warning (24h), notification (72h), and final report (14d) clocks.
      </p>

      {art14Incidents.length === 0 ? (
        <p className="muted">No P0 CRA Article 14 KEV incidents active.</p>
      ) : (
        <div className="sla-grid">
          {art14Incidents.map((inc) => {
            const live = computeLiveSla(inc, nowMs);
            const safeIssueUrl = sanitizeExternalHttpsUrl(inc.github_issue_url);
            return (
              <article key={inc.incident_id} className="sla-card">
                <div className="telemetry-row">
                  <span className={urgencyBadgeClass(live.urgency)}>
                    {formatUrgencyLabel(live.urgency)}
                  </span>
                  <span className="badge badge-neutral">{inc.cve_id}</span>
                  {inc.euvd_id && <span className="badge badge-neutral">{inc.euvd_id}</span>}
                  {inc.cvss_score !== null && (
                    <span className="badge badge-danger">CVSS {inc.cvss_score.toFixed(1)}</span>
                  )}
                </div>

                <h3>
                  {inc.product_name} <span className="mono">{inc.release_version}</span>
                </h3>
                <p className="muted">{inc.summary}</p>
                <div className="mono muted">Affected PURL: {inc.affected_purl}</div>

                <div className="sla-timers">
                  <div className="timer-box">
                    <div className="timer-label">24h Early Warning</div>
                    <div className="timer-value">{live.earlyWarning24h}</div>
                  </div>
                  <div className="timer-box">
                    <div className="timer-label">72h Notification</div>
                    <div className="timer-value">{live.notification72h}</div>
                  </div>
                  <div className="timer-box">
                    <div className="timer-label">14d Final Report</div>
                    <div className="timer-value">{live.finalReport14d}</div>
                  </div>
                </div>

                <div className="telemetry-row">
                  {inc.intel_sources.map((src) => (
                    <span key={src} className="badge badge-neutral">
                      {src}
                    </span>
                  ))}
                  {safeIssueUrl && (
                    <a href={safeIssueUrl} target="_blank" rel="noopener noreferrer">
                      Open Art. 14 Issue
                    </a>
                  )}
                </div>
              </article>
            );
          })}
        </div>
      )}
    </section>
  );
}
