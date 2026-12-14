import { useState } from "react";
import { Link } from "react-router-dom";
import { useApp } from "../store/AppContext";
import { downloadText } from "../store/engine";
import { PageHeader, Stat, fmtDateTime } from "../components/ui";

export default function Incidents() {
  const { db, incidentAction, flash } = useApp();
  const [filter, setFilter] = useState("ALL");
  const incidents = db.incidents || [];

  const filtered = incidents.filter((i) => filter === "ALL" || i.status === filter);
  const openCount = incidents.filter((i) => i.status === "OPEN").length;
  const mitCount = incidents.filter((i) => i.status === "MITIGATING").length;
  const resCount = incidents.filter((i) => i.status === "RESOLVED").length;

  const runAction = async (inc, action, label) => {
    try {
      await incidentAction(inc.id, action);
      flash(`${inc.code}: ${label}`);
    } catch (err) {
      flash(err.message, "error");
    }
  };

  const exportPostMortem = (inc) => {
    const md = [
      `# Security Incident Report: ${inc.code}`,
      `- **Title**: ${inc.title}`,
      `- **Zone**: ${inc.websiteName}`,
      `- **Severity**: ${inc.severity}`,
      `- **Status**: ${inc.status}`,
      `- **Primary Attack Vector**: ${inc.attackVector}`,
      `- **Peak AI Threat Score**: ${inc.peakScore}%`,
      `- **Events / Mitigated**: ${inc.eventCount} total / ${inc.blockedCount} auto-blocked`,
      `- **Top Attacker IP / Region**: ${inc.topIp} (${inc.topCountry})`,
      `- **Started**: ${inc.startedAt}`,
      `- **Last Activity**: ${inc.lastSeenAt}`,
      `- **Resolved**: ${inc.resolvedAt || "Ongoing"}`,
      `- **Mitigation Summary**: ${inc.mitigationSummary}`,
    ].join("\n");
    downloadText(`${inc.code}-postmortem.md`, md, "text/markdown");
  };

  return (
    <>
      <PageHeader kicker="AUTONOMOUS SOC PLAYBOOKS" title="Incident Response Center">
        Sustained DDoS surges are automatically clustered into actionable security incidents with 1-click mitigation playbooks and post-mortem exports.
      </PageHeader>

      <div className="stats-grid">
        <Stat label="TOTAL INCIDENTS" value={incidents.length} />
        <Stat label="OPEN" value={openCount} danger={openCount > 0} meta="Needs triage" />
        <Stat label="MITIGATING" value={mitCount} meta="Active edge defense" />
        <Stat label="RESOLVED" value={resCount} meta="Closed incidents" />
      </div>

      <div className="filter-tabs" style={{ marginBottom: 16 }}>
        {["ALL", "OPEN", "MITIGATING", "RESOLVED"].map((s) => (
          <button key={s} type="button" className={`cf-tab ${filter === s ? "active" : ""}`} onClick={() => setFilter(s)}>{s}</button>
        ))}
      </div>

      <div className="panel">
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Code</th><th>Incident &amp; Zone</th><th>Severity</th><th>Status</th><th>Events / Blocked</th><th>Top Source</th><th>Last Seen</th><th>Playbooks</th></tr>
            </thead>
            <tbody>
              {filtered.length ? filtered.map((inc) => (
                <tr key={inc.id}>
                  <td><strong>{inc.code}</strong></td>
                  <td>
                    <div><strong>{inc.title}</strong></div>
                    <small style={{ color: "var(--muted)" }}>{inc.attackVector} · {inc.mitigationSummary}</small>
                  </td>
                  <td><span className={`status-badge ${inc.severity === "CRITICAL" || inc.severity === "HIGH" ? "danger" : "active"}`}>{inc.severity}</span></td>
                  <td><span className={`status-badge ${inc.status === "RESOLVED" ? "normal" : inc.status === "OPEN" ? "danger" : "active"}`}>{inc.status}</span></td>
                  <td>{inc.eventCount} / <strong style={{ color: "#2ee59d" }}>{inc.blockedCount}</strong></td>
                  <td><code>{inc.topIp || "—"}</code><br /><small style={{ color: "var(--muted)" }}>{inc.topCountry}</small></td>
                  <td style={{ fontSize: 11 }}>{fmtDateTime(inc.lastSeenAt)}</td>
                  <td>
                    <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                      {inc.status !== "RESOLVED" && (
                        <>
                          <button type="button" className="danger-button sm-btn" onClick={() => runAction(inc, "escalate_under_attack", "Under Attack Mode enabled")}>⚡ Under Attack</button>
                          <button type="button" className="secondary-button sm-btn" onClick={() => runAction(inc, "resolve", "Marked resolved")}>✓ Resolve</button>
                        </>
                      )}
                      {inc.status === "RESOLVED" && (
                        <button type="button" className="secondary-button sm-btn" onClick={() => runAction(inc, "reopen", "Reopened")}>↺ Reopen</button>
                      )}
                      <button type="button" className="secondary-button sm-btn" onClick={() => exportPostMortem(inc)}>⬇ Report</button>
                      <Link className="secondary-button sm-btn" to={`/websites/${inc.websiteId}`}>Zone</Link>
                    </div>
                  </td>
                </tr>
              )) : (
                <tr><td colSpan={8} className="empty-state">No incidents recorded yet. Sustained attack surges automatically open an incident here.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}
