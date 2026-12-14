import { useApp } from "../store/AppContext";
import { countBy, isThreatLog, scopedBlocked, scopedLogs } from "../store/engine";
import { PageHeader, Stat, fmtDateTime, pct } from "../components/ui";
import { exportCsv } from "./TrafficLogs";

export default function Reports({ global = false }) {
  const { db, user } = useApp();
  const logs = global ? db.logs : scopedLogs(db, user);
  const total = logs.length;
  const malicious = logs.filter(isThreatLog).length;
  const blocked = (global ? db.blocked : scopedBlocked(db, user)).filter((b) => b.active).length;
  const top = countBy(logs.filter(isThreatLog), (l) => l.attackType).slice(0, 5);
  const mp = pct(malicious, total);

  return (
    <>
      <PageHeader kicker={global ? "GLOBAL REPORTING" : "SECURITY AUDIT & REPORTING"} title={global ? "Platform Reports" : "Executive Security Report"}
        right={<div className="no-print" style={{ display: "flex", gap: 10 }}>
          <button type="button" className="secondary-button" onClick={() => exportCsv(db, logs)}>⬇ Export CSV</button>
          <button type="button" className="primary-button" onClick={() => window.print()}>🖨 Print / Save PDF</button></div>}>
        Generated {fmtDateTime(new Date().toISOString()).slice(0, 16)} · {global ? "Platform-wide" : "Scoped to your protected zones"}.
      </PageHeader>
      <div className="stats-grid">
        <Stat label="TOTAL TRAFFIC" value={total} />
        <Stat label="NORMAL FLOWS" value={total - malicious} />
        <Stat label="DDoS / MALICIOUS" value={malicious} danger />
        <Stat label="ACTIVE BLOCKED IPS" value={blocked} />
      </div>
      <div className="dashboard-grid">
        <div className="panel report-summary">
          <div className="page-kicker">POSTURE ASSESSMENT</div>
          <h2>Detection Summary</h2>
          <p>Malicious / DDoS traffic represents <strong>{mp}%</strong> of inspected traffic across {global ? "all" : "your"} monitored zones.</p>
          <div style={{ marginTop: 14, padding: 14, borderRadius: 10, background: "var(--panel-2)", border: "1px solid var(--border)", fontSize: 12 }}>
            {mp > 25 ? <><strong>Recommendation:</strong> High attack density detected. Enable <em>Under Attack Mode</em> and verify WAF rate limits on affected zones.</>
              : malicious > 0 ? <><strong>Recommendation:</strong> Threats were detected and handled. Keep Auto-Mitigation enabled so repeat attackers stay blocked.</>
              : <><strong>Status Healthy:</strong> No threats observed in the current dataset. Keep edge monitoring active.</>}
          </div>
        </div>
        <div className="panel">
          <div className="page-kicker">THREAT DISTRIBUTION</div>
          <h2>Top Attack Signatures</h2>
          {top.length ? top.map((t) => <div className="ratio-row" key={t.key}><span>{t.key}</span><strong className="danger-text">{t.count}</strong></div>)
            : <p style={{ fontSize: 12, color: "var(--muted)" }}>No threat signatures recorded yet.</p>}
        </div>
      </div>
    </>
  );
}
