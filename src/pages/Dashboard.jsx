import { Link } from "react-router-dom";
import { useApp } from "../store/AppContext";
import { isThreatLog, liveStats, scopedBlocked, scopedLogs, scopedRules, since, threatCondition, userWebsites } from "../store/engine";
import { MonitorCanvas } from "../components/Canvases";
import { ConditionPill, LogTable, PageHeader, Stat, ZoneBadge, pct } from "../components/ui";

export default function Dashboard() {
  const { db, user } = useApp();
  const websites = userWebsites(db, user);
  const logs = scopedLogs(db, user);
  const total = logs.length;
  const malicious = logs.filter(isThreatLog).length;
  const benign = total - malicious;
  const blocked = scopedBlocked(db, user).filter((b) => b.active).length;
  const active = websites.filter((w) => w.monitoringEnabled && w.status === "ACTIVE").length;
  const underAttack = websites.filter((w) => w.underAttackMode).length;
  const recentThreats = since(logs, 120e3).filter(isThreatLog).length;
  const ruleCount = scopedRules(db, user).filter((r) => r.enabled).length;

  let score = 65;
  if (websites.some((w) => w.verificationStatus === "VERIFIED")) score += 10;
  if (active > 0) score += 10;
  if (websites.some((w) => w.autoMitigation)) score += 10;
  if (ruleCount > 0) score += 5;
  if (recentThreats > 0) score = Math.max(45, score - Math.min(recentThreats * 3, 25));

  const cond = threatCondition(active, recentThreats, underAttack);
  const live = liveStats(db, user);
  const malPct = pct(malicious, total);

  return (
    <>
      <PageHeader kicker="CLOUDFLARE-STYLE SECURITY CONSOLE" title="Account Overview"
        right={<div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}><ConditionPill condition={cond} short /><Link to="/websites/add" className="primary-button">+ Add a Site</Link></div>}>
        Manage your verified websites (zones), watch real-time live traffic telemetry, and inspect AI threat decisions.
      </PageHeader>

      {underAttack > 0 && (
        <div className="under-attack-banner">
          <div><strong>⚠ UNDER ATTACK MODE ACTIVE</strong>
            <div style={{ fontSize: 12, opacity: 0.9, marginTop: 3 }}>{underAttack} zone(s) currently enforcing aggressive challenge &amp; auto-block protection.</div></div>
          <Link to="/websites" className="secondary-button">Manage Zones →</Link>
        </div>
      )}

      <div className="stats-grid">
        <Stat label="MY ZONES" value={websites.length} animate meta={`${active} verified & active`} />
        <Stat label="INSPECTED REQUESTS" value={total} animate meta="Real verified traffic" />
        <Stat label="THREATS MITIGATED" value={malicious} animate meta={`${malPct}% of traffic`} />
        <Stat label="SECURITY POSTURE" value={`${Math.min(score, 100)}/100`} meta={`${ruleCount} WAF rules · ${blocked} IPs blocked`} />
      </div>

      <div className="dashboard-grid">
        <div className="panel wide-panel">
          <div className="panel-header"><div><span className="page-kicker">LIVE RUNNING TELEMETRY</span><h2>Real-Time Edge Waveform</h2></div><Link to="/live-monitor" className="text-link">Full Live Monitor →</Link></div>
          <div className="live-canvas-wrap"><MonitorCanvas label="ZONE EDGE TRAFFIC TELEMETRY" condition={live.threat_condition} base={live.requests_per_second} threat={live.recent_threats} /></div>
        </div>
        <div className="panel">
          <div className="panel-header"><div><span className="page-kicker">THREAT RATIO</span><h2>Traffic Health</h2></div></div>
          <div className="health-ring" style={{ "--value": `${malPct}%` }}><strong>{malPct}%</strong><span>threat</span></div>
          <div className="ratio-row"><span>Normal</span><strong>{benign}</strong></div>
          <div className="ratio-row"><span>Malicious / DDoS</span><strong className="danger-text">{malicious}</strong></div>
        </div>
      </div>

      <div className="dashboard-grid" style={{ marginTop: 16 }}>
        <div className="panel wide-panel">
          <div className="panel-header"><div><span className="page-kicker">MY ZONES</span><h2>Websites Overview</h2></div><Link to="/websites" className="text-link">View all zones →</Link></div>
          <div className="mini-website-list">
            {websites.slice(0, 6).map((w) => (
              <Link to={`/websites/${w.id}`} className="mini-website" key={w.id}>
                <span className="site-icon">☁</span>
                <span><strong>{w.name}</strong><small>{w.url} · {w.verificationStatus} · Level: {w.securityLevel}</small></span>
                {w.underAttackMode ? <em className="status-badge danger">UNDER ATTACK</em> : w.monitoringEnabled ? <em className="orange-cloud">● ACTIVE</em> : <em className="grey-cloud">PAUSED</em>}
              </Link>
            ))}
            {!websites.length && (
              <div className="empty-state">
                <h3>No websites yet</h3>
                <p>Add a domain, verify DNS/HTTP ownership, install the edge beacon, and monitor real-time traffic.</p>
                <Link to="/websites/add" className="primary-button">+ Add Your First Site</Link>
              </div>
            )}
          </div>
        </div>
        <div className="panel">
          <div className="panel-header"><div><span className="page-kicker">LATEST EVENTS</span><h2>Recent Security Stream</h2></div><Link to="/traffic-logs" className="text-link">All events →</Link></div>
          <LogTable db={db} logs={logs.slice(0, 10)} cols={["time", "zone", "source", "verdict", "action"]}
            empty="No traffic records yet. Verify a zone and start traffic from the Live Monitor." />
        </div>
      </div>
    </>
  );
}
