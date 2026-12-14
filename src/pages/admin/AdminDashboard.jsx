import { Link } from "react-router-dom";
import { useApp } from "../../store/AppContext";
import { isThreatLog, liveStats, since, threatCondition } from "../../store/engine";
import { MonitorCanvas } from "../../components/Canvases";
import { ConditionPill, LogTable, PageHeader, Stat, fmtDate } from "../../components/ui";

export default function AdminDashboard() {
  const { db, user } = useApp();
  const active = db.websites.filter((w) => w.monitoringEnabled && w.status === "ACTIVE").length;
  const underAttack = db.websites.filter((w) => w.underAttackMode).length;
  const threats = db.logs.filter(isThreatLog);
  const recent = since(threats, 120e3).length;
  const cond = threatCondition(active, recent, underAttack);
  const live = liveStats(db, user);
  const activeSources = new Set(since(db.logs, 15 * 60e3).map((l) => l.sourceIp)).size;
  const openInc = (db.incidents || []).filter((i) => i.status !== "RESOLVED").length;
  const regularUsers = db.users.filter((u) => !u.isStaff);

  return (
    <>
      <PageHeader kicker="GLOBAL PLATFORM ADMINISTRATION" title="Admin Security Operations" right={<ConditionPill condition={cond} short />}>
        Platform-wide monitoring, SQLite telemetry, incident response, and mitigation controls across all user zones.
      </PageHeader>
      <div className="stats-grid">
        <Stat label="TOTAL USERS" value={regularUsers.length} meta={`${regularUsers.filter((u) => u.isActive).length} active`} />
        <Stat label="TOTAL ZONES" value={db.websites.length} meta={`${active} monitoring · ${underAttack} under attack`} />
        <Stat label="INSPECTED FLOWS" value={db.logs.length} meta="Recent window" />
        <Stat label="TOTAL THREATS" value={threats.length} danger meta={`${openInc} open incidents`} />
        <Stat label="BLOCKED IPS" value={db.blocked.filter((b) => b.active).length} meta="Active edge blocks" />
        <Stat label="ACTIVE SOURCES (15M)" value={activeSources} meta="Unique source IPs" />
      </div>
      <div className="panel" style={{ marginBottom: 16 }}>
        <div className="panel-header"><div><span className="page-kicker">GLOBAL RUNNING WAVEFORM</span><h2>Platform-Wide Live Telemetry</h2></div><Link className="text-link" to="/admin-dashboard/live-monitoring">Global Live Console →</Link></div>
        <div className="live-canvas-wrap"><MonitorCanvas label="GLOBAL PLATFORM TELEMETRY" condition={live.threat_condition} base={live.requests_per_second} threat={live.recent_threats} /></div>
      </div>
      <div className="dashboard-grid">
        <div className="panel">
          <div className="panel-header"><div><span className="page-kicker">USERS</span><h2>Recent users</h2></div><Link className="text-link" to="/admin-dashboard/users">Manage →</Link></div>
          {regularUsers.length ? [...regularUsers].reverse().slice(0, 6).map((u) => (
            <div className="admin-list-row" key={u.id}>
              <span className="avatar small">{u.username[0].toUpperCase()}</span>
              <span><strong>{u.username}</strong><small>{fmtDate(u.dateJoined)}</small></span>
              <em>USER</em>
            </div>
          )) : <p style={{ fontSize: 12, color: "var(--muted)" }}>No users registered yet.</p>}
        </div>
        <div className="panel">
          <div className="panel-header"><div><span className="page-kicker">ZONES</span><h2>Recent websites</h2></div><Link className="text-link" to="/admin-dashboard/websites">Manage →</Link></div>
          {db.websites.slice(0, 6).map((w) => (
            <div className="admin-list-row" key={w.id}>
              <span className="site-icon">☁</span>
              <span><strong>{w.name}</strong><small>{db.users.find((u) => u.id === w.ownerId)?.username || "owner"} · {w.securityLevel}</small></span>
              <em>{w.status}</em>
            </div>
          ))}
          {!db.websites.length && <p style={{ fontSize: 12, color: "var(--muted)" }}>No websites added yet.</p>}
        </div>
      </div>
      <div className="panel" style={{ marginTop: 16 }}>
        <div className="panel-header"><div><span className="page-kicker">THREAT OPERATIONS</span><h2>Recent global threats</h2></div><Link className="text-link" to="/admin-dashboard/threats">View all →</Link></div>
        <LogTable db={db} logs={threats.slice(0, 10)} fullTime cols={["time", "zone", "owner", "signature", "verdict", "action"]} empty="No threats recorded." />
      </div>
    </>
  );
}
