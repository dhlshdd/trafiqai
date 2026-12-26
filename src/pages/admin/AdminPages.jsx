import { useEffect, useState } from "react";
import { api, apiUrl, getStoredToken } from "../../api/client";
import { useApp } from "../../store/AppContext";
import { isThreatLog, websiteName } from "../../store/engine";
import { MODEL_METRICS } from "../../ml/meta";
import { LogTable, PageHeader, Stat, fmtDate, fmtDateTime } from "../../components/ui";
import Reports from "../Reports";

const ownerName = (db, w) => db.users.find((u) => u.id === w?.ownerId)?.username || "—";

export function AdminUsers() {
  const { db, user, adminToggleUser, adminDeleteUser, flash } = useApp();
  const toggle = async (id) => {
    if (id === user.id) return flash("You cannot deactivate your own account here.", "error");
    try { await adminToggleUser(id); flash("User status updated."); } catch (err) { flash(err.message, "error"); }
  };
  const remove = async (id) => {
    if (id === user.id) return flash("You cannot delete your own account here.", "error");
    if (!window.confirm("Delete this user and all their zones?")) return;
    try { await adminDeleteUser(id); flash("User deleted."); } catch (err) { flash(err.message, "error"); }
  };
  return (
    <>
      <PageHeader kicker="ADMINISTRATION" title="Users">Manage platform accounts backed by {db ? "PostgreSQL / SQLite" : "the database"} without exposing credentials.</PageHeader>
      <div className="panel"><div className="table-wrap"><table>
        <thead><tr><th>Username</th><th>Email</th><th>Status</th><th>Joined</th><th>Websites</th><th>Role</th><th>Actions</th></tr></thead>
        <tbody>{db.users.map((u) => (
          <tr key={u.id}>
            <td>{u.username}</td><td>{u.email || "—"}</td>
            <td>{u.isActive ? <span className="status-badge active">ACTIVE</span> : <span className="status-badge paused">DISABLED</span>}</td>
            <td>{fmtDate(u.dateJoined)}</td><td>{u.websiteCount ?? db.websites.filter((w) => w.ownerId === u.id).length}</td>
            <td>{u.isStaff ? "ADMIN" : "USER"}</td>
            <td style={{ display: "flex", gap: 6 }}>
              <button className="secondary-button sm-btn" type="button" onClick={() => toggle(u.id)}>{u.isActive ? "Disable" : "Enable"}</button>
              <button className="danger-button sm-btn" type="button" onClick={() => remove(u.id)}>Delete</button>
            </td>
          </tr>))}</tbody>
      </table></div></div>
    </>
  );
}

export function AdminWebsites() {
  const { db, updateWebsite, deleteWebsite, flash } = useApp();
  return (
    <>
      <PageHeader kicker="ADMINISTRATION" title="All Websites">Platform-wide website ownership and monitoring control.</PageHeader>
      <div className="panel"><div className="table-wrap"><table>
        <thead><tr><th>Website</th><th>Owner</th><th>URL</th><th>Verification</th><th>Status</th><th>Traffic</th><th>Threats</th><th>Actions</th></tr></thead>
        <tbody>{db.websites.length ? db.websites.map((w) => (
          <tr key={w.id}>
            <td>{w.name}</td><td>{ownerName(db, w)}</td><td className="truncate">{w.url}</td><td>{w.verificationStatus}</td><td>{w.status}</td>
            <td>{w.totalRequests}</td><td className="danger-text">{w.maliciousRequests}</td>
            <td style={{ display: "flex", gap: 6 }}>
              <button className="secondary-button sm-btn" type="button" onClick={async () => {
                const on = !w.monitoringEnabled;
                await updateWebsite(w.id, { monitoringEnabled: on, status: on ? "ACTIVE" : "PAUSED" }, ["ADMIN_WEBSITE_MONITORING_CHANGED", `${w.name}: ${on ? "ACTIVE" : "PAUSED"}`]);
                flash("Website monitoring updated.");
              }}>{w.monitoringEnabled ? "Pause" : "Start"}</button>
              <button className="danger-button sm-btn" type="button" onClick={async () => { if (window.confirm("Delete this website?")) await deleteWebsite(w.id); }}>Delete</button>
            </td>
          </tr>)) : <tr><td colSpan={8} className="empty-state">No websites registered.</td></tr>}</tbody>
      </table></div></div>
    </>
  );
}

export function AdminWebsiteAccess() {
  const { db, adminAssignWebsite, flash } = useApp();
  const users = db.users.filter((u) => u.isActive);
  const [websiteId, setWebsiteId] = useState("");
  const [userId, setUserId] = useState("");

  useEffect(() => {
    if (!websiteId && db.websites.length) setWebsiteId(String(db.websites[0].id));
    if (!userId && users.length) setUserId(String(users[0].id));
  }, [db.websites, users, websiteId, userId]);

  const submit = async (e) => {
    e.preventDefault();
    const wid = Number(websiteId) || db.websites[0]?.id;
    const uid = Number(userId) || users[0]?.id;
    if (!wid || !uid) return flash("Please select both a valid website and an active user.", "error");
    try {
      await adminAssignWebsite(wid, uid);
      flash("Zone ownership updated.");
    } catch (err) { flash(err.message, "error"); }
  };
  return (
    <>
      <PageHeader kicker="ACCESS CONTROL" title="Website Access">Assign registered websites to active platform users.</PageHeader>
      <div className="panel form-panel">
        <form onSubmit={submit}>
          <div className="form-field"><label>Website</label>
            <select className="form-input" required value={websiteId} onChange={(e) => setWebsiteId(e.target.value)}>
              {db.websites.map((w) => <option key={w.id} value={w.id}>{w.name} — {ownerName(db, w)}</option>)}
            </select></div>
          <div className="form-field"><label>Assign to user</label>
            <select className="form-input" required value={userId} onChange={(e) => setUserId(e.target.value)}>
              {users.map((u) => <option key={u.id} value={u.id}>{u.username}</option>)}
            </select></div>
          <div className="form-actions"><button type="submit" className="primary-button" disabled={!db.websites.length}>Assign Website</button></div>
        </form>
      </div>
    </>
  );
}

export function AdminTraffic() {
  const { db } = useApp();
  return (
    <>
      <PageHeader kicker="GLOBAL TRAFFIC" title="Traffic Logs">Platform-wide traffic records.</PageHeader>
      <div className="panel"><LogTable db={db} logs={db.logs.slice(0, 300)} fullTime cols={["time", "zone", "owner", "source", "dest", "protocol", "verdict"]} /></div>
    </>
  );
}

export function AdminThreats() {
  const { db } = useApp();
  return (
    <>
      <PageHeader kicker="THREAT OPERATIONS" title="Threat Monitoring">Global malicious traffic events.</PageHeader>
      <div className="panel"><LogTable db={db} logs={db.logs.filter(isThreatLog).slice(0, 300)} fullTime cols={["time", "zone", "owner", "source", "confidence", "action"]} empty="No threats recorded." /></div>
    </>
  );
}

export function AdminBlocked() {
  const { db } = useApp();
  return (
    <>
      <PageHeader kicker="THREAT RESPONSE" title="Blocked IPs">Global blocked-IP records.</PageHeader>
      <div className="panel"><div className="table-wrap"><table>
        <thead><tr><th>IP</th><th>Website</th><th>Owner</th><th>Reason</th><th>Status</th></tr></thead>
        <tbody>{db.blocked.length ? db.blocked.map((b) => (
          <tr key={b.id}><td><code>{b.ipAddress}</code></td><td>{websiteName(db, b.websiteId)}</td><td>{ownerName(db, db.websites.find((w) => w.id === b.websiteId))}</td>
            <td>{b.reason || "—"}</td><td>{b.active ? <span className="status-badge danger">ACTIVE</span> : <span className="status-badge paused">UNBLOCKED</span>}</td></tr>
        )) : <tr><td colSpan={5} className="empty-state">No blocked IPs.</td></tr>}</tbody>
      </table></div></div>
    </>
  );
}

export const AdminReports = () => <Reports global />;

export function AdminAudit() {
  const { db } = useApp();
  const [search, setSearch] = useState("");
  const q = search.trim().toLowerCase();
  const rows = db.audit.filter((a) => !q || [a.username, a.action, a.details, a.ip].some((v) => String(v || "").toLowerCase().includes(q)));

  return (
    <>
      <PageHeader kicker="SYSTEM ACTIVITY" title="Audit Logs"
        right={<input style={{ minWidth: 240 }} placeholder="Search user, action, details..." value={search} onChange={(e) => setSearch(e.target.value)} />}>
        Authentication, WAF, incident response, and administrative activity.
      </PageHeader>
      <div className="panel"><div className="table-wrap"><table>
        <thead><tr><th>Time</th><th>User</th><th>Action</th><th>IP</th><th>Details</th></tr></thead>
        <tbody>{rows.length ? rows.slice(0, 300).map((a) => (
          <tr key={a.id}><td>{fmtDateTime(a.timestamp)}</td><td>{a.username || db.users.find((u) => u.id === a.userId)?.username || "Anonymous"}</td>
            <td><code>{a.action}</code></td><td>{a.ip || "—"}</td><td>{a.details || "—"}</td></tr>
        )) : <tr><td colSpan={5} className="empty-state">No audit events.</td></tr>}</tbody>
      </table></div></div>
    </>
  );
}

export function AdminSystemConfig() {
  const { backendInfo, mlMetrics, flash } = useApp();
  const m = mlMetrics || MODEL_METRICS;
  const [obs, setObs] = useState(null);
  const [backingUp, setBackingUp] = useState(false);

  const loadObs = () => {
    api.get("/api/admin/observability").then(setObs).catch(() => {});
  };
  useEffect(() => {
    loadObs();
    const t = setInterval(loadObs, 5000);
    return () => clearInterval(t);
  }, []);

  const triggerBackup = async () => {
    setBackingUp(true);
    try {
      const res = await api.post("/api/admin/backup");
      flash(`Database backup created: ${res.backup.name}`);
      loadObs();
    } catch (err) {
      flash(err.message, "error");
    } finally {
      setBackingUp(false);
    }
  };

  const downloadBackup = async (name) => {
    try {
      const res = await fetch(apiUrl(`/api/admin/backups/${encodeURIComponent(name)}`), {
        headers: { Authorization: `Bearer ${getStoredToken()}` },
      });
      if (!res.ok) throw new Error("Download failed");
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      flash(err.message, "error");
    }
  };

  const p = obs?.process;
  const apiStat = obs?.api;
  const aiStat = obs?.ai;
  const alertCounts = obs?.alerts?.counts || {};

  return (
    <>
      <PageHeader kicker="PRODUCTION OBSERVABILITY & BACKUPS" title="Edge System Settings"
        right={<button type="button" className="primary-button" onClick={triggerBackup} disabled={backingUp}>{backingUp ? "Backing up…" : "💾 Create Database Backup"}</button>}>
        Runtime hardening, server health, API &amp; AI latency, drift detection, alert delivery queue, and automated database backups.
      </PageHeader>

      {obs && (
        <div className="stats-grid" style={{ marginBottom: 16 }}>
          <Stat label="MEMORY (HEAP / RSS)" value={`${p.heapUsedMb} / ${p.rssMb} MB`} meta={`Node ${p.nodeVersion} · Load ${p.loadAvg1m} (${p.cpuCount} CPU)`} />
          <Stat label="API LATENCY (P50 / P95)" value={`${apiStat.p50Ms} / ${apiStat.p95Ms} ms`} meta={`${apiStat.totalRequests} reqs · ${apiStat.totalErrors} 5xx errors`} />
          <Stat label="AI INFERENCE (P50 / P95)" value={`${aiStat.p50Ms} / ${aiStat.p95Ms} ms`} meta={`Drift: ${aiStat.drift.status} (avg ${aiStat.drift.avgConfidence ?? "—"}%)`} />
          <Stat label="ALERTS DELIVERED" value={alertCounts.DELIVERED || 0} meta={`Retrying: ${alertCounts.RETRYING || 0} · Failed: ${alertCounts.FAILED || 0}`} />
        </div>
      )}

      <div className="panel" style={{ marginBottom: 16 }}><div className="config-list">
        <div><span>Deployment Environment</span><strong>{import.meta.env.MODE === "production" ? "Production (Full-Stack)" : "Development (Vite + Node API)"}</strong></div>
        <div><span>HTTPS Redirect Enforcement</span><strong>{backendInfo?.forceHttps ? "Active (FORCE_HTTPS=true)" : "Handled by Reverse Proxy"}</strong></div>
        <div><span>Database Backend</span><strong>{backendInfo?.backend || "PostgreSQL / SQLite"}</strong></div>
        <div><span>JWT Signing Key</span><strong>{backendInfo?.envJwtSecret ? "Configured via TRAFIQ_JWT_SECRET" : "Auto-persisted cryptographic key (.jwt_secret)"}</strong></div>
        <div><span>Edge Rate Limiting</span><strong>Auth (12/5m) · Ingest (180/m IP, 900/m zone) · ML (45/m)</strong></div>
        <div><span>CORS Policy</span><strong>{backendInfo?.strictCors ? "Restricted to TRAFIQ_ALLOWED_ORIGINS" : "Same-origin / Header-matched (+ signed beacons)"}</strong></div>
        <div><span>SMTP Email Alerts</span><strong>{backendInfo?.smtpConfigured ? "Configured & Active (with retry queue)" : "Not set (set SMTP_HOST & SMTP_FROM)"}</strong></div>
        <div><span>Active AI Model</span><strong>{m.active_version || "v2.0.0"} ({m.features?.length || 16} features, {m.accuracy}% Acc)</strong></div>
      </div></div>

      <div className="dashboard-grid">
        <div className="panel">
          <div className="panel-header"><div><span className="page-kicker">DATABASE SNAPSHOTS (SQLITE / JSON EXPORT)</span><h2>Database Snapshots</h2></div></div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Backup File</th><th>Size</th><th>Created</th><th>Action</th></tr></thead>
              <tbody>
                {obs?.backups?.length ? obs.backups.map((b) => (
                  <tr key={b.name}>
                    <td><code>{b.name}</code></td>
                    <td>{(b.sizeBytes / 1024).toFixed(1)} KB</td>
                    <td style={{ fontSize: 11 }}>{fmtDateTime(b.createdAt).slice(0, 16)}</td>
                    <td><button type="button" className="secondary-button sm-btn" onClick={() => downloadBackup(b.name)}>⬇ Download</button></td>
                  </tr>
                )) : <tr><td colSpan={4} className="empty-state">No backups created yet. Automated daily backups run in background.</td></tr>}
              </tbody>
            </table>
          </div>
        </div>

        <div className="panel wide-panel">
          <div className="panel-header"><div><span className="page-kicker">RELIABLE DISPATCHER</span><h2>Alert Delivery History (SMTP &amp; Webhook)</h2></div></div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Channel</th><th>Zone</th><th>Target</th><th>Status</th><th>Attempts</th><th>Error</th></tr></thead>
              <tbody>
                {obs?.alerts?.recent?.length ? obs.alerts.recent.map((a) => (
                  <tr key={a.id}>
                    <td><strong>{a.channel}</strong></td>
                    <td>{a.websiteName || "—"}</td>
                    <td className="truncate">{a.target}</td>
                    <td><span className={`status-badge ${a.status === "DELIVERED" ? "normal" : a.status === "FAILED" ? "danger" : "active"}`}>{a.status}</span></td>
                    <td>{a.attempts}</td>
                    <td style={{ fontSize: 11, color: "var(--muted)" }}>{a.lastError || "—"}</td>
                  </tr>
                )) : <tr><td colSpan={6} className="empty-state">No alert deliveries queued yet.</td></tr>}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </>
  );
}
