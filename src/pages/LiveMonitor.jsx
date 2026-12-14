import { Link, useSearchParams } from "react-router-dom";
import { useApp } from "../store/AppContext";
import { liveStats, userWebsites } from "../store/engine";
import { MonitorCanvas } from "../components/Canvases";
import { ConditionPill, LogTable, PageHeader, Stat, fmtDateTime } from "../components/ui";

export default function LiveMonitor({ admin = false }) {
  const { db, user } = useApp();
  const [params, setParams] = useSearchParams();
  const websites = userWebsites(db, user);
  const selectedId = Number(params.get("website")) || null;
  const selected = websites.find((w) => w.id === selectedId) || null;
  const d = liveStats(db, user, selected?.id);
  const cond = d.threat_condition;
  const activeZones = (selected ? [selected] : websites).filter((w) => w.verificationStatus === "VERIFIED");

  return (
    <>
      <PageHeader kicker={admin ? "GLOBAL LIVE TELEMETRY" : "REAL-TIME EDGE TELEMETRY"} title={admin ? "Global Live Monitoring" : "Live Monitoring"} right={<ConditionPill condition={cond} />}>
        Real-time traffic waveforms for verified active websites — green when healthy, crimson alert on DDoS threats.
      </PageHeader>

      <div className="monitor-selector" style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
        <label style={{ fontSize: 12, fontWeight: 600 }}>Zone Scope:</label>
        <select value={selected?.id || ""} onChange={(e) => setParams(e.target.value ? { website: e.target.value } : {})}>
          <option value="">{admin ? "All platform zones" : "All monitored zones"}</option>
          {websites.map((w) => (
            <option key={w.id} value={w.id}>
              {w.name}{admin ? ` — ${db.users.find((u) => u.id === w.ownerId)?.username || "?"}` : ""} ({w.verificationStatus} · {w.status})
            </option>
          ))}
        </select>
        {selected && selected.verificationStatus !== "VERIFIED" && (
          <Link to={`/websites/${selected.id}`} className="secondary-button" style={{ fontSize: 11 }}>Verify Zone Ownership →</Link>
        )}
      </div>

      <div className="stats-grid">
        <Stat label="ACTIVE SOURCES" value={d.active_users} meta="Unique IPs · last hour" />
        <Stat label="REQUESTS (1M)" value={d.requests} meta="Live rolling window" />
        <Stat label="REQUESTS / SEC" value={d.requests_per_second} meta="Computed throughput" />
        <Stat label="THREATS (1H)" value={d.threats} danger meta={<>Blocked: {d.blocked}</>} />
      </div>

      <div className="dashboard-grid">
        <div className="panel">
          <div className="panel-header"><div><span className="page-kicker">INGRESS RATE</span><h2>Running Traffic Stream</h2></div></div>
          <div className="live-canvas-wrap"><MonitorCanvas label="LIVE EDGE TRAFFIC (REQ/S)" mode="traffic" condition={cond} base={d.requests_per_second} threat={d.recent_threats} /></div>
        </div>
        <div className="panel">
          <div className="panel-header"><div><span className="page-kicker">DDoS DETECTION SIGNAL</span><h2>Threat Pulse Monitor</h2></div></div>
          <div className="live-canvas-wrap"><MonitorCanvas label="THREAT / ATTACK SIGNALS" mode="threat" condition={cond} base={d.recent_threats} threat={d.recent_threats} /></div>
        </div>
      </div>

      <div className="panel" style={{ marginTop: 16 }}>
        <div className="panel-header">
          <div><span className="page-kicker">CONNECTED EDGE SENSORS</span><h2>Verified Zones &amp; Origin Health</h2></div>
          <Link to="/websites" className="text-link">Manage Integrations →</Link>
        </div>
        {activeZones.length ? (
          <div className="table-wrap">
            <table>
              <thead><tr><th>Zone</th><th>URL</th><th>Monitoring</th><th>Origin Health</th><th>Last Telemetry</th><th>Setup</th></tr></thead>
              <tbody>
                {activeZones.map((w) => (
                  <tr key={w.id}>
                    <td><strong>{w.name}</strong></td>
                    <td>{w.url}</td>
                    <td>{w.monitoringEnabled ? <span className="orange-cloud">● ACTIVE</span> : <span className="grey-cloud">PAUSED</span>}</td>
                    <td>{w.lastHealthStatus ? `${w.lastHealthStatus} (${w.lastLatencyMs}ms)` : "Not probed"}</td>
                    <td>{w.lastSeen ? fmtDateTime(w.lastSeen) : "Awaiting beacon"}</td>
                    <td><Link className="secondary-button sm-btn" to={`/websites/${w.id}`}>Beacon SDK</Link></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p style={{ fontSize: 12, color: "var(--muted)" }}>No verified zones yet. Add and verify a website to connect its Edge Beacon (`POST /api/ingest` or `&lt;script src="/api/beacon.js"&gt;`).</p>
        )}
      </div>

      <div className="panel" style={{ marginTop: 16 }}>
        <div className="panel-header">
          <div><span className="page-kicker">RECENT TELEMETRY STREAM</span><h2>{selected ? selected.name : "All monitored zones"}</h2></div>
          <span style={{ fontSize: 11, color: "var(--muted)" }}>Real-time SSE stream</span>
        </div>
        <LogTable db={db} logs={d.recent_logs} cols={["time", "zone", "source", "protocol", "signature", "verdict", "action", "confidence"]}
          empty="Waiting for live edge telemetry from your verified active websites." />
      </div>
    </>
  );
}
