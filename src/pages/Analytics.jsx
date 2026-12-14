import { useEffect, useState } from "react";
import { Link, Navigate, useParams, useSearchParams } from "react-router-dom";
import { useApp } from "../store/AppContext";
import { api } from "../api/client";
import { countBy, isThreatLog, liveStats, since, userWebsites } from "../store/engine";
import { MonitorCanvas } from "../components/Canvases";
import { Bar, PageHeader, Stat, pct } from "../components/ui";

const RANGES = [["1h", "Last hour", 3600e3], ["6h", "Last 6 hours", 6 * 3600e3], ["24h", "Last 24 hours", 86400e3], ["7d", "Last 7 days", 7 * 86400e3], ["30d", "Last 30 days", 30 * 86400e3]];

function TrafficBarChart({ buckets }) {
  if (!buckets?.length) return <p style={{ fontSize: 12, color: "var(--muted)" }}>No bucket data yet.</p>;
  const maxVal = Math.max(1, ...buckets.map((b) => b.normal + b.threat));
  return (
    <div style={{ display: "flex", alignItems: "flex-end", gap: 6, height: 160, paddingTop: 18 }}>
      {buckets.map((b, i) => {
        const nH = Math.round((b.normal / maxVal) * 120);
        const tH = Math.round((b.threat / maxVal) * 120);
        return (
          <div key={i} style={{ flex: 1, display: "flex", flexDirection: "column", alignItems: "center", gap: 4 }} title={`${b.label}: ${b.normal} normal, ${b.threat} threat`}>
            <div style={{ width: "100%", maxWidth: 28, display: "flex", flexDirection: "column-reverse", height: 124, justifyContent: "flex-start" }}>
              {nH > 0 && <div style={{ height: nH, background: "#2ee59d", borderRadius: "3px 3px 0 0", opacity: 0.85 }} />}
              {tH > 0 && <div style={{ height: tH, background: "#ff4d6d", borderRadius: "3px 3px 0 0" }} />}
            </div>
            <span style={{ fontSize: 9, color: "var(--muted)" }}>{i % 3 === 0 ? b.label : ""}</span>
          </div>
        );
      })}
    </div>
  );
}

export default function Analytics() {
  const { id } = useParams();
  const [params] = useSearchParams();
  const { db, user, tick } = useApp();
  const w = userWebsites(db, user).find((x) => x.id === Number(id));
  const sel = RANGES.find((r) => r[0] === params.get("range")) || RANGES[2];
  const [data, setData] = useState(null);

  useEffect(() => {
    if (!w) return;
    let active = true;
    api.get(`/api/analytics/${w.id}?range=${sel[0]}`)
      .then((res) => { if (active) setData(res); })
      .catch(() => {});
    return () => { active = false; };
  }, [w?.id, sel[0], tick]);

  if (!w) return <Navigate to="/websites" replace />;

  const filtered = since(db.logs.filter((l) => l.websiteId === w.id), sel[2]);
  const total = data ? data.total : filtered.length;
  const malicious = data ? data.malicious : filtered.filter(isThreatLog).length;
  const benign = data ? data.benign : total - malicious;
  const blocked = data ? data.blocked : db.blocked.filter((b) => b.websiteId === w.id && b.active).length;
  const breakdown = data ? data.breakdown : countBy(filtered.filter(isThreatLog), (l) => l.attackType || "DDoS").slice(0, 5);
  const protocols = data ? data.protocols : countBy(filtered, (l) => l.protocol).slice(0, 5);
  const topIps = data ? data.topIps : countBy(filtered.filter(isThreatLog), (l) => l.sourceIp).slice(0, 5);
  const live = data?.live || liveStats(db, user, w.id);

  return (
    <>
      <PageHeader kicker="ZONE SECURITY ANALYTICS" title={w.name} right={<Link to={`/websites/${w.id}`} className="secondary-button">← Zone Settings</Link>}>{w.url}</PageHeader>
      <div className="filter-tabs">
        {RANGES.map(([k, label]) => <Link key={k} to={`?range=${k}`} className={sel[0] === k ? "active" : ""}>{label}</Link>)}
      </div>
      <div className="stats-grid">
        <Stat label="TOTAL REQUESTS" value={total} />
        <Stat label="NORMAL TRAFFIC" value={benign} />
        <Stat label="ATTACK / DDoS" value={malicious} danger />
        <Stat label="THREAT RATE" value={`${pct(malicious, total)}%`} />
      </div>
      <div className="dashboard-grid">
        <div className="panel wide-panel">
          <div className="panel-header"><div><span className="page-kicker">RUNNING ZONE TELEMETRY</span><h2>Live Signal for {w.name}</h2></div></div>
          <div className="live-canvas-wrap"><MonitorCanvas label={`${w.name} TELEMETRY`} condition={live.threat_condition} base={live.requests_per_second} threat={live.recent_threats} /></div>
        </div>
        <div className="panel">
          <div className="panel-header"><div><span className="page-kicker">MITIGATION &amp; VECTORS</span><h2>Blocked IPs &amp; Attack Types</h2></div></div>
          <div className="big-number">{blocked}</div>
          <p className="muted">Active blocked IP records on this zone.</p>
          <hr style={{ borderColor: "var(--border)", margin: "14px 0" }} />
          {breakdown.length ? breakdown.map((b) => <div className="ratio-row" key={b.key}><span>{b.key}</span><strong className="danger-text">{b.count}</strong></div>)
            : <p style={{ fontSize: 12, color: "var(--muted)" }}>No threat vectors detected in this timeframe.</p>}
        </div>
      </div>

      <div className="dashboard-grid" style={{ marginTop: 16 }}>
        <div className="panel wide-panel">
          <div className="panel-header">
            <div><span className="page-kicker">TIME-BUCKETED DISTRIBUTION</span><h2>Normal vs Threat Traffic ({sel[1]})</h2></div>
            <span style={{ fontSize: 11, color: "var(--muted)" }}>Green: Normal · Crimson: Threat</span>
          </div>
          <TrafficBarChart buckets={data?.buckets} />
        </div>
        <div className="panel">
          <div className="panel-header"><div><span className="page-kicker">PROTOCOLS &amp; TOP ATTACKERS</span><h2>Breakdown</h2></div></div>
          <h3 style={{ fontSize: 12, marginBottom: 8 }}>Protocols</h3>
          {protocols.length ? protocols.map((p) => (
            <div className="xai-row" key={p.key} style={{ marginBottom: 6 }}>
              <span>{p.key}</span><Bar value={pct(p.count, total)} /><strong style={{ textAlign: "right" }}>{p.count}</strong>
            </div>
          )) : <p style={{ fontSize: 12, color: "var(--muted)" }}>No traffic yet.</p>}
          <h3 style={{ fontSize: 12, margin: "14px 0 8px" }}>Top Attacker IPs</h3>
          {topIps.length ? topIps.map((ip) => (
            <div className="ratio-row" key={ip.key}><code>{ip.key}</code><strong className="danger-text">{ip.count}</strong></div>
          )) : <p style={{ fontSize: 12, color: "var(--muted)" }}>No attacker IPs.</p>}
        </div>
      </div>
    </>
  );
}
