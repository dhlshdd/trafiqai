import { useEffect, useRef, useState } from "react";
import { isThreatLog, websiteName } from "../store/engine";

export function ConditionPill({ condition = "STANDBY", short = false }) {
  const c = String(condition).toUpperCase();
  const cls = c === "THREAT" ? "cond-threat" : c === "NORMAL" ? "cond-normal" : "cond-standby";
  const text = short ? c
    : c === "THREAT" ? "THREAT DETECTED — ELEVATED DEFENSE"
    : c === "NORMAL" ? "ACTIVE — NORMAL TRAFFIC" : "STANDBY — NO ACTIVE ZONES";
  return <span className={`condition-pill ${cls}`}><i></i> {text}</span>;
}

export function Counter({ value }) {
  const target = Number(value) || 0;
  const [shown, setShown] = useState(0);
  const from = useRef(0);
  useEffect(() => {
    const start = performance.now();
    const begin = from.current;
    let raf;
    const step = (t) => {
      const p = Math.min((t - start) / 800, 1);
      const v = Math.floor(begin + (target - begin) * (1 - Math.pow(1 - p, 3)));
      setShown(v);
      if (p < 1) raf = requestAnimationFrame(step);
      else from.current = target;
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [target]);
  return <>{shown.toLocaleString()}</>;
}

export function PageHeader({ kicker, title, children, right }) {
  return (
    <div className="page-header">
      <div>
        <div className="page-kicker">{kicker}</div>
        <h1>{title}</h1>
        {children && <p>{children}</p>}
      </div>
      {right}
    </div>
  );
}

export function Stat({ label, value, meta, danger, animate }) {
  return (
    <div className="stat-card">
      <span className="stat-label">{label}</span>
      <strong className={danger ? "danger-text" : undefined}>{animate ? <Counter value={value} /> : value}</strong>
      {meta != null && <span className="stat-meta">{meta}</span>}
    </div>
  );
}

export function Verdict({ log }) {
  return <span className={`status-badge ${isThreatLog(log) ? "danger" : "normal"}`}>{log.prediction}</span>;
}

export const fmtTime = (iso) => new Date(iso).toLocaleTimeString([], { hour12: false });
export const fmtDateTime = (iso) => {
  const d = new Date(iso);
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
};
export const fmtDate = (iso) => fmtDateTime(iso).slice(0, 10);
export const pct = (part, total) => (total ? Math.round((part / total) * 1000) / 10 : 0);

/** Generic log table. `cols` picks which columns to show. */
export function LogTable({ db, logs, cols, empty = "No traffic records found.", fullTime = false }) {
  const all = {
    time: ["Time", (l) => (fullTime ? fmtDateTime(l.timestamp) : fmtTime(l.timestamp))],
    zone: ["Zone", (l) => websiteName(db, l.websiteId, "Unassigned")],
    owner: ["Owner", (l) => {
      const w = db.websites.find((x) => x.id === l.websiteId);
      return db.users.find((u) => u.id === w?.ownerId)?.username || "—";
    }],
    source: ["Source IP", (l) => <code>{l.sourceIp || "—"}</code>],
    dest: ["Destination", (l) => l.destinationIp || "—"],
    country: ["Origin", (l) => l.country || "Global"],
    protocol: ["Protocol", (l) => l.protocol || "—"],
    signature: ["Signature", (l) => l.attackType || "Normal Flow"],
    verdict: ["Verdict", (l) => <Verdict log={l} />],
    action: ["Action", (l) => l.actionTaken],
    confidence: ["Confidence", (l) => (l.confidence != null ? `${Number(l.confidence).toFixed(2)}%` : "—")],
  };
  return (
    <div className="table-wrap">
      <table>
        <thead><tr>{cols.map((c) => <th key={c}>{all[c][0]}</th>)}</tr></thead>
        <tbody>
          {logs.length ? logs.map((l) => (
            <tr key={l.id}>{cols.map((c) => <td key={c}>{all[c][1](l)}</td>)}</tr>
          )) : <tr><td colSpan={cols.length} className="empty-state">{empty}</td></tr>}
        </tbody>
      </table>
    </div>
  );
}

export function Bar({ value }) {
  const v = Math.max(6, Math.min(100, Number(value) || 0));
  return <div className="xai-bar-track"><div className="xai-bar-fill normal" style={{ width: `${v}%` }} /></div>;
}

export function ZoneBadge({ w }) {
  if (w.underAttackMode) return <span className="status-badge danger">UNDER ATTACK</span>;
  if (w.monitoringEnabled) return <span className="orange-cloud">● ACTIVE</span>;
  return <span className="grey-cloud">PAUSED</span>;
}

export function confirmAction(text) {
  return window.confirm(text);
}
