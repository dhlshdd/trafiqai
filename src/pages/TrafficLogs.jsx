import { useState } from "react";
import { useApp } from "../store/AppContext";
import { downloadText, isThreatLog, logsToCsv, scopedLogs, websiteName } from "../store/engine";
import { PageHeader, Verdict, fmtDateTime } from "../components/ui";

export function filterLogs(db, logs, search, verdict) {
  const q = search.trim().toLowerCase();
  return logs.filter((l) => {
    if (verdict === "MALICIOUS" && !isThreatLog(l)) return false;
    if (verdict === "NORMAL" && isThreatLog(l)) return false;
    if (!q) return true;
    return [websiteName(db, l.websiteId, l.websiteName || ""), l.sourceIp, l.protocol, l.attackType, l.country, l.prediction, l.requestPath]
      .some((v) => String(v || "").toLowerCase().includes(q));
  });
}

export function exportCsv(db, logs) {
  downloadText("traffic_logs.csv", logsToCsv(db, logs));
}

export default function TrafficLogs() {
  const { db, user, submitLogFeedback, flash } = useApp();
  const [search, setSearch] = useState("");
  const [verdict, setVerdict] = useState("");
  const all = scopedLogs(db, user);
  const logs = filterLogs(db, all, search, verdict);

  const sendFeedback = async (log, correctedLabel) => {
    try {
      await submitLogFeedback(log.id, correctedLabel, correctedLabel === "Normal" ? "Normal" : "HTTP_Flood");
      flash(`Marked flow #${log.id} as ${correctedLabel} for Active Learning retraining.`);
    } catch (err) {
      flash(err.message, "error");
    }
  };

  return (
    <>
      <PageHeader kicker="TRAFFIC & SECURITY EVENTS" title="Security Events & Logs"
        right={<button type="button" className="secondary-button" onClick={() => exportCsv(db, all)}>⬇ Export CSV</button>}>
        Inspect edge telemetry, AI verdicts, attack signatures, mitigation actions, and flag misclassifications for Active Learning.
      </PageHeader>
      <form className="filter-bar" onSubmit={(e) => e.preventDefault()}>
        <input value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Search zone, IP, path, protocol, vector or country" />
        <select value={verdict} onChange={(e) => setVerdict(e.target.value)}>
          <option value="">All verdicts</option><option value="NORMAL">Normal</option><option value="MALICIOUS">Malicious / DDoS</option>
        </select>
        <button className="primary-button" type="submit">Filter</button>
      </form>
      <div className="panel">
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Time</th><th>Zone</th><th>Source IP</th><th>Origin</th><th>Proto</th><th>Signature</th><th>Verdict</th><th>Action</th><th>Conf</th><th>Active Learning</th></tr>
            </thead>
            <tbody>
              {logs.length ? logs.slice(0, 300).map((l) => (
                <tr key={l.id}>
                  <td>{fmtDateTime(l.timestamp)}</td>
                  <td>{websiteName(db, l.websiteId, l.websiteName || "Unassigned")}</td>
                  <td><code>{l.sourceIp || "—"}</code></td>
                  <td>{l.country || "Global"}</td>
                  <td>{l.protocol || "—"}</td>
                  <td>{l.attackType || "Normal Flow"}</td>
                  <td><Verdict log={l} /></td>
                  <td>{l.actionTaken}</td>
                  <td>{l.confidence != null ? `${Number(l.confidence).toFixed(2)}%` : "—"}</td>
                  <td>
                    {l.feedbackLabel ? (
                      <span className="status-badge active">Flagged: {l.feedbackLabel}</span>
                    ) : l.featuresJson ? (
                      <button type="button" className="secondary-button sm-btn"
                        onClick={() => sendFeedback(l, isThreatLog(l) ? "Normal" : "DDoS")}>
                        {isThreatLog(l) ? "Mark Normal" : "Mark DDoS"}
                      </button>
                    ) : "—"}
                  </td>
                </tr>
              )) : <tr><td colSpan={10} className="empty-state">No traffic records found.</td></tr>}
            </tbody>
          </table>
        </div>
        {logs.length > 300 && <p className="muted" style={{ fontSize: 11, marginTop: 8 }}>Showing latest 300 of {logs.length}. Export CSV for all.</p>}
      </div>
    </>
  );
}
