import { useState } from "react";
import { useApp } from "../store/AppContext";
import { api } from "../api/client";
import { downloadText, userWebsites } from "../store/engine";
import { FEATURE_NAMES, MODEL_METRICS, REFERENCE_PRESETS, analyzeCsvText, predictSample } from "../ml/predict";
import { PageHeader } from "../components/ui";

export default function ThreatLab() {
  const { db, user, mlMetrics, recordFlow, flash } = useApp();
  const websites = userWebsites(db, user);
  const metrics = mlMetrics || MODEL_METRICS;
  const [values, setValues] = useState(() => Object.fromEntries(FEATURE_NAMES.map((n) => [n, String(REFERENCE_PRESETS.normal[n] ?? 0)])));
  const [saveTo, setSaveTo] = useState("");
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [batch, setBatch] = useState(null);
  const [file, setFile] = useState(null);

  const applyPreset = (key) => {
    const p = REFERENCE_PRESETS[key];
    setValues(Object.fromEntries(FEATURE_NAMES.map((n) => [n, String(p[n] ?? 0)])));
  };

  const autoDerive = () => {
    const dur = Math.max(parseFloat(values["Flow Duration"]) || 1000, 1);
    const fwdP = Math.max(parseFloat(values["Total Fwd Packets"]) || 0, 0);
    const bwdP = Math.max(parseFloat(values["Total Backward Packets"]) || 0, 0);
    const fwdB = Math.max(parseFloat(values["Total Length of Fwd Packets"]) || 0, 0);
    const bwdB = Math.max(parseFloat(values["Total Length of Bwd Packets"]) || 0, 0);
    const pktStd = Math.max(parseFloat(values["Packet Length Std"]) || 0, 0);
    const sec = Math.max(dur / 1_000_000, 1e-4);
    const totP = Math.max(fwdP + bwdP, 1);
    const r2 = (x) => String(Math.round(x * 100) / 100);
    setValues((v) => ({
      ...v,
      "Fwd Packet Length Mean": r2(fwdP > 0 ? fwdB / fwdP : 0),
      "Bwd Packet Length Mean": r2(bwdP > 0 ? bwdB / bwdP : 0),
      "Flow Bytes/s": r2((fwdB + bwdB) / sec),
      "Flow Packets/s": r2((fwdP + bwdP) / sec),
      "Packet Length Mean": r2((fwdB + bwdB) / totP),
      "Packet Length Variance": r2(pktStd * pktStd),
    }));
  };

  const run = async (e) => {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const features = {};
      for (const n of FEATURE_NAMES) {
        const num = parseFloat(values[n]);
        if (!Number.isFinite(num)) throw new Error(`Feature '${n}' must be a finite number.`);
        features[n] = num;
      }

      if (saveTo) {
        const site = websites.find((w) => w.id === Number(saveTo));
        const res = await recordFlow(site.id, features, {
          sourceIp: "192.0.2.50",
          protocol: "MANUAL",
          requestPath: "/manual-detection",
          country: "Local Lab",
        });
        setResult(res.result);
        flash(`Result saved to ${site.name} logs (Action: ${res.log?.actionTaken}).`);
      } else {
        try {
          const res = await api.post("/api/ml/predict", { features });
          setResult(res.result);
        } catch {
          setResult(predictSample(features));
        }
      }
    } catch (err) {
      setError(err.message);
      setResult(null);
    } finally {
      setBusy(false);
    }
  };

  const analyze = async (e) => {
    e.preventDefault();
    if (!file) return;
    try {
      const text = await file.slice(0, 3 * 1024 * 1024).text();
      try {
        const res = await api.post("/api/ml/batch", { csvText: text, maxRows: 500 });
        setBatch(res);
      } catch {
        setBatch(analyzeCsvText(text, 500));
      }
    } catch (err) { flash(err.message, "error"); }
  };

  const exportBatchCsv = () => {
    if (!batch?.all_rows?.length) return;
    const head = "row,prediction,actual,attack_signature,confidence,consensus";
    const lines = batch.all_rows.map((r) => `${r.row},${r.prediction},${r.actual || ""},${r.attack_signature},${r.confidence},${r.consensus || ""}`);
    downloadText("threat_lab_batch_results.csv", [head, ...lines].join("\n"));
  };

  return (
    <>
      <PageHeader kicker="EXPLAINABLE 5-MODEL STACKING ENSEMBLE" title="AI Threat Lab"
        right={metrics.accuracy != null && <span className="cf-cloud-pill">Ensemble Accuracy: {metrics.accuracy}%</span>}>
        Inspect all 12 flow features with independent Level-0 base-model votes (RF, XGB-GBDT, KNN, SVM, MLP), multi-class attack probabilities, and XAI attribution.
      </PageHeader>

      <div className="dashboard-grid">
        <div className="panel wide-panel">
          <div className="panel-header">
            <div><span className="page-kicker">SINGLE FLOW INSPECTOR</span><h2>12-Feature Vector Analysis</h2></div>
            <button type="button" className="secondary-button sm-btn" onClick={autoDerive}>↻ Auto-Calculate Rates</button>
          </div>
          <div className="cf-tabs" style={{ marginBottom: 14, flexWrap: "wrap" }}>
            <button type="button" className="cf-tab" onClick={() => applyPreset("normal")}>✦ Normal Web</button>
            <button type="button" className="cf-tab" onClick={() => applyPreset("flash_crowd")}>✦ Flash Crowd (Benign)</button>
            <button type="button" className="cf-tab" onClick={() => applyPreset("http_flood")}>⚠ HTTP Flood</button>
            <button type="button" className="cf-tab" onClick={() => applyPreset("syn_flood")}>⚠ SYN Flood</button>
            <button type="button" className="cf-tab" onClick={() => applyPreset("udp_amp")}>⚠ UDP Amp</button>
            <button type="button" className="cf-tab" onClick={() => applyPreset("slowloris")}>⚠ Slowloris</button>
          </div>
          {error && <div className="alert-message error" style={{ marginBottom: 14 }}>{error}</div>}
          <form onSubmit={run}>
            <div className="form-grid">
              {FEATURE_NAMES.map((n) => (
                <div className="form-group" key={n}>
                  <label>{n}</label>
                  <input type="number" step="any" value={values[n]} onChange={(e) => setValues({ ...values, [n]: e.target.value })} />
                </div>
              ))}
            </div>
            <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap", marginTop: 18 }}>
              <select style={{ minWidth: 220 }} value={saveTo} onChange={(e) => setSaveTo(e.target.value)}>
                <option value="">Dry run (do not write to zone logs)</option>
                {websites.map((w) => <option key={w.id} value={w.id}>Save result to: {w.name}</option>)}
              </select>
              <button type="submit" className="primary-button" disabled={busy}>{busy ? "Analyzing…" : "⚡ Run 5-Model Stacking AI"}</button>
            </div>
          </form>

          {result && (
            <div className="prediction-result" style={{ marginTop: 22, padding: 22, borderRadius: 12, background: "var(--panel-2)", border: "1px solid var(--border)" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 16, flexWrap: "wrap" }}>
                <div className={`prediction-icon ${result.is_threat ? "danger" : ""}`}>{result.is_threat ? "⚠" : "✓"}</div>
                <div style={{ flex: 1 }}>
                  <div className="page-kicker">ENSEMBLE VERDICT · {result.attack_signature}</div>
                  <h2 style={{ margin: "4px 0" }}>{result.prediction}</h2>
                  <span style={{ fontSize: 12, color: "var(--muted)" }}>
                    Ensemble confidence: <strong>{result.confidence.toFixed(2)}%</strong> · Threat Probability: <strong>{result.threat_score}%</strong> · Consensus: <strong>{result.consensus}</strong>
                    {result.inference_ms != null && <> · Latency: <strong>{result.inference_ms}ms</strong></>}
                  </span>
                </div>
              </div>

              <div style={{ marginTop: 18 }}>
                <div className="page-kicker">INDEPENDENT LEVEL-0 MODEL VOTES</div>
                <div className="vote-grid">
                  {Object.entries(result.base_votes).map(([name, v]) => (
                    <div className="vote-card" key={name}>
                      <span style={{ fontSize: 10, color: "var(--muted)" }}>{name}</span>
                      <strong className={`vote-verdict ${v.label === "DDoS" ? "is-ddos" : ""}`}>{v.label}</strong>
                      <small style={{ color: "var(--muted)" }}>{v.confidence}% conf</small>
                    </div>
                  ))}
                </div>
              </div>

              {result.vector_probabilities && (
                <div style={{ marginTop: 18 }}>
                  <div className="page-kicker">MULTI-CLASS ATTACK VECTOR DISTRIBUTION</div>
                  <div style={{ display: "grid", gap: 6, marginTop: 8 }}>
                    {Object.entries(result.vector_probabilities)
                      .sort((a, b) => b[1] - a[1])
                      .map(([cls, pctVal]) => (
                        <div className="xai-row" key={cls}>
                          <span style={{ fontSize: 12 }}>{cls}</span>
                          <div className="xai-bar-track">
                            <div className={`xai-bar-fill ${cls === "Normal" ? "normal" : ""}`} style={{ width: `${Math.max(3, pctVal)}%` }} />
                          </div>
                          <span style={{ textAlign: "right", fontSize: 12, fontWeight: 700 }}>{pctVal}%</span>
                        </div>
                      ))}
                  </div>
                </div>
              )}

              {result.explanations?.length > 0 && (
                <div style={{ marginTop: 20 }}>
                  <div className="page-kicker">EXPLAINABLE AI (TOP CONTRIBUTING FEATURES)</div>
                  {result.explanations.map((x) => (
                    <div className="xai-row" key={x.feature}>
                      <span><strong>{x.feature}</strong><br /><small style={{ color: "var(--muted)" }}>Val: {x.value} (Normal avg: {x.normal_avg})</small></span>
                      <div className="xai-bar-track"><div className={`xai-bar-fill ${x.leans !== "DDoS" ? "normal" : ""}`} style={{ width: `${Math.max(6, Math.min(100, x.impact * 12))}%` }} /></div>
                      <span className={`xai-leans ${x.leans === "DDoS" ? "is-ddos" : ""}`}>→ {x.leans}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        <div className="panel">
          <div className="panel-header"><div><span className="page-kicker">BATCH INFERENCE</span><h2>CSV Capture Analyzer</h2></div></div>
          <p style={{ fontSize: 12, color: "var(--muted)", lineHeight: 1.6 }}>
            Upload any network flow CSV (up to 500 rows) to classify with the 5-Model Stacking Ensemble. If a <code>Label</code> column is included (like <a href="/sample-traffic.csv" download>sample-traffic.csv</a>), accuracy &amp; confusion matrix are scored automatically!
          </p>
          <form onSubmit={analyze} style={{ display: "grid", gap: 12, marginTop: 12 }}>
            <input type="file" accept=".csv" required onChange={(e) => setFile(e.target.files[0] || null)} style={{ padding: 10, border: "1px dashed var(--border)", borderRadius: 10 }} />
            <button type="submit" className="primary-button">Analyze CSV Flows</button>
          </form>
          {batch && (
            <div style={{ marginTop: 18 }}>
              <div className="stats-grid" style={{ gridTemplateColumns: "repeat(2,1fr)", gap: 10 }}>
                <div className="stat-card"><span className="stat-label">ANALYZED</span><strong>{batch.total}</strong></div>
                <div className="stat-card"><span className="stat-label">THREAT RATE</span><strong className="danger-text">{batch.threat_rate}%</strong></div>
                <div className="stat-card"><span className="stat-label">NORMAL</span><strong>{batch.benign}</strong></div>
                <div className="stat-card"><span className="stat-label">DDoS THREATS</span><strong className="danger-text">{batch.threats}</strong></div>
              </div>

              {batch.eval_summary && (
                <div style={{ marginTop: 12, padding: 12, borderRadius: 10, background: "var(--panel-2)", border: "1px solid var(--border)", fontSize: 12 }}>
                  <strong>Ground-Truth Evaluation:</strong> Accuracy <strong>{batch.eval_summary.accuracy}%</strong> · Precision <strong>{batch.eval_summary.precision}%</strong> · Recall <strong>{batch.eval_summary.recall}%</strong>
                </div>
              )}

              <button type="button" className="secondary-button sm-btn" style={{ marginTop: 10 }} onClick={exportBatchCsv}>⬇ Download Batch Results CSV</button>

              <div className="table-wrap" style={{ marginTop: 12, maxHeight: 300, overflow: "auto" }}>
                <table>
                  <thead><tr><th>#</th><th>Verdict</th>{batch.eval_summary && <th>Actual</th>}<th>Vector</th><th>Conf</th></tr></thead>
                  <tbody>{batch.rows.map((r) => (
                    <tr key={r.row}>
                      <td>{r.row}</td>
                      <td><span className={`status-badge ${r.is_threat ? "danger" : "normal"}`}>{r.prediction}</span></td>
                      {batch.eval_summary && <td>{r.actual || "—"}</td>}
                      <td>{r.attack_signature}</td>
                      <td>{r.confidence}%</td>
                    </tr>
                  ))}</tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      </div>
    </>
  );
}
