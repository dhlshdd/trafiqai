import { useState } from "react";
import { api } from "../../api/client";
import { useApp } from "../../store/AppContext";
import { MODEL_METRICS } from "../../ml/predict";
import { Bar, PageHeader, Stat, fmtDateTime } from "../../components/ui";

const ARTIFACTS = ["ensemble_model.json", "feature_baseline.json", "metrics.json"];

function RocCurveSvg({ curve }) {
  if (!curve?.length) return null;
  const pts = curve.map((p) => `${(p.fpr * 220 + 20).toFixed(1)},${(150 - p.tpr * 130).toFixed(1)}`).join(" ");
  return (
    <svg viewBox="0 0 260 170" style={{ width: "100%", maxWidth: 320, background: "rgba(15,23,42,0.45)", borderRadius: 10, border: "1px solid var(--border)" }}>
      <line x1="20" y1="150" x2="240" y2="20" stroke="rgba(148,163,184,0.28)" strokeDasharray="4 4" />
      <polyline fill="none" stroke="#00e5ff" strokeWidth="2.5" points={pts} />
      <text x="24" y="164" fill="#94a3b8" fontSize="9">FPR 0.0</text>
      <text x="206" y="164" fill="#94a3b8" fontSize="9">1.0</text>
      <text x="4" y="24" fill="#94a3b8" fontSize="9">1.0</text>
    </svg>
  );
}

export default function AdminModelInfo() {
  const { mlMetrics, retrainModel, refreshAll, flash } = useApp();
  const m = mlMetrics || MODEL_METRICS;
  const cm = m.confusion_matrix;
  const versions = m.versions || [];
  const [nTrees, setNTrees] = useState(24);
  const [gbdtTrees, setGbdtTrees] = useState(28);
  const [mlpEpochs, setMlpEpochs] = useState(42);
  const [training, setTraining] = useState(false);

  const handleRetrain = async (e) => {
    e.preventDefault();
    setTraining(true);
    try {
      const next = await retrainModel({ nTrees, gbdtTrees, mlpEpochs });
      flash(`Ensemble retrained in ${next.training_ms}ms! Accuracy: ${next.accuracy}%, ROC-AUC: ${next.roc_auc}%`);
    } catch (err) {
      flash(err.message, "error");
    } finally {
      setTraining(false);
    }
  };

  const handleRollback = async (versionTag) => {
    if (!window.confirm(`Roll back live AI inference to ${versionTag}?`)) return;
    try {
      const res = await api.post("/api/ml/rollback", { versionTag });
      await refreshAll();
      flash(`Rolled back active AI model to ${versionTag} (${res.metrics.accuracy}% acc).`);
    } catch (err) {
      flash(err.message, "error");
    }
  };

  return (
    <>
      <PageHeader kicker="5-MODEL STACKING ENSEMBLE & ACTIVE LEARNING" title="AI Model & Training Metrics"
        right={m.accuracy != null && <span className="cf-cloud-pill">Active: {m.active_version || "v2.0.0"} · {m.accuracy}%</span>}>
        Random Forest + XGBoost-GBDT + KNN + RBF-SVM + MLP Neural Network stacked under a Logistic Meta-Classifier with versioned snapshots &amp; rollback.
      </PageHeader>
      <div className="stats-grid">
        <Stat label="ACCURACY" value={`${m.accuracy}%`} meta={`${m.cv_folds || 3}-Fold CV: ${m.cv_accuracy_mean ?? m.accuracy}% ± ${m.cv_accuracy_std ?? 0}%`} />
        <Stat label="PRECISION" value={`${m.precision}%`} meta={`Train: ${m.train_rows} · Test: ${m.test_rows}`} />
        <Stat label="RECALL" value={`${m.recall}%`} meta="Attack sensitivity" />
        <Stat label="F1 SCORE / AUC" value={`${m.f1_score}%`} meta={`ROC-AUC: ${m.roc_auc ?? "—"}%`} />
      </div>

      <div className="dashboard-grid">
        <div className="panel">
          <div className="panel-header"><div><span className="page-kicker">LEVEL-0 BASE MODELS</span><h2>Independent Estimator Scores</h2></div></div>
          {Object.entries(m.base_model_accuracy || {}).map(([name, score]) => {
            const det = m.base_model_details?.[name];
            const wt = m.meta_weights?.[name];
            return (
              <div style={{ marginBottom: 10 }} key={name}>
                <div className="xai-row">
                  <strong>{name}</strong>
                  <Bar value={score} />
                  <span style={{ textAlign: "right", fontWeight: 700 }}>{score}%</span>
                </div>
                {(det || wt != null) && (
                  <small style={{ color: "var(--muted)", fontSize: 10 }}>
                    {det ? `F1: ${det.f1_score}% · AUC: ${det.roc_auc}%` : ""} {wt != null ? `· Meta-Weight: ${wt}` : ""}
                  </small>
                )}
              </div>
            );
          })}
          {cm && (
            <div style={{ marginTop: 20 }}>
              <div className="page-kicker">CONFUSION MATRIX (Normal vs DDoS)</div>
              <div className="cm-grid">
                <div className="cm-cell"><span style={{ fontSize: 10, color: "var(--muted)" }}>True Normal</span><strong style={{ color: "#2ee59d" }}>{cm[0][0]}</strong></div>
                <div className="cm-cell"><span style={{ fontSize: 10, color: "var(--muted)" }}>False DDoS</span><strong style={{ color: "#fbbf24" }}>{cm[0][1]}</strong></div>
                <div className="cm-cell"><span style={{ fontSize: 10, color: "var(--muted)" }}>Missed DDoS</span><strong style={{ color: "#ff4d6d" }}>{cm[1][0]}</strong></div>
                <div className="cm-cell"><span style={{ fontSize: 10, color: "var(--muted)" }}>True DDoS</span><strong style={{ color: "#2ee59d" }}>{cm[1][1]}</strong></div>
              </div>
            </div>
          )}
        </div>

        <div className="panel wide-panel">
          <div className="panel-header"><div><span className="page-kicker">FEATURE RANKING (16 ENGINEERED + RAW)</span><h2>Top Selected Features</h2></div></div>
          {(m.feature_importances || []).slice(0, 12).map((f) => (
            <div className="xai-row" key={f.feature}><strong>{f.feature}</strong>
              <div className="xai-bar-track"><div className="xai-bar-fill" style={{ width: `${Math.max(5, Math.min(100, f.importance * 3))}%` }} /></div>
              <span style={{ textAlign: "right", fontWeight: 700 }}>{f.importance}%</span></div>
          ))}
        </div>
      </div>

      <div className="dashboard-grid" style={{ marginTop: 16 }}>
        <div className="panel">
          <div className="panel-header"><div><span className="page-kicker">ROC CURVE &amp; MULTI-CLASS VECTOR ACCURACY</span><h2>Diagnostics</h2></div></div>
          <RocCurveSvg curve={m.roc_curve} />
          <div style={{ marginTop: 14 }}>
            <div className="page-kicker">MULTI-CLASS PER-VECTOR ACCURACY</div>
            {Object.entries(m.vector_accuracy || {}).map(([cls, acc]) => (
              <div className="ratio-row" key={cls}><span>{cls}</span><strong>{acc}%</strong></div>
            ))}
          </div>
        </div>

        <div className="panel wide-panel">
          <div className="panel-header">
            <div><span className="page-kicker">ACTIVE LEARNING &amp; RETRAINING</span><h2>Retrain Stacking Ensemble Live</h2></div>
            <span className="cf-cloud-pill">Feedback Queue: {m.pending_feedback_count ?? m.feedback_rows ?? 0}</span>
          </div>
          <p style={{ fontSize: 12, color: "var(--muted)", marginBottom: 14 }}>
            Retrain all 5 base models, the Stacking Meta-Learner, and the Multi-Class Attack Vector Forest on the backend dataset + analyst feedback samples. Every retrain saves a versioned snapshot for instant rollback.
          </p>
          <form onSubmit={handleRetrain} style={{ display: "grid", gap: 12 }}>
            <div className="form-grid">
              <div className="form-group"><label>Random Forest Trees ({nTrees})</label><input type="range" min={12} max={40} value={nTrees} onChange={(e) => setNTrees(Number(e.target.value))} /></div>
              <div className="form-group"><label>GBDT / XGBoost Trees ({gbdtTrees})</label><input type="range" min={12} max={45} value={gbdtTrees} onChange={(e) => setGbdtTrees(Number(e.target.value))} /></div>
              <div className="form-group"><label>MLP Neural Net Epochs ({mlpEpochs})</label><input type="range" min={20} max={80} value={mlpEpochs} onChange={(e) => setMlpEpochs(Number(e.target.value))} /></div>
            </div>
            <button type="submit" className="primary-button" disabled={training}>{training ? "Training 5-Model Ensemble…" : "⚡ Retrain & Deploy Versioned Snapshot"}</button>
          </form>

          <div style={{ marginTop: 18 }}>
            <div className="page-kicker">MODEL VERSION REGISTRY &amp; ROLLBACK</div>
            <div className="table-wrap" style={{ marginTop: 8 }}>
              <table>
                <thead><tr><th>Version</th><th>Acc</th><th>F1</th><th>AUC</th><th>Feedback</th><th>Trained</th><th>Action</th></tr></thead>
                <tbody>
                  {versions.length ? versions.map((v) => (
                    <tr key={v.versionTag}>
                      <td><code>{v.versionTag}</code></td>
                      <td>{v.accuracy}%</td><td>{v.f1Score}%</td><td>{v.rocAuc}%</td><td>{v.feedbackRows}</td>
                      <td style={{ fontSize: 11 }}>{fmtDateTime(v.createdAt).slice(0, 16)}</td>
                      <td>
                        {v.active ? <span className="status-badge active">ACTIVE</span> : (
                          <button type="button" className="secondary-button sm-btn" onClick={() => handleRollback(v.versionTag)}>↺ Rollback</button>
                        )}
                      </td>
                    </tr>
                  )) : ARTIFACTS.map((f) => <tr key={f}><td><code>{f}</code></td><td colSpan={6}><span className="status-badge active">SYNCED</span></td></tr>)}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </>
  );
}
