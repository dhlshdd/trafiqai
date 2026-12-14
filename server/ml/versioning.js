import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getDb } from "../db/database.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MODEL_DIR = path.join(__dirname, "model");
const SNAPSHOTS_DIR = process.env.TRAFIQ_DATA_DIR
  ? path.join(path.resolve(process.env.TRAFIQ_DATA_DIR), "model_snapshots")
  : path.join(MODEL_DIR, "snapshots");
const CLIENT_MODEL_DIR = path.resolve(__dirname, "../../src/ml/model");

export function ensureBaselineModelRun(metrics) {
  const db = getDb();
  const count = db.prepare("SELECT COUNT(*) AS c FROM model_runs").get().c;
  if (count > 0) return;

  fs.mkdirSync(SNAPSHOTS_DIR, { recursive: true });
  const versionTag = `v2.0.0-base`;
  const snapFile = path.join(SNAPSHOTS_DIR, `${versionTag}.json`);
  if (!fs.existsSync(snapFile)) {
    const bundle = fs.readFileSync(path.join(MODEL_DIR, "ensemble_model.json"), "utf8");
    fs.writeFileSync(snapFile, JSON.stringify({ bundle: JSON.parse(bundle), metrics }));
  }
  db.prepare(`
    INSERT INTO model_runs (versionTag, accuracy, precision, recall, f1Score, rocAuc, datasetRows, feedbackRows, snapshotPath, active, createdAt)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
  `).run(
    versionTag,
    metrics.accuracy,
    metrics.precision,
    metrics.recall,
    metrics.f1_score,
    metrics.roc_auc,
    metrics.dataset_rows,
    metrics.feedback_rows || 0,
    snapFile,
    metrics.trained_at || new Date().toISOString()
  );
}

export function saveModelRunSnapshot(ensembleBundle, metrics) {
  const db = getDb();
  fs.mkdirSync(SNAPSHOTS_DIR, { recursive: true });
  const nextSeq = db.prepare("SELECT COALESCE(MAX(id), 0) + 1 AS n FROM model_runs").get().n;
  const versionTag = `v2.${nextSeq}.0`;
  const snapFile = path.join(SNAPSHOTS_DIR, `${versionTag}.json`);
  fs.writeFileSync(snapFile, JSON.stringify({ bundle: ensembleBundle, metrics }));

  db.prepare("UPDATE model_runs SET active = 0").run();
  db.prepare(`
    INSERT INTO model_runs (versionTag, accuracy, precision, recall, f1Score, rocAuc, datasetRows, feedbackRows, snapshotPath, active, createdAt)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
  `).run(
    versionTag,
    metrics.accuracy,
    metrics.precision,
    metrics.recall,
    metrics.f1_score,
    metrics.roc_auc,
    metrics.dataset_rows,
    metrics.feedback_rows || 0,
    snapFile,
    metrics.trained_at || new Date().toISOString()
  );
  return versionTag;
}

export function listModelRuns() {
  const db = getDb();
  return db.prepare("SELECT id, versionTag, accuracy, precision, recall, f1Score, rocAuc, datasetRows, feedbackRows, active, createdAt FROM model_runs ORDER BY id DESC LIMIT 20").all()
    .map((r) => ({ ...r, active: !!r.active }));
}

export function rollbackToModelRun(versionTag) {
  const db = getDb();
  const row = db.prepare("SELECT * FROM model_runs WHERE versionTag = ?").get(versionTag);
  if (!row || !fs.existsSync(row.snapshotPath)) {
    throw new Error(`Model snapshot '${versionTag}' not found.`);
  }
  const snap = JSON.parse(fs.readFileSync(row.snapshotPath, "utf8"));
  for (const dir of [MODEL_DIR, CLIENT_MODEL_DIR]) {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "ensemble_model.json"), JSON.stringify(snap.bundle));
    fs.writeFileSync(path.join(dir, "metrics.json"), JSON.stringify(snap.metrics, null, 2));
  }
  db.prepare("UPDATE model_runs SET active = 0").run();
  db.prepare("UPDATE model_runs SET active = 1 WHERE id = ?").run(row.id);
  return snap.metrics;
}
