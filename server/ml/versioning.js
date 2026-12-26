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

export async function ensureBaselineModelRun(metrics) {
  const db = getDb();
  const row = await db.get(`SELECT COUNT(*) AS c FROM "model_runs"`);
  if (Number(row?.c || 0) > 0) return;

  fs.mkdirSync(SNAPSHOTS_DIR, { recursive: true });
  const versionTag = "v2.0.0-base";
  const snapFile = path.join(SNAPSHOTS_DIR, `${versionTag}.json`);
  const bundle = JSON.parse(fs.readFileSync(path.join(MODEL_DIR, "ensemble_model.json"), "utf8"));
  const snapPayload = JSON.stringify({ bundle, metrics });
  if (!fs.existsSync(snapFile)) {
    fs.writeFileSync(snapFile, snapPayload);
  }
  await db.run(
    `INSERT INTO "model_runs" ("versionTag", "accuracy", "precision", "recall", "f1Score", "rocAuc", "datasetRows", "feedbackRows", "snapshotPath", "snapshotJson", "active", "createdAt")
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`,
    versionTag,
    metrics.accuracy,
    metrics.precision,
    metrics.recall,
    metrics.f1_score,
    metrics.roc_auc,
    metrics.dataset_rows,
    metrics.feedback_rows || 0,
    snapFile,
    snapPayload,
    metrics.trained_at || new Date().toISOString()
  );
}

export async function saveModelRunSnapshot(ensembleBundle, metrics) {
  const db = getDb();
  fs.mkdirSync(SNAPSHOTS_DIR, { recursive: true });
  const seqRow = await db.get(`SELECT COALESCE(MAX("id"), 0) + 1 AS n FROM "model_runs"`);
  const nextSeq = Number(seqRow?.n || 1);
  const versionTag = `v2.${nextSeq}.0`;
  const snapFile = path.join(SNAPSHOTS_DIR, `${versionTag}.json`);
  const snapPayload = JSON.stringify({ bundle: ensembleBundle, metrics });
  fs.writeFileSync(snapFile, snapPayload);

  await db.run(`UPDATE "model_runs" SET "active" = 0`);
  await db.run(
    `INSERT INTO "model_runs" ("versionTag", "accuracy", "precision", "recall", "f1Score", "rocAuc", "datasetRows", "feedbackRows", "snapshotPath", "snapshotJson", "active", "createdAt")
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`,
    versionTag,
    metrics.accuracy,
    metrics.precision,
    metrics.recall,
    metrics.f1_score,
    metrics.roc_auc,
    metrics.dataset_rows,
    metrics.feedback_rows || 0,
    snapFile,
    snapPayload,
    metrics.trained_at || new Date().toISOString()
  );
  return versionTag;
}

export async function listModelRuns() {
  const db = getDb();
  const rows = await db.all(
    `SELECT "id", "versionTag", "accuracy", "precision", "recall", "f1Score", "rocAuc", "datasetRows", "feedbackRows", "active", "createdAt"
     FROM "model_runs" ORDER BY "id" DESC LIMIT 20`
  );
  return rows.map((r) => ({ ...r, active: !!r.active }));
}

export async function rollbackToModelRun(versionTag) {
  const db = getDb();
  const row = await db.get(`SELECT * FROM "model_runs" WHERE "versionTag" = ?`, versionTag);
  if (!row) {
    throw new Error(`Model snapshot '${versionTag}' not found.`);
  }
  let rawSnap = "";
  if (row.snapshotPath && fs.existsSync(row.snapshotPath)) {
    rawSnap = fs.readFileSync(row.snapshotPath, "utf8");
  } else if (row.snapshotJson) {
    rawSnap = row.snapshotJson;
  } else {
    throw new Error(`Model snapshot '${versionTag}' payload not found.`);
  }
  const snap = JSON.parse(rawSnap);
  for (const dir of [MODEL_DIR, CLIENT_MODEL_DIR]) {
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "ensemble_model.json"), JSON.stringify(snap.bundle));
    fs.writeFileSync(path.join(dir, "metrics.json"), JSON.stringify(snap.metrics, null, 2));
  }
  await db.run(`UPDATE "model_runs" SET "active" = 0`);
  await db.run(`UPDATE "model_runs" SET "active" = 1 WHERE "id" = ?`, row.id);
  return snap.metrics;
}
