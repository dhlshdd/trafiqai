import os from "node:os";
import { getDb } from "../db/database.js";
import { getAlertStats } from "./alertQueue.js";
import { listBackups } from "./backup.js";

const MAX_SAMPLES = 300;
const apiSamples = [];
const aiSamples = [];
let totalRequests = 0;
let totalErrors = 0;

export function recordApiTiming(ms, statusCode) {
  totalRequests += 1;
  if (statusCode >= 500) totalErrors += 1;
  apiSamples.push(ms);
  if (apiSamples.length > MAX_SAMPLES) apiSamples.shift();
}

export function recordInferenceTiming(ms) {
  aiSamples.push(ms);
  if (aiSamples.length > MAX_SAMPLES) aiSamples.shift();
}

function percentile(arr, p) {
  if (!arr.length) return 0;
  const sorted = [...arr].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return Math.round(sorted[idx] * 100) / 100;
}

export async function getAiDriftMetrics() {
  const db = getDb();
  const recentLogs = await db.all(`SELECT "confidence", "prediction" FROM "traffic_logs" ORDER BY "id" DESC LIMIT 200`);
  const avgConfidence = recentLogs.length
    ? Math.round((recentLogs.reduce((a, b) => a + Number(b.confidence || 0), 0) / recentLogs.length) * 100) / 100
    : null;
  const lowConfCount = recentLogs.filter((r) => Number(r.confidence || 0) < 70).length;
  const feedbackCount = Number((await db.get(`SELECT COUNT(*) AS c FROM "ml_feedback"`)).c || 0);
  const totalLogged = Number((await db.get(`SELECT COUNT(*) AS c FROM "traffic_logs"`)).c || 0);
  const driftDetected = (avgConfidence !== null && avgConfidence < 82) || (recentLogs.length >= 20 && lowConfCount / recentLogs.length > 0.2);

  return {
    sampledFlows: recentLogs.length,
    avgConfidence,
    lowConfidenceRate: recentLogs.length ? Math.round((lowConfCount / recentLogs.length) * 1000) / 10 : 0,
    feedbackCount,
    totalLogged,
    status: driftDetected ? "DRIFT_WARNING" : "HEALTHY",
  };
}

export async function getObservabilitySnapshot() {
  const mem = process.memoryUsage();
  const cpus = os.cpus()?.length || 1;
  const load = os.loadavg()[0] || 0;
  const [drift, alerts] = await Promise.all([getAiDriftMetrics(), getAlertStats()]);

  return {
    process: {
      uptimeSec: Math.round(process.uptime()),
      nodeVersion: process.version,
      heapUsedMb: Math.round((mem.heapUsed / 1024 / 1024) * 10) / 10,
      rssMb: Math.round((mem.rss / 1024 / 1024) * 10) / 10,
      cpuCount: cpus,
      loadAvg1m: Math.round(load * 100) / 100,
    },
    api: {
      totalRequests,
      totalErrors,
      p50Ms: percentile(apiSamples, 50),
      p95Ms: percentile(apiSamples, 95),
    },
    ai: {
      inferenceCount: aiSamples.length,
      p50Ms: percentile(aiSamples, 50),
      p95Ms: percentile(aiSamples, 95),
      drift,
    },
    alerts,
    backups: listBackups(),
  };
}
