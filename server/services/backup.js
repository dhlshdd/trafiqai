import fs from "node:fs";
import path from "node:path";
import { DATA_DIR, getDb } from "../db/database.js";

export const BACKUPS_DIR = path.join(DATA_DIR, "backups");
const MAX_BACKUPS = Math.max(1, Number(process.env.TRAFIQ_BACKUP_RETENTION_COUNT || 7));
const LOG_RETENTION_DAYS = Math.max(1, Number(process.env.TRAFIQ_LOG_RETENTION_DAYS || 30));
const AUDIT_RETENTION_DAYS = Math.max(7, Number(process.env.TRAFIQ_AUDIT_RETENTION_DAYS || 90));

export function listBackups() {
  fs.mkdirSync(BACKUPS_DIR, { recursive: true });
  return fs.readdirSync(BACKUPS_DIR)
    .filter((f) => f.endsWith(".db") || f.endsWith(".json"))
    .map((name) => {
      const stat = fs.statSync(path.join(BACKUPS_DIR, name));
      return { name, sizeBytes: stat.size, createdAt: stat.mtime.toISOString() };
    })
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export async function createHotBackup() {
  const db = getDb();
  fs.mkdirSync(BACKUPS_DIR, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");

  let filename;
  let dest;
  if (db.isPostgres) {
    filename = `trafiq-pg-backup-${stamp}.json`;
    dest = path.join(BACKUPS_DIR, filename);
    const tables = [
      "users", "api_keys", "websites", "traffic_logs", "waf_rules",
      "blocked_ips", "incidents", "audit_logs", "ml_feedback", "model_runs", "alert_deliveries",
    ];
    const snapshot = {
      exportedAt: new Date().toISOString(),
      backend: "PostgreSQL",
      tables: {},
    };
    for (const table of tables) {
      snapshot.tables[table] = await db.all(`SELECT * FROM "${table}" ORDER BY "id" ASC`);
    }
    fs.writeFileSync(dest, JSON.stringify(snapshot, null, 2));
  } else {
    filename = `trafiq-backup-${stamp}.db`;
    dest = path.join(BACKUPS_DIR, filename);
    // SQLite VACUUM INTO creates a clean, consistent, compacted hot snapshot without blocking WAL readers
    const escaped = dest.replace(/'/g, "''");
    await db.exec(`VACUUM INTO '${escaped}';`);
  }

  // Prune older backups beyond retention count
  const all = listBackups();
  for (const old of all.slice(MAX_BACKUPS)) {
    try { fs.unlinkSync(path.join(BACKUPS_DIR, old.name)); } catch { /* ignore */ }
  }
  return { name: filename, sizeBytes: fs.statSync(dest).size, createdAt: new Date().toISOString() };
}

export async function runDataRetentionCleanup() {
  const db = getDb();
  const logCutoff = new Date(Date.now() - LOG_RETENTION_DAYS * 86400_000).toISOString();
  const auditCutoff = new Date(Date.now() - AUDIT_RETENTION_DAYS * 86400_000).toISOString();
  const alertCutoff = new Date(Date.now() - 30 * 86400_000).toISOString();

  const logsDeleted = (await db.run(`DELETE FROM "traffic_logs" WHERE "timestamp" < ?`, logCutoff)).changes;
  const auditDeleted = (await db.run(`DELETE FROM "audit_logs" WHERE "timestamp" < ?`, auditCutoff)).changes;
  const alertsDeleted = (await db.run(
    `DELETE FROM "alert_deliveries" WHERE "createdAt" < ? AND "status" IN ('DELIVERED', 'FAILED')`,
    alertCutoff
  )).changes;

  return { logsDeleted, auditDeleted, alertsDeleted };
}

let maintenanceTimer = null;

export function startMaintenanceSchedule() {
  if (maintenanceTimer) return;
  // Run retention cleanup every 6 hours and automated hot backup every 24 hours
  let lastBackupAt = 0;
  const tick = async () => {
    try {
      await runDataRetentionCleanup();
      if (Date.now() - lastBackupAt >= 24 * 60 * 60 * 1000) {
        const existing = listBackups();
        if (!existing.length || Date.now() - new Date(existing[0].createdAt).getTime() >= 23 * 3600_000) {
          await createHotBackup();
        }
        lastBackupAt = Date.now();
      }
    } catch { /* ignore background schedule errors */ }
  };
  setTimeout(tick, 10_000).unref();
  maintenanceTimer = setInterval(tick, 6 * 60 * 60 * 1000);
  maintenanceTimer.unref();
}
