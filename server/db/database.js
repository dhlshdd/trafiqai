import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { hashPassword } from "../utils/auth.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DATA_DIR = process.env.TRAFIQ_DATA_DIR
  ? path.resolve(process.env.TRAFIQ_DATA_DIR)
  : path.resolve(__dirname, "../data");
export const DB_PATH = path.join(DATA_DIR, "trafiq.db");

let dbInstance = null;

export function getDb() {
  if (dbInstance) return dbInstance;
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const db = new DatabaseSync(DB_PATH);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec("PRAGMA foreign_keys = ON;");
  db.exec("PRAGMA busy_timeout = 5000;");
  runMigrations(db);
  seedEnvAdminIfConfigured(db);
  dbInstance = db;
  return db;
}

export function runInTransaction(fn) {
  const db = getDb();
  db.exec("BEGIN IMMEDIATE;");
  try {
    const out = fn(db);
    db.exec("COMMIT;");
    return out;
  } catch (err) {
    try { db.exec("ROLLBACK;"); } catch { /* ignore */ }
    throw err;
  }
}

function runMigrations(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      appliedAt TEXT NOT NULL
    );
  `);

  const applied = new Set(db.prepare("SELECT version FROM schema_migrations").all().map((r) => r.version));

  const migrations = [
    {
      version: 1,
      name: "core_schema",
      up: () => {
        db.exec(`
          CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            email TEXT NOT NULL DEFAULT '',
            passwordHash TEXT NOT NULL,
            isStaff INTEGER NOT NULL DEFAULT 0,
            isActive INTEGER NOT NULL DEFAULT 1,
            webhookUrl TEXT NOT NULL DEFAULT '',
            webhookEnabled INTEGER NOT NULL DEFAULT 0,
            dateJoined TEXT NOT NULL
          );
          CREATE TABLE IF NOT EXISTS api_keys (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            userId INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            prefix TEXT NOT NULL,
            keyHash TEXT NOT NULL UNIQUE,
            lastUsedAt TEXT,
            createdAt TEXT NOT NULL
          );
          CREATE TABLE IF NOT EXISTS websites (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ownerId INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            url TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'PAUSED',
            monitoringEnabled INTEGER NOT NULL DEFAULT 0,
            verificationStatus TEXT NOT NULL DEFAULT 'PENDING',
            verificationToken TEXT NOT NULL UNIQUE,
            securityLevel TEXT NOT NULL DEFAULT 'MEDIUM',
            underAttackMode INTEGER NOT NULL DEFAULT 0,
            autoMitigation INTEGER NOT NULL DEFAULT 1,
            emailAlertsEnabled INTEGER NOT NULL DEFAULT 1,
            proxyEnabled INTEGER NOT NULL DEFAULT 1,
            rateLimitRpm INTEGER NOT NULL DEFAULT 120,
            totalRequests INTEGER NOT NULL DEFAULT 0,
            benignRequests INTEGER NOT NULL DEFAULT 0,
            maliciousRequests INTEGER NOT NULL DEFAULT 0,
            lastSeen TEXT,
            lastAttackAt TEXT,
            lastAlertSentAt TEXT,
            lastHealthStatus TEXT,
            lastLatencyMs INTEGER,
            lastCheckedAt TEXT,
            createdAt TEXT NOT NULL,
            updatedAt TEXT NOT NULL
          );
          CREATE TABLE IF NOT EXISTS traffic_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            websiteId INTEGER REFERENCES websites(id) ON DELETE CASCADE,
            sourceIp TEXT NOT NULL,
            destinationIp TEXT NOT NULL DEFAULT '10.0.0.1',
            protocol TEXT NOT NULL DEFAULT 'HTTPS',
            requestPath TEXT NOT NULL DEFAULT '/',
            country TEXT NOT NULL DEFAULT 'Global',
            attackType TEXT NOT NULL DEFAULT '',
            attackClass TEXT NOT NULL DEFAULT 'Normal',
            actionTaken TEXT NOT NULL DEFAULT 'ALLOWED',
            prediction TEXT NOT NULL,
            confidence REAL NOT NULL DEFAULT 0,
            threatScore REAL NOT NULL DEFAULT 0,
            consensus TEXT NOT NULL DEFAULT '5/5',
            featuresJson TEXT,
            feedbackLabel TEXT,
            createdById INTEGER
          );
          CREATE INDEX IF NOT EXISTS idx_logs_site_ts ON traffic_logs(websiteId, timestamp DESC);
          CREATE INDEX IF NOT EXISTS idx_logs_ts ON traffic_logs(timestamp DESC);
          CREATE INDEX IF NOT EXISTS idx_logs_ip_ts ON traffic_logs(websiteId, sourceIp, timestamp DESC);
          CREATE TABLE IF NOT EXISTS waf_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            websiteId INTEGER NOT NULL REFERENCES websites(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            ruleType TEXT NOT NULL,
            targetValue TEXT NOT NULL,
            action TEXT NOT NULL,
            hits INTEGER NOT NULL DEFAULT 0,
            enabled INTEGER NOT NULL DEFAULT 1,
            createdById INTEGER,
            createdAt TEXT NOT NULL
          );
          CREATE TABLE IF NOT EXISTS blocked_ips (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            websiteId INTEGER NOT NULL REFERENCES websites(id) ON DELETE CASCADE,
            ipAddress TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            active INTEGER NOT NULL DEFAULT 1,
            expiresAt TEXT,
            createdById INTEGER,
            createdAt TEXT NOT NULL,
            UNIQUE(websiteId, ipAddress)
          );
          CREATE TABLE IF NOT EXISTS incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT NOT NULL UNIQUE,
            websiteId INTEGER NOT NULL REFERENCES websites(id) ON DELETE CASCADE,
            title TEXT NOT NULL,
            severity TEXT NOT NULL DEFAULT 'HIGH',
            status TEXT NOT NULL DEFAULT 'OPEN',
            attackVector TEXT NOT NULL DEFAULT 'DDoS',
            eventCount INTEGER NOT NULL DEFAULT 1,
            blockedCount INTEGER NOT NULL DEFAULT 0,
            peakScore REAL NOT NULL DEFAULT 0,
            topIp TEXT NOT NULL DEFAULT '',
            topCountry TEXT NOT NULL DEFAULT 'Global',
            mitigationSummary TEXT NOT NULL DEFAULT '',
            startedAt TEXT NOT NULL,
            lastSeenAt TEXT NOT NULL,
            resolvedAt TEXT
          );
          CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            userId INTEGER,
            action TEXT NOT NULL,
            ip TEXT,
            details TEXT NOT NULL DEFAULT '',
            timestamp TEXT NOT NULL
          );
          CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(timestamp DESC);
          CREATE TABLE IF NOT EXISTS ml_feedback (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            logId INTEGER REFERENCES traffic_logs(id) ON DELETE SET NULL,
            userId INTEGER,
            originalPrediction TEXT NOT NULL,
            correctedLabel TEXT NOT NULL,
            correctedVector TEXT NOT NULL DEFAULT 'Normal',
            featuresJson TEXT NOT NULL,
            createdAt TEXT NOT NULL
          );
        `);

        const cols = db.prepare("PRAGMA table_info(websites)").all().map((c) => c.name);
        if (!cols.includes("lastHealthStatus")) db.exec("ALTER TABLE websites ADD COLUMN lastHealthStatus TEXT;");
        if (!cols.includes("lastLatencyMs")) db.exec("ALTER TABLE websites ADD COLUMN lastLatencyMs INTEGER;");
        if (!cols.includes("lastCheckedAt")) db.exec("ALTER TABLE websites ADD COLUMN lastCheckedAt TEXT;");
      },
    },
    {
      version: 2,
      name: "device_id_model_runs_and_alert_deliveries",
      up: () => {
        const logCols = db.prepare("PRAGMA table_info(traffic_logs)").all().map((c) => c.name);
        if (!logCols.includes("deviceId")) {
          db.exec("ALTER TABLE traffic_logs ADD COLUMN deviceId TEXT DEFAULT '';");
        }
        db.exec(`
          CREATE TABLE IF NOT EXISTS model_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            versionTag TEXT NOT NULL UNIQUE,
            accuracy REAL NOT NULL,
            precision REAL NOT NULL,
            recall REAL NOT NULL,
            f1Score REAL NOT NULL,
            rocAuc REAL NOT NULL,
            datasetRows INTEGER NOT NULL,
            feedbackRows INTEGER NOT NULL DEFAULT 0,
            snapshotPath TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 0,
            createdAt TEXT NOT NULL
          );
          CREATE TABLE IF NOT EXISTS alert_deliveries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            websiteId INTEGER REFERENCES websites(id) ON DELETE CASCADE,
            channel TEXT NOT NULL,
            target TEXT NOT NULL,
            subject TEXT NOT NULL,
            payloadJson TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'PENDING',
            attempts INTEGER NOT NULL DEFAULT 0,
            maxAttempts INTEGER NOT NULL DEFAULT 3,
            lastError TEXT DEFAULT '',
            nextRetryAt TEXT,
            createdAt TEXT NOT NULL,
            deliveredAt TEXT
          );
          CREATE INDEX IF NOT EXISTS idx_alert_retry ON alert_deliveries(status, nextRetryAt);
        `);
      },
    },
    {
      version: 3,
      name: "cloudflare_edge_sync",
      up: () => {
        const wCols = db.prepare("PRAGMA table_info(websites)").all().map((c) => c.name);
        if (!wCols.includes("cloudflareZoneId")) db.exec("ALTER TABLE websites ADD COLUMN cloudflareZoneId TEXT DEFAULT '';");
        if (!wCols.includes("cloudflareToken")) db.exec("ALTER TABLE websites ADD COLUMN cloudflareToken TEXT DEFAULT '';");
        if (!wCols.includes("cloudflareSyncEnabled")) db.exec("ALTER TABLE websites ADD COLUMN cloudflareSyncEnabled INTEGER NOT NULL DEFAULT 0;");

        const bCols = db.prepare("PRAGMA table_info(blocked_ips)").all().map((c) => c.name);
        if (!bCols.includes("cfRuleId")) db.exec("ALTER TABLE blocked_ips ADD COLUMN cfRuleId TEXT DEFAULT '';");
      },
    },
    {
      version: 4,
      name: "google_identity_link",
      up: () => {
        const cols = db.prepare("PRAGMA table_info(users)").all().map((c) => c.name);
        if (!cols.includes("googleSub")) db.exec("ALTER TABLE users ADD COLUMN googleSub TEXT");
        db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_sub ON users(googleSub) WHERE googleSub IS NOT NULL");
      },
    },
  ];

  for (const m of migrations) {
    if (applied.has(m.version)) continue;
    db.exec("BEGIN IMMEDIATE;");
    try {
      m.up();
      db.prepare("INSERT INTO schema_migrations (version, name, appliedAt) VALUES (?, ?, ?)").run(
        m.version,
        m.name,
        new Date().toISOString()
      );
      db.exec("COMMIT;");
    } catch (err) {
      try { db.exec("ROLLBACK;"); } catch {}
      throw err;
    }
  }
}

function seedEnvAdminIfConfigured(db) {
  const count = db.prepare("SELECT COUNT(*) AS c FROM users").get().c;
  if (count > 0) return;
  const adminUser = (process.env.TRAFIQ_ADMIN_USER || "").trim();
  const adminPass = process.env.TRAFIQ_ADMIN_PASSWORD || "";
  const adminEmail = (process.env.TRAFIQ_ADMIN_EMAIL || "").trim();
  if (adminUser && adminPass.length >= 8) {
    db.prepare(`
      INSERT INTO users (username, email, passwordHash, isStaff, isActive, dateJoined)
      VALUES (?, ?, ?, 1, 1, ?)
    `).run(adminUser, adminEmail, hashPassword(adminPass), new Date().toISOString());
  }
}

export function needsInitialSetup() {
  const db = getDb();
  return db.prepare("SELECT COUNT(*) AS c FROM users WHERE isStaff = 1").get().c === 0;
}

export function resetDatabase() {
  const db = getDb();
  db.exec(`
    DELETE FROM alert_deliveries;
    DELETE FROM model_runs;
    DELETE FROM ml_feedback;
    DELETE FROM audit_logs;
    DELETE FROM incidents;
    DELETE FROM blocked_ips;
    DELETE FROM waf_rules;
    DELETE FROM traffic_logs;
    DELETE FROM websites;
    DELETE FROM api_keys;
    DELETE FROM users;
  `);
  seedEnvAdminIfConfigured(db);
}
