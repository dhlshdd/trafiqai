import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import pg from "pg";
import { hashPassword } from "../utils/auth.js";

const { Pool, types } = pg;
// Return PostgreSQL BIGINT / INT8 counts and IDs as standard JS numbers (matching SQLite)
types.setTypeParser(20, (val) => (val === null ? null : Number(val)));

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DATA_DIR = process.env.TRAFIQ_DATA_DIR
  ? path.resolve(process.env.TRAFIQ_DATA_DIR)
  : path.resolve(__dirname, "../data");
export const DB_PATH = path.join(DATA_DIR, "trafiq.db");

let adapterInstance = null;
let initPromise = null;

function toPgSql(sql) {
  let out = "";
  let idx = 1;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < sql.length; i++) {
    const ch = sql[i];
    if (ch === "'" && !inDouble) {
      if (inSingle && sql[i + 1] === "'") {
        out += "''";
        i++;
        continue;
      }
      inSingle = !inSingle;
      out += ch;
    } else if (ch === '"' && !inSingle) {
      inDouble = !inDouble;
      out += ch;
    } else if (ch === "?" && !inSingle && !inDouble) {
      out += `$${idx++}`;
    } else {
      out += ch;
    }
  }
  return out;
}

function normalizeParams(params) {
  return params.map((v) => (v === undefined ? null : v));
}

function createPgQueryMethods(queryable) {
  return {
    isPostgres: true,
    backendLabel: "PostgreSQL",
    async get(sql, ...params) {
      const res = await queryable.query(toPgSql(sql), normalizeParams(params));
      return res.rows[0] || undefined;
    },
    async all(sql, ...params) {
      const res = await queryable.query(toPgSql(sql), normalizeParams(params));
      return res.rows;
    },
    async run(sql, ...params) {
      let pgSql = toPgSql(sql).trim();
      const isInsert = /^INSERT\s+INTO\s+/i.test(pgSql);
      const hasReturning = /\bRETURNING\b/i.test(pgSql);
      if (isInsert && !hasReturning) {
        pgSql = `${pgSql.replace(/;\s*$/, "")} RETURNING "id"`;
      }
      const res = await queryable.query(pgSql, normalizeParams(params));
      return {
        lastInsertRowid: res.rows?.[0]?.id ?? null,
        changes: res.rowCount ?? 0,
      };
    },
    async exec(sql) {
      await queryable.query(sql);
    },
  };
}

function createSqliteQueryMethods(sqlite) {
  return {
    isPostgres: false,
    backendLabel: "Node.js + SQLite (WAL)",
    async get(sql, ...params) {
      return sqlite.prepare(sql).get(...normalizeParams(params));
    },
    async all(sql, ...params) {
      return sqlite.prepare(sql).all(...normalizeParams(params));
    },
    async run(sql, ...params) {
      const info = sqlite.prepare(sql).run(...normalizeParams(params));
      return {
        lastInsertRowid: Number(info.lastInsertRowid || 0),
        changes: Number(info.changes || 0),
      };
    },
    async exec(sql) {
      sqlite.exec(sql);
    },
  };
}

function runSqliteMigrations(sqlite) {
  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      appliedAt TEXT NOT NULL
    );
  `);

  const applied = new Set(sqlite.prepare("SELECT version FROM schema_migrations").all().map((r) => r.version));

  const migrations = [
    {
      version: 1,
      name: "core_schema",
      up: () => {
        sqlite.exec(`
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

        const cols = sqlite.prepare("PRAGMA table_info(websites)").all().map((c) => c.name);
        if (!cols.includes("lastHealthStatus")) sqlite.exec("ALTER TABLE websites ADD COLUMN lastHealthStatus TEXT;");
        if (!cols.includes("lastLatencyMs")) sqlite.exec("ALTER TABLE websites ADD COLUMN lastLatencyMs INTEGER;");
        if (!cols.includes("lastCheckedAt")) sqlite.exec("ALTER TABLE websites ADD COLUMN lastCheckedAt TEXT;");
      },
    },
    {
      version: 2,
      name: "device_id_model_runs_and_alert_deliveries",
      up: () => {
        const logCols = sqlite.prepare("PRAGMA table_info(traffic_logs)").all().map((c) => c.name);
        if (!logCols.includes("deviceId")) {
          sqlite.exec("ALTER TABLE traffic_logs ADD COLUMN deviceId TEXT DEFAULT '';");
        }
        sqlite.exec(`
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
        const wCols = sqlite.prepare("PRAGMA table_info(websites)").all().map((c) => c.name);
        if (!wCols.includes("cloudflareZoneId")) sqlite.exec("ALTER TABLE websites ADD COLUMN cloudflareZoneId TEXT DEFAULT '';");
        if (!wCols.includes("cloudflareToken")) sqlite.exec("ALTER TABLE websites ADD COLUMN cloudflareToken TEXT DEFAULT '';");
        if (!wCols.includes("cloudflareSyncEnabled")) sqlite.exec("ALTER TABLE websites ADD COLUMN cloudflareSyncEnabled INTEGER NOT NULL DEFAULT 0;");

        const bCols = sqlite.prepare("PRAGMA table_info(blocked_ips)").all().map((c) => c.name);
        if (!bCols.includes("cfRuleId")) sqlite.exec("ALTER TABLE blocked_ips ADD COLUMN cfRuleId TEXT DEFAULT '';");
      },
    },
    {
      version: 4,
      name: "google_identity_link",
      up: () => {
        const cols = sqlite.prepare("PRAGMA table_info(users)").all().map((c) => c.name);
        if (!cols.includes("googleSub")) sqlite.exec("ALTER TABLE users ADD COLUMN googleSub TEXT;");
        sqlite.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_google_sub ON users(googleSub) WHERE googleSub IS NOT NULL;");
      },
    },
    {
      version: 5,
      name: "model_snapshot_json_storage",
      up: () => {
        const cols = sqlite.prepare("PRAGMA table_info(model_runs)").all().map((c) => c.name);
        if (!cols.includes("snapshotJson")) {
          sqlite.exec("ALTER TABLE model_runs ADD COLUMN snapshotJson TEXT DEFAULT '';");
        }
      },
    },
  ];

  for (const m of migrations) {
    if (applied.has(m.version)) continue;
    sqlite.exec("BEGIN IMMEDIATE;");
    try {
      m.up();
      sqlite.prepare("INSERT INTO schema_migrations (version, name, appliedAt) VALUES (?, ?, ?)").run(
        m.version,
        m.name,
        new Date().toISOString()
      );
      sqlite.exec("COMMIT;");
    } catch (err) {
      try { sqlite.exec("ROLLBACK;"); } catch {}
      throw err;
    }
  }
}

async function runPgMigrations(pool) {
  const client = await pool.connect();
  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS "schema_migrations" (
        "version" BIGINT PRIMARY KEY,
        "name" TEXT NOT NULL,
        "appliedAt" TEXT NOT NULL
      );
    `);
    const appliedRes = await client.query(`SELECT "version" FROM "schema_migrations"`);
    const applied = new Set(appliedRes.rows.map((r) => Number(r.version)));

    const migrations = [
      {
        version: 1,
        name: "core_schema",
        up: async () => {
          await client.query(`
            CREATE TABLE IF NOT EXISTS "users" (
              "id" BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
              "username" TEXT NOT NULL UNIQUE,
              "email" TEXT NOT NULL DEFAULT '',
              "passwordHash" TEXT NOT NULL,
              "isStaff" BIGINT NOT NULL DEFAULT 0,
              "isActive" BIGINT NOT NULL DEFAULT 1,
              "webhookUrl" TEXT NOT NULL DEFAULT '',
              "webhookEnabled" BIGINT NOT NULL DEFAULT 0,
              "dateJoined" TEXT NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS "idx_users_username_lower" ON "users" (LOWER("username"));
            CREATE TABLE IF NOT EXISTS "api_keys" (
              "id" BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
              "userId" BIGINT NOT NULL REFERENCES "users"("id") ON DELETE CASCADE,
              "name" TEXT NOT NULL,
              "prefix" TEXT NOT NULL,
              "keyHash" TEXT NOT NULL UNIQUE,
              "lastUsedAt" TEXT,
              "createdAt" TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS "websites" (
              "id" BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
              "ownerId" BIGINT NOT NULL REFERENCES "users"("id") ON DELETE CASCADE,
              "name" TEXT NOT NULL,
              "url" TEXT NOT NULL,
              "description" TEXT NOT NULL DEFAULT '',
              "status" TEXT NOT NULL DEFAULT 'PAUSED',
              "monitoringEnabled" BIGINT NOT NULL DEFAULT 0,
              "verificationStatus" TEXT NOT NULL DEFAULT 'PENDING',
              "verificationToken" TEXT NOT NULL UNIQUE,
              "securityLevel" TEXT NOT NULL DEFAULT 'MEDIUM',
              "underAttackMode" BIGINT NOT NULL DEFAULT 0,
              "autoMitigation" BIGINT NOT NULL DEFAULT 1,
              "emailAlertsEnabled" BIGINT NOT NULL DEFAULT 1,
              "proxyEnabled" BIGINT NOT NULL DEFAULT 1,
              "rateLimitRpm" BIGINT NOT NULL DEFAULT 120,
              "totalRequests" BIGINT NOT NULL DEFAULT 0,
              "benignRequests" BIGINT NOT NULL DEFAULT 0,
              "maliciousRequests" BIGINT NOT NULL DEFAULT 0,
              "lastSeen" TEXT,
              "lastAttackAt" TEXT,
              "lastAlertSentAt" TEXT,
              "lastHealthStatus" TEXT,
              "lastLatencyMs" BIGINT,
              "lastCheckedAt" TEXT,
              "createdAt" TEXT NOT NULL,
              "updatedAt" TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS "traffic_logs" (
              "id" BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
              "timestamp" TEXT NOT NULL,
              "websiteId" BIGINT REFERENCES "websites"("id") ON DELETE CASCADE,
              "sourceIp" TEXT NOT NULL,
              "destinationIp" TEXT NOT NULL DEFAULT '10.0.0.1',
              "protocol" TEXT NOT NULL DEFAULT 'HTTPS',
              "requestPath" TEXT NOT NULL DEFAULT '/',
              "country" TEXT NOT NULL DEFAULT 'Global',
              "attackType" TEXT NOT NULL DEFAULT '',
              "attackClass" TEXT NOT NULL DEFAULT 'Normal',
              "actionTaken" TEXT NOT NULL DEFAULT 'ALLOWED',
              "prediction" TEXT NOT NULL,
              "confidence" DOUBLE PRECISION NOT NULL DEFAULT 0,
              "threatScore" DOUBLE PRECISION NOT NULL DEFAULT 0,
              "consensus" TEXT NOT NULL DEFAULT '5/5',
              "featuresJson" TEXT,
              "feedbackLabel" TEXT,
              "createdById" BIGINT
            );
            CREATE INDEX IF NOT EXISTS "idx_logs_site_ts" ON "traffic_logs"("websiteId", "timestamp" DESC);
            CREATE INDEX IF NOT EXISTS "idx_logs_ts" ON "traffic_logs"("timestamp" DESC);
            CREATE INDEX IF NOT EXISTS "idx_logs_ip_ts" ON "traffic_logs"("websiteId", "sourceIp", "timestamp" DESC);
            CREATE TABLE IF NOT EXISTS "waf_rules" (
              "id" BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
              "websiteId" BIGINT NOT NULL REFERENCES "websites"("id") ON DELETE CASCADE,
              "name" TEXT NOT NULL,
              "ruleType" TEXT NOT NULL,
              "targetValue" TEXT NOT NULL,
              "action" TEXT NOT NULL,
              "hits" BIGINT NOT NULL DEFAULT 0,
              "enabled" BIGINT NOT NULL DEFAULT 1,
              "createdById" BIGINT,
              "createdAt" TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS "blocked_ips" (
              "id" BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
              "websiteId" BIGINT NOT NULL REFERENCES "websites"("id") ON DELETE CASCADE,
              "ipAddress" TEXT NOT NULL,
              "reason" TEXT NOT NULL DEFAULT '',
              "active" BIGINT NOT NULL DEFAULT 1,
              "expiresAt" TEXT,
              "createdById" BIGINT,
              "createdAt" TEXT NOT NULL,
              UNIQUE("websiteId", "ipAddress")
            );
            CREATE TABLE IF NOT EXISTS "incidents" (
              "id" BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
              "code" TEXT NOT NULL UNIQUE,
              "websiteId" BIGINT NOT NULL REFERENCES "websites"("id") ON DELETE CASCADE,
              "title" TEXT NOT NULL,
              "severity" TEXT NOT NULL DEFAULT 'HIGH',
              "status" TEXT NOT NULL DEFAULT 'OPEN',
              "attackVector" TEXT NOT NULL DEFAULT 'DDoS',
              "eventCount" BIGINT NOT NULL DEFAULT 1,
              "blockedCount" BIGINT NOT NULL DEFAULT 0,
              "peakScore" DOUBLE PRECISION NOT NULL DEFAULT 0,
              "topIp" TEXT NOT NULL DEFAULT '',
              "topCountry" TEXT NOT NULL DEFAULT 'Global',
              "mitigationSummary" TEXT NOT NULL DEFAULT '',
              "startedAt" TEXT NOT NULL,
              "lastSeenAt" TEXT NOT NULL,
              "resolvedAt" TEXT
            );
            CREATE TABLE IF NOT EXISTS "audit_logs" (
              "id" BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
              "userId" BIGINT,
              "action" TEXT NOT NULL,
              "ip" TEXT,
              "details" TEXT NOT NULL DEFAULT '',
              "timestamp" TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS "idx_audit_ts" ON "audit_logs"("timestamp" DESC);
            CREATE TABLE IF NOT EXISTS "ml_feedback" (
              "id" BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
              "logId" BIGINT REFERENCES "traffic_logs"("id") ON DELETE SET NULL,
              "userId" BIGINT,
              "originalPrediction" TEXT NOT NULL,
              "correctedLabel" TEXT NOT NULL,
              "correctedVector" TEXT NOT NULL DEFAULT 'Normal',
              "featuresJson" TEXT NOT NULL,
              "createdAt" TEXT NOT NULL
            );
          `);
        },
      },
      {
        version: 2,
        name: "device_id_model_runs_and_alert_deliveries",
        up: async () => {
          await client.query(`ALTER TABLE "traffic_logs" ADD COLUMN IF NOT EXISTS "deviceId" TEXT DEFAULT '';`);
          await client.query(`
            CREATE TABLE IF NOT EXISTS "model_runs" (
              "id" BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
              "versionTag" TEXT NOT NULL UNIQUE,
              "accuracy" DOUBLE PRECISION NOT NULL,
              "precision" DOUBLE PRECISION NOT NULL,
              "recall" DOUBLE PRECISION NOT NULL,
              "f1Score" DOUBLE PRECISION NOT NULL,
              "rocAuc" DOUBLE PRECISION NOT NULL,
              "datasetRows" BIGINT NOT NULL,
              "feedbackRows" BIGINT NOT NULL DEFAULT 0,
              "snapshotPath" TEXT NOT NULL,
              "active" BIGINT NOT NULL DEFAULT 0,
              "createdAt" TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS "alert_deliveries" (
              "id" BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
              "websiteId" BIGINT REFERENCES "websites"("id") ON DELETE CASCADE,
              "channel" TEXT NOT NULL,
              "target" TEXT NOT NULL,
              "subject" TEXT NOT NULL,
              "payloadJson" TEXT NOT NULL,
              "status" TEXT NOT NULL DEFAULT 'PENDING',
              "attempts" BIGINT NOT NULL DEFAULT 0,
              "maxAttempts" BIGINT NOT NULL DEFAULT 3,
              "lastError" TEXT DEFAULT '',
              "nextRetryAt" TEXT,
              "createdAt" TEXT NOT NULL,
              "deliveredAt" TEXT
            );
            CREATE INDEX IF NOT EXISTS "idx_alert_retry" ON "alert_deliveries"("status", "nextRetryAt");
          `);
        },
      },
      {
        version: 3,
        name: "cloudflare_edge_sync",
        up: async () => {
          await client.query(`ALTER TABLE "websites" ADD COLUMN IF NOT EXISTS "cloudflareZoneId" TEXT DEFAULT '';`);
          await client.query(`ALTER TABLE "websites" ADD COLUMN IF NOT EXISTS "cloudflareToken" TEXT DEFAULT '';`);
          await client.query(`ALTER TABLE "websites" ADD COLUMN IF NOT EXISTS "cloudflareSyncEnabled" BIGINT NOT NULL DEFAULT 0;`);
          await client.query(`ALTER TABLE "blocked_ips" ADD COLUMN IF NOT EXISTS "cfRuleId" TEXT DEFAULT '';`);
        },
      },
      {
        version: 4,
        name: "google_identity_link",
        up: async () => {
          await client.query(`ALTER TABLE "users" ADD COLUMN IF NOT EXISTS "googleSub" TEXT;`);
          await client.query(`CREATE UNIQUE INDEX IF NOT EXISTS "idx_users_google_sub" ON "users"("googleSub") WHERE "googleSub" IS NOT NULL;`);
        },
      },
      {
        version: 5,
        name: "model_snapshot_json_storage",
        up: async () => {
          await client.query(`ALTER TABLE "model_runs" ADD COLUMN IF NOT EXISTS "snapshotJson" TEXT DEFAULT '';`);
        },
      },
    ];

    for (const m of migrations) {
      if (applied.has(m.version)) continue;
      await client.query("BEGIN");
      try {
        await m.up();
        await client.query(
          `INSERT INTO "schema_migrations" ("version", "name", "appliedAt") VALUES ($1, $2, $3)`,
          [m.version, m.name, new Date().toISOString()]
        );
        await client.query("COMMIT");
      } catch (err) {
        try { await client.query("ROLLBACK"); } catch {}
        throw err;
      }
    }
  } finally {
    client.release();
  }
}

async function seedEnvAdminIfConfigured(db) {
  const row = await db.get(`SELECT COUNT(*) AS c FROM "users"`);
  if (Number(row?.c || 0) > 0) return;
  const adminUser = (process.env.TRAFIQ_ADMIN_USER || "").trim();
  const adminPass = process.env.TRAFIQ_ADMIN_PASSWORD || "";
  const adminEmail = (process.env.TRAFIQ_ADMIN_EMAIL || "").trim();
  if (adminUser && adminPass.length >= 8) {
    await db.run(
      `INSERT INTO "users" ("username", "email", "passwordHash", "isStaff", "isActive", "dateJoined")
       VALUES (?, ?, ?, 1, 1, ?)`,
      adminUser,
      adminEmail,
      hashPassword(adminPass),
      new Date().toISOString()
    );
  }
}

function resolvePgSsl(databaseUrl) {
  if (process.env.PGSSLMODE === "disable") return false;
  if (/sslmode=disable/i.test(databaseUrl)) return false;
  if (/localhost|127\.0\.0\.1/i.test(databaseUrl) && !/sslmode=require/i.test(databaseUrl)) return false;
  return { rejectUnauthorized: false };
}

export async function initDb() {
  if (adapterInstance) return adapterInstance;
  if (initPromise) return initPromise;

  initPromise = (async () => {
    const databaseUrl = (process.env.DATABASE_URL || "").trim();
    if (databaseUrl) {
      const pool = new Pool({
        connectionString: databaseUrl,
        ssl: resolvePgSsl(databaseUrl),
        max: Number(process.env.PG_POOL_MAX || 10),
        idleTimeoutMillis: 30_000,
        connectionTimeoutMillis: 10_000,
      });
      await runPgMigrations(pool);
      const base = createPgQueryMethods(pool);
      const adapter = {
        ...base,
        pool,
        async close() {
          await pool.end();
          adapterInstance = null;
          initPromise = null;
        },
        async transaction(fn) {
          const client = await pool.connect();
          try {
            await client.query("BEGIN");
            const tx = createPgQueryMethods(client);
            const out = await fn(tx);
            await client.query("COMMIT");
            return out;
          } catch (err) {
            try { await client.query("ROLLBACK"); } catch {}
            throw err;
          } finally {
            client.release();
          }
        },
      };
      await seedEnvAdminIfConfigured(adapter);
      adapterInstance = adapter;
      return adapter;
    }

    fs.mkdirSync(DATA_DIR, { recursive: true });
    const sqlite = new DatabaseSync(DB_PATH);
    sqlite.exec("PRAGMA journal_mode = WAL;");
    sqlite.exec("PRAGMA foreign_keys = ON;");
    sqlite.exec("PRAGMA busy_timeout = 5000;");
    runSqliteMigrations(sqlite);
    const base = createSqliteQueryMethods(sqlite);
    const adapter = {
      ...base,
      sqlite,
      async close() {
        sqlite.close();
        adapterInstance = null;
        initPromise = null;
      },
      async transaction(fn) {
        sqlite.exec("BEGIN IMMEDIATE;");
        try {
          const out = await fn(base);
          sqlite.exec("COMMIT;");
          return out;
        } catch (err) {
          try { sqlite.exec("ROLLBACK;"); } catch {}
          throw err;
        }
      },
    };
    await seedEnvAdminIfConfigured(adapter);
    adapterInstance = adapter;
    return adapter;
  })();

  return initPromise;
}

export function getDb() {
  if (!adapterInstance) {
    throw new Error("Database not initialized yet. Call await initDb() first.");
  }
  return adapterInstance;
}

export async function runInTransaction(fn) {
  const db = getDb();
  return db.transaction(fn);
}

export async function needsInitialSetup() {
  const db = getDb();
  const row = await db.get(`SELECT COUNT(*) AS c FROM "users" WHERE "isStaff" = 1`);
  return Number(row?.c || 0) === 0;
}

export async function resetDatabase() {
  const db = getDb();
  await db.exec(`
    DELETE FROM "alert_deliveries";
    DELETE FROM "model_runs";
    DELETE FROM "ml_feedback";
    DELETE FROM "audit_logs";
    DELETE FROM "incidents";
    DELETE FROM "blocked_ips";
    DELETE FROM "waf_rules";
    DELETE FROM "traffic_logs";
    DELETE FROM "websites";
    DELETE FROM "api_keys";
    DELETE FROM "users";
  `);
  await seedEnvAdminIfConfigured(db);
}
