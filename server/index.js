import http from "node:http";
import { OAuth2Client } from "google-auth-library";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getDb, initDb, needsInitialSetup, resetDatabase } from "./db/database.js";
import {
  checkAuthRateLimit, checkRateLimit, hashApiKey, hashPassword, isEnvJwtSecret,
  randomHex, signBeaconToken, signToken, verifyBeaconSignature, verifyPassword, verifyToken,
} from "./utils/auth.js";
import { COUNTRY_COORDS, extractClientIp, probeWebsiteHealth, validateIpOrCidr, verifyWebsiteOwnershipServer } from "./utils/network.js";
import { computeFeaturesFromBeacon, dispatchAlert, expireTimedBlocks, recordFlowEvent, writeAudit } from "./services/mitigation.js";
import { startAlertRetryWorker } from "./services/alertQueue.js";
import { BACKUPS_DIR, createHotBackup, startMaintenanceSchedule } from "./services/backup.js";
import { pushCloudflareBlock, removeCloudflareBlock, testCloudflareZone } from "./services/cloudflare.js";
import { isSmtpConfigured } from "./services/mailer.js";
import { getObservabilitySnapshot, recordApiTiming } from "./services/observability.js";
import { addSseClient } from "./services/sse.js";
import { getMetrics, predictFlow, reloadModels } from "./ml/predict.js";
import { trainAllModels } from "./ml/train.js";
import { ensureBaselineModelRun, listModelRuns, rollbackToModelRun, saveModelRunSnapshot } from "./ml/versioning.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DIST_DIR = path.resolve(__dirname, "../dist");
const PORT = Number(process.env.PORT || 4000);
const FORCE_HTTPS = process.env.FORCE_HTTPS === "true";
const MIN = 60 * 1000;
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || "";
const googleOAuthClient = GOOGLE_CLIENT_ID ? new OAuth2Client(GOOGLE_CLIENT_ID) : null;
const ALLOWED_ORIGINS = (process.env.TRAFIQ_ALLOWED_ORIGINS || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

function sanitizeUser(u) {
  if (!u) return null;
  return {
    id: Number(u.id),
    username: u.username,
    email: u.email,
    isStaff: !!Number(u.isStaff),
    isActive: !!Number(u.isActive),
    webhookUrl: u.webhookUrl || "",
    webhookEnabled: !!Number(u.webhookEnabled),
    dateJoined: u.dateJoined,
  };
}

function hydrateWebsite(w) {
  if (!w) return null;
  const { cloudflareToken, ...rest } = w;
  return {
    ...rest,
    id: Number(w.id),
    ownerId: Number(w.ownerId),
    rateLimitRpm: Number(w.rateLimitRpm),
    totalRequests: Number(w.totalRequests || 0),
    benignRequests: Number(w.benignRequests || 0),
    maliciousRequests: Number(w.maliciousRequests || 0),
    monitoringEnabled: !!Number(w.monitoringEnabled),
    underAttackMode: !!Number(w.underAttackMode),
    autoMitigation: !!Number(w.autoMitigation),
    emailAlertsEnabled: !!Number(w.emailAlertsEnabled),
    proxyEnabled: !!Number(w.proxyEnabled),
    cloudflareSyncEnabled: !!Number(w.cloudflareSyncEnabled),
    cloudflareConfigured: !!(w.cloudflareZoneId && cloudflareToken),
  };
}

function securityHeaders(req, res, { allowAnyCors = false } = {}) {
  const origin = req.headers.origin;
  if (allowAnyCors) {
    res.setHeader("Access-Control-Allow-Origin", origin || "*");
  } else if (origin && (!ALLOWED_ORIGINS.length || ALLOWED_ORIGINS.includes(origin))) {
    res.setHeader("Access-Control-Allow-Origin", origin);
  }
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Website-Token, X-API-Key");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (req.headers["x-forwarded-proto"] === "https") {
    res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
}

function json(req, res, status, data, opts = {}) {
  securityHeaders(req, res, opts);
  if (opts.retryAfterSec) res.setHeader("Retry-After", String(opts.retryAfterSec));
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(data));
}

function readBody(req, maxBytes = 4 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error("Payload too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      const raw = Buffer.concat(chunks).toString("utf8");
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error("Invalid JSON body"));
      }
    });
    req.on("error", reject);
  });
}

async function getAuthUser(req, urlObj) {
  const db = getDb();
  const auth = req.headers.authorization || "";
  const rawToken = auth.startsWith("Bearer ") ? auth.slice(7).trim() : (urlObj.searchParams.get("token") || "");
  if (rawToken) {
    const payload = verifyToken(rawToken);
    if (payload) {
      const user = await db.get(`SELECT * FROM "users" WHERE "id" = ? AND "isActive" = 1`, payload.sub);
      if (user) return user;
    }
  }
  const apiKey = req.headers["x-api-key"];
  if (apiKey) {
    const row = await db.get(`SELECT * FROM "api_keys" WHERE "keyHash" = ?`, hashApiKey(apiKey));
    if (row) {
      await db.run(`UPDATE "api_keys" SET "lastUsedAt" = ? WHERE "id" = ?`, new Date().toISOString(), row.id);
      const user = await db.get(`SELECT * FROM "users" WHERE "id" = ? AND "isActive" = 1`, row.userId);
      if (user) return user;
    }
  }
  return null;
}

async function requireAuth(req, res, urlObj, adminOnly = false) {
  const user = await getAuthUser(req, urlObj);
  if (!user) {
    json(req, res, 401, { error: "Authentication required." });
    return null;
  }
  if (adminOnly && !Number(user.isStaff)) {
    json(req, res, 403, { error: "Administrator privileges required." });
    return null;
  }
  return user;
}

async function scopedWebsiteIds(db, user) {
  if (Number(user.isStaff)) {
    return (await db.all(`SELECT "id" FROM "websites"`)).map((r) => Number(r.id));
  }
  return (await db.all(`SELECT "id" FROM "websites" WHERE "ownerId" = ?`, user.id)).map((r) => Number(r.id));
}

function canAccessWebsite(user, website) {
  return !!(user && website && (Number(user.isStaff) || Number(website.ownerId) === Number(user.id)));
}

function parseCsvLine(line) {
  const out = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') { cur += '"'; i++; }
      else inQuotes = !inQuotes;
    } else if (ch === "," && !inQuotes) {
      out.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  out.push(cur.trim());
  return out;
}

async function buildLiveStats(db, user, websiteId = null) {
  await expireTimedBlocks();
  const websites = (Number(user.isStaff)
    ? await db.all(`SELECT * FROM "websites" ORDER BY "id" DESC`)
    : await db.all(`SELECT * FROM "websites" WHERE "ownerId" = ? ORDER BY "id" DESC`, user.id)
  ).map(hydrateWebsite);

  const selected = websiteId ? websites.find((w) => w.id === Number(websiteId)) || null : null;
  const ids = selected ? [selected.id] : websites.map((w) => w.id);

  const emptyStats = {
    website: selected,
    active_users: 0,
    requests: 0,
    requests_per_second: 0,
    traffic_volume: 0,
    threats: 0,
    recent_threats: 0,
    blocked: 0,
    monitoring_active: false,
    under_attack_mode: false,
    threat_condition: "STANDBY",
    recent_logs: [],
  };
  if (!ids.length && !Number(user.isStaff)) return emptyStats;

  const now = Date.now();
  const ts1m = new Date(now - MIN).toISOString();
  const ts2m = new Date(now - 2 * MIN).toISOString();
  const ts1h = new Date(now - 60 * MIN).toISOString();

  const whereSite = selected
    ? `"websiteId" = ${Number(selected.id)}`
    : Number(user.isStaff)
      ? "1=1"
      : `"websiteId" IN (${ids.map(Number).join(",")})`;

  const req1m = Number((await db.get(`SELECT COUNT(*) AS c FROM "traffic_logs" WHERE ${whereSite} AND "timestamp" >= ?`, ts1m))?.c || 0);
  const hourRows = await db.all(`SELECT "sourceIp", "prediction" FROM "traffic_logs" WHERE ${whereSite} AND "timestamp" >= ?`, ts1h);
  const recentThreats = Number((await db.get(`SELECT COUNT(*) AS c FROM "traffic_logs" WHERE ${whereSite} AND "prediction" = 'DDoS' AND "timestamp" >= ?`, ts2m))?.c || 0);
  const activeUsers = new Set(hourRows.map((r) => r.sourceIp).filter(Boolean)).size;
  const threats = hourRows.filter((r) => r.prediction === "DDoS").length;
  const blocked = Number((await db.get(`SELECT COUNT(*) AS c FROM "blocked_ips" WHERE ${whereSite} AND "active" = 1`))?.c || 0);
  const recentLogs = await db.all(`SELECT * FROM "traffic_logs" WHERE ${whereSite} ORDER BY "id" DESC LIMIT 15`);

  const monitoringActive = selected
    ? selected.monitoringEnabled && selected.status === "ACTIVE"
    : websites.some((w) => w.monitoringEnabled && w.status === "ACTIVE");
  const underAttack = selected
    ? selected.underAttackMode
    : websites.some((w) => w.underAttackMode);

  const condition = recentThreats > 0 || underAttack ? "THREAT" : monitoringActive ? "NORMAL" : "STANDBY";

  return {
    website: selected,
    active_users: activeUsers,
    requests: req1m,
    requests_per_second: Math.round((req1m / 60) * 100) / 100,
    traffic_volume: hourRows.length,
    threats,
    recent_threats: recentThreats,
    blocked,
    monitoring_active: monitoringActive,
    under_attack_mode: underAttack,
    threat_condition: condition,
    recent_logs: recentLogs,
  };
}

async function handleApi(req, res, urlObj) {
  const db = getDb();
  const { pathname } = urlObj;
  const method = req.method;
  const isTelemetryPublic = pathname === "/api/ingest" || pathname === "/api/beacon.js";

  if (method === "OPTIONS") {
    securityHeaders(req, res, { allowAnyCors: isTelemetryPublic });
    res.writeHead(204);
    return res.end();
  }

  // ---------- SIGNED EMBEDDABLE EDGE BEACON SCRIPT ----------
  if (method === "GET" && pathname === "/api/beacon.js") {
    const token = String(urlObj.searchParams.get("token") || "").replace(/[^a-fA-F0-9]/g, "");
    const ts = Date.now();
    const sig = token ? signBeaconToken(token, ts) : "";
    const proto = req.headers["x-forwarded-proto"] || "http";
    const host = req.headers.host || `localhost:${PORT}`;
    const ingestUrl = `${proto}://${host}/api/ingest`;
    const script = `(function(){
  if(!${JSON.stringify(token)}) return;
  function getDevId(){
    try{
      var k='tq_dev_id';
      var v=localStorage.getItem(k);
      if(!v){ v='d_'+Math.random().toString(36).slice(2)+Date.now().toString(36); localStorage.setItem(k,v); }
      return v;
    }catch(e){ return ''; }
  }
  function send(){
    try{
      var nav = performance && performance.getEntriesByType ? performance.getEntriesByType('navigation')[0] : null;
      var dur = nav && nav.responseEnd ? Math.max(20, Math.round(nav.responseEnd - nav.requestStart)) : 120;
      var bytes = nav && nav.transferSize ? Math.max(120, nav.transferSize) : 640;
      var payload = JSON.stringify({
        websiteToken: ${JSON.stringify(token)},
        beaconTs: ${ts},
        beaconSig: ${JSON.stringify(sig)},
        deviceId: getDevId(),
        protocol: location.protocol === 'https:' ? 'HTTPS' : 'HTTP',
        requestPath: location.pathname + location.search,
        duration_ms: dur,
        bytes: bytes
      });
      if(navigator.sendBeacon){
        var blob = new Blob([payload], {type:'application/json'});
        navigator.sendBeacon(${JSON.stringify(ingestUrl)}, blob);
      } else {
        fetch(${JSON.stringify(ingestUrl)}, {method:'POST',headers:{'Content-Type':'application/json'},body:payload,keepalive:true});
      }
    }catch(e){}
  }
  if(document.readyState==='complete') send(); else window.addEventListener('load', send);
})();`;
    securityHeaders(req, res, { allowAnyCors: true });
    res.writeHead(200, { "Content-Type": "application/javascript; charset=utf-8", "Cache-Control": "public, max-age=300" });
    return res.end(script);
  }

  // ---------- HEALTH & PUBLIC OVERVIEW ----------
  if (method === "GET" && pathname === "/api/health") {
    const metrics = getMetrics();
    const runs = await listModelRuns();
    return json(req, res, 200, {
      ok: true,
      backend: db.backendLabel,
      dbEngine: db.isPostgres ? "postgres" : "sqlite",
      modelVersion: runs[0]?.versionTag || "v2.0.0-base",
      accuracy: metrics.accuracy,
      smtpConfigured: isSmtpConfigured(),
      envJwtSecret: isEnvJwtSecret(),
      strictCors: ALLOWED_ORIGINS.length > 0,
      forceHttps: FORCE_HTTPS,
      uptimeSec: Math.round(process.uptime()),
      ts: new Date().toISOString(),
    });
  }

  if (method === "GET" && pathname === "/api/public/overview") {
    await expireTimedBlocks();
    const now = Date.now();
    const ts1m = new Date(now - MIN).toISOString();
    const ts2m = new Date(now - 2 * MIN).toISOString();
    const ts1h = new Date(now - 60 * MIN).toISOString();
    const ts24h = new Date(now - 24 * 60 * MIN).toISOString();

    const websites = await db.all(
      `SELECT "id", "name", "status", "monitoringEnabled", "verificationStatus", "underAttackMode" FROM "websites"`
    );
    const active = websites.filter((w) => Number(w.monitoringEnabled) && w.status === "ACTIVE" && w.verificationStatus === "VERIFIED").length;
    const underAttack = websites.filter((w) => Number(w.underAttackMode)).length;
    const hourCount = Number((await db.get(`SELECT COUNT(*) AS c FROM "traffic_logs" WHERE "timestamp" >= ?`, ts1h))?.c || 0);
    const threats1m = Number((await db.get(`SELECT COUNT(*) AS c FROM "traffic_logs" WHERE "prediction" = 'DDoS' AND "timestamp" >= ?`, ts1m))?.c || 0);
    const recentThreats = Number((await db.get(`SELECT COUNT(*) AS c FROM "traffic_logs" WHERE "prediction" = 'DDoS' AND "timestamp" >= ?`, ts2m))?.c || 0);
    const threatsToday = Number((await db.get(`SELECT COUNT(*) AS c FROM "traffic_logs" WHERE "prediction" = 'DDoS' AND "timestamp" >= ?`, ts24h))?.c || 0);
    const blocked = Number((await db.get(`SELECT COUNT(*) AS c FROM "blocked_ips" WHERE "active" = 1`))?.c || 0);
    const events = await db.all(`
      SELECT l."id", l."timestamp", l."websiteId", w."name" AS "websiteName", l."attackType", l."country", l."prediction", l."actionTaken"
      FROM "traffic_logs" l LEFT JOIN "websites" w ON w."id" = l."websiteId"
      ORDER BY l."id" DESC LIMIT 10
    `);
    const threatArcs = (await db.all(`
      SELECT "country", COUNT(*) AS count FROM "traffic_logs"
      WHERE "prediction" = 'DDoS' AND "timestamp" >= ?
      GROUP BY "country" ORDER BY count DESC LIMIT 8
    `, ts1h)).map((r) => ({ country: r.country, count: Number(r.count || 0), ...(COUNTRY_COORDS[r.country] || COUNTRY_COORDS.Global) }));

    const cond = recentThreats > 0 || underAttack > 0 ? "THREAT" : active > 0 ? "NORMAL" : "STANDBY";
    return json(req, res, 200, {
      active_zones: active,
      total_websites: websites.length,
      under_attack_zones: underAttack,
      traffic_1h: hourCount,
      threats_1m: threats1m,
      threats_today: threatsToday,
      blocked_ips: blocked,
      condition: cond,
      accuracy: getMetrics().accuracy,
      events,
      threat_arcs: threatArcs,
    });
  }

  // ---------- SSE STREAM ----------
  if (method === "GET" && pathname === "/api/stream") {
    const user = await getAuthUser(req, urlObj);
    if (!user) return json(req, res, 401, { error: "Unauthorized stream" });
    securityHeaders(req, res);
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache",
      Connection: "keep-alive",
    });
    const remove = addSseClient(res, sanitizeUser(user));
    const keepAlive = setInterval(() => {
      try { res.write(": keepalive\n\n"); } catch { /* ignore */ }
    }, 15000);
    req.on("close", () => {
      clearInterval(keepAlive);
      remove();
    });
    return;
  }

  // ---------- INITIAL SETUP & AUTH ----------
  if (method === "GET" && pathname === "/api/auth/setup-status") {
    return json(req, res, 200, { needsSetup: await needsInitialSetup() });
  }

  if (method === "POST" && pathname === "/api/auth/setup") {
    if (!(await needsInitialSetup())) {
      return json(req, res, 403, { error: "Administrator setup has already been completed." });
    }
    const body = await readBody(req);
    const name = String(body.username || "").trim();
    const email = String(body.email || "").trim();
    const password = String(body.password || "");
    if (!/^[\w.@+-]{3,150}$/.test(name)) {
      return json(req, res, 400, { error: "Username must be 3–150 letters, digits or @/./+/-/_ characters." });
    }
    if (password.length < 10) {
      return json(req, res, 400, { error: "Administrator password must be at least 10 characters." });
    }
    const now = new Date().toISOString();
    const info = await db.run(
      `INSERT INTO "users" ("username", "email", "passwordHash", "isStaff", "isActive", "dateJoined")
       VALUES (?, ?, ?, 1, 1, ?)`,
      name,
      email,
      hashPassword(password),
      now
    );
    const u = sanitizeUser(await db.get(`SELECT * FROM "users" WHERE "id" = ?`, info.lastInsertRowid));
    await writeAudit(u.id, "INITIAL_ADMIN_CREATED", u.username, extractClientIp(req));
    return json(req, res, 201, { token: signToken(u), user: u });
  }

  if (method === "POST" && pathname === "/api/auth/login") {
    const clientIp = extractClientIp(req);
    if (!checkAuthRateLimit(clientIp)) {
      return json(req, res, 429, { error: "Too many login attempts. Please wait a few minutes and try again." }, { retryAfterSec: 300 });
    }
    const body = await readBody(req);
    const username = String(body.username || "").trim();
    const password = String(body.password || "");
    const u = await db.get(`SELECT * FROM "users" WHERE LOWER("username") = LOWER(?)`, username);
    if (!u || !Number(u.isActive) || !verifyPassword(password, u.passwordHash)) {
      await writeAudit(null, "LOGIN_FAILED", username, clientIp);
      return json(req, res, 401, { error: "Invalid username or password." });
    }
    const clean = sanitizeUser(u);
    await writeAudit(clean.id, "LOGIN", clean.username, clientIp);
    return json(req, res, 200, { token: signToken(clean), user: clean });
  }

  if (method === "POST" && pathname === "/api/auth/register") {
    const clientIp = extractClientIp(req);
    if (!checkAuthRateLimit(clientIp)) {
      return json(req, res, 429, { error: "Too many registration attempts. Please try again later." }, { retryAfterSec: 300 });
    }
    const body = await readBody(req);
    const name = String(body.username || "").trim();
    const email = String(body.email || "").trim();
    const password = String(body.password || "");
    if (!/^[\w.@+-]{3,150}$/.test(name)) {
      return json(req, res, 400, { error: "Username must be 3–150 letters, digits or @/./+/-/_ characters." });
    }
    if (password.length < 8) {
      return json(req, res, 400, { error: "Password must contain at least 8 characters." });
    }
    if (await db.get(`SELECT "id" FROM "users" WHERE LOWER("username") = LOWER(?)`, name)) {
      return json(req, res, 409, { error: "A user with that username already exists." });
    }
    const now = new Date().toISOString();
    const info = await db.run(
      `INSERT INTO "users" ("username", "email", "passwordHash", "isStaff", "isActive", "dateJoined")
       VALUES (?, ?, ?, 0, 1, ?)`,
      name,
      email,
      hashPassword(password),
      now
    );
    const u = sanitizeUser(await db.get(`SELECT * FROM "users" WHERE "id" = ?`, info.lastInsertRowid));
    await writeAudit(u.id, "REGISTER", u.username, clientIp);
    return json(req, res, 201, { token: signToken(u), user: u });
  }

  if (method === "POST" && pathname === "/api/auth/google") {
    if (!googleOAuthClient) return json(req, res, 503, { error: "Google sign-in is not configured on the backend yet." });
    const clientIp = extractClientIp(req);
    if (!checkAuthRateLimit(clientIp)) {
      return json(req, res, 429, { error: "Too many sign-in attempts. Please wait and try again." }, { retryAfterSec: 300 });
    }
    const body = await readBody(req);
    const credential = String(body.credential || "");
    if (!credential || credential.length > 12000) return json(req, res, 400, { error: "A valid Google credential is required." });
    let payload;
    try {
      const ticket = await googleOAuthClient.verifyIdToken({ idToken: credential, audience: GOOGLE_CLIENT_ID });
      payload = ticket.getPayload();
    } catch {
      return json(req, res, 401, { error: "Google sign-in could not be verified. Please try again." });
    }
    if (!payload?.sub || !payload.email || payload.email_verified !== true) {
      return json(req, res, 401, { error: "Google must provide a verified email address." });
    }

    const googleSub = String(payload.sub);
    const email = String(payload.email).trim().toLowerCase();
    let u = await db.get(`SELECT * FROM "users" WHERE "googleSub" = ?`, googleSub);
    if (!u) {
      // Link only by Google's verified email; existing administrator roles remain unchanged.
      u = await db.get(`SELECT * FROM "users" WHERE LOWER("email") = ? ORDER BY "isStaff" DESC, "id" ASC LIMIT 1`, email);
      if (u) {
        if (u.googleSub && u.googleSub !== googleSub) {
          return json(req, res, 409, { error: "This email is already linked to a different Google account." });
        }
        await db.run(`UPDATE "users" SET "googleSub" = ? WHERE "id" = ?`, googleSub, u.id);
        u = await db.get(`SELECT * FROM "users" WHERE "id" = ?`, u.id);
      } else {
        const base = String(payload.name || email.split("@")[0] || "google-user")
          .normalize("NFKD").replace(/[^a-zA-Z0-9_.@+-]/g, "").slice(0, 120) || "google-user";
        let username = base;
        while (await db.get(`SELECT "id" FROM "users" WHERE LOWER("username") = LOWER(?)`, username)) {
          username = `${base.slice(0, 140)}_${randomHex(3)}`;
        }
        const info = await db.run(
          `INSERT INTO "users" ("username", "email", "passwordHash", "isStaff", "isActive", "dateJoined", "googleSub")
           VALUES (?, ?, ?, 0, 1, ?, ?)`,
          username,
          email,
          hashPassword(randomHex(32)),
          new Date().toISOString(),
          googleSub
        );
        u = await db.get(`SELECT * FROM "users" WHERE "id" = ?`, info.lastInsertRowid);
        await writeAudit(u.id, "GOOGLE_REGISTER", u.username, clientIp);
      }
    }
    if (!u || !Number(u.isActive)) return json(req, res, 403, { error: "This trafiQ account is disabled. Contact an administrator." });
    const clean = sanitizeUser(u);
    await writeAudit(clean.id, "GOOGLE_LOGIN", clean.username, clientIp);
    return json(req, res, 200, { token: signToken(clean), user: clean });
  }

  if (method === "GET" && pathname === "/api/auth/me") {
    const user = await requireAuth(req, res, urlObj);
    if (!user) return;
    const clean = sanitizeUser(user);
    return json(req, res, 200, { user: clean, token: signToken(clean) });
  }

  if (method === "PUT" && pathname === "/api/auth/profile") {
    const user = await requireAuth(req, res, urlObj);
    if (!user) return;
    const body = await readBody(req);
    const username = String(body.username ?? user.username).trim();
    const email = String(body.email ?? user.email).trim();
    const webhookUrl = String(body.webhookUrl ?? user.webhookUrl).trim();
    const webhookEnabled = body.webhookEnabled !== undefined ? (body.webhookEnabled ? 1 : 0) : Number(user.webhookEnabled);
    if (!/^[A-Za-z0-9_.-]{3,24}$/.test(username)) {
      return json(req, res, 400, { error: "Username must be 3–24 characters and use only letters, numbers, dots, underscores or hyphens." });
    }
    const existingUsername = await db.get(`SELECT "id" FROM "users" WHERE LOWER("username") = LOWER(?) AND "id" <> ?`, username, user.id);
    if (existingUsername) {
      return json(req, res, 409, { error: "That username is already in use. Choose another one." });
    }
    if (webhookUrl && !/^https?:\/\//i.test(webhookUrl)) {
      return json(req, res, 400, { error: "Webhook URL must start with http:// or https://" });
    }
    await db.run(
      `UPDATE "users" SET "username" = ?, "email" = ?, "webhookUrl" = ?, "webhookEnabled" = ? WHERE "id" = ?`,
      username,
      email,
      webhookUrl,
      webhookEnabled,
      user.id
    );
    await writeAudit(user.id, "PROFILE_UPDATED", `username=${username}; email=${email}`);
    const updated = await db.get(`SELECT * FROM "users" WHERE "id" = ?`, user.id);
    return json(req, res, 200, { user: sanitizeUser(updated) });
  }

  if (method === "POST" && pathname === "/api/auth/password") {
    const user = await requireAuth(req, res, urlObj);
    if (!user) return;
    const body = await readBody(req);
    if (!verifyPassword(body.currentPassword || "", user.passwordHash)) {
      return json(req, res, 400, { error: "Current password is incorrect." });
    }
    if (String(body.newPassword || "").length < 8) {
      return json(req, res, 400, { error: "New password must be at least 8 characters." });
    }
    await db.run(`UPDATE "users" SET "passwordHash" = ? WHERE "id" = ?`, hashPassword(body.newPassword), user.id);
    await writeAudit(user.id, "PASSWORD_CHANGED", user.username);
    return json(req, res, 200, { ok: true });
  }

  if (method === "GET" && pathname === "/api/auth/api-keys") {
    const user = await requireAuth(req, res, urlObj);
    if (!user) return;
    const keys = await db.all(
      `SELECT "id", "name", "prefix", "lastUsedAt", "createdAt" FROM "api_keys" WHERE "userId" = ? ORDER BY "id" DESC`,
      user.id
    );
    return json(req, res, 200, { keys });
  }

  if (method === "POST" && pathname === "/api/auth/api-keys") {
    const user = await requireAuth(req, res, urlObj);
    if (!user) return;
    const body = await readBody(req);
    const name = String(body.name || "Edge Integration Key").trim().slice(0, 80);
    const rawKey = `tq_${randomHex(20)}`;
    const prefix = rawKey.slice(0, 11);
    const now = new Date().toISOString();
    const info = await db.run(
      `INSERT INTO "api_keys" ("userId", "name", "prefix", "keyHash", "createdAt") VALUES (?, ?, ?, ?, ?)`,
      user.id,
      name,
      prefix,
      hashApiKey(rawKey),
      now
    );
    await writeAudit(user.id, "API_KEY_CREATED", name);
    return json(req, res, 201, { id: info.lastInsertRowid, name, prefix, rawKey, createdAt: now });
  }

  if (method === "DELETE" && pathname.startsWith("/api/auth/api-keys/")) {
    const user = await requireAuth(req, res, urlObj);
    if (!user) return;
    const id = Number(pathname.split("/").pop());
    await db.run(`DELETE FROM "api_keys" WHERE "id" = ? AND "userId" = ?`, id, user.id);
    return json(req, res, 200, { ok: true });
  }

  // ---------- WEBSITES (ZONES) ----------
  if (method === "GET" && pathname === "/api/websites") {
    const user = await requireAuth(req, res, urlObj);
    if (!user) return;
    const rows = (Number(user.isStaff)
      ? await db.all(`SELECT * FROM "websites" ORDER BY "id" DESC`)
      : await db.all(`SELECT * FROM "websites" WHERE "ownerId" = ? ORDER BY "id" DESC`, user.id)
    ).map(hydrateWebsite);
    return json(req, res, 200, { websites: rows });
  }

  if (method === "POST" && pathname === "/api/websites") {
    const user = await requireAuth(req, res, urlObj);
    if (!user) return;
    const body = await readBody(req);
    const name = String(body.name || "").trim();
    let urlStr = String(body.url || "").trim();
    if (!name) return json(req, res, 400, { error: "Website name is required." });
    if (!/^https?:\/\//i.test(urlStr)) return json(req, res, 400, { error: "Website URL must start with http:// or https://" });
    urlStr = urlStr.replace(/\/+$/, "");
    const now = new Date().toISOString();
    const token = randomHex(24);
    const info = await db.run(
      `INSERT INTO "websites" ("ownerId", "name", "url", "description", "verificationToken", "createdAt", "updatedAt")
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      user.id,
      name,
      urlStr,
      String(body.description || ""),
      token,
      now,
      now
    );
    const website = hydrateWebsite(await db.get(`SELECT * FROM "websites" WHERE "id" = ?`, info.lastInsertRowid));
    await writeAudit(user.id, "WEBSITE_ADDED", website.name);
    return json(req, res, 201, { website });
  }

  const siteMatch = pathname.match(/^\/api\/websites\/(\d+)(\/[a-z-]+)?$/);
  if (siteMatch) {
    const user = await requireAuth(req, res, urlObj);
    if (!user) return;
    const siteId = Number(siteMatch[1]);
    const action = siteMatch[2] || "";
    const site = await db.get(`SELECT * FROM "websites" WHERE "id" = ?`, siteId);
    if (!site) return json(req, res, 404, { error: "Website not found." });
    if (!canAccessWebsite(user, site)) return json(req, res, 403, { error: "Forbidden." });

    if (method === "GET" && !action) {
      return json(req, res, 200, { website: hydrateWebsite(site) });
    }

    if (method === "PATCH" && !action) {
      const body = await readBody(req);
      const allowed = [
        "securityLevel", "rateLimitRpm", "proxyEnabled", "autoMitigation", "emailAlertsEnabled",
        "underAttackMode", "monitoringEnabled", "status", "name", "description",
        "cloudflareZoneId", "cloudflareSyncEnabled",
      ];
      const updates = [];
      const params = [];
      for (const k of allowed) {
        if (body[k] === undefined) continue;
        updates.push(`"${k}" = ?`);
        params.push(typeof body[k] === "boolean" ? (body[k] ? 1 : 0) : body[k]);
      }
      if (body.cloudflareToken && String(body.cloudflareToken).trim()) {
        updates.push(`"cloudflareToken" = ?`);
        params.push(String(body.cloudflareToken).trim());
      }
      if (updates.length) {
        updates.push(`"updatedAt" = ?`);
        params.push(new Date().toISOString(), siteId);
        await db.run(`UPDATE "websites" SET ${updates.join(", ")} WHERE "id" = ?`, ...params);
        await writeAudit(user.id, body.auditAction || "WEBSITE_UPDATED", body.auditDetails || site.name);
      }
      return json(req, res, 200, { website: hydrateWebsite(await db.get(`SELECT * FROM "websites" WHERE "id" = ?`, siteId)) });
    }

    if (method === "DELETE" && !action) {
      await db.run(`DELETE FROM "websites" WHERE "id" = ?`, siteId);
      await writeAudit(user.id, "WEBSITE_DELETED", site.name);
      return json(req, res, 200, { ok: true });
    }

    if (method === "POST" && action === "/verify") {
      const [ok, message] = await verifyWebsiteOwnershipServer(site);
      if (ok) {
        await db.run(`UPDATE "websites" SET "verificationStatus" = 'VERIFIED', "updatedAt" = ? WHERE "id" = ?`, new Date().toISOString(), siteId);
        await writeAudit(user.id, "WEBSITE_VERIFIED", site.name);
      }
      return json(req, res, 200, { ok, message, website: hydrateWebsite(await db.get(`SELECT * FROM "websites" WHERE "id" = ?`, siteId)) });
    }

    if (method === "POST" && action === "/probe") {
      const probe = await probeWebsiteHealth(site);
      await db.run(
        `UPDATE "websites" SET "lastHealthStatus" = ?, "lastLatencyMs" = ?, "lastCheckedAt" = ? WHERE "id" = ?`,
        probe.statusLabel,
        probe.latencyMs,
        probe.checkedAt,
        siteId
      );
      await writeAudit(user.id, "ORIGIN_HEALTH_PROBED", `${site.name}: ${probe.statusLabel} (${probe.latencyMs}ms)`);
      return json(req, res, 200, { probe, website: hydrateWebsite(await db.get(`SELECT * FROM "websites" WHERE "id" = ?`, siteId)) });
    }

    if (method === "POST" && action === "/test-alert") {
      const [ok, message] = await dispatchAlert(site, { isTest: true });
      return json(req, res, 200, { ok, message });
    }

    if (method === "POST" && action === "/cloudflare-test") {
      try {
        const body = await readBody(req);
        const zoneId = String(body.cloudflareZoneId || site.cloudflareZoneId || "").trim();
        const apiToken = String(body.cloudflareToken || site.cloudflareToken || "").trim();
        const cfZone = await testCloudflareZone(zoneId, apiToken);
        await writeAudit(user.id, "CF_CONNECTION_VERIFIED", `${site.name} -> ${cfZone.name} (${cfZone.status})`);
        return json(req, res, 200, { ok: true, zone: cfZone, message: `Connected to Cloudflare zone "${cfZone.name}" (${cfZone.status}).` });
      } catch (err) {
        return json(req, res, 400, { ok: false, error: err.message });
      }
    }
  }

  // ---------- LIVE STATS & ANALYTICS ----------
  if (method === "GET" && pathname === "/api/stats/live") {
    const user = await requireAuth(req, urlObj);
    if (!user) return;
    const websiteId = urlObj.searchParams.get("websiteId");
    return json(req, res, 200, await buildLiveStats(db, user, websiteId));
  }

  const analyticsMatch = pathname.match(/^\/api\/analytics\/(\d+)$/);
  if (method === "GET" && analyticsMatch) {
    const user = await requireAuth(req, urlObj);
    if (!user) return;
    const siteId = Number(analyticsMatch[1]);
    const site = await db.get(`SELECT * FROM "websites" WHERE "id" = ?`, siteId);
    if (!site || !canAccessWebsite(user, site)) return json(req, res, 404, { error: "Website not found." });

    const ranges = { "1h": 3600e3, "6h": 6 * 3600e3, "24h": 86400e3, "7d": 7 * 86400e3, "30d": 30 * 86400e3 };
    const rangeKey = urlObj.searchParams.get("range") || "24h";
    const spanMs = ranges[rangeKey] || ranges["24h"];
    const sinceIso = new Date(Date.now() - spanMs).toISOString();

    const rows = await db.all(`SELECT * FROM "traffic_logs" WHERE "websiteId" = ? AND "timestamp" >= ? ORDER BY "timestamp" ASC`, siteId, sinceIso);
    const total = rows.length;
    const malicious = rows.filter((r) => r.prediction === "DDoS").length;
    const blocked = Number((await db.get(`SELECT COUNT(*) AS c FROM "blocked_ips" WHERE "websiteId" = ? AND "active" = 1`, siteId))?.c || 0);

    const bucketsCount = 16;
    const startTs = Date.now() - spanMs;
    const bucketMs = spanMs / bucketsCount;
    const buckets = Array.from({ length: bucketsCount }, (_, i) => ({
      label: new Date(startTs + i * bucketMs).toISOString().slice(11, 16),
      normal: 0,
      threat: 0,
    }));
    for (const r of rows) {
      const idx = Math.min(bucketsCount - 1, Math.max(0, Math.floor((new Date(r.timestamp).getTime() - startTs) / bucketMs)));
      if (r.prediction === "DDoS") buckets[idx].threat++;
      else buckets[idx].normal++;
    }

    const tally = (fn) => {
      const map = new Map();
      for (const r of rows) {
        const k = fn(r);
        if (k) map.set(k, (map.get(k) || 0) + 1);
      }
      return [...map.entries()].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count).slice(0, 6);
    };

    return json(req, res, 200, {
      website: hydrateWebsite(site),
      range: rangeKey,
      total,
      benign: total - malicious,
      malicious,
      blocked,
      buckets,
      breakdown: tally((r) => (r.prediction === "DDoS" ? r.attackType || "DDoS" : null)),
      protocols: tally((r) => r.protocol),
      topIps: tally((r) => (r.prediction === "DDoS" ? r.sourceIp : null)),
      topPaths: tally((r) => r.requestPath),
      live: await buildLiveStats(db, user, siteId),
    });
  }

  // ---------- TRAFFIC LOGS & FEEDBACK ----------
  if (method === "GET" && pathname === "/api/logs") {
    const user = await requireAuth(req, urlObj);
    if (!user) return;
    const limit = Math.min(Number(urlObj.searchParams.get("limit")) || 300, 1000);
    const verdict = urlObj.searchParams.get("verdict") || "";
    const search = (urlObj.searchParams.get("search") || "").trim().toLowerCase();
    const websiteId = urlObj.searchParams.get("websiteId");
    const ids = await scopedWebsiteIds(db, user);
    if (!ids.length && !Number(user.isStaff)) return json(req, res, 200, { logs: [] });

    const whereParts = [];
    const params = [];
    if (websiteId) {
      whereParts.push(`l."websiteId" = ?`);
      params.push(Number(websiteId));
    } else if (!Number(user.isStaff)) {
      whereParts.push(`l."websiteId" IN (${ids.map(Number).join(",")})`);
    }
    if (verdict === "MALICIOUS") whereParts.push(`l."prediction" = 'DDoS'`);
    else if (verdict === "NORMAL") whereParts.push(`l."prediction" = 'Normal'`);

    const whereSql = whereParts.length ? `WHERE ${whereParts.join(" AND ")}` : "";
    let logs = await db.all(`
      SELECT l.*, w."name" AS "websiteName", u."username" AS "ownerUsername"
      FROM "traffic_logs" l
      LEFT JOIN "websites" w ON w."id" = l."websiteId"
      LEFT JOIN "users" u ON u."id" = w."ownerId"
      ${whereSql}
      ORDER BY l."id" DESC LIMIT ?
    `, ...params, limit);

    if (search) {
      logs = logs.filter((l) =>
        [l.websiteName, l.sourceIp, l.protocol, l.attackType, l.country, l.prediction, l.requestPath, l.deviceId]
          .some((v) => String(v || "").toLowerCase().includes(search))
      );
    }
    return json(req, res, 200, { logs });
  }

  const fbMatch = pathname.match(/^\/api\/logs\/(\d+)\/feedback$/);
  if (method === "POST" && fbMatch) {
    const user = await requireAuth(req, urlObj);
    if (!user) return;
    const logId = Number(fbMatch[1]);
    const log = await db.get(`SELECT * FROM "traffic_logs" WHERE "id" = ?`, logId);
    if (!log) return json(req, res, 404, { error: "Traffic log not found." });
    const body = await readBody(req);
    const correctedLabel = String(body.correctedLabel || "Normal");
    const correctedVector = String(body.correctedVector || (correctedLabel === "DDoS" ? "HTTP_Flood" : "Normal"));
    if (!log.featuresJson) return json(req, res, 400, { error: "No feature vector stored on this log." });

    await db.run(`UPDATE "traffic_logs" SET "feedbackLabel" = ? WHERE "id" = ?`, correctedLabel, logId);
    await db.run(
      `INSERT INTO "ml_feedback" ("logId", "userId", "originalPrediction", "correctedLabel", "correctedVector", "featuresJson", "createdAt")
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      logId,
      user.id,
      log.prediction,
      correctedLabel,
      correctedVector,
      log.featuresJson,
      new Date().toISOString()
    );
    await writeAudit(user.id, "ML_FEEDBACK_ADDED", `Log #${logId}: ${log.prediction} -> ${correctedLabel}`);
    return json(req, res, 200, { ok: true, message: "Feedback recorded for Active Learning retraining." });
  }

  // ---------- WAF RULES ----------
  if (method === "GET" && pathname === "/api/waf-rules") {
    const user = await requireAuth(req, urlObj);
    if (!user) return;
    const ids = await scopedWebsiteIds(db, user);
    if (!ids.length && !Number(user.isStaff)) return json(req, res, 200, { rules: [] });
    const rules = Number(user.isStaff)
      ? await db.all(`SELECT * FROM "waf_rules" ORDER BY "id" DESC`)
      : await db.all(`SELECT * FROM "waf_rules" WHERE "websiteId" IN (${ids.map(Number).join(",")}) ORDER BY "id" DESC`);
    return json(req, res, 200, { rules: rules.map((r) => ({ ...r, enabled: !!Number(r.enabled) })) });
  }

  if (method === "POST" && pathname === "/api/waf-rules") {
    const user = await requireAuth(req, urlObj);
    if (!user) return;
    const body = await readBody(req);
    const site = await db.get(`SELECT * FROM "websites" WHERE "id" = ?`, Number(body.websiteId));
    if (!site || !canAccessWebsite(user, site)) return json(req, res, 403, { error: "Invalid website." });
    if (body.ruleType === "IP_BLOCK" && !validateIpOrCidr(body.targetValue)) {
      return json(req, res, 400, { error: "IP / CIDR block target must be a valid IPv4/IPv6 or CIDR (e.g. 185.10.0.0/16)." });
    }
    const now = new Date().toISOString();
    const info = await db.run(
      `INSERT INTO "waf_rules" ("websiteId", "name", "ruleType", "targetValue", "action", "hits", "enabled", "createdById", "createdAt")
       VALUES (?, ?, ?, ?, ?, 0, 1, ?, ?)`,
      site.id,
      String(body.name || "").trim(),
      body.ruleType,
      String(body.targetValue || "").trim(),
      body.action,
      user.id,
      now
    );
    await writeAudit(user.id, "WAF_RULE_CREATED", String(body.name || ""));
    const rule = await db.get(`SELECT * FROM "waf_rules" WHERE "id" = ?`, info.lastInsertRowid);
    return json(req, res, 201, { rule: { ...rule, enabled: !!Number(rule.enabled) } });
  }

  const wafMatch = pathname.match(/^\/api\/waf-rules\/(\d+)$/);
  if (wafMatch) {
    const user = await requireAuth(req, urlObj);
    if (!user) return;
    const ruleId = Number(wafMatch[1]);
    const rule = await db.get(`SELECT * FROM "waf_rules" WHERE "id" = ?`, ruleId);
    if (!rule) return json(req, res, 404, { error: "Rule not found." });
    const site = await db.get(`SELECT * FROM "websites" WHERE "id" = ?`, rule.websiteId);
    if (!canAccessWebsite(user, site)) return json(req, res, 403, { error: "Forbidden." });
    if (method === "PATCH") {
      const body = await readBody(req);
      const next = body.enabled !== undefined ? (body.enabled ? 1 : 0) : (Number(rule.enabled) ? 0 : 1);
      await db.run(`UPDATE "waf_rules" SET "enabled" = ? WHERE "id" = ?`, next, ruleId);
      await writeAudit(user.id, "WAF_RULE_TOGGLED", rule.name);
      return json(req, res, 200, { rule: { ...rule, enabled: !!next } });
    }
    if (method === "DELETE") {
      await db.run(`DELETE FROM "waf_rules" WHERE "id" = ?`, ruleId);
      await writeAudit(user.id, "WAF_RULE_DELETED", rule.name);
      return json(req, res, 200, { ok: true });
    }
  }

  // ---------- BLOCKED IPS ----------
  if (method === "GET" && pathname === "/api/blocked-ips") {
    const user = await requireAuth(req, urlObj);
    if (!user) return;
    await expireTimedBlocks();
    const ids = await scopedWebsiteIds(db, user);
    if (!ids.length && !Number(user.isStaff)) return json(req, res, 200, { blocked: [] });
    const rows = Number(user.isStaff)
      ? await db.all(`SELECT * FROM "blocked_ips" ORDER BY "id" DESC`)
      : await db.all(`SELECT * FROM "blocked_ips" WHERE "websiteId" IN (${ids.map(Number).join(",")}) ORDER BY "id" DESC`);
    return json(req, res, 200, { blocked: rows.map((b) => ({ ...b, active: !!Number(b.active) })) });
  }

  if (method === "POST" && pathname === "/api/blocked-ips") {
    const user = await requireAuth(req, urlObj);
    if (!user) return;
    const body = await readBody(req);
    const site = await db.get(`SELECT * FROM "websites" WHERE "id" = ?`, Number(body.websiteId));
    if (!site || !canAccessWebsite(user, site)) return json(req, res, 403, { error: "Invalid website." });
    const ip = String(body.ipAddress || "").trim();
    if (!validateIpOrCidr(ip)) return json(req, res, 400, { error: "Invalid IPv4/IPv6 or CIDR address." });
    const ttlMin = Number(body.ttlMinutes) || 0;
    const expiresAt = ttlMin > 0 ? new Date(Date.now() + ttlMin * MIN).toISOString() : null;
    const now = new Date().toISOString();
    await db.run(
      `INSERT INTO "blocked_ips" ("websiteId", "ipAddress", "reason", "active", "expiresAt", "createdById", "createdAt")
       VALUES (?, ?, ?, 1, ?, ?, ?)
       ON CONFLICT("websiteId", "ipAddress") DO UPDATE SET "active" = 1, "reason" = EXCLUDED."reason", "expiresAt" = EXCLUDED."expiresAt"`,
      site.id,
      ip,
      String(body.reason || "Manual firewall block"),
      expiresAt,
      user.id,
      now
    );
    await writeAudit(user.id, "IP_BLOCKED", ip);
    let cfRuleId = null;
    if (Number(site.cloudflareSyncEnabled)) {
      try {
        cfRuleId = await pushCloudflareBlock(site, ip, String(body.reason || "Manual block via trafiQ Ai"));
        if (cfRuleId) await writeAudit(user.id, "CF_FIREWALL_SYNCED", `${ip} -> ${cfRuleId}`);
      } catch (err) {
        await writeAudit(user.id, "CF_FIREWALL_ERROR", `${ip}: ${err.message}`);
      }
    }
    return json(req, res, 201, { ok: true, cfRuleId });
  }

  const blockMatch = pathname.match(/^\/api\/blocked-ips\/(\d+)$/);
  if (blockMatch) {
    const user = await requireAuth(req, urlObj);
    if (!user) return;
    const bid = Number(blockMatch[1]);
    const rec = await db.get(`SELECT * FROM "blocked_ips" WHERE "id" = ?`, bid);
    if (!rec) return json(req, res, 404, { error: "Record not found." });
    const site = await db.get(`SELECT * FROM "websites" WHERE "id" = ?`, rec.websiteId);
    if (!canAccessWebsite(user, site)) return json(req, res, 403, { error: "Forbidden." });
    if (method === "PATCH") {
      const next = Number(rec.active) ? 0 : 1;
      await db.run(`UPDATE "blocked_ips" SET "active" = ? WHERE "id" = ?`, next, bid);
      if (Number(site.cloudflareSyncEnabled)) {
        if (next === 0 && rec.cfRuleId) {
          await removeCloudflareBlock(site, rec.cfRuleId).catch(() => {});
          await db.run(`UPDATE "blocked_ips" SET "cfRuleId" = '' WHERE "id" = ?`, bid);
        } else if (next === 1) {
          await pushCloudflareBlock(site, rec.ipAddress, rec.reason || "Re-blocked via trafiQ Ai").catch(() => {});
        }
      }
      await writeAudit(user.id, next ? "IP_BLOCKED" : "IP_UNBLOCKED", rec.ipAddress);
      return json(req, res, 200, { ok: true });
    }
    if (method === "DELETE") {
      if (Number(site.cloudflareSyncEnabled) && rec.cfRuleId) {
        await removeCloudflareBlock(site, rec.cfRuleId).catch(() => {});
      }
      await db.run(`DELETE FROM "blocked_ips" WHERE "id" = ?`, bid);
      await writeAudit(user.id, "IP_BLOCK_REMOVED", rec.ipAddress);
      return json(req, res, 200, { ok: true });
    }
  }

  // ---------- INCIDENTS RESPONSE CENTER ----------
  if (method === "GET" && pathname === "/api/incidents") {
    const user = await requireAuth(req, urlObj);
    if (!user) return;
    const ids = await scopedWebsiteIds(db, user);
    if (!ids.length && !Number(user.isStaff)) return json(req, res, 200, { incidents: [] });
    const incidents = Number(user.isStaff)
      ? await db.all(`SELECT i.*, w."name" AS "websiteName" FROM "incidents" i JOIN "websites" w ON w."id" = i."websiteId" ORDER BY i."id" DESC LIMIT 100`)
      : await db.all(`SELECT i.*, w."name" AS "websiteName" FROM "incidents" i JOIN "websites" w ON w."id" = i."websiteId" WHERE i."websiteId" IN (${ids.map(Number).join(",")}) ORDER BY i."id" DESC LIMIT 100`);
    return json(req, res, 200, { incidents });
  }

  const incMatch = pathname.match(/^\/api\/incidents\/(\d+)\/action$/);
  if (method === "POST" && incMatch) {
    const user = await requireAuth(req, urlObj);
    if (!user) return;
    const incId = Number(incMatch[1]);
    const inc = await db.get(`SELECT * FROM "incidents" WHERE "id" = ?`, incId);
    if (!inc) return json(req, res, 404, { error: "Incident not found." });
    const site = await db.get(`SELECT * FROM "websites" WHERE "id" = ?`, inc.websiteId);
    if (!canAccessWebsite(user, site)) return json(req, res, 403, { error: "Forbidden." });

    const body = await readBody(req);
    const act = body.action;
    const now = new Date().toISOString();
    if (act === "resolve") {
      await db.run(
        `UPDATE "incidents" SET "status" = 'RESOLVED', "resolvedAt" = ?, "mitigationSummary" = ? WHERE "id" = ?`,
        now,
        `${inc.mitigationSummary} · Marked resolved by ${user.username}`,
        incId
      );
      await writeAudit(user.id, "INCIDENT_RESOLVED", inc.code);
    } else if (act === "escalate_under_attack") {
      await db.run(`UPDATE "websites" SET "underAttackMode" = 1, "securityLevel" = 'UNDER_ATTACK', "updatedAt" = ? WHERE "id" = ?`, now, site.id);
      await db.run(
        `UPDATE "incidents" SET "status" = 'MITIGATING', "mitigationSummary" = ? WHERE "id" = ?`,
        "Playbook executed: Under Attack Mode enabled & auto-block active",
        incId
      );
      await writeAudit(user.id, "INCIDENT_PLAYBOOK_UNDER_ATTACK", `${inc.code} -> ${site.name}`);
    } else if (act === "reopen") {
      await db.run(`UPDATE "incidents" SET "status" = 'OPEN', "resolvedAt" = NULL WHERE "id" = ?`, incId);
      await writeAudit(user.id, "INCIDENT_REOPENED", inc.code);
    }
    return json(req, res, 200, {
      incident: await db.get(
        `SELECT i.*, w."name" AS "websiteName" FROM "incidents" i JOIN "websites" w ON w."id" = i."websiteId" WHERE i."id" = ?`,
        incId
      ),
    });
  }

  // ---------- PRODUCTION EDGE BEACON INGEST API (WITH RATE LIMIT + SIGNED BEACON CHECK) ----------
  if (method === "POST" && pathname === "/api/ingest") {
    const clientIp = extractClientIp(req);
    const ipLimit = checkRateLimit("ingest_ip", clientIp, 180, 60_000);
    if (!ipLimit.allowed) {
      return json(req, res, 429, { error: "Ingest rate limit exceeded for this IP." }, { allowAnyCors: true, retryAfterSec: ipLimit.retryAfterSec });
    }

    const body = await readBody(req, 256 * 1024); // Strict 256KB payload cap on telemetry ingest
    const token = req.headers["x-website-token"] || body.websiteToken;
    let site = null;
    let user = null;
    if (token) {
      const tokLimit = checkRateLimit("ingest_tok", String(token), 900, 60_000);
      if (!tokLimit.allowed) {
        return json(req, res, 429, { error: "Zone ingest rate limit exceeded." }, { allowAnyCors: true, retryAfterSec: tokLimit.retryAfterSec });
      }
      site = await db.get(`SELECT * FROM "websites" WHERE "verificationToken" = ?`, String(token));
      if (!site) return json(req, res, 401, { error: "Invalid X-Website-Token." }, { allowAnyCors: true });

      if (body.beaconSig !== undefined && !verifyBeaconSignature(site.verificationToken, body.beaconTs, body.beaconSig)) {
        return json(req, res, 401, { error: "Invalid or expired beacon signature." }, { allowAnyCors: true });
      }
      const origin = req.headers.origin;
      if (origin && body.beaconSig) {
        try {
          const origHost = new URL(origin).hostname;
          const siteHost = new URL(site.url).hostname;
          const selfHost = (req.headers.host || "").split(":")[0];
          if (origHost !== siteHost && !origHost.endsWith(`.${siteHost}`) && origHost !== selfHost) {
            return json(req, res, 403, { error: "Beacon origin mismatch." }, { allowAnyCors: true });
          }
        } catch { /* ignore malformed origin */ }
      }
    } else {
      user = await requireAuth(req, res, urlObj);
      if (!user) return;
      site = await db.get(`SELECT * FROM "websites" WHERE "id" = ?`, Number(body.websiteId));
      if (!site || !canAccessWebsite(user, site)) return json(req, res, 403, { error: "Forbidden." });
    }

    try {
      const sourceIp = String(body.sourceIp || clientIp);
      const country = String(body.country || req.headers["cf-ipcountry"] || req.headers["x-country"] || "Global");
      const features = body.features || await computeFeaturesFromBeacon(site, sourceIp, body);
      const out = await recordFlowEvent({
        website: site,
        sourceIp,
        deviceId: body.deviceId || "",
        protocol: body.protocol || "HTTPS",
        requestPath: body.requestPath || "/",
        country,
        features,
        userId: user?.id ?? site.ownerId,
      });
      return json(req, res, 200, out, { allowAnyCors: true });
    } catch (err) {
      return json(req, res, 400, { error: err.message }, { allowAnyCors: true });
    }
  }

  // ---------- ML ENDPOINTS (WITH RATE LIMIT + VERSIONING/ROLLBACK) ----------
  if (method === "GET" && pathname === "/api/ml/metrics") {
    const user = await requireAuth(req, urlObj);
    if (!user) return;
    const fbCount = Number((await db.get(`SELECT COUNT(*) AS c FROM "ml_feedback"`))?.c || 0);
    const runs = await listModelRuns();
    return json(req, res, 200, {
      ...getMetrics(),
      pending_feedback_count: fbCount,
      active_version: runs.find((r) => r.active)?.versionTag || "v2.0.0-base",
      versions: runs,
    });
  }

  if (method === "GET" && pathname === "/api/ml/versions") {
    const user = await requireAuth(req, urlObj, true);
    if (!user) return;
    return json(req, res, 200, { versions: await listModelRuns() });
  }

  if (method === "POST" && pathname === "/api/ml/rollback") {
    const user = await requireAuth(req, urlObj, true);
    if (!user) return;
    const body = await readBody(req);
    const metrics = await rollbackToModelRun(String(body.versionTag || ""));
    reloadModels();
    await writeAudit(user.id, "ML_MODEL_ROLLBACK", String(body.versionTag || ""));
    return json(req, res, 200, { ok: true, metrics, versions: await listModelRuns() });
  }

  if (method === "POST" && pathname === "/api/ml/predict") {
    const user = await requireAuth(req, urlObj);
    if (!user) return;
    const mlLim = checkRateLimit("ml_predict", String(user.id), 45, 60_000);
    if (!mlLim.allowed) return json(req, res, 429, { error: "ML inference rate limit exceeded." }, { retryAfterSec: mlLim.retryAfterSec });

    const body = await readBody(req);
    const result = predictFlow(body.features || body);
    let savedLog = null;
    if (body.websiteId) {
      const site = await db.get(`SELECT * FROM "websites" WHERE "id" = ?`, Number(body.websiteId));
      if (!site || !canAccessWebsite(user, site)) return json(req, res, 403, { error: "Forbidden." });
      try {
        const recorded = await recordFlowEvent({
          website: site,
          sourceIp: body.sourceIp || extractClientIp(req),
          protocol: body.protocol || "HTTPS",
          requestPath: body.requestPath || "/manual-detection",
          country: body.country || "Global",
          features: body.features,
          userId: user.id,
        });
        savedLog = recorded.log;
      } catch (err) {
        return json(req, res, 400, { error: err.message, result });
      }
    }
    return json(req, res, 200, { result, savedLog });
  }

  if (method === "POST" && pathname === "/api/ml/batch") {
    const user = await requireAuth(req, urlObj);
    if (!user) return;
    const mlLim = checkRateLimit("ml_batch", String(user.id), 10, 60_000);
    if (!mlLim.allowed) return json(req, res, 429, { error: "CSV batch rate limit exceeded." }, { retryAfterSec: mlLim.retryAfterSec });

    const body = await readBody(req);
    const text = String(body.csvText || "");
    const maxRows = Math.min(Number(body.maxRows) || 500, 1500);
    const lines = text.replace(/\r/g, "").split("\n").filter((l) => l.trim());
    if (lines.length < 2) return json(req, res, 400, { error: "Uploaded CSV contains no data rows." });

    const headers = parseCsvLine(lines[0]).map((h) => h.replace(/^"|"$/g, ""));
    const labelCol = headers.findIndex((h) => h.toLowerCase() === "label");
    const rows = [];
    let threats = 0, confSum = 0;
    let tp = 0, tn = 0, fp = 0, fn = 0;

    for (let i = 1; i < lines.length && rows.length < maxRows; i++) {
      const cells = parseCsvLine(lines[i]);
      const feat = {};
      headers.forEach((h, j) => {
        if (j === labelCol) return;
        const n = parseFloat(cells[j]);
        feat[h] = Number.isFinite(n) ? n : 0;
      });
      const resPred = predictFlow(feat);
      if (resPred.is_threat) threats++;
      confSum += resPred.confidence;

      let actual = null;
      if (labelCol !== -1 && cells[labelCol]) {
        const isActualThreat = cells[labelCol].trim().toLowerCase() === "ddos";
        actual = isActualThreat ? "DDoS" : "Normal";
        if (resPred.is_threat && isActualThreat) tp++;
        else if (!resPred.is_threat && !isActualThreat) tn++;
        else if (resPred.is_threat && !isActualThreat) fp++;
        else fn++;
      }

      rows.push({
        row: rows.length + 1,
        prediction: resPred.prediction,
        actual,
        confidence: resPred.confidence,
        attack_signature: resPred.attack_signature,
        is_threat: resPred.is_threat,
        consensus: resPred.consensus,
      });
    }

    const total = rows.length;
    const evalSummary = labelCol !== -1 ? {
      accuracy: Math.round(((tp + tn) / total) * 10000) / 100,
      precision: tp + fp > 0 ? Math.round((tp / (tp + fp)) * 10000) / 100 : 100,
      recall: tp + fn > 0 ? Math.round((tp / (tp + fn)) * 10000) / 100 : 100,
      confusion: [[tn, fp], [fn, tp]],
    } : null;

    return json(req, res, 200, {
      total,
      benign: total - threats,
      threats,
      avg_confidence: Math.round((confSum / total) * 100) / 100,
      threat_rate: Math.round((threats / total) * 1000) / 10,
      eval_summary: evalSummary,
      rows: rows.slice(0, 100),
      all_rows: rows,
    });
  }

  if (method === "POST" && pathname === "/api/ml/train") {
    const user = await requireAuth(req, urlObj, true);
    if (!user) return;
    const body = await readBody(req);
    const feedbackRows = await db.all(`SELECT * FROM "ml_feedback" ORDER BY "id" DESC LIMIT 500`);
    const nTrees = Math.min(Math.max(Number(body.nTrees) || 24, 10), 40);
    const gbdtTrees = Math.min(Math.max(Number(body.gbdtTrees) || 28, 10), 45);
    const mlpEpochs = Math.min(Math.max(Number(body.mlpEpochs) || 42, 15), 80);

    const { metrics, ensembleBundle } = trainAllModels({ feedbackRows, nTrees, gbdtTrees, mlpEpochs });
    const versionTag = await saveModelRunSnapshot(ensembleBundle, metrics);
    reloadModels();
    await writeAudit(user.id, "ML_MODEL_RETRAINED", `${versionTag}: Accuracy ${metrics.accuracy}%, Feedback ${feedbackRows.length}`);
    return json(req, res, 200, { ok: true, versionTag, metrics, versions: await listModelRuns() });
  }

  // ---------- ADMIN OBSERVABILITY, BACKUPS & MANAGEMENT ----------
  if (method === "GET" && pathname === "/api/admin/observability") {
    const user = await requireAuth(req, urlObj, true);
    if (!user) return;
    return json(req, res, 200, await getObservabilitySnapshot());
  }

  if (method === "POST" && pathname === "/api/admin/backup") {
    const user = await requireAuth(req, urlObj, true);
    if (!user) return;
    const backup = await createHotBackup();
    await writeAudit(user.id, "DB_BACKUP_CREATED", backup.name);
    return json(req, res, 201, { ok: true, backup });
  }

  if (method === "GET" && pathname.startsWith("/api/admin/backups/")) {
    const user = await requireAuth(req, urlObj, true);
    if (!user) return;
    const name = path.basename(pathname.split("/").pop() || "");
    const target = path.join(BACKUPS_DIR, name);
    if (!(name.endsWith(".db") || name.endsWith(".json")) || !fs.existsSync(target)) {
      return json(req, res, 404, { error: "Backup file not found." });
    }
    securityHeaders(req, res);
    res.writeHead(200, {
      "Content-Type": name.endsWith(".json") ? "application/json" : "application/octet-stream",
      "Content-Disposition": `attachment; filename="${name}"`,
    });
    return fs.createReadStream(target).pipe(res);
  }

  if (method === "GET" && pathname === "/api/admin/overview") {
    const user = await requireAuth(req, urlObj, true);
    if (!user) return;
    const users = (await db.all(`SELECT "id", "username", "email", "isStaff", "isActive", "dateJoined" FROM "users" ORDER BY "id" DESC`)).map(sanitizeUser);
    const websites = (await db.all(`SELECT * FROM "websites" ORDER BY "id" DESC`)).map(hydrateWebsite);
    const totalLogs = Number((await db.get(`SELECT COUNT(*) AS c FROM "traffic_logs"`))?.c || 0);
    const threats = await db.all(`
      SELECT l.*, w."name" AS "websiteName", u."username" AS "ownerUsername"
      FROM "traffic_logs" l LEFT JOIN "websites" w ON w."id" = l."websiteId" LEFT JOIN "users" u ON u."id" = w."ownerId"
      WHERE l."prediction" = 'DDoS' ORDER BY l."id" DESC LIMIT 15
    `);
    const totalThreats = Number((await db.get(`SELECT COUNT(*) AS c FROM "traffic_logs" WHERE "prediction" = 'DDoS'`))?.c || 0);
    const blockedCount = Number((await db.get(`SELECT COUNT(*) AS c FROM "blocked_ips" WHERE "active" = 1`))?.c || 0);
    const ts15m = new Date(Date.now() - 15 * MIN).toISOString();
    const activeSources = Number((await db.get(`SELECT COUNT(DISTINCT "sourceIp") AS c FROM "traffic_logs" WHERE "timestamp" >= ?`, ts15m))?.c || 0);
    return json(req, res, 200, {
      users,
      websites,
      totalLogs,
      totalThreats,
      blockedCount,
      activeSources,
      recentThreats: threats,
      live: await buildLiveStats(db, user),
    });
  }

  if (method === "GET" && pathname === "/api/admin/users") {
    const user = await requireAuth(req, urlObj, true);
    if (!user) return;
    const users = (await db.all(`
      SELECT u.*, (SELECT COUNT(*) FROM "websites" w WHERE w."ownerId" = u."id") AS "websiteCount"
      FROM "users" u ORDER BY u."id" ASC
    `)).map((u) => ({ ...sanitizeUser(u), websiteCount: Number(u.websiteCount || 0) }));
    return json(req, res, 200, { users });
  }

  const adminUserMatch = pathname.match(/^\/api\/admin\/users\/(\d+)$/);
  if (adminUserMatch) {
    const user = await requireAuth(req, urlObj, true);
    if (!user) return;
    const targetId = Number(adminUserMatch[1]);
    if (targetId === Number(user.id)) return json(req, res, 400, { error: "You cannot modify or delete your own admin account here." });
    const target = await db.get(`SELECT * FROM "users" WHERE "id" = ?`, targetId);
    if (!target) return json(req, res, 404, { error: "User not found." });

    if (method === "PATCH") {
      const next = Number(target.isActive) ? 0 : 1;
      await db.run(`UPDATE "users" SET "isActive" = ? WHERE "id" = ?`, next, targetId);
      await writeAudit(user.id, "USER_STATUS_CHANGED", `${target.username}: ${next ? "ACTIVE" : "DISABLED"}`);
      return json(req, res, 200, { ok: true });
    }
    if (method === "DELETE") {
      await db.run(`DELETE FROM "users" WHERE "id" = ?`, targetId);
      await writeAudit(user.id, "USER_DELETED", target.username);
      return json(req, res, 200, { ok: true });
    }
  }

  if (method === "POST" && pathname === "/api/admin/website-access") {
    const user = await requireAuth(req, urlObj, true);
    if (!user) return;
    const body = await readBody(req);
    const site = await db.get(`SELECT * FROM "websites" WHERE "id" = ?`, Number(body.websiteId));
    const targetUser = await db.get(`SELECT * FROM "users" WHERE "id" = ? AND "isActive" = 1`, Number(body.userId));
    if (!site || !targetUser) return json(req, res, 400, { error: "Valid website and active user required." });
    await db.run(`UPDATE "websites" SET "ownerId" = ?, "updatedAt" = ? WHERE "id" = ?`, targetUser.id, new Date().toISOString(), site.id);
    await writeAudit(user.id, "WEBSITE_OWNER_CHANGED", `${site.name} -> ${targetUser.username}`);
    return json(req, res, 200, { ok: true });
  }

  if (method === "GET" && pathname === "/api/admin/audit") {
    const user = await requireAuth(req, urlObj, true);
    if (!user) return;
    const q = (urlObj.searchParams.get("search") || "").trim().toLowerCase();
    let logs = await db.all(`
      SELECT a.*, u."username" FROM "audit_logs" a LEFT JOIN "users" u ON u."id" = a."userId" ORDER BY a."id" DESC LIMIT 400
    `);
    if (q) {
      logs = logs.filter((a) => [a.username, a.action, a.details, a.ip].some((v) => String(v || "").toLowerCase().includes(q)));
    }
    return json(req, res, 200, { audit: logs });
  }

  if (method === "POST" && pathname === "/api/admin/reset") {
    const user = await requireAuth(req, urlObj, true);
    if (!user) return;
    await resetDatabase();
    return json(req, res, 200, { ok: true });
  }

  return json(req, res, 404, { error: `Unknown API route: ${method} ${pathname}` });
}

function serveStatic(req, res, urlObj) {
  securityHeaders(req, res);
  if (!fs.existsSync(DIST_DIR)) {
    res.writeHead(200, { "Content-Type": "text/plain" });
    return res.end("trafiQ Ai Backend API running on port " + PORT);
  }
  const cleanPath = urlObj.pathname === "/" ? "/index.html" : urlObj.pathname;
  let filePath = path.join(DIST_DIR, cleanPath);
  if (!filePath.startsWith(DIST_DIR) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    filePath = path.join(DIST_DIR, "index.html");
  }
  const ext = path.extname(filePath);
  const mime = {
    ".html": "text/html",
    ".js": "application/javascript",
    ".css": "text/css",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".json": "application/json",
    ".csv": "text/csv",
  }[ext] || "application/octet-stream";
  res.writeHead(200, { "Content-Type": mime });
  fs.createReadStream(filePath).pipe(res);
}

// Initialize DB (PostgreSQL when DATABASE_URL is set, otherwise SQLite WAL), baseline model version, alert queue & maintenance schedule
await initDb();
reloadModels();
await ensureBaselineModelRun(getMetrics());
startAlertRetryWorker();
startMaintenanceSchedule();

const server = http.createServer(async (req, res) => {
  const started = performance.now();
  const urlObj = new URL(req.url, `http://localhost:${PORT}`);

  res.on("finish", () => {
    if (urlObj.pathname !== "/api/stream") {
      recordApiTiming(Math.round((performance.now() - started) * 100) / 100, res.statusCode);
    }
  });

  // Enforce HTTPS behind reverse proxy when FORCE_HTTPS=true (keep /api/health accessible for container probes)
  if (FORCE_HTTPS && urlObj.pathname !== "/api/health" && req.headers["x-forwarded-proto"] === "http") {
    const host = req.headers.host || "";
    res.writeHead(301, { Location: `https://${host}${req.url}` });
    return res.end();
  }

  try {
    if (urlObj.pathname.startsWith("/api/")) {
      await handleApi(req, res, urlObj);
    } else {
      serveStatic(req, res, urlObj);
    }
  } catch (err) {
    console.error("API Error:", err);
    if (!res.headersSent) json(req, res, 500, { error: err.message || "Internal server error" });
  }
});

server.listen(PORT, () => {
  console.log(`trafiQ Ai Production Server (${getDb().backendLabel}) listening on http://localhost:${PORT}`);
});

function shutdown() {
  server.close(async () => {
    try { await getDb().close(); } catch {}
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 5000).unref();
}
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
