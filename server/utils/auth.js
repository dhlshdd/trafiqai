import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = process.env.TRAFIQ_DATA_DIR
  ? path.resolve(process.env.TRAFIQ_DATA_DIR)
  : path.resolve(__dirname, "../data");
const SECRET_FILE = path.join(DATA_DIR, ".jwt_secret");

function resolveJwtSecret() {
  if (process.env.TRAFIQ_JWT_SECRET && process.env.TRAFIQ_JWT_SECRET.length >= 24) {
    return process.env.TRAFIQ_JWT_SECRET;
  }
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (fs.existsSync(SECRET_FILE)) {
    const existing = fs.readFileSync(SECRET_FILE, "utf8").trim();
    if (existing.length >= 32) return existing;
  }
  const generated = crypto.randomBytes(48).toString("hex");
  fs.writeFileSync(SECRET_FILE, generated, { mode: 0o600 });
  return generated;
}

const JWT_SECRET = resolveJwtSecret();
const TOKEN_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days; renewed by /api/auth/me

// Generic sliding-window rate limiter buckets (auto-pruned)
const rateBuckets = new Map();

export function checkRateLimit(bucketName, key, maxRequests, windowMs) {
  const now = Date.now();
  const fullKey = `${bucketName}:${key}`;
  const entry = rateBuckets.get(fullKey);
  if (!entry || now > entry.resetAt) {
    rateBuckets.set(fullKey, { count: 1, resetAt: now + windowMs });
    if (rateBuckets.size > 10000) {
      for (const [k, v] of rateBuckets.entries()) if (now > v.resetAt) rateBuckets.delete(k);
    }
    return { allowed: true, remaining: maxRequests - 1, retryAfterSec: 0 };
  }
  if (entry.count >= maxRequests) {
    return {
      allowed: false,
      remaining: 0,
      retryAfterSec: Math.max(1, Math.ceil((entry.resetAt - now) / 1000)),
    };
  }
  entry.count += 1;
  return { allowed: true, remaining: maxRequests - entry.count, retryAfterSec: 0 };
}

export function checkAuthRateLimit(ip) {
  return checkRateLimit("auth", ip, 12, 5 * 60 * 1000).allowed;
}

/** HMAC-signed short-lived beacon token for browser <script> beacons (valid 24 hours). */
export function signBeaconToken(websiteToken, ts = Date.now()) {
  return crypto.createHmac("sha256", JWT_SECRET).update(`beacon:${websiteToken}:${ts}`).digest("hex").slice(0, 32);
}

export function verifyBeaconSignature(websiteToken, ts, sig) {
  const numTs = Number(ts);
  if (!Number.isFinite(numTs) || Math.abs(Date.now() - numTs) > 24 * 3600_000) return false;
  const expected = signBeaconToken(websiteToken, numTs);
  const a = Buffer.from(String(sig || ""));
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function isEnvJwtSecret() {
  return !!(process.env.TRAFIQ_JWT_SECRET && process.env.TRAFIQ_JWT_SECRET.length >= 24);
}

export function randomHex(bytes = 16) {
  return crypto.randomBytes(bytes).toString("hex");
}

export function hashPassword(password, salt = randomHex(16)) {
  const derived = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

export function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(":")) return false;
  const [salt, keyHex] = storedHash.split(":");
  const derived = crypto.scryptSync(String(password), salt, 64);
  const keyBuf = Buffer.from(keyHex, "hex");
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function b64url(input) {
  return Buffer.from(input).toString("base64url");
}

export function signToken(user) {
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = b64url(JSON.stringify({
    sub: user.id,
    username: user.username,
    isStaff: !!user.isStaff,
    exp: Date.now() + TOKEN_TTL_MS,
  }));
  const sig = crypto.createHmac("sha256", JWT_SECRET).update(`${header}.${payload}`).digest("base64url");
  return `${header}.${payload}.${sig}`;
}

export function verifyToken(token) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [header, payload, sig] = parts;
  const expected = crypto.createHmac("sha256", JWT_SECRET).update(`${header}.${payload}`).digest("base64url");
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    if (!data.exp || data.exp < Date.now()) return null;
    return data;
  } catch {
    return null;
  }
}

export function hashApiKey(rawKey) {
  return crypto.createHash("sha256").update(String(rawKey)).digest("hex");
}
