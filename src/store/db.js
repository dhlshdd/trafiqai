// Shared constants & local fallback helpers.
const KEY = "trafiq_db_v1";
const SESSION_KEY = "trafiq_session_v1";
export const MAX_LOGS = 1500;

export const SECURITY_LEVELS = [
  ["LOW", "Essentially Off"],
  ["MEDIUM", "Medium"],
  ["HIGH", "High"],
  ["UNDER_ATTACK", "Under Attack"],
];
export const RULE_TYPES = [
  ["IP_BLOCK", "IP / CIDR Block"],
  ["RATE_LIMIT", "Rate Limiting"],
  ["PATH_SHIELD", "Path Protection"],
  ["PROTOCOL_FILTER", "Protocol Filter"],
  ["JS_CHALLENGE", "JS Challenge"],
];
export const RULE_ACTIONS = [
  ["BLOCK", "Block"],
  ["CHALLENGE", "JS Challenge"],
  ["RATE_LIMIT", "Rate Limit"],
  ["LOG", "Log Only"],
];
export const BLOCK_TTLS = [
  [0, "Permanent (Manual)"],
  [15, "15 Minutes"],
  [60, "1 Hour"],
  [1440, "24 Hours"],
];

export function emptyDb() {
  return {
    seq: { users: 0, websites: 0, logs: 0, rules: 0, blocked: 0, audit: 0 },
    users: [],
    websites: [],
    logs: [],
    rules: [],
    blocked: [],
    audit: [],
    incidents: [],
  };
}

export function loadDb() {
  try {
    const raw = localStorage.getItem(KEY);
    if (raw) return { ...emptyDb(), ...JSON.parse(raw) };
  } catch (e) { /* ignore */ }
  return emptyDb();
}

export function saveDb(db) {
  try { localStorage.setItem(KEY, JSON.stringify(db)); } catch (e) { /* ignore */ }
}

export function resetDb() {
  try { localStorage.removeItem(KEY); } catch (e) { /* ignore */ }
}

export const DB_STORAGE_KEY = KEY;

export function loadSession() {
  try { return Number(localStorage.getItem(SESSION_KEY)) || null; } catch (e) { return null; }
}
export function saveSession(userId) {
  try {
    if (userId) localStorage.setItem(SESSION_KEY, String(userId));
    else localStorage.removeItem(SESSION_KEY);
  } catch (e) { /* ignore */ }
}
export function nowIso() {
  return new Date().toISOString();
}
