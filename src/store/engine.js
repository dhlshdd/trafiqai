import { isThreatLabel } from "../ml/predict";

const MIN = 60 * 1000;

export const isThreatLog = (log) => isThreatLabel(log?.prediction);
export const isAdmin = (user) => !!(user && user.isStaff);

export function validateIp(ip) {
  const s = String(ip || "").trim();
  const v4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(\/([0-9]|[12]\d|3[0-2]))?$/;
  const v6 = /^[0-9a-fA-F:]+(\/(\d|[1-9]\d|1[01]\d|12[0-8]))?$/;
  return v4.test(s) || (s.includes(":") && v6.test(s) && s.length <= 43);
}

export function userWebsites(db, user) {
  if (!user) return [];
  return isAdmin(user) ? db.websites : db.websites.filter((w) => w.ownerId === user.id);
}
export function scopedLogs(db, user) {
  if (isAdmin(user)) return db.logs;
  const ids = new Set(userWebsites(db, user).map((w) => w.id));
  return db.logs.filter((l) => ids.has(l.websiteId));
}
export function scopedBlocked(db, user) {
  if (isAdmin(user)) return db.blocked;
  const ids = new Set(userWebsites(db, user).map((w) => w.id));
  return db.blocked.filter((b) => ids.has(b.websiteId));
}
export function scopedRules(db, user) {
  if (isAdmin(user)) return db.rules;
  const ids = new Set(userWebsites(db, user).map((w) => w.id));
  return db.rules.filter((r) => ids.has(r.websiteId));
}

export function threatCondition(activeWebsites, recentThreats, underAttack) {
  if (recentThreats > 0 || underAttack > 0) return "THREAT";
  if (activeWebsites > 0) return "NORMAL";
  return "STANDBY";
}

export const since = (logs, ms, now = Date.now()) =>
  logs.filter((l) => now - new Date(l.timestamp).getTime() <= ms);

export function websiteName(db, id, fallback = "—") {
  return db.websites.find((w) => w.id === id)?.name || fallback;
}

export function liveStats(db, user, websiteId = null) {
  const websites = userWebsites(db, user);
  let logs = scopedLogs(db, user);
  let website = null;
  if (websiteId) {
    website = websites.find((w) => w.id === Number(websiteId)) || null;
    logs = logs.filter((l) => l.websiteId === Number(websiteId));
  }
  const now = Date.now();
  const lastMinute = since(logs, MIN, now);
  const lastTwo = since(logs, 2 * MIN, now);
  const lastHour = since(logs, 60 * MIN, now);
  const threats = lastHour.filter(isThreatLog).length;
  const recentThreats = lastTwo.filter(isThreatLog).length;
  const activeUsers = new Set(lastHour.map((l) => l.sourceIp).filter(Boolean)).size;

  let monitoringActive, underAttack;
  if (website) {
    monitoringActive = website.monitoringEnabled && website.status === "ACTIVE";
    underAttack = website.underAttackMode;
  } else {
    monitoringActive = websites.some((w) => w.monitoringEnabled && w.status === "ACTIVE");
    underAttack = websites.some((w) => w.underAttackMode);
  }
  const blocked = scopedBlocked(db, user).filter((b) => b.active && (!website || b.websiteId === website.id)).length;
  return {
    website,
    active_users: activeUsers,
    requests: lastMinute.length,
    requests_per_second: Math.round((lastMinute.length / 60) * 100) / 100,
    traffic_volume: lastHour.length,
    threats,
    recent_threats: recentThreats,
    blocked,
    monitoring_active: monitoringActive,
    under_attack_mode: underAttack,
    threat_condition: threatCondition(monitoringActive ? 1 : 0, recentThreats, underAttack ? 1 : 0),
    recent_logs: logs.slice(0, 12),
  };
}

export function countBy(items, keyFn) {
  const map = new Map();
  items.forEach((it) => {
    const k = keyFn(it);
    if (!k) return;
    map.set(k, (map.get(k) || 0) + 1);
  });
  return [...map.entries()].map(([key, count]) => ({ key, count })).sort((a, b) => b.count - a.count);
}

export function logsToCsv(db, logs) {
  const head = ["timestamp", "website", "source_ip", "destination_ip", "protocol", "request_path", "country", "attack_type", "action_taken", "prediction", "confidence"];
  const esc = (v) => {
    const s = v == null ? "" : String(v);
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const rows = logs.map((l) => [
    l.timestamp, websiteName(db, l.websiteId, l.websiteName || ""), l.sourceIp, l.destinationIp, l.protocol,
    l.requestPath || "/", l.country, l.attackType, l.actionTaken, l.prediction, l.confidence,
  ].map(esc).join(","));
  return [head.join(","), ...rows].join("\n");
}

export function downloadText(filename, text, type = "text/csv") {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
