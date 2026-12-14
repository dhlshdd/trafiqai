import { getDb } from "../db/database.js";
import { isSmtpConfigured, sendSmtpEmail } from "./mailer.js";

const RETRY_DELAYS_MS = [30_000, 120_000, 300_000];
let queueTimer = null;

export async function enqueueAndSendAlert({ websiteId, channel, target, subject, payload }) {
  const db = getDb();
  const now = new Date().toISOString();
  const info = db.prepare(`
    INSERT INTO alert_deliveries (websiteId, channel, target, subject, payloadJson, status, attempts, maxAttempts, nextRetryAt, createdAt)
    VALUES (?, ?, ?, ?, ?, 'PENDING', 0, 3, ?, ?)
  `).run(websiteId ?? null, channel, target, subject, JSON.stringify(payload), now, now);

  return attemptDelivery(info.lastInsertRowid);
}

async function attemptDelivery(deliveryId) {
  const db = getDb();
  const row = db.prepare("SELECT * FROM alert_deliveries WHERE id = ?").get(deliveryId);
  if (!row || row.status === "DELIVERED" || row.status === "FAILED") return row;

  const attempts = row.attempts + 1;
  const payload = JSON.parse(row.payloadJson || "{}");

  try {
    if (row.channel === "SMTP") {
      if (!isSmtpConfigured()) throw new Error("SMTP not configured");
      await sendSmtpEmail({ to: row.target, subject: row.subject, text: payload.text || row.subject });
    } else if (row.channel === "WEBHOOK") {
      const controller = new AbortController();
      const t = setTimeout(() => controller.abort(), 5000);
      const res = await fetch(row.target, {
        method: "POST",
        signal: controller.signal,
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      clearTimeout(t);
      if (!res.ok) throw new Error(`Webhook HTTP ${res.status}`);
    }

    const doneAt = new Date().toISOString();
    db.prepare(`
      UPDATE alert_deliveries
      SET status = 'DELIVERED', attempts = ?, lastError = '', deliveredAt = ?, nextRetryAt = NULL
      WHERE id = ?
    `).run(attempts, doneAt, deliveryId);
  } catch (err) {
    const failedOut = attempts >= row.maxAttempts;
    const delay = RETRY_DELAYS_MS[Math.min(attempts - 1, RETRY_DELAYS_MS.length - 1)];
    const nextRetry = failedOut ? null : new Date(Date.now() + delay).toISOString();
    db.prepare(`
      UPDATE alert_deliveries
      SET status = ?, attempts = ?, lastError = ?, nextRetryAt = ?
      WHERE id = ?
    `).run(failedOut ? "FAILED" : "RETRYING", attempts, err.message, nextRetry, deliveryId);
  }
  return db.prepare("SELECT * FROM alert_deliveries WHERE id = ?").get(deliveryId);
}

export function startAlertRetryWorker() {
  if (queueTimer) return;
  queueTimer = setInterval(async () => {
    try {
      const db = getDb();
      const now = new Date().toISOString();
      const due = db.prepare(`
        SELECT id FROM alert_deliveries
        WHERE status IN ('PENDING', 'RETRYING') AND (nextRetryAt IS NULL OR nextRetryAt <= ?)
        ORDER BY id ASC LIMIT 10
      `).all(now);
      for (const item of due) {
        await attemptDelivery(item.id);
      }
    } catch { /* ignore transient worker errors */ }
  }, 15_000);
  queueTimer.unref();
}

export function getAlertStats() {
  const db = getDb();
  const rows = db.prepare("SELECT status, COUNT(*) AS c FROM alert_deliveries GROUP BY status").all();
  const counts = Object.fromEntries(rows.map((r) => [r.status, r.c]));
  const recent = db.prepare(`
    SELECT a.id, a.channel, a.target, a.subject, a.status, a.attempts, a.lastError, a.createdAt, a.deliveredAt, w.name AS websiteName
    FROM alert_deliveries a LEFT JOIN websites w ON w.id = a.websiteId
    ORDER BY a.id DESC LIMIT 20
  `).all();
  return { counts, recent };
}
