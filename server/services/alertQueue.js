import { getDb } from "../db/database.js";
import { isSmtpConfigured, sendSmtpEmail } from "./mailer.js";

const RETRY_DELAYS_MS = [30_000, 120_000, 300_000];
let queueTimer = null;

export async function enqueueAndSendAlert({ websiteId, channel, target, subject, payload }) {
  const db = getDb();
  const now = new Date().toISOString();
  const info = await db.run(
    `INSERT INTO "alert_deliveries" ("websiteId", "channel", "target", "subject", "payloadJson", "status", "attempts", "maxAttempts", "nextRetryAt", "createdAt")
     VALUES (?, ?, ?, ?, ?, 'PENDING', 0, 3, ?, ?)`,
    websiteId ?? null,
    channel,
    target,
    subject,
    JSON.stringify(payload),
    now,
    now
  );

  return attemptDelivery(info.lastInsertRowid);
}

async function attemptDelivery(deliveryId) {
  const db = getDb();
  const row = await db.get(`SELECT * FROM "alert_deliveries" WHERE "id" = ?`, deliveryId);
  if (!row || row.status === "DELIVERED" || row.status === "FAILED") return row;

  const attempts = Number(row.attempts) + 1;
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
    await db.run(
      `UPDATE "alert_deliveries"
       SET "status" = 'DELIVERED', "attempts" = ?, "lastError" = '', "deliveredAt" = ?, "nextRetryAt" = NULL
       WHERE "id" = ?`,
      attempts,
      doneAt,
      deliveryId
    );
  } catch (err) {
    const failedOut = attempts >= Number(row.maxAttempts);
    const delay = RETRY_DELAYS_MS[Math.min(attempts - 1, RETRY_DELAYS_MS.length - 1)];
    const nextRetry = failedOut ? null : new Date(Date.now() + delay).toISOString();
    await db.run(
      `UPDATE "alert_deliveries"
       SET "status" = ?, "attempts" = ?, "lastError" = ?, "nextRetryAt" = ?
       WHERE "id" = ?`,
      failedOut ? "FAILED" : "RETRYING",
      attempts,
      err.message,
      nextRetry,
      deliveryId
    );
  }
  return db.get(`SELECT * FROM "alert_deliveries" WHERE "id" = ?`, deliveryId);
}

export function startAlertRetryWorker() {
  if (queueTimer) return;
  queueTimer = setInterval(async () => {
    try {
      const db = getDb();
      const now = new Date().toISOString();
      const due = await db.all(
        `SELECT "id" FROM "alert_deliveries"
         WHERE "status" IN ('PENDING', 'RETRYING') AND ("nextRetryAt" IS NULL OR "nextRetryAt" <= ?)
         ORDER BY "id" ASC LIMIT 10`,
        now
      );
      for (const item of due) {
        await attemptDelivery(item.id);
      }
    } catch { /* ignore transient worker errors */ }
  }, 15_000);
  queueTimer.unref();
}

export async function getAlertStats() {
  const db = getDb();
  const rows = await db.all(`SELECT "status", COUNT(*) AS c FROM "alert_deliveries" GROUP BY "status"`);
  const counts = Object.fromEntries(rows.map((r) => [r.status, Number(r.c || 0)]));
  const recent = await db.all(`
    SELECT a."id", a."channel", a."target", a."subject", a."status", a."attempts", a."lastError", a."createdAt", a."deliveredAt", w."name" AS "websiteName"
    FROM "alert_deliveries" a LEFT JOIN "websites" w ON w."id" = a."websiteId"
    ORDER BY a."id" DESC LIMIT 20
  `);
  return { counts, recent };
}
