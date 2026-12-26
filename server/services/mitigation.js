import { getDb, runInTransaction } from "../db/database.js";
import { predictFlow } from "../ml/predict.js";
import { matchIpOrCidr, validateIpOrCidr } from "../utils/network.js";
import { enqueueAndSendAlert } from "./alertQueue.js";
import { pushCloudflareBlock } from "./cloudflare.js";
import { isSmtpConfigured } from "./mailer.js";
import { broadcastEvent } from "./sse.js";

const MIN = 60 * 1000;
const MAX_LOGS_DB = 10000;

export async function writeAudit(userId, action, details = "", ip = null) {
  const db = getDb();
  await db.run(
    `INSERT INTO "audit_logs" ("userId", "action", "ip", "details", "timestamp") VALUES (?, ?, ?, ?, ?)`,
    userId ?? null,
    action,
    ip ?? null,
    String(details || ""),
    new Date().toISOString()
  );
}

/** Deactivate expired temporary IP blocks automatically. */
export async function expireTimedBlocks(websiteId = null) {
  const db = getDb();
  const nowIso = new Date().toISOString();
  if (websiteId) {
    await db.run(
      `UPDATE "blocked_ips" SET "active" = 0 WHERE "websiteId" = ? AND "active" = 1 AND "expiresAt" IS NOT NULL AND "expiresAt" <= ?`,
      websiteId,
      nowIso
    );
  } else {
    await db.run(
      `UPDATE "blocked_ips" SET "active" = 0 WHERE "active" = 1 AND "expiresAt" IS NOT NULL AND "expiresAt" <= ?`,
      nowIso
    );
  }
}

export async function computeFeaturesFromBeacon(website, sourceIp, payload = {}) {
  const db = getDb();
  const cutoff = new Date(Date.now() - 10_000).toISOString();
  let recentHits = 1;
  if (website && sourceIp) {
    const row = await db.get(
      `SELECT COUNT(*) AS c FROM "traffic_logs" WHERE "websiteId" = ? AND "sourceIp" = ? AND "timestamp" >= ?`,
      website.id,
      sourceIp,
      cutoff
    );
    recentHits += Number(row?.c || 0);
  }

  const durMs = Math.max(Number(payload.duration_ms) || 120, 1);
  const reqBytes = Math.max(Number(payload.bytes) || 620, 64);
  const isBurst = recentHits >= 12;

  let flowDur, fwdPkts, bwdPkts, fwdMean, bwdMean, pktStd;
  if (isBurst) {
    flowDur = Math.max(400, 10_000 / recentHits);
    fwdPkts = recentHits * 5;
    bwdPkts = 1;
    fwdMean = reqBytes;
    bwdMean = 64;
    pktStd = 260;
  } else {
    flowDur = durMs * 1000;
    fwdPkts = Math.max(4, Math.min(recentHits * 2 + 4, 24));
    bwdPkts = Math.max(4, Math.min(recentHits * 2 + 3, 24));
    fwdMean = Math.min(reqBytes, 550);
    bwdMean = 620;
    pktStd = 105;
  }

  const r2 = (n) => Math.round(n * 100) / 100;
  const totalFwd = r2(fwdPkts * fwdMean);
  const totalBwd = r2(bwdPkts * bwdMean);
  const sec = Math.max(flowDur / 1_000_000, 1e-4);
  return {
    "Flow Duration": r2(flowDur),
    "Total Fwd Packets": fwdPkts,
    "Total Backward Packets": bwdPkts,
    "Total Length of Fwd Packets": totalFwd,
    "Total Length of Bwd Packets": totalBwd,
    "Fwd Packet Length Mean": r2(fwdMean),
    "Bwd Packet Length Mean": r2(bwdMean),
    "Flow Bytes/s": r2((totalFwd + totalBwd) / sec),
    "Flow Packets/s": r2((fwdPkts + bwdPkts) / sec),
    "Packet Length Mean": r2((totalFwd + totalBwd) / Math.max(fwdPkts + bwdPkts, 1)),
    "Packet Length Std": pktStd,
    "Packet Length Variance": r2(pktStd ** 2),
  };
}

export async function dispatchAlert(website, { log = null, result = null, isTest = false } = {}) {
  const db = getDb();
  if (!website) return [false, "No website specified."];
  const owner = await db.get(`SELECT * FROM "users" WHERE "id" = ?`, website.ownerId);
  const recipient = (owner?.email || "").trim();
  const hasWebhook = !!(owner?.webhookEnabled && owner?.webhookUrl);

  if (!recipient && !hasWebhook) {
    return [false, "No alert email or webhook configured in Account Profile."];
  }

  const now = Date.now();
  if (!isTest) {
    if (!website.emailAlertsEnabled) return [false, "Alerts disabled for this website."];
    if (website.lastAlertSentAt && now - new Date(website.lastAlertSentAt).getTime() < 5 * MIN) {
      return [false, "Alert cooldown active."];
    }
    await db.run(`UPDATE "websites" SET "lastAlertSentAt" = ? WHERE "id" = ?`, new Date().toISOString(), website.id);
  }

  const sig = result?.attack_signature || log?.attackType || "DDoS / Malicious Traffic";
  const subject = `[trafiQ Ai] ${isTest ? "Test Alert" : "Threat Alert"}: ${website.name} (${sig})`;
  const textBody = [
    "trafiQ Ai Security Alert",
    `Zone: ${website.name} (${website.url})`,
    `Event: ${isTest ? "Test Notification" : "DDoS / Malicious Flow Detected"}`,
    `Attack Signature: ${sig}`,
    `Source IP: ${log?.sourceIp || "N/A"}`,
    `AI Confidence: ${result?.confidence ?? log?.confidence ?? "N/A"}%`,
    `Action Taken: ${log?.actionTaken || "N/A"}`,
    `Timestamp: ${new Date().toISOString()}`,
  ].join("\n");

  const channels = [];

  if (recipient && isSmtpConfigured()) {
    const rec = await enqueueAndSendAlert({
      websiteId: website.id,
      channel: "SMTP",
      target: recipient,
      subject,
      payload: { text: textBody },
    });
    channels.push(`SMTP ${rec.status}${rec.lastError ? ` (${rec.lastError})` : ""}`);
  } else if (recipient) {
    channels.push(`Audit logged for ${recipient} (SMTP not configured)`);
  }

  if (hasWebhook) {
    const rec = await enqueueAndSendAlert({
      websiteId: website.id,
      channel: "WEBHOOK",
      target: owner.webhookUrl,
      subject,
      payload: {
        platform: "trafiQ Ai",
        event: isTest ? "TEST_ALERT" : "THREAT_DETECTED",
        zone: website.name,
        url: website.url,
        signature: sig,
        sourceIp: log?.sourceIp || null,
        confidence: result?.confidence ?? log?.confidence ?? null,
        timestamp: new Date().toISOString(),
      },
    });
    channels.push(`Webhook ${rec.status}${rec.lastError ? ` (${rec.lastError})` : ""}`);
  }

  const summary = channels.join(" | ");
  await writeAudit(
    website.ownerId,
    isTest ? "ATTACK_ALERT_TEST" : "ATTACK_ALERT_DISPATCHED",
    `${website.name} (${sig}) — ${summary}`,
    log?.sourceIp || null
  );

  return [true, summary];
}

async function evaluateWafAndMitigate(tx, website, sourceIp, protocol, requestPath, result, userId = null) {
  const isThreat = !!result.is_threat;
  const confidence = Number(result.confidence || 0);
  let action = "ALLOWED";
  if (!website) return action;

  const nowIso = new Date().toISOString();
  await tx.run(
    `UPDATE "blocked_ips" SET "active" = 0 WHERE "websiteId" = ? AND "active" = 1 AND "expiresAt" IS NOT NULL AND "expiresAt" <= ?`,
    website.id,
    nowIso
  );

  if (sourceIp) {
    const activeBlock = await tx.get(
      `SELECT "id" FROM "blocked_ips" WHERE "websiteId" = ? AND "ipAddress" = ? AND "active" = 1`,
      website.id,
      sourceIp
    );
    if (activeBlock) return "BLOCKED";
  }

  const minAgo = new Date(Date.now() - MIN).toISOString();
  const ipRpm = sourceIp
    ? Number((await tx.get(
        `SELECT COUNT(*) AS c FROM "traffic_logs" WHERE "websiteId" = ? AND "sourceIp" = ? AND "timestamp" >= ?`,
        website.id,
        sourceIp,
        minAgo
      ))?.c || 0)
    : 0;

  if (sourceIp && website.rateLimitRpm && ipRpm >= website.rateLimitRpm) {
    action = "RATE_LIMITED";
  }

  const rules = await tx.all(`SELECT * FROM "waf_rules" WHERE "websiteId" = ? AND "enabled" = 1`, website.id);
  for (const rule of rules) {
    const target = String(rule.targetValue || "").trim();
    let matched = false;
    if (rule.ruleType === "IP_BLOCK" && sourceIp && matchIpOrCidr(sourceIp, target)) matched = true;
    else if (rule.ruleType === "PATH_SHIELD" && target && String(requestPath || "").toLowerCase().includes(target.toLowerCase())) matched = true;
    else if (rule.ruleType === "PROTOCOL_FILTER" && target.toUpperCase() === String(protocol || "").toUpperCase()) matched = true;
    else if (rule.ruleType === "RATE_LIMIT") {
      const ruleRpm = parseInt(target, 10);
      if (Number.isFinite(ruleRpm) && ruleRpm > 0 ? ipRpm >= ruleRpm : isThreat) matched = true;
    } else if (rule.ruleType === "JS_CHALLENGE" && isThreat) matched = true;

    if (matched) {
      await tx.run(`UPDATE "waf_rules" SET "hits" = "hits" + 1 WHERE "id" = ?`, rule.id);
      if (rule.action === "BLOCK") { action = "BLOCKED"; break; }
      if (rule.action === "CHALLENGE") action = "CHALLENGED";
      else if (rule.action === "RATE_LIMIT") action = "RATE_LIMITED";
    }
  }

  if (action === "ALLOWED" && website.underAttackMode) {
    action = isThreat ? "BLOCKED" : "CHALLENGED";
  }

  if (isThreat && ["ALLOWED", "CHALLENGED", "RATE_LIMITED"].includes(action)) {
    if (website.securityLevel === "HIGH") action = "CHALLENGED";
    else if (website.securityLevel === "UNDER_ATTACK") action = "BLOCKED";

    if (website.autoMitigation && confidence >= 75) {
      action = "BLOCKED";
      if (sourceIp && validateIpOrCidr(sourceIp)) {
        const expiresAt = new Date(Date.now() + 60 * MIN).toISOString();
        await tx.run(
          `INSERT INTO "blocked_ips" ("websiteId", "ipAddress", "reason", "active", "expiresAt", "createdById", "createdAt")
           VALUES (?, ?, ?, 1, ?, ?, ?)
           ON CONFLICT("websiteId", "ipAddress") DO UPDATE SET
             "active" = 1,
             "reason" = EXCLUDED."reason",
             "expiresAt" = EXCLUDED."expiresAt"`,
          website.id,
          sourceIp,
          `Auto-mitigated ${result.attack_signature || "DDoS"} (${confidence.toFixed(1)}%)`,
          expiresAt,
          userId ?? null,
          new Date().toISOString()
        );
      }
    }
  }

  return action;
}

async function updateIncidentCluster(tx, website, log, result) {
  if (!website || !result.is_threat) return null;
  const tenMinAgo = new Date(Date.now() - 10 * MIN).toISOString();
  const existing = await tx.get(
    `SELECT * FROM "incidents"
     WHERE "websiteId" = ? AND "status" IN ('OPEN', 'MITIGATING') AND "lastSeenAt" >= ?
     ORDER BY "id" DESC LIMIT 1`,
    website.id,
    tenMinAgo
  );

  const isBlocked = log.actionTaken === "BLOCKED" ? 1 : 0;

  if (existing) {
    const nextCount = Number(existing.eventCount) + 1;
    const nextBlocked = Number(existing.blockedCount) + isBlocked;
    const nextPeak = Math.max(Number(existing.peakScore), Number(result.threat_score || 0));
    const severity = nextCount >= 25 || nextPeak >= 95 ? "CRITICAL" : nextCount >= 8 ? "HIGH" : "MEDIUM";
    const status = nextBlocked > 0 && existing.status === "OPEN" ? "MITIGATING" : existing.status;

    await tx.run(
      `UPDATE "incidents"
       SET "eventCount" = ?, "blockedCount" = ?, "peakScore" = ?, "severity" = ?, "status" = ?,
           "attackVector" = ?, "topIp" = ?, "topCountry" = ?, "lastSeenAt" = ?,
           "mitigationSummary" = ?
       WHERE "id" = ?`,
      nextCount,
      nextBlocked,
      nextPeak,
      severity,
      status,
      result.attack_signature || existing.attackVector,
      log.sourceIp || existing.topIp,
      log.country || existing.topCountry,
      log.timestamp,
      `${nextBlocked}/${nextCount} malicious flows auto-mitigated at edge`,
      existing.id
    );
    return { incident: await tx.get(`SELECT * FROM "incidents" WHERE "id" = ?`, existing.id), isNew: false };
  }

  const twoMinAgo = new Date(Date.now() - 2 * MIN).toISOString();
  const recentThreatCount = Number((await tx.get(
    `SELECT COUNT(*) AS c FROM "traffic_logs" WHERE "websiteId" = ? AND "prediction" = 'DDoS' AND "timestamp" >= ?`,
    website.id,
    twoMinAgo
  ))?.c || 0);

  if (recentThreatCount < 2) return null;

  const seq = Number((await tx.get(`SELECT COALESCE(MAX("id"), 0) + 1 AS "nextId" FROM "incidents"`))?.nextId || 1);
  const code = `INC-${String(seq).padStart(4, "0")}`;
  const title = `${result.attack_signature || "DDoS Surge"} targeting ${website.name}`;

  const info = await tx.run(
    `INSERT INTO "incidents" ("code", "websiteId", "title", "severity", "status", "attackVector", "eventCount", "blockedCount", "peakScore", "topIp", "topCountry", "mitigationSummary", "startedAt", "lastSeenAt")
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    code,
    website.id,
    title,
    result.threat_score >= 90 ? "HIGH" : "MEDIUM",
    isBlocked ? "MITIGATING" : "OPEN",
    result.attack_signature || "DDoS",
    recentThreatCount,
    isBlocked,
    result.threat_score || 0,
    log.sourceIp || "",
    log.country || "Global",
    isBlocked ? "Auto-mitigation engaged on initial burst" : "Monitoring active surge",
    log.timestamp,
    log.timestamp
  );
  return { incident: await tx.get(`SELECT * FROM "incidents" WHERE "id" = ?`, info.lastInsertRowid), isNew: true };
}

export async function recordFlowEvent({ website, sourceIp, deviceId = "", protocol = "HTTPS", requestPath = "/", country = "Global", features, userId = null, skipVerifyCheck = false }) {
  if (website && !skipVerifyCheck && (website.verificationStatus !== "VERIFIED" || !website.monitoringEnabled)) {
    throw new Error("Only verified websites with active monitoring can record live traffic.");
  }

  const result = predictFlow(features);

  const { log, incidentInfo } = await runInTransaction(async (tx) => {
    const action = await evaluateWafAndMitigate(tx, website, sourceIp, protocol, requestPath, result, userId);
    const now = new Date().toISOString();

    const info = await tx.run(
      `INSERT INTO "traffic_logs" (
        "timestamp", "websiteId", "sourceIp", "destinationIp", "protocol", "requestPath", "country",
        "attackType", "attackClass", "actionTaken", "prediction", "confidence", "threatScore", "consensus", "featuresJson", "deviceId", "createdById"
      ) VALUES (?, ?, ?, '10.0.0.1', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      now,
      website ? website.id : null,
      sourceIp || "0.0.0.0",
      protocol || "HTTPS",
      requestPath || "/",
      country || "Global",
      result.attack_signature || "Normal Flow",
      result.attack_class || "Normal",
      action,
      result.prediction,
      result.confidence,
      result.threat_score,
      result.consensus,
      JSON.stringify(features),
      String(deviceId || "").slice(0, 64),
      userId ?? null
    );

    if (Number(info.lastInsertRowid) % 100 === 0) {
      await tx.run(
        `DELETE FROM "traffic_logs"
         WHERE "id" NOT IN (SELECT "id" FROM "traffic_logs" ORDER BY "id" DESC LIMIT ?)`,
        MAX_LOGS_DB
      );
    }

    const row = await tx.get(`SELECT * FROM "traffic_logs" WHERE "id" = ?`, info.lastInsertRowid);
    let incRes = null;

    if (website) {
      await tx.run(
        `UPDATE "websites"
         SET "totalRequests" = "totalRequests" + 1,
             "lastSeen" = ?,
             "benignRequests" = "benignRequests" + ?,
             "maliciousRequests" = "maliciousRequests" + ?,
             "lastAttackAt" = CASE WHEN ? = 1 THEN ? ELSE "lastAttackAt" END
         WHERE "id" = ?`,
        now,
        result.is_threat ? 0 : 1,
        result.is_threat ? 1 : 0,
        result.is_threat ? 1 : 0,
        now,
        website.id
      );

      if (result.is_threat) {
        incRes = await updateIncidentCluster(tx, website, row, result);
      }
    }
    return { log: row, incidentInfo: incRes };
  });

  if (incidentInfo?.isNew && website) {
    broadcastEvent("incident_alert", incidentInfo.incident, website.ownerId);
  }
  if (website && result.is_threat && website.emailAlertsEnabled) {
    dispatchAlert(website, { log, result }).catch(() => {});
  }
  if (website && log.actionTaken === "BLOCKED" && website.cloudflareSyncEnabled && log.sourceIp) {
    pushCloudflareBlock(website, log.sourceIp, `trafiQ Ai ${result.attack_signature || "DDoS"}`)
      .then((rid) => { if (rid) return writeAudit(website.ownerId, "CF_FIREWALL_SYNCED", `${log.sourceIp} -> ${rid}`); })
      .catch((err) => writeAudit(website.ownerId, "CF_FIREWALL_ERROR", `${log.sourceIp}: ${err.message}`));
  }
  broadcastEvent("flow_event", { log, websiteId: website?.id ?? null }, website?.ownerId ?? null);

  return { log, result };
}
