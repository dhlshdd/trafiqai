import { getDb } from "../db/database.js";

const CF_BASE = () => (process.env.TRAFIQ_CF_API_BASE || "https://api.cloudflare.com/client/v4").replace(/\/+$/, "");

async function cfRequest(method, path, token, body) {
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), 7000);
  try {
    const res = await fetch(`${CF_BASE()}${path}`, {
      method,
      signal: controller.signal,
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok || data.success === false) {
      const msg = data.errors?.[0]?.message || `Cloudflare API HTTP ${res.status}`;
      throw new Error(msg);
    }
    return data.result;
  } finally {
    clearTimeout(t);
  }
}

export async function testCloudflareZone(zoneId, apiToken) {
  if (!zoneId || !apiToken) throw new Error("Cloudflare Zone ID and API Token are required.");
  const res = await cfRequest("GET", `/zones/${encodeURIComponent(zoneId)}`, apiToken);
  return { id: res?.id || zoneId, name: res?.name || "Zone", status: res?.status || "active" };
}

export async function pushCloudflareBlock(website, ipAddress, reason = "trafiQ Ai DDoS Auto-Mitigation") {
  if (!website?.cloudflareSyncEnabled || !website.cloudflareZoneId || !website.cloudflareToken) return null;
  if (ipAddress.includes("/")) return null; // Cloudflare IP Access Rules take single IPs or /16 /24; keep single-IP clean

  const target = ipAddress.includes(":") ? "ip6" : "ip";
  const result = await cfRequest(
    "POST",
    `/zones/${encodeURIComponent(website.cloudflareZoneId)}/firewall/access_rules/rules`,
    website.cloudflareToken,
    {
      mode: "block",
      configuration: { target, value: ipAddress },
      notes: String(reason).slice(0, 200),
    }
  );
  const ruleId = result?.id || "";
  if (ruleId) {
    const db = getDb();
    await db.run(
      `UPDATE "blocked_ips" SET "cfRuleId" = ? WHERE "websiteId" = ? AND "ipAddress" = ?`,
      ruleId,
      website.id,
      ipAddress
    );
  }
  return ruleId;
}

export async function removeCloudflareBlock(website, cfRuleId) {
  if (!website?.cloudflareSyncEnabled || !website.cloudflareZoneId || !website.cloudflareToken || !cfRuleId) return false;
  await cfRequest(
    "DELETE",
    `/zones/${encodeURIComponent(website.cloudflareZoneId)}/firewall/access_rules/rules/${encodeURIComponent(cfRuleId)}`,
    website.cloudflareToken
  );
  return true;
}
