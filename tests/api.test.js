import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";

const PORT = 4195;
const CF_PORT = 4196;
const BASE = `http://localhost:${PORT}`;
const tempDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "trafiq-api-test-"));

let srv;
let mockCfServer;
const cfActions = [];

async function apiReq(method, p, body, headers = {}) {
  const res = await fetch(BASE + p, {
    method,
    redirect: "manual",
    headers: { "Content-Type": "application/json", ...headers },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
  return { status: res.status, headers: res.headers, data };
}

test.before(async () => {
  // Start mock Cloudflare API server
  mockCfServer = http.createServer((req, res) => {
    let body = "";
    req.on("data", (c) => { body += c; });
    req.on("end", () => {
      cfActions.push({ method: req.method, url: req.url, body });
      res.writeHead(200, { "Content-Type": "application/json" });
      if (req.method === "GET") {
        res.end(JSON.stringify({ success: true, result: { id: "cf-zone-123", name: "college.edu", status: "active" } }));
      } else if (req.method === "POST") {
        res.end(JSON.stringify({ success: true, result: { id: "cf-rule-999" } }));
      } else {
        res.end(JSON.stringify({ success: true, result: { id: "cf-rule-999" } }));
      }
    });
  });
  await new Promise((r) => mockCfServer.listen(CF_PORT, "127.0.0.1", r));

  srv = spawn(process.execPath, ["server/index.js"], {
    env: {
      ...process.env,
      PORT: String(PORT),
      TRAFIQ_DATA_DIR: tempDataDir,
      TRAFIQ_CF_API_BASE: `http://127.0.0.1:${CF_PORT}`,
      FORCE_HTTPS: "true",
    },
    stdio: ["ignore", "pipe", "pipe"],
  });

  for (let i = 0; i < 40; i++) {
    try {
      const r = await fetch(BASE + "/api/health");
      if (r.ok) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error("API test server failed to start");
});

test.after(() => {
  try { srv?.kill(); } catch {}
  try { mockCfServer?.close(); } catch {}
  setTimeout(() => {
    try { fs.rmSync(tempDataDir, { recursive: true, force: true }); } catch {}
  }, 300);
});

test("Full production API lifecycle: setup, verification, Cloudflare sync, signed beacon, incidents, backups & rollback", async () => {
  // 1. HTTPS enforcement & health exemption
  const hRes = await apiReq("GET", "/api/health");
  assert.equal(hRes.status, 200);
  assert.equal(hRes.data.forceHttps, true);

  const redir = await apiReq("GET", "/api/public/overview", null, { "X-Forwarded-Proto": "http" });
  assert.equal(redir.status, 301);

  // 2. Initial Admin Setup + lock
  const s1 = await apiReq("GET", "/api/auth/setup-status");
  assert.equal(s1.data.needsSetup, true);

  const setup = await apiReq("POST", "/api/auth/setup", {
    username: "collegeadmin",
    email: "admin@college.edu",
    password: "CollegeProject!2026",
  });
  assert.equal(setup.status, 201);
  const authH = { Authorization: `Bearer ${setup.data.token}` };

  const locked = await apiReq("POST", "/api/auth/setup", {
    username: "evil",
    email: "e@x.com",
    password: "EvilPassword123",
  });
  assert.equal(locked.status, 403);

  // 3. Website creation + server-side HTML meta verification + origin probe
  let verifyTok = "";
  const originSrv = http.createServer((rq, rs) => {
    rs.writeHead(200, { "Content-Type": "text/html" });
    rs.end(`<meta name="ntm-verification" content="${verifyTok}">`);
  });
  await new Promise((r) => originSrv.listen(0, "127.0.0.1", r));
  const originPort = originSrv.address().port;

  let site;
  try {
    const created = await apiReq("POST", "/api/websites", { name: "College Portal", url: `http://127.0.0.1:${originPort}` }, authH);
    assert.equal(created.status, 201);
    site = created.data.website;
    verifyTok = site.verificationToken;

    const ver = await apiReq("POST", `/api/websites/${site.id}/verify`, {}, authH);
    assert.equal(ver.data.ok, true);

    const probe = await apiReq("POST", `/api/websites/${site.id}/probe`, {}, authH);
    assert.equal(probe.data.probe.reachable, true);
    assert.equal(probe.data.probe.statusCode, 200);
  } finally {
    originSrv.close();
  }

  // 4. Cloudflare Edge Firewall Sync (token masked in response)
  const cfPatch = await apiReq("PATCH", `/api/websites/${site.id}`, {
    monitoringEnabled: true,
    status: "ACTIVE",
    cloudflareZoneId: "cf-zone-123",
    cloudflareToken: "cf-secret-token-xyz",
    cloudflareSyncEnabled: true,
  }, authH);
  assert.equal(cfPatch.data.website.cloudflareConfigured, true);
  assert.equal(cfPatch.data.website.cloudflareToken, undefined);

  const cfTest = await apiReq("POST", `/api/websites/${site.id}/cloudflare-test`, {}, authH);
  assert.equal(cfTest.status, 200);
  assert.equal(cfTest.data.ok, true);

  // Manual IP block pushes to Cloudflare API & stores cfRuleId
  const blk = await apiReq("POST", "/api/blocked-ips", {
    websiteId: site.id,
    ipAddress: "203.0.113.99",
    reason: "Manual test block",
  }, authH);
  assert.equal(blk.status, 201);
  assert.equal(blk.data.cfRuleId, "cf-rule-999");
  assert.ok(cfActions.some((a) => a.method === "POST" && a.url.includes("firewall/access_rules/rules")));

  // 5. Signed Beacon & Per-Device ID + Tamper Rejection
  const beaconTxt = await (await fetch(`${BASE}/api/beacon.js?token=${site.verificationToken}`)).text();
  const ts = Number(beaconTxt.match(/beaconTs:\s*(\d+)/)[1]);
  const sig = beaconTxt.match(/beaconSig:\s*"([^"]+)"/)[1];

  const badIng = await apiReq("POST", "/api/ingest", {
    websiteToken: site.verificationToken,
    beaconTs: ts,
    beaconSig: "tampered",
  });
  assert.equal(badIng.status, 401);

  const goodIng = await apiReq("POST", "/api/ingest", {
    websiteToken: site.verificationToken,
    beaconTs: ts,
    beaconSig: sig,
    deviceId: "d_student_1",
    requestPath: "/grades",
    duration_ms: 95,
    bytes: 520,
  });
  assert.equal(goodIng.status, 200);
  assert.equal(goodIng.data.log.deviceId, "d_student_1");

  // 6. CIDR WAF Rule + Attack Burst -> Incident Clustering
  await apiReq("POST", "/api/waf-rules", {
    websiteId: site.id,
    name: "Block Attack Subnet",
    ruleType: "IP_BLOCK",
    targetValue: "198.51.100.0/24",
    action: "BLOCK",
  }, authH);

  const floodFeatures = {
    "Flow Duration": 1200, "Total Fwd Packets": 150, "Total Backward Packets": 2,
    "Total Length of Fwd Packets": 75000, "Total Length of Bwd Packets": 160,
    "Fwd Packet Length Mean": 500, "Bwd Packet Length Mean": 80,
    "Flow Bytes/s": 62633333, "Flow Packets/s": 126666, "Packet Length Mean": 494.5,
    "Packet Length Std": 265, "Packet Length Variance": 70225,
  };
  for (let i = 0; i < 3; i++) {
    await apiReq("POST", "/api/ingest", {
      websiteToken: site.verificationToken,
      sourceIp: `198.51.100.${10 + i}`,
      protocol: "HTTP",
      requestPath: "/login",
      country: "Russia",
      features: floodFeatures,
    });
  }
  const inc = await apiReq("GET", "/api/incidents", null, authH);
  assert.ok(inc.data.incidents.length >= 1);
  const resInc = await apiReq("POST", `/api/incidents/${inc.data.incidents[0].id}/action`, { action: "resolve" }, authH);
  assert.equal(resInc.data.incident.status, "RESOLVED");

  // 7. SQLite Hot Backup + Observability
  const bk = await apiReq("POST", "/api/admin/backup", {}, authH);
  assert.equal(bk.status, 201);
  const obs = await apiReq("GET", "/api/admin/observability", null, authH);
  assert.equal(obs.status, 200);
  assert.ok(obs.data.backups.length >= 1);
  assert.equal(obs.data.ai.drift.status, "HEALTHY");

  // 8. Model Versioning & Rollback
  const retrain = await apiReq("POST", "/api/ml/train", { nTrees: 14, gbdtTrees: 16, mlpEpochs: 20 }, authH);
  assert.equal(retrain.status, 200);
  assert.ok(retrain.data.versionTag);
  const rb = await apiReq("POST", "/api/ml/rollback", { versionTag: "v2.0.0-base" }, authH);
  assert.equal(rb.status, 200);
  assert.equal(rb.data.ok, true);

  // 9. Profile username update, duplicate guard, /api/auth/me token rotation, and Google OAuth guard
  const regUser = await apiReq("POST", "/api/auth/register", {
    username: "student1",
    email: "student1@college.edu",
    password: "StudentPassword!2026",
  });
  assert.equal(regUser.status, 201);
  const stuH = { Authorization: `Bearer ${regUser.data.token}` };

  const badName = await apiReq("PUT", "/api/auth/profile", { username: "x!" }, stuH);
  assert.equal(badName.status, 400);

  const dupName = await apiReq("PUT", "/api/auth/profile", { username: "collegeadmin" }, stuH);
  assert.equal(dupName.status, 409);

  const renamed = await apiReq("PUT", "/api/auth/profile", { username: "student_one" }, stuH);
  assert.equal(renamed.status, 200);
  assert.equal(renamed.data.user.username, "student_one");

  const meRes = await apiReq("GET", "/api/auth/me", null, stuH);
  assert.equal(meRes.status, 200);
  assert.equal(meRes.data.user.username, "student_one");
  assert.ok(meRes.data.token);

  const loginRenamed = await apiReq("POST", "/api/auth/login", {
    username: "student_one",
    password: "StudentPassword!2026",
  });
  assert.equal(loginRenamed.status, 200);

  const googleUnconfigured = await apiReq("POST", "/api/auth/google", { credential: "fake-token" });
  assert.equal(googleUnconfigured.status, 503);
});
