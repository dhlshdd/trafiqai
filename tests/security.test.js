import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "trafiq-sec-test-"));
process.env.TRAFIQ_DATA_DIR = tempDir;

const {
  checkRateLimit,
  hashPassword,
  signBeaconToken,
  signToken,
  verifyBeaconSignature,
  verifyPassword,
  verifyToken,
} = await import("../server/utils/auth.js");
const { matchIpOrCidr, validateIpOrCidr } = await import("../server/utils/network.js");

test.after(() => {
  fs.rmSync(tempDir, { recursive: true, force: true });
});

test("scrypt password hashing verifies correct password and rejects wrong one", () => {
  const hash = hashPassword("StrongCollegePass#2026");
  assert.ok(hash.includes(":"));
  assert.equal(verifyPassword("StrongCollegePass#2026", hash), true);
  assert.equal(verifyPassword("wrong", hash), false);
});

test("HMAC JWT signing verifies payload and rejects tampered tokens", () => {
  const token = signToken({ id: 42, username: "alice", isStaff: true });
  const payload = verifyToken(token);
  assert.equal(payload.sub, 42);
  assert.equal(payload.username, "alice");
  assert.equal(payload.isStaff, true);

  const tampered = token.slice(0, -4) + "AAAA";
  assert.equal(verifyToken(tampered), null);
});

test("Beacon HMAC signatures validate fresh timestamps and reject tampering or expiry", () => {
  const ts = Date.now();
  const sig = signBeaconToken("abc123", ts);
  assert.equal(verifyBeaconSignature("abc123", ts, sig), true);
  assert.equal(verifyBeaconSignature("abc123", ts, "bad_sig"), false);
  assert.equal(verifyBeaconSignature("abc123", ts - 48 * 3600_000, sig), false);
});

test("IPv4, IPv6, and CIDR validation and matching work accurately", () => {
  assert.equal(validateIpOrCidr("198.51.100.42"), true);
  assert.equal(validateIpOrCidr("198.51.100.0/24"), true);
  assert.equal(validateIpOrCidr("2001:db8::1"), true);
  assert.equal(validateIpOrCidr("999.999.1.1"), false);
  assert.equal(validateIpOrCidr("198.51.100.0/40"), false);

  assert.equal(matchIpOrCidr("198.51.100.77", "198.51.100.0/24"), true);
  assert.equal(matchIpOrCidr("198.51.101.77", "198.51.100.0/24"), false);
  assert.equal(matchIpOrCidr("10.0.0.5", "10.0.0.5"), true);
});

test("Sliding-window rate limiter enforces max requests", () => {
  const key = "unit-ip-" + Date.now();
  for (let i = 0; i < 3; i++) {
    assert.equal(checkRateLimit("unit", key, 3, 60_000).allowed, true);
  }
  const blocked = checkRateLimit("unit", key, 3, 60_000);
  assert.equal(blocked.allowed, false);
  assert.ok(blocked.retryAfterSec >= 1);
});
