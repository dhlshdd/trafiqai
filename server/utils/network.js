import dns from "node:dns/promises";
import net from "node:net";

export function validateIpOrCidr(value) {
  const s = String(value || "").trim();
  if (!s) return false;
  if (s.includes("/")) {
    const [ip, prefixStr] = s.split("/");
    const prefix = Number(prefixStr);
    const kind = net.isIP(ip);
    if (kind === 4) return Number.isInteger(prefix) && prefix >= 0 && prefix <= 32;
    if (kind === 6) return Number.isInteger(prefix) && prefix >= 0 && prefix <= 128;
    return false;
  }
  return net.isIP(s) !== 0;
}

function ip4ToInt(ip) {
  return ip.split(".").reduce((acc, oct) => ((acc << 8) | (Number(oct) & 255)) >>> 0, 0);
}

/** Supports exact IPv4/IPv6 match and IPv4 CIDR match (e.g. 185.10.0.0/16). */
export function matchIpOrCidr(sourceIp, ruleTarget) {
  const ip = String(sourceIp || "").trim();
  const target = String(ruleTarget || "").trim();
  if (!ip || !target) return false;
  if (ip === target) return true;
  if (target.includes("/") && net.isIP(ip) === 4) {
    const [netIp, prefixStr] = target.split("/");
    const prefix = Number(prefixStr);
    if (net.isIP(netIp) === 4 && Number.isInteger(prefix) && prefix >= 0 && prefix <= 32) {
      const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
      return (ip4ToInt(ip) & mask) === (ip4ToInt(netIp) & mask);
    }
  }
  return false;
}

/** Extract real client IP behind Cloudflare / Nginx / load balancers. */
export function extractClientIp(req) {
  const cf = req.headers["cf-connecting-ip"];
  if (cf) return String(cf).split(",")[0].trim().replace(/^::ffff:/, "");
  const xff = req.headers["x-forwarded-for"];
  if (xff) return String(xff).split(",")[0].trim().replace(/^::ffff:/, "");
  const xri = req.headers["x-real-ip"];
  if (xri) return String(xri).trim().replace(/^::ffff:/, "");
  return String(req.socket?.remoteAddress || "0.0.0.0").replace(/^::ffff:/, "");
}

/**
 * Production domain ownership verification (3 methods):
 * 1. DNS TXT record on `_trafiq-verify.<host>` or `<host>`
 * 2. HTML <meta name="ntm-verification" content="...">
 * 3. Plain-text file at /.well-known/trafiq-verification.txt
 */
export async function verifyWebsiteOwnershipServer(website) {
  const token = website.verificationToken;
  let parsed;
  try {
    parsed = new URL(website.url);
  } catch {
    return [false, "Invalid website URL."];
  }

  // 1. DNS TXT Record check
  const hostname = parsed.hostname;
  for (const dnsTarget of [`_trafiq-verify.${hostname}`, hostname]) {
    try {
      const records = await dns.resolveTxt(dnsTarget);
      const flat = records.map((chunks) => chunks.join("")).join("\n");
      if (flat.includes(token)) {
        return [true, `Domain ownership verified via DNS TXT record on ${dnsTarget}.`];
      }
    } catch {
      /* no TXT record on this host */
    }
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    // 2. HTML <meta> tag check
    try {
      const res = await fetch(website.url, {
        signal: controller.signal,
        headers: { "User-Agent": "trafiQ-Ai-Verifier/2.0" },
      });
      if (res.ok) {
        const html = await res.text();
        const re = /<meta[^>]+name=["']ntm-verification["'][^>]*content=["']([^"']+)["']/gi;
        let m;
        while ((m = re.exec(html))) {
          if (m[1].trim() === token) {
            return [true, "Domain ownership verified via HTML <meta name=\"ntm-verification\"> tag."];
          }
        }
      }
    } catch {
      /* fallback to well-known */
    }

    // 3. /.well-known/trafiq-verification.txt check
    try {
      const wkUrl = `${parsed.origin}/.well-known/trafiq-verification.txt`;
      const res = await fetch(wkUrl, {
        signal: controller.signal,
        headers: { "User-Agent": "trafiQ-Ai-Verifier/2.0" },
      });
      if (res.ok) {
        const body = await res.text();
        if (body.includes(token)) {
          return [true, "Domain ownership verified via /.well-known/trafiq-verification.txt."];
        }
      }
    } catch {
      /* unreachable */
    }

    return [
      false,
      "Verification token not found via DNS TXT, HTML meta tag, or /.well-known/trafiq-verification.txt. Ensure DNS has propagated or the site is publicly reachable.",
    ];
  } finally {
    clearTimeout(timer);
  }
}

/** Real HTTP reachability & latency probe for verified origin servers. */
export async function probeWebsiteHealth(website) {
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const res = await fetch(website.url, {
      method: "GET",
      redirect: "follow",
      signal: controller.signal,
      headers: { "User-Agent": "trafiQ-Ai-HealthProbe/2.0" },
    });
    const latencyMs = Date.now() - started;
    return {
      reachable: res.status < 500,
      statusCode: res.status,
      statusLabel: `HTTP ${res.status}`,
      latencyMs,
      https: website.url.startsWith("https://"),
      checkedAt: new Date().toISOString(),
    };
  } catch (err) {
    return {
      reachable: false,
      statusCode: 0,
      statusLabel: err.name === "AbortError" ? "TIMEOUT" : "UNREACHABLE",
      latencyMs: Date.now() - started,
      https: website.url.startsWith("https://"),
      error: err.message,
      checkedAt: new Date().toISOString(),
    };
  } finally {
    clearTimeout(timer);
  }
}

export const COUNTRY_COORDS = {
  "India": { lat: 19.07, lon: 72.87 },
  "United States": { lat: 39.82, lon: -98.58 },
  "Germany": { lat: 50.11, lon: 8.68 },
  "Brazil": { lat: -23.55, lon: -46.63 },
  "Singapore": { lat: 1.35, lon: 103.81 },
  "United Kingdom": { lat: 51.5, lon: -0.12 },
  "Japan": { lat: 35.67, lon: 139.65 },
  "Netherlands": { lat: 52.37, lon: 4.89 },
  "Russia": { lat: 55.75, lon: 37.61 },
  "China": { lat: 31.23, lon: 121.47 },
  "Vietnam": { lat: 21.02, lon: 105.83 },
  "France": { lat: 48.85, lon: 2.35 },
  "Global": { lat: 40.71, lon: -74.0 },
};
