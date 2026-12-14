import { useState } from "react";
import { Link, Navigate, useNavigate, useParams } from "react-router-dom";
import { api, API_BASE } from "../api/client";
import { useApp } from "../store/AppContext";
import { SECURITY_LEVELS } from "../store/db";
import { userWebsites } from "../store/engine";
import { PageHeader, Stat, pct } from "../components/ui";

export default function WebsiteDetail() {
  const { id } = useParams();
  const { db, user, updateWebsite, deleteWebsite, verifyWebsite, probeWebsite, testAlert, flash } = useApp();
  const nav = useNavigate();
  const w = userWebsites(db, user).find((x) => x.id === Number(id));
  const [busy, setBusy] = useState(false);
  const [probing, setProbing] = useState(false);
  const [cfBusy, setCfBusy] = useState(false);
  const [sdkTab, setSdkTab] = useState("script");
  const [sec, setSec] = useState(null);
  const [cfForm, setCfForm] = useState(null);
  if (!w) return <Navigate to="/websites" replace />;

  const form = sec || { securityLevel: w.securityLevel, rateLimitRpm: w.rateLimitRpm, proxyEnabled: w.proxyEnabled, autoMitigation: w.autoMitigation, emailAlertsEnabled: w.emailAlertsEnabled };
  const cf = cfForm || { cloudflareZoneId: w.cloudflareZoneId || "", cloudflareToken: "", cloudflareSyncEnabled: !!w.cloudflareSyncEnabled };
  const owner = db.users.find((u) => u.id === w.ownerId) || user;
  const blockedCount = db.blocked.filter((b) => b.websiteId === w.id && b.active).length;
  const ruleCount = db.rules.filter((r) => r.websiteId === w.id).length;

  let hostname = "yourdomain.com";
  try { hostname = new URL(w.url).hostname; } catch { /* ignore */ }
  const originBase = API_BASE || window.location.origin;

  const verify = async () => {
    setBusy(true);
    try {
      const [ok, msg] = await verifyWebsite(w.id);
      flash(msg, ok ? "success" : "error");
    } catch (err) { flash(err.message, "error"); }
    finally { setBusy(false); }
  };

  const runProbe = async () => {
    setProbing(true);
    try {
      const probe = await probeWebsite(w.id);
      flash(`Origin ${probe.statusLabel} (${probe.latencyMs}ms)`, probe.reachable ? "success" : "warning");
    } catch (err) {
      flash(err.message, "error");
    } finally {
      setProbing(false);
    }
  };

  const toggleMonitoring = async () => {
    const on = !w.monitoringEnabled;
    await updateWebsite(w.id, { monitoringEnabled: on, status: on ? "ACTIVE" : "PAUSED" }, ["WEBSITE_MONITORING_CHANGED", `${w.name}: ${on ? "ACTIVE" : "PAUSED"}`]);
    flash(`${w.name} monitoring set to ${on ? "ACTIVE" : "PAUSED"}.`);
  };

  const toggleUnderAttack = async () => {
    const on = !w.underAttackMode;
    await updateWebsite(w.id, { underAttackMode: on, securityLevel: on ? "UNDER_ATTACK" : "MEDIUM" }, ["UNDER_ATTACK_MODE", `${w.name}: ${on ? "ENABLED" : "DISABLED"}`]);
    setSec(null);
    flash(`Under Attack Mode ${on ? "ENABLED" : "DISABLED"} for ${w.name}.`, "warning");
  };

  const saveSecurity = async (e) => {
    e.preventDefault();
    const rpm = Math.min(Math.max(parseInt(form.rateLimitRpm, 10) || w.rateLimitRpm, 10), 100000);
    await updateWebsite(w.id, { ...form, rateLimitRpm: rpm, underAttackMode: form.securityLevel === "UNDER_ATTACK" }, ["WEBSITE_SECURITY_UPDATED", `${w.name}: ${form.securityLevel}`]);
    setSec(null);
    flash("Edge security and alert settings updated.");
  };

  const remove = async () => {
    if (!window.confirm("Delete this zone and its related monitoring data?")) return;
    await deleteWebsite(w.id);
    flash("Website deleted successfully.");
    nav("/websites");
  };

  const copyText = async (txt, label) => {
    try {
      await navigator.clipboard.writeText(txt);
      flash(`${label} copied to clipboard.`);
    } catch {
      flash("Copy failed — please select and copy manually.", "warning");
    }
  };

  const set = (k, v) => setSec({ ...form, [k]: v });

  const saveCloudflare = async (e) => {
    e.preventDefault();
    setCfBusy(true);
    try {
      await updateWebsite(w.id, {
        cloudflareZoneId: cf.cloudflareZoneId.trim(),
        cloudflareToken: cf.cloudflareToken.trim() || undefined,
        cloudflareSyncEnabled: cf.cloudflareSyncEnabled,
      }, ["CF_SETTINGS_UPDATED", w.name]);
      setCfForm(null);
      flash("Cloudflare Edge Firewall sync settings saved.");
    } catch (err) {
      flash(err.message, "error");
    } finally {
      setCfBusy(false);
    }
  };

  const testCloudflare = async () => {
    setCfBusy(true);
    try {
      const res = await api.post(`/api/websites/${w.id}/cloudflare-test`, {
        cloudflareZoneId: cf.cloudflareZoneId.trim(),
        cloudflareToken: cf.cloudflareToken.trim(),
      });
      flash(res.message);
    } catch (err) {
      flash(err.message, "error");
    } finally {
      setCfBusy(false);
    }
  };

  const snippets = {
    script: `<script src="${originBase}/api/beacon.js?token=${w.verificationToken}" async></script>`,
    express: `// Express / Node.js Middleware — inspect every incoming request\napp.use((req, res, next) => {\n  const started = Date.now();\n  res.on("finish", () => {\n    fetch("${originBase}/api/ingest", {\n      method: "POST",\n      headers: { "Content-Type": "application/json", "X-Website-Token": "${w.verificationToken}" },\n      body: JSON.stringify({\n        sourceIp: req.headers["x-forwarded-for"] || req.ip,\n        protocol: req.protocol.toUpperCase(),\n        requestPath: req.originalUrl,\n        duration_ms: Date.now() - started,\n        bytes: Number(req.headers["content-length"]) || 512\n      })\n    }).catch(() => {});\n  });\n  next();\n});`,
    curl: `curl -X POST ${originBase}/api/ingest \\\n  -H "Content-Type: application/json" \\\n  -H "X-Website-Token: ${w.verificationToken}" \\\n  -d '{"sourceIp":"203.0.113.10","protocol":"HTTPS","requestPath":"/","duration_ms":95,"bytes":540}'`,
  };

  return (
    <>
      <PageHeader kicker="PRODUCTION ZONE MANAGEMENT" title={w.name}
        right={<div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <button type="button" className={w.underAttackMode ? "danger-button" : "secondary-button"} onClick={toggleUnderAttack}>
            {w.underAttackMode ? "⚠ Disable Under Attack Mode" : "⚡ Enable Under Attack Mode"}</button>
          <Link to="/websites" className="secondary-button">← My Zones</Link></div>}>
        {w.url} · {w.proxyEnabled ? <span className="orange-cloud">☁ Edge Proxied</span> : <span className="grey-cloud">DNS Only</span>}
        {w.lastHealthStatus && <> · Origin: <strong>{w.lastHealthStatus}</strong> ({w.lastLatencyMs}ms)</>}
      </PageHeader>

      {w.underAttackMode && (
        <div className="under-attack-banner"><div><strong>⚡ UNDER ATTACK MODE ENABLED</strong>
          <div style={{ fontSize: 12, opacity: 0.9 }}>Incoming suspicious traffic is challenged or auto-blocked immediately at the edge.</div></div></div>
      )}

      <div className="stats-grid">
        <Stat label="MONITORING" value={w.status} meta={w.monitoringEnabled ? "Live telemetry active" : "Monitoring paused"} />
        <Stat label="SECURITY LEVEL" value={w.securityLevel} meta={`Auto-block: ${w.autoMitigation ? "ON" : "OFF"}`} />
        <Stat label="TOTAL REQUESTS" value={w.totalRequests} meta={`${blockedCount} active IP blocks`} />
        <Stat label="THREATS DETECTED" value={w.maliciousRequests} danger meta={`${pct(w.maliciousRequests, w.totalRequests)}% threat ratio`} />
      </div>

      <div className="dashboard-grid">
        <div className="panel">
          <div className="panel-header"><div><span className="page-kicker">DOMAIN OWNERSHIP &amp; SENSOR SDK</span><h2>Verification &amp; Live Integration</h2></div></div>
          {w.verificationStatus === "VERIFIED" ? (
            <>
              <div className="security-note verified"><strong>✓ Domain Verified</strong><p>Ownership confirmed. Start live monitoring and install the Edge Beacon script or server middleware on your production site.</p></div>
              <div style={{ marginTop: 14 }}>
                <div className="page-kicker">EDGE SENSOR TOKEN (X-Website-Token)</div>
                <code className="code-block-box">{w.verificationToken}</code>

                <div className="cf-tabs" style={{ marginTop: 14, marginBottom: 8 }}>
                  <button type="button" className={`cf-tab ${sdkTab === "script" ? "active" : ""}`} onClick={() => setSdkTab("script")}>HTML &lt;script&gt; Beacon</button>
                  <button type="button" className={`cf-tab ${sdkTab === "express" ? "active" : ""}`} onClick={() => setSdkTab("express")}>Node / Express Middleware</button>
                  <button type="button" className={`cf-tab ${sdkTab === "curl" ? "active" : ""}`} onClick={() => setSdkTab("curl")}>REST cURL</button>
                </div>
                <pre className="code-block-box" style={{ whiteSpace: "pre-wrap", fontSize: 11 }}>{snippets[sdkTab]}</pre>
                <button type="button" className="secondary-button sm-btn" style={{ marginTop: 8 }} onClick={() => copyText(snippets[sdkTab], "Integration snippet")}>
                  ⧉ Copy Integration Snippet
                </button>
              </div>
            </>
          ) : (
            <>
              <div className="security-note">
                <strong>Option 1 — DNS TXT Record (Recommended)</strong>
                <p>Add a TXT record for <code>_trafiq-verify.{hostname}</code> (or root <code>{hostname}</code>) with value:</p>
                <code className="code-block-box">{w.verificationToken}</code>
                <p style={{ marginTop: 10 }}><strong>Option 2 — HTML Meta Tag</strong></p>
                <p>Place inside your website&apos;s <code>&lt;head&gt;</code>:</p>
                <code className="code-block-box">{`<meta name="ntm-verification" content="${w.verificationToken}">`}</code>
                <p style={{ marginTop: 10 }}><strong>Option 3 — Well-Known File (SPAs / Static Hosts)</strong></p>
                <p>Serve a plain-text file at <code>{w.url}/.well-known/trafiq-verification.txt</code> containing your token.</p>
              </div>
              <div style={{ marginTop: 12, display: "flex", gap: 10, flexWrap: "wrap" }}>
                <button className="primary-button" type="button" onClick={verify} disabled={busy}>{busy ? "Verifying DNS / HTTP…" : "✓ Verify Domain Ownership"}</button>
              </div>
            </>
          )}

          <hr style={{ borderColor: "var(--border)", margin: "18px 0" }} />
          <div className="panel-header"><div><span className="page-kicker">EDGE PROTECTION SETTINGS</span><h2>Security Controls</h2></div></div>
          <form onSubmit={saveSecurity} style={{ display: "grid", gap: 12 }}>
            <div>
              <label style={{ display: "block", fontSize: 11, marginBottom: 5 }}>Security Level</label>
              <select style={{ width: "100%" }} value={form.securityLevel} onChange={(e) => set("securityLevel", e.target.value)}>
                {SECURITY_LEVELS.map(([v, l]) => <option key={v} value={v}>{l} ({v})</option>)}
              </select>
            </div>
            <div>
              <label style={{ display: "block", fontSize: 11, marginBottom: 5 }}>Rate Limit Threshold (Requests / Minute)</label>
              <input type="number" min={10} max={100000} style={{ width: "100%" }} value={form.rateLimitRpm} onChange={(e) => set("rateLimitRpm", e.target.value)} />
            </div>
            <label className="check-row"><input type="checkbox" checked={form.proxyEnabled} onChange={(e) => set("proxyEnabled", e.target.checked)} /> Enable Edge Proxy Shield</label>
            <label className="check-row"><input type="checkbox" checked={form.autoMitigation} onChange={(e) => set("autoMitigation", e.target.checked)} /> Auto-Block High-Confidence DDoS IPs (&ge; 75% confidence, 1h TTL)</label>
            <label className="check-row"><input type="checkbox" checked={form.emailAlertsEnabled} onChange={(e) => set("emailAlertsEnabled", e.target.checked)} /> Instant Email &amp; Webhook Alerts ({owner?.email || "Set in Profile"})</label>
            <button type="submit" className="primary-button">Save Security Settings</button>
          </form>
        </div>

        <div className="panel">
          <div className="panel-header"><div><span className="page-kicker">OPERATIONS</span><h2>Zone Actions</h2></div></div>
          <div style={{ display: "grid", gap: 10 }}>
            <button className="primary-button" style={{ width: "100%" }} type="button" onClick={toggleMonitoring}
              disabled={w.verificationStatus !== "VERIFIED"} title={w.verificationStatus !== "VERIFIED" ? "Verify domain ownership first" : undefined}>
              {w.monitoringEnabled ? "⏸ Pause Live Monitoring" : "▶ Start Live Monitoring"}</button>
            <button className="secondary-button" style={{ width: "100%" }} type="button" onClick={runProbe} disabled={probing}>
              {probing ? "Probing Origin…" : "🩺 Probe Origin Health & Latency"}</button>
            <button className="secondary-button" style={{ width: "100%" }} type="button" onClick={async () => { const [ok, m] = await testAlert(w.id); flash(m, ok ? "success" : "error"); }}>✉ Send Test Alert (Email / Webhook)</button>
            <Link className="secondary-button" to={`/live-monitor?website=${w.id}`}>◉ Open Live Monitor</Link>
            <Link className="secondary-button" to={`/website/${w.id}/analytics`}>📊 Open Analytics</Link>
            <Link className="secondary-button" to="/incidents">⚑ View Zone Incidents</Link>
            <Link className="secondary-button" to="/waf-rules">🛡 Configure WAF Rules ({ruleCount})</Link>
            <button className="danger-button" style={{ width: "100%" }} type="button" onClick={remove}>Delete Zone</button>
          </div>

          <hr style={{ borderColor: "var(--border)", margin: "18px 0" }} />
          <div className="panel-header">
            <div><span className="page-kicker">OPTIONAL EDGE SYNC</span><h2>Cloudflare Firewall API</h2></div>
            {w.cloudflareConfigured && <span className="cf-cloud-pill">Token Saved</span>}
          </div>
          <p style={{ fontSize: 11, color: "var(--muted)", marginBottom: 10 }}>
            Push auto-blocked &amp; manually blocked attacker IPs directly to your Cloudflare Zone Access Rules.
          </p>
          <form onSubmit={saveCloudflare} style={{ display: "grid", gap: 10 }}>
            <input placeholder="Cloudflare Zone ID" value={cf.cloudflareZoneId}
              onChange={(e) => setCfForm({ ...cf, cloudflareZoneId: e.target.value })} />
            <input type="password" placeholder={w.cloudflareConfigured ? "API Token saved (enter to replace)" : "Cloudflare API Token (Zone:Firewall Services:Edit)"}
              value={cf.cloudflareToken} onChange={(e) => setCfForm({ ...cf, cloudflareToken: e.target.value })} />
            <label className="check-row">
              <input type="checkbox" checked={cf.cloudflareSyncEnabled}
                onChange={(e) => setCfForm({ ...cf, cloudflareSyncEnabled: e.target.checked })} />
              Sync IP blocks &amp; unblocks to Cloudflare
            </label>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <button type="submit" className="primary-button sm-btn" disabled={cfBusy}>Save Sync</button>
              <button type="button" className="secondary-button sm-btn" disabled={cfBusy} onClick={testCloudflare}>Test Connection</button>
            </div>
          </form>
        </div>
      </div>
    </>
  );
}
