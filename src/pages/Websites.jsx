import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useApp } from "../store/AppContext";
import { userWebsites } from "../store/engine";
import { PageHeader, ZoneBadge } from "../components/ui";

export function Websites() {
  const { db, user, updateWebsite, flash } = useApp();
  const websites = userWebsites(db, user);
  const toggle = async (w) => {
    if (w.verificationStatus !== "VERIFIED") return flash("Verify domain ownership before enabling monitoring.", "error");
    const on = !w.monitoringEnabled;
    await updateWebsite(w.id, { monitoringEnabled: on, status: on ? "ACTIVE" : "PAUSED", lastSeen: on ? new Date().toISOString() : w.lastSeen }, ["WEBSITE_MONITORING_CHANGED", `${w.name}: ${on ? "ACTIVE" : "PAUSED"}`]);
    flash(`${w.name} monitoring set to ${on ? "ACTIVE" : "PAUSED"}.`);
  };
  return (
    <>
      <PageHeader kicker="EDGE ZONE DIRECTORY" title="My Zones (Websites)" right={<Link to="/websites/add" className="primary-button">+ Add a Site</Link>}>
        Manage DNS/HTTP domain verification, Edge Proxy status, origin health, and Under Attack controls across your production domains.
      </PageHeader>
      <div className="website-grid">
        {websites.map((w) => (
          <div className="website-card" key={w.id}>
            <div className="website-card-top"><div className="website-icon">☁</div><div style={{ display: "flex", gap: 6, alignItems: "center" }}><ZoneBadge w={w} /></div></div>
            <h2>{w.name}</h2>
            <div className="website-url">{w.url}</div>
            <div className="website-stats">
              <div><span>Requests</span><strong>{w.totalRequests}</strong></div>
              <div><span>Normal</span><strong>{w.benignRequests}</strong></div>
              <div><span>Threats</span><strong className="danger-text">{w.maliciousRequests}</strong></div>
            </div>
            <div className="website-actions">
              <Link className="secondary-button" to={`/websites/${w.id}`}>Manage</Link>
              <Link className="secondary-button" to={`/website/${w.id}/analytics`}>Analytics</Link>
              <button type="button" className={`website-action ${w.monitoringEnabled ? "pause" : "start"}`} disabled={w.verificationStatus !== "VERIFIED"}
                title={w.verificationStatus !== "VERIFIED" ? "Verify ownership first" : undefined} onClick={() => toggle(w)}>
                {w.monitoringEnabled ? "Pause" : "Start"}
              </button>
            </div>
            <small className="verification-line">
              {w.verificationStatus} · Level: {w.securityLevel}
              {w.lastHealthStatus ? ` · Origin: ${w.lastHealthStatus} (${w.lastLatencyMs}ms)` : ""}
            </small>
          </div>
        ))}
        {!websites.length && (
          <div className="empty-websites">
            <div className="empty-icon">☁</div>
            <h2>No zones added yet</h2>
            <p>Add your production domain, verify ownership via DNS TXT, HTML meta tag, or well-known file, and connect your edge beacon.</p>
            <Link to="/websites/add" className="primary-button">+ Add Your First Zone</Link>
          </div>
        )}
      </div>
    </>
  );
}

export function AddWebsite() {
  const { addWebsite, flash } = useApp();
  const nav = useNavigate();
  const [form, setForm] = useState({ name: "", url: "", description: "" });
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e) => {
    e.preventDefault();
    setError("");
    setBusy(true);
    try {
      const w = await addWebsite(form);
      flash("Website added. Complete ownership verification to activate edge monitoring.");
      nav(`/websites/${w.id}`);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  return (
    <>
      <PageHeader kicker="WEBSITE MANAGEMENT" title="Add Website">Register a domain you own or are authorized to protect.</PageHeader>
      <div className="form-panel">
        <div className="form-panel-header"><div className="form-panel-icon">🌐</div><div><h2>Website Configuration</h2><p>Domain ownership verification is required before live telemetry is accepted.</p></div></div>
        <form onSubmit={submit}>
          <div className="form-field"><label>Name</label><input className="form-input" placeholder="Example: Production Web App" value={form.name} onChange={set("name")} required maxLength={150} /></div>
          <div className="form-field"><label>Url</label><input className="form-input" type="url" placeholder="https://yourdomain.com" value={form.url} onChange={set("url")} required />{error && <div className="field-error">{error}</div>}</div>
          <div className="form-field"><label>Description</label><textarea className="form-input" rows={4} placeholder="Optional description" value={form.description} onChange={set("description")} /></div>
          <div className="security-note"><strong>Verification Policy</strong><p>Only add domains you own or manage. After registration, verify ownership using a DNS TXT record, an HTML meta tag, or a <code>.well-known</code> verification file.</p></div>
          <div className="form-actions"><Link to="/websites" className="secondary-button">Cancel</Link><button type="submit" className="primary-button" disabled={busy}>{busy ? "Creating..." : "Add Website"}</button></div>
        </form>
      </div>
    </>
  );
}
