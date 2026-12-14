import { useEffect, useState } from "react";
import { useApp } from "../store/AppContext";
import { BLOCK_TTLS } from "../store/db";
import { scopedBlocked, userWebsites, websiteName } from "../store/engine";
import { PageHeader, fmtDateTime } from "../components/ui";

export default function BlockedIps() {
  const { db, user, blockIp, toggleBlockIp, deleteBlockIp, flash } = useApp();
  const websites = userWebsites(db, user);
  const records = scopedBlocked(db, user);
  const [search, setSearch] = useState("");
  const [form, setForm] = useState({ websiteId: "", ipAddress: "", reason: "", ttlMinutes: "0" });

  useEffect(() => {
    if (!form.websiteId && websites.length) {
      setForm((f) => ({ ...f, websiteId: String(websites[0].id) }));
    }
  }, [websites, form.websiteId]);

  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  const submit = async (e) => {
    e.preventDefault();
    try {
      await blockIp({
        websiteId: Number(form.websiteId) || websites[0]?.id,
        ipAddress: form.ipAddress,
        reason: form.reason,
        ttlMinutes: Number(form.ttlMinutes) || 0,
      });
      flash(`${form.ipAddress.trim()} blocked at edge firewall.`);
      setForm((f) => ({ ...f, ipAddress: "", reason: "" }));
    } catch (err) { flash(err.message, "error"); }
  };

  const filtered = records.filter((b) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return [b.ipAddress, b.reason, websiteName(db, b.websiteId, "")].some((v) => String(v || "").toLowerCase().includes(q));
  });

  return (
    <>
      <PageHeader kicker="THREAT MITIGATION ENGINE" title="IP Firewall & Blocked IPs">Manually block malicious IPs/CIDRs with optional auto-expiry TTL, or manage addresses auto-mitigated by the AI Ensemble.</PageHeader>
      <div className="dashboard-grid">
        <div className="panel">
          <div className="panel-header"><div><span className="page-kicker">EDGE MITIGATION</span><h2>Block an IP Address</h2></div></div>
          <form onSubmit={submit} style={{ display: "grid", gap: 12 }}>
            <div><label className="lbl">Zone (Website)</label>
              <select required style={{ width: "100%" }} value={form.websiteId} onChange={set("websiteId")}>
                {websites.length ? websites.map((w) => <option key={w.id} value={w.id}>{w.name}</option>) : <option value="">No websites available</option>}
              </select></div>
            <div><label className="lbl">IPv4 / IPv6 Address</label><input required style={{ width: "100%" }} placeholder="198.51.100.42" value={form.ipAddress} onChange={set("ipAddress")} /></div>
            <div><label className="lbl">Block Duration (TTL)</label>
              <select style={{ width: "100%" }} value={form.ttlMinutes} onChange={set("ttlMinutes")}>
                {BLOCK_TTLS.map(([m, lbl]) => <option key={m} value={m}>{lbl}</option>)}
              </select></div>
            <div><label className="lbl">Block Reason</label><input style={{ width: "100%" }} placeholder="DDoS flood source" value={form.reason} onChange={set("reason")} /></div>
            <button type="submit" className="primary-button" disabled={!websites.length}>⊘ Enforce IP Block</button>
          </form>
        </div>
        <div className="panel wide-panel">
          <div className="panel-header">
            <div><span className="page-kicker">FIREWALL LIST</span><h2>Blocked IP Records ({filtered.length})</h2></div>
            <input style={{ maxWidth: 220 }} placeholder="Search IP or reason..." value={search} onChange={(e) => setSearch(e.target.value)} />
          </div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>IP Address</th><th>Zone</th><th>Reason</th><th>Status</th><th>Expires</th><th>Manage</th></tr></thead>
              <tbody>
                {filtered.length ? filtered.map((b) => (
                  <tr key={b.id}>
                    <td><code>{b.ipAddress}</code>{b.cfRuleId && <><br /><span className="status-badge active" style={{ fontSize: 9 }}>CF SYNCED</span></>}</td><td>{websiteName(db, b.websiteId, "Unassigned")}</td><td>{b.reason || "—"}</td>
                    <td>{b.active ? <span className="status-badge danger">ACTIVE</span> : <span className="status-badge paused">UNBLOCKED</span>}</td>
                    <td style={{ fontSize: 11 }}>{b.expiresAt ? fmtDateTime(b.expiresAt).slice(0, 16) : "Permanent"}</td>
                    <td style={{ display: "flex", gap: 6 }}>
                      <button className="secondary-button sm-btn" type="button" onClick={() => toggleBlockIp(b.id)}>{b.active ? "Unblock" : "Re-Block"}</button>
                      <button className="danger-button sm-btn" type="button" onClick={() => deleteBlockIp(b.id)}>Remove</button>
                    </td>
                  </tr>
                )) : <tr><td colSpan={6} className="empty-state">No blocked IP records yet.</td></tr>}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </>
  );
}
