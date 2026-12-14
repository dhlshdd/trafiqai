import { useEffect, useState } from "react";
import { useApp } from "../store/AppContext";
import { RULE_ACTIONS, RULE_TYPES } from "../store/db";
import { scopedRules, userWebsites, websiteName } from "../store/engine";
import { PageHeader } from "../components/ui";

const PLACEHOLDERS = {
  IP_BLOCK: "185.10.20.30 or 185.10.0.0/16",
  RATE_LIMIT: "60 (requests per minute per IP)",
  PATH_SHIELD: "/wp-login.php or /admin",
  PROTOCOL_FILTER: "UDP or HTTP or TCP",
  JS_CHALLENGE: "* (challenges all AI-flagged threats)",
};

export default function WafRules() {
  const { db, user, addRule, toggleRule, deleteRule, flash } = useApp();
  const websites = userWebsites(db, user);
  const rules = scopedRules(db, user);
  const [form, setForm] = useState({ websiteId: "", name: "", ruleType: "IP_BLOCK", targetValue: "", action: "BLOCK" });

  useEffect(() => {
    if (!form.websiteId && websites.length) {
      setForm((f) => ({ ...f, websiteId: String(websites[0].id) }));
    }
  }, [websites, form.websiteId]);

  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  const submit = async (e) => {
    e.preventDefault();
    const websiteId = Number(form.websiteId) || websites[0]?.id;
    if (!websiteId) return;
    try {
      await addRule({ ...form, websiteId, name: form.name.trim(), targetValue: form.targetValue.trim() });
      setForm((f) => ({ ...f, name: "", targetValue: "" }));
      flash("WAF rule deployed to edge firewall.");
    } catch (err) { flash(err.message, "error"); }
  };

  const typeLabel = Object.fromEntries(RULE_TYPES);

  return (
    <>
      <PageHeader kicker="WEB APPLICATION FIREWALL" title="WAF & Rate-Limit Rules">
        Deploy Cloudflare-style edge firewall rules (including IPv4 CIDR blocks and per-IP RPM limits). Rules execute automatically on live telemetry.
      </PageHeader>
      <div className="dashboard-grid">
        <div className="panel">
          <div className="panel-header"><div><span className="page-kicker">DEPLOY RULE</span><h2>Create Edge Rule</h2></div></div>
          <form onSubmit={submit} style={{ display: "grid", gap: 12 }}>
            <div><label className="lbl">Target Zone (Website)</label>
              <select required style={{ width: "100%" }} value={form.websiteId} onChange={set("websiteId")}>
                {websites.length ? websites.map((w) => <option key={w.id} value={w.id}>{w.name}</option>) : <option value="">No websites available</option>}
              </select></div>
            <div><label className="lbl">Rule Name</label><input required style={{ width: "100%" }} placeholder="Example: Block Botnet Subnet" value={form.name} onChange={set("name")} maxLength={120} /></div>
            <div><label className="lbl">Match Rule Type</label>
              <select style={{ width: "100%" }} value={form.ruleType} onChange={set("ruleType")}>{RULE_TYPES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></div>
            <div><label className="lbl">Target Value</label>
              <input required style={{ width: "100%" }} placeholder={PLACEHOLDERS[form.ruleType]} value={form.targetValue} onChange={set("targetValue")} /></div>
            <div><label className="lbl">Enforcement Action</label>
              <select style={{ width: "100%" }} value={form.action} onChange={set("action")}>{RULE_ACTIONS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></div>
            <button type="submit" className="primary-button" disabled={!websites.length}>Deploy WAF Rule</button>
          </form>
        </div>
        <div className="panel wide-panel">
          <div className="panel-header"><div><span className="page-kicker">ACTIVE RULESET</span><h2>Deployed Edge Rules</h2></div></div>
          <div className="table-wrap">
            <table>
              <thead><tr><th>Rule</th><th>Zone</th><th>Type</th><th>Match Target</th><th>Action</th><th>Hits</th><th>State</th><th>Manage</th></tr></thead>
              <tbody>
                {rules.length ? rules.map((r) => (
                  <tr key={r.id}>
                    <td><strong>{r.name}</strong></td><td>{websiteName(db, r.websiteId)}</td><td>{typeLabel[r.ruleType]}</td>
                    <td><code>{r.targetValue}</code></td>
                    <td><span className={`status-badge ${r.action === "BLOCK" ? "danger" : "active"}`}>{r.action}</span></td>
                    <td>{r.hits}</td>
                    <td>{r.enabled ? <span className="orange-cloud">ACTIVE</span> : <span className="grey-cloud">PAUSED</span>}</td>
                    <td style={{ display: "flex", gap: 6 }}>
                      <button className="secondary-button sm-btn" type="button" onClick={() => toggleRule(r.id)}>{r.enabled ? "Pause" : "Enable"}</button>
                      <button className="danger-button sm-btn" type="button" onClick={async () => { await deleteRule(r.id); flash("WAF rule deleted."); }}>Delete</button>
                    </td>
                  </tr>
                )) : <tr><td colSpan={8} className="empty-state">No WAF rules deployed yet. Create your first edge firewall rule on the left.</td></tr>}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </>
  );
}
