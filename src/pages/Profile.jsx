import { useEffect, useState } from "react";
import { useApp } from "../store/AppContext";
import { api } from "../api/client";
import { isAdmin } from "../store/engine";
import { PageHeader, fmtDate } from "../components/ui";

export default function Profile() {
  const { user, updateProfile, changePassword, flash, resetAll } = useApp();
  const [email, setEmail] = useState(user?.email || "");
  const [webhookUrl, setWebhookUrl] = useState(user?.webhookUrl || "");
  const [webhookEnabled, setWebhookEnabled] = useState(!!user?.webhookEnabled);
  const [usernameModalOpen, setUsernameModalOpen] = useState(false);
  const [newUsername, setNewUsername] = useState(user?.username || "");
  const [savingUsername, setSavingUsername] = useState(false);
  const [pw, setPw] = useState({ currentPassword: "", newPassword: "", confirm: "" });
  const [keys, setKeys] = useState([]);
  const [keyName, setKeyName] = useState("");
  const [newRawKey, setNewRawKey] = useState("");

  useEffect(() => {
    setEmail(user?.email || "");
    setWebhookUrl(user?.webhookUrl || "");
    setWebhookEnabled(!!user?.webhookEnabled);
    setNewUsername(user?.username || "");
  }, [user]);

  useEffect(() => {
    api.get("/api/auth/api-keys").then((r) => setKeys(r.keys || [])).catch(() => { });
  }, []);

  const saveUsername = async (e) => {
    e.preventDefault();
    const cleanUsername = newUsername.trim();
    if (!/^[A-Za-z0-9_.-]{3,24}$/.test(cleanUsername)) {
      return flash("Username must be 3–24 characters and use only letters, numbers, dots, underscores or hyphens.", "error");
    }
    setSavingUsername(true);
    try {
      await updateProfile({ username: cleanUsername });
      setUsernameModalOpen(false);
      flash("Username updated successfully.");
    } catch (err) {
      flash(err.message || "Could not update username.", "error");
    } finally {
      setSavingUsername(false);
    }
  };

  const saveProfile = async (e) => {
    e.preventDefault();
    try {
      await updateProfile({ email: email.trim(), webhookUrl: webhookUrl.trim(), webhookEnabled });
      flash("Alert email & webhook settings updated.");
    } catch (err) { flash(err.message, "error"); }
  };

  const savePw = async (e) => {
    e.preventDefault();
    if (pw.newPassword !== pw.confirm) return flash("New passwords do not match.", "error");
    try {
      await changePassword(pw.currentPassword, pw.newPassword);
      setPw({ currentPassword: "", newPassword: "", confirm: "" });
      flash("Password updated securely.");
    } catch (err) { flash(err.message, "error"); }
  };

  const createKey = async (e) => {
    e.preventDefault();
    try {
      const res = await api.post("/api/auth/api-keys", { name: keyName || "Automation Key" });
      setNewRawKey(res.rawKey);
      setKeyName("");
      const list = await api.get("/api/auth/api-keys");
      setKeys(list.keys || []);
      flash("API Key generated. Copy it now — it will not be shown again.");
    } catch (err) { flash(err.message, "error"); }
  };

  const revokeKey = async (id) => {
    try {
      await api.del(`/api/auth/api-keys/${id}`);
      setKeys((k) => k.filter((x) => x.id !== id));
      flash("API Key revoked.");
    } catch (err) { flash(err.message, "error"); }
  };

  const username = user?.username || "User";

  return (
    <>
      <PageHeader kicker="ACCOUNT, WEBHOOKS & API KEYS" title="Profile & Security Settings">Configure your account username, alert email, real-time webhook notifications, password, and API keys.</PageHeader>
      <div className="dashboard-grid">
        <div className="panel profile-card">
          <div className="avatar large">{username[0].toUpperCase()}</div>
          <div style={{ display: "flex", alignItems: "center", justifyContent: "center", gap: 9, marginTop: 12 }}>
            <h2 style={{ margin: 0 }}>{username}</h2>
            <button
              type="button"
              className="secondary-button sm-btn"
              aria-label="Edit username"
              title="Edit username"
              onClick={() => { setNewUsername(username); setUsernameModalOpen(true); }}
              style={{ minWidth: 34, padding: "6px 9px", lineHeight: 1 }}
            >✎</button>
          </div>
          <p>{user?.email || "No notification email configured yet"}</p>
          <div className="profile-meta"><span>Role</span><strong>{isAdmin(user) ? "Administrator" : "User"}</strong></div>
          <div className="profile-meta"><span>Joined</span><strong>{fmtDate(user?.dateJoined)}</strong></div>
          <div className="profile-meta"><span>Webhook</span><strong>{user?.webhookEnabled ? "Enabled" : "Disabled"}</strong></div>
        </div>

        <div className="panel">
          <div className="panel-header"><div><span className="page-kicker">INSTANT THREAT NOTIFICATIONS</span><h2>Alert Email &amp; Webhook</h2></div></div>
          <form onSubmit={saveProfile} style={{ display: "grid", gap: 12 }}>
            <div><label className="lbl">Notification Email</label>
              <input type="email" required style={{ width: "100%" }} placeholder="yourname@gmail.com" value={email} onChange={(e) => setEmail(e.target.value)} /></div>
            <div><label className="lbl">Webhook Push URL (Slack / Discord / JSON Endpoint)</label>
              <input type="url" style={{ width: "100%" }} placeholder="https://hooks.slack.com/services/..." value={webhookUrl} onChange={(e) => setWebhookUrl(e.target.value)} /></div>
            <label className="check-row"><input type="checkbox" checked={webhookEnabled} onChange={(e) => setWebhookEnabled(e.target.checked)} /> Dispatch live HTTP POST alerts to Webhook on attacks</label>
            <button type="submit" className="primary-button">Save Alert Settings</button>
          </form>

          <hr style={{ borderColor: "var(--border)", margin: "18px 0" }} />
          <div className="panel-header"><div><span className="page-kicker">SECURITY</span><h2>Change Password</h2></div></div>
          <form onSubmit={savePw} style={{ display: "grid", gap: 10 }}>
            <input type="password" required placeholder="Current password" value={pw.currentPassword} onChange={(e) => setPw({ ...pw, currentPassword: e.target.value })} />
            <input type="password" required minLength={8} placeholder="New password (min 8 chars)" value={pw.newPassword} onChange={(e) => setPw({ ...pw, newPassword: e.target.value })} />
            <input type="password" required minLength={8} placeholder="Confirm new password" value={pw.confirm} onChange={(e) => setPw({ ...pw, confirm: e.target.value })} />
            <button type="submit" className="secondary-button">Update Password</button>
          </form>

          {isAdmin(user) && (
            <>
              <hr style={{ borderColor: "var(--border)", margin: "18px 0" }} />
              <button type="button" className="danger-button" onClick={async () => { if (window.confirm("Erase ALL SQLite database data and reset to factory defaults?")) await resetAll(); }}>Reset SQLite Database</button>
            </>
          )}
        </div>
      </div>

      {usernameModalOpen && (
        <div
          role="presentation"
          onClick={(e) => { if (e.target === e.currentTarget && !savingUsername) setUsernameModalOpen(false); }}
          style={{ position: "fixed", inset: 0, zIndex: 1000, background: "rgba(3, 5, 14, .76)", backdropFilter: "blur(8px)", display: "grid", placeItems: "center", padding: 20 }}
        >
          <section role="dialog" aria-modal="true" aria-labelledby="edit-username-title" className="panel" style={{ width: "min(100%, 440px)", boxShadow: "0 24px 80px rgba(0,0,0,.45)" }}>
            <div className="panel-header" style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <div><span className="page-kicker">ACCOUNT SETTINGS</span><h2 id="edit-username-title">Edit Username</h2></div>
              <button type="button" className="secondary-button sm-btn" aria-label="Close" disabled={savingUsername} onClick={() => setUsernameModalOpen(false)}>✕</button>
            </div>
            <form onSubmit={saveUsername} style={{ display: "grid", gap: 14 }}>
              <div>
                <label className="lbl" htmlFor="profile-username">Username</label>
                <input id="profile-username" autoFocus type="text" required minLength={3} maxLength={24} pattern="[A-Za-z0-9_.-]+" title="Use 3–24 letters, numbers, dots, underscores or hyphens." style={{ width: "100%" }} value={newUsername} onChange={(e) => setNewUsername(e.target.value)} />
                <small className="field-hint">3–24 characters: letters, numbers, dots, underscores or hyphens.</small>
              </div>
              <div style={{ display: "flex", justifyContent: "flex-end", gap: 10 }}>
                <button type="button" className="secondary-button" disabled={savingUsername} onClick={() => setUsernameModalOpen(false)}>Cancel</button>
                <button type="submit" className="primary-button" disabled={savingUsername}>{savingUsername ? "Saving…" : "Save Username"}</button>
              </div>
            </form>
          </section>
        </div>
      )}

      <div className="panel" style={{ marginTop: 16 }}>
        <div className="panel-header"><div><span className="page-kicker">PROGRAMMATIC ACCESS</span><h2>Personal API Keys (X-API-Key)</h2></div></div>
        <form onSubmit={createKey} style={{ display: "flex", gap: 10, flexWrap: "wrap", marginBottom: 14 }}>
          <input style={{ minWidth: 240 }} placeholder="Key label (e.g. CI/CD Sensor)" value={keyName} onChange={(e) => setKeyName(e.target.value)} />
          <button type="submit" className="primary-button">+ Generate API Key</button>
        </form>
        {newRawKey && (
          <div className="security-note verified" style={{ marginBottom: 14 }}>
            <strong>New API Key (copy now):</strong>
            <code className="code-block-box">{newRawKey}</code>
          </div>
        )}
        <div className="table-wrap">
          <table>
            <thead><tr><th>Name</th><th>Prefix</th><th>Created</th><th>Last Used</th><th>Action</th></tr></thead>
            <tbody>
              {keys.length ? keys.map((k) => (
                <tr key={k.id}>
                  <td>{k.name}</td><td><code>{k.prefix}…</code></td><td>{fmtDate(k.createdAt)}</td><td>{k.lastUsedAt ? fmtDate(k.lastUsedAt) : "Never"}</td>
                  <td><button type="button" className="danger-button sm-btn" onClick={() => revokeKey(k.id)}>Revoke</button></td>
                </tr>
              )) : <tr><td colSpan={5} className="empty-state">No API keys created yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}
