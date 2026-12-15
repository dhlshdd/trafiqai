import { useEffect, useState } from "react";
import { Link, NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { useApp } from "../store/AppContext";
import { isAdmin } from "../store/engine";

const USER_NAV = [
  ["ZONE OVERVIEW", [["/dashboard", "⌂", "Overview"], ["/websites", "☁", "My Zones (Sites)"], ["/websites/add", "＋", "Add a Site"]]],
  ["SECURITY & DEFENSE", [["/live-monitor", "◉", "Live Monitor", true], ["/incidents", "⚑", "Incidents", false, "incidents"], ["/threat-radar", "🌍", "Threat Radar"], ["/waf-rules", "🛡", "WAF & Rules"], ["/blocked-ips", "⊘", "IP Firewall"]]],
  ["AI LAB & ANALYTICS", [["/manual-detection", "⚡", "AI Threat Lab"], ["/traffic-logs", "▤", "Security Events"], ["/reports", "◫", "Executive Reports"], ["/profile", "♙", "Account Profile"]]],
];
const ADMIN_NAV = [
  ["/admin-dashboard", "◆", "Admin Overview"], ["/admin-dashboard/users", "♙", "Users"],
  ["/admin-dashboard/websites", "🌐", "All Zones"], ["/admin-dashboard/website-access", "⇄", "Zone Ownership"],
  ["/admin-dashboard/live-monitoring", "◉", "Global Live Stream"], ["/admin-dashboard/traffic", "▤", "Global Traffic"],
  ["/admin-dashboard/threats", "⚠", "Global Threats"], ["/admin-dashboard/blocked-ips", "⊘", "Global Firewall"],
  ["/admin-dashboard/reports", "◫", "Global Reports"], ["/admin-dashboard/audit-logs", "▥", "Audit Logs"],
  ["/admin-dashboard/model-info", "✦", "AI Model & Metrics"], ["/admin-dashboard/system-config", "⚙", "Edge Settings"],
];

function NavItem({ to, icon, label, live, badge, onClick }) {
  return (
    <NavLink to={to} end onClick={onClick} className={({ isActive }) => `nav-item ${isActive ? "active" : ""}`}>
      <span className="nav-icon">{icon}</span>
      <span style={{ flex: 1 }}>{label}</span>
      {live && <span className="live-mini"></span>}
      {badge > 0 && <span className="nav-count-pill">{badge}</span>}
    </NavLink>
  );
}

export function useTheme() {
  // trafiQ is intentionally dark-only: ignore any legacy light preference.
  useEffect(() => {
    document.documentElement.removeAttribute("data-theme");
    document.documentElement.style.colorScheme = "dark";
    try { localStorage.setItem("cs_theme", "dark"); } catch { /* ignore */ }
  }, []);
  const toggle = () => {
    document.documentElement.removeAttribute("data-theme");
    document.documentElement.style.colorScheme = "dark";
    try { localStorage.setItem("cs_theme", "dark"); } catch { /* ignore */ }
  };
  return [false, toggle];
}

export default function Layout() {
  const { db, user, logout, messages, backendInfo } = useApp();
  const [open, setOpen] = useState(false);
  const [light, toggleTheme] = useTheme();
  const location = useLocation();
  const navigate = useNavigate();
  const close = () => { if (window.innerWidth <= 900) setOpen(false); };

  const openIncidents = (db.incidents || []).filter((i) => i.status !== "RESOLVED").length;

  useEffect(() => {
    document.body.classList.toggle("sidebar-open", open);
    const onKey = (e) => { if (e.key === "Escape") setOpen(false); };
    const onResize = () => { if (window.innerWidth > 900) setOpen(false); };
    window.addEventListener("keydown", onKey);
    window.addEventListener("resize", onResize);
    return () => { window.removeEventListener("keydown", onKey); window.removeEventListener("resize", onResize); };
  }, [open]);

  const path = location.pathname.replace(/^\/|\/$/g, "").replace(/\//g, " / ").toUpperCase() || "HOME";

  return (
    <div className="app-shell" onClick={(e) => { if (open && !e.target.closest(".sidebar") && !e.target.closest(".menu-button")) setOpen(false); }}>
      <aside className={`sidebar ${open ? "open" : ""}`} id="sidebar">
        <div className="brand">
          <Link to="/dashboard" className="trafiq-brand">
            <img src="/trafiq-logo.png" alt="trafiQ Ai logo" className="trafiq-logo-img" />
            <span className="trafiq-wordmark"><span className="tq-main">trafiQ</span><span className="tq-ai">Ai</span></span>
          </Link>
          <button type="button" className="sidebar-close-btn" aria-label="Close menu" onClick={() => setOpen(false)}>✕</button>
        </div>

        {USER_NAV.map(([label, items]) => (
          <div className="sidebar-section" key={label}>
            <span className="sidebar-label">{label}</span>
            <nav className="navigation">
              {items.map(([to, icon, text, live, badgeKey]) => (
                <NavItem key={to} to={to} icon={icon} label={text} live={live}
                  badge={badgeKey === "incidents" ? openIncidents : 0} onClick={close} />
              ))}
            </nav>
          </div>
        ))}

        {isAdmin(user) && (
          <div className="sidebar-section admin-section">
            <span className="sidebar-label">GLOBAL ADMINISTRATION</span>
            <nav className="navigation">
              {ADMIN_NAV.map(([to, icon, text]) => <NavItem key={to} to={to} icon={icon} label={text} onClick={close} />)}
            </nav>
          </div>
        )}

        <div className="sidebar-bottom">
          <div className="security-card"><div className="security-icon">☁</div><div><strong>Edge Proxied</strong><span>5-Model AI Shield</span></div></div>
          <Link to="/" className="secondary-button" style={{ width: "100%", marginBottom: 8, fontSize: 11 }}>🌍 Public Radar</Link>
          <button type="button" className="logout-button" onClick={() => { logout(); navigate("/login"); }}>
            <span>↪</span><span>Logout</span>
          </button>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <button className="mobile-menu menu-button" type="button" aria-label="Open menu" onClick={(e) => { e.stopPropagation(); setOpen((o) => !o); }}>☰</button>
          <div className="topbar-title topbar-zone-bar">
            <span className="cf-cloud-pill">☁ EDGE NETWORK</span>
            <span className="topbar-path">SECURITY / {path}</span>
          </div>
          <div className="topbar-right">
            <div className="system-status">
              <span className="status-pulse" style={{ background: backendInfo?.ok ? undefined : "#fbbf24" }}></span>
              <span>{backendInfo?.ok ? "SQLITE API ONLINE" : "BACKEND CONNECTING"}</span>
            </div>
            <div className="user-profile">
              <div className="user-info"><strong>{user?.username || (isAdmin(user) ? "Administrator" : "User")}</strong><span>{isAdmin(user) ? "ADMIN" : "USER"}</span></div>
              <div className="avatar" aria-hidden="true">{(user?.username || (isAdmin(user) ? "A" : "U"))[0].toUpperCase()}</div>
            </div>
          </div>
        </header>

        {messages.length > 0 && (
          <div className="toast-viewport" role="region" aria-label="Notifications" aria-live="polite">
            {messages.map((m) => <div key={m.id} className={`toast-message ${m.type}`} role="status">
              <span className="toast-indicator" aria-hidden="true">{m.type === "error" ? "!" : m.type === "warning" ? "⚠" : "✓"}</span>
              <span>{m.text}</span>
            </div>)}
          </div>
        )}

        <section className="content-area"><Outlet /></section>
      </main>
    </div>
  );
}
