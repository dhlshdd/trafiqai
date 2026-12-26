import { Suspense, lazy } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { useApp } from "./store/AppContext";
import { isAdmin } from "./store/engine";
import Layout from "./components/Layout";
import Public from "./pages/Public";
import { Login, Register } from "./pages/Auth";

const Dashboard = lazy(() => import("./pages/Dashboard"));
const Websites = lazy(() => import("./pages/Websites").then((m) => ({ default: m.Websites })));
const AddWebsite = lazy(() => import("./pages/Websites").then((m) => ({ default: m.AddWebsite })));
const WebsiteDetail = lazy(() => import("./pages/WebsiteDetail"));
const Analytics = lazy(() => import("./pages/Analytics"));
const LiveMonitor = lazy(() => import("./pages/LiveMonitor"));
const ThreatRadar = lazy(() => import("./pages/ThreatRadar"));
const WafRules = lazy(() => import("./pages/WafRules"));
const BlockedIps = lazy(() => import("./pages/BlockedIps"));
const Incidents = lazy(() => import("./pages/Incidents"));
const ThreatLab = lazy(() => import("./pages/ThreatLab"));
const TrafficLogs = lazy(() => import("./pages/TrafficLogs"));
const Reports = lazy(() => import("./pages/Reports"));
const Profile = lazy(() => import("./pages/Profile"));
const AdminDashboard = lazy(() => import("./pages/admin/AdminDashboard"));
const AdminModelInfo = lazy(() => import("./pages/admin/AdminModelInfo"));
const AdminUsers = lazy(() => import("./pages/admin/AdminPages").then((m) => ({ default: m.AdminUsers })));
const AdminWebsites = lazy(() => import("./pages/admin/AdminPages").then((m) => ({ default: m.AdminWebsites })));
const AdminWebsiteAccess = lazy(() => import("./pages/admin/AdminPages").then((m) => ({ default: m.AdminWebsiteAccess })));
const AdminTraffic = lazy(() => import("./pages/admin/AdminPages").then((m) => ({ default: m.AdminTraffic })));
const AdminThreats = lazy(() => import("./pages/admin/AdminPages").then((m) => ({ default: m.AdminThreats })));
const AdminBlocked = lazy(() => import("./pages/admin/AdminPages").then((m) => ({ default: m.AdminBlocked })));
const AdminReports = lazy(() => import("./pages/admin/AdminPages").then((m) => ({ default: m.AdminReports })));
const AdminAudit = lazy(() => import("./pages/admin/AdminPages").then((m) => ({ default: m.AdminAudit })));
const AdminSystemConfig = lazy(() => import("./pages/admin/AdminPages").then((m) => ({ default: m.AdminSystemConfig })));

function PageLoader() {
  return <div className="panel" style={{ margin: 16 }}><p style={{ color: "var(--muted)" }}>Loading module…</p></div>;
}

function RequireAuth({ children, admin = false }) {
  const { user, authReady } = useApp();
  const loc = useLocation();
  if (!authReady) return <div className="auth-page"><div className="auth-card"><p>Connecting to trafiQ Ai Edge...</p></div></div>;
  if (!user) return <Navigate to="/login" state={{ from: loc.pathname }} replace />;
  if (admin && !isAdmin(user)) return <Navigate to="/dashboard" replace />;
  return children;
}

function DashboardRoute() {
  const { user } = useApp();
  return isAdmin(user) ? <Navigate to="/admin-dashboard" replace /> : <Dashboard />;
}

export default function App() {
  return (
    <Suspense fallback={<PageLoader />}>
      <Routes>
        <Route path="/" element={<Public />} />
        <Route path="/login" element={<Login />} />
        <Route path="/register" element={<Register />} />
        <Route element={<RequireAuth><Layout /></RequireAuth>}>
          <Route path="/dashboard" element={<DashboardRoute />} />
          <Route path="/user-dashboard" element={<Dashboard />} />
          <Route path="/websites" element={<Websites />} />
          <Route path="/websites/add" element={<AddWebsite />} />
          <Route path="/websites/:id" element={<WebsiteDetail />} />
          <Route path="/website/:id/analytics" element={<Analytics />} />
          <Route path="/live-monitor" element={<LiveMonitor />} />
          <Route path="/threat-radar" element={<ThreatRadar />} />
          <Route path="/incidents" element={<Incidents />} />
          <Route path="/waf-rules" element={<WafRules />} />
          <Route path="/blocked-ips" element={<BlockedIps />} />
          <Route path="/manual-detection" element={<ThreatLab />} />
          <Route path="/traffic-logs" element={<TrafficLogs />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/profile" element={<Profile />} />
        </Route>
        <Route path="/admin-dashboard" element={<RequireAuth admin><Layout /></RequireAuth>}>
          <Route index element={<AdminDashboard />} />
          <Route path="users" element={<AdminUsers />} />
          <Route path="websites" element={<AdminWebsites />} />
          <Route path="website-access" element={<AdminWebsiteAccess />} />
          <Route path="live-monitoring" element={<LiveMonitor admin />} />
          <Route path="traffic" element={<AdminTraffic />} />
          <Route path="threats" element={<AdminThreats />} />
          <Route path="blocked-ips" element={<AdminBlocked />} />
          <Route path="reports" element={<AdminReports />} />
          <Route path="audit-logs" element={<AdminAudit />} />
          <Route path="model-info" element={<AdminModelInfo />} />
          <Route path="system-config" element={<AdminSystemConfig />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Suspense>
  );
}
