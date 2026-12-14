import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { useApp } from "./store/AppContext";
import { isAdmin } from "./store/engine";
import Layout from "./components/Layout";
import Public from "./pages/Public";
import { Login, Register } from "./pages/Auth";
import Dashboard from "./pages/Dashboard";
import { Websites, AddWebsite } from "./pages/Websites";
import WebsiteDetail from "./pages/WebsiteDetail";
import Analytics from "./pages/Analytics";
import LiveMonitor from "./pages/LiveMonitor";
import ThreatRadar from "./pages/ThreatRadar";
import WafRules from "./pages/WafRules";
import BlockedIps from "./pages/BlockedIps";
import Incidents from "./pages/Incidents";
import ThreatLab from "./pages/ThreatLab";
import TrafficLogs from "./pages/TrafficLogs";
import Reports from "./pages/Reports";
import Profile from "./pages/Profile";
import AdminDashboard from "./pages/admin/AdminDashboard";
import {
  AdminUsers, AdminWebsites, AdminWebsiteAccess, AdminTraffic, AdminThreats,
  AdminBlocked, AdminReports, AdminAudit, AdminSystemConfig,
} from "./pages/admin/AdminPages";
import AdminModelInfo from "./pages/admin/AdminModelInfo";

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
  );
}
