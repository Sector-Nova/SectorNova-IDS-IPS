import { useEffect, useState } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import Navbar from "./components/Navbar";
import ProtectedRoute from "./components/ProtectedRoute";
import Sidebar from "./components/Sidebar";
import { AuthProvider } from "./context/AuthContext";
import AccessMonitor from "./pages/AccessMonitor";
import AlertDetail from "./pages/AlertDetail";
import Dashboard from "./pages/Dashboard";
import LiveAlerts from "./pages/LiveAlerts";
import Login from "./pages/Login";
import ModelCenter from "./pages/ModelCenter";
import Prevention from "./pages/Prevention";
import Reports from "./pages/Reports";
import Settings from "./pages/Settings";
import Traffic from "./pages/Traffic";
import UserManagement from "./pages/UserManagement";
import { useAuth } from "./context/AuthContext";
import "./index.css";
import "./responsive-overrides.css";

const titles = {
  "/admin": "Overview",
  "/admin/alerts": "Live Alerts",
  "/admin/traffic": "Traffic",
  "/admin/prevention": "Prevention",
  "/admin/access": "Access Monitor",
  "/admin/models": "Model Center",
  "/admin/reports": "Reports",
  "/admin/settings": "Settings",
  "/admin/users": "User Management",
};

function AdminShell() {
  const location = useLocation();
  const { user, changePassword } = useAuth();
  const [passwordError, setPasswordError] = useState("");
  const [sidebarOpen, setSidebarOpen] = useState(false);
  useEffect(() => setSidebarOpen(false), [location.pathname]);
  if (location.pathname === "/admin/login") return <Login />;
  if (user?.must_change_password) {
    async function submitPassword(event) {
      event.preventDefault();
      setPasswordError("");
      const form = new FormData(event.currentTarget);
      try {
        await changePassword(form.get("current_password"), form.get("new_password"));
      } catch (error) {
        setPasswordError(error.response?.data?.detail || "Unable to update password.");
      }
    }
    return <main className="login-page"><form className="login-card" onSubmit={submitPassword}><div className="eyebrow">ACCOUNT SECURITY</div><h1>Update your password</h1><p className="muted">Set a new password before opening the administrator console.</p>{passwordError && <div className="error-box">{passwordError}</div>}<label>Current password<input name="current_password" type="password" required autoComplete="current-password" /></label><label>New password<input name="new_password" type="password" minLength="12" maxLength="72" required autoComplete="new-password" /><small>Use 12+ characters and at least three character types (lowercase, uppercase, digits, symbols).</small></label><button className="primary-button">Update password</button></form></main>;
  }
  return <ProtectedRoute admin><div className="app-shell"><Sidebar open={sidebarOpen} onClose={() => setSidebarOpen(false)} />{sidebarOpen && <button className="sidebar-backdrop" aria-label="Close navigation menu" onClick={() => setSidebarOpen(false)} />}<div className="main-area"><Navbar title={titles[location.pathname] || "Alert Detail"} onMenuClick={() => setSidebarOpen(true)} /><main className="content"><Routes>
    <Route index element={<Dashboard />} />
    <Route path="alerts" element={<LiveAlerts />} />
    <Route path="alerts/:id" element={<AlertDetail />} />
    <Route path="traffic" element={<Traffic />} />
    <Route path="prevention" element={<Prevention />} />
    <Route path="access" element={<AccessMonitor />} />
    <Route path="models" element={<ModelCenter />} />
    <Route path="reports" element={<Reports />} />
    <Route path="settings" element={<Settings />} />
    <Route path="users" element={<UserManagement />} />
    <Route path="*" element={<Navigate to="/admin" replace />} />
  </Routes></main></div></div></ProtectedRoute>;
}

export default function AdminPortal() {
  return <AuthProvider><AdminShell /></AuthProvider>;
}
