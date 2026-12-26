import { NavLink } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import BrandLogo from "./BrandLogo";

const links = [
  ["Overview", "/admin"],
  ["Live Alerts", "/admin/alerts"],
  ["Traffic", "/admin/traffic"],
  ["Prevention", "/admin/prevention"],
  ["Access Monitor", "/admin/access"],
  ["Model Center", "/admin/models"],
  ["Reports", "/admin/reports"],
  ["Settings", "/admin/settings"],
];

export default function Sidebar({ open = false, onClose = () => {} }) {
  const { user } = useAuth();
  return <aside id="admin-sidebar" className={`sidebar${open ? " is-open" : ""}`}>
    <BrandLogo tagline />
    <div className="nav-label">WORKSPACE</div>
    <nav>{links.map(([label, path]) => <NavLink key={path} to={path} end={path === "/admin"} onClick={onClose} className={({ isActive }) => isActive ? "nav-link active" : "nav-link"}><span className="nav-dot" />{label}</NavLink>)}</nav>
    {user?.role === "admin" && <><div className="nav-label">ADMINISTRATION</div><nav><NavLink to="/admin/users" onClick={onClose} className={({ isActive }) => isActive ? "nav-link active" : "nav-link"}><span className="nav-dot" />User Management</NavLink></nav></>}
    <div className="sidebar-foot"><span className="status-dot" /> DEMO DATA MODE</div>
  </aside>;
}
