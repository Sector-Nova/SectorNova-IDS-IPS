import { useEffect, useState } from "react";
import client from "../api/client";
import { useAuth } from "../context/AuthContext";
import "../host.css";

export default function Navbar({ title, onMenuClick }) {
  const { user, logout } = useAuth();
  const [system, setSystem] = useState(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    client.get("/api/admin/system/info").then(({ data }) => setSystem(data)).catch(() => setSystem(null));
  }, []);

  async function copyUrl() {
    if (!system) return;
    const url = `http://${system.ip}:${system.port}/admin`;
    try {
      await navigator.clipboard.writeText(url);
    } catch {
      const input = document.createElement("textarea");
      input.value = url;
      input.style.position = "fixed";
      input.style.opacity = "0";
      document.body.appendChild(input);
      input.select();
      document.execCommand("copy");
      input.remove();
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  }

  return <header className="topbar">
    <div className="topbar-heading"><button className="menu-toggle" onClick={onMenuClick} aria-label="Open navigation menu" aria-controls="admin-sidebar">☰</button><span className="crumb">SECTORNOVA</span><span className="crumb-sep">/</span><strong>{title}</strong></div>
    <div className="top-actions"><span className="host-badge"><i /> {system ? `Hosted on ${system.ip}:${system.port} | Online` : "Host info unavailable"}</span><button className="copy-button" onClick={copyUrl} disabled={!system}>{copied ? "Copied" : "Copy URL"}</button><button className="user-button" onClick={logout} title="Sign out"><span className="avatar">{user?.username?.slice(0, 1).toUpperCase() || "A"}</span><span>{user?.username || "Administrator"}</span><span className="muted">↗</span></button></div>
  </header>;
}
