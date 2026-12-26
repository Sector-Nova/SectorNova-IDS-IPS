import { useEffect, useState } from "react";
import client from "../api/client";
import AlertTable from "../components/AlertTable";
import Charts from "../components/Charts";
import StatCard from "../components/StatCard";
import ThreatMap from "../components/ThreatMap";

export default function Dashboard() {
  const [stats, setStats] = useState(null);
  const [alerts, setAlerts] = useState([]);
  const [error, setError] = useState("");
  useEffect(() => {
    Promise.all([client.get("/api/admin/traffic/stats"), client.get("/api/admin/alerts?limit=5")])
      .then(([traffic, recent]) => { setStats(traffic.data); setAlerts(recent.data); })
      .catch(() => setError("Could not load dashboard data. Check the API connection."));
  }, []);
  return <><div className="page-intro"><div><div className="eyebrow">OVERVIEW / NETWORK SECURITY</div><h1>Security overview</h1><p>Monitor detected activity across the bundled demo flow sample.</p></div><span className="date-chip">● &nbsp; DEMO MODE</span></div>
    {error && <div className="error-box">{error}</div>}
    <div className="stats-grid"><StatCard label="OBSERVED FLOWS" value={stats?.total_flows ?? "—"} note="Bundled sample records" /><StatCard label="SUSPICIOUS FLOWS" value={stats?.suspicious_flows ?? "—"} note="Non-benign labels" tone="orange" /><StatCard label="MODEL STATUS" value="Standby" note="Train a model to enable" tone="purple" /><StatCard label="BLOCKED IPS" value="Manual" note="Blocklist only; no firewall changes" tone="green" /></div>
    <div className="dashboard-grid"><Charts data={stats?.protocols} /><ThreatMap /></div>
    <section className="panel"><div className="section-heading"><div><div className="eyebrow">LATEST EVENTS</div><h2>Recent detections</h2></div><a className="text-link" href="/admin/alerts">All alerts →</a></div><AlertTable alerts={alerts} /></section>
  </>;
}
