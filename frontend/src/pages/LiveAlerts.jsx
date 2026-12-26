import { useEffect, useState } from "react";
import client from "../api/client";
import AlertTable from "../components/AlertTable";

export default function LiveAlerts() {
  const [alerts, setAlerts] = useState([]);
  const [label, setLabel] = useState("");
  useEffect(() => { client.get(`/api/admin/alerts${label ? `?label=${encodeURIComponent(label)}` : ""}`).then(({ data }) => setAlerts(data)).catch(() => setAlerts([])); }, [label]);
  useEffect(() => {
    const url = new URL("/api/admin/ws/alerts", window.location.href);
    url.protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
    url.searchParams.set("token", localStorage.getItem("admin_access_token") || "");
    const stream = new WebSocket(url);
    stream.onmessage = ({ data }) => {
      const alert = JSON.parse(data);
      if (!alert.id || (label && alert.label.toLowerCase() !== label.toLowerCase())) return;
      setAlerts((current) => current.some((item) => item.id === alert.id) ? current : [alert, ...current]);
    };
    return () => stream.close();
  }, [label]);
  return <><div className="page-intro"><div><div className="eyebrow">MONITORING</div><h1>Alert stream</h1><p>Sample records from the offline fixture; live capture is not enabled.</p></div><select value={label} onChange={(e) => setLabel(e.target.value)}><option value="">All classifications</option>{["Benign", "WebAttack", "DoS", "DDoS", "BruteForce", "Infiltration"].map((item) => <option key={item}>{item}</option>)}</select></div><section className="panel"><AlertTable alerts={alerts} /></section></>;
}
