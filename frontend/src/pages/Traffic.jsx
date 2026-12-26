import { useEffect, useState } from "react";
import client from "../api/client";
import Charts from "../components/Charts";

export default function Traffic() {
  const [stats, setStats] = useState(null);
  useEffect(() => { client.get("/api/admin/traffic/stats").then(({ data }) => setStats(data)).catch(() => setStats(null)); }, []);
  return <><div className="page-intro"><div><div className="eyebrow">NETWORK TELEMETRY</div><h1>Traffic analytics</h1><p>Aggregates from the included sample flows.</p></div></div><div className="dashboard-grid"><Charts data={stats?.protocols} /><section className="panel"><div className="eyebrow">TOP DESTINATION PORTS</div><h2>Port activity</h2><div className="port-list">{Object.entries(stats?.top_destination_ports || {}).map(([port, count]) => <div key={port}><span className="mono">{port}</span><b>{count} flows</b></div>)}</div></section></div></>;
}
