import { useState } from "react";
import client from "../api/client";

export default function Reports() {
  const [error, setError] = useState("");

  async function download() {
    setError("");
    try {
      const { data } = await client.get("/api/admin/reports/alerts.csv", { responseType: "blob" });
      const url = URL.createObjectURL(data);
      const link = document.createElement("a");
      link.href = url;
      link.download = "sector-nova-alerts.csv";
      link.click();
      URL.revokeObjectURL(url);
    } catch {
      setError("Could not download the report.");
    }
  }

  return <><div className="page-intro"><div><div className="eyebrow">EXPORTS</div><h1>Reports</h1><p>Download an export of the bundled alert records.</p></div></div>{error && <div className="error-box">{error}</div>}<section className="panel report-card"><div className="report-icon">CSV</div><div><h2>Alert dataset</h2><p>Comma-separated demo alert details.</p></div><button className="primary-button" onClick={download}>Download CSV</button></section></>;
}
