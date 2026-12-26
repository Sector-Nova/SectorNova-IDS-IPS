import { useEffect, useState } from "react";
import client from "../api/client";

export default function Prevention() {
  const [blocked, setBlocked] = useState([]);
  const [error, setError] = useState("");
  const load = () => client.get("/api/admin/prevention/blocked").then(({ data }) => setBlocked(data)).catch(() => setError("Sign in as an administrator to view the operator blocklist."));
  useEffect(() => { load(); }, []);
  async function add(event) {
    event.preventDefault(); setError("");
    const form = new FormData(event.currentTarget);
    try { await client.post("/api/admin/prevention/blocked", { ip: form.get("ip"), reason: form.get("reason") }); event.currentTarget.reset(); load(); }
    catch (reason) { setError(reason.response?.data?.detail || "Could not add address."); }
  }
  async function remove(ip) { await client.delete(`/api/admin/prevention/blocked/${encodeURIComponent(ip)}`); load(); }
  return <><div className="page-intro"><div><div className="eyebrow">RESPONSE / OPERATOR CONTROL</div><h1>Prevention</h1><p>Manage a stored blocklist. No operating-system firewall rules are changed.</p></div></div>{error && <div className="error-box">{error}</div>}<div className="detail-grid"><section className="panel"><div className="eyebrow">MANUAL BLOCKLIST</div><h2>Add address</h2><form className="stack-form" onSubmit={add}><label>IP address<input name="ip" placeholder="203.0.113.10" required /></label><label>Reason<input name="reason" placeholder="Investigation reference" required /></label><button className="primary-button">Add to list</button></form></section><section className="panel"><div className="eyebrow">CURRENT ENTRIES</div><h2>Blocked IPs</h2>{blocked.map((entry) => <div className="block-row" key={entry.ip}><div><b className="mono">{entry.ip}</b><small>{entry.reason}</small></div><button className="quiet-button" onClick={() => remove(entry.ip)}>Remove</button></div>)}{!blocked.length && <p className="muted">No blocklist entries.</p>}</section></div></>;
}
