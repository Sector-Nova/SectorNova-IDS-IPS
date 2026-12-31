import { useCallback, useEffect, useState } from "react";
import client from "../api/client";

export default function Prevention() {
  const [blocked, setBlocked] = useState([]);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const load = useCallback(async () => {
    try {
      const { data } = await client.get("/api/admin/prevention/blocked");
      setBlocked(data);
      setError("");
    } catch (reason) {
      setError(
        reason.response?.data?.detail
        || "Sign in as an administrator to view the operator blocklist.",
      );
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  async function add(event) {
    event.preventDefault();
    const formNode = event.currentTarget;
    const form = new FormData(formNode);
    const ip = String(form.get("ip") || "").trim();
    const reason = String(form.get("reason") || "").trim();
    setError("");
    setNotice("");
    try {
      await client.post("/api/admin/prevention/blocked", { ip, reason });
      formNode.reset();
      setNotice(`${ip} blocked.`);
      await load();
    } catch (reason) {
      setError(reason.response?.data?.detail || "Could not add address.");
    }
  }

  async function remove(ip) {
    setError("");
    setNotice("");
    try {
      await client.delete(`/api/admin/prevention/blocked/${encodeURIComponent(ip)}`);
      setNotice(`${ip} unblocked.`);
      await load();
    } catch (reason) {
      setError(reason.response?.data?.detail || "Could not unblock this address.");
    }
  }

  return <>
    <div className="page-intro">
      <div>
        <div className="eyebrow">RESPONSE / OPERATOR CONTROL</div>
        <h1>Prevention</h1>
        <p>Manage the application blocklist. The block takes effect immediately on every request and live connection. No operating-system firewall rules are changed.</p>
      </div>
    </div>
    {error && <div className="error-box">{error}</div>}
    {notice && <div className="notice-box">{notice}</div>}
    <div className="detail-grid">
      <section className="panel">
        <div className="eyebrow">MANUAL BLOCKLIST</div>
        <h2>Block an IP address</h2>
        <form className="stack-form" onSubmit={add}>
          <label>IP address<input name="ip" placeholder="203.0.113.10" required /></label>
          <label>Reason<input name="reason" placeholder="Investigation reference" required /></label>
          <button className="primary-button">Block IP</button>
        </form>
      </section>
      <section className="panel">
        <div className="eyebrow">CURRENT ENTRIES</div>
        <h2>Blocked IPs</h2>
        {blocked.map((entry) => (
          <div className="block-row" key={entry.ip}>
            <div>
              <b className="mono">{entry.ip}</b>
              <small>{entry.reason}</small>
            </div>
            <button className="quiet-button" onClick={() => remove(entry.ip)}>Unblock</button>
          </div>
        ))}
        {!blocked.length && <p className="muted">No blocklist entries.</p>}
      </section>
    </div>
  </>;
}
