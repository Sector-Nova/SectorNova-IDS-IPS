import { useCallback, useEffect, useState } from "react";
import { QRCodeSVG } from "qrcode.react";
import client from "../api/client";

const TYPES = {
  lan: "LAN",
  ethernet: "Ethernet",
  wifi: "Wi-Fi",
  "vm-bridged": "VM bridged",
  "vm-host-only": "VM host-only",
  "vm-nat": "VM NAT",
  docker: "Docker",
  vpn: "VPN",
  loopback: "Loopback",
  "link-local": "Link-local",
  public: "Public",
};

export default function Settings() {
  const [interfaces, setInterfaces] = useState([]);
  const [error, setError] = useState("");
  const [publicAccess, setPublicAccess] = useState(null);
  const [tunnelBusy, setTunnelBusy] = useState(false);
  const [selfTest, setSelfTest] = useState(null);

  const refreshPublicAccess = useCallback(async () => {
    const { data } = await client.get("/api/admin/system/public-access");
    setPublicAccess(data);
  }, []);

  useEffect(() => {
    client.get("/api/admin/system/interfaces")
      .then(({ data }) => setInterfaces(data))
      .catch(() => setError("Could not load host interfaces. Confirm admin access and server status."));
    refreshPublicAccess().catch(() => setError("Could not load tunnel status."));
    const timer = window.setInterval(() => {
      refreshPublicAccess().catch(() => setError("Could not refresh tunnel status."));
      client.get("/api/admin/system/interfaces")
        .then(({ data }) => setInterfaces(data))
        .catch(() => setError("Could not refresh host interfaces."));
    }, 10000);
    return () => window.clearInterval(timer);
  }, [refreshPublicAccess]);

  async function toggleTunnel() {
    if (!publicAccess) return;
    setTunnelBusy(true);
    setError("");
    setSelfTest(null);
    try {
      const action = publicAccess.running ? "stop" : "start";
      const { data } = await client.post(`/api/admin/system/public-access/${action}`);
      setPublicAccess(data);
      if (action === "start") {
        window.setTimeout(() => {
          refreshPublicAccess().catch(() => setError("Could not refresh tunnel status."));
        }, 1500);
      }
    } catch (reason) {
      setError(reason.response?.data?.detail || "Tunnel control failed.");
    } finally {
      setTunnelBusy(false);
    }
  }

  async function copyTunnelUrl() {
    const url = publicAccess?.public_url;
    if (!url) return;
    try {
      await navigator.clipboard.writeText(url);
      setError("");
    } catch {
      setError("Clipboard access was denied. Select and copy the URL manually.");
    }
  }

  async function testPublicUrl() {
    setTunnelBusy(true);
    try {
      const { data } = await client.post("/api/admin/system/public-access/self-test");
      setSelfTest(data);
      await refreshPublicAccess();
    } catch (reason) {
      setSelfTest({
        ok: false,
        detail: reason.response?.data?.detail || "Public URL self-test failed.",
      });
    } finally {
      setTunnelBusy(false);
    }
  }

  const accessUrl = publicAccess?.public_url || "";

  return <><div className="page-intro"><div><div className="eyebrow">PREFERENCES</div><h1>Settings</h1><p>Runtime configuration and network interfaces seen by this host.</p></div></div>
    {error && <div className="error-box">{error}</div>}
    <section className={`panel public-access-card ${publicAccess?.running ? "public-access-on" : ""}`}>
      <div className="section-heading"><div><div className="eyebrow">TUNNEL CONTROL</div><h2>Public Access</h2></div><span className={`severity ${publicAccess?.running ? "high" : "low"}`}>{publicAccess?.running ? "RUNNING" : "DOWN"}</span></div>
      {publicAccess?.running && ["cloudflare", "ngrok"].includes(publicAccess.mode) && <p className="public-tunnel-warning"><b>Public tunnel is ON. Anyone with the URL can reach the Academy.</b> Keep the app updated and stop the tunnel when you are finished.</p>}
      <div className="public-access-grid">
        <div className="public-access-info">
          <div className="detail-list">
            <div><span>Tunnel mode</span><b>{publicAccess?.mode || "Loading…"}</b></div>
            <div><span>Status</span><b>{publicAccess?.running ? "Running" : "Down"}</b></div>
            <div><span>Tailscale IP</span><b className="mono">{publicAccess?.tailscale_ip || "—"}</b></div>
            <div><span>MagicDNS</span><b className="mono">{publicAccess?.magic_dns || "—"}</b></div>
            <div><span>Last tunnel health check</span><b>{publicAccess?.last_health_check ? new Date(publicAccess.last_health_check).toLocaleString() : "Not tested"}</b></div>
            {publicAccess?.error && <div><span>Status detail</span><b className="public-access-error">{publicAccess.error}</b></div>}
          </div>
          <label className="public-access-url-label">Reachable URL<input readOnly value={accessUrl} placeholder="Start the selected tunnel to get a URL" /></label>
          <div className="public-access-actions">
            <button className="secondary-button" disabled={!accessUrl} onClick={copyTunnelUrl}>Copy URL</button>
            <button className="secondary-button" disabled={!publicAccess?.running || tunnelBusy} onClick={testPublicUrl}>Test URL</button>
            <button className={publicAccess?.running ? "quiet-button" : "primary-button"} disabled={tunnelBusy || publicAccess?.mode === "direct"} onClick={toggleTunnel}>{tunnelBusy ? "Working…" : publicAccess?.running ? "Stop Access" : "Start Access"}</button>
          </div>
          {selfTest && <p className={selfTest.ok ? "public-access-success" : "public-access-error"} role="status">{selfTest.detail}</p>}
          <div className="public-access-checklist"><h3>Why is nothing showing?</h3><ol><li>Confirm the SectorNova server is running on port 8000.</li><li>Check that this tunnel is running and a URL is displayed.</li><li>Use Test URL from this page, then try the URL on mobile data.</li><li>For Cloudflare/ngrok, confirm the matching tunnel mode and trusted local proxy CIDRs are configured.</li><li>Check Windows Defender Firewall or the host firewall allows the local Python server.</li></ol></div>
        </div>
        {accessUrl && <div className="public-access-qr"><QRCodeSVG value={accessUrl} size={160} level="M" includeMargin /><span>Scan to open the Academy</span></div>}
      </div>
      <p className="muted">TUNNEL_MODE is configured in .env. Cloudflare/ngrok expose HTTP only; Tailscale is a private overlay network.</p>
    </section>
    <section className="panel"><h2>Current deployment</h2><div className="detail-list"><div><span>HTTP access logging</span><b>Enabled</b></div><div><span>TCP connection monitoring</span><b>Polling host connection table</b></div><div><span>Packet monitoring</span><b>Optional; requires Scapy and capture privileges</b></div><div><span>Firewall drop logging</span><b>Requires Linux log rule and journal permissions</b></div><div><span>Automatic firewall blocking</span><b>Disabled by default</b></div><div><span>API documentation</span><a className="text-link" href="/docs">Open Swagger UI ↗</a></div></div></section>
    <section className="panel"><div className="section-heading"><div><div className="eyebrow">HOST NETWORK INVENTORY</div><h2>Interfaces ({interfaces.length})</h2></div><button className="secondary-button" onClick={() => client.get("/api/admin/system/interfaces").then(({ data }) => setInterfaces(data)).catch(() => setError("Could not refresh interfaces."))}>Refresh</button></div>
      <div className="table-wrap"><table><thead><tr><th>INTERFACE</th><th>TYPE</th><th>STATE</th><th>IPv4</th><th>IPv6</th><th>NETMASK</th><th>MAC</th></tr></thead><tbody>{interfaces.map((item) => {
        const masks = item.addresses.filter((address) => address.family === "IPv4" || address.family === "IPv6").map((address) => `${address.family}: ${address.netmask || "—"}`);
        return <tr key={item.name}><td className="mono">{item.name}</td><td>{TYPES[item.network_type] || item.network_type}</td><td><span className={`severity ${item.is_up ? "low" : "high"}`}>{item.is_up ? "up" : "down"}</span></td><td className="mono">{item.ipv4.join(", ") || "—"}</td><td className="mono">{item.ipv6.join(", ") || "—"}</td><td>{masks.join("; ") || "—"}</td><td className="mono">{item.mac || "—"}</td></tr>;
      })}</tbody></table>{!interfaces.length && <div className="empty">No interfaces were returned by the host operating system.</div>}</div>
    </section>
  </>;
}
