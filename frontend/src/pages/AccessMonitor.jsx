import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import client from "../api/client";
import "./access-monitor.css";
import "./access-monitor-overrides.css";

const NETWORK_LABELS = {
  lan: "Same network",
  "other-subnet": "Different network (routed)",
  "vm-host-only": "Host-Only",
  "vm-bridged": "Bridged",
  "vm-nat": "Behind NAT",
  docker: "Docker",
  vpn: "VPN",
  wifi: "Wi-Fi",
  ethernet: "Ethernet",
  public: "Public",
  loopback: "Loopback",
  "link-local": "Link-Local",
  unknown: "Unknown",
  "tunnel-public": "Public tunnel",
};

const VIA_LABELS = {
  direct: "Direct",
  cloudflare: "Cloudflare",
  ngrok: "ngrok",
  tailscale: "Tailscale",
};

const NOT_AVAILABLE = "Not available";
const CLOUDFLARE_TUNNEL_LABEL = "Cloudflare Tunnel";
const LOCAL_HOP_LABEL = "Local hop (cloudflared to app)";

function isCloudflareTunnel(viaTunnel) {
  return String(viaTunnel || "").toLowerCase() === "cloudflare";
}

function displayInterfaceLabel(viaTunnel, interfaceName) {
  if (isCloudflareTunnel(viaTunnel)) return CLOUDFLARE_TUNNEL_LABEL;
  return interfaceName || "—";
}

function displayInterfaceList(viaTunnel, interfacesSeenOn) {
  if (isCloudflareTunnel(viaTunnel)) return CLOUDFLARE_TUNNEL_LABEL;
  const values = Array.from(new Set(
    (Array.isArray(interfacesSeenOn) ? interfacesSeenOn : []).filter(Boolean),
  ));
  return values.join(", ") || "—";
}

function displayDestination(event) {
  if (!event) return "—";
  if (isCloudflareTunnel(event.via_tunnel)) {
    return event.tunnel_hostname || "Unknown";
  }
  return event.dest_ip || event.last_dest_ip || "—";
}

function firstCapturedValue(values) {
  for (const value of values) {
    if (value === null || value === undefined) continue;
    if (typeof value === "number" && value <= 0) continue;
    const text = String(value).trim();
    if (text && text !== "0") return text;
  }
  return null;
}

function detailField(details, keys) {
  if (typeof details !== "string" || !details) return null;
  for (const key of keys) {
    const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const match = details.match(new RegExp(`(?:^|[;\\s,])${escaped}\\s*=\\s*([^;\\s,]+)`, "i"));
    if (match && match[1]) return match[1];
  }
  return null;
}

function activityPorts(event) {
  const sourcePort = firstCapturedValue([
    event.src_port,
    event.source_port,
    detailField(event.details, ["remote_port", "src_port", "source_port", "sport", "SPT"]),
  ]);
  const destinationPort = firstCapturedValue([
    event.dest_port,
    event.destination_port,
    detailField(event.details, ["dest_port", "dst_port", "dport", "DPT"]),
  ]);
  const protocol = firstCapturedValue([
    event.protocol,
    detailField(event.details, ["protocol", "proto", "PROTO"]),
  ]);
  return {
    sourcePort: sourcePort || NOT_AVAILABLE,
    destinationPort: destinationPort || NOT_AVAILABLE,
    protocol: protocol || NOT_AVAILABLE,
  };
}

function stripPortDetails(details) {
  const text = String(details || "").trim();
  if (!text) return "—";
  const cleaned = text
    .replace(/\b[\w-]*port[\w-]*\s*=\s*[^;\s,]+[;,]?/gi, "")
    .replace(/\b(?:SPT|DPT)\s*=\s*[^;\s,]+[;,]?/gi, "")
    .replace(/\s{2,}/g, " ")
    .replace(/^[;,\s]+|[;,\s]+$/g, "");
  return cleaned || "—";
}

function ActivityDetail({ event, onClose }) {
  const ports = activityPorts(event);
  const cloudflare = isCloudflareTunnel(event.via_tunnel);
  const sourceLabel = cloudflare
    ? "Source port (local cloudflared connection)"
    : "Source port";
  const destinationLabel = cloudflare
    ? "Destination port (local cloudflared connection)"
    : "Destination port";
  const timestamp = event.timestamp
    ? new Date(event.timestamp * 1000).toLocaleString()
    : "—";
  return createPortal(
    <div className="access-drawer-backdrop access-activity-backdrop" onClick={onClose}>
      <aside
        className="access-drawer"
        role="dialog"
        aria-modal="true"
        aria-label="Activity details"
        onClick={(clickEvent) => clickEvent.stopPropagation()}
      >
        <button className="access-close" onClick={onClose} aria-label="Close activity details">×</button>
        <div className="eyebrow">ACTIVITY DETAIL</div>
        <h2>{event.layer || "Activity"}</h2>
        <p>Time: {timestamp} · Layer: {event.layer || NOT_AVAILABLE}</p>
        <p>Request: <b>{event.method || NOT_AVAILABLE}</b> <span className="mono">{event.path || "—"}</span> · Status: <b>{event.status_code ?? NOT_AVAILABLE}</b></p>
        {cloudflare ? <>
          <p>Source IP: <span className="mono">{event.client_ip || NOT_AVAILABLE}</span></p>
          <p>Destination: <span className="mono">{event.tunnel_hostname || "Unknown"}</span></p>
          <p>Interface: {CLOUDFLARE_TUNNEL_LABEL} · Network: {NETWORK_LABELS[event.network_type] || event.network_type || NOT_AVAILABLE}</p>
          <h3>{LOCAL_HOP_LABEL}</h3>
          <div className="access-port-details">
            <div><span>Peer</span><b className="mono">{event.peer_ip || NOT_AVAILABLE}</b></div>
            <div><span>Destination IP</span><b className="mono">{event.dest_ip || NOT_AVAILABLE}</b></div>
            <div><span>Interface</span><b>{event.interface_name || "unknown"}</b></div>
          </div>
        </> : <>
          <p>Source IP: <span className="mono">{event.client_ip || NOT_AVAILABLE}</span> · Peer: <span className="mono">{event.peer_ip || NOT_AVAILABLE}</span></p>
          <p>Destination IP: <span className="mono">{event.dest_ip || NOT_AVAILABLE}</span></p>
          <p>Interface: {event.interface_name || "unknown"} · Network: {NETWORK_LABELS[event.network_type] || event.network_type || NOT_AVAILABLE}</p>
        </>}
        {cloudflare && <p className="access-port-note">These socket ports belong to the local cloudflared connection on this host, not the visitor&apos;s connection.</p>}
        <h3>Ports</h3>
        <div className="access-port-details">
          <div><span>{sourceLabel}</span><b>{ports.sourcePort}</b></div>
          <div><span>{destinationLabel}</span><b>{ports.destinationPort}</b></div>
          <div><span>Protocol</span><b>{ports.protocol}</b></div>
        </div>
        {event.details && <><h3>Details</h3><p className="mono access-activity-raw-detail">{event.details}</p></>}
      </aside>
    </div>,
    document.body,
  );
}

function downloadCsv(rows) {
  const columns = [
    "client_ip", "last_peer_ip", "via_tunnel", "tunnel_hostname", "country",
    "network_type", "interfaces_seen_on", "user_agents", "last_dest_ip",
    "last_dest_port", "first_seen", "last_seen", "total_requests", "packets",
    "ports_touched", "failed_logins", "status", "risk_score", "layers_seen",
  ];
  const csv = [
    columns.join(","),
    ...rows.map((row) => columns.map((key) => {
      const value = Array.isArray(row[key]) ? row[key].join("; ") : row[key] ?? "";
      return `"${String(value).replaceAll('"', '""')}"`;
    }).join(",")),
  ].join("\r\n");
  const url = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = "sectornova-visitors.csv";
  link.click();
  URL.revokeObjectURL(url);
}

function describeRefreshError(section, error) {
  const status = error?.response?.status;
  const detail = error?.response?.data?.detail;
  return `${section}${status ? ` (${status})` : ""}${detail ? `: ${detail}` : ""}`;
}

function BarChart({ title, rows, labelKey, valueKey }) {
  const max = Math.max(1, ...rows.map((row) => Number(row[valueKey] || 0)));
  return <section className="panel access-chart">
    <div className="eyebrow">{title}</div>
    {!rows.length && <p className="muted">No events recorded yet.</p>}
    {rows.slice(0, 7).map((row) => <div className="access-chart-row" key={row[labelKey] || "unknown"}>
      <span>{NETWORK_LABELS[row[labelKey]] || row[labelKey] || "Unknown"}</span>
      <div className="access-chart-track"><i style={{ width: `${Math.max(3, (Number(row[valueKey] || 0) / max) * 100)}%` }} /></div>
      <b>{row[valueKey]}</b>
    </div>)}
  </section>;
}

export default function AccessMonitor() {
  const [visitors, setVisitors] = useState([]);
  const [activity, setActivity] = useState([]);
  const [interfaces, setInterfaces] = useState([]);
  const [networkStats, setNetworkStats] = useState({ visitors_by_network: [], requests_by_interface: [] });
  const [diagnostics, setDiagnostics] = useState(null);
  const [filters, setFilters] = useState({
    network_type: "", via_tunnel: "", interface: "", ip_version: "", status: "", hours: "24", tunnel_scope: "current",
  });
  const [search, setSearch] = useState("");
  const [selectedVisitorKey, setSelectedVisitorKey] = useState("");
  const [selectedVisitorLabel, setSelectedVisitorLabel] = useState("");
  const [detail, setDetail] = useState(null);
  const [selectedActivity, setSelectedActivity] = useState(null);
  const [page, setPage] = useState(0);
  const [notice, setNotice] = useState("");
  const [connected, setConnected] = useState(false);
  const detailOpenRef = useRef(false);
  const restoreScrollRef = useRef(null);
  detailOpenRef.current = Boolean(selectedVisitorKey || selectedActivity);
  const pageSize = 25;

  const applyRefreshPayload = useCallback((payload) => {
    if ("visitors" in payload) setVisitors(payload.visitors);
    if ("interfaces" in payload) setInterfaces(payload.interfaces);
    if ("networkStats" in payload) setNetworkStats(payload.networkStats);
    if ("activity" in payload) setActivity(payload.activity);
    if ("notice" in payload) setNotice(payload.notice);
  }, []);

  const refresh = useCallback(async () => {
    const params = new URLSearchParams();
    if (filters.network_type) params.set("network_type", filters.network_type);
    if (filters.via_tunnel) params.set("via_tunnel", filters.via_tunnel);
    if (filters.interface) params.set("interface", filters.interface);
    if (filters.ip_version) params.set("ip_version", filters.ip_version);
    if (filters.status) params.set("status", filters.status);
    if (filters.hours) params.set("since", String(Date.now() / 1000 - Number(filters.hours) * 3600));
    const tunnelScope = filters.tunnel_scope || "current";
    params.set("tunnel_scope", tunnelScope);
    const query = params.toString();
    const activityParams = new URLSearchParams({ limit: "100", tunnel_scope: tunnelScope });
    const statsParams = new URLSearchParams({ tunnel_scope: tunnelScope });
    const results = await Promise.allSettled([
      client.get(`/api/admin/access/visitors${query ? `?${query}` : ""}`),
      client.get("/api/admin/access/interfaces"),
      client.get(`/api/admin/access/stats-by-network?${statsParams}`),
      client.get(`/api/admin/access/network-activity?${activityParams}`),
    ]);
    const failures = [];
    const next = {};
    if (results[0].status === "fulfilled") next.visitors = results[0].value.data;
    else failures.push(describeRefreshError("visitors", results[0].reason));
    if (results[1].status === "fulfilled") next.interfaces = results[1].value.data;
    else failures.push(describeRefreshError("interfaces", results[1].reason));
    if (results[2].status === "fulfilled") next.networkStats = results[2].value.data;
    else failures.push(describeRefreshError("network statistics", results[2].reason));
    if (results[3].status === "fulfilled") next.activity = results[3].value.data;
    else failures.push(describeRefreshError("network activity", results[3].reason));
    next.notice = failures.length ? `Live refresh failed: ${failures.join("; ")}` : "";
    applyRefreshPayload(next);
  }, [filters, applyRefreshPayload]);

  useEffect(() => {
    refresh().catch(() => setNotice("Could not load visitor data. Check admin authorization and the server logs."));
  }, [refresh]);

  useEffect(() => {
    let active = true;
    let socket;
    let retry;
    let refreshTimer;
    const connect = () => {
      if (!active) return;
      const url = new URL("/api/ws/access", window.location.href);
      url.protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
      url.searchParams.set("token", localStorage.getItem("admin_access_token") || "");
      socket = new WebSocket(url.toString());
      socket.onopen = () => { if (active) setConnected(true); };
      socket.onmessage = () => {
        window.clearTimeout(refreshTimer);
        refreshTimer = window.setTimeout(async () => {
          try {
            await refresh();
          } catch (error) {
            if (!detailOpenRef.current) {
              setNotice(error.response?.data?.detail || "Live visitor refresh failed.");
            }
          }
        }, 200);
      };
      socket.onclose = () => {
        if (!active) return;
        setConnected(false);
        retry = window.setTimeout(connect, 3000);
      };
      socket.onerror = () => socket.close();
    };
    connect();
    return () => {
      active = false;
      window.clearTimeout(retry);
      window.clearTimeout(refreshTimer);
      if (socket) socket.close();
    };
  }, [refresh]);

  useEffect(() => {
    if (!selectedVisitorKey) {
      setDetail(null);
      return undefined;
    }
    let active = true;
    const tunnelScope = encodeURIComponent(filters.tunnel_scope || "current");
    client.get(`/api/admin/access/visitors/${encodeURIComponent(selectedVisitorKey)}?tunnel_scope=${tunnelScope}`)
      .then(({ data }) => { if (active) setDetail(data); })
      .catch(() => { if (active) setDetail(null); });
    return () => { active = false; };
  }, [selectedVisitorKey, filters.tunnel_scope]);

  function captureScrollSnapshot() {
    restoreScrollRef.current = {
      x: window.scrollX,
      y: window.scrollY,
      tables: Array.from(document.querySelectorAll(".table-wrap")).map((node) => [
        node, node.scrollLeft, node.scrollTop,
      ]),
    };
  }

  function openVisitor(visitor) {
    if (!selectedVisitorKey && !selectedActivity) captureScrollSnapshot();
    setSelectedVisitorKey(visitor.visitor_key || visitor.device_id || visitor.client_ip);
    setSelectedVisitorLabel(visitor.client_ip);
  }

  function openActivity(event) {
    if (!selectedVisitorKey && !selectedActivity) captureScrollSnapshot();
    setSelectedActivity(event);
  }

  function closeActivity() {
    setSelectedActivity(null);
  }

  function closeVisitor() {
    setSelectedVisitorKey("");
    setSelectedVisitorLabel("");
    setSelectedActivity(null);
    setDetail(null);
  }

  useEffect(() => {
    if (!selectedVisitorKey && !selectedActivity) return undefined;
    const onKeyDown = (keyEvent) => {
      if (keyEvent.key !== "Escape") return;
      if (selectedActivity) setSelectedActivity(null);
      else {
        setSelectedVisitorKey("");
        setSelectedVisitorLabel("");
        setDetail(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedVisitorKey, selectedActivity]);

  useLayoutEffect(() => {
    if (selectedVisitorKey || selectedActivity) return;
    const snapshot = restoreScrollRef.current;
    if (!snapshot) return;
    restoreScrollRef.current = null;
    window.scrollTo(snapshot.x, snapshot.y);
    snapshot.tables.forEach(([node, left, top]) => {
      if (node && node.isConnected) {
        node.scrollLeft = left;
        node.scrollTop = top;
      }
    });
  }, [selectedVisitorKey, selectedActivity, visitors, activity, interfaces, networkStats]);

  const filtered = useMemo(() => visitors.filter((visitor) => {
    if (!search) return true;
    const activityText = (visitor.activities || [])
      .map((activity) => `${activity.method} ${activity.path}`)
      .join(" ");
    const interfaceLabel = displayInterfaceList(visitor.via_tunnel, visitor.interfaces_seen_on);
    const destinationLabel = displayDestination(visitor);
    return `${visitor.client_ip} ${(visitor.ip_addresses || []).join(" ")} ${visitor.device_id || ""} ${visitor.via_tunnel} ${visitor.country || ""} ${visitor.interfaces_seen_on.join(" ")} ${interfaceLabel} ${destinationLabel} ${visitor.tunnel_hostname || ""} ${visitor.network_type} ${activityText}`
      .toLowerCase().includes(search.toLowerCase());
  }), [visitors, search]);
  const pageCount = Math.max(1, Math.ceil(filtered.length / pageSize));
  const rows = filtered.slice(page * pageSize, (page + 1) * pageSize);
  const time = (value) => value ? new Date(value * 1000).toLocaleString() : "—";

  async function refreshSelectedVisitor() {
    await refresh();
    const scope = encodeURIComponent(filters.tunnel_scope || "current");
    const { data } = await client.get(
      `/api/admin/access/visitors/${encodeURIComponent(selectedVisitorKey)}?tunnel_scope=${scope}`,
    );
    setDetail(data);
  }

  async function addAction(path, message) {
    const targetIp = detail?.client_ip || selectedVisitorLabel;
    if (!targetIp || !selectedVisitorKey) return;
    try {
      await client.post(path, { ip: targetIp, reason: `${message} from Access Monitor` });
      setNotice(`${targetIp} ${message === "Block" ? "blocked" : "whitelisted"}.`);
      await refreshSelectedVisitor();
    } catch (error) {
      setNotice(error.response?.data?.detail || `Could not ${message.toLowerCase()} this address.`);
    }
  }

  async function runAddressAction(targets, request, successMessage, fallbackError) {
    if (!targets.length || !selectedVisitorKey) return;
    try {
      const results = await Promise.allSettled(
        targets.map((ip) => request(ip)),
      );
      const failed = results.find(
        (result) => result.status === "rejected" && result.reason?.response?.status !== 404,
      );
      if (failed) throw failed.reason;
      setNotice(successMessage(targets));
      await refreshSelectedVisitor();
    } catch (error) {
      setNotice(error.response?.data?.detail || fallbackError);
    }
  }

  async function unblockAction() {
    const targetIp = detail?.client_ip || selectedVisitorLabel;
    const targets = (detail?.blocked_addresses?.length
      ? detail.blocked_addresses
      : [targetIp]).filter(Boolean);
    await runAddressAction(
      targets,
      (ip) => client.delete(`/api/admin/prevention/blocked/${encodeURIComponent(ip)}`),
      (ips) => `${ips.join(", ")} unblocked.`,
      "Could not unblock this address.",
    );
  }

  async function unwhitelistAction() {
    const targetIp = detail?.client_ip || selectedVisitorLabel;
    const targets = (detail?.managed_whitelist_addresses?.length
      ? detail.managed_whitelist_addresses
      : [targetIp]).filter(Boolean);
    await runAddressAction(
      targets,
      (ip) => client.delete(`/api/admin/access/whitelist/${encodeURIComponent(ip)}`),
      (ips) => `${ips.join(", ")} removed from the whitelist.`,
      "Could not remove this address from the whitelist.",
    );
  }

  async function loadDiagnostics() {
    try {
      const { data } = await client.get("/api/admin/access/diagnostics");
      setDiagnostics(data);
      setNotice("");
    } catch (error) {
      setNotice(describeRefreshError("reachability diagnostics", error));
    }
  }

  function updateFilter(key, value) {
    setPage(0);
    if (key === "tunnel_scope") {
      setSelectedVisitorKey("");
      setSelectedVisitorLabel("");
      setDetail(null);
      setSelectedActivity(null);
    }
    setFilters((current) => ({ ...current, [key]: value }));
  }

  return <><div className="page-intro"><div><div className="eyebrow">ACADEMY ACCESS</div><h1>Access Monitor</h1><p>Devices that accessed SectorNova Learning Academy, with their related academy requests.</p></div><div className="access-live-state"><i className={connected ? "connected" : ""} />{connected ? "LIVE" : "RECONNECTING"}</div></div>
    {notice && <div className="error-box">{notice}</div>}
    {visitors.some((item) => item.behind_nat) && <div className="access-nat-warning"><b>Real device IP hidden by NAT.</b> Use Bridged/Host-Only or a routed network.</div>}
    <section className="panel reachability-panel">
      <div className="section-heading"><div><div className="eyebrow">CROSS-NETWORK CHECK</div><h2>Reachability Diagnostics</h2></div><button className="secondary-button" onClick={loadDiagnostics}>Test from another network</button></div>
      <p className="muted">Share a listed interface URL with a device on a network you own or are authorized to test. Run the ping and curl commands from that device.</p>
      {diagnostics?.listener_error && <div className="error-box">Listener inspection was denied by the operating system: {diagnostics.listener_error}</div>}
      {diagnostics && <div className="table-wrap"><table className="access-diagnostics-table"><thead><tr><th>INTERFACE</th><th>TYPE</th><th>URL</th><th>TCP 8000</th><th>REMOTE TEST</th><th>TEST FROM THE OTHER DEVICE</th></tr></thead><tbody>
        {diagnostics.interfaces.map((item) => <tr key={`${item.name}-${item.url}`}><td>{item.name}</td><td><span className={`access-network-badge network-${item.network_type}`}>{NETWORK_LABELS[item.network_type] || item.network_type}</span></td><td className="mono">{item.url}</td><td>{item.listening_on_8000 ? "Listening" : "Not confirmed"}</td><td>{item.remote_testable ? "Yes" : "No — local/link-local only"}</td><td className="access-command-cell"><code>{item.ping_command}</code><code>{item.curl_command}</code>{item.remote_testable && item.whoami_command.startsWith("curl") && <code>{item.whoami_command}</code>}</td></tr>)}
      </tbody></table></div>}
    </section>
    <div className="dashboard-grid access-dashboard"><BarChart title="VISITORS BY NETWORK TYPE" rows={networkStats.visitors_by_network} labelKey="network_type" valueKey="visitors" /><BarChart title="HTTP REQUESTS BY INTERFACE" rows={networkStats.requests_by_interface} labelKey="interface_name" valueKey="requests" /></div>
    <section className="panel access-monitor-panel"><div className="section-heading"><div><div className="eyebrow">ACADEMY VISITORS</div><h2>Devices that accessed SectorNova Learning Academy</h2></div><button className="secondary-button" onClick={() => downloadCsv(filtered)}>Export CSV</button></div>
      <div className="access-filters">
        <input aria-label="Search visitors" placeholder="Search IP or interface" value={search} onChange={(event) => { setSearch(event.target.value); setPage(0); }} />
        <select aria-label="Tunnel activity scope" value={filters.tunnel_scope} onChange={(event) => updateFilter("tunnel_scope", event.target.value)}><option value="current">Current access</option><option value="history">History — older tunnel links</option></select>
        <select aria-label="Tunnel filter" value={filters.via_tunnel} onChange={(event) => updateFilter("via_tunnel", event.target.value)}><option value="">All access paths</option><option value="direct">Direct</option><option value="cloudflare">Cloudflare</option><option value="ngrok">ngrok</option><option value="tailscale">Tailscale</option></select>
        <select aria-label="Network type filter" value={filters.network_type} onChange={(event) => updateFilter("network_type", event.target.value)}><option value="">All network types</option><option value="lan">Same network</option><option value="other-subnet">Different network</option><option value="vm-nat">NAT</option><option value="vpn">VPN</option><option value="docker">Docker</option>{Object.entries(NETWORK_LABELS).filter(([key]) => !["lan", "other-subnet", "vm-nat", "vpn", "docker"].includes(key)).map(([key, label]) => <option value={key} key={key}>{label}</option>)}</select>
        <select aria-label="Interface filter" value={filters.interface} onChange={(event) => updateFilter("interface", event.target.value)}><option value="">All interfaces</option>{interfaces.map((item) => <option key={item.name} value={item.name}>{item.network_type === "loopback" ? CLOUDFLARE_TUNNEL_LABEL : item.name}</option>)}</select>
        <select aria-label="IP version filter" value={filters.ip_version} onChange={(event) => updateFilter("ip_version", event.target.value)}><option value="">IPv4 + IPv6</option><option value="4">IPv4</option><option value="6">IPv6</option></select>
        <select aria-label="Status filter" value={filters.status} onChange={(event) => updateFilter("status", event.target.value)}><option value="">All statuses</option><option value="allowed">Allowed</option><option value="suspicious">Suspicious</option><option value="blocked">Blocked</option></select>
        <select aria-label="Time range filter" value={filters.hours} onChange={(event) => updateFilter("hours", event.target.value)}><option value="1">Last hour</option><option value="24">Last 24 hours</option><option value="168">Last 7 days</option><option value="">All time</option></select>
      </div>
      <div className="table-wrap"><table className="access-visitors-table"><thead><tr><th>ACADEMY DEVICE IP / LAYER</th><th>ACADEMY ACTIVITY</th><th>VIA</th><th>COUNTRY</th><th>NETWORK</th><th>INTERFACE</th><th>USER AGENT</th><th>DESTINATION</th><th>FIRST / LAST SEEN</th><th>REQUESTS</th><th>PACKETS</th><th>FAILED LOGINS</th><th>STATUS / RISK</th></tr></thead><tbody>
        {rows.map((visitor) => {
          const activities = visitor.activities || [];
          const lastActivity = activities[0]?.timestamp ?? visitor.last_seen;
          const visitorKey = visitor.visitor_key || visitor.device_id || visitor.client_ip;
          const interfaceLabel = displayInterfaceList(visitor.via_tunnel, visitor.interfaces_seen_on);
          const destinationLabel = displayDestination(visitor);
          return <tr key={visitorKey} className={`access-click-row access-${visitor.status}`} onClick={() => openVisitor(visitor)}>
          <td><button className="access-ip-button mono" title={visitor.client_ip} onClick={(event) => { event.stopPropagation(); openVisitor(visitor); }}>{visitor.client_ip}</button><span className="access-layer-list">{visitor.layers_seen.map((layer) => <span className="access-layer-badge" key={layer}>{layer}</span>)}</span></td>
          <td className="access-activities-cell">{activities.length ? <><b className="access-activity-count">{visitor.total_requests} {visitor.total_requests === 1 ? "request" : "requests"}</b><small className="access-subline" title={time(lastActivity)}>Last {time(lastActivity)}</small></> : <span className="muted">No device activity yet</span>}</td>
          <td><span className={`access-network-badge via-${visitor.via_tunnel || "direct"}`}>{visitor.via_tunnel === "direct" && visitor.network_type === "lan" ? "Direct LAN" : VIA_LABELS[visitor.via_tunnel] || "Direct"}</span>{visitor.tunnel_hostname && <small className="access-subline">{visitor.tunnel_hostname}</small>}</td>
          <td>{visitor.country || "—"}</td>
          <td><span className={`access-network-badge network-${visitor.network_type}`}>{NETWORK_LABELS[visitor.network_type] || visitor.network_type}</span>{visitor.ip_version === 6 && <span className="access-network-badge">IPv6</span>}{visitor.behind_nat ? <small className="access-hidden-ip">Real device IP hidden by NAT. Use Bridged/Host-Only or a routed network.</small> : null}</td>
          <td>{interfaceLabel}</td><td className="access-user-agent" title={visitor.user_agents.join("\n")}>{visitor.user_agents[0] || "—"}{visitor.user_agents.length > 1 ? ` (+${visitor.user_agents.length - 1} more)` : ""}</td><td className="mono">{destinationLabel}</td>
          <td>{time(visitor.first_seen)}<small className="access-subline">{time(visitor.last_seen)}</small></td>
          <td>{visitor.total_requests}</td><td>{visitor.packets + visitor.tcp_connections}</td><td>{visitor.failed_logins}</td>
          <td><span className={`severity ${visitor.status === "blocked" ? "high" : visitor.status === "suspicious" ? "high" : "low"}`}>{visitor.status}</span><small className="access-subline">Risk {visitor.risk_score}</small></td>
        </tr>;
        })}
      </tbody></table>{!rows.length && <div className="empty">{visitors.length ? "No academy activity matches these filters." : "No device activity yet"}</div>}</div>
      <div className="access-pagination"><span>Showing {rows.length} of {filtered.length} visitors</span><button className="secondary-button" disabled={page === 0} onClick={() => setPage((value) => Math.max(0, value - 1))}>Previous</button><span>Page {page + 1} of {pageCount}</span><button className="secondary-button" disabled={page + 1 >= pageCount} onClick={() => setPage((value) => Math.min(pageCount - 1, value + 1))}>Next</button></div>
    </section>
    <section className="panel access-monitor-panel">
      <div className="section-heading"><div><div className="eyebrow">NON-HTTP ACTIVITY</div><h2>Connection attempts that never sent HTTP</h2></div></div>
      <div className="table-wrap"><table className="access-visitors-table"><thead><tr><th>TIME</th><th>SOURCE IP</th><th>NETWORK</th><th>LAYER</th><th>DESTINATION</th><th>INTERFACE</th><th>DETAILS</th></tr></thead><tbody>
        {activity.map((event) => <tr key={event.id} className="access-click-row access-activity-row" tabIndex={0} onClick={() => openActivity(event)} onKeyDown={(keyEvent) => { if (keyEvent.key === "Enter" || keyEvent.key === " ") { keyEvent.preventDefault(); openActivity(event); } }}><td>{time(event.timestamp)}</td><td className="mono">{event.client_ip}</td><td><span className={`access-network-badge network-${event.network_type}`}>{NETWORK_LABELS[event.network_type] || event.network_type}</span></td><td>{event.layer}</td><td className="mono">{displayDestination(event)}</td><td>{displayInterfaceLabel(event.via_tunnel, event.interface_name)}</td><td className="access-activity-detail" title={stripPortDetails(event.details)}>{stripPortDetails(event.details)}</td></tr>)}
      </tbody></table>{!activity.length && <div className="empty">No non-HTTP connection attempts have been observed.</div>}</div>
    </section>
    {selectedVisitorKey && createPortal(<div className="access-drawer-backdrop" onClick={closeVisitor}><aside className="access-drawer" role="dialog" aria-modal="true" aria-label="Visitor timeline" onClick={(event) => event.stopPropagation()}><button className="access-close" onClick={closeVisitor} aria-label="Close visitor timeline">×</button><div className="eyebrow">VISITOR TIMELINE</div><h2 className="mono">{detail?.client_ip || selectedVisitorLabel || selectedVisitorKey}</h2>
      {detail ? <><div className="access-device-addresses"><p><span>IPv4</span><b className="mono">{(detail.ipv4_addresses || []).join(", ") || "—"}</b></p><p><span>IPv6</span><b className="mono">{(detail.ipv6_addresses || []).join(", ") || "—"}</b></p></div><p>Status: <b>{detail.status}</b>{detail.whitelisted ? " (whitelisted)" : ""} · Risk: <b>{detail.risk_score}</b> · Network: {NETWORK_LABELS[detail.network_type] || detail.network_type}</p><p>Via: {VIA_LABELS[detail.via_tunnel] || "Direct"} · Country: {detail.country || "not available"}{!isCloudflareTunnel(detail.via_tunnel) && <> · Peer: <span className="mono">{detail.last_peer_ip}</span></>}</p>{detail.behind_nat && <p className="access-nat-warning">{detail.unknown_source_note}</p>}{isCloudflareTunnel(detail.via_tunnel) ? <><p>Interface: {CLOUDFLARE_TUNNEL_LABEL} · Destination: <span className="mono">{detail.tunnel_hostname || "Unknown"}</span></p><h3>{LOCAL_HOP_LABEL}</h3><p>Peer: <span className="mono">{detail.last_peer_ip || NOT_AVAILABLE}</span> · Destination IP: <span className="mono">{detail.last_dest_ip || NOT_AVAILABLE}</span></p><p>Interface: {(detail.interfaces_seen_on || []).join(", ") || "unknown"}</p></> : <p>Interface(s): {detail.interfaces_seen_on.join(", ") || "unknown"}</p>}<p>Reverse DNS: {detail.reverse_dns || "not resolved"} · Source MAC: {detail.source_mac || "not in ARP cache"}</p><div className="access-drawer-actions"><button className="quiet-button" disabled={Boolean(detail.whitelisted)} title={detail.whitelisted ? "Whitelisted addresses cannot be blocked. Remove it from the whitelist first." : undefined} onClick={() => addAction("/api/admin/prevention/blocked", "Block")}>Block IP</button>{detail.blocked ? <button className="quiet-button" onClick={unblockAction}>Unblock IP</button> : null}<button className="secondary-button" onClick={() => addAction("/api/admin/access/whitelist", "Whitelist")}>Whitelist IP</button>{detail.managed_whitelist_addresses?.length ? <button className="secondary-button" onClick={unwhitelistAction}>Remove from whitelist</button> : null}</div>{detail.whitelisted ? <p className="muted">Whitelisted addresses are always allowed and cannot be blocked.</p> : null}
        <h3>Matching alerts</h3>{detail.alerts.map((alert) => <p key={alert.id} className="access-drawer-alert">{alert.message}</p>)}{!detail.alerts.length && <p className="muted">No matching alerts.</p>}
        <h3>Academy activities</h3>{detail.timeline.length ? <div className="access-activity-table-wrap"><table className="access-activity-table"><thead><tr><th>TIME</th><th>METHOD</th><th>PAGE</th><th>STATUS</th></tr></thead><tbody>{detail.timeline.map((event) => <tr key={event.id} className="access-activity-timeline-row" tabIndex={0} title={`${event.client_ip || "—"} · Open activity details`} onClick={(clickEvent) => { clickEvent.stopPropagation(); openActivity(event); }} onKeyDown={(keyEvent) => { if (keyEvent.key === "Enter" || keyEvent.key === " ") { keyEvent.preventDefault(); openActivity(event); } }}><td>{time(event.timestamp)}</td><td><b>{event.method || "—"}</b></td><td className="mono">{event.path || "—"}</td><td>{event.status_code ?? "—"}</td></tr>)}</tbody></table></div> : <p className="muted">No device activity yet</p>}
      </> : <p>Loading visitor history…</p>}</aside></div>, document.body)}
    {selectedActivity && <ActivityDetail event={selectedActivity} onClose={closeActivity} />}
  </>;
}
