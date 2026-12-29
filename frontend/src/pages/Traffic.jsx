import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import client from "../api/client";
import "./traffic.css";

function pad(value) {
  return String(value).padStart(2, "0");
}

function formatTime(value) {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value || "—";
  return `${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}.${String(date.getMilliseconds()).padStart(3, "0")}`;
}

function formatFullTime(value) {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value || "—" : date.toLocaleString();
}

function formatBytes(bytes) {
  const size = Math.max(0, Number(bytes) || 0);
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MB`;
}

const VIA_LABELS = {
  cloudflare: "Cloudflare Tunnel",
  direct: "Direct LAN",
};

function isLoopbackEndpoint(value) {
  let text = String(value || "").trim().toLowerCase();
  if (!text) return false;
  if (text.startsWith("[")) {
    const end = text.indexOf("]");
    if (end > 0) text = text.slice(1, end);
  } else if (text.split(":").length === 2) {
    const [name, port] = text.split(":");
    if (/^\d+$/.test(port)) text = name;
  }
  return text === "localhost"
    || text === "::1"
    || text === "::"
    || text === "0.0.0.0"
    || text.startsWith("127.")
    || text.startsWith("::ffff:127.");
}

function displayEndpoint(value) {
  const text = String(value || "").trim();
  if (!text || isLoopbackEndpoint(text)) return "Unknown";
  return text;
}

function viaKey(value) {
  const via = String(value || "").trim().toLowerCase();
  return Object.prototype.hasOwnProperty.call(VIA_LABELS, via) ? via : "unknown";
}

function viaLabel(value) {
  const key = viaKey(value);
  return VIA_LABELS[key] || "Unknown";
}

function formatCapturedSize(bytes, captured) {
  if (captured === false) return "Unknown";
  return formatBytes(bytes);
}

function formatDuration(ms) {
  const value = Number(ms);
  if (!Number.isFinite(value)) return "—";
  return value < 10 ? `${value.toFixed(1)} ms` : `${Math.round(value)} ms`;
}

function statusClass(status) {
  if (status >= 500) return "server";
  if (status >= 400) return "client";
  if (status >= 300) return "redirect";
  return "success";
}

function decodePart(value) {
  try {
    return decodeURIComponent(value.replace(/\+/g, " "));
  } catch {
    return value;
  }
}

function parseQuery(queryString) {
  if (!queryString) return [];
  return queryString.split("&").filter(Boolean).map((pair) => {
    const index = pair.indexOf("=");
    const rawKey = index >= 0 ? pair.slice(0, index) : pair;
    const rawValue = index >= 0 ? pair.slice(index + 1) : "";
    return { key: decodePart(rawKey), value: decodePart(rawValue) };
  });
}

function headerValue(headers, name) {
  const match = (headers || []).find(
    (item) => String(item.name || "").toLowerCase() === name,
  );
  return match ? String(match.value || "") : "";
}

function isTextualContentType(value) {
  const mediaType = String(value || "").split(";", 1)[0].trim().toLowerCase();
  if (!mediaType) return true;
  if (mediaType.startsWith("text/")) return true;
  if (mediaType.endsWith("+json") || mediaType.endsWith("+xml")) return true;
  return [
    "application/json",
    "application/xml",
    "application/javascript",
    "application/x-javascript",
    "application/ecmascript",
    "application/x-www-form-urlencoded",
    "application/graphql",
    "application/yaml",
    "application/x-yaml",
    "application/csv",
  ].includes(mediaType);
}

function formatHeaders(headers) {
  return (headers || [])
    .map((header) => `${header.name}: ${header.value}`)
    .join("\n");
}

function RequestDetails({ log }) {
  const parameters = parseQuery(log.query_string);
  const parameterText = parameters
    .map((parameter) => `${parameter.key}: ${parameter.value || "—"}`)
    .join("\n");
  return <div className="traffic-detail-body">
    <dl className="traffic-detail-grid">
      <div><dt>Device IP</dt><dd className="mono">{displayEndpoint(log.client_ip)}</dd></div>
      <div><dt>Destination</dt><dd className="mono">{displayEndpoint(log.host)}</dd></div>
      <div><dt>Method</dt><dd className="mono">{log.method || "—"}</dd></div>
      <div><dt>Timestamp</dt><dd className="mono">{log.timestamp_utc}</dd></div>
      <div><dt>Size</dt><dd>{formatCapturedSize(log.request_size, log.size_captured)}</dd></div>
      <div><dt>Request ID</dt><dd className="mono">{log.request_id}</dd></div>
    </dl>
    <h3>Headers</h3>
    <pre className="traffic-code">{formatHeaders(log.request_headers) || "No request headers captured."}</pre>
    <h3>Parameters</h3>
    <pre className="traffic-code">{parameterText || "No query parameters."}</pre>
    <h3>Body</h3>
    <pre className="traffic-code">{log.request_body || "No request body captured."}</pre>
    {Boolean(log.body_truncated) && <p className="traffic-note">Request body saved up to the 4096 byte limit.</p>}
  </div>;
}

function ResponseDetails({ log }) {
  const contentType = headerValue(log.response_headers, "content-type");
  const binary = contentType && !isTextualContentType(contentType);
  const placeholder = binary
    ? "Binary response body not captured."
    : "No response body captured.";
  return <div className="traffic-detail-body">
    <dl className="traffic-detail-grid">
      <div><dt>Status</dt><dd><span className={`traffic-status traffic-status-${statusClass(log.status_code)}`}>{log.status_code}</span></dd></div>
      <div><dt>Duration</dt><dd>{formatDuration(log.response_time_ms)}</dd></div>
      <div><dt>Size</dt><dd>{formatCapturedSize(log.response_size, log.size_captured)}</dd></div>
      <div><dt>Content type</dt><dd className="mono">{contentType || "—"}</dd></div>
      <div><dt>From</dt><dd className="mono">{displayEndpoint(log.host)}</dd></div>
      <div><dt>Device IP</dt><dd className="mono">{displayEndpoint(log.client_ip)}</dd></div>
    </dl>
    <h3>Headers</h3>
    <pre className="traffic-code">{formatHeaders(log.response_headers) || "No response headers captured."}</pre>
    <h3>Body</h3>
    <pre className="traffic-code">{log.response_body || placeholder}</pre>
    {Boolean(log.response_body_truncated) && <p className="traffic-note">Response body saved up to the 4096 byte limit.</p>}
  </div>;
}

export default function Traffic() {
  const [logs, setLogs] = useState([]);
  const [ipFilter, setIpFilter] = useState("");
  const [paused, setPaused] = useState(false);
  const [notice, setNotice] = useState("");
  const [loading, setLoading] = useState(false);
  const [newCount, setNewCount] = useState(0);
  const [selected, setSelected] = useState(null);
  const [detailTab, setDetailTab] = useState("request");

  const scrollRef = useRef(null);
  const cursorRef = useRef(0);
  const filterKeyRef = useRef("");
  const pendingScrollRef = useRef(null);
  const scrollToBottomRef = useRef(false);
  const hasLoadedRef = useRef(false);
  const filterKey = useMemo(() => ipFilter.trim(), [ipFilter]);

  useEffect(() => {
    const filtersChanged = filterKeyRef.current !== filterKey;
    filterKeyRef.current = filterKey;
    if (filtersChanged) {
      cursorRef.current = 0;
      hasLoadedRef.current = false;
      pendingScrollRef.current = null;
      scrollToBottomRef.current = false;
      setLogs([]);
      setNewCount(0);
    }
    if (paused) return undefined;

    let cancelled = false;
    let intervalId = null;
    let startTimer = null;

    async function refresh() {
      if (cancelled) return;
      const sinceId = cursorRef.current;
      const isInitial = sinceId === 0;
      if (isInitial) setLoading(true);
      try {
        const params = {};
        if (filterKey) params.ip = filterKey;
        if (sinceId > 0) params.since_id = sinceId;
        const { data } = await client.get("/api/admin/traffic/logs", { params });
        if (cancelled) return;
        const incoming = Array.isArray(data.logs) ? data.logs : [];
        if (incoming.length) {
          const table = scrollRef.current;
          let trimAllowed = isInitial;
          if (!isInitial && table) {
            const tableRect = table.getBoundingClientRect();
            const anchor = Array.from(
              table.querySelectorAll("tbody tr[data-row-key]"),
            ).find((row) => row.getBoundingClientRect().bottom > tableRect.top);
            const atBottom = table.scrollHeight - table.scrollTop - table.clientHeight < 80;
            trimAllowed = atBottom;
            pendingScrollRef.current = {
              top: table.scrollTop,
              left: table.scrollLeft,
              anchorKey: anchor?.dataset.rowKey || null,
              anchorTop: anchor ? anchor.getBoundingClientRect().top : null,
            };
          }
          if (isInitial && !hasLoadedRef.current) {
            scrollToBottomRef.current = true;
          } else if (!isInitial) {
            setNewCount((count) => count + incoming.length);
          }
          hasLoadedRef.current = true;
          setLogs((current) => {
            const merged = new Map(current.map((item) => [item.id, item]));
            incoming.forEach((item) => merged.set(item.id, item));
            const ordered = Array.from(merged.values()).sort((a, b) => a.id - b.id);
            return ordered.length > 800 && trimAllowed ? ordered.slice(-800) : ordered;
          });
        } else if (isInitial) {
          hasLoadedRef.current = true;
        }
        const latest = Number(data.latest_id) || 0;
        if (latest > cursorRef.current) cursorRef.current = latest;
        setNotice("");
      } catch (error) {
        if (!cancelled) {
          setNotice(
            error.response?.data?.detail
              || "Could not load traffic. Check administrator authorization and the server logs.",
          );
        }
      } finally {
        if (!cancelled && isInitial) setLoading(false);
      }
    }

    const delay = filtersChanged ? 300 : 0;
    startTimer = window.setTimeout(() => {
      refresh();
      intervalId = window.setInterval(refresh, 1500);
    }, delay);

    return () => {
      cancelled = true;
      window.clearTimeout(startTimer);
      if (intervalId) window.clearInterval(intervalId);
    };
  }, [filterKey, paused]);

  useLayoutEffect(() => {
    const table = scrollRef.current;
    if (!table) return;
    if (scrollToBottomRef.current) {
      table.scrollTop = table.scrollHeight;
      scrollToBottomRef.current = false;
      pendingScrollRef.current = null;
      return;
    }
    if (pendingScrollRef.current) {
      const pending = pendingScrollRef.current;
      table.scrollLeft = pending.left;
      let restored = false;
      if (pending.anchorKey && pending.anchorTop != null) {
        const anchor = Array.from(
          table.querySelectorAll("tbody tr[data-row-key]"),
        ).find((row) => row.dataset.rowKey === pending.anchorKey);
        if (anchor) {
          const delta = anchor.getBoundingClientRect().top - pending.anchorTop;
          table.scrollTop = pending.top + delta;
          restored = true;
        }
      }
      if (!restored) table.scrollTop = pending.top;
      pendingScrollRef.current = null;
    }
  }, [logs]);

  useEffect(() => {
    if (!selected) return undefined;
    function onKeyDown(event) {
      if (event.key === "Escape") setSelected(null);
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selected]);

  const rows = useMemo(() => {
    const list = [];
    logs.forEach((log) => {
      const displayPath = `${log.path}${log.query_string ? `?${log.query_string}` : ""}`;
      const requestMillis = Date.parse(log.timestamp_utc);
      const responseTime = Number.isFinite(requestMillis)
        ? new Date(requestMillis + Number(log.response_time_ms || 0)).toISOString()
        : log.timestamp_utc;
      const visitor = displayEndpoint(log.client_ip);
      const academy = displayEndpoint(log.host);
      const via = viaLabel(log.via_tunnel);
      const viaKind = viaKey(log.via_tunnel);
      const sizeKnown = log.size_captured !== false;
      list.push({
        key: `${log.request_id}-request`,
        kind: "request",
        log,
        time: log.timestamp_utc,
        source: visitor,
        destination: academy,
        via,
        viaKind,
        method: log.method,
        path: displayPath,
        status: null,
        size: log.request_size,
        sizeKnown,
      });
      list.push({
        key: `${log.request_id}-response`,
        kind: "response",
        log,
        time: responseTime,
        source: academy,
        destination: visitor,
        via,
        viaKind,
        method: log.method,
        path: displayPath,
        status: log.status_code,
        size: log.response_size,
        sizeKnown,
      });
    });
    return list;
  }, [logs]);

  function openRow(row, kind) {
    setSelected({ requestId: row.log.request_id, log: row.log, rowType: kind });
    setDetailTab(kind === "response" ? "response" : "request");
  }

  function jumpToLatest() {
    const table = scrollRef.current;
    if (table) table.scrollTop = table.scrollHeight;
    setNewCount(0);
  }

  return <>
    <div className="page-intro traffic-intro">
      <div>
        <div className="eyebrow">LIVE HTTP TRAFFIC</div>
        <h1>Academy traffic</h1>
        <p>Incoming requests from devices to SectorNova Learning Academy and the academy&apos;s outgoing responses. Secrets are masked and bodies are limited to 4096 bytes.</p>
      </div>
      <div className="traffic-live-controls">
        <span className={`traffic-live-state ${paused ? "paused" : "live"}`}><i />{paused ? "PAUSED" : "LIVE"}</span>
        <button className="primary-button" onClick={() => setPaused((value) => !value)}>{paused ? "Resume" : "Pause"}</button>
      </div>
    </div>
    {notice && <div className="error-box">{notice}</div>}
    <section className="panel traffic-panel">
      <div className="section-heading traffic-heading">
        <div>
          <div className="eyebrow">DEVICE TRAFFIC</div>
          <h2>Incoming requests and outgoing responses</h2>
        </div>
        <div className="traffic-summary">
          <span>{logs.length} {logs.length === 1 ? "exchange" : "exchanges"}</span>
          {newCount > 0 && <button className="secondary-button" onClick={jumpToLatest}>{newCount} new · Jump to latest</button>}
        </div>
      </div>
      <div className="traffic-filters">
        <label>
          <span>IP address</span>
          <input
            aria-label="Filter by Source or Destination IP"
            placeholder="Source or Destination IP"
            value={ipFilter}
            onChange={(event) => setIpFilter(event.target.value)}
          />
        </label>
        {ipFilter && <button className="secondary-button" onClick={() => setIpFilter("")}>Clear IP filter</button>}
      </div>
      <div className="traffic-table-wrap" ref={scrollRef}>
        <table className="traffic-table">
          <thead>
            <tr>
              <th>Time</th>
              <th>Source</th>
              <th>Destination</th>
              <th>Via</th>
              <th>Direction</th>
              <th>Method</th>
              <th>Path</th>
              <th>Status</th>
              <th>Size</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => <tr
              key={row.key}
              data-row-key={row.key}
              className={`traffic-row traffic-row-${row.kind}${selected?.requestId === row.log.request_id ? " traffic-row-selected" : ""}`}
              tabIndex={0}
              onClick={() => openRow(row, row.kind)}
              onKeyDown={(event) => {
                if (event.key === "Enter" || event.key === " ") {
                  event.preventDefault();
                  openRow(row, row.kind);
                }
              }}
            >
              <td className="traffic-time" title={formatFullTime(row.time)}>{formatTime(row.time)}</td>
              <td className="mono traffic-ip" title={row.source}>{row.source}</td>
              <td className="mono traffic-ip" title={row.destination}>{row.destination}</td>
              <td><span className={`traffic-via traffic-via-${row.viaKind}`}>{row.via}</span></td>
              <td><span className={`traffic-direction traffic-direction-${row.kind}`}>{row.kind === "request" ? "Incoming" : "Outgoing"}</span></td>
              <td><span className="traffic-method">{row.method}</span></td>
              <td className="mono traffic-path" title={row.path}>{row.path}</td>
              <td>{row.status != null
                ? <span className={`traffic-status traffic-status-${statusClass(row.status)}`}>{row.status}</span>
                : <span className="traffic-muted">—</span>}</td>
              <td
                className="traffic-size"
                title={row.sizeKnown ? `${row.size} bytes` : "Size was not captured for this old record"}
              >{formatCapturedSize(row.size, row.sizeKnown)}</td>
            </tr>)}
          </tbody>
        </table>
        {!rows.length && <div className="traffic-empty">{loading ? "Loading captured traffic…" : "No academy HTTP traffic matches these filters."}</div>}
      </div>
      <p className="traffic-footnote">Rows update every 1.5 seconds while live. Click an incoming or outgoing row to inspect that exchange&apos;s Request and Response as plain text.</p>
    </section>
    {selected && createPortal(
      <div className="traffic-drawer-backdrop" onClick={() => setSelected(null)}>
        <aside
          className="traffic-drawer"
          role="dialog"
          aria-modal="true"
          aria-label="HTTP exchange details"
          onClick={(event) => event.stopPropagation()}
        >
          <div className="traffic-drawer-head">
            <div>
              <div className="eyebrow">HTTP EXCHANGE</div>
              <h2 className="mono">{selected.log.method} {selected.log.path}</h2>
            </div>
            <button className="traffic-drawer-close" onClick={() => setSelected(null)} aria-label="Close exchange details">×</button>
          </div>
          <div className="traffic-exchange-meta">
            <span className="mono">{displayEndpoint(selected.log.client_ip)}</span>
            <span>↔</span>
            <span className="mono">{displayEndpoint(selected.log.host)}</span>
            <span className={`traffic-status traffic-status-${statusClass(selected.log.status_code)}`}>{selected.log.status_code}</span>
          </div>
          <div className="traffic-tabs" role="tablist" aria-label="Exchange details">
            <button
              role="tab"
              aria-selected={detailTab === "request"}
              className={detailTab === "request" ? "active" : ""}
              onClick={() => setDetailTab("request")}
            >Request</button>
            <button
              role="tab"
              aria-selected={detailTab === "response"}
              className={detailTab === "response" ? "active" : ""}
              onClick={() => setDetailTab("response")}
            >Response</button>
          </div>
          {detailTab === "request"
            ? <RequestDetails log={selected.log} />
            : <ResponseDetails log={selected.log} />}
        </aside>
      </div>,
      document.body,
    )}
  </>;
}
