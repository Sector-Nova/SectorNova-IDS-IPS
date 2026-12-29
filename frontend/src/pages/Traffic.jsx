import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import client from "../api/client";
import "./traffic.css";

const METHODS = ["", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const RANGE_OPTIONS = [
  { value: "all", label: "All time" },
  { value: "15m", label: "Last 15 minutes" },
  { value: "1h", label: "Last hour" },
  { value: "24h", label: "Last 24 hours" },
  { value: "7d", label: "Last 7 days" },
  { value: "custom", label: "Custom range" },
];
const RANGE_MINUTES = { "15m": 15, "1h": 60, "24h": 1440, "7d": 10080 };
const EMPTY_FILTERS = { ip: "", method: "", status: "", path: "", from: "", to: "" };

function pad(value) {
  return String(value).padStart(2, "0");
}

function toLocalInput(date) {
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function toIso(value) {
  if (!value) return "";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "" : date.toISOString();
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

function buildParams(filters, sinceId) {
  const params = {};
  if (filters.ip.trim()) params.ip = filters.ip.trim();
  if (filters.method) params.method = filters.method;
  if (filters.status.trim()) params.status = filters.status.trim();
  if (filters.path.trim()) params.path = filters.path.trim();
  const from = toIso(filters.from);
  const to = toIso(filters.to);
  if (from) params.from = from;
  if (to) params.to = to;
  if (sinceId > 0) params.since_id = sinceId;
  return params;
}

function HeaderList({ headers, emptyLabel }) {
  if (!headers || !headers.length) {
    return <p className="traffic-muted">{emptyLabel}</p>;
  }
  return <div className="traffic-headers-table" role="table" aria-label="Captured headers">
    <div className="traffic-header-row traffic-header-head" role="row">
      <span role="columnheader">Name</span>
      <span role="columnheader">Value</span>
    </div>
    {headers.map((header, index) => <div className="traffic-header-row" role="row" key={`${header.name}-${index}`}>
      <span className="mono" role="cell">{header.name}</span>
      <span className="mono traffic-header-value" role="cell">{header.value}</span>
    </div>)}
  </div>;
}

function RequestDetails({ log }) {
  const parameters = parseQuery(log.query_string);
  return <div className="traffic-detail-body">
    <dl className="traffic-detail-grid">
      <div><dt>Source</dt><dd className="mono">{log.client_ip || "—"}</dd></div>
      <div><dt>Destination</dt><dd className="mono">{log.host || "—"}</dd></div>
      <div><dt>Method</dt><dd className="mono">{log.method || "—"}</dd></div>
      <div><dt>Request ID</dt><dd className="mono">{log.request_id}</dd></div>
      <div><dt>Timestamp</dt><dd className="mono">{log.timestamp_utc}</dd></div>
      <div><dt>Size</dt><dd>{formatBytes(log.request_size)}</dd></div>
    </dl>
    <h3>Request headers</h3>
    <HeaderList headers={log.request_headers} emptyLabel="No request headers captured." />
    <h3>Parameters</h3>
    {parameters.length ? <div className="traffic-params">
      {parameters.map((parameter, index) => <div key={`${parameter.key}-${index}`}>
        <span className="mono">{parameter.key}</span>
        <span className="mono traffic-param-value">{parameter.value || "—"}</span>
      </div>)}
    </div> : <p className="traffic-muted">No query parameters.</p>}
    <h3>Request body</h3>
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
      <div><dt>Response size</dt><dd>{formatBytes(log.response_size)}</dd></div>
      <div><dt>Content type</dt><dd className="mono">{contentType || "—"}</dd></div>
      <div><dt>Source</dt><dd className="mono">{log.host || "SectorNova Learning Academy"}</dd></div>
      <div><dt>Destination</dt><dd className="mono">{log.client_ip || "—"}</dd></div>
    </dl>
    <h3>Response headers</h3>
    <HeaderList headers={log.response_headers} emptyLabel="No response headers captured." />
    <h3>Response body</h3>
    <pre className="traffic-code">{log.response_body || placeholder}</pre>
    {Boolean(log.response_body_truncated) && <p className="traffic-note">Response body saved up to the 4096 byte limit.</p>}
  </div>;
}

export default function Traffic() {
  const [logs, setLogs] = useState([]);
  const [filters, setFilters] = useState(EMPTY_FILTERS);
  const [timeRange, setTimeRange] = useState("all");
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
  const filterKey = useMemo(() => JSON.stringify(filters), [filters]);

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
        const { data } = await client.get("/api/admin/traffic/logs", {
          params: buildParams(filters, sinceId),
        });
        if (cancelled) return;
        const incoming = Array.isArray(data.logs) ? data.logs : [];
        if (incoming.length) {
          const table = scrollRef.current;
          if (!isInitial && table) {
            pendingScrollRef.current = {
              top: table.scrollTop,
              left: table.scrollLeft,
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
            return ordered.length > 800 ? ordered.slice(-800) : ordered;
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

    const delay = filtersChanged ? 250 : 0;
    startTimer = window.setTimeout(() => {
      refresh();
      intervalId = window.setInterval(refresh, 1500);
    }, delay);

    return () => {
      cancelled = true;
      window.clearTimeout(startTimer);
      if (intervalId) window.clearInterval(intervalId);
    };
  }, [filterKey, filters, paused]);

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
      table.scrollLeft = pendingScrollRef.current.left;
      table.scrollTop = pendingScrollRef.current.top;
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
      const destination = log.host || "SectorNova Learning Academy";
      const displayPath = `${log.path}${log.query_string ? `?${log.query_string}` : ""}`;
      const requestMillis = Date.parse(log.timestamp_utc);
      const responseTime = Number.isFinite(requestMillis)
        ? new Date(requestMillis + Number(log.response_time_ms || 0)).toISOString()
        : log.timestamp_utc;
      list.push({
        key: `${log.request_id}-request`,
        kind: "request",
        log,
        number: log.id * 2 - 1,
        time: log.timestamp_utc,
        source: log.client_ip,
        destination,
        method: log.method,
        path: displayPath,
        status: null,
        size: log.request_size,
        duration: null,
      });
      list.push({
        key: `${log.request_id}-response`,
        kind: "response",
        log,
        number: log.id * 2,
        time: responseTime,
        source: destination,
        destination: log.client_ip,
        method: log.method,
        path: displayPath,
        status: log.status_code,
        size: log.response_size,
        duration: log.response_time_ms,
      });
    });
    return list;
  }, [logs]);

  function updateFilter(key, value) {
    setFilters((current) => ({ ...current, [key]: value }));
  }

  function updateTimeFilter(key, value) {
    setTimeRange("custom");
    updateFilter(key, value);
  }

  function changeRange(value) {
    setTimeRange(value);
    const minutes = RANGE_MINUTES[value];
    if (minutes) {
      const now = new Date();
      const from = new Date(now.getTime() - minutes * 60_000);
      setFilters((current) => ({ ...current, from: toLocalInput(from), to: "" }));
    } else if (value === "all") {
      setFilters((current) => ({ ...current, from: "", to: "" }));
    }
  }

  function clearFilters() {
    setFilters({ ...EMPTY_FILTERS });
    setTimeRange("all");
  }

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
        <h1>Traffic viewer</h1>
        <p>Live HTTP exchanges between academy visitors and SectorNova Learning Academy. Secrets are masked and bodies are limited to 4096 bytes.</p>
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
          <div className="eyebrow">HTTP EXCHANGES</div>
          <h2>Academy traffic</h2>
        </div>
        <div className="traffic-summary">
          <span>{logs.length} {logs.length === 1 ? "exchange" : "exchanges"}</span>
          {newCount > 0 && <button className="secondary-button" onClick={jumpToLatest}>{newCount} new · Jump to latest</button>}
          <button className="secondary-button" onClick={clearFilters}>Clear filters</button>
        </div>
      </div>
      <div className="traffic-filters">
        <label>
          <span>IP address</span>
          <input
            aria-label="Filter by IP address"
            placeholder="e.g. 192.168.1.50"
            value={filters.ip}
            onChange={(event) => updateFilter("ip", event.target.value)}
          />
        </label>
        <label>
          <span>Method</span>
          <select
            aria-label="Filter by method"
            value={filters.method}
            onChange={(event) => updateFilter("method", event.target.value)}
          >
            {METHODS.map((method) => <option key={method || "all"} value={method}>{method || "All methods"}</option>)}
          </select>
        </label>
        <label>
          <span>Status</span>
          <input
            aria-label="Filter by status"
            placeholder="e.g. 404 or 4xx"
            value={filters.status}
            onChange={(event) => updateFilter("status", event.target.value)}
          />
        </label>
        <label>
          <span>Path</span>
          <input
            aria-label="Filter by path"
            placeholder="/api/site/courses"
            value={filters.path}
            onChange={(event) => updateFilter("path", event.target.value)}
          />
        </label>
        <label>
          <span>Time range</span>
          <select
            aria-label="Time range preset"
            value={timeRange}
            onChange={(event) => changeRange(event.target.value)}
          >
            {RANGE_OPTIONS.map((option) => <option key={option.value} value={option.value}>{option.label}</option>)}
          </select>
        </label>
        <label>
          <span>From</span>
          <input
            aria-label="Filter from time"
            type="datetime-local"
            value={filters.from}
            onChange={(event) => updateTimeFilter("from", event.target.value)}
          />
        </label>
        <label>
          <span>To</span>
          <input
            aria-label="Filter to time"
            type="datetime-local"
            value={filters.to}
            onChange={(event) => updateTimeFilter("to", event.target.value)}
          />
        </label>
      </div>
      <div className="traffic-table-wrap" ref={scrollRef}>
        <table className="traffic-table">
          <thead>
            <tr>
              <th>NO</th>
              <th>TIME</th>
              <th>SOURCE</th>
              <th>DESTINATION</th>
              <th>DIRECTION</th>
              <th>METHOD</th>
              <th>PATH</th>
              <th>STATUS</th>
              <th>SIZE</th>
              <th>DURATION</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => <tr
              key={row.key}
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
              <td className="traffic-no">{row.number}</td>
              <td className="traffic-time" title={formatFullTime(row.time)}>{formatTime(row.time)}</td>
              <td className="mono traffic-ip" title={row.source}>{row.source}</td>
              <td className="mono traffic-ip" title={row.destination}>{row.destination}</td>
              <td><span className={`traffic-direction traffic-direction-${row.kind}`}>{row.kind === "request" ? "Incoming" : "Outgoing"}</span></td>
              <td><span className="traffic-method">{row.method}</span></td>
              <td className="mono traffic-path" title={row.path}>{row.path}</td>
              <td>{row.status != null
                ? <span className={`traffic-status traffic-status-${statusClass(row.status)}`}>{row.status}</span>
                : <span className="traffic-muted">—</span>}</td>
              <td className="traffic-size" title={`${row.size} bytes`}>{formatBytes(row.size)}</td>
              <td className="traffic-duration">{row.kind === "response" ? formatDuration(row.duration) : <span className="traffic-muted">—</span>}</td>
            </tr>)}
          </tbody>
        </table>
        {!rows.length && <div className="traffic-empty">{loading ? "Loading captured traffic…" : "No academy HTTP traffic matches these filters."}</div>}
      </div>
      <p className="traffic-footnote">Rows update every 1.5 seconds while live. Click a request or response row to inspect headers, parameters, and saved bodies.</p>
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
            <span className="mono">{selected.log.client_ip}</span>
            <span>→</span>
            <span className="mono">{selected.log.host || "SectorNova Learning Academy"}</span>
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
