"""Administrator endpoints for request, connection, and packet visitor records."""
import json
import ipaddress
import os
import socket
from urllib.parse import unquote

import psutil
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from backend.app.api.auth import admin_user
from backend.app.core.config import settings
from backend.app.db.database import add_whitelist_ip, connection
from backend.app.services.network_inventory import (
    get_interfaces,
    should_ignore_visitor_ip,
    startup_interface_urls,
)
from backend.app.services.reverse_dns import resolve_cached
from backend.app.services.neighbor_cache import resolve_mac_cached

router = APIRouter(
    prefix="/api/admin/access",
    tags=["access-monitor"],
    dependencies=[Depends(admin_user)],
)


class WhitelistRequest(BaseModel):
    ip: str = Field(min_length=2, max_length=64)
    reason: str = Field(default="Added from Access Monitor", max_length=250)


ACADEMY_HTTP_FILTER = (
    "layer = 'HTTP' AND portal = 'site' AND source != 'tunnel-internal' "
    "AND method != '' AND path != '' "
    "AND path NOT IN ('/api/health', '/api/whoami-debug', '/openapi.json', '/docs', '/redoc') "
    "AND path NOT LIKE '/docs/%'"
)


def _unique_values(values) -> list:
    result = []
    seen = set()
    for value in values:
        if value is None:
            continue
        if isinstance(value, str):
            value = value.strip()
            if not value:
                continue
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result


def _event_select_extras(conn) -> str:
    columns = {
        row["name"] for row in conn.execute("PRAGMA table_info(visitor_events)")
    }
    extras = []
    if "src_port" not in columns:
        extras.append("NULL AS src_port")
    if "protocol" not in columns:
        extras.append("'' AS protocol")
    return f", {', '.join(extras)}" if extras else ""


def _activity_from_event(event: dict) -> dict:
    return {
        "id": event.get("id"),
        "timestamp": event.get("timestamp"),
        "path": event.get("path") or "",
        "method": event.get("method") or "",
        "status_code": event.get("status_code"),
        "user_agent": event.get("user_agent") or "",
        "via_tunnel": event.get("via_tunnel") or "direct",
        "tunnel_hostname": event.get("tunnel_hostname") or "",
        "country": event.get("country"),
        "peer_ip": event.get("peer_ip") or "",
        "client_ip": event.get("client_ip") or "",
        "dest_ip": event.get("dest_ip") or "",
        "dest_port": event.get("dest_port"),
        "src_port": event.get("src_port"),
        "protocol": event.get("protocol") or "",
        "interface_name": event.get("interface_name") or "",
        "network_type": event.get("network_type") or "unknown",
        "ip_version": event.get("ip_version"),
        "layer": event.get("layer") or "HTTP",
        "details": event.get("details") or "",
        "blocked": int(bool(event.get("blocked"))),
        "username": event.get("username"),
    }


def _visitor_rows() -> list[dict]:
    with connection() as conn:
        select_extra = _event_select_extras(conn)
        events = conn.execute(
            f"SELECT *{select_extra} FROM visitor_events "
            f"WHERE {ACADEMY_HTTP_FILTER} "
            "ORDER BY timestamp DESC, id DESC"
        ).fetchall()
        academy_ips = _unique_values(row["client_ip"] for row in events)
        connection_stats: dict[str, dict] = {}
        if academy_ips:
            placeholders = ",".join("?" for _ in academy_ips)
            for row in conn.execute(
                "SELECT client_ip, "
                "SUM(CASE WHEN layer IN ('PACKET', 'FIREWALL-DROP') THEN 1 ELSE 0 END) AS packets, "
                "SUM(CASE WHEN layer = 'TCP' THEN 1 ELSE 0 END) AS tcp_connections, "
                "GROUP_CONCAT(DISTINCT NULLIF(dest_port, 0)) AS ports_touched "
                "FROM visitor_events WHERE client_ip IN "
                f"({placeholders}) GROUP BY client_ip",
                tuple(academy_ips),
            ):
                connection_stats[row["client_ip"]] = dict(row)
        login_rows = conn.execute(
            "SELECT client_ip, COUNT(*) AS failures FROM login_attempts "
            "WHERE success = 0 AND portal = 'site' GROUP BY client_ip"
        ).fetchall()
        blocked_ips = {
            row["ip"] for row in conn.execute("SELECT ip FROM blocked_ips").fetchall()
        }
        suspicious_ips = {
            row["client_ip"]
            for row in conn.execute(
                "SELECT DISTINCT client_ip FROM alerts WHERE client_ip IS NOT NULL"
            ).fetchall()
        }
    failures_by_ip = {row["client_ip"]: row["failures"] for row in login_rows}
    events_by_ip: dict[str, list[dict]] = {}
    for row in events:
        events_by_ip.setdefault(row["client_ip"], []).append(dict(row))
    result = []
    for ip, ip_events in events_by_ip.items():
        if should_ignore_visitor_ip(ip):
            continue
        latest = ip_events[0]
        extra = connection_stats.get(ip, {})
        ports = sorted({
            int(value)
            for value in (extra.get("ports_touched") or "").split(",")
            if value
        })
        item = {
            "client_ip": ip,
            "first_seen": min(event["timestamp"] for event in ip_events),
            "last_seen": max(event["timestamp"] for event in ip_events),
            "total_requests": len(ip_events),
            "packets": int(extra.get("packets") or 0),
            "tcp_connections": int(extra.get("tcp_connections") or 0),
            "ports_touched": ports,
            "user_agents": _unique_values(
                event.get("user_agent") for event in ip_events
            ),
            "interfaces_seen_on": _unique_values(
                event.get("interface_name") for event in ip_events
            ),
            "layers_seen": ["HTTP"],
            "network_type": latest.get("network_type") or "unknown",
            "ip_version": latest.get("ip_version") or (
                6 if ":" in ip else 4 if "." in ip else None
            ),
            "blocked": int(any(bool(event.get("blocked")) for event in ip_events)),
            "behind_nat": int(any(bool(event.get("behind_nat")) for event in ip_events)),
            "last_peer_ip": latest.get("peer_ip") or "",
            "last_dest_port": latest.get("dest_port"),
            "last_dest_ip": latest.get("dest_ip") or "",
            "last_layer": latest.get("layer") or "HTTP",
            "via_tunnel": latest.get("via_tunnel") or "direct",
            "tunnel_hostname": latest.get("tunnel_hostname") or "",
            "country": latest.get("country"),
            "source": latest.get("source") or "visitor",
            "failed_logins": failures_by_ip.get(ip, 0),
            "activities": [_activity_from_event(event) for event in ip_events],
        }
        item["status"] = (
            "blocked" if item["blocked"] or ip in blocked_ips
            else "suspicious" if ip in suspicious_ips
            else "allowed"
        )
        item["risk_score"] = min(
            100,
            item["failed_logins"] * 8
            + max(0, item["total_requests"] - 20)
            + item["packets"] * 2
            + item["tcp_connections"],
        )
        item["unknown_source_note"] = (
            "Real device IP hidden by NAT. Use Bridged/Host-Only or a routed network."
            if item["behind_nat"]
            else ""
        )
        item["reverse_dns"] = resolve_cached(ip)
        item["source_mac"] = resolve_mac_cached(ip)
        result.append(item)
    return result


@router.get("/live")
def live(limit: int = Query(default=100, ge=1, le=500)) -> list[dict]:
    with connection() as conn:
        rows = conn.execute(
            "SELECT * FROM access_logs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in rows]


@router.get("/visitors")
def visitors(
    network_type: str | None = None,
    via_tunnel: str | None = None,
    interface: str | None = None,
    ip_version: int | None = Query(default=None, ge=4, le=6),
    status: str | None = None,
    since: float | None = None,
    until: float | None = None,
) -> list[dict]:
    rows = _visitor_rows()
    if network_type:
        rows = [row for row in rows if row["network_type"] == network_type]
    if via_tunnel:
        rows = [row for row in rows if row["via_tunnel"] == via_tunnel]
    if interface:
        rows = [row for row in rows if interface in row["interfaces_seen_on"]]
    if ip_version:
        rows = [row for row in rows if row["ip_version"] == ip_version]
    if status:
        rows = [row for row in rows if row["status"] == status]
    if since is not None:
        rows = [row for row in rows if row["last_seen"] >= since]
    if until is not None:
        rows = [row for row in rows if row["last_seen"] <= until]
    return rows


def _visitor_event_port_columns(conn) -> tuple[str, str]:
    columns = {
        row["name"] for row in conn.execute("PRAGMA table_info(visitor_events)")
    }
    source = "src_port" if "src_port" in columns else "NULL AS src_port"
    protocol = "protocol" if "protocol" in columns else "'' AS protocol"
    return source, protocol


@router.get("/visitors/{ip}")
def visitor_detail(ip: str) -> dict:
    ip = unquote(ip)
    visitor = next((row for row in _visitor_rows() if row["client_ip"] == ip), None)
    if not visitor:
        raise HTTPException(status_code=404, detail="Visitor not found")
    with connection() as conn:
        select_extra = _event_select_extras(conn)
        events = conn.execute(
            f"SELECT *{select_extra} FROM visitor_events "
            f"WHERE client_ip = ? AND {ACADEMY_HTTP_FILTER} "
            "ORDER BY timestamp DESC, id DESC LIMIT 1000",
            (ip,),
        ).fetchall()
        alerts = conn.execute(
            "SELECT * FROM alerts WHERE client_ip = ? ORDER BY timestamp DESC LIMIT 100",
            (ip,),
        ).fetchall()
    visitor["timeline"] = [dict(row) for row in events]
    visitor["urls"] = _unique_values(row["path"] for row in visitor["timeline"])
    visitor["methods"] = _unique_values(row["method"] for row in visitor["timeline"])
    visitor["status_codes"] = _unique_values(
        row["status_code"] for row in visitor["timeline"]
    )
    visitor["alerts"] = []
    for row in alerts:
        alert = dict(row)
        alert["details"] = json.loads(alert.pop("details_json"))
        visitor["alerts"].append(alert)
    return visitor


@router.get("/ip/{ip}")
def ip_history(ip: str, limit: int = Query(default=500, ge=1, le=2000)) -> list[dict]:
    ip = unquote(ip)
    with connection() as conn:
        rows = conn.execute(
            "SELECT * FROM visitor_events WHERE client_ip = ? ORDER BY timestamp DESC LIMIT ?",
            (ip, limit),
        ).fetchall()
    return [dict(row) for row in rows]


@router.get("/interfaces")
def access_interfaces() -> list[dict]:
    return get_interfaces(force=True)


@router.get("/debug/whoami")
def admin_whoami(request: Request) -> dict:
    return request.scope.get("state", {}).get("network_identity", {})


@router.get("/diagnostics")
def reachability_diagnostics() -> dict:
    try:
        listeners = [
            item for item in psutil.net_connections(kind="inet")
            if item.status == psutil.CONN_LISTEN and item.laddr
            and item.laddr.port == settings.port
        ]
    except (psutil.AccessDenied, OSError) as exc:
        listeners = []
        listener_error = str(exc)
    else:
        listener_error = ""
    listener_addresses = {item.laddr.ip for item in listeners}
    interfaces = []
    for name, kind, url in startup_interface_urls(settings.port):
        host = url.split("://", 1)[1].split("/", 1)[0]
        if host.startswith("["):
            address = host[1:host.index("]")]
        else:
            address = host.rsplit(":", 1)[0]
        try:
            parsed = socket.getaddrinfo(address, settings.port, type=socket.SOCK_STREAM)[0]
            family = parsed[0]
            normalized = parsed[4][0]
        except OSError:
            family = socket.AF_INET6 if ":" in address else socket.AF_INET
            normalized = address
        wildcard = "::" if family == socket.AF_INET6 else "0.0.0.0"
        try:
            parsed_address = ipaddress.ip_address(normalized.split("%", 1)[0])
            remote_testable = not (
                parsed_address.is_loopback or parsed_address.is_link_local
            )
        except ValueError:
            remote_testable = False
        listening = (
            wildcard in listener_addresses
            or normalized in listener_addresses
        )
        base_url = url.rsplit("/admin", 1)[0]
        interfaces.append({
            "name": name,
            "network_type": kind,
            "url": url,
            "is_up": True,
            "listening_on_8000": listening,
            "remote_testable": remote_testable,
            "ping_command": (
                f'ping -n 2 "{address}"'
                if os.name == "nt"
                else f'ping -c 2 "{address}"'
            ),
            "curl_command": f'curl -v "{base_url}/api/health"',
            "whoami_command": (
                f'curl -v "{base_url}/api/whoami-debug"'
                if settings.debug_whoami
                else "Set DEBUG_WHOAMI=true on the server to enable this diagnostic endpoint."
            ),
        })
    return {
        "port": settings.port,
        "interfaces": interfaces,
        "listener_error": listener_error,
    }


@router.get("/network-activity")
def network_activity(limit: int = Query(default=100, ge=1, le=500)) -> list[dict]:
    with connection() as conn:
        academy_ips = {
            row["client_ip"]
            for row in conn.execute(
                f"SELECT DISTINCT client_ip FROM visitor_events WHERE {ACADEMY_HTTP_FILTER}"
            ).fetchall()
        }
        source_port_column, protocol_column = _visitor_event_port_columns(conn)
        rows = conn.execute(
            "SELECT id, timestamp, peer_ip, client_ip, dest_ip, dest_port, "
            "interface_name, network_type, ip_version, layer, details, "
            f"via_tunnel, tunnel_hostname, country, {source_port_column}, "
            f"{protocol_column} "
            "FROM visitor_events WHERE layer IN ('TCP', 'PACKET', 'FIREWALL-DROP') "
            "ORDER BY timestamp DESC, id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [
        dict(row) for row in rows
        if row["client_ip"] in academy_ips
        and not should_ignore_visitor_ip(row["client_ip"])
    ]


@router.post("/whitelist", status_code=201)
def whitelist(payload: WhitelistRequest) -> dict:
    import ipaddress

    try:
        from backend.app.core.network import normalize_ip

        normalized = normalize_ip(str(ipaddress.ip_address(payload.ip)))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="A valid IP address is required") from exc
    add_whitelist_ip(normalized, payload.reason)
    return {"ip": normalized, "whitelisted": True}


@router.get("/logins")
def logins(limit: int = Query(default=100, ge=1, le=500)) -> list[dict]:
    with connection() as conn:
        rows = conn.execute(
            "SELECT * FROM login_attempts ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in rows]


@router.get("/stats")
def stats() -> dict:
    with connection() as conn:
        requests = conn.execute(
            "SELECT COUNT(*) FROM visitor_events WHERE layer = 'HTTP' AND method != ''"
        ).fetchone()[0]
        failures = conn.execute(
            "SELECT COUNT(*) FROM login_attempts WHERE success = 0"
        ).fetchone()[0]
        alerts = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE source = 'web-rule'"
        ).fetchone()[0]
        packets = conn.execute(
            "SELECT COUNT(*) FROM visitor_events WHERE layer IN ('PACKET','FIREWALL-DROP')"
        ).fetchone()[0]
        tcp = conn.execute(
            "SELECT COUNT(*) FROM visitor_events WHERE layer = 'TCP'"
        ).fetchone()[0]
    return {
        "requests": requests,
        "failed_logins": failures,
        "web_rule_alerts": alerts,
        "packets": packets,
        "tcp_connections": tcp,
    }


@router.get("/stats-by-network")
def stats_by_network() -> dict:
    by_network: dict[str, int] = {}
    by_interface: dict[str, int] = {}
    with connection() as conn:
        network_rows = conn.execute(
            f"SELECT DISTINCT client_ip, network_type FROM visitor_events "
            f"WHERE {ACADEMY_HTTP_FILTER}"
        ).fetchall()
        interface_rows = conn.execute(
            f"SELECT client_ip, interface_name, COUNT(*) AS requests "
            f"FROM visitor_events WHERE {ACADEMY_HTTP_FILTER} "
            "GROUP BY client_ip, interface_name"
        ).fetchall()
    for row in network_rows:
        if should_ignore_visitor_ip(row["client_ip"]):
            continue
        key = row["network_type"]
        by_network[key] = by_network.get(key, 0) + 1
    for row in interface_rows:
        if should_ignore_visitor_ip(row["client_ip"]):
            continue
        key = row["interface_name"]
        by_interface[key] = by_interface.get(key, 0) + int(row["requests"])
    return {
        "visitors_by_network": [
            {"network_type": key, "visitors": count}
            for key, count in sorted(
                by_network.items(), key=lambda item: item[1], reverse=True
            )
        ],
        "requests_by_interface": [
            {"interface_name": key, "requests": count}
            for key, count in sorted(
                by_interface.items(), key=lambda item: item[1], reverse=True
            )
        ],
    }


@router.get("/alerts")
def access_alerts(limit: int = Query(default=100, ge=1, le=500)) -> list[dict]:
    with connection() as conn:
        rows = conn.execute(
            "SELECT * FROM alerts WHERE source = 'web-rule' "
            "ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in rows]
