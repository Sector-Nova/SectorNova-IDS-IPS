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


def _visitor_rows() -> list[dict]:
    with connection() as conn:
        rows = conn.execute(
            """
            SELECT client_ip,
                   MIN(timestamp) AS first_seen,
                   MAX(timestamp) AS last_seen,
                   SUM(CASE WHEN layer = 'HTTP' AND method != '' THEN 1 ELSE 0 END) AS total_requests,
                   SUM(CASE WHEN layer IN ('PACKET', 'FIREWALL-DROP') THEN 1 ELSE 0 END) AS packets,
                   SUM(CASE WHEN layer = 'TCP' THEN 1 ELSE 0 END) AS tcp_connections,
                   GROUP_CONCAT(DISTINCT NULLIF(dest_port, 0)) AS ports_touched,
                   GROUP_CONCAT(DISTINCT NULLIF(user_agent, '')) AS user_agents,
                   GROUP_CONCAT(DISTINCT NULLIF(interface_name, '')) AS interfaces_seen_on,
                   GROUP_CONCAT(DISTINCT layer) AS layers_seen,
                   (SELECT network_type FROM visitor_events recent
                    WHERE recent.client_ip = visitor_events.client_ip
                    ORDER BY timestamp DESC, id DESC LIMIT 1) AS network_type,
                   (SELECT ip_version FROM visitor_events recent
                    WHERE recent.client_ip = visitor_events.client_ip
                    ORDER BY timestamp DESC, id DESC LIMIT 1) AS ip_version,
                   MAX(blocked) AS blocked,
                   MAX(behind_nat) AS behind_nat,
                   (SELECT peer_ip FROM visitor_events recent
                    WHERE recent.client_ip = visitor_events.client_ip
                    ORDER BY timestamp DESC, id DESC LIMIT 1) AS last_peer_ip,
                   (SELECT dest_port FROM visitor_events recent
                    WHERE recent.client_ip = visitor_events.client_ip
                    ORDER BY timestamp DESC, id DESC LIMIT 1) AS last_dest_port,
                   (SELECT dest_ip FROM visitor_events recent
                    WHERE recent.client_ip = visitor_events.client_ip
                    ORDER BY timestamp DESC, id DESC LIMIT 1) AS last_dest_ip,
                   (SELECT layer FROM visitor_events recent
                    WHERE recent.client_ip = visitor_events.client_ip
                    ORDER BY timestamp DESC, id DESC LIMIT 1) AS last_layer
                   ,(SELECT via_tunnel FROM visitor_events recent
                    WHERE recent.client_ip = visitor_events.client_ip
                    ORDER BY timestamp DESC, id DESC LIMIT 1) AS via_tunnel
                   ,(SELECT tunnel_hostname FROM visitor_events recent
                    WHERE recent.client_ip = visitor_events.client_ip
                    ORDER BY timestamp DESC, id DESC LIMIT 1) AS tunnel_hostname
                   ,(SELECT country FROM visitor_events recent
                    WHERE recent.client_ip = visitor_events.client_ip
                    ORDER BY timestamp DESC, id DESC LIMIT 1) AS country
                   ,(SELECT source FROM visitor_events recent
                    WHERE recent.client_ip = visitor_events.client_ip
                    ORDER BY timestamp DESC, id DESC LIMIT 1) AS source
            FROM visitor_events
            WHERE source != 'tunnel-internal'
            GROUP BY client_ip ORDER BY last_seen DESC
            """
        ).fetchall()
        login_rows = conn.execute(
            "SELECT client_ip, COUNT(*) AS failures FROM login_attempts "
            "WHERE success = 0 GROUP BY client_ip"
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
    result = []
    for row in rows:
        item = dict(row)
        ip = item["client_ip"]
        if should_ignore_visitor_ip(ip):
            continue
        item["failed_logins"] = failures_by_ip.get(ip, 0)
        item["ports_touched"] = [
            int(value) for value in (item["ports_touched"] or "").split(",") if value
        ]
        item["user_agents"] = [
            value for value in (item["user_agents"] or "").split(",") if value
        ]
        item["interfaces_seen_on"] = [
            value for value in (item["interfaces_seen_on"] or "").split(",") if value
        ]
        item["layers_seen"] = [
            value for value in (item["layers_seen"] or "").split(",") if value
        ]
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
        item["ip_version"] = item["ip_version"] or (
            6 if ":" in ip else 4 if "." in ip else None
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
        columns = {
            row["name"] for row in conn.execute("PRAGMA table_info(visitor_events)")
        }
        extras = []
        if "src_port" not in columns:
            extras.append("NULL AS src_port")
        if "protocol" not in columns:
            extras.append("'' AS protocol")
        select_extra = f", {', '.join(extras)}" if extras else ""
        events = conn.execute(
            f"SELECT *{select_extra} FROM visitor_events "
            "WHERE client_ip = ? ORDER BY timestamp DESC LIMIT 1000",
            (ip,),
        ).fetchall()
        alerts = conn.execute(
            "SELECT * FROM alerts WHERE client_ip = ? ORDER BY timestamp DESC LIMIT 100",
            (ip,),
        ).fetchall()
    visitor["timeline"] = [dict(row) for row in events]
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
        if not should_ignore_visitor_ip(row["client_ip"])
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
    with connection() as conn:
        networks = conn.execute(
            "SELECT network_type, COUNT(DISTINCT client_ip) AS visitors "
            "FROM visitor_events GROUP BY network_type ORDER BY visitors DESC"
        ).fetchall()
        interfaces = conn.execute(
            "SELECT interface_name, COUNT(*) AS requests FROM visitor_events "
            "WHERE layer = 'HTTP' GROUP BY interface_name ORDER BY requests DESC"
        ).fetchall()
    return {
        "visitors_by_network": [dict(row) for row in networks],
        "requests_by_interface": [dict(row) for row in interfaces],
    }


@router.get("/alerts")
def access_alerts(limit: int = Query(default=100, ge=1, le=500)) -> list[dict]:
    with connection() as conn:
        rows = conn.execute(
            "SELECT * FROM alerts WHERE source = 'web-rule' "
            "ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in rows]
