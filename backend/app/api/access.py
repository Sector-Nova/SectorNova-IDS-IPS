"""Administrator endpoints for request, connection, and packet visitor records."""
import json
import ipaddress
import os
import socket
import time
from urllib.parse import unquote

import psutil
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from backend.app.api.auth import admin_user
from backend.app.core.config import settings
from backend.app.db.database import add_whitelist_ip, connection, remove_whitelist_ip
from backend.app.services.network_inventory import (
    get_interfaces,
    is_gateway_address,
    should_ignore_visitor_ip,
    startup_interface_urls,
)
from backend.app.services.reverse_dns import resolve_cached
from backend.app.services.neighbor_cache import resolve_mac_cached
from backend.app.services.tunnel_manager import current_tunnel_hostname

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
    "AND path NOT IN ("
    "'/api/health', '/api/whoami-debug', '/openapi.json', '/docs', '/redoc', "
    "'/api/public-access/status', '/favicon.svg'"
    ") "
    "AND path NOT LIKE '/docs/%' "
    "AND path NOT LIKE '/assets/%'"
)

_TUNNEL_IS_CLAUSE = "(via_tunnel IN ('cloudflare', 'ngrok'))"
_TUNNEL_NOT_CLAUSE = "(via_tunnel IS NULL OR via_tunnel NOT IN ('cloudflare', 'ngrok'))"
_TUNNEL_HOST_EXPR = "LOWER(RTRIM(TRIM(COALESCE(tunnel_hostname, '')), '.'))"


def _normalize_tunnel_scope(tunnel_scope: str | None, history: bool = False) -> str:
    value = (tunnel_scope or "current").strip().lower()
    if history or value in {"history", "old"}:
        return "history"
    if value == "all":
        return "all"
    return "current"


def _tunnel_scope_clause(scope: str) -> tuple[str, tuple]:
    scope = (scope or "current").strip().lower()
    if scope == "all":
        return "1 = 1", ()
    current = current_tunnel_hostname().strip().lower().rstrip(".")
    if scope == "history":
        if current:
            return f"({_TUNNEL_IS_CLAUSE} AND {_TUNNEL_HOST_EXPR} != ?)", (current,)
        return _TUNNEL_IS_CLAUSE, ()
    if current:
        return (
            f"({_TUNNEL_NOT_CLAUSE} OR {_TUNNEL_HOST_EXPR} = ?)",
            (current,),
        )
    return _TUNNEL_NOT_CLAUSE, ()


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
    if "device_id" not in columns:
        extras.append("'' AS device_id")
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
        "device_id": event.get("device_id") or "",
    }


def _is_address_whitelisted(
    address: str, whitelist_entries: list[str], host_addresses: set[str]
) -> bool:
    from backend.app.core.network import normalize_ip

    normalized = normalize_ip(address)
    if is_gateway_address(normalized):
        return True
    candidates = (
        set(settings.whitelist_ips)
        | set(settings.admin_ips)
        | set(settings.known_nat_gateways)
        | set(whitelist_entries)
        | set(host_addresses)
    )
    try:
        target = ipaddress.ip_address(normalized)
    except ValueError:
        return False
    for candidate in candidates:
        try:
            if target in ipaddress.ip_network(str(candidate), strict=False):
                return True
        except ValueError:
            continue
    return False


def _visitor_rows(tunnel_scope: str = "current") -> list[dict]:
    scope = _normalize_tunnel_scope(tunnel_scope)
    scope_clause, scope_params = _tunnel_scope_clause(scope)
    current_host = current_tunnel_hostname().strip().lower().rstrip(".")
    with connection() as conn:
        select_extra = _event_select_extras(conn)
        events = conn.execute(
            f"SELECT *{select_extra} FROM visitor_events "
            f"WHERE {ACADEMY_HTTP_FILTER} AND {scope_clause} "
            "ORDER BY timestamp DESC, id DESC",
            scope_params,
        ).fetchall()
        grouped: dict[str, list[dict]] = {}
        ignored_ips: dict[str, bool] = {}
        for row in events:
            event = dict(row)
            address = event["client_ip"]
            if address not in ignored_ips:
                ignored_ips[address] = should_ignore_visitor_ip(address)
            if ignored_ips[address]:
                continue
            device_id = (event.get("device_id") or "").strip()
            key = f"device:{device_id}" if device_id else f"ip:{address}"
            grouped.setdefault(key, []).append(event)
        academy_ips = _unique_values(
            event["client_ip"]
            for group_events in grouped.values()
            for event in group_events
        )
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
        from backend.app.core.network import normalize_ip

        blocked_ips = {
            normalize_ip(row["ip"])
            for row in conn.execute(
                "SELECT ip FROM blocked_ips "
                "WHERE expires_at IS NULL OR expires_at > ?",
                (time.time(),),
            ).fetchall()
        }
        whitelist_entries = [
            row["ip"] for row in conn.execute("SELECT ip FROM whitelist_ips").fetchall()
        ]
        managed_whitelist_ips = {
            normalize_ip(str(entry))
            for entry in whitelist_entries
            if "/" not in str(entry)
        }
        suspicious_ips = {
            row["client_ip"]
            for row in conn.execute(
                "SELECT DISTINCT client_ip FROM alerts WHERE client_ip IS NOT NULL"
            ).fetchall()
        }
    from backend.app.services import network_inventory

    host_addresses = {
        address
        for interface in network_inventory.get_interfaces()
        for address in interface["ipv4"] + interface["ipv6"]
    }
    failures_by_ip = {row["client_ip"]: row["failures"] for row in login_rows}
    result = []
    for group_events in grouped.values():
        latest = group_events[0]
        addresses = _unique_values(event["client_ip"] for event in group_events)
        ipv4_addresses = [address for address in addresses if ":" not in address]
        ipv6_addresses = [address for address in addresses if ":" in address]
        main_ip = ipv4_addresses[0] if ipv4_addresses else ipv6_addresses[0]
        device_id = (latest.get("device_id") or "").strip()
        via_tunnel = latest.get("via_tunnel") or "direct"
        whitelisted = any(
            _is_address_whitelisted(address, whitelist_entries, host_addresses)
            for address in addresses
        )
        normalized_addresses = {
            address: normalize_ip(address) for address in addresses
        }
        blocked_addresses = [] if whitelisted else [
            address
            for address in addresses
            if normalized_addresses[address] in blocked_ips
        ]
        managed_whitelist_addresses = [
            address
            for address in addresses
            if normalized_addresses[address] in managed_whitelist_ips
        ]
        tunnel_hostname = (
            (latest.get("tunnel_hostname") or "").strip().lower().rstrip(".")
        )
        tunnel_current = (
            via_tunnel not in {"cloudflare", "ngrok"}
            or bool(current_host and tunnel_hostname == current_host)
        )
        ports = sorted({
            int(value)
            for address in addresses
            for value in (
                (connection_stats.get(address) or {}).get("ports_touched") or ""
            ).split(",")
            if value
        })
        packets = sum(
            int((connection_stats.get(address) or {}).get("packets") or 0)
            for address in addresses
        )
        tcp_connections = sum(
            int((connection_stats.get(address) or {}).get("tcp_connections") or 0)
            for address in addresses
        )
        failed_logins = sum(
            int(failures_by_ip.get(address, 0)) for address in addresses
        )
        blocked = bool(blocked_addresses)
        suspicious = any(address in suspicious_ips for address in addresses)
        item = {
            "client_ip": main_ip,
            "device_id": device_id,
            "visitor_key": device_id or main_ip,
            "ip_addresses": [main_ip] + [
                address for address in addresses if address != main_ip
            ],
            "ipv4_addresses": ipv4_addresses,
            "ipv6_addresses": ipv6_addresses,
            "first_seen": min(event["timestamp"] for event in group_events),
            "last_seen": max(event["timestamp"] for event in group_events),
            "total_requests": len(group_events),
            "packets": packets,
            "tcp_connections": tcp_connections,
            "ports_touched": ports,
            "user_agents": _unique_values(
                event.get("user_agent") for event in group_events
            ),
            "interfaces_seen_on": _unique_values(
                event.get("interface_name") for event in group_events
            ),
            "layers_seen": ["HTTP"],
            "network_type": latest.get("network_type") or "unknown",
            "ip_version": 4 if ipv4_addresses else (
                6 if ipv6_addresses else latest.get("ip_version")
            ),
            "blocked": int(blocked),
            "blocked_addresses": blocked_addresses,
            "whitelisted": int(whitelisted),
            "managed_whitelist_addresses": managed_whitelist_addresses,
            "behind_nat": int(any(
                bool(event.get("behind_nat")) for event in group_events
            )),
            "last_peer_ip": latest.get("peer_ip") or "",
            "last_dest_port": latest.get("dest_port"),
            "last_dest_ip": latest.get("dest_ip") or "",
            "last_layer": latest.get("layer") or "HTTP",
            "via_tunnel": via_tunnel,
            "tunnel_hostname": tunnel_hostname,
            "tunnel_current": tunnel_current,
            "country": latest.get("country"),
            "source": latest.get("source") or "visitor",
            "failed_logins": failed_logins,
            "activities": [_activity_from_event(event) for event in group_events],
        }
        item["status"] = (
            "allowed" if whitelisted
            else "blocked" if blocked
            else "suspicious" if suspicious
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
        item["reverse_dns"] = resolve_cached(main_ip)
        item["source_mac"] = resolve_mac_cached(main_ip)
        result.append(item)
    result.sort(key=lambda item: item["last_seen"], reverse=True)
    return result


@router.get("/live")
def live(limit: int = Query(default=100, ge=1, le=500)) -> list[dict]:
    with connection() as conn:
        rows = conn.execute(
            "SELECT * FROM access_logs ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(row) for row in rows]


@router.get("/tunnel-status")
def tunnel_status() -> dict:
    return {"current_hostname": current_tunnel_hostname()}


@router.get("/visitors")
def visitors(
    network_type: str | None = None,
    via_tunnel: str | None = None,
    interface: str | None = None,
    ip_version: int | None = Query(default=None, ge=4, le=6),
    status: str | None = None,
    since: float | None = None,
    until: float | None = None,
    tunnel_scope: str | None = None,
    history: bool = False,
) -> list[dict]:
    scope = _normalize_tunnel_scope(tunnel_scope, history)
    rows = _visitor_rows(scope)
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


def _find_visitor(identifier: str, tunnel_scope: str = "current") -> dict | None:
    rows = _visitor_rows(tunnel_scope)
    for visitor in rows:
        if identifier and (
            visitor.get("visitor_key") == identifier
            or (
                visitor.get("device_id")
                and visitor["device_id"] == identifier
            )
        ):
            return visitor
    for visitor in rows:
        if (
            visitor["client_ip"] == identifier
            or identifier in visitor.get("ip_addresses", [])
        ):
            return visitor
    return None


def _visitor_timeline_events(conn, visitor: dict, tunnel_scope: str = "current"):
    select_extra = _event_select_extras(conn)
    columns = {
        row["name"] for row in conn.execute("PRAGMA table_info(visitor_events)")
    }
    addresses = visitor.get("ip_addresses") or [visitor["client_ip"]]
    placeholders = ",".join("?" for _ in addresses)
    scope_clause, scope_params = _tunnel_scope_clause(tunnel_scope)
    device_id = visitor.get("device_id") or ""
    if device_id and "device_id" in columns:
        return conn.execute(
            f"SELECT *{select_extra} FROM visitor_events "
            f"WHERE device_id = ? AND client_ip IN ({placeholders}) "
            f"AND {ACADEMY_HTTP_FILTER} AND {scope_clause} "
            "ORDER BY timestamp DESC, id DESC LIMIT 1000",
            (device_id, *addresses, *scope_params),
        ).fetchall()
    device_clause = (
        "AND (device_id IS NULL OR device_id = '') "
        if "device_id" in columns
        else ""
    )
    return conn.execute(
        f"SELECT *{select_extra} FROM visitor_events "
        f"WHERE client_ip IN ({placeholders}) {device_clause}"
        f"AND {ACADEMY_HTTP_FILTER} AND {scope_clause} "
        "ORDER BY timestamp DESC, id DESC LIMIT 1000",
        (*addresses, *scope_params),
    ).fetchall()


@router.get("/visitors/{ip}")
def visitor_detail(
    ip: str,
    tunnel_scope: str | None = None,
    history: bool = False,
) -> dict:
    identifier = unquote(ip)
    scope = _normalize_tunnel_scope(tunnel_scope, history)
    visitor = _find_visitor(identifier, scope)
    if not visitor:
        raise HTTPException(status_code=404, detail="Visitor not found")
    addresses = visitor.get("ip_addresses") or [visitor["client_ip"]]
    placeholders = ",".join("?" for _ in addresses)
    with connection() as conn:
        events = _visitor_timeline_events(conn, visitor, scope)
        alerts = conn.execute(
            "SELECT * FROM alerts WHERE client_ip IN "
            f"({placeholders}) ORDER BY timestamp DESC LIMIT 100",
            tuple(addresses),
        ).fetchall()
    visitor["tunnel_scope"] = scope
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
def network_activity(
    limit: int = Query(default=100, ge=1, le=500),
    tunnel_scope: str | None = None,
    history: bool = False,
) -> list[dict]:
    scope = _normalize_tunnel_scope(tunnel_scope, history)
    scope_clause, scope_params = _tunnel_scope_clause(scope)
    with connection() as conn:
        academy_ips = {
            row["client_ip"]
            for row in conn.execute(
                f"SELECT DISTINCT client_ip FROM visitor_events "
                f"WHERE {ACADEMY_HTTP_FILTER} AND {scope_clause}",
                scope_params,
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
    removed = add_whitelist_ip(normalized, payload.reason)
    return {
        "ip": normalized,
        "whitelisted": True,
        "blocked_removed": int(removed),
        "status": "allowed",
    }


@router.delete("/whitelist/{ip}")
def unwhitelist(ip: str) -> dict:
    import ipaddress

    try:
        from backend.app.core.network import normalize_ip

        normalized = normalize_ip(str(ipaddress.ip_address(unquote(ip))))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="A valid IP address is required") from exc
    if not remove_whitelist_ip(normalized):
        raise HTTPException(status_code=404, detail="IP is not in the whitelist")
    return {"ip": normalized, "whitelisted": False, "removed": True}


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
def stats_by_network(
    tunnel_scope: str | None = None,
    history: bool = False,
) -> dict:
    scope = _normalize_tunnel_scope(tunnel_scope, history)
    scope_clause, scope_params = _tunnel_scope_clause(scope)
    by_network: dict[str, int] = {}
    by_interface: dict[str, int] = {}
    with connection() as conn:
        network_rows = conn.execute(
            f"SELECT DISTINCT client_ip, network_type FROM visitor_events "
            f"WHERE {ACADEMY_HTTP_FILTER} AND {scope_clause}",
            scope_params,
        ).fetchall()
        interface_rows = conn.execute(
            "SELECT client_ip, "
            "CASE WHEN via_tunnel = 'cloudflare' THEN 'Cloudflare Tunnel' "
            "ELSE interface_name END AS interface_name, "
            "COUNT(*) AS requests "
            f"FROM visitor_events WHERE {ACADEMY_HTTP_FILTER} AND {scope_clause} "
            "GROUP BY client_ip, CASE WHEN via_tunnel = 'cloudflare' "
            "THEN 'Cloudflare Tunnel' ELSE interface_name END",
            scope_params,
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
