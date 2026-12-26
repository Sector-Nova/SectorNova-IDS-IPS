"""Poll local TCP connection tables for connections without HTTP requests."""
import logging
import ipaddress
import threading
import time

import psutil

from backend.app.core.config import settings
from backend.app.core.network import normalize_ip
from backend.app.db.database import is_ip_blocked
from backend.app.services.access_analyzer import analyze_visitor_event
from backend.app.services.network_inventory import describe_connection
from backend.app.utils.client_ip import resolve_client_identity
from backend.app.utils.geoip import country_for_ip

logger = logging.getLogger(__name__)
_stop = threading.Event()
_thread: threading.Thread | None = None
_seen: dict[tuple[str, str, int], float] = {}
_seen_lock = threading.Lock()
_docker_peer_count = 0
_peer_total = 0
_docker_warning_logged = False
_connection_warning_logged = False


def _event_for_connection(connection: object, port: int, now: float) -> dict | None:
    local = getattr(connection, "laddr", None)
    remote = getattr(connection, "raddr", None)
    if not local or not remote or not getattr(remote, "ip", None):
        return None
    if getattr(local, "port", None) != port:
        return None
    peer_ip = normalize_ip(remote.ip)
    dest_ip = normalize_ip(local.ip)
    metadata = describe_connection(peer_ip, dest_ip)
    identity = resolve_client_identity(
        peer_ip, {}, settings.trusted_proxies, settings.tunnel_mode
    )
    if identity.via_tunnel == "tailscale":
        metadata["network_type"] = "vpn"
    key = (peer_ip, dest_ip, int(remote.port))
    with _seen_lock:
        last_seen = _seen.get(key, 0)
        if now - last_seen < 5:
            return None
        _seen[key] = now
        for old_key, timestamp in list(_seen.items()):
            if now - timestamp > 60:
                del _seen[old_key]
    return {
        "timestamp": now,
        "peer_ip": peer_ip,
        "client_ip": peer_ip,
        "dest_ip": dest_ip,
        "dest_port": int(local.port),
        "interface_name": metadata["interface_name"],
        "network_type": metadata["network_type"],
        "ip_version": metadata["ip_version"],
        "via_tunnel": identity.via_tunnel,
        "country": country_for_ip(peer_ip),
        "layer": "TCP",
        "blocked": is_ip_blocked(peer_ip),
        "behind_nat": _is_gateway(peer_ip),
        "details": f"remote_port={remote.port};state={getattr(connection, 'status', 'unknown')}",
    }


def poll_connections(port: int | None = None, connections: list | None = None) -> list[dict]:
    global _docker_peer_count, _peer_total, _docker_warning_logged, _connection_warning_logged
    port = port or settings.port
    try:
        rows = connections if connections is not None else psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, OSError) as exc:
        if not _connection_warning_logged:
            logger.warning(
                "Cannot inspect TCP connections; run with OS-approved network inspection privileges: %s",
                exc,
            )
            _connection_warning_logged = True
        return []
    events = []
    now = time.time()
    for connection in rows:
        try:
            event = _event_for_connection(connection, port, now)
        except (AttributeError, TypeError, ValueError):
            continue
        if event and analyze_visitor_event(event):
            events.append(event)
            _peer_total += 1
            try:
                address = ipaddress.ip_address(event["client_ip"])
                if address.version == 4 and address in ipaddress.ip_network("172.16.0.0/12"):
                    _docker_peer_count += 1
            except ValueError:
                pass
            if (
                not _docker_warning_logged
                and _peer_total >= 10
                and _docker_peer_count / _peer_total >= 0.7
            ):
                logger.warning(
                    "Most observed peers are Docker bridge addresses; their original source IP may be hidden. "
                    "On Linux use Docker host networking or configure a trusted reverse proxy."
                )
                _docker_warning_logged = True
    return events


def _is_gateway(address: str) -> bool:
    from backend.app.services.network_inventory import is_gateway_address

    return is_gateway_address(address)


def start_connection_monitor() -> None:
    global _thread
    if _thread and _thread.is_alive():
        return
    _stop.clear()

    def monitor() -> None:
        while not _stop.is_set():
            poll_connections()
            _stop.wait(settings.connection_poll_interval_seconds)

    _thread = threading.Thread(target=monitor, name="tcp-connection-monitor", daemon=True)
    _thread.start()
    logger.info("TCP connection monitor started for port %s", settings.port)


def stop_connection_monitor() -> None:
    _stop.set()
    if _thread and _thread.is_alive():
        _thread.join(timeout=2)
