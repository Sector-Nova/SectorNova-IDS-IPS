"""Low-impact request and login rules for the web access monitor."""
import time

from backend.app.core.config import settings
from backend.app.db.database import (
    connection,
    create_rule_alert,
    record_access_log,
    record_login_event,
    record_visitor_event,
)
from backend.app.services.network_inventory import should_ignore_visitor_ip

SCANNER_MARKERS = ("nmap", "nikto", "sqlmap", "hydra", "gobuster")
SUSPICIOUS_MARKERS = (
    "../",
    "%2e%2e",
    "<script",
    "union select",
    " or 1=1",
)


def _raise_once(ip: str, message: str, severity: str, details: dict) -> None:
    cutoff = time.time() - settings.access_window_seconds
    with connection() as conn:
        recent = conn.execute(
            "SELECT 1 FROM alerts WHERE source = 'web-rule' AND client_ip = ? "
            "AND message = ? AND timestamp >= ? LIMIT 1",
            (ip, message, cutoff),
        ).fetchone()
    if not recent:
        create_rule_alert(ip, message, severity, details)


def analyze_access_event(event: dict) -> None:
    if (
        event.get("source") != "tunnel-internal"
        and should_ignore_visitor_ip(event["client_ip"])
    ):
        return
    record_access_log(event)
    ip = event["client_ip"]
    now = event["timestamp"]
    ua = event["user_agent"].lower()
    request_text = f'{event["path"]}?{event["query_string"]}'.lower()
    window_start = now - settings.access_window_seconds

    if any(marker in ua for marker in SCANNER_MARKERS):
        _raise_once(
            ip, "Request used a known scanning-tool user-agent.", "medium",
            {"rule": "scanner-user-agent", "user_agent": event["user_agent"]},
        )
    if any(marker in request_text for marker in SUSPICIOUS_MARKERS):
        _raise_once(
            ip, "Request contains a suspicious URL pattern.", "high",
            {"rule": "suspicious-url", "path": event["path"]},
        )
    public_admin_login = event["path"] in {
        "/admin/login",
        "/api/admin/auth/login",
        "/api/admin/auth/config",
    }
    if (
        event["path"].startswith(("/admin", "/api/admin"))
        and not event.get("is_admin")
        and not public_admin_login
    ):
        _raise_once(
            ip, "Unauthenticated request attempted to access the admin portal.",
            "medium", {"rule": "unauthorized-admin-access", "path": event["path"]},
        )

    with connection() as conn:
        response_count = conn.execute(
            "SELECT COUNT(*) FROM access_logs WHERE client_ip = ? "
            "AND status_code IN (403, 404) AND timestamp >= ?",
            (ip, window_start),
        ).fetchone()[0]
        request_count = conn.execute(
            "SELECT COUNT(*) FROM access_logs WHERE client_ip = ? AND timestamp >= ?",
            (ip, window_start),
        ).fetchone()[0]

    if response_count >= settings.scan_response_threshold:
        _raise_once(
            ip, "Repeated 403/404 responses indicate possible path scanning.",
            "medium", {"rule": "response-scan-burst", "count": response_count},
        )
    if request_count >= settings.request_rate_threshold:
        _raise_once(
            ip, "Request rate exceeded the configured monitoring threshold.",
            "high", {"rule": "request-rate", "count": request_count},
        )


def analyze_visitor_event(event: dict) -> bool:
    """Persist non-HTTP events and apply the shared web-rule alert feed."""
    if should_ignore_visitor_ip(event["client_ip"]):
        return False
    inserted = record_visitor_event(event)
    if not inserted:
        return False
    ip = event["client_ip"]
    layer = event["layer"]
    if event.get("blocked") or layer == "FIREWALL-DROP":
        _raise_once(
            ip, f"Firewall dropped inbound traffic at {event.get('dest_port') or 'host'}",
            "high", {"rule": "firewall-drop", "layer": layer},
        )
    if layer == "PACKET":
        with connection() as conn:
            ports = conn.execute(
                "SELECT COUNT(DISTINCT dest_port) FROM visitor_events "
                "WHERE client_ip = ? AND layer = 'PACKET' AND timestamp >= ?",
                (ip, time.time() - settings.access_window_seconds),
            ).fetchone()[0]
        if ports >= settings.scan_response_threshold:
            _raise_once(
                ip, "Inbound packet activity touched many destination ports.",
                "high", {"rule": "packet-port-scan", "ports": ports},
            )
    return True


def record_login_attempt(
    username: str,
    client_ip: str,
    user_agent: str,
    success: bool,
    portal: str,
    peer_ip: str = "",
    interface_name: str = "",
    network_type: str = "unknown",
    ip_version: int | None = None,
    via_tunnel: str = "direct",
    tunnel_hostname: str = "",
    country: str | None = None,
    source: str = "visitor",
    device_id: str = "",
) -> None:
    if source != "tunnel-internal" and should_ignore_visitor_ip(client_ip):
        return
    record_login_event(
        username, client_ip, user_agent, success, portal, peer_ip,
        interface_name, network_type, ip_version, via_tunnel=via_tunnel,
        tunnel_hostname=tunnel_hostname, country=country, source=source,
        device_id=device_id,
    )
    if success:
        return
    cutoff = time.time() - settings.access_window_seconds
    with connection() as conn:
        failures = conn.execute(
            "SELECT COUNT(*) FROM login_attempts WHERE client_ip = ? "
            "AND success = 0 AND timestamp >= ?",
            (client_ip, cutoff),
        ).fetchone()[0]
    if failures >= settings.failed_login_threshold:
        _raise_once(
            client_ip,
            f"{failures} failed login attempts in the configured time window.",
            "high",
            {"rule": "failed-login-burst", "count": failures, "portal": portal},
        )
