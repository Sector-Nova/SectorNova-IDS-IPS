"""Live connection notifications and cache cleanup for IP access decisions.

The application keeps the blocklist in SQLite and checks it on every request.
This module adds the push side of the policy: active WebSocket streams are
registered by resolved client IP, notified immediately when a block changes,
and closed so an already-open page cannot keep using the old connection.
"""
from __future__ import annotations

import asyncio
import logging
import threading
from dataclasses import dataclass
from typing import Any

from backend.app.core.network import normalize_ip
from backend.app.services import neighbor_cache, reverse_dns

logger = logging.getLogger(__name__)

ACCESS_BLOCKED_CLOSE_CODE = 4403
ACCESS_BLOCKED_HEADER = "X-Access-Blocked"
BLOCKED_MESSAGE = "Access blocked by SectorNova Security System"


@dataclass
class AccessConnection:
    ip: str
    kind: str
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue

    def deliver(self, payload: dict[str, Any], close_code: int | None = None) -> None:
        try:
            self.loop.call_soon_threadsafe(
                self.queue.put_nowait, (payload, close_code)
            )
        except RuntimeError:
            # The event loop has already stopped; the websocket is gone.
            pass


_lock = threading.Lock()
_connections: list[AccessConnection] = []


def register_connection(
    ip: str,
    kind: str,
    loop: asyncio.AbstractEventLoop,
    queue: asyncio.Queue,
) -> AccessConnection:
    connection = AccessConnection(normalize_ip(ip), kind, loop, queue)
    with _lock:
        _connections.append(connection)
    return connection


def unregister_connection(connection: AccessConnection) -> None:
    with _lock:
        try:
            _connections.remove(connection)
        except ValueError:
            pass


def active_connection_count(ip: str | None = None, kind: str | None = None) -> int:
    with _lock:
        return sum(
            1
            for connection in _connections
            if (ip is None or connection.ip == normalize_ip(ip))
            and (kind is None or connection.kind == kind)
        )


def clear_ip_caches(ip: str) -> None:
    address = normalize_ip(ip)
    reverse_dns.clear_cached(address)
    neighbor_cache.clear_cached(address)


def _connections_for(ip: str | None = None, kind: str | None = None) -> list[AccessConnection]:
    with _lock:
        return [
            connection
            for connection in _connections
            if (ip is None or connection.ip == ip)
            and (kind is None or connection.kind == kind)
        ]


def notify_ip_blocked(ip: str, reason: str = "") -> None:
    """Push a block event to the client's live streams and close them."""
    address = normalize_ip(ip)
    clear_ip_caches(address)
    payload = {
        "type": "access_blocked",
        "blocked": True,
        "ip": address,
        "reason": reason or BLOCKED_MESSAGE,
    }
    for connection in _connections_for(ip=address):
        connection.deliver(payload, ACCESS_BLOCKED_CLOSE_CODE)
    admin_payload = {
        "type": "access_changed",
        "ip": address,
        "action": "blocked",
        "blocked": True,
    }
    for connection in _connections_for(kind="admin"):
        connection.deliver(admin_payload)


def notify_ip_allowed(ip: str, action: str = "unblocked") -> None:
    """Tell a previously blocked client and admins that the address is allowed."""
    address = normalize_ip(ip)
    clear_ip_caches(address)
    client_payload = {
        "type": "access_status",
        "blocked": False,
        "ip": address,
        "action": action,
    }
    for connection in _connections_for(ip=address):
        connection.deliver(client_payload)
    admin_payload = {
        "type": "access_changed",
        "ip": address,
        "action": action,
        "blocked": False,
    }
    for connection in _connections_for(kind="admin"):
        connection.deliver(admin_payload)


def is_token_revoked_for_ip(token: str | None, client_ip: str | None) -> bool:
    """Return True when a token predates a block session invalidation for the IP."""
    if not token or not client_ip:
        return False
    try:
        from backend.app.core.security import token_issued_at
        from backend.app.db.database import session_revoked_before

        revoked_before = session_revoked_before(client_ip)
        if revoked_before is None:
            return False
        issued_at = token_issued_at(token)
        return issued_at is None or float(issued_at) <= float(revoked_before)
    except Exception:
        return False


def notify_admin_changed(ip: str, action: str, blocked: bool) -> None:
    address = normalize_ip(ip)
    payload = {
        "type": "access_changed",
        "ip": address,
        "action": action,
        "blocked": bool(blocked),
    }
    for connection in _connections_for(kind="admin"):
        connection.deliver(payload)
