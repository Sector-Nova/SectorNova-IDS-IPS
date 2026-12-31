"""SQLite persistence for local users and prevention records."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import json
import time
from contextlib import contextmanager
from typing import Iterator

from backend.app.core.config import settings

REQUEST_LOG_RETENTION_DAYS = 7
_request_log_prune_throttle = 0.0


def _db_path() -> Path:
    path = settings.database_path
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


@contextmanager
def connection() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def initialize_database() -> None:
    with connection() as conn:
        old_attempts = {
            row["name"] for row in conn.execute("PRAGMA table_info(login_attempts)")
        }
        if "failed_count" in old_attempts:
            has_lockouts = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' "
                "AND name = 'login_lockouts'"
            ).fetchone()
            if has_lockouts:
                conn.execute(
                    "INSERT OR REPLACE INTO login_lockouts "
                    "(username, client_ip, failed_count, locked_until) "
                    "SELECT username, client_ip, failed_count, locked_until "
                    "FROM login_attempts"
                )
                conn.execute("DROP TABLE login_attempts")
            else:
                conn.execute("ALTER TABLE login_attempts RENAME TO login_lockouts")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'analyst', 'user')),
                must_change_password INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS blocked_ips (
                ip TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS login_lockouts (
                username TEXT NOT NULL,
                client_ip TEXT NOT NULL,
                failed_count INTEGER NOT NULL DEFAULT 0,
                locked_until REAL NOT NULL DEFAULT 0,
                PRIMARY KEY (username, client_ip)
            );
            CREATE TABLE IF NOT EXISTS login_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                client_ip TEXT NOT NULL,
                user_agent TEXT NOT NULL,
                success INTEGER NOT NULL,
                portal TEXT NOT NULL,
                timestamp REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS access_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                client_ip TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                query_string TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                response_time_ms REAL NOT NULL,
                user_agent TEXT NOT NULL,
                username TEXT,
                portal TEXT NOT NULL,
                blocked INTEGER NOT NULL DEFAULT 0,
                peer_ip TEXT NOT NULL DEFAULT '',
                dest_ip TEXT NOT NULL DEFAULT '',
                dest_port INTEGER,
                interface_name TEXT NOT NULL DEFAULT '',
                network_type TEXT NOT NULL DEFAULT 'unknown',
                ip_version INTEGER,
                behind_nat INTEGER NOT NULL DEFAULT 0,
                layer TEXT NOT NULL DEFAULT 'HTTP',
                via_tunnel TEXT NOT NULL DEFAULT 'direct',
                tunnel_hostname TEXT NOT NULL DEFAULT '',
                country TEXT,
                source TEXT NOT NULL DEFAULT 'visitor',
                device_id TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_access_logs_ip_time
                ON access_logs(client_ip, timestamp);
            CREATE TABLE IF NOT EXISTS request_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                request_id TEXT NOT NULL UNIQUE,
                timestamp_utc TEXT NOT NULL,
                client_ip TEXT NOT NULL,
                host TEXT NOT NULL DEFAULT '',
                via_tunnel TEXT NOT NULL DEFAULT '',
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                query_string TEXT NOT NULL DEFAULT '',
                request_headers TEXT NOT NULL DEFAULT '[]',
                request_body TEXT NOT NULL DEFAULT '',
                body_truncated INTEGER NOT NULL DEFAULT 0,
                request_size INTEGER NOT NULL DEFAULT 0,
                status_code INTEGER NOT NULL,
                response_time_ms REAL NOT NULL,
                response_headers TEXT NOT NULL DEFAULT '[]',
                response_body TEXT NOT NULL DEFAULT '',
                response_body_truncated INTEGER NOT NULL DEFAULT 0,
                response_size INTEGER NOT NULL DEFAULT 0,
                user_agent TEXT NOT NULL DEFAULT '',
                cf_ray TEXT NOT NULL DEFAULT '',
                login_result TEXT NOT NULL DEFAULT '',
                attempted_username TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_request_logs_client_time
                ON request_logs(client_ip, timestamp_utc);
            CREATE INDEX IF NOT EXISTS idx_request_logs_time
                ON request_logs(timestamp_utc);
            CREATE INDEX IF NOT EXISTS idx_login_attempts_ip_time
                ON login_attempts(client_ip, timestamp);
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                source TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                client_ip TEXT,
                details_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS visitor_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                peer_ip TEXT NOT NULL,
                client_ip TEXT NOT NULL,
                dest_ip TEXT NOT NULL DEFAULT '',
                dest_port INTEGER,
                src_port INTEGER,
                interface_name TEXT NOT NULL DEFAULT '',
                network_type TEXT NOT NULL DEFAULT 'unknown',
                ip_version INTEGER,
                layer TEXT NOT NULL,
                method TEXT NOT NULL DEFAULT '',
                path TEXT NOT NULL DEFAULT '',
                status_code INTEGER,
                user_agent TEXT NOT NULL DEFAULT '',
                username TEXT,
                portal TEXT NOT NULL DEFAULT 'site',
                blocked INTEGER NOT NULL DEFAULT 0,
                behind_nat INTEGER NOT NULL DEFAULT 0,
                details TEXT NOT NULL DEFAULT '',
                protocol TEXT NOT NULL DEFAULT '',
                via_tunnel TEXT NOT NULL DEFAULT 'direct',
                tunnel_hostname TEXT NOT NULL DEFAULT '',
                country TEXT,
                source TEXT NOT NULL DEFAULT 'visitor',
                device_id TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_visitor_events_ip_time
                ON visitor_events(client_ip, timestamp);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_visitor_events_packet_minute
                ON visitor_events(client_ip, dest_port, CAST(timestamp / 60 AS INTEGER), layer)
                WHERE layer IN ('PACKET', 'FIREWALL-DROP');
            CREATE TABLE IF NOT EXISTS whitelist_ips (
                ip TEXT PRIMARY KEY,
                reason TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS session_invalidations (
                ip TEXT PRIMARY KEY,
                revoked_before REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS course_progress (
                username TEXT NOT NULL,
                course_slug TEXT NOT NULL,
                lesson_slug TEXT NOT NULL,
                completed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (username, course_slug, lesson_slug)
            );
            """
        )
        _migrate_users(conn)
        _migrate_access_logs(conn)
        _migrate_request_logs(conn)
        _migrate_visitor_events(conn)
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_visitor_events_device_time "
            "ON visitor_events(device_id, timestamp)"
        )
        _migrate_blocked_ips(conn)
        if conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'login_events'"
        ).fetchone():
            conn.execute(
                "INSERT INTO login_attempts "
                "(username, client_ip, user_agent, success, portal, timestamp) "
                "SELECT username, client_ip, user_agent, success, portal, timestamp "
                "FROM login_events"
            )
            conn.execute(
                "INSERT INTO visitor_events (timestamp, peer_ip, client_ip, network_type, "
                "ip_version, layer, user_agent, username, portal, status_code) "
                "SELECT timestamp, client_ip, client_ip, 'unknown', "
                "CASE WHEN instr(client_ip, ':') > 0 THEN 6 ELSE 4 END, "
                "'HTTP', user_agent, username, portal, "
                "CASE WHEN success = 1 THEN 200 ELSE 401 END FROM login_events"
            )
            conn.execute("DROP TABLE login_events")
        visitor_count = conn.execute(
            "SELECT COUNT(*) FROM visitor_events"
        ).fetchone()[0]
        access_count = conn.execute(
            "SELECT COUNT(*) FROM access_logs"
        ).fetchone()[0]
        if visitor_count == 0 and access_count:
            conn.execute(
                "INSERT INTO visitor_events (timestamp, peer_ip, client_ip, dest_ip, "
                "dest_port, interface_name, network_type, ip_version, layer, method, "
                "path, status_code, user_agent, username, portal, blocked, behind_nat) "
                "SELECT timestamp, peer_ip, client_ip, dest_ip, dest_port, interface_name, "
                "network_type, ip_version, layer, method, path, status_code, user_agent, "
                "username, portal, blocked, behind_nat FROM access_logs"
            )


def _migrate_access_logs(conn: sqlite3.Connection) -> None:
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(access_logs)")}
    additions = {
        "peer_ip": "TEXT NOT NULL DEFAULT ''",
        "dest_ip": "TEXT NOT NULL DEFAULT ''",
        "dest_port": "INTEGER",
        "interface_name": "TEXT NOT NULL DEFAULT ''",
        "network_type": "TEXT NOT NULL DEFAULT 'unknown'",
        "ip_version": "INTEGER",
        "behind_nat": "INTEGER NOT NULL DEFAULT 0",
        "layer": "TEXT NOT NULL DEFAULT 'HTTP'",
        "via_tunnel": "TEXT NOT NULL DEFAULT 'direct'",
        "tunnel_hostname": "TEXT NOT NULL DEFAULT ''",
        "country": "TEXT",
        "source": "TEXT NOT NULL DEFAULT 'visitor'",
        "device_id": "TEXT NOT NULL DEFAULT ''",
    }
    for column, definition in additions.items():
        if column not in columns:
            conn.execute(f"ALTER TABLE access_logs ADD COLUMN {column} {definition}")


def _migrate_request_logs(conn: sqlite3.Connection) -> None:
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(request_logs)")}
    additions = {
        "host": "TEXT NOT NULL DEFAULT ''",
        "via_tunnel": "TEXT NOT NULL DEFAULT ''",
        "request_headers": "TEXT NOT NULL DEFAULT '[]'",
        "request_size": "INTEGER NOT NULL DEFAULT 0",
        "response_headers": "TEXT NOT NULL DEFAULT '[]'",
        "response_body": "TEXT NOT NULL DEFAULT ''",
        "response_body_truncated": "INTEGER NOT NULL DEFAULT 0",
        "response_size": "INTEGER NOT NULL DEFAULT 0",
    }
    for column, definition in additions.items():
        if column not in columns:
            conn.execute(f"ALTER TABLE request_logs ADD COLUMN {column} {definition}")


def _migrate_visitor_events(conn: sqlite3.Connection) -> None:
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(visitor_events)")}
    additions = {
        "via_tunnel": "TEXT NOT NULL DEFAULT 'direct'",
        "tunnel_hostname": "TEXT NOT NULL DEFAULT ''",
        "country": "TEXT",
        "source": "TEXT NOT NULL DEFAULT 'visitor'",
        "device_id": "TEXT NOT NULL DEFAULT ''",
        "src_port": "INTEGER",
        "protocol": "TEXT NOT NULL DEFAULT ''",
    }
    for column, definition in additions.items():
        if column not in columns:
            conn.execute(
                f"ALTER TABLE visitor_events ADD COLUMN {column} {definition}"
            )


def _migrate_blocked_ips(conn: sqlite3.Connection) -> None:
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(blocked_ips)")}
    if "expires_at" not in columns:
        conn.execute("ALTER TABLE blocked_ips ADD COLUMN expires_at REAL")
    if "source" not in columns:
        conn.execute("ALTER TABLE blocked_ips ADD COLUMN source TEXT NOT NULL DEFAULT 'manual'")
    if "alert_id" not in columns:
        conn.execute("ALTER TABLE blocked_ips ADD COLUMN alert_id INTEGER")


def _migrate_users(conn: sqlite3.Connection) -> None:
    table_sql = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'users'"
    ).fetchone()[0]
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(users)")}
    if "user" not in table_sql:
        conn.execute("ALTER TABLE users RENAME TO users_legacy")
        conn.execute(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'analyst', 'user')),
                must_change_password INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        change_column = (
            "must_change_password" if "must_change_password" in columns else "0"
        )
        conn.execute(
            "INSERT INTO users (id, username, password_hash, role, "
            "must_change_password, created_at) "
            "SELECT id, username, password_hash, role, "
            f"{change_column}, created_at FROM users_legacy"
        )
        conn.execute("DROP TABLE users_legacy")
    elif "must_change_password" not in columns:
        conn.execute(
            "ALTER TABLE users ADD COLUMN must_change_password "
            "INTEGER NOT NULL DEFAULT 0"
        )


def create_admin_if_missing(username: str, password_hash: str) -> bool:
    initialize_database()
    with connection() as conn:
        exists = conn.execute("SELECT 1 FROM users WHERE username = ?", (username,)).fetchone()
        if exists:
            return False
        conn.execute(
            "INSERT INTO users (username, password_hash, role, must_change_password) "
            "VALUES (?, ?, 'admin', 1)",
            (username, password_hash),
        )
        return True


def get_user(username: str) -> dict | None:
    initialize_database()
    with connection() as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        return dict(row) if row else None


def list_users() -> list[dict]:
    initialize_database()
    with connection() as conn:
        rows = conn.execute(
            "SELECT id, username, role, created_at FROM users ORDER BY id"
        ).fetchall()
        return [dict(row) for row in rows]


def add_user(username: str, password_hash: str, role: str) -> int:
    with connection() as conn:
        cursor = conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username, password_hash, role),
        )
        return int(cursor.lastrowid)


def update_user_password(username: str, password_hash: str) -> bool:
    with connection() as conn:
        return conn.execute(
            "UPDATE users SET password_hash = ?, must_change_password = 0 "
            "WHERE username = ?",
            (password_hash, username),
        ).rowcount == 1


def delete_user(user_id: int) -> bool:
    with connection() as conn:
        return conn.execute("DELETE FROM users WHERE id = ?", (user_id,)).rowcount > 0


def _host_addresses() -> set[str]:
    try:
        from backend.app.services.network_inventory import get_interfaces

        return {
            address
            for interface in get_interfaces()
            for address in interface.get("ipv4", []) + interface.get("ipv6", [])
        }
    except Exception:
        return set()


def _address_matches_entries(client_ip: str, entries) -> bool:
    import ipaddress

    try:
        target = ipaddress.ip_address(client_ip)
    except ValueError:
        return False
    for candidate in entries:
        try:
            if target in ipaddress.ip_network(str(candidate), strict=False):
                return True
        except ValueError:
            continue
    return False


def is_block_protected(client_ip: str) -> bool:
    """Loopback, host addresses, gateways and whitelisted/admin IPs are unblockable."""
    import ipaddress

    from backend.app.core.network import normalize_ip

    normalized = normalize_ip(client_ip)
    try:
        parsed = ipaddress.ip_address(normalized)
        if parsed.is_loopback or parsed.is_unspecified:
            return True
    except ValueError:
        return True
    if is_ip_whitelisted(normalized, _host_addresses()):
        return True
    from backend.app.services.network_inventory import is_gateway_address

    return bool(is_gateway_address(normalized))


def _is_whitelisted_in_connection(conn: sqlite3.Connection, client_ip: str) -> bool:
    from backend.app.core.network import normalize_ip

    normalized = normalize_ip(client_ip)
    rows = conn.execute("SELECT ip FROM whitelist_ips").fetchall()
    entries = (
        set(settings.whitelist_ips)
        | set(settings.admin_ips)
        | set(settings.known_nat_gateways)
        | {row["ip"] for row in rows}
    )
    return _address_matches_entries(normalized, entries)


def _notify_blocked(ip: str, reason: str) -> None:
    try:
        from backend.app.services.access_control import notify_ip_blocked

        notify_ip_blocked(ip, reason)
    except Exception:
        pass


def _notify_allowed(ip: str, action: str) -> None:
    try:
        from backend.app.services.access_control import notify_ip_allowed

        notify_ip_allowed(ip, action)
    except Exception:
        pass


def _notify_admin_changed(ip: str, action: str, blocked: bool = False) -> None:
    try:
        from backend.app.services.access_control import notify_admin_changed

        notify_admin_changed(ip, action, blocked)
    except Exception:
        pass


def session_revoked_before(client_ip: str) -> float | None:
    import ipaddress

    try:
        ipaddress.ip_address(client_ip)
    except ValueError:
        return None
    with connection() as conn:
        row = conn.execute(
            "SELECT revoked_before FROM session_invalidations WHERE ip = ?",
            (client_ip,),
        ).fetchone()
    return float(row["revoked_before"]) if row else None


def _invalidate_sessions_in_connection(
    conn: sqlite3.Connection, client_ip: str, now: float
) -> None:
    conn.execute(
        "INSERT INTO session_invalidations (ip, revoked_before) VALUES (?, ?) "
        "ON CONFLICT(ip) DO UPDATE SET revoked_before = "
        "MAX(session_invalidations.revoked_before, excluded.revoked_before)",
        (client_ip, now),
    )


def expire_temporary_blocks(now: float | None = None) -> int:
    """Delete temporary blocks whose expiry has passed; return rows removed."""
    now = time.time() if now is None else float(now)
    with connection() as conn:
        cursor = conn.execute(
            "DELETE FROM blocked_ips WHERE expires_at IS NOT NULL AND expires_at <= ?",
            (now,),
        )
        return int(cursor.rowcount or 0)


def purge_protected_blocks() -> int:
    """Remove legacy block rows for whitelisted, host, gateway, or local addresses."""
    with connection() as conn:
        rows = [row["ip"] for row in conn.execute("SELECT ip FROM blocked_ips").fetchall()]
    removed = 0
    for address in rows:
        if is_block_protected(address):
            with connection() as conn:
                removed += conn.execute(
                    "DELETE FROM blocked_ips WHERE ip = ?", (address,)
                ).rowcount
    return int(removed or 0)


def list_blocked_ips() -> list[dict]:
    expire_temporary_blocks()
    purge_protected_blocks()
    with connection() as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM blocked_ips ORDER BY created_at DESC")]


def _delete_blocked_matches(conn: sqlite3.Connection, normalized: str) -> int:
    from backend.app.core.network import normalize_ip

    rows = conn.execute("SELECT ip FROM blocked_ips").fetchall()
    stored_addresses = [
        row["ip"] for row in rows if normalize_ip(row["ip"]) == normalized
    ]
    for stored in stored_addresses:
        conn.execute("DELETE FROM blocked_ips WHERE ip = ?", (stored,))
    return len(stored_addresses)


def set_blocked_ip(ip: str, reason: str, expires_at: float | None = None) -> bool:
    from backend.app.core.network import normalize_ip

    normalized = normalize_ip(ip)
    initialize_database()
    if is_block_protected(normalized):
        return False
    current = time.time()
    with connection() as conn:
        if _is_whitelisted_in_connection(conn, normalized):
            return False
        conn.execute(
            "INSERT INTO blocked_ips (ip, reason, expires_at, source) VALUES (?, ?, ?, 'manual') "
            "ON CONFLICT(ip) DO UPDATE SET reason = excluded.reason, "
            "expires_at = excluded.expires_at, source = 'manual'",
            (normalized, reason, expires_at),
        )
        _invalidate_sessions_in_connection(conn, normalized, current)
    _notify_blocked(normalized, reason)
    return True


def set_temporary_block(
    ip: str,
    reason: str,
    seconds: int,
    alert_id: int | None = None,
    source: str = "ids2025-policy",
    now: float | None = None,
) -> float | None:
    """Insert/refresh a temporary block in the application blocklist only.

    This never touches host firewall rules. Whitelisted/protected addresses are
    refused. Returns the expiry epoch seconds, or None when the IP is protected.
    """
    from backend.app.core.network import normalize_ip

    normalized = normalize_ip(ip)
    initialize_database()
    if is_block_protected(normalized):
        return None
    current = time.time() if now is None else float(now)
    expires_at = current + max(1, int(seconds))
    with connection() as conn:
        if _is_whitelisted_in_connection(conn, normalized):
            return None
        conn.execute(
            "INSERT INTO blocked_ips (ip, reason, expires_at, source, alert_id) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(ip) DO UPDATE SET reason = excluded.reason, "
            "expires_at = excluded.expires_at, source = excluded.source, alert_id = excluded.alert_id",
            (normalized, reason, expires_at, source, alert_id),
        )
        _invalidate_sessions_in_connection(conn, normalized, current)
    _notify_blocked(normalized, reason)
    return expires_at


def remove_blocked_ip(ip: str) -> bool:
    from backend.app.core.network import normalize_ip

    normalized = normalize_ip(ip)
    expire_temporary_blocks()
    with connection() as conn:
        removed = _delete_blocked_matches(conn, normalized) > 0
    if removed:
        _notify_allowed(normalized, "unblocked")
    return removed


def login_lockout_until(username: str, client_ip: str, now: float) -> float | None:
    initialize_database()
    with connection() as conn:
        row = conn.execute(
            "SELECT locked_until FROM login_lockouts WHERE username = ? AND client_ip = ?",
            (username, client_ip),
        ).fetchone()
    if row and row["locked_until"] > now:
        return float(row["locked_until"])
    return None


def record_login_failure(
    username: str,
    client_ip: str,
    now: float,
    lockout_seconds: int,
    max_attempts: int,
) -> tuple[int, float | None]:
    initialize_database()
    with connection() as conn:
        row = conn.execute(
            "SELECT failed_count, locked_until FROM login_lockouts "
            "WHERE username = ? AND client_ip = ?",
            (username, client_ip),
        ).fetchone()
        failures = row["failed_count"] if row and row["locked_until"] <= now else 0
        failures += 1
        locked_until = now + lockout_seconds if failures >= max_attempts else 0
        conn.execute(
            "INSERT INTO login_lockouts (username, client_ip, failed_count, locked_until) "
            "VALUES (?, ?, ?, ?) ON CONFLICT(username, client_ip) DO UPDATE SET "
            "failed_count = excluded.failed_count, locked_until = excluded.locked_until",
            (username, client_ip, failures, locked_until),
        )
    return failures, locked_until or None


def clear_login_failures(username: str, client_ip: str) -> None:
    with connection() as conn:
        conn.execute(
            "DELETE FROM login_lockouts WHERE username = ? AND client_ip = ?",
            (username, client_ip),
        )


def is_ip_blocked(client_ip: str) -> bool:
    from backend.app.core.network import normalize_ip

    normalized = normalize_ip(client_ip)
    with connection() as conn:
        row = conn.execute(
            "SELECT expires_at FROM blocked_ips WHERE ip = ?", (normalized,)
        ).fetchone()
    if row is None:
        return False
    expires_at = row["expires_at"] if "expires_at" in row.keys() else None
    if expires_at is not None and float(expires_at) <= time.time():
        return False
    return True


def is_ip_whitelisted(client_ip: str, host_addresses: set[str] | None = None) -> bool:
    from backend.app.core.network import normalize_ip
    from backend.app.services.network_inventory import is_gateway_address

    normalized = normalize_ip(client_ip)
    candidates = set(settings.whitelist_ips) | set(settings.admin_ips)
    candidates.update(settings.known_nat_gateways)
    candidates.update(host_addresses or set())
    if is_gateway_address(normalized):
        return True
    if _address_matches_entries(normalized, candidates):
        return True
    with connection() as conn:
        rows = conn.execute("SELECT ip FROM whitelist_ips").fetchall()
    return _address_matches_entries(normalized, [row["ip"] for row in rows])


def add_whitelist_ip(ip: str, reason: str) -> int:
    """Whitelist an address and remove every block for it in one transaction."""
    from backend.app.core.network import normalize_ip

    normalized = normalize_ip(ip)
    initialize_database()
    with connection() as conn:
        conn.execute(
            "INSERT INTO whitelist_ips (ip, reason) VALUES (?, ?) "
            "ON CONFLICT(ip) DO UPDATE SET reason = excluded.reason",
            (normalized, reason),
        )
        removed = _delete_blocked_matches(conn, normalized)
    _notify_allowed(normalized, "whitelisted")
    return removed


def remove_whitelist_ip(ip: str) -> bool:
    """Remove an administrator-managed whitelist entry for an address."""
    from backend.app.core.network import normalize_ip

    normalized = normalize_ip(ip)
    with connection() as conn:
        rows = conn.execute("SELECT ip FROM whitelist_ips").fetchall()
        matched = [
            row["ip"] for row in rows if normalize_ip(row["ip"]) == normalized
        ]
        for stored in matched:
            conn.execute("DELETE FROM whitelist_ips WHERE ip = ?", (stored,))
    removed = bool(matched)
    if removed:
        _notify_admin_changed(normalized, "whitelist_removed", False)
    return removed


def record_access_log(event: dict) -> int:
    with connection() as conn:
        cursor = conn.execute(
            "INSERT INTO access_logs (timestamp, client_ip, method, path, "
            "query_string, status_code, response_time_ms, user_agent, username, "
            "portal, blocked, peer_ip, dest_ip, dest_port, interface_name, "
            "network_type, ip_version, behind_nat, layer, via_tunnel, "
            "tunnel_hostname, country, source, device_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                event["timestamp"], event["client_ip"], event["method"],
                event["path"], event["query_string"], event["status_code"],
                event["response_time_ms"], event["user_agent"], event["username"],
                event["portal"], int(event["blocked"]), event.get("peer_ip", ""),
                event.get("dest_ip", ""), event.get("dest_port"),
                event.get("interface_name", ""), event.get("network_type", "unknown"),
                event.get("ip_version"), int(event.get("behind_nat", False)),
                event.get("layer", "HTTP"),
                event.get("via_tunnel", "direct"),
                event.get("tunnel_hostname", ""), event.get("country"),
                event.get("source", "visitor"),
                event.get("device_id", ""),
            ),
        )
        conn.execute(
            "INSERT INTO visitor_events (timestamp, peer_ip, client_ip, dest_ip, "
            "dest_port, interface_name, network_type, ip_version, layer, method, "
            "path, status_code, user_agent, username, portal, blocked, behind_nat, "
            "via_tunnel, tunnel_hostname, country, source, device_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'HTTP', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                event["timestamp"], event.get("peer_ip", ""), event["client_ip"],
                event.get("dest_ip", ""), event.get("dest_port"),
                event.get("interface_name", ""), event.get("network_type", "unknown"),
                event.get("ip_version"), event["method"], event["path"],
                event["status_code"], event["user_agent"], event["username"],
                event["portal"], int(event["blocked"]), int(event.get("behind_nat", False)),
                event.get("via_tunnel", "direct"),
                event.get("tunnel_hostname", ""), event.get("country"),
                event.get("source", "visitor"),
                event.get("device_id", ""),
            ),
        )
        return int(cursor.lastrowid)


def record_request_log(record: dict) -> int:
    global _request_log_prune_throttle
    now_monotonic = time.monotonic()
    if (
        _request_log_prune_throttle == 0.0
        or now_monotonic - _request_log_prune_throttle >= 3600
    ):
        _request_log_prune_throttle = now_monotonic
        try:
            prune_request_logs()
        except sqlite3.Error:
            pass
    with connection() as conn:
        cursor = conn.execute(
            "INSERT INTO request_logs (request_id, timestamp_utc, client_ip, host, "
            "via_tunnel, method, path, query_string, request_headers, request_body, "
            "body_truncated, request_size, status_code, response_time_ms, "
            "response_headers, response_body, response_body_truncated, "
            "response_size, user_agent, cf_ray, login_result, attempted_username) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                record["request_id"],
                record["timestamp_utc"],
                record["client_ip"],
                record.get("host", ""),
                record.get("via_tunnel", ""),
                record["method"],
                record["path"],
                record.get("query_string", ""),
                record.get("request_headers", "[]"),
                record.get("request_body", ""),
                int(record.get("body_truncated", 0)),
                int(record.get("request_size", 0)),
                int(record["status_code"]),
                float(record["response_time_ms"]),
                record.get("response_headers", "[]"),
                record.get("response_body", ""),
                int(record.get("response_body_truncated", 0)),
                int(record.get("response_size", 0)),
                record.get("user_agent", ""),
                record.get("cf_ray", ""),
                record.get("login_result", ""),
                record.get("attempted_username", ""),
            ),
        )
        return int(cursor.lastrowid)


def prune_request_logs(
    retention_days: int = REQUEST_LOG_RETENTION_DAYS,
    now: datetime | None = None,
) -> int:
    """Delete HTTP traffic records older than the retention window."""
    reference = now or datetime.now(timezone.utc)
    if reference.tzinfo is None:
        reference = reference.replace(tzinfo=timezone.utc)
    cutoff = (
        (reference.astimezone(timezone.utc) - timedelta(days=retention_days))
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )
    with connection() as conn:
        cursor = conn.execute(
            "DELETE FROM request_logs WHERE timestamp_utc < ?", (cutoff,)
        )
        return cursor.rowcount


def list_request_logs(
    *,
    ip: str = "",
    method: str = "",
    status: str = "",
    path: str = "",
    time_from: str = "",
    time_to: str = "",
    since_id: int | None = None,
    limit: int = 300,
) -> list[dict]:
    """Return academy traffic records ordered oldest-to-newest."""
    clauses = [
        "NOT (path = '/admin' OR path LIKE '/admin/%' "
        "OR path = '/api' OR (path LIKE '/api/%' AND path <> '/api/site' "
        "AND path NOT LIKE '/api/site/%') "
        "OR path = '/docs' OR path LIKE '/docs/%' "
        "OR path = '/redoc' OR path LIKE '/redoc/%' "
        "OR path IN ('/openapi.json', '/favicon.ico', '/favicon.svg'))",
        "client_ip NOT IN ('', 'unknown', 'localhost', '127.0.0.1', '::1', "
        "'0.0.0.0', '::')",
        "client_ip NOT LIKE '127.%'",
        "client_ip NOT LIKE '169.254.%'",
        "client_ip NOT LIKE 'fe80:%'",
    ]
    params: list = []
    if ip:
        clauses.append("(client_ip LIKE ? OR host LIKE ?)")
        params.extend([f"%{ip}%", f"%{ip}%"])
    if method:
        clauses.append("UPPER(method) = ?")
        params.append(method.upper())
    if status:
        lowered = status.lower()
        if len(lowered) == 3 and lowered[1:] == "xx" and lowered[0] in "12345":
            start = int(lowered[0]) * 100
            clauses.append("status_code BETWEEN ? AND ?")
            params.extend([start, start + 99])
        else:
            clauses.append("status_code = ?")
            params.append(int(lowered))
    if path:
        clauses.append("(path LIKE ? OR query_string LIKE ?)")
        params.extend([f"%{path}%", f"%{path}%"])
    if time_from:
        clauses.append("timestamp_utc >= ?")
        params.append(time_from)
    if time_to:
        clauses.append("timestamp_utc <= ?")
        params.append(time_to)
    where = " AND ".join(clauses)
    with connection() as conn:
        if since_id is not None:
            sql = (
                f"SELECT * FROM request_logs WHERE id > ? AND {where} "
                "ORDER BY id ASC LIMIT ?"
            )
            rows = conn.execute(
                sql, [int(since_id), *params, int(limit)]
            ).fetchall()
        else:
            sql = (
                "SELECT * FROM (SELECT * FROM request_logs "
                f"WHERE {where} ORDER BY id DESC LIMIT ?) ORDER BY id ASC"
            )
            rows = conn.execute(sql, [*params, int(limit)]).fetchall()
    return [dict(row) for row in rows]


def record_visitor_event(event: dict) -> bool:
    with connection() as conn:
        cursor = conn.execute(
            "INSERT OR IGNORE INTO visitor_events (timestamp, peer_ip, client_ip, dest_ip, "
            "dest_port, interface_name, network_type, ip_version, layer, method, "
            "path, status_code, user_agent, username, portal, blocked, behind_nat, details, "
            "via_tunnel, tunnel_hostname, country, source, device_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                event["timestamp"], event.get("peer_ip", event["client_ip"]),
                event["client_ip"], event.get("dest_ip", ""),
                event.get("dest_port"), event.get("interface_name", ""),
                event.get("network_type", "unknown"), event.get("ip_version"),
                event["layer"], event.get("method", ""), event.get("path", ""),
                event.get("status_code"), event.get("user_agent", ""),
                event.get("username"), event.get("portal", "site"),
                int(event.get("blocked", False)), int(event.get("behind_nat", False)),
                event.get("details", ""),
                event.get("via_tunnel", "direct"),
                event.get("tunnel_hostname", ""), event.get("country"),
                event.get("source", "visitor"),
                event.get("device_id", ""),
            ),
        )
        return cursor.rowcount > 0


def record_login_event(
    username: str,
    client_ip: str,
    user_agent: str,
    success: bool,
    portal: str,
    peer_ip: str = "",
    interface_name: str = "",
    network_type: str = "unknown",
    ip_version: int | None = None,
    timestamp: float | None = None,
    via_tunnel: str = "direct",
    tunnel_hostname: str = "",
    country: str | None = None,
    source: str = "visitor",
    device_id: str = "",
) -> None:
    event_time = timestamp or time.time()
    with connection() as conn:
        conn.execute(
            "INSERT INTO login_attempts "
            "(username, client_ip, user_agent, success, portal, timestamp) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (username, client_ip, user_agent, int(success), portal, event_time),
        )
        conn.execute(
            "INSERT INTO visitor_events (timestamp, peer_ip, client_ip, interface_name, "
            "network_type, ip_version, layer, user_agent, username, portal, status_code, "
            "via_tunnel, tunnel_hostname, country, source, device_id) "
            "VALUES (?, ?, ?, ?, ?, ?, 'HTTP', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                event_time, peer_ip or client_ip, client_ip, interface_name,
                network_type, ip_version, user_agent, username, portal,
                200 if success else 401,
                via_tunnel, tunnel_hostname, country, source, device_id,
            ),
        )


def create_rule_alert(
    client_ip: str, message: str, severity: str, details: dict
) -> None:
    with connection() as conn:
        conn.execute(
            "INSERT INTO alerts "
            "(timestamp, source, severity, message, client_ip, details_json) "
            "VALUES (?, 'web-rule', ?, ?, ?, ?)",
            (time.time(), severity, message, client_ip, json.dumps(details)),
        )


def create_detection_alert(
    client_ip: str | None,
    label: str,
    severity: str,
    details: dict,
    source: str = "ids2025",
    timestamp: float | None = None,
) -> int:
    """Persist an ML detection alert and return its row id.

    ``severity`` is stored lower-case for the alert feed CSS contract
    (low/medium/high/critical); the original policy severity is kept in
    ``details_json``.
    """
    stored = dict(details)
    stored.setdefault("policy_severity", severity)
    with connection() as conn:
        cursor = conn.execute(
            "INSERT INTO alerts "
            "(timestamp, source, severity, message, client_ip, details_json) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                time.time() if timestamp is None else float(timestamp),
                source,
                str(severity).lower(),
                label,
                client_ip,
                json.dumps(stored, default=str),
            ),
        )
        return int(cursor.lastrowid)


def get_detection_alert(alert_id: int) -> dict | None:
    with connection() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    if row is None:
        return None
    alert = dict(row)
    alert["details"] = json.loads(alert.pop("details_json", "{}") or "{}")
    return alert
