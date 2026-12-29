"""Common request logging middleware for the admin traffic viewer.

Only HTTP traffic between visitors and the academy is captured. Admin pages,
admin APIs, health checks, and status polling are ignored. Request and response
headers and bodies are sanitized before storage, bodies are capped at 4096
bytes, and binary bodies are skipped. Persistence and parsing errors are
swallowed so request logging can never break the application.
"""
from datetime import datetime, timezone
import ipaddress
import json
import logging
import os
import re
import time
import uuid
from urllib.parse import parse_qsl, quote_plus

from backend.app.core.config import settings
from backend.app.db.database import record_request_log
from backend.app.services.network_inventory import should_ignore_visitor_ip
from backend.app.utils.client_ip import resolve_client_identity

logger = logging.getLogger(__name__)

MAX_BODY_BYTES = 4096
MAX_BODY_CHARS = 4096
MAX_QUERY_CHARS = 2000
MAX_PATH_CHARS = 1000
MAX_USER_AGENT_CHARS = 500
MAX_CF_RAY_CHARS = 200
MAX_USERNAME_CHARS = 200
MAX_HOST_CHARS = 255
MAX_HEADER_VALUE_CHARS = 2048
MAX_HEADER_NAME_CHARS = 100
MAX_HEADERS = 100
MASK = "***"
LOGIN_PATHS = frozenset({"/api/site/auth/login", "/api/admin/auth/login"})
EXCLUDED_PATHS = frozenset({
    "/api/health",
    "/api/public-access/status",
    "/api/whoami-debug",
    "/openapi.json",
    "/docs",
    "/redoc",
    "/favicon.ico",
    "/favicon.svg",
})
EXCLUDED_PREFIXES = ("/admin", "/api/admin", "/docs", "/redoc")
_SENSITIVE_MARKERS = (
    "password",
    "passwd",
    "pwd",
    "token",
    "secret",
    "otp",
    "totp",
    "one_time",
    "verification",
    "passcode",
    "cookie",
    "authorization",
    "api_key",
    "apikey",
    "api-key",
    "session",
    "csrf",
)
_SENSITIVE_ASSIGN_RE = re.compile(
    r"(?i)(\b[\w.-]*(?:password|passwd|pwd|token|secret|otp|totp|"
    r"one[_-]?time|verification|passcode|cookie|authorization|"
    r"api[_-]?key|session|csrf)[\w.-]*[\"']?\s*[:=]\s*)"
    r"(?:\"[^\"]*\"|'[^']*'|[^&;,\s}]+)"
)
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_SENSITIVE_HEADER_LINE_RE = re.compile(
    r"(?im)^(\s*(?:authorization|proxy-authorization|cookie|set-cookie|"
    r"x-api-key|api-key|x-auth-token|x-csrf-token|csrf-token)\s*:\s*).*$"
)
_TEXTUAL_MEDIA_TYPES = frozenset({
    "application/json",
    "application/ld+json",
    "application/problem+json",
    "application/xml",
    "application/javascript",
    "application/x-javascript",
    "application/ecmascript",
    "application/x-www-form-urlencoded",
    "application/graphql",
    "application/yaml",
    "application/x-yaml",
    "application/csv",
})


def should_capture_path(path: str) -> bool:
    """Return whether an HTTP path belongs to academy traffic."""
    candidate = str(path or "")
    if candidate in EXCLUDED_PATHS:
        return False
    for prefix in EXCLUDED_PREFIXES:
        if candidate == prefix or candidate.startswith(prefix + "/"):
            return False
    if candidate.startswith("/api"):
        return candidate == "/api/site" or candidate.startswith("/api/site/")
    return True


def _hostname_from_header(value: str) -> str:
    """Extract the hostname from a Host header without any port suffix."""
    text = str(value or "").split(",", 1)[0].strip()
    if not text:
        return ""
    if text.startswith("["):
        end = text.find("]")
        if end > 0:
            return text[1:end][:MAX_HOST_CHARS]
    if text.count(":") == 1:
        name, port = text.rsplit(":", 1)
        if port.isdigit():
            return name[:MAX_HOST_CHARS]
    return text[:MAX_HOST_CHARS]


def is_loopback_hostname(value: str) -> bool:
    """Return true for localhost or loopback host values, with or without port."""
    hostname = _hostname_from_header(value).strip().strip(".").lower()
    if not hostname:
        return False
    if hostname == "localhost":
        return True
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _parse_content_length(value: str) -> int:
    try:
        length = int(str(value or "").strip())
    except (TypeError, ValueError):
        return 0
    return max(0, length)


def should_capture_client(client_ip: str) -> bool:
    """Return whether the client is a device rather than a localhost/self check."""
    candidate = str(client_ip or "").strip()
    try:
        parsed = ipaddress.ip_address(candidate)
    except ValueError:
        return False
    if (
        parsed.is_unspecified
        or parsed.is_loopback
        or parsed.is_link_local
        or parsed.is_multicast
    ):
        return False
    try:
        return not should_ignore_visitor_ip(candidate)
    except Exception:
        return True


def _scope_headers(scope: dict) -> dict[str, str]:
    return {
        key.decode("latin-1").lower(): value.decode("latin-1")
        for key, value in scope.get("headers", [])
    }


def _raw_headers(scope: dict) -> list[tuple[str, str]]:
    try:
        return [
            (key.decode("latin-1"), value.decode("latin-1"))
            for key, value in scope.get("headers", [])
        ]
    except Exception:
        return []


def _raw_header_pairs(raw_headers) -> list[tuple[str, str]]:
    try:
        return [
            (key.decode("latin-1"), value.decode("latin-1"))
            for key, value in (raw_headers or [])
        ]
    except Exception:
        return []


def _is_sensitive_key(key: str) -> bool:
    lowered = (key or "").strip().lower()
    return any(marker in lowered for marker in _SENSITIVE_MARKERS)


def _scrub_text(text: str) -> str:
    scrubbed = _SENSITIVE_HEADER_LINE_RE.sub(
        lambda match: match.group(1) + MASK, text
    )
    scrubbed = _BEARER_RE.sub(f"Bearer {MASK}", scrubbed)
    scrubbed = _JWT_RE.sub(MASK, scrubbed)
    return _SENSITIVE_ASSIGN_RE.sub(lambda match: match.group(1) + MASK, scrubbed)


def _mask_json_value(value):
    if isinstance(value, dict):
        return {
            str(key): (
                MASK if _is_sensitive_key(str(key)) else _mask_json_value(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_mask_json_value(item) for item in value]
    if isinstance(value, str):
        return _scrub_text(value)
    return value


def _mask_pairs(text: str) -> str:
    masked_parts = []
    for key, value in parse_qsl(text, keep_blank_values=True):
        encoded_key = quote_plus(key)
        if _is_sensitive_key(key):
            masked_parts.append(f"{encoded_key}={MASK}")
        else:
            masked_parts.append(f"{encoded_key}={quote_plus(_scrub_text(value))}")
    return "&".join(masked_parts)


def _truncate_utf8(text: str, max_bytes: int = MAX_BODY_BYTES) -> str:
    encoded = text.encode("utf-8", errors="ignore")
    if len(encoded) <= max_bytes:
        return text
    return encoded[:max_bytes].decode("utf-8", errors="ignore")


def _is_textual_content_type(content_type: str, default: bool = True) -> bool:
    media_type = (content_type or "").split(";", 1)[0].strip().lower()
    if not media_type:
        return default
    if media_type.startswith("text/"):
        return True
    if media_type in _TEXTUAL_MEDIA_TYPES:
        return True
    if media_type.endswith(("+json", "+xml")):
        return True
    return False


def sanitize_headers(raw_headers) -> str:
    """Serialize headers as JSON with sensitive values replaced by a mask."""
    sanitized = []
    pairs = (
        raw_headers.items()
        if isinstance(raw_headers, dict)
        else (raw_headers or [])
    )
    for name, value in list(pairs)[:MAX_HEADERS]:
        name_text = str(name)[:MAX_HEADER_NAME_CHARS]
        value_text = str(value)
        if _is_sensitive_key(name_text):
            safe_value = MASK
        else:
            safe_value = _scrub_text(value_text)[:MAX_HEADER_VALUE_CHARS]
        sanitized.append({"name": name_text, "value": safe_value})
    return json.dumps(sanitized, ensure_ascii=False)


def sanitize_query_string(raw_query: str | bytes) -> str:
    text = (
        raw_query.decode("latin-1")
        if isinstance(raw_query, bytes)
        else str(raw_query or "")
    )
    if not text:
        return ""
    return _mask_pairs(text)[:MAX_QUERY_CHARS]


def _username_from_payload(payload) -> str:
    if not isinstance(payload, dict):
        return ""
    for key in ("username", "email", "user", "login"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()[:MAX_USERNAME_CHARS]
    return ""


def _fallback_username(text: str) -> str:
    match = re.search(
        r"(?i)[\"']?(?:username|email|user|login)[\"']?\s*[:=]\s*"
        r"[\"']?([^\"'&;,\s}]+)",
        text,
    )
    if not match:
        return ""
    return match.group(1).strip()[:MAX_USERNAME_CHARS]


def sanitize_request_body(
    raw_body: bytes, content_type: str = ""
) -> tuple[str, str]:
    """Return (masked_body, attempted_username) for a captured request body."""
    if not raw_body or not _is_textual_content_type(content_type, default=True):
        return "", ""
    text = raw_body.decode("utf-8", errors="replace")
    lowered_type = (content_type or "").lower()
    stripped = text.lstrip()

    if "json" in lowered_type or stripped.startswith(("{", "[")):
        try:
            payload = json.loads(text)
        except (TypeError, ValueError):
            payload = None
        if payload is not None:
            username = _username_from_payload(payload)
            masked = json.dumps(
                _mask_json_value(payload),
                ensure_ascii=False,
                separators=(",", ":"),
            )
            return _truncate_utf8(masked, MAX_BODY_BYTES), username

    if "application/x-www-form-urlencoded" in lowered_type:
        username = _fallback_username(text)
        masked = _mask_pairs(text)
        return _truncate_utf8(masked, MAX_BODY_BYTES), username

    return _truncate_utf8(_scrub_text(text), MAX_BODY_BYTES), _fallback_username(text)


def sanitize_response_body(raw_body: bytes, content_type: str = "") -> str:
    """Return the masked text of a captured response body."""
    if not raw_body or not _is_textual_content_type(content_type, default=True):
        return ""
    text = raw_body.decode("utf-8", errors="replace")
    lowered_type = (content_type or "").lower()
    stripped = text.lstrip()

    if "json" in lowered_type or stripped.startswith(("{", "[")):
        try:
            payload = json.loads(text)
        except (TypeError, ValueError):
            payload = None
        if payload is not None:
            masked = json.dumps(
                _mask_json_value(payload),
                ensure_ascii=False,
                separators=(",", ":"),
            )
            return _truncate_utf8(masked, MAX_BODY_BYTES)

    if "application/x-www-form-urlencoded" in lowered_type:
        return _truncate_utf8(_mask_pairs(text), MAX_BODY_BYTES)

    return _truncate_utf8(_scrub_text(text), MAX_BODY_BYTES)


def _is_login_path(path: str) -> bool:
    return path.rstrip("/") in LOGIN_PATHS


class RequestLoggingMiddleware:
    """Pure ASGI middleware that captures sanitized academy HTTP traffic."""

    def __init__(self, application):
        self.application = application

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.application(scope, receive, send)
            return
        if not should_capture_path(scope.get("path", "")):
            await self.application(scope, receive, send)
            return

        started = time.perf_counter()
        timestamp_utc = (
            datetime.now(timezone.utc)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z")
        )
        request_id = uuid.uuid4().hex
        try:
            scope.setdefault("state", {})["request_id"] = request_id
        except Exception:
            pass

        raw_request_headers = _raw_headers(scope)
        try:
            headers = _scope_headers(scope)
        except Exception:
            headers = {}

        host = (
            headers.get("host", "").split(",", 1)[0].strip()[:MAX_HOST_CHARS]
        )

        peer = scope.get("client")
        peer_ip = peer[0] if peer else "unknown"
        client_ip = peer_ip
        via_tunnel = "direct"
        try:
            identity = resolve_client_identity(
                peer_ip,
                headers,
                settings.trusted_proxies,
                settings.tunnel_mode,
            )
            client_ip = identity.client_ip
            via_tunnel = (
                "cloudflare" if identity.via_tunnel == "cloudflare" else "direct"
            )
        except Exception:
            logger.exception("Could not resolve visitor IP for request logging.")

        if not should_capture_client(client_ip):
            await self.application(scope, receive, send)
            return

        request_content_type = headers.get("content-type", "")
        capture_request_body = _is_textual_content_type(
            request_content_type, default=True
        )
        declared_request_size = _parse_content_length(headers.get("content-length"))
        captured_body = bytearray()
        body_truncated = False
        request_size = 0

        async def receive_with_body():
            nonlocal body_truncated, request_size
            message = await receive()
            try:
                if message.get("type") == "http.request":
                    chunk = message.get("body") or b""
                    if chunk:
                        request_size += len(chunk)
                        if capture_request_body:
                            remaining = MAX_BODY_BYTES - len(captured_body)
                            if remaining > 0:
                                part = chunk[:remaining]
                                captured_body.extend(part)
                                if len(part) < len(chunk):
                                    body_truncated = True
                            else:
                                body_truncated = True
            except Exception:
                pass
            return message

        status_code = 500
        raw_response_headers: list[tuple[str, str]] = []
        captured_response_body = bytearray()
        response_body_truncated = False
        response_size = 0
        capture_response_body = False

        async def send_with_capture(message):
            nonlocal status_code, raw_response_headers, response_body_truncated
            nonlocal response_size, capture_response_body
            try:
                message_type = message.get("type")
                if message_type == "http.response.start":
                    status_code = int(message.get("status", 500))
                    raw_response_headers = _raw_header_pairs(
                        message.get("headers", [])
                    )
                    response_content_type = ""
                    for name, value in raw_response_headers:
                        if name.lower() == "content-type":
                            response_content_type = value
                            break
                    capture_response_body = _is_textual_content_type(
                        response_content_type, default=True
                    )
                elif message_type == "http.response.body":
                    chunk = message.get("body") or b""
                    if chunk:
                        response_size += len(chunk)
                        if capture_response_body:
                            remaining = MAX_BODY_BYTES - len(captured_response_body)
                            if remaining > 0:
                                part = chunk[:remaining]
                                captured_response_body.extend(part)
                                if len(part) < len(chunk):
                                    response_body_truncated = True
                            else:
                                response_body_truncated = True
                elif message_type == "http.response.pathsend":
                    try:
                        file_path = str(message.get("path") or "")
                        if file_path:
                            response_size = os.path.getsize(file_path)
                    except OSError:
                        pass
            except Exception:
                pass
            await send(message)

        try:
            await self.application(scope, receive_with_body, send_with_capture)
        finally:
            try:
                self._persist(
                    scope=scope,
                    raw_request_headers=raw_request_headers,
                    headers=headers,
                    host=host,
                    client_ip=client_ip,
                    request_id=request_id,
                    timestamp_utc=timestamp_utc,
                    started=started,
                    raw_request_body=bytes(captured_body),
                    request_body_truncated=body_truncated,
                    request_size=max(request_size, declared_request_size),
                    status_code=status_code,
                    via_tunnel=via_tunnel,
                    raw_response_headers=raw_response_headers,
                    raw_response_body=bytes(captured_response_body),
                    response_body_truncated=response_body_truncated,
                    response_size=response_size,
                )
            except Exception:
                logger.exception(
                    "Could not persist request log for %s",
                    scope.get("path", ""),
                )

    @staticmethod
    def _persist(
        *,
        scope: dict,
        raw_request_headers: list[tuple[str, str]],
        headers: dict[str, str],
        host: str,
        client_ip: str,
        request_id: str,
        timestamp_utc: str,
        started: float,
        raw_request_body: bytes,
        request_body_truncated: bool,
        request_size: int,
        status_code: int,
        via_tunnel: str,
        raw_response_headers: list[tuple[str, str]],
        raw_response_body: bytes,
        response_body_truncated: bool,
        response_size: int,
    ) -> None:
        method = str(scope.get("method", ""))
        path = str(scope.get("path", ""))
        raw_query = scope.get("query_string", b"")
        masked_query = sanitize_query_string(raw_query)
        request_content_type = headers.get("content-type", "")
        masked_body, username = sanitize_request_body(
            raw_request_body, request_content_type
        )
        response_content_type = ""
        for name, value in raw_response_headers:
            if name.lower() == "content-type":
                response_content_type = value
                break
        masked_response_body = sanitize_response_body(
            raw_response_body, response_content_type
        )
        login_result = ""
        attempted_username = ""
        if _is_login_path(path):
            attempted_username = username[:MAX_USERNAME_CHARS]
            login_result = "success" if 200 <= status_code < 300 else "failure"
        response_time_ms = max(0.0, (time.perf_counter() - started) * 1000.0)
        record_request_log({
            "request_id": request_id,
            "timestamp_utc": timestamp_utc,
            "client_ip": client_ip[:100],
            "host": host[:MAX_HOST_CHARS],
            "via_tunnel": via_tunnel,
            "method": method[:16],
            "path": path[:MAX_PATH_CHARS],
            "query_string": masked_query,
            "request_headers": sanitize_headers(raw_request_headers),
            "request_body": masked_body,
            "body_truncated": int(request_body_truncated),
            "request_size": int(request_size),
            "status_code": int(status_code),
            "response_time_ms": round(response_time_ms, 3),
            "response_headers": sanitize_headers(raw_response_headers),
            "response_body": masked_response_body,
            "response_body_truncated": int(response_body_truncated),
            "response_size": int(response_size),
            "user_agent": headers.get("user-agent", "")[:MAX_USER_AGENT_CHARS],
            "cf_ray": headers.get("cf-ray", "")[:MAX_CF_RAY_CHARS],
            "login_result": login_result,
            "attempted_username": attempted_username,
        })
