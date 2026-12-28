"""Common request logging middleware for future attack detection.

One sanitized record is saved for every HTTP request. Persistence and parsing
errors are swallowed so request logging can never break the application.
"""
from datetime import datetime, timezone
import json
import logging
import re
import time
import uuid
from urllib.parse import parse_qsl, quote_plus

from backend.app.core.config import settings
from backend.app.db.database import record_request_log
from backend.app.utils.client_ip import resolve_client_identity

logger = logging.getLogger(__name__)

MAX_BODY_BYTES = 4096
MAX_BODY_CHARS = 4096
MAX_QUERY_CHARS = 2000
MAX_PATH_CHARS = 1000
MAX_USER_AGENT_CHARS = 500
MAX_CF_RAY_CHARS = 200
MAX_USERNAME_CHARS = 200
MASK = "***"
LOGIN_PATHS = frozenset({"/api/site/auth/login", "/api/admin/auth/login"})
_SENSITIVE_MARKERS = (
    "password",
    "passwd",
    "pwd",
    "token",
    "secret",
    "otp",
    "totp",
    "cookie",
    "authorization",
    "api_key",
    "apikey",
    "session",
)
_SENSITIVE_ASSIGN_RE = re.compile(
    r"(?i)(\b[\w.-]*(?:password|passwd|pwd|token|secret|otp|totp|cookie|"
    r"authorization|api[_-]?key|session)[\w.-]*\s*[:=]\s*)"
    r"(?:\"[^\"]*\"|'[^']*'|[^&;,\s}]+)"
)
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]+")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")


def _scope_headers(scope: dict) -> dict[str, str]:
    return {
        key.decode("latin-1").lower(): value.decode("latin-1")
        for key, value in scope.get("headers", [])
    }


def _is_sensitive_key(key: str) -> bool:
    lowered = (key or "").strip().lower()
    return any(marker in lowered for marker in _SENSITIVE_MARKERS)


def _scrub_text(text: str) -> str:
    scrubbed = _BEARER_RE.sub(f"Bearer {MASK}", text)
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
    if not raw_body:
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
            return masked[:MAX_BODY_CHARS], username

    if "application/x-www-form-urlencoded" in lowered_type:
        username = _fallback_username(text)
        masked = _mask_pairs(text)
        return masked[:MAX_BODY_CHARS], username

    return _scrub_text(text)[:MAX_BODY_CHARS], _fallback_username(text)


def _is_login_path(path: str) -> bool:
    return path.rstrip("/") in LOGIN_PATHS


class RequestLoggingMiddleware:
    """Pure ASGI middleware that logs every HTTP request for attack detection."""

    def __init__(self, application):
        self.application = application

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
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

        try:
            headers = _scope_headers(scope)
        except Exception:
            headers = {}

        peer = scope.get("client")
        peer_ip = peer[0] if peer else "unknown"
        client_ip = peer_ip
        try:
            identity = resolve_client_identity(
                peer_ip,
                headers,
                settings.trusted_proxies,
                settings.tunnel_mode,
            )
            client_ip = identity.client_ip
        except Exception:
            logger.exception("Could not resolve visitor IP for request logging.")

        captured_body = bytearray()
        body_truncated = False

        async def receive_with_body():
            nonlocal body_truncated
            message = await receive()
            try:
                if message.get("type") == "http.request":
                    chunk = message.get("body") or b""
                    if chunk:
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

        async def send_with_status(message):
            nonlocal status_code
            try:
                if message.get("type") == "http.response.start":
                    status_code = int(message.get("status", 500))
            except Exception:
                pass
            await send(message)

        try:
            await self.application(scope, receive_with_body, send_with_status)
        finally:
            try:
                self._persist(
                    scope=scope,
                    headers=headers,
                    client_ip=client_ip,
                    request_id=request_id,
                    timestamp_utc=timestamp_utc,
                    started=started,
                    raw_body=bytes(captured_body),
                    body_truncated=body_truncated,
                    status_code=status_code,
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
        headers: dict[str, str],
        client_ip: str,
        request_id: str,
        timestamp_utc: str,
        started: float,
        raw_body: bytes,
        body_truncated: bool,
        status_code: int,
    ) -> None:
        method = str(scope.get("method", ""))
        path = str(scope.get("path", ""))
        raw_query = scope.get("query_string", b"")
        masked_query = sanitize_query_string(raw_query)
        masked_body, username = sanitize_request_body(
            raw_body, headers.get("content-type", "")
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
            "method": method[:16],
            "path": path[:MAX_PATH_CHARS],
            "query_string": masked_query,
            "request_body": masked_body,
            "body_truncated": int(body_truncated),
            "status_code": int(status_code),
            "response_time_ms": round(response_time_ms, 3),
            "user_agent": headers.get("user-agent", "")[:MAX_USER_AGENT_CHARS],
            "cf_ray": headers.get("cf-ray", "")[:MAX_CF_RAY_CHARS],
            "login_result": login_result,
            "attempted_username": attempted_username,
        })
