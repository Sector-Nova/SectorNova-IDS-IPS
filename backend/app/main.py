"""FastAPI application entry point."""
# Windows DLL-order workaround: LightGBM must be imported before pandas/pyarrow
# in any process that predicts with a LightGBM model (importing the ml.ids2025
# package preloads it). Keep this as the very first project import.
import ml.ids2025  # noqa: F401

import socket
import time
import logging
import threading
from collections import defaultdict, deque
from http.cookies import CookieError, SimpleCookie

from fastapi import Depends, FastAPI
from fastapi import Request
from fastapi import HTTPException
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from backend.app.api import access, alerts, auth, models, prevention, reports, site, system, traffic, users, ws
from backend.app.api.auth import admin_user
from backend.app.core.config import settings
from backend.app.core.logging import configure_logging
from backend.app.core.network import get_lan_ip, print_startup_banner
from backend.app.core.security import decode_access_token
from backend.app.utils.client_ip import resolve_client_identity
from backend.app.utils.device_id import (
    device_cookie_header,
    device_id_from_headers,
    read_or_create_device_id,
)
from backend.app.utils.geoip import country_for_ip
from backend.app.db.database import (
    get_user,
    initialize_database,
    is_ip_blocked,
    is_ip_whitelisted,
    prune_request_logs,
)
from backend.app.services.access_analyzer import analyze_access_event
from backend.app.services.access_control import (
    ACCESS_BLOCKED_CLOSE_CODE,
    ACCESS_BLOCKED_HEADER,
    BLOCKED_MESSAGE,
    is_token_revoked_for_ip,
)
from backend.app.services.connection_monitor import (
    start_connection_monitor,
    stop_connection_monitor,
)
from backend.app.services.firewall_drop_monitor import (
    start_firewall_drop_monitor,
    stop_firewall_drop_monitor,
)
from backend.app.services.network_inventory import (
    describe_connection,
    get_interfaces,
    is_gateway_address,
    is_admin_address_allowed,
    should_ignore_visitor_ip,
    start_inventory_monitor,
    stop_inventory_monitor,
)
from backend.app.services.packet_monitor import start_packet_monitor, stop_packet_monitor
from backend.app.services.request_logging import RequestLoggingMiddleware
from backend.app.services.tunnel_manager import note_tunnel_hostname

logger = logging.getLogger(__name__)

configure_logging()
app = FastAPI(title=settings.app_name, version="0.1.0")
started_at = time.monotonic()
lan_ip = "127.0.0.1"

def _scope_headers(scope: dict) -> dict[str, str]:
    return {
        key.decode("latin-1").lower(): value.decode("latin-1")
        for key, value in scope.get("headers", [])
    }


def _identity(
    headers: dict[str, str], client_ip: str = ""
) -> tuple[str | None, dict | None, bool]:
    authorization = headers.get("authorization", "")
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer":
        token = ""
    else:
        token = token.strip()
    cookies = SimpleCookie()
    try:
        cookies.load(headers.get("cookie", ""))
    except CookieError:
        logger.info("Ignored malformed request cookies while identifying the visitor.")
    if not token:
        token = cookies.get("admin_access_token").value if cookies.get("admin_access_token") else ""
    if token and is_token_revoked_for_ip(token, client_ip):
        token = ""
    username = decode_access_token(token, audience="admin") if token else None
    user = get_user(username) if username else None
    if not user:
        site_token = token or (
            cookies.get("site_access_token").value
            if cookies.get("site_access_token")
            else ""
        )
        if site_token and is_token_revoked_for_ip(site_token, client_ip):
            site_token = ""
        username = decode_access_token(site_token, audience="site") if site_token else None
        user = get_user(username) if username else None
    if not user:
        username = None
    return username, user, bool(user and user["role"] == "admin")


def _host_addresses() -> set[str]:
    return {
        address
        for interface in get_interfaces()
        for address in interface["ipv4"] + interface["ipv6"]
    }


def _is_client_blocked(client_ip: str) -> bool:
    return (
        not is_ip_whitelisted(client_ip, _host_addresses())
        and is_ip_blocked(client_ip)
    )


def _blocked_response() -> HTMLResponse:
    return HTMLResponse(
        BLOCKED_MESSAGE,
        status_code=403,
        headers={
            ACCESS_BLOCKED_HEADER: "1",
            "Connection": "close",
            "Cache-Control": "no-store",
        },
    )


class PublicRateLimitMiddleware:
    def __init__(self, application):
        self.application = application
        self._requests: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    @staticmethod
    def _is_public_academy_path(path: str) -> bool:
        if path.startswith(("/admin", "/api/admin", "/api/ws", "/assets", "/docs")):
            return False
        return not path.startswith("/api/") or path.startswith("/api/site/")

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not self._is_public_academy_path(scope.get("path", "")):
            await self.application(scope, receive, send)
            return
        peer = scope.get("client")
        peer_ip = peer[0] if peer else "unknown"
        headers = _scope_headers(scope)
        identity = resolve_client_identity(
            peer_ip, headers, settings.trusted_proxies, settings.tunnel_mode
        )
        now = time.monotonic()
        cutoff = now - settings.public_rate_window_seconds
        with self._lock:
            attempts = self._requests[identity.client_ip]
            while attempts and attempts[0] <= cutoff:
                attempts.popleft()
            if len(attempts) >= settings.public_rate_limit:
                retry_after = max(
                    1,
                    int(settings.public_rate_window_seconds - (now - attempts[0])),
                )
                response = JSONResponse(
                    {"detail": "Too many requests. Please retry later."},
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                )
            else:
                attempts.append(now)
                response = None
            if len(self._requests) > 10_000:
                self._requests = defaultdict(
                    deque,
                    {
                        address: events
                        for address, events in self._requests.items()
                        if events and events[-1] > cutoff
                    },
                )
        if response:
            await response(scope, receive, send)
            return
        await self.application(scope, receive, send)


class RequestPolicyMiddleware:
    """Apply the existing request blocklist and admin-page redirects inside CORS."""

    def __init__(self, application):
        self.application = application

    async def __call__(self, scope, receive, send):
        if scope["type"] == "websocket":
            path = scope.get("path", "")
            peer = scope.get("client")
            peer_ip = peer[0] if peer else "unknown"
            client_ip = resolve_client_identity(
                peer_ip,
                _scope_headers(scope),
                settings.trusted_proxies,
                settings.tunnel_mode,
            ).client_ip
            if _is_client_blocked(client_ip):
                await send({"type": "websocket.close", "code": ACCESS_BLOCKED_CLOSE_CODE})
                return
            if self._is_admin_path(path) and not is_admin_address_allowed(client_ip):
                await send({"type": "websocket.close", "code": 4404})
                return
            await self.application(scope, receive, send)
            return
        if scope["type"] != "http":
            await self.application(scope, receive, send)
            return
        headers = _scope_headers(scope)
        peer = scope.get("client")
        peer_ip = peer[0] if peer else "unknown"
        client_ip = resolve_client_identity(
            peer_ip, headers, settings.trusted_proxies, settings.tunnel_mode
        ).client_ip
        blocked = _is_client_blocked(client_ip)
        path = scope.get("path", "")
        if blocked:
            response = _blocked_response()
            await response(scope, receive, send)
            return
        if self._is_admin_path(path) and not is_admin_address_allowed(client_ip):
            response = HTMLResponse("Not found", status_code=404)
            await response(scope, receive, send)
            return
        _, user, _ = _identity(headers, client_ip)
        if path.startswith("/admin") and path != "/admin/login" and user and user["role"] == "user":
            response = RedirectResponse("/", status_code=303)
        elif path.startswith("/admin") and path != "/admin/login" and not user:
            response = RedirectResponse("/admin/login", status_code=303)
        else:
            await self.application(scope, receive, send)
            return
        await response(scope, receive, send)

    @staticmethod
    def _is_admin_path(path: str) -> bool:
        return (
            path == "/admin"
            or path.startswith("/admin/")
            or path == "/api/admin"
            or path.startswith("/api/admin/")
            or path == "/api/ws/access"
        )


class AccessLoggingMiddleware:
    """Pure ASGI request logger; it wraps CORS so preflight and rejected requests are observed."""

    def __init__(self, application):
        self.application = application

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.application(scope, receive, send)
            return
        headers = _scope_headers(scope)
        peer = scope.get("client")
        peer_ip = peer[0] if peer else "unknown"
        identity = resolve_client_identity(
            peer_ip, headers, settings.trusted_proxies, settings.tunnel_mode
        )
        client_ip = identity.client_ip
        if identity.via_tunnel in {"cloudflare", "ngrok"} and identity.tunnel_hostname:
            note_tunnel_hostname(identity.tunnel_hostname, identity.via_tunnel)
        server = scope.get("server")
        dest_ip = server[0] if server else ""
        dest_port = server[1] if server else None
        metadata = describe_connection(client_ip, dest_ip) if dest_ip else {
            "interface_name": "", "network_type": "unknown", "ip_version": None,
        }
        if identity.via_tunnel in {"cloudflare", "ngrok"}:
            metadata["network_type"] = "tunnel-public"
        elif identity.via_tunnel == "tailscale":
            metadata["network_type"] = "vpn"
        source = (
            "tunnel-internal"
            if identity.peer_ip in {"127.0.0.1", "::1"}
            and not identity.trusted_header
            and settings.tunnel_mode in {"cloudflare", "ngrok"}
            else "visitor"
        )
        country = country_for_ip(client_ip)
        username, _, is_admin = _identity(headers, client_ip)
        path = scope.get("path", "")
        query_string = scope.get("query_string", b"").decode("latin-1")
        portal = (
            "admin"
            if path == "/admin" or path.startswith(("/admin/", "/api/admin/"))
            else "site"
        )
        if portal == "site":
            device_id, new_device_id = read_or_create_device_id(headers)
        else:
            device_id, new_device_id = device_id_from_headers(headers), False
        cookie_secure = (
            scope.get("scheme") == "https"
            or (
                identity.trusted_header
                and identity.via_tunnel in {"cloudflare", "ngrok"}
                and headers.get("x-forwarded-proto", "").split(",", 1)[0]
                .strip().lower() == "https"
            )
        )
        blocked = _is_client_blocked(client_ip)
        scope.setdefault("state", {})["network_identity"] = {
            "peer_ip": peer_ip,
            "forwarded_headers": {
                key: value for key, value in headers.items()
                if key in {
                    "cf-connecting-ip", "forwarded",
                    "x-forwarded-for", "x-real-ip",
                }
            },
            "client_ip": client_ip,
            "dest_ip": dest_ip,
            "interface_name": metadata["interface_name"],
            "network_type": metadata["network_type"],
            "ip_version": metadata["ip_version"],
            "via_tunnel": identity.via_tunnel,
            "tunnel_hostname": identity.tunnel_hostname,
            "country": country,
        }
        status_code = 500
        started = time.perf_counter()

        async def send_with_status(message):
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
                if new_device_id:
                    response_headers = list(message.get("headers", []))
                    response_headers.append((
                        b"set-cookie",
                        device_cookie_header(device_id, cookie_secure).encode("latin-1"),
                    ))
                    message = {**message, "headers": response_headers}
            await send(message)

        try:
            await self.application(scope, receive, send_with_status)
        finally:
            dashboard_request = is_admin and (
                path == "/admin"
                or path.startswith(("/admin/", "/api/admin/"))
            )
            if not dashboard_request and (
                source == "tunnel-internal"
                or not should_ignore_visitor_ip(client_ip)
            ):
                event = {
                    "timestamp": time.time(),
                    "peer_ip": peer_ip,
                    "client_ip": client_ip,
                    "dest_ip": dest_ip,
                    "dest_port": dest_port,
                    **metadata,
                    "method": scope.get("method", ""),
                    "path": path[:1000],
                    "query_string": query_string[:500],
                    "status_code": status_code,
                    "response_time_ms": (time.perf_counter() - started) * 1000,
                    "user_agent": headers.get("user-agent", "")[:500],
                    "username": username,
                    "is_admin": is_admin,
                    "portal": portal,
                    "blocked": blocked,
                    "behind_nat": is_gateway_address(client_ip),
                    "layer": "HTTP",
                    "via_tunnel": identity.via_tunnel,
                    "tunnel_hostname": identity.tunnel_hostname,
                    "country": country,
                    "source": source,
                    "device_id": device_id,
                }
                try:
                    analyze_access_event(event)
                except Exception:
                    logger.exception("Could not persist HTTP access telemetry for %s", path)


app.add_middleware(PublicRateLimitMiddleware)
app.add_middleware(RequestPolicyMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_origin_regex=settings.cors_origin_regex,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["Authorization", "Content-Type"],
)
app.add_middleware(AccessLoggingMiddleware)
app.add_middleware(RequestLoggingMiddleware)


app.include_router(site.router)
app.include_router(auth.router)
for route in (users.router, alerts.router, traffic.router, prevention.router,
              models.router, reports.router, access.router, system.router):
    app.include_router(route, dependencies=[Depends(admin_user)])
app.include_router(ws.router)
app.include_router(system.public_router)


@app.on_event("startup")
def startup() -> None:
    global started_at, lan_ip
    initialize_database()
    prune_request_logs()
    started_at = time.monotonic()
    start_inventory_monitor()
    lan_ip = print_startup_banner(settings.port)
    start_connection_monitor()
    start_packet_monitor()
    start_firewall_drop_monitor()


@app.on_event("shutdown")
def shutdown() -> None:
    stop_connection_monitor()
    stop_inventory_monitor()
    stop_firewall_drop_monitor()
    stop_packet_monitor()


@app.get("/api/admin/system/info")
def system_info(_: dict = Depends(admin_user)) -> dict:
    try:
        current_ip = get_lan_ip()
    except RuntimeError:
        current_ip = lan_ip
    return {
        "hostname": socket.gethostname(),
        "ip": current_ip,
        "port": settings.port,
        "uptime": max(0, int(time.monotonic() - started_at)),
    }


@app.get("/api/admin/system/interfaces")
def system_interfaces(_: dict = Depends(admin_user)) -> list[dict]:
    return get_interfaces(force=True)


@app.get("/api/health")
def health() -> dict:
    return {"status": "ok"}


@app.get("/api/access-status")
def access_status(request: Request) -> dict:
    client_ip = request.scope.get("state", {}).get("network_identity", {}).get("client_ip", "")
    return {
        "blocked": False,
        "ip": client_ip,
        "whitelisted": bool(
            client_ip and is_ip_whitelisted(client_ip, _host_addresses())
        ),
    }


@app.get("/api/whoami-debug")
def whoami_debug(request: Request) -> dict:
    if not settings.debug_whoami:
        raise HTTPException(status_code=404, detail="Who-am-I diagnostics are disabled")
    return request.scope.get("state", {}).get("network_identity", {})


if settings.frontend_dist.is_dir():
    assets = settings.frontend_dist / "assets"
    if assets.is_dir():
        app.mount("/assets", StaticFiles(directory=assets), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    def frontend(path: str) -> FileResponse:
        if path == "api" or path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found")
        requested = (settings.frontend_dist / path).resolve()
        if path and requested.is_file() and settings.frontend_dist.resolve() in requested.parents:
            return FileResponse(requested)
        index = settings.frontend_dist / "index.html"
        return FileResponse(index)


