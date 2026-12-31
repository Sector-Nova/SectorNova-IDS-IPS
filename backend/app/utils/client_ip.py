"""Resolve client identity only when the immediate socket peer is trusted."""
from dataclasses import dataclass
import ipaddress
import os
from urllib.parse import urlsplit

from backend.app.core.network import normalize_ip


@dataclass(frozen=True)
class ClientIdentity:
    peer_ip: str
    client_ip: str
    via_tunnel: str
    tunnel_hostname: str
    trusted_header: bool


def _trusted_peer(peer_ip: str, trusted_proxies: set[str]) -> bool:
    try:
        peer = ipaddress.ip_address(normalize_ip(peer_ip))
    except ValueError:
        return False
    for candidate in trusted_proxies:
        try:
            if peer in ipaddress.ip_network(candidate, strict=False):
                return True
        except ValueError:
            continue
    return False


def _header_ip(value: str) -> str | None:
    candidate = value.strip()
    if not candidate:
        return None
    if candidate.startswith("[") and "]" in candidate:
        candidate = candidate[1:candidate.index("]")]
    elif candidate.count(":") == 1 and "." in candidate:
        candidate = candidate.rsplit(":", 1)[0]
    normalized = normalize_ip(candidate)
    try:
        return str(ipaddress.ip_address(normalized))
    except ValueError:
        return None


def _mode_headers(mode: str) -> tuple[str, ...]:
    if mode in {"direct", "tailscale"}:
        return ()
    configured = [
        header.strip().lower()
        for header in os.getenv("CLIENT_IP_HEADER", "").split(",")
        if header.strip()
    ]
    if mode == "cloudflare":
        # Cloudflare Tunnel injects CF-Connecting-IP; only trust it in
        # Cloudflare mode (and only from a trusted proxy peer below).
        headers = ["cf-connecting-ip"]
        headers.extend(
            header for header in configured
            if header in {"x-forwarded-for", "x-real-ip"}
        )
        if "x-forwarded-for" not in headers:
            headers.append("x-forwarded-for")
        return tuple(headers)
    if mode == "ngrok":
        return ("x-forwarded-for",)
    return tuple(configured)


def resolve_client_identity(
    peer_ip: str,
    headers: dict[str, str] | str,
    trusted_proxies: set[str],
    tunnel_mode: str | None = None,
) -> ClientIdentity:
    peer = normalize_ip(peer_ip)
    mode = (tunnel_mode or os.getenv("TUNNEL_MODE", "direct")).lower()
    normalized_headers = (
        {"x-forwarded-for": headers}
        if isinstance(headers, str)
        else {key.lower(): value for key, value in headers.items()}
    )
    if not _trusted_peer(peer, trusted_proxies):
        via = "tailscale" if mode == "tailscale" and _is_tailscale(peer) else "direct"
        return ClientIdentity(peer, peer, via, "", False)

    client_ip = None
    used_header = ""
    for header in _mode_headers(mode):
        if header == "cf-connecting-ip" and mode != "cloudflare":
            continue
        value = normalized_headers.get(header, "")
        candidates = value.split(",") if header == "x-forwarded-for" else [value]
        for candidate in candidates:
            parsed_candidate = _header_ip(candidate)
            if parsed_candidate and (
                header != "x-forwarded-for"
                or not _trusted_peer(parsed_candidate, trusted_proxies)
            ):
                client_ip = parsed_candidate
                used_header = header
                break
        if client_ip:
            break
    if not client_ip:
        return ClientIdentity(
            peer,
            peer,
            "tailscale" if mode == "tailscale" and _is_tailscale(peer) else "direct",
            "",
            False,
        )

    if mode == "cloudflare" and used_header in {
        "cf-connecting-ip", "x-forwarded-for",
    }:
        via_tunnel = "cloudflare"
    elif mode == "ngrok" and used_header == "x-forwarded-for":
        via_tunnel = "ngrok"
    else:
        via_tunnel = "direct"
    host = normalized_headers.get("host", "")
    hostname = urlsplit(f"//{host}").hostname or ""
    return ClientIdentity(peer, client_ip, via_tunnel, hostname, True)


def _is_tailscale(address: str) -> bool:
    try:
        return ipaddress.ip_address(address) in ipaddress.ip_network("100.64.0.0/10")
    except ValueError:
        return False


def request_client_ip(request: object) -> str:
    """Resolve the client IP of an HTTP request consistently with the middleware."""
    from backend.app.core.config import settings

    scope = getattr(request, "scope", {}) or {}
    state = scope.get("state") or {}
    identity = state.get("network_identity") if isinstance(state, dict) else None
    if isinstance(identity, dict) and identity.get("client_ip"):
        return identity["client_ip"]
    client = getattr(request, "client", None)
    peer_ip = getattr(client, "host", None) or (client[0] if client else "unknown")
    raw_headers = getattr(request, "headers", {}) or {}
    headers = {str(key).lower(): str(value) for key, value in dict(raw_headers).items()}
    return resolve_client_identity(
        peer_ip, headers, settings.trusted_proxies, settings.tunnel_mode
    ).client_ip


def websocket_client_ip(websocket: object) -> str:
    """Resolve the client IP of a WebSocket connection consistently with HTTP."""
    from backend.app.core.config import settings

    client = getattr(websocket, "client", None)
    peer_ip = getattr(client, "host", None) or (client[0] if client else "unknown")
    raw_headers = getattr(websocket, "headers", {}) or {}
    headers = {str(key).lower(): str(value) for key, value in dict(raw_headers).items()}
    return resolve_client_identity(
        peer_ip, headers, settings.trusted_proxies, settings.tunnel_mode
    ).client_ip


