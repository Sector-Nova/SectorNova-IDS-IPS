"""LAN address detection and startup banner."""
import ipaddress
import os
import socket


def normalize_ip(address: str) -> str:
    value = address.strip()
    if value.startswith("[") and "]" in value:
        value = value[1:value.index("]")]
    if "%" in value:
        value = value.split("%", 1)[0]
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        return address
    if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped:
        return str(parsed.ipv4_mapped)
    return str(parsed)


def resolve_client_ip(
    peer_ip: str,
    headers: dict[str, str] | str,
    trusted_proxy_ips: set[str],
) -> str:
    from backend.app.utils.client_ip import resolve_client_identity

    return resolve_client_identity(
        peer_ip, headers, trusted_proxy_ips
    ).client_ip


def _usable_ipv4(address: str) -> bool:
    try:
        parsed = ipaddress.ip_address(address)
        return (
            parsed.version == 4
            and not parsed.is_loopback
            and not parsed.is_link_local
            and not parsed.is_unspecified
        )
    except ValueError:
        return False


def _interface_ip(interface: str) -> str | None:
    try:
        import psutil
    except ImportError as exc:
        raise RuntimeError("Install psutil to select a network interface with INTERFACE.") from exc
    addresses = psutil.net_if_addrs().get(interface)
    if addresses is None:
        raise RuntimeError(f"INTERFACE {interface!r} was not found.")
    for address in addresses:
        if address.family == socket.AF_INET and _usable_ipv4(address.address):
            return address.address
    raise RuntimeError(f"INTERFACE {interface!r} has no usable IPv4 address.")


def get_lan_ip() -> str:
    interface = os.getenv("INTERFACE")
    if interface:
        address = _interface_ip(interface)
        if address:
            return address
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 80))
        address = sock.getsockname()[0]
        if _usable_ipv4(address):
            return address
    except OSError:
        pass
    finally:
        sock.close()

    try:
        import psutil
    except ImportError as exc:
        raise RuntimeError(
            "Could not determine LAN IP; install psutil or set INTERFACE."
        ) from exc
    for addresses in psutil.net_if_addrs().values():
        for address in addresses:
            if address.family == socket.AF_INET and _usable_ipv4(address.address):
                return address.address
    raise RuntimeError("No usable LAN IPv4 address was found.")


def print_startup_banner(port: int) -> str:
    from backend.app.services.network_inventory import get_interfaces, startup_interface_urls
    from backend.app.services.tunnel_manager import public_access_status

    urls = startup_interface_urls(port)
    tunnel = public_access_status()
    try:
        address = get_lan_ip()
    except RuntimeError:
        address = next(
            (
                item["ipv6"][0]
                for item in get_interfaces()
                if item["is_up"] and item["ipv6"]
            ),
            "127.0.0.1",
        )
    learning_host = f"[{address}]" if ":" in address else address
    print(
        "\n"
        "==============================================\n"
        " SectorNova Security System is LIVE\n"
        f" Learning site : http://{learning_host}:{port}\n"
        f" Tunnel mode : {os.getenv('TUNNEL_MODE', 'direct')}\n"
        + f" Tunnel status : {'running' if tunnel['running'] else 'down'}\n"
        + (f" Public Access URL : {tunnel['public_url']}\n" if tunnel["public_url"] else "")
        + (
            " Public tunnel is ON. Anyone with the URL can reach the Academy.\n"
            if tunnel["running"] and tunnel["mode"] in {"cloudflare", "ngrok"}
            else ""
        )
        + " Admin portal reachable on:\n"
        + "".join(
            f"  {name} ({kind})  {url}\n"
            for name, kind, url in urls
        )
        + "==============================================\n",
        flush=True,
    )
    return address
