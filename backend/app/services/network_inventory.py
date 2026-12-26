"""Refreshable inventory of host interfaces and source/destination classification."""
import ipaddress
import logging
import re
import socket
import threading
import time
from urllib.parse import quote

import psutil

from backend.app.core.config import settings
from backend.app.core.network import normalize_ip

logger = logging.getLogger(__name__)
REFRESH_SECONDS = 30
_lock = threading.Lock()
_interfaces: list[dict] = []
_last_scan = 0.0
_refresh_thread: threading.Thread | None = None
_stop = threading.Event()


def _interface_type(name: str, addresses: list[dict]) -> str:
    lowered = name.lower()
    ips = [item["ip"] for item in addresses if item["family"] in {"IPv4", "IPv6"}]
    if any(ipaddress.ip_address(ip).is_loopback for ip in ips):
        if all(ipaddress.ip_address(ip).is_loopback for ip in ips):
            return "loopback"
    if any(token in lowered for token in ("docker", "br-", "veth", "container")):
        return "docker"
    if any(token in lowered for token in ("tun", "tap", "wg", "ppp", "vpn", "tailscale")):
        return "vpn"
    if any(token in lowered for token in ("vboxnet", "vmnet", "host-only", "hostonly")):
        return "vm-host-only"
    if any(token in lowered for token in ("virbr", "vmnat", "nat")):
        return "vm-nat"
    if any(token in lowered for token in ("wifi", "wi-fi", "wlan", "wireless", "wl")):
        return "wifi"
    if any(token in lowered for token in ("ethernet", "eth", "enp", "ens")):
        return "ethernet"
    if any(token in lowered for token in ("bridge", "br")):
        return "vm-bridged"
    if any(
        ipaddress.ip_address(ip).is_link_local
        for ip in ips
        if not ipaddress.ip_address(ip).is_loopback
    ):
        return "link-local"
    if any(
        not ipaddress.ip_address(ip).is_private
        and not ipaddress.ip_address(ip).is_loopback
        and not ipaddress.ip_address(ip).is_link_local
        for ip in ips
    ):
        return "public"
    return "lan"


def scan_interfaces() -> list[dict]:
    addresses = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    result: list[dict] = []
    for name, entries in addresses.items():
        converted = []
        for item in entries:
            family = item.family
            if family == socket.AF_INET:
                family_name = "IPv4"
                ip = item.address
            elif family == socket.AF_INET6:
                family_name = "IPv6"
                ip = normalize_ip(item.address)
            elif getattr(psutil, "AF_LINK", object()) == family or family == getattr(socket, "AF_LINK", None):
                family_name = "MAC"
                ip = item.address
            else:
                continue
            converted.append({
                "family": family_name,
                "ip": ip,
                "netmask": item.netmask,
                "broadcast": item.broadcast,
                "ptp": item.ptp,
            })
        stat = stats.get(name)
        converted_type = _interface_type(name, converted)
        result.append({
            "name": name,
            "addresses": converted,
            "ipv4": [item["ip"] for item in converted if item["family"] == "IPv4"],
            "ipv6": [item["ip"] for item in converted if item["family"] == "IPv6"],
            "mac": next((item["ip"] for item in converted if item["family"] == "MAC"), None),
            "is_up": bool(stat and stat.isup),
            "network_type": converted_type,
            "mtu": stat.mtu if stat else None,
            "speed_mbps": stat.speed if stat else None,
        })
    return result


def get_interfaces(force: bool = False) -> list[dict]:
    global _interfaces, _last_scan
    with _lock:
        if force or not _interfaces or time.monotonic() - _last_scan >= REFRESH_SECONDS:
            _interfaces = scan_interfaces()
            _last_scan = time.monotonic()
        return [dict(item) for item in _interfaces]


def start_inventory_monitor() -> None:
    global _refresh_thread
    if _refresh_thread and _refresh_thread.is_alive():
        return
    _stop.clear()

    def refresh_loop() -> None:
        while not _stop.wait(REFRESH_SECONDS):
            try:
                get_interfaces(force=True)
            except (OSError, RuntimeError) as exc:
                logger.warning("Network interface inventory refresh failed: %s", exc)

    get_interfaces(force=True)
    _refresh_thread = threading.Thread(
        target=refresh_loop, name="network-inventory", daemon=True
    )
    _refresh_thread.start()


def stop_inventory_monitor() -> None:
    _stop.set()
    if _refresh_thread and _refresh_thread.is_alive():
        _refresh_thread.join(timeout=2)


def interface_for_ip(address: str) -> dict | None:
    normalized = normalize_ip(address)
    try:
        target = ipaddress.ip_address(normalized)
    except ValueError:
        return None
    for interface in get_interfaces():
        for record in interface["addresses"]:
            if record["family"] not in {"IPv4", "IPv6"} or not record["netmask"]:
                continue
            try:
                network = ipaddress.ip_interface(
                    f'{record["ip"]}/{record["netmask"]}'
                ).network
            except ValueError:
                continue
            if target in network:
                return interface
    return None


def classify_address(address: str, interface_name: str | None = None) -> tuple[str, int | None]:
    normalized = normalize_ip(address)
    try:
        parsed = ipaddress.ip_address(normalized)
    except ValueError:
        return "unknown", None
    if parsed.is_loopback:
        return "loopback", parsed.version
    if parsed.is_link_local:
        return "link-local", parsed.version
    tailscale_subnet = ipaddress.ip_network("100.64.0.0/10")
    if (
        settings.tunnel_mode == "tailscale"
        and parsed.version == 4
        and parsed in tailscale_subnet
        and any(
            interface["network_type"] == "vpn"
            and "tailscale" in interface["name"].lower()
            for interface in get_interfaces()
        )
    ):
        return "vpn", parsed.version
    if is_gateway_address(normalized):
        return "vm-nat", parsed.version
    if interface_name:
        interface = next(
            (item for item in get_interfaces() if item["name"] == interface_name),
            None,
        )
        if interface and interface["network_type"] in {
            "docker", "vpn", "vm-host-only", "vm-nat", "vm-bridged",
        }:
            return interface["network_type"], parsed.version
    for interface in get_interfaces():
        for record in interface["addresses"]:
            if record["family"] not in {"IPv4", "IPv6"} or not record["netmask"]:
                continue
            try:
                subnet = ipaddress.ip_interface(
                    f'{record["ip"]}/{record["netmask"]}'
                ).network
            except ValueError:
                continue
            if parsed.version == subnet.version and parsed in subnet:
                if interface["network_type"] in {
                    "docker", "vpn", "vm-host-only", "vm-nat", "vm-bridged",
                }:
                    return interface["network_type"], parsed.version
                return "lan", parsed.version
    return "other-subnet", parsed.version


def server_ip_to_interface(address: str) -> dict | None:
    normalized = normalize_ip(address)
    for interface in get_interfaces():
        if normalized in interface["ipv4"] or normalized in interface["ipv6"]:
            return interface
    return None


def describe_connection(client_ip: str, dest_ip: str) -> dict:
    client_ip = normalize_ip(client_ip)
    dest_ip = normalize_ip(dest_ip)
    interface = server_ip_to_interface(dest_ip)
    source_interface = interface_for_ip(client_ip)
    network_type, version = classify_address(
        client_ip,
        source_interface["name"] if source_interface else None,
    )
    return {
        "interface_name": interface["name"] if interface else "",
        "network_type": network_type,
        "ip_version": version,
    }


def is_gateway_address(address: str) -> bool:
    normalized = normalize_ip(address)
    if normalized in settings.known_nat_gateways:
        return True
    try:
        parsed = ipaddress.ip_address(normalized)
    except ValueError:
        return False
    if parsed.version == 4 and (
        parsed in ipaddress.ip_network("10.0.2.0/24")
        or (
            re.fullmatch(r"192\.168\.\d{1,3}\.1", normalized)
            and all(int(part) <= 255 for part in normalized.split("."))
        )
    ):
        return True
    return any(
        normalized in interface["ipv4"] + interface["ipv6"]
        and interface["network_type"] in {"docker", "vm-nat"}
        for interface in get_interfaces()
    )


def should_ignore_visitor_ip(address: str) -> bool:
    """Return true for local, non-routable, host, or broadcast addresses."""
    normalized = normalize_ip(address)
    try:
        parsed = ipaddress.ip_address(normalized)
    except ValueError:
        return False
    if (
        parsed.is_unspecified
        or parsed.is_loopback
        or parsed.is_link_local
        or parsed.is_multicast
    ):
        return True
    for interface in get_interfaces():
        for record in interface["addresses"]:
            if normalized == record["ip"]:
                return True
            if record["family"] == "IPv4" and record.get("broadcast") == normalized:
                return True
    return False


def is_admin_address_allowed(address: str) -> bool:
    normalized = normalize_ip(address)
    try:
        target = ipaddress.ip_address(normalized)
    except ValueError:
        return False
    if target.is_loopback:
        return True

    allowlist = set(settings.admin_allowed_cidrs) | set(settings.admin_ips)
    for candidate in allowlist:
        try:
            if target in ipaddress.ip_network(candidate, strict=False):
                return True
        except ValueError:
            continue

    interfaces = get_interfaces()
    tailscale_enabled = any(
        interface["network_type"] == "vpn"
        and "tailscale" in interface["name"].lower()
        for interface in interfaces
    )
    if tailscale_enabled and target in ipaddress.ip_network("100.64.0.0/10"):
        return True

    for interface in interfaces:
        for record in interface["addresses"]:
            if record["family"] not in {"IPv4", "IPv6"} or not record["netmask"]:
                continue
            try:
                subnet = ipaddress.ip_interface(
                    f'{record["ip"]}/{record["netmask"]}'
                ).network
            except ValueError:
                continue
            if target.version != subnet.version or target not in subnet:
                continue
            if target.is_private or interface["network_type"] == "vpn":
                return True
    return False


def startup_interface_urls(port: int) -> list[tuple[str, str, str]]:
    entries = []
    for interface in get_interfaces(force=True):
        if not interface["is_up"]:
            continue
        for address in interface["ipv4"] + interface["ipv6"]:
            parsed = ipaddress.ip_address(address)
            if parsed.is_unspecified:
                continue
            if parsed.version == 6 and parsed.is_link_local:
                scoped_address = f"{address}%25{quote(interface['name'], safe='')}"
                display_host = f"[{scoped_address}]"
            else:
                display_host = f"[{address}]" if parsed.version == 6 else address
            entries.append((
                interface["name"],
                interface["network_type"],
                f"http://{display_host}:{port}/admin",
            ))
    return entries
