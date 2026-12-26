"""Inspect local interfaces, TCP listeners, and network testing prerequisites."""
from pathlib import Path
import ipaddress
import os
import socket
import sys
from urllib.parse import urlsplit, unquote

import psutil

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.core.config import settings
from backend.app.services.network_inventory import get_interfaces, startup_interface_urls


def main() -> None:
    interfaces = get_interfaces(force=True)
    print("Network interfaces")
    for interface in interfaces:
        state = "up" if interface["is_up"] else "down"
        print(
            f"- {interface['name']} [{interface['network_type']}] {state} "
            f"IPv4={','.join(interface['ipv4']) or '-'} "
            f"IPv6={','.join(interface['ipv6']) or '-'} MAC={interface['mac'] or '-'}"
        )

    print("\nListening TCP ports")
    try:
        listeners = [
            item for item in psutil.net_connections(kind="inet")
            if item.status == psutil.CONN_LISTEN and item.laddr
        ]
        for item in sorted(listeners, key=lambda value: (value.laddr.port, value.laddr.ip)):
            print(f"- {item.laddr.ip}:{item.laddr.port}")
    except (psutil.AccessDenied, OSError):
        print("- OS denied listener enumeration; rerun with approved elevated privileges.")

    try:
        listeners = [
            item for item in psutil.net_connections(kind="inet")
            if item.status == psutil.CONN_LISTEN and item.laddr
            and item.laddr.port == settings.port
        ]
        listening_addresses = {item.laddr.ip for item in listeners}
        listener_check = ""
    except (psutil.AccessDenied, OSError) as exc:
        listening_addresses = set()
        listener_check = str(exc)

    print("\nInterface dashboard URLs and remote test commands")
    if listener_check:
        print(f"- Listener state unavailable: {listener_check}")
    urls = startup_interface_urls(settings.port)
    if not urls:
        print("- No active interface URLs were found.")
    for name, kind, url in urls:
        host = urlsplit(url).hostname or ""
        address = unquote(host.split("%25", 1)[0])
        parsed_address = ipaddress.ip_address(address.split("%", 1)[0])
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        wildcard = "::" if family == socket.AF_INET6 else "0.0.0.0"
        listening = (
            wildcard in listening_addresses
            or address in listening_addresses
        )
        base_url = url.rsplit("/admin", 1)[0]
        ping = (
            f'ping -n 2 "{address}"'
            if os.name == "nt"
            else f'ping -c 2 "{address}"'
        )
        curl = f'curl.exe -v "{base_url}/api/health"' if os.name == "nt" else f'curl -v "{base_url}/api/health"'
        print(
            f"- {name} [{kind}] {url} "
            f"(up=yes, listening_on_{settings.port}={'yes' if listening else 'no/unknown'}, "
            f"remote_testable={'no' if parsed_address.is_loopback or parsed_address.is_link_local else 'yes'})"
        )
        print(f"  From the other authorized machine: {ping}")
        print(f"  From the other authorized machine: {curl}")
        if settings.debug_whoami:
            print(f'  Verify the observed source: curl -v "{base_url}/api/whoami-debug"')

    print("\nChecklist")
    for item in (
        "Confirm the host firewall allows TCP/8000 on the active profile and interface.",
        "Confirm the client route and subnet reach the host interface.",
        "Set TRUSTED_PROXIES only to actual reverse-proxy CIDRs.",
        "Use Bridged or Host-Only networking if NAT hides the client source.",
        "Run Scapy capture with OS-approved packet-capture privileges.",
        "Enable firewall-drop logging only after reviewing its effect and log volume.",
    ):
        print(f"- {item}")


if __name__ == "__main__":
    main()
