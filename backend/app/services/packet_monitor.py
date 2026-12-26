"""Optional Scapy packet observer for authorized host-side monitoring."""
import logging
import threading
import time

from backend.app.core.config import settings
from backend.app.core.network import normalize_ip
from backend.app.db.database import is_ip_blocked
from backend.app.services.access_analyzer import analyze_visitor_event
from backend.app.services.network_inventory import (
    describe_connection,
    get_interfaces,
    is_gateway_address,
)
from backend.app.utils.client_ip import resolve_client_identity
from backend.app.utils.geoip import country_for_ip

logger = logging.getLogger(__name__)
_sniffer = None
_thread: threading.Thread | None = None
_stop = threading.Event()


def _host_addresses() -> set[str]:
    addresses = set()
    for interface in get_interfaces():
        addresses.update(interface["ipv4"])
        addresses.update(interface["ipv6"])
    return addresses


def _capture_interfaces() -> list[str] | None:
    if not settings.scapy_interfaces:
        return None
    selected = list(settings.scapy_interfaces)
    if settings.tunnel_mode == "tailscale":
        selected.extend(
            interface["name"]
            for interface in get_interfaces()
            if interface["network_type"] == "vpn"
            and "tailscale" in interface["name"].lower()
            and interface["name"] not in selected
        )
    return selected


def process_packet(packet: object, scapy_layers: tuple, timestamp: float | None = None) -> dict | None:
    IP, IPv6, TCP, UDP, ICMP = scapy_layers
    if IP in packet:
        source = packet[IP].src
        destination = packet[IP].dst
        version = 4
    elif IPv6 in packet:
        source = packet[IPv6].src
        destination = packet[IPv6].dst
        version = 6
    else:
        return None
    destination = normalize_ip(destination)
    source = normalize_ip(source)
    if destination not in _host_addresses():
        return None

    if TCP in packet:
        tcp = packet[TCP]
        if not int(tcp.flags) & 0x02:
            return None
        dest_port = int(tcp.dport)
    elif UDP in packet:
        dest_port = int(packet[UDP].dport)
    elif ICMP in packet or any(
        layer.__class__.__name__.startswith("ICMPv6")
        for layer in packet.layers()
    ):
        dest_port = 0
    else:
        return None

    metadata = describe_connection(source, destination)
    identity = resolve_client_identity(
        source, {}, settings.trusted_proxies, settings.tunnel_mode
    )
    if identity.via_tunnel == "tailscale":
        metadata["network_type"] = "vpn"
    event = {
        "timestamp": timestamp or time.time(),
        "peer_ip": source,
        "client_ip": source,
        "dest_ip": destination,
        "dest_port": dest_port,
        "interface_name": metadata["interface_name"],
        "network_type": metadata["network_type"],
        "ip_version": version,
        "via_tunnel": identity.via_tunnel,
        "country": country_for_ip(source),
        "layer": "PACKET",
        "blocked": is_ip_blocked(source),
        "behind_nat": is_gateway_address(source),
        "details": "Inbound TCP SYN/UDP/ICMP packet",
    }
    analyze_visitor_event(event)
    return event


def start_packet_monitor() -> None:
    global _sniffer, _thread
    if not settings.scapy_capture_enabled:
        logger.info("Scapy packet capture is disabled by SCAPY_CAPTURE.")
        return
    if _thread and _thread.is_alive():
        return
    try:
        from scapy.all import ICMP, IP, IPv6, TCP, UDP, sniff
        from scapy.error import Scapy_Exception
    except ImportError:
        logger.warning("Scapy is not installed; packet-layer monitoring is unavailable.")
        return

    layers = (IP, IPv6, TCP, UDP, ICMP)
    capture_interfaces = _capture_interfaces()

    def run() -> None:
        try:
            while not _stop.is_set():
                _sniffer = sniff(
                    iface=capture_interfaces,
                    filter="tcp or udp or icmp or icmp6",
                    prn=lambda packet: _safe_process(packet, layers),
                    store=False,
                    timeout=1,
                )
        except (OSError, PermissionError, RuntimeError, Scapy_Exception) as exc:
            logger.warning(
                "Scapy capture could not start; interface privileges or capture backend may be missing: %s",
                exc,
            )

    _stop.clear()
    _thread = threading.Thread(target=run, name="packet-monitor", daemon=True)
    _thread.start()
    logger.info("Scapy packet observer starting on %s", capture_interfaces or "all available interfaces")


def stop_packet_monitor() -> None:
    _stop.set()
    if _thread and _thread.is_alive():
        _thread.join(timeout=2)


def _safe_process(packet: object, layers: tuple) -> None:
    try:
        process_packet(packet, layers)
    except (AttributeError, OSError, TypeError, ValueError) as exc:
        logger.debug("Ignoring malformed captured packet: %s", exc)
