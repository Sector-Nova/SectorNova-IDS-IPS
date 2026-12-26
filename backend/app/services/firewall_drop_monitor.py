"""Read Linux kernel drop logs written by the optional firewall logging helper."""
import logging
import re
import shutil
import subprocess
import threading
import time

from backend.app.core.network import normalize_ip
from backend.app.services.access_analyzer import analyze_visitor_event
from backend.app.services.network_inventory import describe_connection, is_gateway_address

logger = logging.getLogger(__name__)
_stop = threading.Event()
_thread: threading.Thread | None = None
_DROP_FIELDS = re.compile(
    r"SECTORNOVA-DROP.*?\bSRC=(?P<src>[0-9a-fA-F:.]+)\s+"
    r"DST=(?P<dst>[0-9a-fA-F:.]+).*?"
    r"(?:DPT=(?P<dpt>\d+))?",
)


def parse_drop_line(line: str, timestamp: float | None = None) -> dict | None:
    match = _DROP_FIELDS.search(line)
    if not match:
        return None
    source = normalize_ip(match.group("src"))
    destination = normalize_ip(match.group("dst"))
    dest_port = int(match.group("dpt") or 0)
    metadata = describe_connection(source, destination)
    return {
        "timestamp": timestamp or time.time(),
        "peer_ip": source,
        "client_ip": source,
        "dest_ip": destination,
        "dest_port": dest_port,
        "interface_name": metadata["interface_name"],
        "network_type": metadata["network_type"],
        "ip_version": metadata["ip_version"],
        "layer": "FIREWALL-DROP",
        "blocked": True,
        "behind_nat": is_gateway_address(source),
        "details": line[:1000],
    }


def _process_line(line: str) -> None:
    event = parse_drop_line(line)
    if event:
        event["blocked"] = True
        analyze_visitor_event(event)


def start_firewall_drop_monitor() -> None:
    global _thread
    if _thread and _thread.is_alive():
        return
    if not shutil.which("journalctl"):
        logger.info("journald drop-log monitor unavailable; firewall events need journalctl or a configured log reader.")
        return
    _stop.clear()

    def monitor() -> None:
        while not _stop.is_set():
            try:
                result = subprocess.run(
                    ["journalctl", "-k", "--since", "2 seconds ago", "--no-pager", "-o", "cat"],
                    capture_output=True,
                    text=True,
                    timeout=4,
                    check=False,
                )
                if result.returncode:
                    logger.warning("Cannot read kernel journal for firewall drops: %s", result.stderr.strip())
                else:
                    for line in result.stdout.splitlines():
                        if "SECTORNOVA-DROP" in line:
                            _process_line(line)
            except (OSError, subprocess.TimeoutExpired) as exc:
                logger.warning("Kernel drop-log polling failed: %s", exc)
            _stop.wait(2)

    _thread = threading.Thread(target=monitor, name="firewall-drop-monitor", daemon=True)
    _thread.start()


def stop_firewall_drop_monitor() -> None:
    _stop.set()
