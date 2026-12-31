"""Asynchronously inspect the local ARP neighbor cache without blocking requests."""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import logging
import re
import shutil
import subprocess
import threading

from backend.app.core.network import normalize_ip

logger = logging.getLogger(__name__)
_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="neighbor-cache")
_lock = threading.Lock()
_cache: dict[str, str | None] = {}
_pending: set[str] = set()
_MAC = re.compile(r"(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}", re.I)


def _read_arp_table() -> dict[str, str]:
    command = shutil.which("arp")
    if not command:
        return {}
    try:
        result = subprocess.run(
            [command, "-a"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.debug("Could not read the local ARP cache: %s", exc)
        return {}
    found = {}
    for line in result.stdout.splitlines():
        ip_match = re.search(r"\(([^)]+)\)|\b(\d{1,3}(?:\.\d{1,3}){3})\b", line)
        mac_match = _MAC.search(line)
        if ip_match and mac_match:
            address = normalize_ip(ip_match.group(1) or ip_match.group(2))
            found[address] = mac_match.group(0).replace("-", ":").lower()
    return found


def _lookup(address: str) -> None:
    entry = _read_arp_table().get(address)
    with _lock:
        _cache[address] = entry
        _pending.discard(address)


def clear_cached(address: str) -> None:
    address = normalize_ip(address)
    with _lock:
        _cache.pop(address, None)
        _pending.discard(address)


def resolve_mac_cached(address: str) -> str | None:
    address = normalize_ip(address)
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return None
    if not parsed.is_private and not parsed.is_link_local:
        return None
    with _lock:
        if address not in _cache and address not in _pending:
            _pending.add(address)
            _executor.submit(_lookup, address)
        return _cache.get(address)
