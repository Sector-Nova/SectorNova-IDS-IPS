"""Non-blocking, process-local reverse-DNS cache for public visitor addresses."""
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import logging
import socket
import threading

from backend.app.core.network import normalize_ip

logger = logging.getLogger(__name__)
_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="visitor-dns")
_lock = threading.Lock()
_cache: dict[str, str | None] = {}
_pending: set[str] = set()


def _lookup(address: str) -> None:
    try:
        hostname = socket.gethostbyaddr(address)[0]
    except (OSError, socket.herror):
        hostname = None
    with _lock:
        _cache[address] = hostname
        _pending.discard(address)


def clear_cached(address: str) -> None:
    address = normalize_ip(address)
    with _lock:
        _cache.pop(address, None)
        _pending.discard(address)


def resolve_cached(address: str) -> str | None:
    address = normalize_ip(address)
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return None
    if not parsed.is_global:
        return None
    with _lock:
        if address not in _cache and address not in _pending:
            _pending.add(address)
            _executor.submit(_lookup, address)
        return _cache.get(address)
