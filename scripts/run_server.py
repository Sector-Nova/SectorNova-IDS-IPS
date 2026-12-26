"""Start Uvicorn with separate IPv4 and IPv6 wildcard sockets."""
import logging
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import uvicorn

from backend.app.core.config import settings


def build_listeners(port: int) -> list[socket.socket]:
    listeners: list[socket.socket] = []
    errors = []
    for family, address in (
        (socket.AF_INET6, ("::", port)),
        (socket.AF_INET, ("0.0.0.0", port)),
    ):
        listener = socket.socket(family, socket.SOCK_STREAM)
        try:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            listener.bind(address)
            listener.listen(socket.SOMAXCONN)
            listener.setblocking(False)
            listeners.append(listener)
        except OSError as exc:
            errors.append(f"{address[0]}: {exc}")
            listener.close()
    if not listeners:
        raise OSError("Could not bind an IPv4 or IPv6 listener: " + "; ".join(errors))
    for error in errors:
        logging.getLogger(__name__).warning("Listener unavailable: %s", error)
    return listeners


def main() -> None:
    listeners = build_listeners(settings.port)
    try:
        config = uvicorn.Config(
            "backend.app.main:app",
            host="0.0.0.0",
            port=settings.port,
            log_level="info",
            proxy_headers=False,
        )
        uvicorn.Server(config).run(sockets=listeners)
    finally:
        for listener in listeners:
            listener.close()


if __name__ == "__main__":
    main()
