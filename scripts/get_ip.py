"""Print the main system's selected LAN IPv4 address."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.core.network import get_lan_ip


def main() -> None:
    try:
        print(get_lan_ip())
    except RuntimeError as exc:
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()
