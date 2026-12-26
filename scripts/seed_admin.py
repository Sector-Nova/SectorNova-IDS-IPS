"""Create the first local administrator; existing users are never overwritten."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.core.config import settings
from backend.app.core.security import hash_password
from backend.app.db.database import create_admin_if_missing


def main() -> None:
    created = create_admin_if_missing(
        settings.admin_username,
        hash_password(settings.admin_password),
    )
    if created:
        print(f"Created administrator {settings.admin_username!r}; use the credentials configured in .env.")
    else:
        print(f"Administrator {settings.admin_username!r} already exists; no changes made.")


if __name__ == "__main__":
    main()
