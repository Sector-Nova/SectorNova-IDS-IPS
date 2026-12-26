"""Create a few learner accounts with one-time random passwords."""
from pathlib import Path
import secrets
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app.core.security import hash_password
from backend.app.db.database import add_user, get_user


def main() -> None:
    for username in ("learner-demo-1", "learner-demo-2", "learner-demo-3"):
        if get_user(username):
            print(f"{username}: already exists; no changes made.")
            continue
        password = secrets.token_urlsafe(24)
        add_user(username, hash_password(password), "user")
        print(f"Created {username} with one-time password: {password}")


if __name__ == "__main__":
    main()
