"""Password hashing and signed access tokens."""
from datetime import datetime, timedelta, timezone
import time

import bcrypt
from jose import JWTError, jwt

from backend.app.core.config import settings

ALGORITHM = "HS256"
COMMON_WEAK_PASSWORDS = {
    "password12345",
    "changeme12345",
    "admin12345678",
    "sector nova",
    "sectornova123",
}


def validate_password_strength(password: str) -> str:
    if len(password) < 12:
        raise ValueError("Password must contain at least 12 characters.")
    if len(password.encode("utf-8")) > 72:
        raise ValueError("Password must be no more than 72 UTF-8 bytes for bcrypt.")
    classes = sum((
        any(character.islower() for character in password),
        any(character.isupper() for character in password),
        any(character.isdigit() for character in password),
        any(not character.isalnum() for character in password),
    ))
    if classes < 3 or password.casefold() in COMMON_WEAK_PASSWORDS:
        raise ValueError(
            "Use at least three of lowercase, uppercase, digits, and symbols; "
            "avoid common passwords."
        )
    return password


def hash_password(password: str) -> str:
    encoded = password.encode("utf-8")
    if len(encoded) > 72:
        raise ValueError("Passwords must be no more than 72 UTF-8 bytes for bcrypt.")
    return bcrypt.hashpw(encoded, bcrypt.gensalt()).decode("ascii")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        encoded = password.encode("utf-8")
        if len(encoded) > 72:
            return False
        return bcrypt.checkpw(encoded, password_hash.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError):
        return False


def create_access_token(subject: str, audience: str = "admin") -> str:
    if audience not in {"admin", "site"}:
        raise ValueError("Unsupported token audience.")
    expires = datetime.now(timezone.utc) + timedelta(
        minutes=settings.jwt_access_token_minutes
    )
    return jwt.encode(
        {
            "sub": subject,
            "aud": audience,
            "iat": time.time(),
            "exp": expires,
        },
        settings.jwt_secret_key,
        algorithm=ALGORITHM,
    )


def token_issued_at(token: str) -> float | None:
    """Return the issued-at timestamp from a token without trusting it for auth."""
    try:
        claims = jwt.get_unverified_claims(token)
        value = claims.get("iat")
        return float(value) if value is not None else None
    except (JWTError, TypeError, ValueError):
        return None


def decode_access_token(token: str, audience: str = "admin") -> str | None:
    try:
        claims = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[ALGORITHM],
            audience=audience,
        )
        subject = claims.get("sub")
        return str(subject) if subject else None
    except JWTError:
        return None
