"""First-party browser device identifier stored in a visitor cookie."""
from collections.abc import Mapping
import re
import uuid

from http.cookies import CookieError, SimpleCookie

DEVICE_COOKIE_NAME = "sectornova_device_id"
DEVICE_COOKIE_MAX_AGE = 365 * 24 * 60 * 60
_DEVICE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


def valid_device_id(value: str | None) -> str:
    candidate = (value or "").strip()
    return candidate if _DEVICE_ID_PATTERN.fullmatch(candidate) else ""


def device_id_from_headers(headers: Mapping[str, str]) -> str:
    cookie_header = ""
    for key, value in headers.items():
        if key.lower() == "cookie":
            cookie_header = value
            break
    if not cookie_header:
        return ""
    cookies = SimpleCookie()
    try:
        cookies.load(cookie_header)
    except CookieError:
        return ""
    morsel = cookies.get(DEVICE_COOKIE_NAME)
    return valid_device_id(morsel.value if morsel else "")


def read_or_create_device_id(headers: Mapping[str, str]) -> tuple[str, bool]:
    existing = device_id_from_headers(headers)
    if existing:
        return existing, False
    return uuid.uuid4().hex, True


def device_cookie_header(device_id: str, secure: bool = False) -> str:
    parts = [
        f"{DEVICE_COOKIE_NAME}={device_id}",
        "Path=/",
        f"Max-Age={DEVICE_COOKIE_MAX_AGE}",
        "HttpOnly",
        "SameSite=Lax",
    ]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)
