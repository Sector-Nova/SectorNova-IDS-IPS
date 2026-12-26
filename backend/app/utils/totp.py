"""Time-based one-time-password validation for an environment-managed admin secret."""
import base64
import binascii
import hashlib
import hmac
import re
import struct
import time


def verify_totp(secret: str, supplied: str, now: float | None = None) -> bool:
    if not re.fullmatch(r"\d{6}", supplied or ""):
        return False
    try:
        key = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    except (ValueError, binascii.Error):
        return False
    counter = int((time.time() if now is None else now) // 30)
    for offset in (-1, 0, 1):
        digest = hmac.new(
            key, struct.pack(">Q", counter + offset), hashlib.sha1
        ).digest()
        index = digest[-1] & 0x0F
        value = struct.unpack(">I", digest[index:index + 4])[0] & 0x7FFFFFFF
        if hmac.compare_digest(f"{value % 1_000_000:06d}", supplied):
            return True
    return False
