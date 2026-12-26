"""Offline country lookup using an operator-provided MaxMind MMDB file."""
import ipaddress
import logging
from functools import lru_cache
from pathlib import Path

from backend.app.core.config import settings

logger = logging.getLogger(__name__)


@lru_cache(maxsize=1)
def _reader(path: str):
    try:
        import geoip2.database
    except ImportError:
        logger.info("GeoIP lookup is disabled; install geoip2 to use a local MMDB.")
        return None
    if not Path(path).is_file():
        return None
    try:
        return geoip2.database.Reader(path)
    except (OSError, ValueError) as exc:
        logger.warning("Could not open offline GeoIP database: %s", exc)
        return None


def country_for_ip(address: str) -> str | None:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return None
    if not parsed.is_global or not settings.geoip_db_path:
        return None
    reader = _reader(settings.geoip_db_path)
    if reader is None:
        return None
    try:
        import geoip2.errors
    except ImportError:
        return None
    try:
        return reader.country(str(parsed)).country.iso_code
    except geoip2.errors.AddressNotFoundError:
        return None
    except (geoip2.errors.GeoIP2Error, OSError, ValueError) as exc:
        logger.warning("Offline GeoIP lookup failed: %s", exc)
        return None
