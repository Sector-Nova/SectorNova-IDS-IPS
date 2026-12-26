"""Environment-backed application settings."""
import base64
import binascii
import ipaddress
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
APP_NAME = "SectorNova Security System"
try:
    from dotenv import load_dotenv

    load_dotenv(ROOT / ".env")
except ImportError:
    pass


class Settings:
    app_name = APP_NAME
    environment = os.getenv("ENVIRONMENT", "development")
    port = 8000
    jwt_secret_key = os.getenv("JWT_SECRET_KEY", "")
    jwt_access_token_minutes = int(os.getenv("JWT_ACCESS_TOKEN_MINUTES", "30"))
    database_url = os.getenv("DATABASE_URL", "sqlite:///./data/idps.db")
    admin_username = os.getenv("ADMIN_USERNAME", "admin")
    admin_password = os.getenv("ADMIN_PASSWORD", "change-me-now")
    tunnel_mode = os.getenv("TUNNEL_MODE", "direct").strip().lower()
    trusted_proxies = {
        value.strip()
        for value in os.getenv(
            "TRUSTED_PROXIES",
            os.getenv(
                "TRUSTED_PROXY_IPS",
                "127.0.0.1/32,::1/128"
                if tunnel_mode in {"cloudflare", "ngrok"}
                else "",
            ),
        ).split(",")
        if value.strip()
    }
    client_ip_header = os.getenv(
        "CLIENT_IP_HEADER",
        "CF-Connecting-IP,X-Forwarded-For"
        if tunnel_mode == "cloudflare"
        else "X-Forwarded-For"
        if tunnel_mode == "ngrok"
        else "",
    )
    cloudflare_tunnel_name = os.getenv("CLOUDFLARE_TUNNEL_NAME", "").strip()
    admin_allowed_cidrs = {
        value.strip()
        for value in os.getenv("ADMIN_ALLOWED_CIDRS", "").split(",")
        if value.strip()
    }
    whitelist_ips = {
        value.strip()
        for value in os.getenv("IP_WHITELIST", "127.0.0.1,::1").split(",")
        if value.strip()
    }
    admin_ips = {
        value.strip()
        for value in os.getenv("ADMIN_IPS", "").split(",")
        if value.strip()
    }
    access_window_seconds = int(os.getenv("ACCESS_WINDOW_SECONDS", "60"))
    failed_login_threshold = int(os.getenv("FAILED_LOGIN_THRESHOLD", "8"))
    scan_response_threshold = int(os.getenv("SCAN_RESPONSE_THRESHOLD", "15"))
    request_rate_threshold = int(os.getenv("REQUEST_RATE_THRESHOLD", "120"))
    network_scan_interval_seconds = 30
    connection_poll_interval_seconds = float(os.getenv("CONNECTION_POLL_INTERVAL", "1.5"))
    scapy_interfaces = [
        value.strip()
        for value in os.getenv("SCAPY_INTERFACES", "").split(",")
        if value.strip()
    ]
    scapy_capture_enabled = os.getenv("SCAPY_CAPTURE", "true").lower() in {
        "1", "true", "yes", "on"
    }
    known_nat_gateways = {
        value.strip()
        for value in os.getenv("KNOWN_NAT_GATEWAYS", "10.0.2.2").split(",")
        if value.strip()
    }
    debug_whoami = os.getenv("DEBUG_WHOAMI", "false").lower() in {
        "1", "true", "yes", "on"
    }
    geoip_db_path = os.getenv("GEOIP_DB_PATH", "").strip()
    admin_totp_secret = os.getenv("ADMIN_TOTP_SECRET", "").strip().replace(" ", "")
    public_access_url = os.getenv("PUBLIC_ACCESS_URL", "").strip()
    public_rate_limit = int(os.getenv("PUBLIC_RATE_LIMIT", "120"))
    public_rate_window_seconds = int(os.getenv("PUBLIC_RATE_WINDOW_SECONDS", "60"))
    dry_run = os.getenv("DRY_RUN", "true").lower() in {
        "1", "true", "yes", "on"
    }
    frontend_dist = Path(os.getenv("FRONTEND_DIST", str(ROOT / "frontend" / "dist")))
    cors_origins = [
        origin.strip()
        for origin in os.getenv("API_CORS_ORIGINS", "").split(",")
        if origin.strip()
    ]
    cors_origin_regex = (
        r"^https?://(?:(?:localhost|127\.0\.0\.1)(?::\d+)?|"
        r"(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|"
        r"192\.168\.\d{1,3}\.\d{1,3}|"
        r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?::\d+)?)$"
    )

    def __init__(self) -> None:
        if self.tunnel_mode not in {"direct", "cloudflare", "ngrok", "tailscale"}:
            raise RuntimeError(
                "TUNNEL_MODE must be direct, cloudflare, ngrok, or tailscale."
            )
        if (
            self.tunnel_mode == "cloudflare"
            and self.cloudflare_tunnel_name
            and not self.public_access_url
        ):
            raise RuntimeError(
                "Set PUBLIC_ACCESS_URL when using CLOUDFLARE_TUNNEL_NAME."
            )
        for label, cidrs in (
            ("TRUSTED_PROXIES", self.trusted_proxies),
            ("ADMIN_ALLOWED_CIDRS", self.admin_allowed_cidrs),
        ):
            for cidr in cidrs:
                try:
                    ipaddress.ip_network(cidr, strict=False)
                except ValueError as exc:
                    raise RuntimeError(f"Invalid CIDR {cidr!r} in {label}.") from exc
        if (
            len(self.jwt_secret_key) < 32
            or self.jwt_secret_key.lower().startswith("replace")
        ):
            raise RuntimeError(
                "Set JWT_SECRET_KEY to a unique random value of at least 32 characters in .env."
            )
        if (
            len(self.admin_password.encode("utf-8")) < 12
            or len(self.admin_password.encode("utf-8")) > 72
            or self.admin_password in {"change-me-now", "change-this-to-a-strong-password"}
        ):
            raise RuntimeError(
                "Set ADMIN_PASSWORD to a unique password between 12 and 72 UTF-8 bytes in .env."
            )
        password_classes = sum((
            any(character.islower() for character in self.admin_password),
            any(character.isupper() for character in self.admin_password),
            any(character.isdigit() for character in self.admin_password),
            any(not character.isalnum() for character in self.admin_password),
        ))
        if (
            password_classes < 3
            or self.admin_password.casefold() in {
                "password12345",
                "changeme12345",
                "admin12345678",
                "sectornova123",
            }
        ):
            raise RuntimeError(
                "ADMIN_PASSWORD must use at least three character classes: "
                "lowercase, uppercase, digits, and symbols."
            )
        if self.admin_totp_secret:
            try:
                totp_key = base64.b32decode(
                    self.admin_totp_secret.upper()
                    + "=" * (-len(self.admin_totp_secret) % 8)
                )
            except (ValueError, binascii.Error) as exc:
                raise RuntimeError("ADMIN_TOTP_SECRET must be valid Base32.") from exc
            if len(totp_key) < 16:
                raise RuntimeError("ADMIN_TOTP_SECRET must decode to at least 16 bytes.")
        prefix = "sqlite:///"
        if not self.database_url.startswith(prefix):
            raise RuntimeError("Only SQLite DATABASE_URL values are supported by this starter.")
        if min(
            self.access_window_seconds,
            self.failed_login_threshold,
            self.scan_response_threshold,
            self.request_rate_threshold,
        ) < 1:
            raise RuntimeError("Access-monitor thresholds must be positive integers.")
        if self.public_rate_limit < 1 or self.public_rate_window_seconds < 1:
            raise RuntimeError("Public rate-limit values must be positive integers.")
        if self.connection_poll_interval_seconds < 1:
            raise RuntimeError("CONNECTION_POLL_INTERVAL must be at least one second.")
        raw_path = self.database_url[len(prefix):]
        self.database_path = Path(raw_path)
        if not self.database_path.is_absolute():
            self.database_path = ROOT / self.database_path
        if self.geoip_db_path:
            geoip_path = Path(self.geoip_db_path)
            if not geoip_path.is_absolute():
                geoip_path = ROOT / geoip_path
            self.geoip_db_path = str(geoip_path)
        if not self.frontend_dist.is_absolute():
            self.frontend_dist = ROOT / self.frontend_dist


settings = Settings()
