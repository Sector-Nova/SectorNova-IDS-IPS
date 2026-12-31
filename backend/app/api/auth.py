"""Authentication endpoints."""
import logging
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.app.core.config import settings
from backend.app.services.network_inventory import describe_connection
from backend.app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from backend.app.utils.client_ip import resolve_client_identity
from backend.app.utils.device_id import device_id_from_headers
from backend.app.utils.geoip import country_for_ip
from backend.app.utils.totp import verify_totp
from backend.app.db.database import (
    clear_login_failures,
    get_user,
    login_lockout_until,
    record_login_failure,
    update_user_password,
)
from backend.app.db.schemas import LoginRequest, PasswordChange
from backend.app.services.access_analyzer import record_login_attempt
from backend.app.services.access_control import is_token_revoked_for_ip
from backend.app.utils.client_ip import request_client_ip

router = APIRouter(prefix="/api/admin/auth", tags=["admin-auth"])
bearer = HTTPBearer(auto_error=False)
logger = logging.getLogger(__name__)
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 15 * 60
DUMMY_PASSWORD_HASH = hash_password("invalid-user-password")


def current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
) -> dict:
    token = credentials.credentials if credentials else (
        request.cookies.get("admin_access_token")
    )
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    if is_token_revoked_for_ip(token, request_client_ip(request)):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session was invalidated")
    username = decode_access_token(token)
    user = get_user(username) if username else None
    if not user and token:
        site_username = decode_access_token(token, audience="site")
        site_user = get_user(site_username) if site_username else None
        if site_user and site_user["role"] == "user":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Learner accounts cannot access the administrator portal",
            )
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")
    return user


def admin_user(user: dict = Depends(current_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator role required")
    if user.get("must_change_password"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Change the initial administrator password before continuing",
        )
    return user


@router.post("/login")
def login(payload: LoginRequest, request: Request, response: Response) -> dict:
    peer_ip = request.client.host if request.client else "unknown"
    identity = resolve_client_identity(
        peer_ip, dict(request.headers), settings.trusted_proxies, settings.tunnel_mode
    )
    client_ip = identity.client_ip
    server = request.scope.get("server")
    metadata = describe_connection(client_ip, server[0]) if server else {}
    if identity.via_tunnel in {"cloudflare", "ngrok"}:
        metadata["network_type"] = "tunnel-public"
    elif identity.via_tunnel == "tailscale":
        metadata["network_type"] = "vpn"
    source = (
        "tunnel-internal"
        if identity.peer_ip in {"127.0.0.1", "::1"}
        and not identity.trusted_header
        and settings.tunnel_mode in {"cloudflare", "ngrok"}
        else "visitor"
    )
    now = time.time()
    locked_until = login_lockout_until(payload.username, client_ip, now)
    if locked_until is not None:
        retry_after = max(1, int(locked_until - now))
        logger.warning(
            "Login rejected during lockout username=%r client_ip=%r",
            payload.username,
            client_ip,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )

    user = get_user(payload.username)
    password_hash = user["password_hash"] if user else DUMMY_PASSWORD_HASH
    password_matches = verify_password(payload.password, password_hash)
    totp_matches = (
        not settings.admin_totp_secret
        or verify_totp(settings.admin_totp_secret, payload.totp_code or "")
    )
    success = bool(
        user and user["role"] == "admin" and password_matches and totp_matches
    )
    country = country_for_ip(client_ip)
    record_login_attempt(
        payload.username, client_ip, request.headers.get("user-agent", "")[:300],
        success, "admin", peer_ip=peer_ip,
        interface_name=metadata.get("interface_name", ""),
        network_type=metadata.get("network_type", "unknown"),
        ip_version=metadata.get("ip_version"),
        via_tunnel=identity.via_tunnel,
        tunnel_hostname=identity.tunnel_hostname,
        country=country,
        source=source,
        device_id=device_id_from_headers(request.headers),
    )
    if not success:
        failures, locked_until = record_login_failure(
            payload.username,
            client_ip,
            now,
            LOCKOUT_SECONDS,
            MAX_LOGIN_ATTEMPTS,
        )
        logger.warning(
            "Failed login username=%r client_ip=%r failed_attempts=%d",
            payload.username,
            client_ip,
            failures,
        )
        if locked_until is not None:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many failed login attempts. Try again later.",
                headers={"Retry-After": str(LOCKOUT_SECONDS)},
            )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")
    clear_login_failures(payload.username, client_ip)
    logger.info("Successful login username=%r client_ip=%r", payload.username, client_ip)
    token = create_access_token(user["username"], audience="admin")
    response.set_cookie(
        "admin_access_token",
        token,
        httponly=True,
        secure=request.url.scheme == "https",
        samesite="strict",
        path="/",
        max_age=settings.jwt_access_token_minutes * 60,
    )
    return {"access_token": token, "token_type": "bearer"}


@router.get("/config")
def auth_config() -> dict:
    return {"totp_enabled": bool(settings.admin_totp_secret)}


@router.get("/me")
def me(user: dict = Depends(current_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required")
    return {
        "username": user["username"],
        "role": user["role"],
        "must_change_password": bool(user.get("must_change_password")),
    }


@router.post("/change-password")
def change_password(
    payload: PasswordChange,
    user: dict = Depends(current_user),
) -> dict:
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required")
    if not verify_password(payload.current_password, user["password_hash"]):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    update_user_password(user["username"], hash_password(payload.new_password))
    return {"changed": True}


@router.post("/logout")
def logout(response: Response, user: dict = Depends(current_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required")
    # JWT access tokens are stateless; the client must discard its token.
    response.delete_cookie("admin_access_token", path="/", httponly=True, samesite="strict")
    return {"message": "Logged out", "username": user["username"]}
