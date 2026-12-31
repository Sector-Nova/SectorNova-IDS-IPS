"""Public Academy endpoints and the separate learner authentication flow."""
import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field, field_validator

from backend.app.core.config import settings
from backend.app.services.network_inventory import describe_connection
from backend.app.core.security import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
    validate_password_strength,
)
from backend.app.db.database import add_user, connection, get_user
from backend.app.services.access_analyzer import record_login_attempt
from backend.app.services.access_control import is_token_revoked_for_ip
from backend.app.utils.client_ip import request_client_ip, resolve_client_identity
from backend.app.utils.device_id import device_id_from_headers
from backend.app.utils.geoip import country_for_ip

router = APIRouter(prefix="/api/site", tags=["academy"])
bearer = HTTPBearer(auto_error=False)
DUMMY_PASSWORD_HASH = hash_password("invalid-site-password")
COURSES = [
    {"slug": "networking-basics", "title": "Networking Basics", "lessons": ["Networks and protocols", "Addressing and ports"]},
    {"slug": "linux-basics", "title": "Linux Basics", "lessons": ["Shell fundamentals", "Files and permissions"]},
    {"slug": "web-security-basics", "title": "Web Security Basics", "lessons": ["HTTP fundamentals", "Secure input handling"]},
    {"slug": "python-for-security", "title": "Python for Security", "lessons": ["Python essentials", "Working with logs"]},
]


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=80, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=72)

    @field_validator("password")
    @classmethod
    def bcrypt_password_length(cls, value: str) -> str:
        return validate_password_strength(value)


class SiteLoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=80)
    password: str = Field(min_length=1, max_length=72)


@router.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest) -> dict:
    try:
        user_id = add_user(payload.username, hash_password(payload.password), "user")
    except sqlite3.IntegrityError as exc:
        raise HTTPException(status_code=409, detail="Username already exists") from exc
    return {"id": user_id, "username": payload.username, "role": "user"}


@router.post("/auth/login")
def login(payload: SiteLoginRequest, request: Request, response: Response) -> dict:
    peer_ip = request.client.host if request.client else "unknown"
    identity = resolve_client_identity(
        peer_ip,
        dict(request.headers),
        settings.trusted_proxies,
        settings.tunnel_mode,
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
    country = country_for_ip(client_ip)
    user = get_user(payload.username)
    password_hash = user["password_hash"] if user else DUMMY_PASSWORD_HASH
    password_matches = verify_password(payload.password, password_hash)
    success = bool(user and user["role"] == "user" and password_matches)
    record_login_attempt(
        payload.username, client_ip, request.headers.get("user-agent", "")[:300],
        success, "site", peer_ip=peer_ip,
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
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = create_access_token(payload.username, audience="site")
    response.set_cookie(
        "site_access_token", token, httponly=True,
        secure=request.url.scheme == "https", samesite="lax", path="/",
        max_age=settings.jwt_access_token_minutes * 60,
    )
    return {"access_token": token, "token_type": "bearer"}


def current_site_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
) -> dict:
    token = credentials.credentials if credentials else request.cookies.get("site_access_token")
    if token and is_token_revoked_for_ip(token, request_client_ip(request)):
        token = None
    username = decode_access_token(token, audience="site") if token else None
    user = get_user(username) if username else None
    if not user or user["role"] != "user":
        raise HTTPException(status_code=401, detail="Valid learner authentication required")
    return user


@router.post("/auth/logout")
def logout(response: Response) -> dict:
    response.delete_cookie("site_access_token", path="/", httponly=True, samesite="lax")
    return {"message": "Logged out"}


@router.get("/auth/me")
def me(user: dict = Depends(current_site_user)) -> dict:
    return {"username": user["username"], "role": user["role"]}


@router.get("/courses")
def courses() -> list[dict]:
    return COURSES


@router.get("/courses/{slug}")
def course(slug: str) -> dict:
    match = next((item for item in COURSES if item["slug"] == slug), None)
    if not match:
        raise HTTPException(status_code=404, detail="Course not found")
    return match


@router.get("/progress")
def progress(user: dict = Depends(current_site_user)) -> list[dict]:
    with connection() as conn:
        rows = conn.execute(
            "SELECT course_slug, lesson_slug, completed_at FROM course_progress "
            "WHERE username = ? ORDER BY completed_at DESC",
            (user["username"],),
        ).fetchall()
    return [dict(row) for row in rows]


@router.post("/progress/{course_slug}/{lesson_slug}", status_code=201)
def complete_lesson(
    course_slug: str,
    lesson_slug: str,
    user: dict = Depends(current_site_user),
) -> dict:
    course_item = next((item for item in COURSES if item["slug"] == course_slug), None)
    if not course_item or lesson_slug not in course_item["lessons"]:
        raise HTTPException(status_code=404, detail="Course lesson not found")
    with connection() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO course_progress (username, course_slug, "
            "lesson_slug) VALUES (?, ?, ?)",
            (user["username"], course_slug, lesson_slug),
        )
    return {"course_slug": course_slug, "lesson_slug": lesson_slug, "completed": True}
