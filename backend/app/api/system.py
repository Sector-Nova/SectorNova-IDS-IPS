"""Administrator controls for the optional outbound access tunnel."""
from fastapi import APIRouter, HTTPException

from backend.app.core.config import settings
from backend.app.services.tunnel_manager import (
    public_access_status,
    self_test_public_url,
    start_tunnel,
    stop_tunnel,
)

router = APIRouter(prefix="/api/admin/system", tags=["system"])
public_router = APIRouter(prefix="/api/public-access", tags=["public-access"])


@router.get("/public-access")
def admin_public_access_status() -> dict:
    return public_access_status()


@router.post("/public-access/start")
def start_public_access() -> dict:
    try:
        return start_tunnel()
    except (OSError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/public-access/stop")
def stop_public_access() -> dict:
    try:
        return stop_tunnel()
    except (OSError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


@router.post("/public-access/self-test")
def test_public_access() -> dict:
    return self_test_public_url()


@public_router.get("/status")
def public_tunnel_notice() -> dict:
    enabled = False
    if settings.tunnel_mode in {"cloudflare", "ngrok"}:
        enabled = bool(public_access_status()["running"])
    return {
        "enabled": enabled,
        "mode": settings.tunnel_mode,
    }
