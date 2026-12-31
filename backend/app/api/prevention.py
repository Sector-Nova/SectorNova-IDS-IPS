"""Manual blocklist management. This list does not configure the host firewall."""
import ipaddress
from fastapi import APIRouter, Depends, HTTPException, Request, status

from backend.app.api.auth import admin_user
from backend.app.core.network import normalize_ip
from backend.app.db.database import (
    is_block_protected,
    list_blocked_ips,
    remove_blocked_ip,
    set_blocked_ip,
)
from backend.app.db.schemas import BlockRequest
from backend.app.utils.client_ip import request_client_ip

router = APIRouter(prefix="/api/admin/prevention", tags=["prevention"])


@router.get("/blocked")
def blocked(_: dict = Depends(admin_user)) -> list[dict]:
    return list_blocked_ips()


@router.post("/blocked", status_code=status.HTTP_201_CREATED)
def block(payload: BlockRequest, request: Request, _: dict = Depends(admin_user)) -> dict:
    try:
        normalized_ip = normalize_ip(str(ipaddress.ip_address(payload.ip)))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="A valid IPv4 or IPv6 address is required") from exc
    requester_ip = request_client_ip(request)
    if normalized_ip == requester_ip:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="You cannot block the address you are currently using.",
        )
    if is_block_protected(normalized_ip):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Whitelisted, host, gateway, and local addresses cannot be blocked.",
        )
    if not set_blocked_ip(normalized_ip, payload.reason):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Whitelisted, host, gateway, and local addresses cannot be blocked.",
        )
    return {"ip": normalized_ip, "reason": payload.reason}


@router.delete("/blocked/{ip}")
def unblock(ip: str, _: dict = Depends(admin_user)) -> dict:
    try:
        normalized_ip = normalize_ip(str(ipaddress.ip_address(ip)))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="A valid IPv4 or IPv6 address is required") from exc
    if not remove_blocked_ip(normalized_ip):
        raise HTTPException(status_code=404, detail="IP is not in the blocklist")
    return {"ip": normalized_ip, "removed": True}
