"""Manual blocklist management. This list does not configure the host firewall."""
import ipaddress
from fastapi import APIRouter, Depends, HTTPException, status

from backend.app.api.auth import admin_user
from backend.app.core.network import normalize_ip
from backend.app.db.database import list_blocked_ips, remove_blocked_ip, set_blocked_ip
from backend.app.db.schemas import BlockRequest

router = APIRouter(prefix="/api/admin/prevention", tags=["prevention"])


@router.get("/blocked")
def blocked(_: dict = Depends(admin_user)) -> list[dict]:
    return list_blocked_ips()


@router.post("/blocked", status_code=status.HTTP_201_CREATED)
def block(payload: BlockRequest, _: dict = Depends(admin_user)) -> dict:
    try:
        normalized_ip = normalize_ip(str(ipaddress.ip_address(payload.ip)))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="A valid IPv4 or IPv6 address is required") from exc
    set_blocked_ip(normalized_ip, payload.reason)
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
