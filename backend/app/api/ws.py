"""WebSocket event streams and live access-status notifications."""
import asyncio
from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from backend.app.api.alerts import load_all_alerts
from backend.app.core.security import decode_access_token
from backend.app.db.database import (
    connection,
    get_user,
    is_ip_blocked,
    is_ip_whitelisted,
)
from backend.app.services.access_control import (
    ACCESS_BLOCKED_CLOSE_CODE,
    BLOCKED_MESSAGE,
    is_token_revoked_for_ip,
    register_connection,
    unregister_connection,
)
from backend.app.utils.client_ip import websocket_client_ip

router = APIRouter(tags=["live"])


def should_stream_access_event(event: dict) -> bool:
    return not (
        event.get("layer") == "HTTP"
        and str(event.get("path") or "").startswith("/api/admin/access/")
    )


@router.websocket("/api/admin/ws/alerts")
async def alerts_stream(websocket: WebSocket) -> None:
    token = websocket.query_params.get("token")
    if not token:
        token = websocket.cookies.get("access_token")
    username = decode_access_token(token, audience="admin") if token else None
    user = get_user(username) if username else None
    if not user or user["role"] != "admin":
        await websocket.close(code=1008, reason="Authentication required")
        return
    await websocket.accept()
    try:
        for alert in load_all_alerts():
            await websocket.send_json(alert)
            await asyncio.sleep(1)
        await websocket.send_json({"type": "demo_complete"})
    except WebSocketDisconnect:
        return


@router.websocket("/api/ws/access")
async def access_stream(websocket: WebSocket) -> None:
    token = websocket.query_params.get("token") or websocket.cookies.get("admin_access_token")
    client_ip = websocket_client_ip(websocket)
    username = decode_access_token(token, audience="admin") if token else None
    user = get_user(username) if username else None
    if (
        not user
        or user["role"] != "admin"
        or user.get("must_change_password")
        or is_token_revoked_for_ip(token, client_ip)
    ):
        await websocket.close(code=1008, reason="Administrator authentication required")
        return
    await websocket.accept()
    queue: asyncio.Queue = asyncio.Queue()
    registered = register_connection(
        client_ip, "admin", asyncio.get_running_loop(), queue
    )
    with connection() as conn:
        last_id = conn.execute(
            "SELECT COALESCE(MAX(id), 0) FROM visitor_events"
        ).fetchone()[0]
    try:
        while True:
            try:
                payload, close_code = await asyncio.wait_for(queue.get(), timeout=1.0)
                await websocket.send_json(payload)
                if close_code is not None:
                    await websocket.close(code=close_code)
                    return
            except asyncio.TimeoutError:
                pass
            with connection() as conn:
                events = conn.execute(
                    "SELECT * FROM visitor_events WHERE id > ? ORDER BY id LIMIT 250",
                    (last_id,),
                ).fetchall()
            for row in events:
                event = dict(row)
                last_id = event["id"]
                if should_stream_access_event(event):
                    await websocket.send_json(event)
    except WebSocketDisconnect:
        return
    finally:
        unregister_connection(registered)


@router.websocket("/api/ws/status")
async def status_stream(websocket: WebSocket) -> None:
    client_ip = websocket_client_ip(websocket)
    await websocket.accept()
    if is_ip_blocked(client_ip) and not is_ip_whitelisted(client_ip):
        await websocket.send_json({
            "type": "access_blocked",
            "blocked": True,
            "ip": client_ip,
            "reason": BLOCKED_MESSAGE,
        })
        await websocket.close(code=ACCESS_BLOCKED_CLOSE_CODE)
        return
    queue: asyncio.Queue = asyncio.Queue()
    registered = register_connection(
        client_ip, "status", asyncio.get_running_loop(), queue
    )
    try:
        await websocket.send_json({
            "type": "access_status",
            "blocked": False,
            "ip": client_ip,
        })
        while True:
            try:
                payload, close_code = await asyncio.wait_for(queue.get(), timeout=15.0)
            except asyncio.TimeoutError:
                await websocket.send_json({"type": "ping"})
                continue
            await websocket.send_json(payload)
            if close_code is not None:
                await websocket.close(code=close_code)
                return
    except WebSocketDisconnect:
        return
    finally:
        unregister_connection(registered)
