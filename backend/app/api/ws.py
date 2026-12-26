"""WebSocket demo event stream."""
import asyncio
from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from backend.app.api.alerts import load_all_alerts
from backend.app.core.security import decode_access_token
from backend.app.db.database import connection, get_user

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
    username = decode_access_token(token, audience="admin") if token else None
    user = get_user(username) if username else None
    if not user or user["role"] != "admin" or user.get("must_change_password"):
        await websocket.close(code=1008, reason="Administrator authentication required")
        return
    await websocket.accept()
    with connection() as conn:
        last_id = conn.execute(
            "SELECT COALESCE(MAX(id), 0) FROM visitor_events"
        ).fetchone()[0]
    try:
        while True:
            await asyncio.sleep(1)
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
