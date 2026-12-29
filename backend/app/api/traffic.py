"""Traffic aggregates and live academy HTTP traffic log endpoints."""
from collections import Counter
from datetime import datetime, timezone
import json
import re

from fastapi import APIRouter, Depends, HTTPException, Query

from backend.app.api.alerts import load_alerts
from backend.app.api.auth import admin_user
from backend.app.db.database import list_request_logs, prune_request_logs
from backend.app.services.request_logging import (
    is_loopback_hostname,
    should_capture_client,
    should_capture_path,
)

router = APIRouter(
    prefix="/api/admin/traffic",
    tags=["traffic"],
    dependencies=[Depends(admin_user)],
)


@router.get("/stats")
def stats() -> dict:
    alerts = load_alerts()
    return {
        "total_flows": len(alerts),
        "suspicious_flows": sum(alert["severity"] == "high" for alert in alerts),
        "protocols": dict(Counter(alert["protocol"] for alert in alerts)),
        "top_destination_ports": dict(Counter(str(a["destination_port"]) for a in alerts).most_common(5)),
    }


def _normalize_timestamp(value: str) -> str:
    text = (value or "").strip()
    if not text:
        return ""
    candidate = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid timestamp: {value}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z"
    )


def _parse_headers(value) -> list[dict]:
    if isinstance(value, list):
        parsed = value
    else:
        try:
            parsed = json.loads(value or "[]")
        except (TypeError, ValueError):
            return []
    if isinstance(parsed, dict):
        return [{"name": str(key), "value": str(item)} for key, item in parsed.items()]
    result = []
    if isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, dict) and "name" in item and "value" in item:
                result.append({
                    "name": str(item["name"]),
                    "value": str(item["value"]),
                })
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                result.append({"name": str(item[0]), "value": str(item[1])})
    return result


def _serialize_log(row: dict) -> dict:
    data = dict(row)
    data["request_headers"] = _parse_headers(data.get("request_headers"))
    data["response_headers"] = _parse_headers(data.get("response_headers"))
    data["body_truncated"] = bool(data.get("body_truncated"))
    data["response_body_truncated"] = bool(data.get("response_body_truncated"))
    host = str(data.get("host") or "").strip()
    via = str(data.get("via_tunnel") or "").strip().lower()
    request_size = int(data.get("request_size") or 0)
    response_size = int(data.get("response_size") or 0)
    data["size_captured"] = bool(
        host or via in {"cloudflare", "direct"} or request_size or response_size
    )
    data["host"] = "" if is_loopback_hostname(host) else host
    data["via_tunnel"] = via if via in {"cloudflare", "direct"} else ""
    return data


@router.get("/logs")
def traffic_logs(
    ip: str = Query(default="", max_length=100),
    method: str = Query(default="", max_length=16),
    status: str = Query(default="", max_length=10),
    path: str = Query(default="", max_length=200),
    from_ts: str = Query(default="", alias="from", max_length=64),
    to_ts: str = Query(default="", alias="to", max_length=64),
    since_id: int | None = Query(default=None, ge=0),
    limit: int = Query(default=300, ge=1, le=1000),
) -> dict:
    status_filter = status.strip().lower()
    if status_filter and not re.fullmatch(r"[1-5](?:xx|\d\d)", status_filter):
        raise HTTPException(
            status_code=400,
            detail="Status filter must be an HTTP status code or class (for example 404 or 4xx).",
        )
    prune_request_logs()
    rows = list_request_logs(
        ip=ip.strip(),
        method=method.strip().upper(),
        status=status_filter,
        path=path.strip(),
        time_from=_normalize_timestamp(from_ts),
        time_to=_normalize_timestamp(to_ts),
        since_id=since_id,
        limit=limit,
    )
    latest_id = max((row["id"] for row in rows), default=int(since_id or 0))
    logs = [
        _serialize_log(row)
        for row in rows
        if should_capture_path(row.get("path", ""))
        and should_capture_client(row.get("client_ip", ""))
    ]
    return {"logs": logs, "latest_id": latest_id}
