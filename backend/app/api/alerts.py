"""Demo alert feed sourced from the small bundled flow fixture."""
import csv
from pathlib import Path
import json
from fastapi import APIRouter, HTTPException, Query

from backend.app.db.database import connection

router = APIRouter(prefix="/api/admin/alerts", tags=["alerts"])
SAMPLE = Path(__file__).resolve().parents[3] / "data" / "samples" / "demo_flows.csv"


def load_alerts() -> list[dict]:
    with SAMPLE.open(newline="", encoding="utf-8") as file:
        rows = csv.DictReader(file)
        return [
            {
                "id": index,
                "label": row.get("Label", "Unknown"),
                "severity": "high" if row.get("Label", "").lower() not in ("benign", "normal") else "low",
                "destination_port": int(row["Dst Port"]),
                "protocol": row.get("Protocol"),
                "flow_duration": int(float(row.get("Flow Duration", 0))),
                "source": "demo-dataset",
            }
            for index, row in enumerate(rows, start=1)
        ]


def load_all_alerts() -> list[dict]:
    alerts = load_alerts()
    with connection() as conn:
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY timestamp DESC"
        ).fetchall()
    for row in rows:
        alert = dict(row)
        details = json.loads(alert.pop("details_json") or "{}")
        item = {
            "id": 1000000 + alert["id"],
            "label": alert["message"],
            "severity": alert["severity"],
            "source": alert["source"],
            "timestamp": alert["timestamp"],
            "client_ip": alert["client_ip"],
            "details": details,
        }
        for key in ("explanation", "confidence", "recommended_action", "version", "threshold", "probabilities"):
            if key in details:
                item[key] = details[key]
        if isinstance(details, dict):
            item.setdefault("destination_port", details.get("destination_port"))
            item.setdefault("protocol", details.get("protocol"))
        alerts.append(item)
    return alerts


@router.get("")
def list_alerts(label: str | None = Query(default=None), limit: int = Query(default=100, ge=1, le=500)) -> list[dict]:
    try:
        alerts = load_all_alerts()
    except OSError as exc:
        raise HTTPException(status_code=500, detail="Demo alert fixture is unavailable") from exc
    if label:
        alerts = [alert for alert in alerts if alert["label"].lower() == label.lower()]
    return alerts[:limit]


@router.get("/{alert_id}")
def alert_detail(alert_id: int) -> dict:
    alert = next((item for item in load_all_alerts() if item["id"] == alert_id), None)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert
