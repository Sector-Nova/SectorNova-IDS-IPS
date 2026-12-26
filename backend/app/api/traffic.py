"""Traffic aggregates for the demo flows."""
from collections import Counter
from fastapi import APIRouter

from backend.app.api.alerts import load_alerts

router = APIRouter(prefix="/api/admin/traffic", tags=["traffic"])


@router.get("/stats")
def stats() -> dict:
    alerts = load_alerts()
    return {
        "total_flows": len(alerts),
        "suspicious_flows": sum(alert["severity"] == "high" for alert in alerts),
        "protocols": dict(Counter(alert["protocol"] for alert in alerts)),
        "top_destination_ports": dict(Counter(str(a["destination_port"]) for a in alerts).most_common(5)),
    }
