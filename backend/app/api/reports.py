"""CSV report export for the bundled demo alerts."""
import csv
import io
from fastapi import APIRouter
from fastapi.responses import StreamingResponse

from backend.app.api.alerts import load_all_alerts

router = APIRouter(prefix="/api/admin/reports", tags=["reports"])


@router.get("/alerts.csv")
def export_alerts() -> StreamingResponse:
    buffer = io.StringIO()
    alerts = load_all_alerts()
    columns = sorted({key for alert in alerts for key in alert})
    writer = csv.DictWriter(buffer, fieldnames=columns or ["id"])
    writer.writeheader()
    writer.writerows(alerts)
    buffer.seek(0)
    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=demo-alerts.csv"},
    )
