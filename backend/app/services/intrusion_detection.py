"""End-to-end IDS2025 detection pipeline: flows -> detector -> alert -> prevention."""
from __future__ import annotations

# Windows DLL-order workaround: preload LightGBM before pandas/pyarrow.
import ml.ids2025  # noqa: F401

from typing import Any

import pandas as pd

from backend.app.db.database import create_detection_alert
from backend.app.services.detector import classify_flows_detailed
from backend.app.services.prevention_engine import apply_prevention


def process_flows(
    flows: pd.DataFrame,
    *,
    client_ip: str | None = None,
    explain: bool = False,
    persist_alerts: bool = True,
    dry_run: bool | None = None,
    source: str = "ids2025-live",
    version_label: str | None = None,
    extra_details: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Classify flows, create detection alerts and apply the prevention policy.

    For Normal predictions no alert is written and the action is ``allow``.
    For attacks an alert row is created in ``alerts`` (when ``persist_alerts``)
    and the policy action is resolved by ``prevention_engine.apply_prevention``
    (dry-run by default via ``settings.dry_run`` / policy flag).
    """
    if not isinstance(flows, pd.DataFrame):
        flows = pd.DataFrame(flows)
    if len(flows) == 0:
        return []
    loaded, results = classify_flows_detailed(flows, explain=explain)
    policy = loaded.policy
    enriched: list[dict[str, Any]] = []
    for index, result in enumerate(results):
        label = str(result.get("label", "Normal"))
        confidence = float(result.get("confidence", 0.0))
        row_client = client_ip
        if row_client is None and "client_ip" in flows.columns:
            value = flows.iloc[index].get("client_ip")
            row_client = None if pd.isna(value) else str(value)
        explanation = result.get("explanation")
        alert_id = None
        if label != "Normal" and persist_alerts:
            row = flows.iloc[index]
            details: dict[str, Any] = {
                "version": loaded.version,
                "model_name": loaded.model.model_name,
                "label": label,
                "confidence": confidence,
                "severity": result.get("severity"),
                "recommended_action": result.get("recommended_action"),
                "threshold": result.get("threshold"),
                "probabilities": result.get("probabilities", {}),
                "fallback": bool(result.get("fallback", loaded.fallback)),
                "source": source,
            }
            for key, column in (
                ("destination_port", "Dst Port"),
                ("protocol", "Protocol"),
                ("flow_duration", "Flow Duration"),
            ):
                value = row.get(column)
                if value is not None and not pd.isna(value):
                    details[key] = int(value) if key != "flow_duration" else float(value)
            if explanation is not None:
                details["explanation"] = explanation
            if extra_details:
                details.update(extra_details)
            alert_id = create_detection_alert(
                row_client,
                label,
                str(result.get("severity", "High")),
                details,
                source=source,
            )
        decision = apply_prevention(
            row_client,
            label,
            confidence,
            policy,
            dry_run=dry_run,
            alert_id=alert_id,
        )
        enriched.append({
            **result,
            "alert_id": alert_id,
            "prevention": decision,
            "version": loaded.version,
            "fallback": bool(result.get("fallback", loaded.fallback)),
        })
    return enriched
