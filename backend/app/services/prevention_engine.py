"""Policy-driven prevention for IDS2025 detections.

This module only manages the application blocklist (SQLite ``blocked_ips``).
It never edits host firewall rules. Safety defaults:

* DRY_RUN is true unless explicitly disabled in the environment, so intended
  actions are recorded/returned without changing the blocklist.
* Whitelisted / protected addresses (``whitelist_ips`` table,
  ``settings.whitelist_ips``, admin IPs, gateways and host addresses) are never
  auto-blocked.
* Automated blocks are temporary (``temporary_block_seconds`` from the model
  policy, default 900 s) and expire automatically.
* Normal traffic and low-confidence detections never trigger a block.
"""
from __future__ import annotations

import ipaddress
import time
from typing import Any

from backend.app.core.config import settings
from backend.app.db.database import is_block_protected, set_temporary_block


def automatic_blocking_enabled() -> bool:
    """True only when real (non-dry-run) automated blocking is enabled."""
    return not bool(settings.dry_run)


def _valid_ip(client_ip: str | None) -> str | None:
    if not client_ip:
        return None
    try:
        return str(ipaddress.ip_address(str(client_ip).strip()))
    except ValueError:
        return None


def decide_action(
    policy: dict[str, Any],
    label: str,
    confidence: float,
) -> dict[str, Any]:
    """Resolve the policy action for one prediction without side effects."""
    classes = policy.get("classes", {}) if isinstance(policy, dict) else {}
    info = classes.get(label, {}) if isinstance(classes, dict) else {}
    threshold = float(info.get("threshold", 1.0 if label == "Normal" else 0.5))
    severity = str(info.get("severity", policy.get("severity", {}).get(label, "Low")))
    if label == "Normal":
        return {
            "label": label,
            "severity": severity,
            "confidence": float(confidence),
            "threshold": threshold,
            "high_confidence": False,
            "action": "allow",
            "blocks": False,
            "temporary_block_seconds": 0,
        }
    high_confidence = float(confidence) >= threshold
    if high_confidence:
        action = str(
            info.get("high_confidence_action")
            or info.get("recommended_action")
            or info.get("action")
            or "alert_only"
        )
    else:
        action = str(
            info.get("low_confidence_action")
            or policy.get("low_confidence_action")
            or "alert_only"
        )
    return {
        "label": label,
        "severity": severity,
        "confidence": float(confidence),
        "threshold": threshold,
        "high_confidence": bool(high_confidence),
        "action": action,
        "blocks": action in {"auto_block", "block_and_alert"},
        "temporary_block_seconds": int(
            info.get("temporary_block_seconds", policy.get("temporary_block_seconds", 900))
        ),
    }


def apply_prevention(
    client_ip: str | None,
    label: str,
    confidence: float,
    policy: dict[str, Any] | None = None,
    *,
    dry_run: bool | None = None,
    alert_id: int | None = None,
    reason: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Apply the model policy to one detection and return a decision record.

    ``dry_run=None`` uses the safe default: ``settings.dry_run`` (true by
    default) OR the policy's ``dry_run_default`` flag.
    """
    policy = policy or {}
    decision = decide_action(policy, label, confidence)
    seconds = int(decision["temporary_block_seconds"] or policy.get("temporary_block_seconds", 900))
    if dry_run is None:
        effective_dry_run = bool(settings.dry_run or policy.get("dry_run_default", True))
    else:
        effective_dry_run = bool(dry_run)
    normalized_ip = _valid_ip(client_ip)
    protected = bool(is_block_protected(normalized_ip)) if normalized_ip else False
    blocking_reason = reason or (
        f"IDS2025 policy: {label} confidence {float(confidence):.3f} >= {decision['threshold']:.3f}"
        if decision["high_confidence"]
        else f"IDS2025 policy: {label} low confidence {float(confidence):.3f} < {decision['threshold']:.3f}"
    )
    result: dict[str, Any] = {
        **decision,
        "client_ip": normalized_ip,
        "dry_run": effective_dry_run,
        "whitelisted": protected,
        "executed": "none",
        "blocked": False,
        "would_block": False,
        "expires_at": None,
        "reason": blocking_reason,
        "alert_id": alert_id,
    }
    if not decision["blocks"]:
        result["executed"] = "allow" if label == "Normal" else "alert_only"
        return result
    result["would_block"] = True
    if effective_dry_run:
        result["executed"] = "dry_run"
        return result
    if normalized_ip is None:
        result["executed"] = "skipped_invalid_ip"
        return result
    if protected:
        result["executed"] = "skipped_whitelisted"
        return result
    expires_at = set_temporary_block(
        normalized_ip,
        blocking_reason,
        seconds,
        alert_id=alert_id,
        source="ids2025-policy",
        now=now if now is not None else time.time(),
    )
    if expires_at is None:
        result["executed"] = "skipped_whitelisted"
        result["whitelisted"] = True
        return result
    result["executed"] = "blocked_temporary"
    result["blocked"] = True
    result["expires_at"] = expires_at
    return result
