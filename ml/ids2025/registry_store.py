"""Read/write the IDS2025 model registry.

The registry is the single source of truth for the active model version,
activation history and every kept version's artifacts/metrics/policy.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ml.ids2025.common import ROOT, path_for, read_json, write_json


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def registry_path() -> Path:
    return path_for("registry")


def empty_registry() -> dict[str, Any]:
    return {
        "dataset": "IDS2025",
        "updated_at": now_iso(),
        "active_version": None,
        "previous_version": None,
        "activation_history": [],
        "versions": [],
    }


def load_registry() -> dict[str, Any]:
    data = read_json(registry_path(), None)
    if not data or not isinstance(data, dict):
        return empty_registry()
    data.setdefault("dataset", "IDS2025")
    data.setdefault("versions", [])
    data.setdefault("activation_history", [])
    data.setdefault("active_version", None)
    data.setdefault("previous_version", None)
    return data


def save_registry(registry: dict[str, Any]) -> Path:
    registry["updated_at"] = now_iso()
    return write_json(registry_path(), registry)


def resolve(value: str | Path) -> Path:
    path = Path(value)
    return path if path.is_absolute() else ROOT / path


def relative_to_root(path: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(ROOT.resolve())).replace("\\", "/")
    except ValueError:
        return str(path)


def find_version(registry: dict[str, Any], version: str) -> dict[str, Any] | None:
    for entry in registry.get("versions", []):
        if entry.get("version") == version:
            return entry
    return None


def get_active_entry(registry: dict[str, Any] | None = None) -> dict[str, Any] | None:
    registry = registry or load_registry()
    version = registry.get("active_version")
    if not version:
        return None
    return find_version(registry, version)


def register_version(entry: dict[str, Any], activate: bool = True) -> dict[str, Any]:
    registry = load_registry()
    version = entry["version"]
    existing = find_version(registry, version)
    entry = copy.deepcopy(entry)
    entry.setdefault("status", "inactive")
    if existing is not None:
        # Keep old versions untouched; same version id is refreshed in place.
        entry["status"] = existing.get("status", entry["status"])
        registry["versions"] = [entry if item.get("version") == version else item for item in registry["versions"]]
    else:
        registry["versions"].append(entry)
    if activate:
        registry = _apply_activation(registry, version, reason="register")
    save_registry(registry)
    return registry


def activate_version(version: str, reason: str = "manual") -> dict[str, Any]:
    registry = load_registry()
    if find_version(registry, version) is None:
        raise KeyError(f"Unknown model version: {version}")
    registry = _apply_activation(registry, version, reason=reason)
    save_registry(registry)
    return registry


def _apply_activation(registry: dict[str, Any], version: str, reason: str) -> dict[str, Any]:
    current = registry.get("active_version")
    entry = find_version(registry, version)
    if entry is None:
        raise KeyError(f"Unknown model version: {version}")
    for item in registry["versions"]:
        if item.get("version") == version:
            item["status"] = "active"
        elif item.get("status") == "active":
            item["status"] = "inactive"
    if current and current != version:
        registry["previous_version"] = current
    elif not current:
        registry["previous_version"] = registry.get("previous_version")
    registry["active_version"] = version
    registry.setdefault("activation_history", []).append({
        "version": version,
        "previous_version": current if current != version else registry.get("previous_version"),
        "reason": reason,
        "activated_at": now_iso(),
    })
    return registry


def rollback_version(reason: str = "rollback") -> dict[str, Any]:
    registry = load_registry()
    current = registry.get("active_version")
    target = registry.get("previous_version")
    if not target or find_version(registry, target) is None:
        # Fall back to the previous activation-history entry if previous_version was not set.
        history = [h for h in registry.get("activation_history", []) if h.get("version") != current]
        if history:
            target = history[-1].get("version")
    if not target or target == current or find_version(registry, target) is None:
        # Last resort: newest other inactive version.
        others = [v["version"] for v in registry.get("versions", []) if v.get("version") != current]
        target = others[-1] if others else None
    if not target:
        raise ValueError("No previous model version is available for rollback.")
    return activate_version(target, reason=reason)


def update_entry(version: str, updates: dict[str, Any]) -> dict[str, Any]:
    registry = load_registry()
    entry = find_version(registry, version)
    if entry is None:
        raise KeyError(f"Unknown model version: {version}")
    entry.update(updates)
    save_registry(registry)
    return entry


def public_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """Entry with artifact paths resolved to absolute paths for backend use."""
    result = copy.deepcopy(entry)
    for key in ("model_dir", "artifact", "features_file", "metrics_file", "policy_file", "thresholds_file"):
        if result.get(key):
            result[key + "_abs"] = str(resolve(result[key]))
    return result
