"""Model registry, version control, retrain worker and artifact endpoints.

Legacy fields (``trained``, ``model``, ``message``) are preserved so existing
clients of the starter endpoint keep working.  The registry itself lives in
``ml/models/registry.json`` and immutable snapshots live under
``ml/models/ids2025/versions/<version>/``.
"""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, status
from fastapi.responses import FileResponse
from pydantic import BaseModel

from backend.app.core.config import ROOT

router = APIRouter(prefix="/api/admin/models", tags=["models"])
LEGACY_METADATA = ROOT / "ml" / "models" / "model_metadata.json"
REGISTRY = ROOT / "ml" / "models" / "registry.json"
RETRAIN_LOG = ROOT / "logs" / "ids2025_retrain.log"

_RETRAIN_LOCK = threading.Lock()
_RETRAIN_STATE: dict[str, Any] = {
    "state": "idle",
    "mode": None,
    "started_at": None,
    "finished_at": None,
    "exit_code": None,
    "version": None,
    "pid": None,
    "log_file": str(RETRAIN_LOG.relative_to(ROOT)).replace("\\", "/"),
    "last_error": None,
}


class ActivateRequest(BaseModel):
    version: str


class RetrainRequest(BaseModel):
    mode: str = "quick"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _registry_helpers():
    from ml.ids2025 import registry_store

    return registry_store


def _read_registry() -> dict[str, Any]:
    try:
        store = _registry_helpers()
        return store.load_registry()
    except Exception:
        if REGISTRY.is_file():
            return json.loads(REGISTRY.read_text(encoding="utf-8"))
        return {"active_version": None, "previous_version": None, "versions": [], "activation_history": []}


def _find(registry: dict[str, Any], version: str) -> dict[str, Any] | None:
    for entry in registry.get("versions", []):
        if entry.get("version") == version:
            return entry
    return None


def _public_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """Public version view: full metadata/metrics/policy, no local paths."""
    data = copy.deepcopy(entry)
    for key in list(data.keys()):
        if key.endswith("_abs"):
            data.pop(key, None)
    # Do not leak server filesystem layout to the browser.
    for key in ("model_dir", "artifact", "features_file", "metrics_file", "policy_file", "thresholds_file", "label_map_file"):
        data.pop(key, None)
    data["artifacts_url"] = f"/api/admin/models/versions/{entry['version']}/artifacts"
    return data


def _summary(entry: dict[str, Any], active_version: str | None) -> dict[str, Any]:
    metrics = entry.get("metrics") or {}
    test = metrics.get("test") or {}
    return {
        "version": entry.get("version"),
        "status": "active" if entry.get("version") == active_version else entry.get("status", "inactive"),
        "is_active": entry.get("version") == active_version,
        "created_at": entry.get("created_at"),
        "model_name": entry.get("model_name"),
        "design": entry.get("design"),
        "dataset": entry.get("dataset", "IDS2025"),
        "feature_count": entry.get("feature_count"),
        "thresholds": entry.get("thresholds"),
        "evaluated_at": entry.get("evaluated_at"),
        "metrics": {
            "test": test,
            "val": (metrics.get("val") or {}),
            "val_thresholded": (metrics.get("val_thresholded") or {}),
        },
        "comparison": entry.get("comparison"),
    }


def _detector_status() -> dict[str, Any]:
    try:
        from backend.app.services.detector import get_detector

        detector = get_detector()
        loaded = detector._loaded
        return {
            "loaded_version": getattr(loaded, "version", None),
            "fallback": bool(getattr(loaded, "fallback", False)),
            "last_error": detector.last_error,
            "load_attempts": detector.load_attempts,
        }
    except Exception as exc:  # pragma: no cover - diagnostics only
        return {"loaded_version": None, "fallback": False, "last_error": f"{type(exc).__name__}: {exc}", "load_attempts": []}


def _log_tail(lines: int = 12) -> list[str]:
    if not RETRAIN_LOG.is_file():
        return []
    try:
        content = RETRAIN_LOG.read_text(encoding="utf-8", errors="replace").splitlines()
        return content[-lines:]
    except OSError:
        return []


def _retrain_status() -> dict[str, Any]:
    with _RETRAIN_LOCK:
        snapshot = dict(_RETRAIN_STATE)
    snapshot["log_tail"] = _log_tail()
    return snapshot


def model_info() -> dict:
    """Return active model, versions and retrain status."""
    registry = _read_registry()
    active_version = registry.get("active_version")
    active_entry = _find(registry, active_version) if active_version else None
    versions = sorted(
        registry.get("versions", []),
        key=lambda item: str(item.get("created_at", "")),
        reverse=True,
    )
    response: dict[str, Any] = {
        "trained": active_entry is not None,
        "model": active_version,
        "message": (
            f"Active IDS2025 version {active_version}" if active_entry
            else "No active IDS2025 model. Run the training pipeline or use Retrain."
        ),
        "dataset": "IDS2025",
        "active_version": active_version,
        "previous_version": registry.get("previous_version"),
        "updated_at": registry.get("updated_at"),
        "active": _public_entry(active_entry) if active_entry else None,
        "versions": [_summary(entry, active_version) for entry in versions],
        "activation_history": list(registry.get("activation_history", []))[-20:],
        "retrain": _retrain_status(),
        "detector": _detector_status(),
    }
    if LEGACY_METADATA.is_file():
        try:
            response["legacy"] = json.loads(LEGACY_METADATA.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            response["legacy"] = None
    return response


@router.get("")
def model_info_endpoint() -> dict:
    return model_info()


@router.get("/versions")
def list_versions() -> dict:
    registry = _read_registry()
    active_version = registry.get("active_version")
    return {
        "active_version": active_version,
        "previous_version": registry.get("previous_version"),
        "versions": [
            _summary(entry, active_version)
            for entry in sorted(registry.get("versions", []), key=lambda e: str(e.get("created_at", "")), reverse=True)
        ],
    }


@router.get("/versions/{version}")
def get_version(version: str) -> dict:
    registry = _read_registry()
    entry = _find(registry, version)
    if entry is None:
        raise HTTPException(status_code=404, detail=f"Model version not found: {version}")
    payload = _public_entry(entry)
    payload["is_active"] = registry.get("active_version") == version
    return payload


@router.post("/activate")
def activate(payload: ActivateRequest) -> dict:
    try:
        store = _registry_helpers()
        registry = store.activate_version(payload.version, reason="admin-ui")
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    try:
        from ml.ids2025.inference import reset_detector

        reset_detector()
    except Exception:  # pragma: no cover - diagnostics only
        pass
    return {
        "activated": payload.version,
        "active_version": registry.get("active_version"),
        "previous_version": registry.get("previous_version"),
        "detector": _detector_status(),
    }


@router.post("/rollback")
def rollback() -> dict:
    try:
        store = _registry_helpers()
        registry = store.rollback_version(reason="admin-ui-rollback")
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    try:
        from ml.ids2025.inference import reset_detector

        reset_detector()
    except Exception:  # pragma: no cover
        pass
    return {
        "active_version": registry.get("active_version"),
        "previous_version": registry.get("previous_version"),
        "detector": _detector_status(),
    }


def _run_retrain(mode: str) -> None:
    RETRAIN_LOG.parent.mkdir(parents=True, exist_ok=True)
    started = time.time()
    exit_code = None
    error = None
    try:
        with RETRAIN_LOG.open("w", encoding="utf-8", errors="replace") as log_file:
            log_file.write(f"[retrain] starting mode={mode} at {_now()}\n")
            log_file.flush()
            process = subprocess.Popen(
                [sys.executable, "-u", "-m", "ml.ids2025.train", "--mode", mode],
                cwd=str(ROOT),
                stdout=log_file,
                stderr=subprocess.STDOUT,
                env={**__import__("os").environ, "PYTHONUNBUFFERED": "1"},
            )
            with _RETRAIN_LOCK:
                _RETRAIN_STATE["pid"] = process.pid
            exit_code = process.wait()
    except Exception as exc:  # pragma: no cover - subprocess spawn failure
        error = f"{type(exc).__name__}: {exc}"
    version = None
    state = "succeeded" if exit_code == 0 else "failed"
    if exit_code == 0:
        try:
            registry = _read_registry()
            version = registry.get("active_version")
            from ml.ids2025.inference import reset_detector

            reset_detector()
        except Exception as exc:  # pragma: no cover
            error = f"{type(exc).__name__}: {exc}"
    if error is None and exit_code not in (0, None):
        tail = _log_tail(4)
        error = tail[-1] if tail else f"retrain process exited with code {exit_code}"
    with _RETRAIN_LOCK:
        _RETRAIN_STATE.update({
            "state": state,
            "finished_at": _now(),
            "exit_code": exit_code,
            "version": version,
            "pid": None,
            "last_error": error,
            "elapsed_seconds": round(time.time() - started, 1),
        })


@router.post("/retrain", status_code=status.HTTP_202_ACCEPTED)
def retrain(payload: RetrainRequest | None = None) -> dict:
    mode = (payload.mode if payload else "quick") or "quick"
    if mode not in {"quick", "full"}:
        raise HTTPException(status_code=422, detail="mode must be 'quick' or 'full'")
    with _RETRAIN_LOCK:
        if _RETRAIN_STATE.get("state") == "running":
            raise HTTPException(status_code=409, detail="A retrain job is already running")
        _RETRAIN_STATE.update({
            "state": "running",
            "mode": mode,
            "started_at": _now(),
            "finished_at": None,
            "exit_code": None,
            "version": None,
            "pid": None,
            "last_error": None,
            "elapsed_seconds": None,
        })
    worker = threading.Thread(target=_run_retrain, args=(mode,), name="ids2025-retrain", daemon=True)
    worker.start()
    return _retrain_status()


@router.get("/retrain/status")
def retrain_status() -> dict:
    return _retrain_status()


@router.get("/versions/{version}/artifacts/{filename}")
def version_artifact(version: str, filename: str) -> FileResponse:
    if "/" in filename or "\\" in filename or ".." in filename:
        raise HTTPException(status_code=400, detail="Invalid artifact name")
    allowed_suffixes = {".json", ".png", ".yaml", ".yml"}
    if Path(filename).suffix.lower() not in allowed_suffixes:
        raise HTTPException(status_code=400, detail="Unsupported artifact type")
    version_dir = (ROOT / "ml" / "models" / "ids2025" / "versions" / version).resolve()
    target = (version_dir / filename).resolve()
    if version_dir not in target.parents and target.parent != version_dir:
        raise HTTPException(status_code=400, detail="Invalid artifact path")
    if not target.is_file():
        raise HTTPException(status_code=404, detail="Artifact not found")
    media = "application/json" if target.suffix == ".json" else "image/png" if target.suffix == ".png" else "text/plain"
    return FileResponse(target, media_type=media, filename=filename)
