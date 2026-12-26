"""Model loading, feature-order validation, registry fallback and live inference."""
from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from ml.ids2025.common import read_json
from ml.ids2025.metrics import predict_with_thresholds
from ml.ids2025.registry_store import (
    find_version,
    get_active_entry,
    load_registry,
    public_entry,
    resolve,
)

LOGGER = logging.getLogger("ids2025.inference")


class ModelLoadError(RuntimeError):
    pass


def load_model_from_version(version_dir: str | Path) -> tuple[Any, dict[str, Any]]:
    """Load a version artifact and validate its metadata/feature contract."""
    version_dir = Path(version_dir)
    metadata_path = version_dir / "metadata.json"
    model_path = version_dir / "model.joblib"
    features_path = version_dir / "features.json"
    if not metadata_path.is_file():
        raise ModelLoadError(f"metadata.json missing in {version_dir}")
    if not model_path.is_file():
        raise ModelLoadError(f"model.joblib missing in {version_dir}")
    if not features_path.is_file():
        raise ModelLoadError(f"features.json missing in {version_dir}")
    metadata = read_json(metadata_path, {})
    features = read_json(features_path, {})
    try:
        model = joblib.load(model_path)
    except Exception as exc:  # pragma: no cover - corrupted artifact path
        raise ModelLoadError(f"Failed to deserialize model artifact: {exc}") from exc
    model_order = list(getattr(model, "feature_order", []))
    features_order = list(features.get("order", []))
    metadata_order = list(metadata.get("feature_order", []))
    if not model_order:
        raise ModelLoadError("Model artifact does not declare feature_order")
    if model_order != features_order:
        raise ModelLoadError(
            "Feature order mismatch between model artifact and features.json: "
            f"{model_order[:4]}... vs {features_order[:4]}..."
        )
    if metadata_order and metadata_order != model_order:
        raise ModelLoadError("Feature order mismatch between metadata.json and model artifact")
    classes = list(getattr(model, "classes", []))
    if metadata.get("classes") and list(metadata["classes"]) != classes:
        raise ModelLoadError("Classes in metadata.json do not match model artifact")
    if getattr(model, "preprocessor", None) is None:
        raise ModelLoadError("Model artifact has no fitted preprocessor")
    return model, metadata


class LoadedModel:
    """A validated active/fallback model plus its policy."""

    def __init__(
        self,
        version: str,
        model: Any,
        metadata: dict[str, Any],
        entry: dict[str, Any],
        policy: dict[str, Any],
        fallback: bool = False,
    ) -> None:
        self.version = version
        self.model = model
        self.metadata = metadata
        self.entry = entry
        self.policy = policy
        self.fallback = fallback
        self.classes = list(model.classes)
        self.normal_index = self.classes.index("Normal")
        self.feature_order = list(model.feature_order)
        self._explainer = None
        self._explain_lock = threading.Lock()

    def class_policy(self, label: str) -> dict[str, Any]:
        return dict(self.policy.get("classes", {}).get(label, {}))

    def severity(self, label: str) -> str:
        return str(self.class_policy(label).get("severity", "Low"))

    def recommended_action(self, label: str, confidence: float) -> str:
        info = self.class_policy(label)
        threshold = float(info.get("threshold", 1.0))
        if label == "Normal":
            return "allow"
        if confidence >= threshold:
            return str(info.get("high_confidence_action", info.get("recommended_action", "alert_only")))
        return str(info.get("low_confidence_action", self.policy.get("low_confidence_action", "alert_only")))

    def predict_proba(self, frames: pd.DataFrame) -> np.ndarray:
        if not isinstance(frames, pd.DataFrame):
            frames = pd.DataFrame(frames)
        return self.model.predict_proba(frames)

    def predict(self, frames: pd.DataFrame, apply_thresholds: bool = True) -> list[dict[str, Any]]:
        if not isinstance(frames, pd.DataFrame):
            frames = pd.DataFrame(frames)
        if len(frames) == 0:
            return []
        # Strict validation: all required features must be present; named order is
        # re-ordered to the trained order, while duplicate names are rejected.
        if frames.columns.duplicated().any():
            dupes = frames.columns[frames.columns.duplicated()].tolist()
            raise ValueError(f"Incoming flow frame has duplicate feature columns: {dupes}")
        missing = [name for name in self.feature_order if name not in frames.columns]
        if missing:
            raise ValueError(f"Incoming flow frame is missing required features: {missing}")
        probabilities = self.predict_proba(frames)
        if apply_thresholds and self.model.thresholds:
            indices = predict_with_thresholds(probabilities, self.classes, self.model.thresholds)
        else:
            indices = np.argmax(probabilities, axis=1)
        results: list[dict[str, Any]] = []
        thresholds = self.model.thresholds or {}
        for row_index, class_index in enumerate(indices):
            row_probs = probabilities[row_index]
            label = self.classes[int(class_index)]
            confidence = float(row_probs[int(class_index)])
            sorted_idx = np.argsort(row_probs)[::-1]
            top_label = self.classes[int(sorted_idx[0])]
            top_confidence = float(row_probs[int(sorted_idx[0])])
            action = self.recommended_action(label, confidence)
            results.append({
                "label": label,
                "class": label,
                "confidence": confidence,
                "top_label": top_label,
                "top_confidence": top_confidence,
                "probabilities": {name: float(row_probs[i]) for i, name in enumerate(self.classes)},
                "is_attack": label != "Normal",
                "severity": self.severity(label),
                "recommended_action": action,
                "threshold": float(thresholds.get(label, 1.0 if label == "Normal" else 0.5)),
                "version": self.version,
                "model_name": self.model.model_name,
                "fallback": self.fallback,
            })
        return results

    def explainer(self):
        if self._explainer is None:
            with self._explain_lock:
                if self._explainer is None:
                    from ml.ids2025.explain import ModelExplainer

                    self._explainer = ModelExplainer(self.model)
        return self._explainer

    def explain(self, frame: pd.DataFrame, explanations: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        explainer = self.explainer()
        return explainer.explain_frame(frame, explanations or [])

    def warm(self) -> dict[str, Any]:
        explainer = self.explainer()
        return explainer.warmup(self.feature_order)


class RegistryDetector:
    """Loads the active model, validates it, and falls back to previous versions."""

    def __init__(self, registry_path: Path | None = None) -> None:
        self._lock = threading.RLock()
        self._loaded: LoadedModel | None = None
        self._registry_mtime: float | None = None
        self._registry_path = registry_path
        self.last_error: str | None = None
        self.load_attempts: list[dict[str, Any]] = []

    def _registry_file(self) -> Path:
        if self._registry_path is not None:
            return self._registry_path
        from ml.ids2025.registry_store import registry_path

        return registry_path()

    def _load_entry(self, registry: dict[str, Any], entry: dict[str, Any], fallback: bool) -> LoadedModel:
        enriched = public_entry(entry)
        model_dir = Path(enriched["model_dir_abs"])
        model, metadata = load_model_from_version(model_dir)
        expected_order = list(entry.get("feature_order", []))
        if expected_order and expected_order != list(model.feature_order):
            raise ModelLoadError("Registry entry feature_order does not match model artifact")
        policy_path = model_dir / "policy.json"
        policy = read_json(policy_path, None)
        if not isinstance(policy, dict) or "classes" not in policy:
            raise ModelLoadError(f"Policy file missing/invalid: {policy_path}")
        # Validate thresholds still match the policy and model.
        thresholds = dict(entry.get("thresholds") or {})
        if thresholds and thresholds != {k: float(v) for k, v in (model.thresholds or {}).items()}:
            # The model artifact is authoritative for inference; keep the policy thresholds in sync in memory.
            model.thresholds = {k: float(v) for k, v in thresholds.items() if k != "Normal"}
        return LoadedModel(entry["version"], model, metadata, entry, policy, fallback=fallback)

    def load(self, force: bool = False) -> LoadedModel:
        with self._lock:
            registry_file = self._registry_file()
            mtime = registry_file.stat().st_mtime if registry_file.is_file() else None
            if (
                not force
                and self._loaded is not None
                and mtime is not None
                and self._registry_mtime == mtime
                and self._loaded.version == load_registry().get("active_version")
            ):
                return self._loaded
            registry = load_registry()
            active_entry = get_active_entry(registry)
            if active_entry is None:
                raise ModelLoadError("No active IDS2025 model is registered. Run the training pipeline first.")
            attempts: list[dict[str, Any]] = []
            errors: list[str] = []
            candidates: list[tuple[dict[str, Any], bool]] = [(active_entry, False)]
            previous = registry.get("previous_version")
            if previous:
                prev_entry = find_version(registry, previous)
                if prev_entry is not None and prev_entry.get("version") != active_entry.get("version"):
                    candidates.append((prev_entry, True))
            others = sorted(
                [v for v in registry.get("versions", []) if v.get("version") not in {active_entry.get("version"), previous}],
                key=lambda v: v.get("created_at", ""),
                reverse=True,
            )
            candidates.extend((item, True) for item in others)
            for entry, is_fallback in candidates:
                try:
                    loaded = self._load_entry(registry, entry, fallback=is_fallback)
                    attempts.append({"version": entry.get("version"), "status": "loaded", "fallback": is_fallback})
                    self.load_attempts = attempts
                    self.last_error = errors[-1] if errors else None
                    self._loaded = loaded
                    self._registry_mtime = mtime
                    if errors:
                        LOGGER.warning(
                            "Active IDS2025 model %s failed to load (%s); fell back to %s",
                            active_entry.get("version"), errors[-1], entry.get("version"),
                        )
                    return loaded
                except Exception as exc:
                    message = f"{entry.get('version')}: {type(exc).__name__}: {exc}"
                    errors.append(message)
                    attempts.append({"version": entry.get("version"), "status": "failed", "error": str(exc), "fallback": is_fallback})
                    LOGGER.error("Failed to load IDS2025 model version: %s", message)
            self.load_attempts = attempts
            self.last_error = errors[-1] if errors else "No versions attempted"
            raise ModelLoadError(f"Failed to load any IDS2025 model version: {self.last_error}")

    def get_loaded(self, force: bool = False) -> LoadedModel:
        return self.load(force=force)

    def invalidate(self) -> None:
        with self._lock:
            self._loaded = None
            self._registry_mtime = None

    @property
    def loaded_version(self) -> str | None:
        return self._loaded.version if self._loaded is not None else None


_DEFAULT_DETECTOR = RegistryDetector()


def get_detector() -> RegistryDetector:
    return _DEFAULT_DETECTOR


def reset_detector() -> None:
    _DEFAULT_DETECTOR.invalidate()
    _DEFAULT_DETECTOR.last_error = None
    _DEFAULT_DETECTOR.load_attempts = []


def classify_flows(frames: pd.DataFrame, explain: bool = False) -> list[dict[str, Any]]:
    """Convenience function used by backend services."""
    detector = get_detector()
    loaded = detector.get_loaded()
    results = loaded.predict(frames)
    if explain:
        explanations = loaded.explain(frames, results)
        for result, explanation in zip(results, explanations):
            result["explanation"] = explanation
    return results
