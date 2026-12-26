"""Model inference service.

Primary path: the registry-aware IDS2025 detector (ml.ids2025.inference),
which validates feature order, loads the active version and falls back to a
previous version if the active artifact fails validation.  The legacy
starter ``FlowDetector`` is kept only as a last-resort compatibility fallback
when no IDS2025 version has ever been registered.
"""
from __future__ import annotations

# Windows DLL-order workaround: load LightGBM (via the package preload) before
# pandas so LightGBM native predict does not crash with an access violation.
import ml.ids2025  # noqa: F401

import logging
from typing import Any

import pandas as pd

LOGGER = logging.getLogger("sectornova.detector")


def classify_flows(flows: pd.DataFrame, explain: bool = False) -> list[dict]:
    """Classify flows with the active registered IDS2025 model.

    Signature stays compatible with the starter service: a DataFrame in, a list
    of prediction dicts out.  If no registry exists yet (fresh checkout) the
    legacy baseline ``ml.predict.FlowDetector`` is attempted.
    """
    try:
        from ml.ids2025.inference import classify_flows as _classify
    except Exception as exc:  # pragma: no cover - ml package missing
        LOGGER.warning("IDS2025 inference unavailable (%s); using legacy detector", exc)
        from ml.predict import FlowDetector

        return FlowDetector().predict(flows)
    try:
        return _classify(flows, explain=explain)
    except Exception as exc:
        from ml.ids2025.inference import ModelLoadError

        if not isinstance(exc, ModelLoadError):
            raise
        LOGGER.warning("No registered IDS2025 model could be loaded: %s", exc)
        from ml.predict import FlowDetector

        # Legacy model is only usable when it exists; otherwise surface the
        # registry error to the caller.
        from ml.config import MODEL_DIR

        if (MODEL_DIR / "flow_classifier.joblib").is_file():
            return FlowDetector().predict(flows)
        raise


def classify_flows_detailed(flows: pd.DataFrame, explain: bool = False) -> tuple[Any, list[dict]]:
    """Return (LoadedModel, results) for callers that need policy/explainer."""
    from ml.ids2025.inference import get_detector

    loaded = get_detector().get_loaded()
    results = loaded.predict(flows)
    if explain:
        explanations = loaded.explain(flows, results)
        for result, explanation in zip(results, explanations):
            result["explanation"] = explanation
    return loaded, results
