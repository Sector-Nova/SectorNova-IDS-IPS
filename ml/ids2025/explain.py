"""SHAP explanations for IDS2025 models (global, per-class and local)."""
from __future__ import annotations

import json
import math
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from ml.ids2025.common import (
    original_feature_for_transformed,
    prepare_feature_frame,
    read_json,
    write_json,
)

FRIENDLY_FEATURES = {
    "Dst Port": ("destination port", ""),
    "Protocol": ("IP protocol", ""),
    "Flow Duration": ("flow duration", " µs"),
    "Tot Fwd Pkts": ("forward packet count", " packets"),
    "Tot Bwd Pkts": ("backward packet count", " packets"),
    "TotLen Fwd Pkts": ("forward bytes", " bytes"),
    "TotLen Bwd Pkts": ("backward bytes", " bytes"),
    "Fwd Pkt Len Max": ("max forward packet length", " bytes"),
    "Fwd Pkt Len Min": ("min forward packet length", " bytes"),
    "Fwd Pkt Len Mean": ("mean forward packet length", " bytes"),
    "Fwd Pkt Len Std": ("forward packet length std", " bytes"),
    "Bwd Pkt Len Max": ("max backward packet length", " bytes"),
    "Bwd Pkt Len Min": ("min backward packet length", " bytes"),
    "Bwd Pkt Len Mean": ("mean backward packet length", " bytes"),
    "Bwd Pkt Len Std": ("backward packet length std", " bytes"),
    "Flow Byts/s": ("flow bytes per second", " B/s"),
    "Flow Pkts/s": ("flow packets per second", " pkt/s"),
    "Flow IAT Mean": ("mean inter-arrival time", " µs"),
    "Flow IAT Std": ("inter-arrival time std", " µs"),
    "Flow IAT Max": ("max inter-arrival time", " µs"),
    "Flow IAT Min": ("min inter-arrival time", " µs"),
    "Fwd IAT Tot": ("total forward IAT", " µs"),
    "Fwd IAT Mean": ("mean forward IAT", " µs"),
    "Fwd IAT Std": ("forward IAT std", " µs"),
    "Fwd IAT Max": ("max forward IAT", " µs"),
    "Fwd IAT Min": ("min forward IAT", " µs"),
    "Bwd IAT Tot": ("total backward IAT", " µs"),
    "Bwd IAT Mean": ("mean backward IAT", " µs"),
    "Bwd IAT Std": ("backward IAT std", " µs"),
    "Bwd IAT Max": ("max backward IAT", " µs"),
    "Bwd IAT Min": ("min backward IAT", " µs"),
    "Fwd PSH Flags": ("forward PSH flags", ""),
    "Bwd PSH Flags": ("backward PSH flags", ""),
    "Fwd URG Flags": ("forward URG flags", ""),
    "Bwd URG Flags": ("backward URG flags", ""),
    "Fwd Header Len": ("forward header bytes", " bytes"),
    "Bwd Header Len": ("backward header bytes", " bytes"),
    "Fwd Pkts/s": ("forward packets per second", " pkt/s"),
    "Bwd Pkts/s": ("backward packets per second", " pkt/s"),
    "Pkt Len Min": ("min packet length", " bytes"),
    "Pkt Len Max": ("max packet length", " bytes"),
    "Pkt Len Mean": ("mean packet length", " bytes"),
    "Pkt Len Std": ("packet length std", " bytes"),
    "Pkt Len Var": ("packet length variance", ""),
    "FIN Flag Cnt": ("FIN flag count", ""),
    "SYN Flag Cnt": ("SYN flag count", ""),
    "RST Flag Cnt": ("RST flag count", ""),
    "PSH Flag Cnt": ("PSH flag count", ""),
    "ACK Flag Cnt": ("ACK flag count", ""),
    "URG Flag Cnt": ("URG flag count", ""),
    "Pkt Size Avg": ("average packet size", " bytes"),
    "Fwd Seg Size Avg": ("average forward segment size", " bytes"),
    "Bwd Seg Size Avg": ("average backward segment size", " bytes"),
    "Init Fwd Win Byts": ("initial forward window", " bytes"),
    "Init Bwd Win Byts": ("initial backward window", " bytes"),
    "Fwd Act Data Pkts": ("forward payload packets", ""),
}


def _format_value(feature: str, value: Any) -> str:
    try:
        f = float(value)
    except (TypeError, ValueError):
        return str(value)
    if not math.isfinite(f):
        return "missing"
    if feature in {"Dst Port", "Protocol", "Fwd Pkt Len Max"}:
        return f"{int(round(f))}"
    if abs(f) >= 1000:
        return f"{f:,.0f}"
    if abs(f) >= 10:
        return f"{f:.1f}"
    return f"{f:.3f}".rstrip("0").rstrip(".")


def _as_shap_cube(raw: Any, n_rows: int, n_features: int) -> np.ndarray:
    """Normalize shap outputs to (n_rows, n_features, n_outputs)."""
    if isinstance(raw, list):
        arrays = []
        for item in raw:
            arr = np.asarray(item)
            if arr.ndim == 1:
                arr = arr.reshape(n_rows, n_features)
            arrays.append(arr)
        if not arrays:
            return np.zeros((n_rows, n_features, 1))
        return np.stack(arrays, axis=-1)
    arr = np.asarray(raw)
    if arr.ndim == 2:
        if arr.shape == (n_rows, n_features):
            return arr[:, :, None]
        if arr.shape == (n_features, n_rows):
            return arr.T[:, :, None]
        raise ValueError(f"Unexpected 2D SHAP shape {arr.shape}")
    if arr.ndim == 3:
        if arr.shape[0] == n_rows and arr.shape[1] == n_features:
            return arr
        if arr.shape[1] == n_rows and arr.shape[2] == n_features:
            return np.transpose(arr, (1, 2, 0))
        if arr.shape[0] == n_features and arr.shape[1] == n_rows:
            return np.transpose(arr, (1, 0, 2))
        if arr.shape[2] == n_rows and arr.shape[0] == n_features:
            return np.transpose(arr, (2, 0, 1))
    if arr.ndim == 4 and arr.shape[0] == 1:
        return _as_shap_cube(arr[0], n_rows, n_features)
    raise ValueError(f"Unexpected SHAP shape {arr.shape} for rows={n_rows}, features={n_features}")


class ModelExplainer:
    """TreeExplainer wrapper for single-stage and two-stage IDS2025 models."""

    def __init__(self, model: Any) -> None:
        import shap

        self.model = model
        self.shap = shap
        self.explainers: dict[str, Any] = {}
        self.transformed_names = model.feature_names_out()
        self.original_features: list[str] = []
        self.transform_index: dict[str, list[int]] = defaultdict(list)
        for idx, name in enumerate(self.transformed_names):
            original = original_feature_for_transformed(name)
            self.original_features.append(original)
            self.transform_index[original].append(idx)
        self.original_feature_order = list(dict.fromkeys(
            [name for name in self.original_features]
        ))
        self.estimator_global_classes: dict[str, list[int]] = {}
        self.estimator_output_map: dict[str, dict[int, int]] = {}
        for key, estimator in model.estimators.items():
            self.explainers[key] = self._make_explainer(estimator)
            globals_ = [int(v) for v in getattr(estimator, "_ids_global_classes", estimator.classes_)]
            self.estimator_global_classes[key] = globals_
            self.estimator_output_map[key] = {cls: col for col, cls in enumerate(globals_)}
        self.backend = self._backend_name()

    def _make_explainer(self, estimator: Any) -> Any:
        try:
            return self.shap.TreeExplainer(estimator)
        except Exception:
            return self.shap.TreeExplainer(estimator, feature_perturbation="tree_path_dependent")

    def _backend_name(self) -> str:
        names = [type(exp).__name__ for exp in self.explainers.values()]
        return ",".join(sorted(set(names))) if names else "none"

    def _shap_for_transformed(self, key: str, Xt: np.ndarray) -> np.ndarray:
        explainer = self.explainers[key]
        raw = explainer.shap_values(Xt)
        n_rows, n_features = Xt.shape
        cube = _as_shap_cube(raw, n_rows, n_features)
        n_expected = len(self.estimator_global_classes[key])
        if cube.shape[2] != n_expected:
            if cube.shape[2] == 1 and n_expected == 1:
                return cube
            if cube.shape[2] > n_expected:
                cube = cube[:, :, :n_expected]
            else:
                padded = np.zeros((n_rows, n_features, n_expected), dtype=np.float64)
                padded[:, :, : cube.shape[2]] = cube
                cube = padded
        return np.asarray(cube, dtype=np.float64)

    def _aggregate(self, shap_row: np.ndarray) -> dict[str, float]:
        result: dict[str, float] = {}
        for idx, original in enumerate(self.original_features):
            result[original] = result.get(original, 0.0) + float(shap_row[idx])
        return result

    def _target_spec(self, row_result: dict[str, Any], true_label: str | None = None) -> tuple[str, int | None]:
        """Return (estimator key, global class index) explaining a row's decision."""
        label = true_label or row_result.get("label", "Normal")
        classes = self.model.classes
        normal_idx = classes.index("Normal")
        if self.model.design == "single":
            return "single", classes.index(label) if label in classes else normal_idx
        if self.model.design == "two_stage":
            if label != "Normal" and label in classes:
                gidx = classes.index(label)
                if gidx in self.estimator_output_map["stage2"]:
                    return "stage2", gidx
                return "stage1", 1
            return "stage1", 0
        return "single", 0

    def _explain_cube_for_rows(
        self,
        prepared: pd.DataFrame,
        results: list[dict[str, Any]],
        true_labels: list[str] | None = None,
    ) -> tuple[np.ndarray, list[dict[str, float]], list[float]]:
        Xt = self.model.transform(prepared)
        n_rows = len(prepared)
        shap_values: list[dict[str, float] | None] = [None] * n_rows
        base_values: list[float] = [0.0] * n_rows
        # Group rows by estimator so each estimator runs SHAP once in chunks.
        groups: dict[str, list[int]] = defaultdict(list)
        specs: list[tuple[str, int]] = []
        for row_idx in range(n_rows):
            label = true_labels[row_idx] if true_labels is not None else None
            spec = self._target_spec(results[row_idx], label)
            specs.append(spec)
            groups[spec[0]].append(row_idx)
        for key, row_indices in groups.items():
            idx_array = np.asarray(row_indices, dtype=np.int64)
            cube = self._shap_for_transformed(key, Xt[idx_array])
            out_map = self.estimator_output_map[key]
            explainer = self.explainers[key]
            base = getattr(explainer, "expected_value", 0.0)
            base_array = np.asarray(base).reshape(-1)
            for local_pos, row_idx in enumerate(row_indices):
                _, global_idx = specs[row_idx]
                col = out_map.get(global_idx if global_idx is not None else 0, 0)
                shap_values[row_idx] = self._aggregate(cube[local_pos, :, col])
                if base_array.size > col:
                    base_values[row_idx] = float(base_array[col])
                elif base_array.size:
                    base_values[row_idx] = float(base_array[0])
        return Xt, shap_values, base_values  # type: ignore[return-value]

    def explain_frame(
        self,
        frame: pd.DataFrame | list[dict[str, Any]],
        results: list[dict[str, Any]] | None = None,
        true_labels: list[str] | None = None,
        top_k: int = 5,
        include_raw_shap: bool = False,
    ) -> list[dict[str, Any]]:
        prepared = prepare_feature_frame(pd.DataFrame(frame), self.model.feature_order)
        if results is None:
            probs = self.model.predict_proba(prepared)
            labels = self.model.predict_from_proba(probs, use_thresholds=bool(self.model.thresholds))
            results = [{"label": str(label), "confidence": float(probs[i, self.model.classes.index(str(label))])}
                       for i, label in enumerate(labels)]
        Xt, shap_maps, bases = self._explain_cube_for_rows(prepared, results, true_labels)
        explanations: list[dict[str, Any]] = []
        for row_pos, row in enumerate(prepared.itertuples(index=False)):
            row_dict = dict(zip(prepared.columns, row))
            shap_map = shap_maps[row_pos]
            values = np.asarray(list(shap_map.values()), dtype=np.float64)
            total_abs = float(np.abs(values).sum()) or 1.0
            ordered = sorted(shap_map.items(), key=lambda kv: abs(kv[1]), reverse=True)[:top_k]
            terms = []
            reasons = []
            for feature, value in ordered:
                friendly, unit = FRIENDLY_FEATURES.get(feature, (feature, ""))
                direction = "increased" if value >= 0 else "decreased"
                formatted = _format_value(feature, row_dict.get(feature))
                text = (
                    f"{friendly} ({formatted}{unit}) {direction} the predicted "
                    f"{results[row_pos].get('label', 'Normal')} score "
                    f"(SHAP {value:+.3f}, {abs(value) / total_abs * 100:.1f}% of |SHAP|)"
                )
                terms.append({
                    "feature": feature,
                    "friendly_name": friendly,
                    "value": float(row_dict.get(feature, 0.0)) if pd.notna(row_dict.get(feature)) else None,
                    "shap": float(value),
                    "direction": direction,
                    "share": float(abs(value) / total_abs),
                    "text": text,
                })
                reasons.append(text)
            summary = (
                f"Predicted {results[row_pos].get('label', 'Normal')} "
                f"(confidence {results[row_pos].get('confidence', 0.0):.3f}). "
                + ("Top reasons: " + "; ".join(reasons[:3]) if reasons else "No dominant feature contribution.")
            )
            explanations.append({
                "terms": terms,
                "reason": summary,
                "plain_english": summary,
                "base_value": float(bases[row_pos]),
                "method": "shap.TreeExplainer",
                **({"raw_shap": shap_map} if include_raw_shap else {}),
            })
        return explanations

    def explain_instance(self, frame: pd.DataFrame | dict[str, Any], top_k: int = 5) -> dict[str, Any]:
        prepared = prepare_feature_frame(pd.DataFrame(frame) if not isinstance(frame, pd.DataFrame) else frame, self.model.feature_order)
        result = self.model.predict_proba(prepared)
        labels = self.model.predict_from_proba(result, use_thresholds=bool(self.model.thresholds))
        rows = [{
            "label": str(labels[0]),
            "confidence": float(result[0, self.model.classes.index(str(labels[0]))]),
        }]
        return self.explain_frame(prepared, results=rows, top_k=top_k)[0]

    def warmup(self, feature_order: list[str]) -> dict[str, Any]:
        dummy = pd.DataFrame([{name: 0.0 for name in feature_order}])
        dummy["Dst Port"] = 443.0
        dummy["Protocol"] = 6.0
        t0 = time.perf_counter()
        explanation = self.explain_instance(dummy, top_k=3)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "available": True,
            "backend": self.backend,
            "warmup_ms": elapsed_ms,
            "sample_reason": explanation["reason"],
        }

    def generate_global(
        self,
        sample: pd.DataFrame,
        sample_labels: list[str] | np.ndarray,
        out_dir: Path,
        classes: list[str],
        max_rows: int = 420,
        seed: int = 42,
    ) -> dict[str, Any]:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        rng = np.random.default_rng(seed)
        y = np.asarray(sample_labels, dtype=object)
        selected: list[int] = []
        per_class_budget = max(20, max_rows // max(len(classes), 1))
        for cls in classes:
            idx = np.flatnonzero(y == cls)
            if len(idx) > per_class_budget:
                idx = rng.choice(idx, size=per_class_budget, replace=False)
            selected.extend(int(i) for i in idx)
        if not selected:
            selected = list(range(min(len(sample), max_rows)))
        prepared = sample.iloc[selected].reset_index(drop=True)
        y_sel = y[selected]
        # Build pseudo results from predictions (true labels used for SHAP target).
        probs = self.model.predict_proba(prepared)
        results = []
        for i in range(len(prepared)):
            pred = self.model.classes[int(np.argmax(probs[i]))]
            results.append({"label": pred, "confidence": float(np.max(probs[i]))})
        Xt, shap_maps, bases = self._explain_cube_for_rows(prepared, results, [str(v) for v in y_sel])
        feature_names = list(dict.fromkeys(self.original_features))
        # Per-row aggregated contributions (for true class).
        rows_by_feature = {name: np.asarray([abs(m.get(name, 0.0)) for m in shap_maps], dtype=np.float64) for name in feature_names}
        per_class: dict[str, dict[str, Any]] = {}
        for cls in classes:
            cls_mask = np.asarray([str(v) == cls for v in y_sel])
            if not cls_mask.any():
                continue
            importance = {name: float(values[cls_mask].mean()) for name, values in rows_by_feature.items()}
            ordered = sorted(importance.items(), key=lambda kv: kv[1], reverse=True)
            per_class[cls] = {
                "support": int(cls_mask.sum()),
                "top_features": [
                    {"feature": feature, "mean_abs_shap": value, "friendly_name": FRIENDLY_FEATURES.get(feature, (feature, ""))[0]}
                    for feature, value in ordered[:12]
                ],
            }
        global_importance = sorted(
            (
                {"feature": name, "friendly_name": FRIENDLY_FEATURES.get(name, (name, ""))[0], "mean_abs_shap": float(values.mean())}
                for name, values in rows_by_feature.items()
            ),
            key=lambda item: item["mean_abs_shap"], reverse=True,
        )
        attack_mask = np.asarray([str(v) != "Normal" for v in y_sel])
        attack_importance = sorted(
            (
                {"feature": name, "mean_abs_shap": float(values[attack_mask].mean()) if attack_mask.any() else 0.0}
                for name, values in rows_by_feature.items()
            ),
            key=lambda item: item["mean_abs_shap"], reverse=True,
        )
        payload = {
            "method": "shap.TreeExplainer",
            "backend": self.backend,
            "sample_rows": int(len(prepared)),
            "sample_per_class": {cls: int((y_sel == cls).sum()) for cls in classes},
            "global_importance": global_importance[:20],
            "attack_only_importance": attack_importance[:20],
            "per_class": per_class,
        }
        write_json(out_dir / "shap_global.json", payload)
        # Global summary bar chart.
        top = global_importance[:15][::-1]
        fig, ax = plt.subplots(figsize=(9, 5.5), dpi=120)
        ax.barh([item["feature"] for item in top], [item["mean_abs_shap"] for item in top], color="#3b82f6")
        ax.set_xlabel("mean |SHAP value| (micro/source units)")
        ax.set_title("IDS2025 global SHAP summary (true-class explanations)")
        ax.grid(axis="x", alpha=0.25)
        fig.tight_layout()
        fig.savefig(out_dir / "shap_summary.png")
        plt.close(fig)
        # Per-class heatmap of top global features.
        top_features = [item["feature"] for item in global_importance[:8]]
        matrix = np.zeros((len(top_features), len(classes)), dtype=np.float64)
        for col, cls in enumerate(classes):
            info = per_class.get(cls)
            if not info:
                continue
            mapping = {item["feature"]: item["mean_abs_shap"] for item in info["top_features"]}
            # Recompute missing features from rows_by_feature for full matrix.
            cls_mask = np.asarray([str(v) == cls for v in y_sel])
            if cls_mask.any():
                for row_idx, feature in enumerate(top_features):
                    matrix[row_idx, col] = float(rows_by_feature[feature][cls_mask].mean())
            del mapping
        fig, ax = plt.subplots(figsize=(9, 5.0), dpi=120)
        image = ax.imshow(matrix, aspect="auto", cmap="viridis")
        ax.set_xticks(range(len(classes)))
        ax.set_xticklabels(classes, rotation=30, ha="right")
        ax.set_yticks(range(len(top_features)))
        ax.set_yticklabels(top_features)
        ax.set_title("Per-class mean |SHAP value| (IDS2025)")
        fig.colorbar(image, ax=ax, label="mean |SHAP value|")
        fig.tight_layout()
        fig.savefig(out_dir / "shap_per_class.png")
        plt.close(fig)
        return payload


def generate_shap_for_version(
    version_dir: Path,
    sample: pd.DataFrame,
    sample_labels: list[str] | np.ndarray,
    classes: list[str],
    max_rows: int = 420,
    seed: int = 42,
) -> dict[str, Any]:
    from ml.ids2025.inference import load_model_from_version

    model, _ = load_model_from_version(version_dir)
    explainer = ModelExplainer(model)
    return explainer.generate_global(sample, sample_labels, version_dir, classes, max_rows=max_rows, seed=seed)
