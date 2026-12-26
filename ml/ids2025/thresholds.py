"""STEP 7: probability calibration, per-class thresholds and prevention policy.

Usage:
  python -m ml.ids2025.thresholds --version <version> [--fpr 0.01]
"""
from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from ml.ids2025.common import (
    VectorCalibrator,
    attack_classes,
    class_order,
    config,
    path_for,
    read_json,
    write_json,
)
from ml.ids2025.metrics import compute_metrics, predict_with_thresholds


def batch_predict_raw(model: Any, frame: pd.DataFrame, batch_size: int = 250000) -> np.ndarray:
    """Transform and predict in chunks to bound peak memory on full val/test."""
    n = len(frame)
    if n == 0:
        return np.zeros((0, len(model.classes)), dtype=np.float64)
    parts = []
    for start in range(0, n, batch_size):
        batch = frame.iloc[start : start + batch_size]
        parts.append(model.base_proba_from_transformed(model.transform(batch)))
    return np.concatenate(parts, axis=0)


def _labels_to_codes(labels: pd.Series | np.ndarray, classes: list[str]) -> np.ndarray:
    lookup = {name: index for index, name in enumerate(classes)}
    values = np.asarray(labels, dtype=object)
    return np.asarray([lookup[str(value)] for value in values], dtype=np.int64)


def temporal_class_split(
    timestamps: np.ndarray,
    y: np.ndarray,
    fraction: float = 0.5,
) -> tuple[np.ndarray, np.ndarray]:
    """Split each class into earlier/later contiguous blocks (calibration first)."""
    n = len(y)
    timestamps = np.asarray(timestamps, dtype="datetime64[ns]").astype("int64")
    cal_mask = np.zeros(n, dtype=bool)
    for cls in np.unique(y):
        indices = np.flatnonzero(y == cls)
        order = indices[np.argsort(timestamps[indices], kind="stable")]
        cut = max(1, min(len(order) - 1, int(round(len(order) * fraction)))) if len(order) > 1 else len(order)
        cal_mask[order[:cut]] = True
    thr_mask = ~cal_mask
    if not thr_mask.any():
        thr_mask = cal_mask.copy()
    if not cal_mask.any():
        cal_mask = thr_mask.copy()
    return np.flatnonzero(cal_mask), np.flatnonzero(thr_mask)


def _macro_f1_from_codes(y_true: np.ndarray, pred: np.ndarray, n_classes: int) -> tuple[float, np.ndarray]:
    cm = np.bincount(y_true * n_classes + pred, minlength=n_classes * n_classes).reshape(n_classes, n_classes).astype(np.float64)
    tp = np.diag(cm)
    fp = cm.sum(axis=0) - tp
    fn = cm.sum(axis=1) - tp
    denom = 2 * tp + fp + fn
    f1 = np.where(denom > 0, 2 * tp / np.maximum(denom, 1e-12), 0.0)
    return float(f1.mean()), f1


def _threshold_candidates(min_threshold: float, max_threshold: float, grid_size: int) -> np.ndarray:
    base = np.linspace(float(min_threshold), float(max_threshold), int(grid_size))
    return np.unique(np.concatenate([base, np.asarray([min_threshold, 0.5, 0.75, 0.9, 0.95, 0.99, 0.995, 0.999, 1.0])]))


def tune_per_class_thresholds(
    probabilities: np.ndarray,
    y_true: np.ndarray,
    classes: list[str],
    target_fpr: float = 0.01,
    min_threshold: float = 0.5,
    max_threshold: float = 0.999,
    grid_size: int = 61,
    safety_margin: float = 0.8,
    max_normal_rows: int = 100000,
    seed: int = 42,
    passes: int = 2,
) -> tuple[dict[str, float], dict[str, Any]]:
    """Greedy coordinate ascent on per-class thresholds with a Normal FPR cap.

    Only TRAIN-independent validation data is expected here. The safety margin
    (default 0.8) targets 0.8% Normal FPR for a 1% requirement to absorb finite
    sample variation between validation and held-out test days.
    """
    probs = np.asarray(probabilities, dtype=np.float64)
    y = np.asarray(y_true, dtype=np.int64)
    classes = list(classes)
    n_classes = len(classes)
    normal_idx = classes.index("Normal")
    attack_indices = [i for i in range(n_classes) if i != normal_idx]

    # Keep every attack row (rare classes matter) and a deterministic sample of Normal rows.
    rng = np.random.default_rng(seed)
    normal_rows = np.flatnonzero(y == normal_idx)
    if len(normal_rows) > max_normal_rows:
        normal_rows = np.sort(rng.choice(normal_rows, size=max_normal_rows, replace=False))
    attack_rows = np.flatnonzero(y != normal_idx)
    rows = np.concatenate([normal_rows, attack_rows])
    p = probs[rows]
    yy = y[rows]
    normal_mask = yy == normal_idx
    effective_target = float(target_fpr) * float(safety_margin)
    candidates = _threshold_candidates(min_threshold, max_threshold, grid_size)

    thresholds = {cls: float(max_threshold) for cls in classes}
    thresholds["Normal"] = 1.0
    # Keep current pass matrix for all attack classes.
    pass_matrix = np.stack([p[:, idx] >= thresholds[classes[idx]] for idx in attack_indices], axis=0)

    def evaluate_state() -> tuple[np.ndarray, float]:
        any_pass = pass_matrix.any(axis=0)
        attack_matrix = p[:, attack_indices]
        masked = np.where(pass_matrix.T, attack_matrix, -1.0)
        best_local = masked.argmax(axis=1)
        pred = np.full(len(p), normal_idx, dtype=np.int64)
        pred[any_pass] = np.asarray(attack_indices, dtype=np.int64)[best_local[any_pass]]
        fpr = float(any_pass[normal_mask].mean()) if normal_mask.any() else 0.0
        return pred, fpr

    best_pred, best_fpr = evaluate_state()
    best_score, _ = _macro_f1_from_codes(yy, best_pred, n_classes)
    best_recalls = {
        classes[idx]: float(((best_pred == idx) & (yy == idx)).sum() / max((yy == idx).sum(), 1))
        for idx in attack_indices
    }
    history: list[dict[str, Any]] = []
    for pass_index in range(int(passes)):
        changed = False
        for local_idx, class_idx in enumerate(attack_indices):
            other_mask = np.ones(len(attack_indices), dtype=bool)
            other_mask[local_idx] = False
            other_pass = pass_matrix[other_mask].any(axis=0) if other_mask.any() else np.zeros(len(p), dtype=bool)
            other_best = np.where(other_pass, p[:, attack_indices][:, other_mask].max(axis=1), -1.0) if other_mask.any() else np.full(len(p), -1.0)
            current = thresholds[classes[class_idx]]
            class_probs = p[:, class_idx]
            best_t = current
            best_choice_score = -1.0
            best_choice_fpr = 1.0
            for threshold in candidates:
                if threshold < min_threshold or threshold > max_threshold:
                    continue
                c_pass = class_probs >= threshold
                any_pass = other_pass | c_pass
                fpr = float(any_pass[normal_mask].mean()) if normal_mask.any() else 0.0
                if fpr > effective_target:
                    continue
                # Class c wins ties against other classes (deterministic).
                pred_c = c_pass & (class_probs >= other_best)
                pred = np.full(len(p), normal_idx, dtype=np.int64)
                other_wins = other_pass & ~pred_c
                if other_wins.any():
                    other_masked = np.where(other_pass[:, None] & ~pred_c[:, None], p[:, attack_indices], -1.0)
                    other_masked[:, local_idx] = -1.0
                    other_best_local = other_masked.argmax(axis=1)
                    pred[other_wins] = np.asarray(attack_indices, dtype=np.int64)[other_best_local[other_wins]]
                pred[pred_c] = class_idx
                score, _ = _macro_f1_from_codes(yy, pred, n_classes)
                # Secondary objective: attack recall for this class.
                recall = float((pred[yy == class_idx] == class_idx).mean()) if (yy == class_idx).any() else 0.0
                objective = score + 1e-6 * recall
                if objective > best_choice_score + 1e-12 or (
                    abs(objective - best_choice_score) <= 1e-12 and threshold < best_t
                ):
                    best_choice_score = objective
                    best_t = float(threshold)
                    best_choice_fpr = fpr
            if best_t != current:
                thresholds[classes[class_idx]] = best_t
                pass_matrix[local_idx] = class_probs >= best_t
                changed = True
            history.append({
                "pass": pass_index + 1,
                "class": classes[class_idx],
                "threshold": thresholds[classes[class_idx]],
                "macro_f1_subset": float(best_choice_score if best_choice_score >= 0 else best_score),
                "normal_fpr_subset": float(best_choice_fpr),
            })
        final_pred, final_fpr = evaluate_state()
        final_score, _ = _macro_f1_from_codes(yy, final_pred, n_classes)
        best_score = final_score
        best_fpr = final_fpr
        if not changed:
            break

    report = {
        "target_normal_fpr": float(target_fpr),
        "effective_tuning_target_fpr": effective_target,
        "tuning_rows": int(len(yy)),
        "tuning_normal_rows": int(normal_mask.sum()),
        "tuning_attack_rows": int((~normal_mask).sum()),
        "tuning_subset_macro_f1": best_score,
        "tuning_subset_normal_fpr": best_fpr,
        "thresholds": thresholds,
        "grid_size": int(grid_size),
        "candidates": int(len(candidates)),
        "history": history[-12:],
    }
    return thresholds, report


def policy_from_config(version: str, thresholds: dict[str, float], extra: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = config()
    prevention = cfg.get("prevention", {})
    severity_map = prevention.get("severity", {})
    high_actions = prevention.get("high_confidence_actions", {})
    low_action = prevention.get("low_confidence_action", "alert_only")
    temp_seconds = int(prevention.get("temporary_block_seconds", 900))
    policy_classes: dict[str, Any] = {
        "Normal": {
            "severity": severity_map.get("Normal", "Low"),
            "recommended_action": "allow",
            "high_confidence_action": "allow",
            "low_confidence_action": "allow",
            "auto_block": False,
            "action": "allow",
            "threshold": 1.0,
        }
    }
    for cls in attack_classes():
        high_action = high_actions.get(cls, "alert_only")
        policy_classes[cls] = {
            "severity": severity_map.get(cls, "Medium"),
            "recommended_action": high_action,
            "high_confidence_action": high_action,
            "low_confidence_action": low_action,
            "auto_block": high_action in {"auto_block", "block_and_alert"},
            "temporary_block_seconds": temp_seconds,
            "action": high_action,
            "threshold": float(thresholds.get(cls, 1.0)),
        }
    return {
        "dataset": "IDS2025",
        "version": version,
        "dry_run_default": bool(prevention.get("default_dry_run", True)),
        "calibration": (extra or {}).get("calibration", {}),
        "target_normal_fpr": float(cfg.get("thresholds", {}).get("target_normal_fpr", 0.01)),
        "low_confidence_action": low_action,
        "high_confidence_rule": "If predicted attack class probability >= class threshold (and class is not Normal), apply that class high_confidence_action; otherwise alert_only. Normal predictions are allowed.",
        "severity_scale": ["Low", "Medium", "High", "Critical"],
        "classes": policy_classes,
        "thresholds": dict(thresholds),
        "whitelist_policy": (
            "Whitelisted and protected IPs (whitelist_ips table, settings.whitelist_ips, "
            "admin_ips, gateways and host addresses) are never auto-blocked; DRY_RUN=true "
            "records intended actions without changing the blocklist."
        ),
        "temporary_block_seconds": temp_seconds,
        "threshold_tuning": (extra or {}).get("threshold_tuning", {}),
    }


def fit_calibrator(
    model: Any,
    frames: pd.DataFrame,
    y_codes: np.ndarray,
    classes: list[str],
    cal_indices: np.ndarray,
    method: str | None = None,
    raw_full: np.ndarray | None = None,
) -> tuple[VectorCalibrator, dict[str, Any]]:
    """Fit per-class calibration on the calibration half of validation only."""
    cfg = config()
    chosen = method or cfg.get("calibration", {}).get("method", "isotonic")
    raw = np.asarray(raw_full, dtype=np.float64) if raw_full is not None else model.raw_proba(frames)
    calibrator = VectorCalibrator(method=chosen, classes=classes)
    labels = np.asarray([classes[i] for i in y_codes[cal_indices]], dtype=object)
    calibrator.fit(raw[cal_indices], labels)
    info = {
        "method": chosen,
        "fit_rows": int(len(cal_indices)),
        "fit_split": "validation calibration block (earliest 50% per class)",
        "classes": classes,
    }
    return calibrator, info


def calibrate_and_tune_model(
    model: Any,
    X_val: pd.DataFrame,
    y_val: np.ndarray,
    val_timestamps: np.ndarray,
    target_fpr: float | None = None,
    version: str = "unversioned",
) -> dict[str, Any]:
    """Fit calibration + thresholds on validation only; return artifacts dict."""
    cfg = config()
    classes = list(model.classes)
    th_cfg = cfg.get("thresholds", {})
    target = float(target_fpr if target_fpr is not None else th_cfg.get("target_normal_fpr", 0.01))
    cal_idx, thr_idx = temporal_class_split(val_timestamps, y_val, 0.5)
    raw_val = batch_predict_raw(model, X_val)
    calibrator, cal_info = fit_calibrator(model, X_val, y_val, classes, cal_idx, raw_full=raw_val)
    model.calibrator = calibrator
    val_probs = model.calibrate_proba(raw_val)
    thresholds, tuning_report = tune_per_class_thresholds(
        val_probs[thr_idx],
        y_val[thr_idx],
        classes,
        target_fpr=target,
        min_threshold=float(th_cfg.get("min_attack_threshold", 0.5)),
        max_threshold=float(th_cfg.get("max_attack_threshold", 0.999)),
        grid_size=int(th_cfg.get("grid_size", 61)),
    )
    model.thresholds = dict(thresholds)
    val_metrics_raw = compute_metrics(y_val, raw_val, classes, thresholds=None)
    val_metrics_cal = compute_metrics(y_val, val_probs, classes, thresholds=None)
    val_metrics_tuned = compute_metrics(y_val, val_probs, classes, thresholds=thresholds)
    thr_metrics_tuned = compute_metrics(y_val[thr_idx], val_probs[thr_idx], classes, thresholds=thresholds)
    policy = policy_from_config(
        version,
        thresholds,
        extra={"calibration": cal_info, "threshold_tuning": tuning_report},
    )
    return {
        "calibrator": calibrator,
        "thresholds": thresholds,
        "calibration_info": cal_info,
        "threshold_report": tuning_report,
        "policy": policy,
        "calibration_indices": cal_idx,
        "threshold_indices": thr_idx,
        "val_metrics_raw": val_metrics_raw,
        "val_metrics_calibrated_argmax": val_metrics_cal,
        "val_metrics_calibrated_thresholded": val_metrics_tuned,
        "val_threshold_block_metrics": thr_metrics_tuned,
        "val_probs": val_probs,
    }


def load_version_artifacts(model_dir: Path) -> dict[str, Any]:
    metadata_path = model_dir / "metadata.json"
    if not metadata_path.is_file():
        raise FileNotFoundError(f"metadata.json not found in {model_dir}")
    return read_json(metadata_path, {})


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True, help="Version directory name under ml/models/ids2025/versions/")
    parser.add_argument("--fpr", type=float, default=None)
    args = parser.parse_args()
    # Imported lazily to avoid circular imports during training.
    from ml.ids2025.data import labels_to_codes, load_split
    from ml.ids2025.inference import load_model_from_version

    version_dir = path_for("model_dir") / "versions" / args.version
    model, metadata = load_model_from_version(version_dir)
    features = list(model.feature_order)
    X_val, y_val_labels, val_ts, _ = load_split(path_for("split_dir") / "val.parquet", features=features, with_timestamps=True)
    classes = class_order()
    y_val = labels_to_codes(y_val_labels, classes)
    result = calibrate_and_tune_model(
        model, X_val, y_val, val_ts, target_fpr=args.fpr, version=args.version
    )
    write_json(version_dir / "thresholds.json", {
        "version": args.version,
        "thresholds": result["thresholds"],
        "calibration": result["calibration_info"],
        "tuning": result["threshold_report"],
    })
    write_json(version_dir / "policy.json", result["policy"])
    import joblib
    joblib.dump(model, version_dir / "model.joblib")
    write_json(version_dir / "metrics_val.json", {
        "raw_argmax": result["val_metrics_raw"],
        "calibrated_argmax": result["val_metrics_calibrated_argmax"],
        "calibrated_thresholded": result["val_metrics_calibrated_thresholded"],
        "threshold_block": result["val_threshold_block_metrics"],
    })
    metadata["thresholds"] = result["thresholds"]
    metadata["calibration"] = result["calibration_info"]
    metadata["policy_file"] = "policy.json"
    metadata["thresholds_file"] = "thresholds.json"
    write_json(version_dir / "metadata.json", metadata)
    # Update registry entry if present.
    registry_path = path_for("registry")
    registry = read_json(registry_path, {"active_version": None, "versions": []})
    for entry in registry.get("versions", []):
        if entry.get("version") == args.version:
            entry["thresholds"] = result["thresholds"]
            entry["policy"] = result["policy"]
            entry["metrics"]["val_thresholded"] = {
                key: result["val_metrics_calibrated_thresholded"][key]
                for key in ("accuracy", "balanced_accuracy", "macro_f1", "normal_fpr", "attack_macro_recall", "mcc")
            }
            break
    write_json(registry_path, registry)
    print(f"[thresholds] {args.version}: thresholds={result['thresholds']}")
    print(f"[thresholds] val thresholded macro_f1={result['val_metrics_calibrated_thresholded']['macro_f1']:.4f} "
          f"normal_fpr={result['val_metrics_calibrated_thresholded']['normal_fpr']:.4f}")


if __name__ == "__main__":
    main()
