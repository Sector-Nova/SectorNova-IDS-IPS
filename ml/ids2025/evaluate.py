"""STEP 6: Full held-out test evaluation, plots, latency and error analysis.

Usage:
  python -m ml.ids2025.evaluate [--version <version>] [--no-shap]
"""
from __future__ import annotations

import argparse
import time
from collections import Counter
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from ml.ids2025.common import (
    ROOT,
    class_order,
    config,
    feature_names,
    model_feature_names,
    path_for,
    read_json,
    write_json,
)
from ml.ids2025.data import labels_to_codes, load_split, sample_positions
from ml.ids2025.metrics import compute_metrics
from ml.ids2025.registry_store import (
    find_version,
    load_registry,
    now_iso,
    resolve,
    update_entry,
)


def _downsample_curve(x: np.ndarray, y: np.ndarray, max_points: int = 80) -> tuple[list[float], list[float]]:
    n = len(x)
    if n <= max_points:
        indices = np.arange(n)
    else:
        indices = np.unique(np.linspace(0, n - 1, max_points).round().astype(int))
    return [round(float(v), 6) for v in np.asarray(x)[indices]], [round(float(v), 6) for v in np.asarray(y)[indices]]


def build_curves(y_true: np.ndarray, probs: np.ndarray, classes: list[str]) -> dict[str, Any]:
    from sklearn.metrics import average_precision_score, precision_recall_curve, roc_auc_score, roc_curve

    curves: dict[str, Any] = {"roc": {}, "pr": {}, "classes": classes}
    labels = list(range(len(classes)))
    for index, cls in enumerate(classes):
        binary = (y_true == index).astype(int)
        entry = {"support": int(binary.sum()), "roc_auc": None, "pr_auc": None}
        if binary.any() and binary.sum() < len(binary):
            try:
                fpr, tpr, _ = roc_curve(binary, probs[:, index])
                x, y = _downsample_curve(fpr, tpr)
                entry["roc"] = {"fpr": x, "tpr": y}
                entry["roc_auc"] = float(roc_auc_score(binary, probs[:, index]))
            except ValueError:
                pass
            try:
                precision, recall, _ = precision_recall_curve(binary, probs[:, index])
                # PR curve comes with recall descending; reverse for left-to-right plotting.
                precision = precision[::-1]
                recall = recall[::-1]
                x, y = _downsample_curve(recall, precision)
                entry["pr"] = {"recall": x, "precision": y}
                entry["pr_auc"] = float(average_precision_score(binary, probs[:, index]))
            except ValueError:
                pass
        curves["roc"][cls] = entry
        curves["pr"][cls] = entry
    # Macro/weighted summary from the thresholded metrics is stored elsewhere.
    del labels
    return curves


def plot_confusion_matrix(cm: list[list[int]], classes: list[str], path: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    matrix = np.asarray(cm, dtype=np.float64)
    fig, axes = plt.subplots(1, 2, figsize=(13, 5.5), dpi=120)
    ax = axes[0]
    image = ax.imshow(np.log1p(matrix), cmap="Blues")
    ax.set_title("Confusion matrix (counts; color = log1p count)")
    ax.set_xticks(range(len(classes)))
    ax.set_xticklabels(classes, rotation=35, ha="right")
    ax.set_yticks(range(len(classes)))
    ax.set_yticklabels(classes)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("True")
    for i in range(len(classes)):
        for j in range(len(classes)):
            value = int(matrix[i, j])
            text = f"{value:,}" if value < 10000 else f"{value/1000:.0f}k"
            ax.text(j, i, text, ha="center", va="center", fontsize=7.5,
                    color="white" if matrix[i, j] > matrix.max() * 0.15 else "black")
    fig.colorbar(image, ax=ax, fraction=0.046, pad=0.04)
    ax = axes[1]
    row_sums = matrix.sum(axis=1, keepdims=True)
    normalized = np.divide(matrix, row_sums, out=np.zeros_like(matrix), where=row_sums > 0)
    image = ax.imshow(normalized, cmap="Blues", vmin=0.0, vmax=1.0)
    ax.set_title("Confusion matrix (row-normalized recall)")
    ax.set_xticks(range(len(classes)))
    ax.set_xticklabels(classes, rotation=35, ha="right")
    ax.set_yticks(range(len(classes)))
    ax.set_yticklabels(classes)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("True")
    for i in range(len(classes)):
        for j in range(len(classes)):
            ax.text(j, i, f"{normalized[i, j] * 100:.1f}%", ha="center", va="center", fontsize=7.5,
                    color="white" if normalized[i, j] > 0.55 else "black")
    fig.colorbar(image, ax=ax, fraction=0.046, pad=0.04)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)


def plot_roc_pr(curves: dict[str, Any], classes: list[str], roc_path: Path, pr_path: Path) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    palette = ["#2563eb", "#dc2626", "#16a34a", "#d97706", "#7c3aed", "#0891b2", "#be185d", "#475569"]
    fig, ax = plt.subplots(figsize=(8.2, 6.0), dpi=120)
    for idx, cls in enumerate(classes):
        info = curves["roc"].get(cls, {})
        curve = info.get("roc") if "roc" in info else info
        if curve:
            ax.plot(curve["fpr"], curve["tpr"], label=f"{cls} (AUC={info['roc_auc']:.3f})", color=palette[idx % len(palette)], lw=1.5)
    ax.plot([0, 1], [0, 1], linestyle="--", color="#94a3b8", lw=1)
    ax.set_xlabel("False positive rate")
    ax.set_ylabel("True positive rate")
    ax.set_title("IDS2025 held-out ROC curves (one-vs-rest, calibrated probabilities)")
    ax.legend(fontsize=7.5, loc="lower right")
    ax.grid(alpha=0.25)
    fig.tight_layout()
    fig.savefig(roc_path)
    plt.close(fig)

    fig, ax = plt.subplots(figsize=(8.2, 6.0), dpi=120)
    for idx, cls in enumerate(classes):
        info = curves["pr"].get(cls, {})
        curve = info.get("pr") if "pr" in info else None
        if curve:
            ax.plot(curve["recall"], curve["precision"], label=f"{cls} (AP={info['pr_auc']:.3f})", color=palette[idx % len(palette)], lw=1.5)
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("IDS2025 held-out precision-recall curves (one-vs-rest)")
    ax.set_xlim(0, 1.02)
    ax.set_ylim(0, 1.04)
    ax.legend(fontsize=7.5, loc="lower left")
    ax.grid(alpha=0.25)
    fig.tight_layout()
    fig.savefig(pr_path)
    plt.close(fig)


def plot_threshold_diagnostics(probs: np.ndarray, y_true: np.ndarray, classes: list[str], path: Path) -> dict[str, Any]:
    """Diagnostic per-class recall vs threshold and Normal FPR vs threshold."""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    thresholds = np.linspace(0.05, 0.999, 40)
    normal_idx = classes.index("Normal")
    normal_mask = y_true == normal_idx
    diagnostic: dict[str, Any] = {"thresholds": [round(float(t), 4) for t in thresholds], "classes": {}}
    fig, ax = plt.subplots(figsize=(8.2, 5.2), dpi=120)
    palette = ["#2563eb", "#dc2626", "#16a34a", "#d97706", "#7c3aed", "#0891b2", "#be185d"]
    for idx, cls in enumerate(classes):
        if idx == normal_idx:
            continue
        mask = y_true == idx
        recall = [float((probs[mask, idx] >= t).mean()) if mask.any() else 0.0 for t in thresholds]
        diagnostic["classes"][cls] = [round(v, 4) for v in recall]
        ax.plot(thresholds, recall, label=cls, color=palette[(idx - 1) % len(palette)], lw=1.5)
    # Normal FPR using max calibrated attack probability (diagnostic only).
    attack_probs = np.delete(probs, normal_idx, axis=1)
    max_attack = attack_probs.max(axis=1)
    fpr = [float((max_attack[normal_mask] >= t).mean()) if normal_mask.any() else 0.0 for t in thresholds]
    diagnostic["normal_fpr_vs_max_attack_threshold"] = [round(v, 5) for v in fpr]
    ax.plot(thresholds, fpr, label="Normal FPR (max attack prob)", color="#64748b", linestyle="--", lw=1.5)
    ax.axhline(0.01, color="#dc2626", linestyle=":", lw=1, label="1% FPR target")
    ax.set_xlabel("Confidence threshold")
    ax.set_ylabel("Rate")
    ax.set_title("IDS2025 threshold diagnostics (held-out test; illustrative only)")
    ax.legend(fontsize=7.5)
    ax.grid(alpha=0.25)
    fig.tight_layout()
    fig.savefig(path)
    plt.close(fig)
    return diagnostic


def error_analysis(
    X_test: pd.DataFrame,
    y_true: np.ndarray,
    probs: np.ndarray,
    thresholds: dict[str, float] | None,
    classes: list[str],
    max_pairs: int = 8,
) -> dict[str, Any]:
    from ml.ids2025.metrics import predict_with_thresholds

    if thresholds:
        y_pred = predict_with_thresholds(probs, classes, thresholds)
    else:
        y_pred = probs.argmax(axis=1)
    wrong = y_true != y_pred
    pairs = Counter(zip(y_true[wrong].tolist(), y_pred[wrong].tolist()))
    total_wrong = int(wrong.sum())
    details = []
    feature_cols = [c for c in X_test.columns if c in set(model_feature_names())]
    for (true_idx, pred_idx), count in pairs.most_common(max_pairs):
        true_cls, pred_cls = classes[int(true_idx)], classes[int(pred_idx)]
        confused_mask = (y_true == true_idx) & (y_pred == pred_idx)
        correct_mask = (y_true == true_idx) & (y_pred == true_idx)
        true_support = int((y_true == true_idx).sum())
        top_features = []
        if confused_mask.any() and correct_mask.any():
            conf_frame = X_test.loc[confused_mask, feature_cols]
            corr_frame = X_test.loc[correct_mask, feature_cols]
            conf_mean = conf_frame.mean(numeric_only=True)
            corr_mean = corr_frame.mean(numeric_only=True)
            pooled_std = pd.concat([conf_frame, corr_frame], axis=0).std(numeric_only=True).replace(0, np.nan)
            diff = ((conf_mean - corr_mean) / pooled_std).dropna()
            diff = diff.reindex(diff.abs().sort_values(ascending=False).index).head(4)
            for feature, z in diff.items():
                top_features.append({
                    "feature": feature,
                    "confused_mean": float(conf_mean.get(feature, 0.0)),
                    "correct_mean": float(corr_mean.get(feature, 0.0)),
                    "normalized_difference": float(z),
                })
        if true_cls == "Normal":
            reason = (
                f"{count:,} Normal flows ({count / max(true_support, 1):.2%} of Normal support) crossed an attack threshold "
                f"and were labeled {pred_cls}. They share attack-like flow statistics with {pred_cls} traffic, "
                "so stricter thresholds or host context are needed to suppress these false alarms."
            )
        elif pred_cls == "Normal":
            reason = (
                f"{count:,} {true_cls} flows ({count / max(true_support, 1):.2%} of {true_cls} support) stayed below "
                "the class thresholds and were labeled Normal. These are the hardest missed detections; "
                "review threshold/recall trade-offs and add more representative training traffic."
            )
        else:
            reason = (
                f"{count:,} {true_cls} flows ({count / max(true_support, 1):.2%} of {true_cls} support) were classified as "
                f"{pred_cls}. Both attack families overlap on aggregate flow statistics; the features below differ most "
                "between the confused rows and correctly classified rows of the true class."
            )
        details.append({
            "true_class": true_cls,
            "predicted_class": pred_cls,
            "count": int(count),
            "share_of_true_support": float(count / max(true_support, 1)),
            "true_support": true_support,
            "top_differing_features": top_features,
            "explanation": reason,
        })
    return {
        "total_rows": int(len(y_true)),
        "total_errors": total_wrong,
        "error_rate": float(total_wrong / max(len(y_true), 1)),
        "confused_pairs": details,
        "method": "counts from thresholded predictions; feature differences compare confused vs correctly classified rows of the true class.",
    }


def summarize_metrics(metrics: dict[str, Any]) -> dict[str, Any]:
    keys = [
        "accuracy",
        "balanced_accuracy",
        "macro_f1",
        "weighted_f1",
        "mcc",
        "roc_auc_ovr_macro",
        "pr_auc_macro",
        "normal_fpr",
        "normal_recall",
        "attack_recall_overall",
        "attack_macro_recall",
        "support_total",
    ]
    return {key: metrics.get(key) for key in keys}


def measure_latency(model: Any, X_test: pd.DataFrame, n_batch: int = 3000, n_single: int = 20) -> dict[str, Any]:
    sizes = X_test.shape[1]
    del sizes
    sample = X_test.head(min(n_batch, len(X_test))).copy()
    # Warmup
    _ = model.predict_proba(sample.head(min(50, len(sample))))
    t0 = time.perf_counter()
    _ = model.predict_proba(sample)
    elapsed_batch_ms = (time.perf_counter() - t0) * 1000.0
    single_times = []
    single_frame = sample.head(1)
    for _ in range(int(n_single)):
        t0 = time.perf_counter()
        _ = model.predict_proba(single_frame)
        single_times.append((time.perf_counter() - t0) * 1000.0)
    return {
        "batch_rows": int(len(sample)),
        "batch_total_ms": float(elapsed_batch_ms),
        "latency_ms_per_flow": float(elapsed_batch_ms / max(len(sample), 1)),
        "single_row_median_ms": float(np.median(single_times)) if single_times else None,
        "single_row_p95_ms": float(np.percentile(single_times, 95)) if single_times else None,
        "measurement_note": "batch latency is end-to-end DataFrame -> calibrated probabilities on this machine; single-row is repeated 1-row calls.",
    }


def measure_explanation_latency(loaded_model: Any, X_test: pd.DataFrame, n_rows: int = 10) -> dict[str, Any]:
    try:
        warm = loaded_model.warm()
        frame = X_test.head(min(n_rows, len(X_test))).copy()
        times = []
        for i in range(len(frame)):
            t0 = time.perf_counter()
            _ = loaded_model.explainer().explain_instance(frame.iloc[[i]], top_k=5)
            times.append((time.perf_counter() - t0) * 1000.0)
        return {
            "available": True,
            "backend": warm.get("backend"),
            "warmup_ms": float(warm.get("warmup_ms", 0.0)),
            "rows": int(len(frame)),
            "mean_ms": float(np.mean(times)) if times else None,
            "median_ms": float(np.median(times)) if times else None,
            "p95_ms": float(np.percentile(times, 95)) if times else None,
            "max_ms": float(np.max(times)) if times else None,
            "target_ms": float(config().get("inference", {}).get("explanation_latency_target_ms", 200.0)),
        }
    except Exception as exc:  # pragma: no cover - reported honestly if SHAP fails
        return {"available": False, "error": f"{type(exc).__name__}: {exc}"}


def evaluate_version(
    version: str | None = None,
    update_registry: bool = True,
    generate_shap: bool = True,
    generate_plots: bool = True,
) -> dict[str, Any]:
    from ml.ids2025.inference import RegistryDetector, load_model_from_version
    from ml.ids2025.registry_store import get_active_entry

    registry = load_registry()
    if version is None:
        entry = get_active_entry(registry)
        if entry is None:
            raise RuntimeError("No active model registered; pass --version or run training first.")
        version = entry["version"]
    else:
        entry = find_version(registry, version)
        if entry is None:
            raise KeyError(f"Version {version} not found in registry")
    version_dir = resolve(entry["model_dir"])
    model, metadata = load_model_from_version(version_dir)
    classes = list(model.classes)
    features = list(model.feature_order)
    thresholds = {k: float(v) for k, v in (model.thresholds or {}).items()}
    if not thresholds:
        thresholds = {k: float(v) for k, v in (entry.get("thresholds") or {}).items()}
        model.thresholds = {k: v for k, v in thresholds.items() if k != "Normal"}

    test_path = path_for("split_dir") / "test.parquet"
    X_test, y_test_labels, _, _ = load_split(test_path, features=features)
    y_test = labels_to_codes(y_test_labels, classes)
    probs = model.predict_proba(X_test)
    test_metrics = compute_metrics(y_test, probs, classes, thresholds=thresholds)
    test_argmax = compute_metrics(y_test, probs, classes, thresholds=None)
    curves = build_curves(y_test, probs, classes)

    # Latency wrapper includes feature-order validation and probability dict mapping only at LoadedModel.predict;
    # measure both raw model.predict_proba and the full LoadedModel.predict path on a small batch.
    latency = measure_latency(model, X_test, n_batch=min(3000, len(X_test)), n_single=20)
    if generate_plots:
        cm = test_metrics["confusion_matrix"]
        plot_confusion_matrix(cm, classes, version_dir / "confusion_matrix.png")
        plot_roc_pr(curves, classes, version_dir / "roc_curve.png", version_dir / "pr_curve.png")
        threshold_diag = plot_threshold_diagnostics(probs, y_test, classes, version_dir / "threshold_diagnostics.png")
        write_json(version_dir / "curves.json", curves)
        write_json(version_dir / "threshold_diagnostics.json", threshold_diag)
    else:
        write_json(version_dir / "curves.json", curves)

    errors = error_analysis(X_test, y_test, probs, thresholds, classes)
    write_json(version_dir / "error_analysis.json", errors)

    # Build a LoadedModel view directly for this version without touching registry active state.
    detector_for_version = RegistryDetector()
    loaded_for_version = detector_for_version._load_entry(registry, entry, fallback=False)
    full_results = loaded_for_version.predict(X_test.head(min(300, len(X_test))))
    del full_results
    explain_latency = measure_explanation_latency(loaded_for_version, X_test, n_rows=10)

    if generate_shap:
        from ml.ids2025.explain import generate_shap_for_version
        rng = np.random.default_rng(42)
        sample_indices = []
        labels_array = y_test_labels
        for cls in classes:
            idx = np.flatnonzero(labels_array == cls)
            if len(idx) > 60:
                idx = rng.choice(idx, size=60, replace=False)
            sample_indices.extend(int(i) for i in idx)
        shap_sample = X_test.iloc[sample_indices].reset_index(drop=True)
        shap_labels = y_test_labels[sample_indices]
        shap_payload = generate_shap_for_version(version_dir, shap_sample, shap_labels, classes, max_rows=420)
    else:
        shap_payload = read_json(version_dir / "shap_global.json", {})

    model_size_mb = round((version_dir / "model.joblib").stat().st_size / (1024 * 1024), 3)
    latency["explanation"] = explain_latency
    latency["model_size_mb"] = model_size_mb
    latency["thresholds_applied"] = bool(thresholds)

    existing_metrics = read_json(version_dir / "metrics.json", {}) or {}
    metrics_payload = {
        "dataset": "IDS2025",
        "version": version,
        "model_name": model.model_name,
        "design": model.design,
        "evaluated_at": now_iso(),
        "split": "leak-free test split (held-out capture days/runs; single-day classes by final contiguous time blocks)",
        "test": test_metrics,
        "test_argmax": test_argmax,
        "test_summary": summarize_metrics(test_metrics),
        "test_argmax_summary": summarize_metrics(test_argmax),
        "val": existing_metrics.get("val") or read_json(version_dir / "metrics_val.json", {}),
        "thresholds": thresholds,
        "latency": latency,
        "model_size_mb": model_size_mb,
        "curves_file": "curves.json",
        "error_analysis_file": "error_analysis.json",
        "shap": {
            "global_file": "shap_global.json",
            "per_class_file": "shap_per_class.png",
            "summary_plot": "shap_summary.png",
            "method": shap_payload.get("method", "shap.TreeExplainer"),
            "top_features": (shap_payload.get("global_importance") or [])[:15],
        },
        "plots": {
            "confusion_matrix": "confusion_matrix.png",
            "roc_curve": "roc_curve.png",
            "pr_curve": "pr_curve.png",
            "shap_summary": "shap_summary.png",
            "shap_per_class": "shap_per_class.png",
            "threshold_diagnostics": "threshold_diagnostics.png",
        },
    }
    write_json(version_dir / "metrics.json", metrics_payload)
    metadata["metrics"] = {
        "test": metrics_payload["test_summary"],
        "test_argmax": metrics_payload["test_argmax_summary"],
        "val": (existing_metrics.get("val") or {}),
    }
    metadata["latency"] = latency
    metadata["model_size_mb"] = model_size_mb
    metadata["evaluated_at"] = metrics_payload["evaluated_at"]
    metadata["feature_count"] = len(features)
    write_json(version_dir / "metadata.json", metadata)
    if update_registry:
        updates = {
            "metrics": {
                **(entry.get("metrics") or {}),
                "test": metrics_payload["test_summary"],
                "test_argmax": metrics_payload["test_argmax_summary"],
                "per_class": test_metrics.get("per_class"),
                "confusion_matrix": test_metrics.get("confusion_matrix"),
            },
            "latency": latency,
            "model_size_mb": model_size_mb,
            "evaluated_at": metrics_payload["evaluated_at"],
            "shap": metrics_payload["shap"],
            "plots": metrics_payload["plots"],
            "metrics_file": str((version_dir / "metrics.json").relative_to(ROOT)).replace("\\", "/"),
        }
        update_entry(version, updates)
    print(
        f"[evaluate] {version} ({model.model_name}/{model.design}): "
        f"macro_f1={test_metrics['macro_f1']:.4f}, normal_fpr={test_metrics['normal_fpr']:.4f}, "
        f"attack_macro_recall={test_metrics['attack_macro_recall']:.4f}, "
        f"latency={latency['latency_ms_per_flow']:.4f} ms/flow"
    )
    return metrics_payload


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default=None)
    parser.add_argument("--no-shap", action="store_true")
    parser.add_argument("--no-plots", action="store_true")
    args = parser.parse_args()
    evaluate_version(args.version, update_registry=True, generate_shap=not args.no_shap, generate_plots=not args.no_plots)


if __name__ == "__main__":
    main()
