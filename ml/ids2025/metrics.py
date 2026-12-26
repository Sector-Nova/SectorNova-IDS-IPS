"""Metric helpers shared by training, threshold tuning, evaluation and replay."""
from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    balanced_accuracy_score,
    confusion_matrix,
    f1_score,
    log_loss,
    matthews_corrcoef,
    precision_recall_fscore_support,
    roc_auc_score,
)


def predict_with_thresholds(
    probabilities: np.ndarray,
    classes: list[str],
    thresholds: dict[str, float] | None,
) -> np.ndarray:
    """Apply per-attack-class thresholds; if none passes, predict Normal."""
    probs = np.asarray(probabilities, dtype=np.float64)
    classes = list(classes)
    normal_index = classes.index("Normal")
    if not thresholds:
        return probs.argmax(axis=1)
    attack_indices = [i for i, name in enumerate(classes) if i != normal_index]
    thresholds_vector = np.asarray([float(thresholds.get(classes[i], 1.0)) for i in attack_indices])
    attack_probs = probs[:, attack_indices]
    passes = attack_probs >= thresholds_vector[None, :]
    any_pass = passes.any(axis=1)
    masked = np.where(passes, attack_probs, -1.0)
    best_local = masked.argmax(axis=1)
    prediction = np.full(len(probs), normal_index, dtype=np.int64)
    prediction[any_pass] = np.asarray(attack_indices, dtype=np.int64)[best_local[any_pass]]
    return prediction


def compute_metrics(
    y_true: np.ndarray,
    probabilities: np.ndarray,
    classes: list[str],
    thresholds: dict[str, float] | None = None,
) -> dict[str, Any]:
    y_true = np.asarray(y_true, dtype=np.int64)
    probs = np.asarray(probabilities, dtype=np.float64)
    classes = list(classes)
    n_classes = len(classes)
    if thresholds:
        y_pred = predict_with_thresholds(probs, classes, thresholds)
    else:
        y_pred = probs.argmax(axis=1)
    labels = list(range(n_classes))
    normal_index = classes.index("Normal")
    attack_indices = [i for i in labels if i != normal_index]

    accuracy = float(accuracy_score(y_true, y_pred))
    try:
        balanced = float(balanced_accuracy_score(y_true, y_pred))
    except ValueError:
        balanced = 0.0
    macro_f1 = float(f1_score(y_true, y_pred, labels=labels, average="macro", zero_division=0))
    weighted_f1 = float(f1_score(y_true, y_pred, labels=labels, average="weighted", zero_division=0))
    mcc = float(matthews_corrcoef(y_true, y_pred)) if len(y_true) else 0.0
    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, zero_division=0
    )
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    false_positive = int(cm[normal_index].sum() - cm[normal_index, normal_index])
    true_negative = int(cm[normal_index, normal_index])
    normal_denominator = false_positive + true_negative
    normal_fpr = float(false_positive / normal_denominator) if normal_denominator else 0.0
    normal_recall = float(true_negative / normal_denominator) if normal_denominator else 0.0
    attack_mask = np.isin(y_true, attack_indices)
    attack_recall_overall = float((y_pred[attack_mask] != normal_index).mean()) if attack_mask.any() else 0.0
    per_class: dict[str, dict[str, float | int | None]] = {}
    for i, name in enumerate(classes):
        present_true = bool((y_true == i).any())
        present_pred = bool((y_pred == i).any())
        per_class[name] = {
            "precision": float(precision[i]),
            "recall": float(recall[i]),
            "f1": float(f1[i]),
            "support": int(support[i]),
            "roc_auc_ovr": None,
            "pr_auc": None,
        }
        if present_true and present_pred:
            try:
                per_class[name]["pr_auc"] = float(average_precision_score((y_true == i).astype(int), probs[:, i]))
            except ValueError:
                pass
        if (y_true == i).any() and (y_true != i).any():
            try:
                per_class[name]["roc_auc_ovr"] = float(roc_auc_score((y_true == i).astype(int), probs[:, i]))
            except ValueError:
                pass
    # Attack-class macro recall (equal weight to each present attack class).
    attack_recalls = [per_class[classes[i]]["recall"] for i in attack_indices if per_class[classes[i]]["support"] > 0]
    attack_macro_recall = float(np.mean(attack_recalls)) if attack_recalls else 0.0
    try:
        roc_auc_macro = float(roc_auc_score(y_true, probs, multi_class="ovr", average="macro", labels=labels))
    except ValueError:
        roc_auc_macro = None
    try:
        roc_auc_weighted = float(roc_auc_score(y_true, probs, multi_class="ovr", average="weighted", labels=labels))
    except ValueError:
        roc_auc_weighted = None
    pr_aucs = [v["pr_auc"] for v in per_class.values() if v["pr_auc"] is not None]
    pr_auc_macro = float(np.mean(pr_aucs)) if pr_aucs else None
    try:
        loss = float(log_loss(y_true, np.clip(probs, 1e-12, 1.0), labels=labels))
    except ValueError:
        loss = None
    return {
        "accuracy": accuracy,
        "balanced_accuracy": balanced,
        "macro_f1": macro_f1,
        "weighted_f1": weighted_f1,
        "mcc": mcc,
        "roc_auc_ovr_macro": roc_auc_macro,
        "roc_auc_ovr_weighted": roc_auc_weighted,
        "pr_auc_macro": pr_auc_macro,
        "log_loss": loss,
        "normal_fpr": normal_fpr,
        "normal_recall": normal_recall,
        "attack_recall_overall": attack_recall_overall,
        "attack_macro_recall": attack_macro_recall,
        "classes": classes,
        "per_class": per_class,
        "confusion_matrix": cm.tolist(),
        "support_total": int(len(y_true)),
        "thresholds_applied": bool(thresholds),
    }


def aggregate_seed_metrics(seed_metrics: list[dict[str, Any]]) -> dict[str, Any]:
    keys = ["accuracy", "balanced_accuracy", "macro_f1", "weighted_f1", "mcc", "normal_fpr", "attack_macro_recall"]
    summary: dict[str, Any] = {}
    for key in keys:
        values = [float(item[key]) for item in seed_metrics if item.get(key) is not None]
        if values:
            summary[key] = {"mean": float(np.mean(values)), "std": float(np.std(values))}
    return summary
