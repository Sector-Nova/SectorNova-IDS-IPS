"""STEP 5/7: Tune and train IDS2025 candidate models with checkpoints/resume.

Modes:
  --mode quick   10% stratified training caps, fast tuner timeboxes
  --mode full    memory-safe full caps (all rare-class rows prioritised)

Artifacts:
  ml/models/ids2025/runs/ids2025-<mode>/      checkpoints, tuning logs
  ml/models/ids2025/versions/<version>/       immutable version snapshot
  ml/models/registry.json                     registered version (activated by default)

Run:
  python -m ml.ids2025.train --mode quick
  python -m ml.ids2025.train --mode full --resume
"""
from __future__ import annotations

import argparse
import gc
import hashlib
import json
import math
import shutil
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from ml.ids2025.common import (
    ROOT,
    attack_classes,
    categorical_features,
    class_order,
    config,
    ensure_dirs,
    label_map,
    model_feature_names,
    model_features_path,
    path_for,
    read_json,
    write_features_json,
    write_json,
)
from ml.ids2025.data import (
    allocate_counts,
    labels_to_codes,
    load_split,
    sample_frame,
    sample_positions,
)
from ml.ids2025.modeling import (
    IDS2025Model,
    MODEL_NAMES,
    NEEDS_SCALING,
    SUPERVISED_MODEL_NAMES,
    build_estimator,
    fit_estimator,
    suggest_params,
)
from ml.ids2025.metrics import aggregate_seed_metrics, compute_metrics
from ml.ids2025.registry_store import (
    now_iso,
    register_version,
    relative_to_root,
    update_entry,
)
from ml.ids2025.thresholds import (
    batch_predict_raw,
    calibrate_and_tune_model,
    temporal_class_split,
)


def _log(message: str) -> None:
    print(f"[train] {message}", flush=True)


def batch_predict_probs(model: IDS2025Model, X: pd.DataFrame, batch_size: int = 250000) -> np.ndarray:
    parts = []
    for start in range(0, len(X), batch_size):
        batch = X.iloc[start : start + batch_size]
        raw = model.base_proba_from_transformed(model.transform(batch))
        parts.append(model.calibrate_proba(raw))
    if not parts:
        return np.zeros((0, len(model.classes)), dtype=np.float64)
    return np.concatenate(parts, axis=0)


def _mode_factor(mode: str) -> float:
    cfg = config()
    if mode == "quick":
        return float(cfg.get("training", {}).get("quick_sample_fraction", 0.1))
    return 1.0


def _cap_for(kind: str, model_name: str, mode: str) -> int:
    cfg = config()["training"]
    table = cfg.get("tuning_row_caps" if kind == "tuning" else "model_row_caps", {})
    base = int(table.get(model_name, 150000))
    factor = _mode_factor(mode)
    if mode == "quick":
        return max(1500, int(base * factor))
    return base


def _min_per_class(mode: str) -> int:
    cfg = config()["training"].get("sampling", {})
    return int(cfg.get("quick_min_per_class" if mode == "quick" else "full_min_per_class", 150))


def _sample_signature(cfg: dict, mode: str, models: list[str], seeds: list[int], features: list[str]) -> str:
    payload = {
        "mode": mode,
        "models": models,
        "seeds": seeds,
        "features": features,
        "config": cfg,
        "train_mtime": (path_for("split_dir") / "train.parquet").stat().st_mtime,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]


def train_single_model(
    model_name: str,
    design: str,
    X_sample: pd.DataFrame,
    y_sample: np.ndarray,
    params: dict[str, Any],
    seed: int,
    classes: list[str],
) -> IDS2025Model:
    scale = model_name in NEEDS_SCALING
    feature_order = list(X_sample.columns)
    train_rows = int(len(X_sample))
    from ml.ids2025.common import build_preprocessor

    preprocessor = build_preprocessor(scale=scale)
    preprocessor.fit(X_sample)
    Xt = np.ascontiguousarray(preprocessor.transform(X_sample), dtype=np.float32)
    # Drop the local reference to the pandas sample before fitting so only the
    # compact float32 matrix stays resident during the native model fit.
    X_sample = None
    gc.collect()
    if design == "single":
        estimator = build_estimator(model_name, params, seed)
        fit_estimator(estimator, Xt, y_sample, seed, model_name)
        estimators = {"single": estimator}
    elif design == "two_stage":
        stage1 = build_estimator(model_name, params, seed)
        y_binary = (np.asarray(y_sample) != 0).astype(np.int64)
        fit_estimator(stage1, Xt, y_binary, seed, model_name)
        stage2 = build_estimator(model_name, params, seed + 1000)
        attack_mask = np.asarray(y_sample) != 0
        fit_estimator(stage2, Xt[attack_mask], np.asarray(y_sample)[attack_mask], seed + 1000, model_name)
        estimators = {"stage1": stage1, "stage2": stage2}
    else:
        raise ValueError(f"Unsupported design {design}")
    return IDS2025Model(
        model_name=model_name,
        design=design,
        classes=classes,
        feature_order=feature_order,
        preprocessor=preprocessor,
        estimators=estimators,
        scale=scale,
        metadata={"params": params, "seed": seed, "train_rows": train_rows, "design": design},
    )


def _metrics_for_checkpoint(metrics: dict[str, Any]) -> dict[str, Any]:
    keep = [
        "accuracy", "balanced_accuracy", "macro_f1", "weighted_f1", "mcc",
        "roc_auc_ovr_macro", "pr_auc_macro", "normal_fpr", "normal_recall",
        "attack_recall_overall", "attack_macro_recall", "support_total",
        "classes", "per_class", "confusion_matrix",
    ]
    return {key: metrics.get(key) for key in keep}


def tune_supervised_model(
    model_name: str,
    mode: str,
    run_dir: Path,
    X_train: pd.DataFrame,
    y_train: np.ndarray,
    X_val_tune: pd.DataFrame,
    y_val_tune: np.ndarray,
    classes: list[str],
    resume: bool,
) -> dict[str, Any]:
    tuning_dir = run_dir / "tuning"
    tuning_dir.mkdir(parents=True, exist_ok=True)
    cache_path = tuning_dir / f"{model_name}.json"
    if resume and cache_path.is_file():
        cached = read_json(cache_path, {})
        if cached.get("best_params") is not None:
            _log(f"tuning {model_name}: reused checkpoint (score={cached.get('best_value')})")
            return cached
    import optuna

    optuna.logging.set_verbosity(optuna.logging.WARNING)
    cfg = config()
    tuning_cfg = cfg["training"]["tuning"][mode]
    trials = int(tuning_cfg.get("trials", 4))
    budget = float(tuning_cfg.get("time_budget_seconds", 20))
    cap = _cap_for("tuning", model_name, mode)
    X_sample, y_sample = sample_frame(X_train, y_train, cap, _min_per_class(mode), seed=42)
    scale = model_name in NEEDS_SCALING
    from ml.ids2025.common import build_preprocessor

    preprocessor = build_preprocessor(scale=scale)
    preprocessor.fit(X_sample)
    feature_order = list(X_sample.columns)
    tuning_rows = int(len(X_sample))
    Xt = np.asarray(preprocessor.transform(X_sample), dtype=np.float32)
    del X_sample
    Xv = np.asarray(preprocessor.transform(X_val_tune), dtype=np.float32)
    gc.collect()
    classes_list = list(classes)

    def objective(trial: Any) -> float:
        params = suggest_params(trial, model_name)
        trial.set_user_attr("params", params)
        estimator = build_estimator(model_name, params, seed=42)
        fit_estimator(estimator, Xt, y_sample, 42, model_name)
        wrapper = IDS2025Model(
            model_name, "single", classes_list, feature_order, preprocessor,
            {"single": estimator}, scale=scale,
        )
        probs = wrapper.base_proba_from_transformed(Xv)
        metrics = compute_metrics(y_val_tune, probs, classes_list, thresholds=None)
        return 0.6 * metrics["macro_f1"] + 0.4 * metrics["attack_macro_recall"]

    study = optuna.create_study(
        direction="maximize",
        sampler=optuna.samplers.TPESampler(seed=42),
    )
    t0 = time.perf_counter()
    study.optimize(objective, n_trials=trials, timeout=budget, gc_after_trial=True)
    elapsed = round(time.perf_counter() - t0, 2)
    best_trial = study.best_trial
    result = {
        "model_name": model_name,
        "mode": mode,
        "tuning_rows": tuning_rows,
        "best_params": best_trial.user_attrs.get("params", {}),
        "best_value": float(best_trial.value),
        "n_trials": int(len(study.trials)),
        "configured_trials": trials,
        "time_budget_seconds": budget,
        "elapsed_seconds": elapsed,
        "trial_values": [
            float(t.value) for t in study.trials if t.value is not None
        ],
        "tuned_at": now_iso(),
    }
    write_json(cache_path, result)
    _log(
        f"tuning {model_name}: best={result['best_value']:.4f} after "
        f"{result['n_trials']} trial(s) in {elapsed}s params={result['best_params']}"
    )
    del Xt, Xv
    gc.collect()
    return result


def tune_isolation_forest(
    mode: str,
    run_dir: Path,
    X_train: pd.DataFrame,
    y_train: np.ndarray,
    X_val_tune: pd.DataFrame,
    y_val_tune: np.ndarray,
    resume: bool,
) -> dict[str, Any]:
    cache_path = run_dir / "tuning" / "IsolationForest.json"
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    if resume and cache_path.is_file():
        cached = read_json(cache_path, {})
        if cached.get("best_params") is not None:
            _log("tuning IsolationForest: reused checkpoint")
            return cached
    import optuna

    optuna.logging.set_verbosity(optuna.logging.WARNING)
    cfg = config()
    tuning_cfg = cfg["training"]["tuning"][mode]
    trials = int(tuning_cfg.get("trials", 4))
    budget = float(tuning_cfg.get("time_budget_seconds", 20))
    cap = _cap_for("tuning", "IsolationForest", mode)
    rng = np.random.default_rng(42)
    normal_positions = np.flatnonzero(y_train == 0)
    if len(normal_positions) > cap:
        normal_positions = np.sort(rng.choice(normal_positions, size=cap, replace=False))
    X_normal = X_train.iloc[normal_positions].reset_index(drop=True)
    del normal_positions
    from ml.ids2025.common import build_preprocessor

    preprocessor = build_preprocessor(scale=False)
    preprocessor.fit(X_normal)
    Xt = np.asarray(preprocessor.transform(X_normal), dtype=np.float32)
    del X_normal
    Xv = np.asarray(preprocessor.transform(X_val_tune), dtype=np.float32)
    gc.collect()
    normal_val_mask = np.asarray(y_val_tune) == 0
    attack_classes_local = list(attack_classes())

    def objective(trial: Any) -> float:
        params = suggest_params(trial, "IsolationForest")
        trial.set_user_attr("params", params)
        estimator = build_estimator("IsolationForest", params, seed=42)
        estimator.fit(Xt)
        scores = -estimator.score_samples(Xv)
        normal_scores = scores[normal_val_mask]
        threshold = float(np.quantile(normal_scores, 0.99)) if len(normal_scores) else 0.0
        predicted = scores >= threshold
        fpr = float(predicted[normal_val_mask].mean()) if normal_val_mask.any() else 0.0
        recalls = []
        for index, name in enumerate(class_order()):
            if name == "Normal":
                continue
            mask = np.asarray(y_val_tune) == index
            if mask.any():
                recalls.append(float(predicted[mask].mean()))
        score = float(np.mean(recalls)) if recalls else 0.0
        return score - max(0.0, fpr - 0.01) * 10.0

    study = optuna.create_study(direction="maximize", sampler=optuna.samplers.TPESampler(seed=42))
    t0 = time.perf_counter()
    study.optimize(objective, n_trials=trials, timeout=budget, gc_after_trial=True)
    elapsed = round(time.perf_counter() - t0, 2)
    best_trial = study.best_trial
    result = {
        "model_name": "IsolationForest",
        "mode": mode,
        "tuning_rows": int(len(X_normal)),
        "best_params": best_trial.user_attrs.get("params", {}),
        "best_value": float(best_trial.value),
        "n_trials": int(len(study.trials)),
        "configured_trials": trials,
        "time_budget_seconds": budget,
        "elapsed_seconds": elapsed,
        "tuned_at": now_iso(),
    }
    write_json(cache_path, result)
    _log(f"tuning IsolationForest: best={result['best_value']:.4f} after {result['n_trials']} trial(s) in {elapsed}s")
    del Xt, Xv, X_normal
    gc.collect()
    return result


def train_design_comparison(
    mode: str,
    run_dir: Path,
    X_train: pd.DataFrame,
    y_train: np.ndarray,
    X_val_eval: pd.DataFrame,
    y_val_eval: np.ndarray,
    params_by_model: dict[str, dict[str, Any]],
    classes: list[str],
    seeds: list[int],
    resume: bool,
) -> dict[str, Any]:
    cfg = config()
    candidates = list(cfg.get("design_comparison", {}).get("candidate_models", ["LightGBM", "XGBoost"]))
    out_path = run_dir / "design_comparison.json"
    design_dir = run_dir / "design"
    design_dir.mkdir(parents=True, exist_ok=True)
    if resume and out_path.is_file():
        cached = read_json(out_path, {})
        if all(
            (design_dir / f"{model}_{design}.joblib").is_file()
            for model in candidates for design in ("single", "two_stage")
        ) and cached.get("results"):
            _log("design comparison: reused checkpoint")
            return cached
    results: dict[str, Any] = {}
    cap = _cap_for("model", candidates[0], mode) if candidates else 200000
    for model_name in candidates:
        if model_name not in params_by_model:
            continue
        cap = _cap_for("model", model_name, mode)
        X_sample, y_sample = sample_frame(X_train, y_train, cap, _min_per_class(mode), seed=seeds[0])
        model_results = {}
        for design in ("single", "two_stage"):
            t0 = time.perf_counter()
            wrapper = train_single_model(
                model_name, design, X_sample, y_sample, params_by_model[model_name], seeds[0], classes
            )
            train_seconds = round(time.perf_counter() - t0, 2)
            probs = batch_predict_probs(wrapper, X_val_eval, batch_size=200000)
            metrics = compute_metrics(y_val_eval, probs, classes, thresholds=None)
            joblib.dump(wrapper, design_dir / f"{model_name}_{design}.joblib", compress=3)
            model_results[design] = {
                "macro_f1": metrics["macro_f1"],
                "attack_macro_recall": metrics["attack_macro_recall"],
                "normal_fpr": metrics["normal_fpr"],
                "balanced_accuracy": metrics["balanced_accuracy"],
                "mcc": metrics["mcc"],
                "train_rows": int(len(X_sample)),
                "train_seconds": train_seconds,
                "val_eval_rows": int(len(X_val_eval)),
            }
            _log(
                f"design {model_name}/{design}: val_macro_f1={metrics['macro_f1']:.4f} "
                f"attack_recall={metrics['attack_macro_recall']:.4f} fpr={metrics['normal_fpr']:.4f} "
                f"({train_seconds}s)"
            )
            del wrapper, probs
            gc.collect()
        better = "single"
        if model_results["two_stage"]["macro_f1"] > model_results["single"]["macro_f1"] + 1e-6 or (
            abs(model_results["two_stage"]["macro_f1"] - model_results["single"]["macro_f1"]) <= 1e-6
            and model_results["two_stage"]["attack_macro_recall"] > model_results["single"]["attack_macro_recall"]
        ):
            better = "two_stage"
        results[model_name] = {"designs": model_results, "selected_design": better}
        del X_sample
        gc.collect()
    payload = {
        "candidate_models": candidates,
        "selection_metric": "validation macro_f1, tie-break attack macro recall",
        "results": results,
        "evaluated_at": now_iso(),
    }
    write_json(out_path, payload)
    return payload


def train_final_seed(
    model_name: str,
    design: str,
    seed: int,
    mode: str,
    params: dict[str, Any],
    seeds: list[int],
    X_train: pd.DataFrame,
    y_train: np.ndarray,
    X_val_eval: pd.DataFrame,
    y_val_eval: np.ndarray,
    classes: list[str],
    run_dir: Path,
    resume: bool,
    design_dir: Path,
) -> dict[str, Any]:
    ckpt_dir = run_dir / "checkpoints"
    ckpt_dir.mkdir(parents=True, exist_ok=True)
    model_path = ckpt_dir / f"{model_name}_s{seed}.joblib"
    metrics_path = ckpt_dir / f"{model_name}_s{seed}.json"
    # Reuse design comparison artifact for the first seed when possible.
    design_artifact = design_dir / f"{model_name}_{design}.joblib"
    if resume and model_path.is_file() and metrics_path.is_file():
        metrics_cached = read_json(metrics_path, {})
        if metrics_cached.get("val"):
            _log(f"{model_name}/s{seed}: reused checkpoint (val_macro_f1={metrics_cached['val']['macro_f1']:.4f})")
            return metrics_cached
    if (
        design == read_json(run_dir / "design_comparison.json", {}).get("results", {}).get(model_name, {}).get("selected_design")
        and seed == seeds[0]
        and design_artifact.is_file()
    ):
        # Copy the comparison model as this seed's checkpoint rather than retraining.
        shutil.copy2(design_artifact, model_path)
        wrapper = joblib.load(model_path)
        train_seconds = 0.0
        rows_trained = int(wrapper.metadata.get("train_rows", 0))
        source = "design_comparison"
    else:
        cap = _cap_for("model", model_name, mode)
        X_sample, y_sample = sample_frame(X_train, y_train, cap, _min_per_class(mode), seed=seeds[0])
        t0 = time.perf_counter()
        wrapper = train_single_model(model_name, design, X_sample, y_sample, params, seed, classes)
        train_seconds = round(time.perf_counter() - t0, 2)
        rows_trained = int(len(X_sample))
        joblib.dump(wrapper, model_path, compress=3)
        source = "trained"
        del X_sample
        gc.collect()
    # Per-seed model comparison uses the already-loaded stratified validation
    # sample (X_val_eval) so 21 checkpoints do not each reload/predict 1.4M
    # rows. Full validation is used later for calibration, thresholds and the
    # held-out test evaluation.
    probs = batch_predict_probs(wrapper, X_val_eval, batch_size=60000)
    metrics = compute_metrics(y_val_eval, probs, classes, thresholds=None)
    del wrapper, probs
    gc.collect()
    metrics_payload = {
        "model_name": model_name,
        "design": design,
        "seed": seed,
        "params": params,
        "rows_trained": rows_trained,
        "train_seconds": train_seconds,
        "source": source,
        "val_eval_rows": int(len(y_val_eval)),
        "val_eval_note": "stratified validation sample (seed 778) for seed comparison; full validation is used for calibration, thresholds and test evaluation",
        "val": _metrics_for_checkpoint(metrics),
        "val_metrics": metrics,
        "checkpoint": str(model_path),
        "trained_at": now_iso(),
    }
    write_json(metrics_path, metrics_payload)
    _log(
        f"{model_name}/{design}/s{seed}: val_macro_f1={metrics['macro_f1']:.4f} "
        f"attack_recall={metrics['attack_macro_recall']:.4f} fpr={metrics['normal_fpr']:.4f} "
        f"rows={rows_trained:,} ({train_seconds}s, {source})"
    )
    gc.collect()
    return metrics_payload


def evaluate_isolation_forest(
    mode: str,
    run_dir: Path,
    params: dict[str, Any],
    seeds: list[int],
    X_train: pd.DataFrame,
    y_train: np.ndarray,
    run_seed: bool = True,
) -> dict[str, Any]:
    from ml.ids2025.common import build_preprocessor

    out_path = run_dir / "isolation_forest_results.json"
    if not run_seed and out_path.is_file():
        cached = read_json(out_path, {})
        if cached.get("seeds"):
            _log("IsolationForest: reused checkpoint results")
            return cached
    classes = class_order()
    # Load validation only while evaluating, not during the (memory-heavy)
    # IsolationForest fit on up to 300k Normal rows.
    X_val, y_val_labels, val_ts, _ = load_split(
        path_for("split_dir") / "val.parquet", features=list(X_train.columns), with_timestamps=True
    )
    y_val = labels_to_codes(y_val_labels, classes)
    del y_val_labels
    cal_idx, thr_idx = temporal_class_split(val_ts, y_val, 0.5)
    seed_reports = []
    first_artifact = None
    for seed in seeds:
        factor = _mode_factor(mode)
        cap = _cap_for("model", "IsolationForest", mode)
        rng = np.random.default_rng(seed)
        normal_positions = np.flatnonzero(y_train == 0)
        if len(normal_positions) > cap:
            normal_positions = np.sort(rng.choice(normal_positions, size=cap, replace=False))
        X_normal = X_train.iloc[normal_positions].reset_index(drop=True)
        preprocessor = build_preprocessor(scale=False)
        preprocessor.fit(X_normal)
        Xt = np.asarray(preprocessor.transform(X_normal), dtype=np.float32)
        del X_normal
        gc.collect()
        t0 = time.perf_counter()
        estimator = build_estimator("IsolationForest", params, seed)
        estimator.fit(Xt)
        train_seconds = round(time.perf_counter() - t0, 2)
        del Xt
        gc.collect()
        cal_scores = []
        thr_scores = []
        for start in range(0, len(X_val), 250000):
            batch = X_val.iloc[start : start + 250000]
            transformed = np.asarray(preprocessor.transform(batch), dtype=np.float32)
            scores = -estimator.score_samples(transformed)
            if start == 0:
                all_scores = np.empty(len(X_val), dtype=np.float64)
            all_scores[start : start + len(batch)] = scores
        normal_cal = cal_idx[y_val[cal_idx] == 0]
        normal_scores = all_scores[normal_cal]
        threshold = float(np.quantile(normal_scores, 0.99)) if len(normal_scores) else 0.0
        predicted = all_scores[thr_idx] >= threshold
        y_eval = y_val[thr_idx]
        normal_mask = y_eval == 0
        fpr = float(predicted[normal_mask].mean()) if normal_mask.any() else 0.0
        per_class_recall = {}
        for index, name in enumerate(classes):
            if name == "Normal":
                continue
            mask = y_eval == index
            per_class_recall[name] = float(predicted[mask].mean()) if mask.any() else None
        recalls = [v for v in per_class_recall.values() if v is not None]
        seed_reports.append({
            "seed": seed,
            "rows_trained_normal_only": int(len(X_normal)),
            "train_seconds": train_seconds,
            "threshold": threshold,
            "normal_fpr": fpr,
            "per_attack_recall": per_class_recall,
            "attack_macro_recall": float(np.mean(recalls)) if recalls else 0.0,
            "evaluation_rows": int(len(y_eval)),
        })
        _log(
            f"IsolationForest/s{seed}: val attack_macro_recall={seed_reports[-1]['attack_macro_recall']:.4f} "
            f"normal_fpr={fpr:.4f} per_class={per_class_recall}"
        )
        if first_artifact is None:
            first_artifact = {
                "model_name": "IsolationForest",
                "preprocessor": preprocessor,
                "estimator": estimator,
                "threshold": threshold,
                "feature_order": list(X_train.columns),
                "classes": classes,
                "params": params,
                "seed": seed,
                "trained_on": "Normal rows from training split only",
            }
        del all_scores
        gc.collect()
    if first_artifact is not None:
        joblib.dump(first_artifact, run_dir / "isolation_forest.joblib", compress=3)
    del X_val, y_val, val_ts
    gc.collect()
    keys = ["attack_macro_recall", "normal_fpr"]
    aggregate = {}
    for key in keys:
        values = [float(item[key]) for item in seed_reports if item.get(key) is not None]
        aggregate[key] = {"mean": float(np.mean(values)), "std": float(np.std(values))}
    payload = {
        "model_name": "IsolationForest",
        "purpose": "Unsupervised zero-day check trained on Normal only; not a multiclass classifier and not registered as active.",
        "params": params,
        "seeds": seed_reports,
        "aggregate": aggregate,
        "evaluated_at": now_iso(),
    }
    write_json(out_path, payload)
    return payload


def run_balance_experiment(
    mode: str,
    run_dir: Path,
    X_train: pd.DataFrame,
    y_train: np.ndarray,
    X_val_eval: pd.DataFrame,
    y_val_eval: np.ndarray,
    classes: list[str],
    resume: bool,
) -> dict[str, Any]:
    out_path = run_dir / "balance_comparison.json"
    if resume and out_path.is_file():
        cached = read_json(out_path, {})
        if cached.get("variants"):
            _log("balance experiment: reused checkpoint")
            return cached
    cfg = config()["training"].get("balance_experiment", {})
    max_rows = int(cfg.get("quick_max_rows" if mode == "quick" else "max_rows", 15000))
    max_rows = max(max_rows, 7000)
    X_sample, y_sample = sample_frame(X_train, y_train, max_rows, max(100, max_rows // 60), seed=123)
    from ml.ids2025.common import build_preprocessor
    from lightgbm import LGBMClassifier
    from sklearn.metrics import average_precision_score, f1_score
    from imblearn.over_sampling import SMOTE

    preprocessor = build_preprocessor(scale=False)
    preprocessor.fit(X_sample)
    Xt = np.asarray(preprocessor.transform(X_sample), dtype=np.float32)
    Xv = np.asarray(preprocessor.transform(X_val_eval), dtype=np.float32)
    base_params = dict(
        n_estimators=80, num_leaves=63, learning_rate=0.1, subsample=0.9,
        subsample_freq=1, colsample_bytree=0.85, n_jobs=-1, random_state=42, verbosity=-1,
    )
    variants: dict[str, Any] = {}

    def score(name: str, estimator: Any, train_rows: int, notes: str) -> None:
        probs = estimator.predict_proba(Xv)
        y_pred = probs.argmax(axis=1)
        macro = float(f1_score(y_val_eval, y_pred, labels=list(range(len(classes))), average="macro", zero_division=0))
        normal_mask = y_val_eval == 0
        fpr = float((y_pred[normal_mask] != 0).mean()) if normal_mask.any() else 0.0
        attack_mask = y_val_eval != 0
        recall = float((y_pred[attack_mask] != 0).mean()) if attack_mask.any() else 0.0
        variants[name] = {
            "train_rows_after_balance": int(train_rows),
            "val_macro_f1": macro,
            "val_normal_fpr": fpr,
            "val_attack_recall_overall": recall,
            "notes": notes,
        }
        _log(f"balance/{name}: macro_f1={macro:.4f} fpr={fpr:.4f} attack_recall={recall:.4f} rows={train_rows}")

    # 1) Class weights.
    est_weight = LGBMClassifier(class_weight="balanced", **base_params)
    est_weight.fit(Xt, y_sample)
    score("class_weight", est_weight, len(y_sample), "LightGBM class_weight=balanced on original TRAIN sample")

    # 2) SMOTE on TRAIN only (transformed features).
    try:
        min_count = int(np.min(np.unique(y_sample, return_counts=True)[1]))
        k_neighbors = max(1, min(5, min_count - 1))
        smote = SMOTE(random_state=42, sampling_strategy=0.5, k_neighbors=k_neighbors)
        X_sm, y_sm = smote.fit_resample(Xt, y_sample)
        est_smote = LGBMClassifier(**base_params)
        est_smote.fit(np.asarray(X_sm, dtype=np.float32), y_sm)
        score("smote", est_smote, len(y_sm), f"SMOTE(sampling_strategy=0.5, k_neighbors={k_neighbors}) on TRAIN only")
    except Exception as exc:
        variants["smote"] = {"error": f"{type(exc).__name__}: {exc}"}
        _log(f"balance/smote error: {exc}")

    # 3) Undersampling: keep all attack rows, cap Normal to attack count.
    rng = np.random.default_rng(42)
    attack_idx = np.flatnonzero(y_sample != 0)
    normal_idx = np.flatnonzero(y_sample == 0)
    if len(normal_idx) > len(attack_idx):
        normal_idx = np.sort(rng.choice(normal_idx, size=len(attack_idx), replace=False))
    under_idx = np.sort(np.concatenate([normal_idx, attack_idx]))
    est_under = LGBMClassifier(**base_params)
    est_under.fit(Xt[under_idx], y_sample[under_idx])
    score("undersample", est_under, len(under_idx), "Normal undersampled to total attack rows; no class weights; TRAIN only")

    payload = {
        "sample_rows": int(len(X_sample)),
        "val_eval_rows": int(len(X_val_eval)),
        "note": "All balancing applied to TRAIN only; validation evaluated unchanged.",
        "variants": variants,
        "conclusion": max(
            (name for name, info in variants.items() if "val_macro_f1" in info),
            key=lambda name: variants[name]["val_macro_f1"],
        ),
        "evaluated_at": now_iso(),
    }
    write_json(out_path, payload)
    del Xt, Xv, est_weight
    gc.collect()
    return payload


def snapshot_version(
    run_dir: Path,
    version: str,
    model: IDS2025Model,
    metadata: dict[str, Any],
    result: dict[str, Any],
    files_to_copy: dict[str, Path],
    version_dir: Path,
) -> Path:
    version_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, version_dir / "model.joblib", compress=3)
    write_features_json(version_dir / "features.json", list(model.feature_order))
    write_json(version_dir / "metadata.json", metadata)
    write_json(version_dir / "thresholds.json", {
        "version": version,
        "thresholds": result["thresholds"],
        "calibration": result["calibration_info"],
        "tuning": result["threshold_report"],
    })
    write_json(version_dir / "policy.json", result["policy"])
    write_json(version_dir / "metrics_val.json", {
        "raw_argmax": result["val_metrics_raw"],
        "calibrated_argmax": result["val_metrics_calibrated_argmax"],
        "calibrated_thresholded": result["val_metrics_calibrated_thresholded"],
        "threshold_block": result["val_threshold_block_metrics"],
        "selection": "validation split only; test days/runs untouched",
    })
    for name, source in files_to_copy.items():
        if source.is_file():
            shutil.copy2(source, version_dir / name)
    # Copy label mapping next to the version for self-contained auditability.
    shutil.copy2(path_for("label_map"), version_dir / "label_map.yaml")
    return version_dir


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["quick", "full"], default="quick")
    parser.add_argument("--models", default="", help="Comma-separated subset for debugging")
    parser.add_argument("--seeds", default="", help="Comma-separated integer seeds")
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--no-activate", action="store_true")
    parser.add_argument("--skip-balance", action="store_true")
    parser.add_argument("--version", default="", help="Optional explicit version id")
    args = parser.parse_args()

    ensure_dirs()
    cfg = config()
    classes = class_order()
    models = [m.strip() for m in args.models.split(",") if m.strip()] or list(MODEL_NAMES)
    unknown = [m for m in models if m not in MODEL_NAMES]
    if unknown:
        raise ValueError(f"Unknown models requested: {unknown}")
    default_seeds = [int(s) for s in cfg["training"].get("seeds", [42, 43, 44])]
    seeds = [int(s) for s in args.seeds.split(",") if s.strip()] or default_seeds
    features = model_feature_names()
    if not model_features_path().is_file():
        write_features_json(model_features_path(), features)
    version = args.version or f"ids2025-{args.mode}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"
    model_dir = path_for("model_dir")
    run_dir = model_dir / "runs" / f"ids2025-{args.mode}"
    signature = _sample_signature(cfg, args.mode, models, seeds, features)
    if not args.resume or not (run_dir / "run_state.json").is_file():
        if run_dir.exists():
            shutil.rmtree(run_dir)
        run_dir.mkdir(parents=True, exist_ok=True)
    else:
        existing_state = read_json(run_dir / "run_state.json", {})
        if existing_state.get("signature") != signature:
            _log("resume requested but signature differs; starting a clean run")
            shutil.rmtree(run_dir)
            run_dir.mkdir(parents=True, exist_ok=True)
    write_json(run_dir / "run_state.json", {
        "signature": signature,
        "mode": args.mode,
        "models": models,
        "seeds": seeds,
        "started_at": now_iso(),
        "features": features,
    })
    _log(f"mode={args.mode} models={models} seeds={seeds} version={version}")
    _log(f"run workspace: {run_dir}")

    # Load TRAIN and VALIDATION only. Test is loaded exactly once at evaluation time.
    t0 = time.perf_counter()
    X_train_full, y_train_labels, _, _ = load_split(path_for("split_dir") / "train.parquet", features=features)
    y_train_full = labels_to_codes(y_train_labels, classes)
    del y_train_labels
    _log(f"loaded train: {len(X_train_full):,} rows x {len(features)} features in {time.perf_counter() - t0:.1f}s")

    # Build ONE reusable, rare-class-prioritised TRAIN pool, then release the
    # full train frame before any model fit. Keeping 3.8M rows resident while
    # fitting 800k-row LightGBM/XGBoost models exhausts the 7 GB target machine
    # (native allocator failure); the pool holds every rare-class row (up to
    # the priority floor) plus sampled Normal/DDoS rows and is reused by
    # tuning, design comparison, per-model sampling and the balance experiment.
    design_candidates = list(cfg.get("design_comparison", {}).get("candidate_models", ["LightGBM", "XGBoost"]))
    balance_cfg = cfg["training"].get("balance_experiment", {})
    balance_rows_cap = int(balance_cfg.get("quick_max_rows" if args.mode == "quick" else "max_rows", 15000))
    candidate_caps = (
        [_cap_for("model", m, args.mode) for m in models if m != "IsolationForest"]
        + [_cap_for("tuning", m, args.mode) for m in models]
        + [_cap_for("model", c, args.mode) for c in design_candidates]
        + [max(balance_rows_cap, 7000)]
    )
    pool_cap = max(candidate_caps) if candidate_caps else _cap_for("model", "LightGBM", args.mode)
    rare_fraction = float(cfg["training"].get("sampling", {}).get("rare_priority_fraction", 0.08))
    pool_min_per_class = max(_min_per_class(args.mode), int(round(pool_cap * rare_fraction)))
    X_train, y_train = sample_frame(X_train_full, y_train_full, pool_cap, pool_min_per_class, seed=42)
    del X_train_full, y_train_full
    gc.collect()
    pool_counts = {classes[int(k)]: int(v) for k, v in zip(*np.unique(y_train, return_counts=True))}
    _log(
        f"train pool: {len(X_train):,} rows (cap {pool_cap:,}, rare priority floor {pool_min_per_class:,}) "
        f"counts={pool_counts}; full train frame released"
    )

    # Small stratified validation samples for tuning / design comparison /
    # balance experiment. The full validation frame is deliberately NOT kept
    # in memory during model fits (peak memory stays below the 7 GB limit).
    X_val_full, y_val_full_labels, _, _ = load_split(
        path_for("split_dir") / "val.parquet", features=features
    )
    y_val_full = labels_to_codes(y_val_full_labels, classes)
    del y_val_full_labels
    _log(f"loaded validation for sampling: {len(X_val_full):,} rows")
    tune_cap = 60000 if args.mode == "full" else 20000
    X_val_tune, y_val_tune = sample_frame(X_val_full, y_val_full, tune_cap, 200, seed=777)
    design_eval_cap = 60000 if args.mode == "full" else 20000
    X_val_design, y_val_design = sample_frame(X_val_full, y_val_full, design_eval_cap, 200, seed=778)
    del X_val_full, y_val_full
    gc.collect()

    # Tune each requested supervised model.
    tuning_results: dict[str, Any] = {}
    for model_name in models:
        if model_name == "IsolationForest":
            continue
        tuning_results[model_name] = tune_supervised_model(
            model_name, args.mode, run_dir, X_train, y_train, X_val_tune, y_val_tune, classes, args.resume
        )
    params_by_model = {name: data.get("best_params", {}) for name, data in tuning_results.items()}

    # Design comparison for configured candidates (single vs two-stage).
    design_comparison = train_design_comparison(
        args.mode, run_dir, X_train, y_train, X_val_design, y_val_design,
        params_by_model, classes, seeds, args.resume,
    )
    design_dir = run_dir / "design"
    designs = {name: "single" for name in models}
    for name, info in design_comparison.get("results", {}).items():
        designs[name] = info.get("selected_design", "single")

    # Train supervised models for all seeds, checkpointing after every fit.
    model_results: dict[str, Any] = {}
    for model_name in models:
        if model_name == "IsolationForest":
            continue
        seed_payloads = []
        for seed in seeds:
            payload = train_final_seed(
                model_name=model_name,
                design=designs.get(model_name, "single"),
                seed=seed,
                mode=args.mode,
                params=params_by_model[model_name],
                seeds=seeds,
                X_train=X_train,
                y_train=y_train,
                X_val_eval=X_val_design,
                y_val_eval=y_val_design,
                classes=classes,
                run_dir=run_dir,
                resume=args.resume,
                design_dir=design_dir,
            )
            seed_payloads.append(payload)
        aggregate = aggregate_seed_metrics([item["val_metrics"] for item in seed_payloads])
        best_seed_payload = max(seed_payloads, key=lambda item: item["val_metrics"]["macro_f1"])
        model_results[model_name] = {
            "model_name": model_name,
            "design": designs.get(model_name, "single"),
            "params": params_by_model[model_name],
            "tuning": tuning_results[model_name],
            "seeds": [
                {
                    "seed": item["seed"],
                    "rows_trained": item["rows_trained"],
                    "train_seconds": item["train_seconds"],
                    "val_eval_rows": item.get("val_eval_rows"),
                    "val_summary": {k: item["val"][k] for k in (
                        "accuracy", "balanced_accuracy", "macro_f1", "weighted_f1", "mcc",
                        "normal_fpr", "attack_macro_recall", "attack_recall_overall",
                    )},
                }
                for item in seed_payloads
            ],
            "mean_std": aggregate,
            "best_seed": int(best_seed_payload["seed"]),
            "best_seed_val_macro_f1": float(best_seed_payload["val_metrics"]["macro_f1"]),
            "checkpoints": [str((run_dir / "checkpoints" / f"{model_name}_s{item['seed']}.joblib").relative_to(ROOT)).replace("\\", "/") for item in seed_payloads],
        }
        del seed_payloads
        gc.collect()

    # Isolation Forest zero-day check (Normal-only training).
    isolation_results = None
    if "IsolationForest" in models:
        tuning_results["IsolationForest"] = tune_isolation_forest(
            args.mode, run_dir, X_train, y_train, X_val_tune, y_val_tune, args.resume
        )
        isolation_results = evaluate_isolation_forest(
            args.mode, run_dir, tuning_results["IsolationForest"].get("best_params", {}),
            seeds, X_train, y_train, run_seed=True,
        )

    # Balance experiment on TRAIN only (LightGBM is the reference learner).
    balance_results = None
    if not args.skip_balance:
        balance_results = run_balance_experiment(
            args.mode, run_dir, X_train, y_train, X_val_design, y_val_design, classes, args.resume
        )

    supervised_results = {k: v for k, v in model_results.items()}
    if not supervised_results:
        raise RuntimeError("No supervised model trained; IsolationForest alone cannot be the multiclass active model.")
    selected_name = max(supervised_results, key=lambda name: supervised_results[name]["best_seed_val_macro_f1"])
    selected_seed = supervised_results[selected_name]["best_seed"]
    selected_design = supervised_results[selected_name]["design"]
    selected_params = supervised_results[selected_name]["params"]
    _log(
        f"selected model: {selected_name}/{selected_design}/s{selected_seed} "
        f"(val macro_f1 mean={supervised_results[selected_name]['mean_std'].get('macro_f1')})"
    )

    # Load selected seed checkpoint and calibrate + tune thresholds on VALIDATION only.
    checkpoint_path = run_dir / "checkpoints" / f"{selected_name}_s{selected_seed}.joblib"
    model: IDS2025Model = joblib.load(checkpoint_path)
    # Reload full validation (features + timestamps) after the model fits so the
    # full validation frame never overlaps with the memory peak of training.
    X_val, y_val_labels, val_ts, _ = load_split(
        path_for("split_dir") / "val.parquet", features=list(model.feature_order), with_timestamps=True
    )
    y_val = labels_to_codes(y_val_labels, classes)
    del y_val_labels
    gc.collect()
    result = calibrate_and_tune_model(model, X_val, y_val, val_ts, version=version)
    _log(
        f"calibrated/thresholded: val macro_f1={result['val_metrics_calibrated_thresholded']['macro_f1']:.4f} "
        f"normal_fpr={result['val_metrics_calibrated_thresholded']['normal_fpr']:.4f} thresholds={result['thresholds']}"
    )
    joblib.dump(model, run_dir / "final_model.joblib", compress=3)

    comparison_payload = {
        "dataset": "IDS2025",
        "version": version,
        "mode": args.mode,
        "seeds": seeds,
        "selected_model": selected_name,
        "selected_design": selected_design,
        "selected_seed": selected_seed,
        "selection_basis": "highest best-seed validation macro-F1 (leak-free validation days/time blocks)",
        "models": supervised_results,
        "design_comparison": design_comparison.get("results", {}),
        "isolation_forest": isolation_results,
        "balance_experiment": balance_results,
        "generated_at": now_iso(),
    }
    write_json(run_dir / "comparison.json", comparison_payload)

    metadata = {
        "dataset": "IDS2025",
        "version": version,
        "created_at": now_iso(),
        "model_name": model.model_name,
        "design": model.design,
        "classes": classes,
        "attack_classes": attack_classes(),
        "feature_order": list(model.feature_order),
        "feature_count": len(model.feature_order),
        "categorical_features": [c for c in categorical_features() if c in model.feature_order],
        "scale_features": bool(model.scale),
        "preprocessing": "median imputer + one-hot encoder" + (" + StandardScaler" if model.scale else ""),
        "fit_on": "train split only (scaler/encoder/imputer fit on TRAIN sample)",
        "training_rows": int(model.metadata.get("train_rows", 0)),
        "training": {
            "mode": args.mode,
            "seeds": seeds,
            "selected_seed": selected_seed,
            "selected_model": selected_name,
            "selected_design": selected_design,
            "params": selected_params,
            "tuning": tuning_results.get(selected_name),
            "total_train_rows_available": int(len(X_train)),
            "replication_note": (
                "Memory-safe stratified caps are applied to the 3.8M-row train split. "
                "All rare-class rows above the minimum allocation are sampled proportionally; "
                "see comparison.json for per-model rows."
            ),
        },
        "thresholds": result["thresholds"],
        "calibration": result["calibration_info"],
        "policy_file": "policy.json",
        "thresholds_file": "thresholds.json",
        "label_map_file": "label_map.yaml",
        "comparison_file": "comparison.json",
        "feature_metadata": read_json(model_features_path(), {}),
        "seed_runs": supervised_results[selected_name]["seeds"],
        "seeds_mean_std": supervised_results[selected_name]["mean_std"],
    }
    files_to_copy = {
        "comparison.json": run_dir / "comparison.json",
        "balance_comparison.json": run_dir / "balance_comparison.json",
        "isolation_forest_results.json": run_dir / "isolation_forest_results.json",
        "design_comparison.json": run_dir / "design_comparison.json",
        "tuning_selected.json": run_dir / "tuning" / f"{selected_name}.json",
    }
    version_dir = model_dir / "versions" / version
    snapshot_version(run_dir, version, model, metadata, result, files_to_copy, version_dir)

    label_lookup = {str(k): str(v) for k, v in label_map()["original_to_class"].items()}
    registry_entry = {
        "version": version,
        "dataset": "IDS2025",
        "created_at": now_iso(),
        "model_name": model.model_name,
        "design": model.design,
        "status": "inactive",
        "model_dir": relative_to_root(version_dir),
        "artifact": relative_to_root(version_dir / "model.joblib"),
        "features_file": relative_to_root(version_dir / "features.json"),
        "metrics_file": relative_to_root(version_dir / "metrics.json"),
        "policy_file": relative_to_root(version_dir / "policy.json"),
        "thresholds_file": relative_to_root(version_dir / "thresholds.json"),
        "label_map_file": relative_to_root(version_dir / "label_map.yaml"),
        "scaler": {
            "type": "StandardScaler + median imputer + one-hot encoder" if model.scale else "median imputer + one-hot encoder (tree model; no scaling)",
            "embedded_in": "model.joblib",
            "fit_on": "train split only",
        },
        "classes": classes,
        "attack_classes": attack_classes(),
        "feature_count": len(model.feature_order),
        "feature_order": list(model.feature_order),
        "categorical_features": [c for c in categorical_features() if c in model.feature_order],
        "label_map": label_lookup,
        "thresholds": result["thresholds"],
        "calibration": result["calibration_info"],
        "policy": result["policy"],
        "training": metadata["training"],
        "metrics": {
            "val_raw_argmax": {
                k: result["val_metrics_raw"].get(k) for k in (
                    "accuracy", "balanced_accuracy", "macro_f1", "mcc", "normal_fpr", "attack_macro_recall"
                )
            },
            "val_calibrated_argmax": {
                k: result["val_metrics_calibrated_argmax"].get(k) for k in (
                    "accuracy", "balanced_accuracy", "macro_f1", "mcc", "normal_fpr", "attack_macro_recall"
                )
            },
            "val_thresholded": {
                k: result["val_metrics_calibrated_thresholded"].get(k) for k in (
                    "accuracy", "balanced_accuracy", "macro_f1", "mcc", "normal_fpr", "attack_macro_recall"
                )
            },
            "val_threshold_block": {
                k: result["val_threshold_block_metrics"].get(k) for k in (
                    "accuracy", "balanced_accuracy", "macro_f1", "mcc", "normal_fpr", "attack_macro_recall"
                )
            },
            "per_class": result["val_metrics_calibrated_thresholded"].get("per_class"),
            "confusion_matrix": result["val_metrics_calibrated_thresholded"].get("confusion_matrix"),
            "evaluated_on": "validation split (test split untouched until evaluation step)",
        },
        "comparison": {
            "file": "comparison.json",
            "selected_model": selected_name,
            "selected_design": selected_design,
            "selected_seed": selected_seed,
            "models": {
                name: {
                    "design": info["design"],
                    "mean_std": info["mean_std"],
                    "best_seed": info["best_seed"],
                    "best_seed_val_macro_f1": info["best_seed_val_macro_f1"],
                }
                for name, info in supervised_results.items()
            },
            "design_comparison": design_comparison.get("results", {}),
            "isolation_forest": (isolation_results or {}).get("aggregate") if isolation_results else None,
            "balance_experiment": balance_results,
        },
        "shap": {},
        "plots": {},
    }
    register_version(registry_entry, activate=not args.no_activate)
    _log(f"registered version {version} (activate={not args.no_activate}); running held-out evaluation")

    # Release training frames before loading the held-out test split.
    del X_train, X_val, X_val_tune, X_val_design
    gc.collect()

    try:
        from ml.ids2025.evaluate import evaluate_version

        metrics_payload = evaluate_version(version, update_registry=True, generate_shap=True, generate_plots=True)
        summary = metrics_payload["test_summary"]
        _log(
            f"FINAL {version}: test macro_f1={summary['macro_f1']:.4f}, normal_fpr={summary['normal_fpr']:.4f}, "
            f"attack_macro_recall={summary['attack_macro_recall']:.4f}, latency={metrics_payload['latency']['latency_ms_per_flow']:.4f} ms/flow"
        )
    except Exception as exc:
        _log(f"evaluation step failed ({type(exc).__name__}: {exc}); run python -m ml.ids2025.evaluate --version {version}")
        raise

    write_json(run_dir / "completed_state.json", {
        "completed_at": now_iso(),
        "version": version,
        "selected_model": selected_name,
        "selected_design": selected_design,
        "selected_seed": selected_seed,
        "elapsed_seconds": round(time.perf_counter() - t0, 2),
    })
    _log(f"done in {time.perf_counter() - t0:.1f}s; version_dir={version_dir}")


if __name__ == "__main__":
    main()
