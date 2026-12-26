"""Model wrappers for the IDS2025 pipeline (single-stage and two-stage)."""
from __future__ import annotations

import math
from typing import Any

import numpy as np
import pandas as pd

# Windows/scikit-learn note: LightGBM must be imported BEFORE scikit-learn
# loads its OpenMP runtime in this process. Importing lightgbm lazily after
# sklearn (e.g. inside build_estimator) crashes with an access violation in
# LGBM_DatasetSetField. Keep this eager import at module import time so
# train.py loads lightgbm before any sklearn import happens.
try:  # pragma: no cover - import-order workaround
    import lightgbm as _lightgbm_preload  # noqa: F401
except Exception:  # pragma: no cover
    _lightgbm_preload = None

from ml.ids2025.common import build_preprocessor, model_feature_names, prepare_feature_frame
from ml.ids2025.metrics import predict_with_thresholds, compute_metrics

MODEL_NAMES = [
    "LogisticRegression",
    "DecisionTree",
    "RandomForest",
    "ExtraTrees",
    "XGBoost",
    "LightGBM",
    "MLP",
    "IsolationForest",
]
SUPERVISED_MODEL_NAMES = [m for m in MODEL_NAMES if m != "IsolationForest"]
NEEDS_SCALING = {"LogisticRegression", "MLP"}


def build_estimator(model_name: str, params: dict[str, Any], seed: int):
    """Create an unfitted estimator from tuned parameters."""
    p = dict(params or {})
    if model_name == "LogisticRegression":
        from sklearn.linear_model import LogisticRegression

        return LogisticRegression(
            C=float(p.get("C", 1.0)),
            max_iter=int(p.get("max_iter", 150)),
            solver="lbfgs",
            class_weight="balanced",
            random_state=seed,
            n_jobs=-1,
        )
    if model_name == "DecisionTree":
        from sklearn.tree import DecisionTreeClassifier

        return DecisionTreeClassifier(
            max_depth=_optional_int(p.get("max_depth", 24)),
            min_samples_leaf=int(p.get("min_samples_leaf", 5)),
            criterion=str(p.get("criterion", "gini")),
            class_weight="balanced",
            random_state=seed,
        )
    if model_name in {"RandomForest", "ExtraTrees"}:
        from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier

        cls = RandomForestClassifier if model_name == "RandomForest" else ExtraTreesClassifier
        weight = "balanced_subsample" if model_name == "RandomForest" else "balanced"
        return cls(
            n_estimators=int(p.get("n_estimators", 160)),
            max_depth=_optional_int(p.get("max_depth", 28)),
            min_samples_leaf=int(p.get("min_samples_leaf", 2)),
            max_features=p.get("max_features", "sqrt"),
            class_weight=weight,
            random_state=seed,
            n_jobs=-1,
        )
    if model_name == "XGBoost":
        from xgboost import XGBClassifier

        return XGBClassifier(
            n_estimators=int(p.get("n_estimators", 180)),
            max_depth=int(p.get("max_depth", 7)),
            learning_rate=float(p.get("learning_rate", 0.12)),
            subsample=float(p.get("subsample", 0.85)),
            colsample_bytree=float(p.get("colsample_bytree", 0.8)),
            min_child_weight=float(p.get("min_child_weight", 1.0)),
            reg_lambda=float(p.get("reg_lambda", 1.0)),
            objective="multi:softprob",
            tree_method="hist",
            eval_metric="mlogloss",
            n_jobs=-1,
            random_state=seed,
            verbosity=0,
        )
    if model_name == "LightGBM":
        from lightgbm import LGBMClassifier

        return LGBMClassifier(
            n_estimators=int(p.get("n_estimators", 180)),
            num_leaves=int(p.get("num_leaves", 63)),
            max_depth=int(p.get("max_depth", -1)),
            learning_rate=float(p.get("learning_rate", 0.10)),
            min_child_samples=int(p.get("min_child_samples", 20)),
            subsample=float(p.get("subsample", 0.9)),
            subsample_freq=1,
            colsample_bytree=float(p.get("colsample_bytree", 0.85)),
            reg_lambda=float(p.get("reg_lambda", 1.0)),
            class_weight="balanced",
            n_jobs=-1,
            random_state=seed,
            verbosity=-1,
        )
    if model_name == "MLP":
        from sklearn.neural_network import MLPClassifier

        hidden = p.get("hidden_layer_sizes", (64, 32))
        if isinstance(hidden, list):
            hidden = tuple(int(x) for x in hidden)
        return MLPClassifier(
            hidden_layer_sizes=hidden,
            alpha=float(p.get("alpha", 0.0001)),
            learning_rate_init=float(p.get("learning_rate_init", 0.001)),
            max_iter=int(p.get("max_iter", 70)),
            early_stopping=True,
            n_iter_no_change=6,
            validation_fraction=0.1,
            random_state=seed,
        )
    if model_name == "IsolationForest":
        from sklearn.ensemble import IsolationForest

        return IsolationForest(
            n_estimators=int(p.get("n_estimators", 120)),
            max_samples=p.get("max_samples", 0.8),
            max_features=float(p.get("max_features", 1.0)),
            contamination="auto",
            random_state=seed,
            n_jobs=-1,
        )
    raise ValueError(f"Unknown model name: {model_name}")


def _optional_int(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, str) and value.lower() in {"none", "null", ""}:
        return None
    return int(value)


def suggest_params(trial: Any, model_name: str) -> dict[str, Any]:
    """Optuna search spaces for each model."""
    if model_name == "LogisticRegression":
        return {
            "C": trial.suggest_float("C", 1e-3, 50.0, log=True),
            "max_iter": 150,
        }
    if model_name == "DecisionTree":
        return {
            "max_depth": trial.suggest_int("max_depth", 8, 36),
            "min_samples_leaf": trial.suggest_int("min_samples_leaf", 1, 30),
            "criterion": trial.suggest_categorical("criterion", ["gini", "entropy"]),
        }
    if model_name in {"RandomForest", "ExtraTrees"}:
        return {
            "n_estimators": int(trial.suggest_categorical("n_estimators", [100, 140, 180])),
            "max_depth": trial.suggest_int("max_depth", 12, 36),
            "min_samples_leaf": trial.suggest_int("min_samples_leaf", 1, 12),
            "max_features": trial.suggest_categorical("max_features", ["sqrt", "log2", 0.4]),
        }
    if model_name == "XGBoost":
        return {
            "n_estimators": int(trial.suggest_int("n_estimators", 80, 240, step=20)),
            "max_depth": trial.suggest_int("max_depth", 4, 11),
            "learning_rate": trial.suggest_float("learning_rate", 0.03, 0.3, log=True),
            "subsample": trial.suggest_float("subsample", 0.6, 1.0),
            "colsample_bytree": trial.suggest_float("colsample_bytree", 0.5, 1.0),
            "min_child_weight": trial.suggest_float("min_child_weight", 0.5, 10.0, log=True),
            "reg_lambda": trial.suggest_float("reg_lambda", 0.01, 10.0, log=True),
        }
    if model_name == "LightGBM":
        return {
            "n_estimators": int(trial.suggest_int("n_estimators", 80, 260, step=20)),
            "num_leaves": trial.suggest_int("num_leaves", 15, 127),
            "learning_rate": trial.suggest_float("learning_rate", 0.03, 0.3, log=True),
            "min_child_samples": trial.suggest_int("min_child_samples", 5, 100, log=True),
            "subsample": trial.suggest_float("subsample", 0.6, 1.0),
            "colsample_bytree": trial.suggest_float("colsample_bytree", 0.5, 1.0),
            "reg_lambda": trial.suggest_float("reg_lambda", 0.01, 10.0, log=True),
        }
    if model_name == "MLP":
        hidden_choice = trial.suggest_categorical("hidden", ["64x32", "128x64", "64x64"])
        hidden = tuple(int(x) for x in hidden_choice.split("x"))
        return {
            "hidden_layer_sizes": hidden,
            "alpha": trial.suggest_float("alpha", 1e-5, 1e-2, log=True),
            "learning_rate_init": trial.suggest_float("learning_rate_init", 1e-4, 1e-2, log=True),
            "max_iter": 60,
        }
    if model_name == "IsolationForest":
        return {
            "n_estimators": int(trial.suggest_categorical("n_estimators", [80, 120, 160])),
            "max_samples": trial.suggest_float("max_samples", 0.4, 1.0),
            "max_features": trial.suggest_float("max_features", 0.5, 1.0),
        }
    raise ValueError(f"Unknown model name: {model_name}")


def fit_estimator(estimator: Any, Xt: np.ndarray, y: np.ndarray, seed: int, model_name: str) -> Any:
    """Fit with balanced sample weights where the estimator has no class_weight."""
    if model_name == "XGBoost":
        from sklearn.utils.class_weight import compute_sample_weight

        global_classes = sorted(int(v) for v in np.unique(y))
        remap = {old: new for new, old in enumerate(global_classes)}
        encoded = np.asarray([remap[int(v)] for v in y], dtype=np.int32)
        weights = compute_sample_weight(class_weight="balanced", y=encoded)
        if len(global_classes) == 2:
            # Binary stage-1 of the two-stage design: multi:softprob rejects
            # num_class for 2 classes ("num_class should be greater equal to 1").
            try:
                estimator.set_params(objective="binary:logistic")
            except Exception:
                pass
        estimator.fit(Xt, encoded, sample_weight=weights.astype(np.float32))
        estimator._ids_global_classes = global_classes
        return estimator
    if model_name == "MLP":
        # MLP has no class_weight parameter. Use deterministic class-balanced
        # oversampling of the TRAIN rows only (cap keeps memory bounded).
        indices = balanced_oversample_indices(y, max_rows=min(len(y), 90000), seed=seed)
        estimator.fit(Xt[indices], y[indices])
    else:
        estimator.fit(Xt, y)
    return estimator


def balanced_oversample_indices(y: np.ndarray, max_rows: int, seed: int) -> np.ndarray:
    rng = np.random.default_rng(seed)
    y = np.asarray(y)
    classes, counts = np.unique(y, return_counts=True)
    if len(classes) == 0:
        return np.array([], dtype=np.int64)
    target_per_class = max(1, int(max_rows // len(classes)))
    parts = []
    for cls, count in zip(classes, counts):
        indices = np.flatnonzero(y == cls)
        if count >= target_per_class:
            chosen = rng.choice(indices, size=target_per_class, replace=False)
        else:
            chosen = rng.choice(indices, size=target_per_class, replace=True)
        parts.append(chosen)
    result = np.concatenate(parts)
    rng.shuffle(result)
    return result.astype(np.int64)


class IDS2025Model:
    """Picklable inference wrapper with explicit feature order and calibration."""

    def __init__(
        self,
        model_name: str,
        design: str,
        classes: list[str],
        feature_order: list[str],
        preprocessor: Any,
        estimators: dict[str, Any],
        scale: bool = False,
        calibrator: Any = None,
        thresholds: dict[str, float] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        self.model_name = model_name
        self.design = design
        self.classes = list(classes)
        self.feature_order = list(feature_order)
        self.preprocessor = preprocessor
        self.estimators = estimators
        self.scale = scale
        self.calibrator = calibrator
        self.thresholds = dict(thresholds or {})
        self.metadata = dict(metadata or {})
        self.normal_index = self.classes.index("Normal")
        self.attack_indices = [i for i, name in enumerate(self.classes) if i != self.normal_index]

    def validate_frame(self, frame: pd.DataFrame, strict_order: bool = False) -> pd.DataFrame:
        missing = [name for name in self.feature_order if name not in frame.columns]
        if missing:
            raise ValueError(f"Incoming flow frame is missing required features: {missing}")
        if strict_order:
            incoming = [c for c in frame.columns if c in set(self.feature_order)]
            if incoming != self.feature_order and len(incoming) == len(self.feature_order):
                raise ValueError(
                    "Feature order mismatch: expected "
                    f"{self.feature_order[:5]}..., got {incoming[:5]}..."
                )
        return prepare_feature_frame(frame, self.feature_order)

    def transform(self, frame: pd.DataFrame) -> np.ndarray:
        prepared = self.validate_frame(frame)
        transformed = self.preprocessor.transform(prepared)
        if hasattr(transformed, "toarray"):
            transformed = transformed.toarray()
        return np.asarray(transformed, dtype=np.float32)

    @staticmethod
    def _global_classes(estimator: Any) -> list[int]:
        override = getattr(estimator, "_ids_global_classes", None)
        if override is not None:
            return [int(v) for v in override]
        return [int(v) for v in estimator.classes_]

    def base_proba_from_transformed(self, Xt: np.ndarray) -> np.ndarray:
        n_classes = len(self.classes)
        n_rows = len(Xt)
        out = np.zeros((n_rows, n_classes), dtype=np.float64)
        if self.design == "single":
            estimator = self.estimators["single"]
            proba = estimator.predict_proba(Xt)
            for col, cls in enumerate(self._global_classes(estimator)):
                out[:, int(cls)] = proba[:, col]
            return out
        if self.design == "two_stage":
            stage1 = self.estimators["stage1"]
            stage2 = self.estimators["stage2"]
            p1 = stage1.predict_proba(Xt)
            # classes_ of stage1 are [0, 1] where 1 == Attack.
            stage1_classes = self._global_classes(stage1)
            class_to_col = {cls: idx for idx, cls in enumerate(stage1_classes)}
            attack_prob = p1[:, class_to_col.get(1, 1)] if 1 in class_to_col else np.zeros(n_rows)
            normal_prob = p1[:, class_to_col.get(0, 0)] if 0 in class_to_col else 1.0 - attack_prob
            p2 = stage2.predict_proba(Xt)
            attack_out = np.zeros((n_rows, n_classes), dtype=np.float64)
            for col, cls in enumerate(self._global_classes(stage2)):
                attack_out[:, int(cls)] = p2[:, col]
            attack_out[:, self.normal_index] = 0.0
            attack_sum = attack_out.sum(axis=1, keepdims=True)
            attack_sum[attack_sum <= 0] = 1.0
            attack_out = attack_out / attack_sum
            out = attack_out * attack_prob.reshape(-1, 1)
            out[:, self.normal_index] = normal_prob
        elif self.design == "isolation_forest":
            estimator = self.estimators["single"]
            raw = estimator.score_samples(Xt)
            # Calibrated anomaly score in [0, 1]; kept in normal-index-complement slot.
            out[:, 1] = raw
        else:
            raise ValueError(f"Unknown model design: {self.design}")
        return out

    def raw_proba(self, frame: pd.DataFrame) -> np.ndarray:
        return self.base_proba_from_transformed(self.transform(frame))

    def calibrate_proba(self, raw: np.ndarray) -> np.ndarray:
        if self.calibrator is None:
            return np.asarray(raw, dtype=np.float64)
        return np.asarray(self.calibrator.transform(raw), dtype=np.float64)

    def predict_proba(self, frame: pd.DataFrame) -> np.ndarray:
        return self.calibrate_proba(self.raw_proba(frame))

    def predict_from_proba(
        self,
        proba: np.ndarray,
        thresholds: dict[str, float] | None = None,
        use_thresholds: bool = True,
    ) -> np.ndarray:
        active_thresholds = thresholds if thresholds is not None else self.thresholds
        if use_thresholds and self.thresholds:
            indices = predict_with_thresholds(proba, self.classes, active_thresholds)
            return np.asarray([self.classes[i] for i in indices], dtype=object)
        return np.asarray([self.classes[i] for i in np.argmax(proba, axis=1)], dtype=object)

    def predict(self, frame: pd.DataFrame) -> np.ndarray:
        return self.predict_from_proba(self.predict_proba(frame))

    def metrics(
        self,
        proba: np.ndarray,
        y_true: np.ndarray,
        thresholds: dict[str, float] | None = None,
    ) -> dict[str, Any]:
        return compute_metrics(y_true, proba, self.classes, thresholds=thresholds)

    def preprocessor_params(self) -> dict[str, Any]:
        """Return fitted preprocessing statistics (for tests/audits)."""
        result: dict[str, Any] = {"scale": self.scale, "fitted": hasattr(self.preprocessor, "transformers_")}
        try:
            numeric = self.preprocessor.named_transformers_["num"]
            stats: dict[str, Any] = {}
            if "scaler" in numeric.named_steps:
                scaler = numeric.named_steps["scaler"]
                stats["mean"] = np.asarray(scaler.mean_).tolist()
                stats["scale"] = np.asarray(scaler.scale_).tolist()
            imputer = numeric.named_steps["imputer"]
            stats["statistics"] = np.asarray(imputer.statistics_).tolist()
            result["numeric"] = stats
        except Exception as exc:  # pragma: no cover - defensive
            result["error"] = str(exc)
        return result

    def feature_names_out(self) -> list[str]:
        try:
            return [str(x) for x in self.preprocessor.get_feature_names_out()]
        except Exception:
            return list(self.feature_order)

    def describe(self) -> dict[str, Any]:
        return {
            "model_name": self.model_name,
            "design": self.design,
            "classes": self.classes,
            "feature_order": self.feature_order,
            "scale": self.scale,
            "calibrated": self.calibrator is not None,
            "thresholds": self.thresholds,
            "estimators": sorted(self.estimators),
            "metadata": self.metadata,
        }


def classifier_supports_sample_weight(name: str) -> bool:
    return name != "MLP"


def safe_float(value: Any, default: float = 0.0) -> float:
    try:
        f = float(value)
        return f if math.isfinite(f) else default
    except (TypeError, ValueError):
        return default
