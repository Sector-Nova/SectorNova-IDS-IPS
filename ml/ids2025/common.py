"""Shared helpers for the IDS2025 inspect / clean / train / evaluate pipeline."""
from __future__ import annotations

import json
import math
import os
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Iterable, Iterator

import numpy as np
import pandas as pd
import yaml

ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = Path(__file__).resolve().parent / "config.yaml"
LABEL_MAP_PATH = Path(__file__).resolve().parent / "label_map.yaml"


class LabelMappingError(ValueError):
    """Raised when an unseen original label is encountered."""


def load_yaml(path: Path) -> dict:
    with Path(path).open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"Expected a mapping in {path}")
    return data


@lru_cache(maxsize=4)
def _load_yaml_cached(path_str: str, mtime: float) -> dict:
    return load_yaml(Path(path_str))


def config() -> dict:
    return _load_yaml_cached(str(CONFIG_PATH), CONFIG_PATH.stat().st_mtime)


def label_map() -> dict:
    return _load_yaml_cached(str(LABEL_MAP_PATH), LABEL_MAP_PATH.stat().st_mtime)


def path_for(key: str) -> Path:
    cfg = config()
    value = cfg["paths"][key]
    path = Path(value)
    return path if path.is_absolute() else ROOT / path


def resolve_path(value: str | Path) -> Path:
    path = Path(value)
    return path if path.is_absolute() else ROOT / path


def ensure_dirs() -> None:
    for key in ("processed_dir", "raw_parquet_dir", "split_dir", "model_dir"):
        path_for(key).mkdir(parents=True, exist_ok=True)
    path_for("inspect_report").parent.mkdir(parents=True, exist_ok=True)
    path_for("replay_report").parent.mkdir(parents=True, exist_ok=True)


def feature_names() -> list[str]:
    return list(config()["live_features"])


def categorical_features() -> list[str]:
    return list(config().get("categorical_features", []))


def model_features_path() -> Path:
    return path_for("model_dir") / "features.json"


def model_feature_names() -> list[str]:
    """Final feature order: features.json if written, else config live_features."""
    path = model_features_path()
    if path.is_file():
        payload = read_json(path, {})
        order = payload.get("order")
        if isinstance(order, list) and order:
            return list(order)
    return feature_names()


def feature_metadata(names: list[str] | None = None) -> dict:
    cfg = config()
    all_names = list(cfg["live_features"])
    names = list(all_names if names is None else names)
    unknown = [name for name in names if name not in all_names]
    if unknown:
        raise ValueError(f"Unknown live features requested: {unknown}")
    categorical = set(cfg.get("categorical_features", []))
    units = cfg.get("feature_units", {})
    features = []
    for name in names:
        if name in categorical:
            dtype = "category"
            kind = "categorical"
        elif name in {
            "Tot Fwd Pkts", "Tot Bwd Pkts", "TotLen Fwd Pkts", "TotLen Bwd Pkts",
            "Fwd Header Len", "Bwd Header Len", "FIN Flag Cnt", "SYN Flag Cnt",
            "RST Flag Cnt", "PSH Flag Cnt", "ACK Flag Cnt", "URG Flag Cnt",
            "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
            "Init Fwd Win Byts", "Init Bwd Win Byts", "Fwd Act Data Pkts",
        }:
            dtype = "float32"
            kind = "numeric_intlike"
        else:
            dtype = "float32"
            kind = "numeric"
        features.append({
            "name": name,
            "dtype": dtype,
            "kind": kind,
            "unit": units.get(name, "count" if kind == "numeric_intlike" else "value"),
        })
    return {
        "dataset": cfg.get("dataset", "IDS2025"),
        "version": 1,
        "order": names,
        "features": features,
        "categorical_features": list(cfg.get("categorical_features", [])),
        "identifier_columns_excluded": list(cfg.get("identifier_columns", [])),
        "units": dict(units),
        "source": "backend/app/services/flow_builder.py",
    }


def write_features_json(path: Path | None = None, names: list[str] | None = None) -> Path:
    target = path or (path_for("model_dir") / "features.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = feature_metadata(names)
    payload["dropped_from_config"] = [name for name in feature_names() if name not in payload["order"]]
    payload["config_feature_count"] = len(feature_names())
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return target


def normalize_label_text(value: Any) -> str:
    if value is None or (isinstance(value, float) and math.isnan(value)):
        raise LabelMappingError("Found a missing label value.")
    text = str(value).strip()
    text = re.sub(r"\s+", " ", text)
    if not text:
        raise LabelMappingError("Found an empty label value.")
    return text


def _label_lookup() -> dict[str, str]:
    mapping = label_map()["original_to_class"]
    lookup = {str(key).strip().casefold(): str(value) for key, value in mapping.items()}
    return lookup


def map_label(raw_value: Any) -> str:
    normalized = normalize_label_text(raw_value)
    lookup = _label_lookup()
    key = normalized.casefold()
    if key not in lookup:
        raise LabelMappingError(
            f"Unmapped label {raw_value!r} (normalized {normalized!r}). "
            "Add it explicitly to ml/ids2025/label_map.yaml; never silently drop labels."
        )
    return lookup[key]


def map_labels(values: Iterable[Any]) -> list[str]:
    return [map_label(value) for value in values]


def binary_label(canonical: str) -> str:
    return "Normal" if canonical == label_map()["normal_label"] else "Attack"


def class_order() -> list[str]:
    return list(label_map()["classes"])


def attack_classes() -> list[str]:
    return list(label_map()["attack_classes"])


def validate_label_map() -> None:
    lm = label_map()
    classes = set(lm["classes"])
    mapped = set(lm["original_to_class"].values())
    missing = mapped - classes
    if missing:
        raise LabelMappingError(f"Labels map to classes not listed in classes: {sorted(missing)}")
    expected = {lm["normal_label"], *lm["attack_classes"]}
    if expected != classes:
        raise LabelMappingError("classes must equal normal_label + attack_classes")
    attack_expected = {c for c in classes if c != lm["normal_label"]}
    if set(lm["attack_classes"]) != attack_expected:
        raise LabelMappingError("attack_classes must contain every non-normal class")


def json_default(value: Any) -> Any:
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating,)):
        return float(value)
    if isinstance(value, (np.bool_,)):
        return bool(value)
    if isinstance(value, np.ndarray):
        return value.tolist()
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, (pd.Timestamp,)):
        return value.isoformat()
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, default=json_default), encoding="utf-8")
    return path


def read_json(path: Path, default: Any = None) -> Any:
    if not Path(path).is_file():
        return default
    return json.loads(Path(path).read_text(encoding="utf-8"))


def parquet_iter(path: Path, columns: list[str] | None = None, batch_size: int = 250000) -> Iterator[pd.DataFrame]:
    import pyarrow.parquet as pq

    parquet_file = pq.ParquetFile(path)
    for batch in parquet_file.iter_batches(batch_size=batch_size, columns=columns):
        yield batch.to_pandas()


def parquet_row_count(path: Path) -> int:
    import pyarrow.parquet as pq

    return int(pq.ParquetFile(path).metadata.num_rows)


def prepare_feature_frame(frame: pd.DataFrame, order: list[str] | None = None) -> pd.DataFrame:
    """Select features in the model's exact order, coercing to float32."""
    order = order or model_feature_names()
    missing = [name for name in order if name not in frame.columns]
    if missing:
        raise ValueError(f"Missing required feature columns: {missing}")
    result = frame.loc[:, order].copy()
    for column in order:
        result[column] = pd.to_numeric(result[column], errors="coerce").astype("float32")
    return result


def canonicalize_category_value(value: Any) -> Any:
    """Return a stable string form for numeric/string categorical codes.

    5 (live packet) and 5.0 (parquet float32) must produce the same category
    token, otherwise the one-hot encoder fitted offline would treat live values
    as unknown categories.
    """
    if value is None:
        return np.nan
    if isinstance(value, (float, np.floating)):
        if not math.isfinite(float(value)):
            return np.nan
        f = float(value)
        return str(int(f)) if f == int(f) else str(f)
    if isinstance(value, (int, np.integer)):
        return str(int(value))
    if isinstance(value, bool):
        return str(int(value))
    if isinstance(value, str):
        text = value.strip()
        if not text or text.lower() in {"nan", "none", "null"}:
            return np.nan
        try:
            f = float(text)
            return str(int(f)) if math.isfinite(f) and f == int(f) else str(f)
        except ValueError:
            return text
    try:
        if pd.isna(value):
            return np.nan
    except (TypeError, ValueError):
        pass
    return str(value).strip()


def _canonicalize_categories(frame: Any) -> pd.DataFrame:
    if isinstance(frame, pd.DataFrame):
        out = pd.DataFrame(index=frame.index)
        for column in frame.columns:
            out[column] = frame[column].map(canonicalize_category_value)
        return out
    array = np.asarray(frame, dtype=object)
    if array.ndim == 1:
        array = array.reshape(-1, 1)
    out = pd.DataFrame(index=np.arange(len(array)))
    for index in range(array.shape[1]):
        out[index] = pd.Series(array[:, index]).map(canonicalize_category_value)
    return out


def _to_float32(values: Any) -> np.ndarray:
    """Cast imputed numeric columns to float32 to halve preprocessing memory."""
    return np.asarray(values, dtype=np.float32)


def build_preprocessor(scale: bool, min_category_frequency: int = 100):
    """Fit-on-train-only preprocessing: median impute numeric, one-hot categorical."""
    from sklearn.compose import ColumnTransformer
    from sklearn.impute import SimpleImputer
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

    order = model_feature_names()
    categorical = [name for name in categorical_features() if name in order]
    numeric = [name for name in order if name not in categorical]

    numeric_steps = [
        ("imputer", SimpleImputer(strategy="median")),
        ("float32", FunctionTransformer(_to_float32, feature_names_out="one-to-one")),
    ]
    if scale:
        numeric_steps.append(("scaler", StandardScaler()))
    numeric_pipe = Pipeline(numeric_steps)
    categorical_pipe = Pipeline([
        ("canonical", FunctionTransformer(
            _canonicalize_categories, feature_names_out="one-to-one", validate=False
        )),
        ("imputer", SimpleImputer(strategy="most_frequent")),
        ("onehot", OneHotEncoder(
            handle_unknown="ignore",
            min_frequency=min_category_frequency,
            sparse_output=False,
            dtype=np.float32,
        )),
    ])
    return ColumnTransformer(
        transformers=[
            ("num", numeric_pipe, numeric),
            ("cat", categorical_pipe, categorical),
        ],
        remainder="drop",
        verbose_feature_names_out=False,
    )


def original_feature_for_transformed(name: str) -> str:
    """Map a one-hot transformed column name back to its source feature name."""
    for cat in sorted([c for c in categorical_features() if c in model_feature_names()], key=len, reverse=True):
        if name == cat or name.startswith(cat + "_"):
            return cat
    return name


def hash_rows(frame: pd.DataFrame, columns: list[str]) -> np.ndarray:
    """Deterministic 64-bit hash of selected columns, used for duplicate removal."""
    work = frame.loc[:, columns].copy()
    for column in columns:
        if pd.api.types.is_numeric_dtype(work[column]):
            work[column] = work[column].astype("float64").round(6)
        else:
            work[column] = work[column].astype(str)
    return pd.util.hash_pandas_object(work, index=False).to_numpy(dtype=np.uint64)


class VectorCalibrator:
    """Per-class one-vs-rest isotonic (or Platt) calibration with row normalization."""

    def __init__(self, method: str = "isotonic", classes: list[str] | None = None):
        self.method = method
        self.classes = list(classes or [])
        self.calibrators: list[Any] = []

    def fit(self, probabilities: np.ndarray, labels: list[str] | np.ndarray) -> "VectorCalibrator":
        from sklearn.isotonic import IsotonicRegression
        from sklearn.linear_model import LogisticRegression

        y = np.asarray(labels)
        self.calibrators = []
        for index, cls in enumerate(self.classes):
            target = (y == cls).astype(int)
            scores = np.asarray(probabilities[:, index], dtype=np.float64)
            if len(np.unique(target)) < 2:
                self.calibrators.append(("constant", float(target.mean()) if len(target) else 0.0))
            elif self.method == "isotonic":
                calibrator = IsotonicRegression(out_of_bounds="clip", y_min=0.0, y_max=1.0)
                calibrator.fit(scores, target)
                self.calibrators.append(("isotonic", calibrator))
            else:
                model = LogisticRegression(solver="lbfgs", max_iter=1000)
                model.fit(scores.reshape(-1, 1), target)
                self.calibrators.append(("platt", model))
        return self

    def transform(self, probabilities: np.ndarray) -> np.ndarray:
        probs = np.asarray(probabilities, dtype=np.float64)
        calibrated = np.zeros_like(probs)
        for index, (kind, calibrator) in enumerate(self.calibrators):
            scores = probs[:, index]
            if kind == "isotonic":
                calibrated[:, index] = calibrator.predict(scores)
            elif kind == "platt":
                calibrated[:, index] = calibrator.predict_proba(scores.reshape(-1, 1))[:, 1]
            else:
                calibrated[:, index] = calibrator
        calibrated = np.clip(calibrated, 1e-9, None)
        sums = calibrated.sum(axis=1, keepdims=True)
        sums[sums <= 0] = 1.0
        return calibrated / sums


def safe_div(numerator: float, denominator: float, default: float = 0.0) -> float:
    if denominator is None or not np.isfinite(denominator) or denominator == 0:
        return default
    value = numerator / denominator
    return float(value) if np.isfinite(value) else default
