"""Split loading and deterministic stratified sampling helpers for IDS2025."""
from __future__ import annotations

from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from ml.ids2025.common import class_order, model_feature_names


def labels_to_codes(labels: Any, classes: list[str] | None = None) -> np.ndarray:
    classes = list(classes or class_order())
    lookup = {name: index for index, name in enumerate(classes)}
    values = np.asarray(labels, dtype=object)
    unknown = sorted({str(v) for v in values if str(v) not in lookup})
    if unknown:
        raise ValueError(f"Unknown labels encountered: {unknown}")
    return np.asarray([lookup[str(v)] for v in values], dtype=np.int64)


def load_split(
    path: Path,
    features: list[str] | None = None,
    with_timestamps: bool = False,
    extra_columns: list[str] | None = None,
    label_column: str = "label",
) -> tuple[pd.DataFrame, np.ndarray, np.ndarray | None, pd.DataFrame | None]:
    features = list(features or model_feature_names())
    columns = list(features) + [label_column]
    if with_timestamps:
        columns.append("Timestamp")
    extras = list(extra_columns or [])
    columns.extend([c for c in extras if c not in columns])
    frame = pd.read_parquet(path, columns=columns)
    labels = frame.pop(label_column).astype(str).to_numpy(dtype=object)
    timestamps = None
    if with_timestamps and "Timestamp" in frame.columns:
        timestamps = frame.pop("Timestamp").astype("datetime64[ns]").to_numpy()
    extra_frame = None
    if extras:
        extra_frame = frame[[c for c in extras if c in frame.columns]].copy()
    X = frame[features].copy()
    for column in features:
        X[column] = X[column].astype(np.float32)
    return X, labels, timestamps, extra_frame


def allocate_counts(
    counts: dict[Any, int],
    cap: int,
    min_per_class: int,
) -> dict[Any, int]:
    total = int(sum(counts.values()))
    cap = int(min(max(cap, 1), total))
    classes = sorted(counts, key=lambda c: str(c))
    if not classes:
        return {}
    # If the cap is too small for the per-class minimum, split evenly.
    min_per = min(int(min_per_class), max(1, cap // len(classes)))
    alloc = {cls: min(int(counts[cls]), min_per) for cls in classes}
    if sum(alloc.values()) > cap:
        # Trim round-robin from the end.
        excess = sum(alloc.values()) - cap
        for cls in reversed(classes):
            take = min(excess, max(0, alloc[cls] - 1))
            alloc[cls] -= take
            excess -= take
            if excess <= 0:
                break
        return alloc
    remaining = cap - sum(alloc.values())
    avail = {cls: int(counts[cls]) - alloc[cls] for cls in classes}
    while remaining > 0 and sum(avail.values()) > 0:
        total_avail = sum(avail.values())
        quotas = {cls: remaining * avail[cls] / total_avail for cls in classes}
        floors = {cls: min(avail[cls], int(quotas[cls])) for cls in classes}
        distributed = sum(floors.values())
        if distributed == 0:
            # Allocate one by one to the largest available classes.
            for cls in sorted(classes, key=lambda c: (-avail[c], str(c))):
                if remaining <= 0:
                    break
                if avail[cls] > 0:
                    alloc[cls] += 1
                    avail[cls] -= 1
                    remaining -= 1
            continue
        for cls in classes:
            alloc[cls] += floors[cls]
            avail[cls] -= floors[cls]
        remaining -= distributed
        if remaining > 0:
            remainders = sorted(
                [cls for cls in classes if avail[cls] > 0],
                key=lambda c: (-(quotas[c] - floors[c]), str(c)),
            )
            for cls in remainders:
                if remaining <= 0:
                    break
                alloc[cls] += 1
                avail[cls] -= 1
                remaining -= 1
    return alloc


def sample_positions(
    y_codes: np.ndarray,
    cap: int,
    min_per_class: int,
    seed: int = 42,
) -> np.ndarray:
    y = np.asarray(y_codes)
    unique, counts = np.unique(y, return_counts=True)
    counts_map = {int(cls): int(cnt) for cls, cnt in zip(unique, counts)}
    alloc = allocate_counts(counts_map, cap, min_per_class)
    rng = np.random.default_rng(seed)
    chosen = []
    for cls in sorted(alloc):
        positions = np.flatnonzero(y == cls)
        k = min(int(alloc[cls]), len(positions))
        if k >= len(positions):
            chosen.append(positions)
        else:
            chosen.append(rng.choice(positions, size=k, replace=False))
    if not chosen:
        return np.array([], dtype=np.int64)
    result = np.concatenate(chosen).astype(np.int64)
    rng.shuffle(result)
    return result


def sample_frame(
    X: pd.DataFrame,
    y_codes: np.ndarray,
    cap: int,
    min_per_class: int,
    seed: int = 42,
) -> tuple[pd.DataFrame, np.ndarray]:
    # When the whole frame fits in the cap, return it without copying so large
    # model fits do not peak with two full copies of the training pool.
    if int(cap) >= len(X):
        return X, np.asarray(y_codes)
    indices = sample_positions(y_codes, cap, min_per_class, seed=seed)
    return X.iloc[indices].reset_index(drop=True), y_codes[indices]


def sample_stratified_frame(
    X: pd.DataFrame,
    y_codes: np.ndarray,
    max_rows: int,
    seed: int = 42,
    normal_rows: int | None = None,
) -> tuple[pd.DataFrame, np.ndarray]:
    """Sample attacks fully where possible and cap Normal rows."""
    rng = np.random.default_rng(seed)
    normal_mask = y_codes == 0
    parts = []
    if normal_rows is not None:
        normal_idx = np.flatnonzero(normal_mask)
        if normal_rows < len(normal_idx):
            normal_idx = np.sort(rng.choice(normal_idx, size=max(0, int(normal_rows)), replace=False))
        parts.append(normal_idx)
        attack_idx = np.flatnonzero(~normal_mask)
        parts.append(attack_idx)
    else:
        parts.append(sample_positions(y_codes, max_rows, max(1, max_rows // 20), seed=seed))
    indices = np.concatenate(parts) if parts else np.array([], dtype=np.int64)
    if len(indices) > max_rows and normal_rows is None:
        indices = indices[:max_rows]
    return X.iloc[indices].reset_index(drop=True), y_codes[indices]
