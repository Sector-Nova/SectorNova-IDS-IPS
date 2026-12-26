"""STEP 4: Leak-free split by capture day / attack run / contiguous time blocks.

Run: python -m ml.ids2025.split_dataset [--force]
Reads data/processed/ids2025/clean.parquet and writes train.parquet, val.parquet,
test.parquet plus split_summary.json under data/processed/ids2025/splits/.
"""
from __future__ import annotations

import argparse
import json
import time
from collections import Counter
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from ml.ids2025.common import (
    ROOT,
    config,
    ensure_dirs,
    path_for,
    read_json,
    write_json,
)


def _iter_batches(path: Path, columns: list[str] | None, batch_size: int):
    parquet_file = pq.ParquetFile(path)
    for batch in parquet_file.iter_batches(batch_size=batch_size, columns=columns):
        yield batch.to_pandas()


def _compute_boundaries(clean_path: Path, columns: list[str], batch_size: int, cfg: dict) -> dict[tuple[str, str], list[float]]:
    split_cfg = cfg["split"]
    single_files = set(split_cfg["single_day_files"])
    val_test_files = set(split_cfg["val_test_files"])
    relevant = single_files | val_test_files
    collected: dict[tuple[str, str], list[np.ndarray]] = {}
    for batch in _iter_batches(clean_path, ["Timestamp", "source_file", "original_label"], batch_size):
        batch = batch.loc[batch["source_file"].isin(relevant)]
        if not len(batch):
            continue
        for key, group in batch.groupby(["source_file", "original_label"], sort=False):
            values = group["Timestamp"].astype("datetime64[ns]").astype("int64").to_numpy()
            collected.setdefault((str(key[0]), str(key[1])), []).append(values)
    boundaries: dict[tuple[str, str], list[float]] = {}
    single_blocks = [float(x) for x in split_cfg["single_day_blocks"]]
    val_test_blocks = [float(x) for x in split_cfg["val_test_blocks"]]
    for key, parts in collected.items():
        values = np.concatenate(parts)
        seconds = values.astype("float64") / 1e9
        if key[0] in single_files:
            fractions = np.cumsum(single_blocks)[:-1]  # e.g. [0.6, 0.8]
        else:
            fractions = np.cumsum(val_test_blocks)[:-1]  # e.g. [0.5]
        boundaries[key] = [float(np.quantile(seconds, float(f))) for f in fractions]
    return boundaries


def build_splits(force: bool = False) -> dict:
    ensure_dirs()
    cfg = config()
    clean_path = path_for("clean_parquet")
    if not clean_path.is_file():
        raise FileNotFoundError(f"{clean_path} missing; run python -m ml.ids2025.inspect then clean first.")
    split_dir = path_for("split_dir")
    split_dir.mkdir(parents=True, exist_ok=True)
    paths = {name: split_dir / f"{name}.parquet" for name in ("train", "val", "test")}
    summary_path = split_dir / "split_summary.json"
    if not force and summary_path.is_file() and all(p.is_file() and p.stat().st_mtime >= clean_path.stat().st_mtime for p in paths.values()):
        existing = read_json(summary_path)
        if existing and existing.get("clean_mtime") == clean_path.stat().st_mtime:
            return existing

    split_cfg = cfg["split"]
    sync = pq.ParquetFile(clean_path)
    schema = sync.schema_arrow
    columns = list(schema.names)
    batch_size = int(cfg["inspect"].get("chunksize", 250000))
    boundaries = _compute_boundaries(clean_path, columns, batch_size, cfg)
    single_files = set(split_cfg["single_day_files"])
    val_test_files = set(split_cfg["val_test_files"])
    train_files = set(split_cfg["train_files"])
    all_configured = single_files | val_test_files | train_files

    known_files = {row["file"] for row in (read_json(path_for("inspect_summary"), {}) or {}).get("files", [])}
    unknown = sorted(known_files - all_configured)
    if unknown:
        raise ValueError(
            f"Files not assigned in config split rules: {unknown}. "
            "Assign every file to train_files, val_test_files, or single_day_files so splitting stays leak-free."
        )

    writers = {name: pq.ParquetWriter(path, schema, compression="snappy") for name, path in paths.items()}
    stats: dict[str, Any] = {
        "mode": split_cfg.get("mode", "leak_free"),
        "clean_mtime": clean_path.stat().st_mtime,
        "rules": {
            "train_files": cfg["split"]["train_files"],
            "val_test_files": cfg["split"]["val_test_files"],
            "single_day_files": cfg["split"]["single_day_files"],
            "single_day_blocks": cfg["split"]["single_day_blocks"],
            "val_test_blocks": cfg["split"]["val_test_blocks"],
        },
        "boundary_count": len(boundaries),
        "rows": Counter(),
        "class_by_split": {},
        "file_by_split": {},
        "time_range_by_split": {},
        "block_assignment": {},
        "duplicate_check": {
            "note": "Rows were deduplicated globally on features + original label in clean.py before splitting.",
        },
    }
    t0 = time.time()
    split_min: dict[str, int | None] = {name: None for name in paths}
    split_max: dict[str, int | None] = {name: None for name in paths}
    for batch in _iter_batches(clean_path, columns, batch_size):
        if not len(batch):
            continue
        frame = batch
        ts_seconds = frame["Timestamp"].astype("datetime64[ns]").astype("int64").to_numpy(dtype="float64") / 1e9
        assign = np.empty(len(frame), dtype=object)
        for file_name in frame["source_file"].unique():
            file_mask = (frame["source_file"] == file_name).to_numpy()
            if file_name in train_files:
                assign[file_mask] = "train"
                continue
            position = np.flatnonzero(file_mask)
            labels = frame["original_label"].to_numpy()[position]
            if file_name in single_files:
                blocks = np.zeros(len(position), dtype=np.int8)
                # Vectorised per original label using its own time boundaries.
                for raw_label in pd.unique(labels):
                    label_mask = labels == raw_label
                    bounds = boundaries[(file_name, str(raw_label))]
                    blocks[label_mask] = np.searchsorted(np.asarray(bounds), ts_seconds[position][label_mask], side="right")
                mapping = np.asarray(["train", "val", "test"], dtype=object)
                assign[position] = mapping[blocks]
            elif file_name in val_test_files:
                blocks = np.zeros(len(position), dtype=np.int8)
                for raw_label in pd.unique(labels):
                    label_mask = labels == raw_label
                    bounds = boundaries[(file_name, str(raw_label))]
                    blocks[label_mask] = np.searchsorted(np.asarray(bounds), ts_seconds[position][label_mask], side="right")
                mapping = np.asarray(["val", "test"], dtype=object)
                assign[position] = mapping[blocks]
            else:
                raise ValueError(f"Unassigned file {file_name}")
        for split_name in ("train", "val", "test"):
            mask = assign == split_name
            if not mask.any():
                continue
            part = frame.loc[mask][schema.names]
            writers[split_name].write_table(pa.Table.from_pandas(part, preserve_index=False, schema=schema))
            stats["rows"][split_name] += int(len(part))
            ts_int = part["Timestamp"].astype("datetime64[ns]").astype("int64")
            local_min, local_max = int(ts_int.min()), int(ts_int.max())
            split_min[split_name] = local_min if split_min[split_name] is None else min(int(split_min[split_name]), local_min)
            split_max[split_name] = local_max if split_max[split_name] is None else max(int(split_max[split_name]), local_max)
            class_counts = part["label"].value_counts().to_dict()
            bucket = stats["class_by_split"].setdefault(split_name, {})
            for cls, count in class_counts.items():
                bucket[cls] = bucket.get(cls, 0) + int(count)
            file_counts = part["source_file"].value_counts().to_dict()
            bucket_file = stats["file_by_split"].setdefault(split_name, {})
            for file_name, count in file_counts.items():
                bucket_file[file_name] = bucket_file.get(file_name, 0) + int(count)
            # Record time-block assignment per (file, original label) as ranges.
            for (file_name, raw_label), group in part.groupby(["source_file", "original_label"], sort=True):
                key = f"{file_name} || {raw_label}"
                entry = stats["block_assignment"].setdefault(key, {}).setdefault(split_name, {"rows": 0, "min": None, "max": None})
                timestamps = group["Timestamp"].astype("datetime64[ns]").astype("int64")
                entry["rows"] += int(len(group))
                lo = int(timestamps.min())
                hi = int(timestamps.max())
                entry["min"] = lo if entry["min"] is None else min(entry["min"], lo)
                entry["max"] = hi if entry["max"] is None else max(entry["max"], hi)
    for writer in writers.values():
        writer.close()
    for split_name in paths:
        if split_min[split_name] is not None and split_max[split_name] is not None:
            stats["time_range_by_split"][split_name] = {
                "min": pd.Timestamp(int(split_min[split_name])).isoformat(),
                "max": pd.Timestamp(int(split_max[split_name])).isoformat(),
            }
        else:
            stats["time_range_by_split"][split_name] = None
    # Convert block assignment nanosecond stamps to ISO strings.
    for key, entry in stats["block_assignment"].items():
        for split_name, values in entry.items():
            values["min"] = pd.Timestamp(int(values["min"])).isoformat()
            values["max"] = pd.Timestamp(int(values["max"])).isoformat()
    stats["rows"] = dict(stats["rows"])
    stats["elapsed_seconds"] = round(time.time() - t0, 2)
    stats["paths"] = {k: str(v.relative_to(ROOT)) for k, v in paths.items()}
    write_json(summary_path, stats)
    print(f"[split] rows: {stats['rows']}")
    print(f"[split] classes: {json.dumps(stats['class_by_split'], indent=2)}")
    print(f"[split] summary: {summary_path}")
    return stats


def ensure_splits(force: bool = False) -> dict:
    return build_splits(force=force)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    ensure_splits(force=args.force)


if __name__ == "__main__":
    main()
