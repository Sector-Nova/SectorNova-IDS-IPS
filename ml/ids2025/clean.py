"""STEP 2: Clean inspected IDS2025 parquet into a model-ready clean.parquet.

Run: python -m ml.ids2025.clean
Outputs:
  - data/processed/ids2025/clean.parquet
  - data/processed/ids2025/clean_report.json
  - ml/models/ids2025/features.json (final, post-constant-drop feature order)
"""
from __future__ import annotations

import argparse
import os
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
    LabelMappingError,
    binary_label,
    categorical_features,
    config,
    ensure_dirs,
    feature_names,
    map_label,
    model_features_path,
    path_for,
    read_json,
    write_features_json,
    write_json,
)


def _schema(feature_cols: list[str], label_col: str, ts_col: str) -> pa.Schema:
    fields: list[pa.Field] = [
        pa.field(ts_col, pa.timestamp("ns")),
        pa.field("source_file", pa.string()),
        pa.field("capture_day", pa.string()),
        pa.field("original_label", pa.string()),
        pa.field("label", pa.string()),
        pa.field("binary_label", pa.string()),
    ]
    fields.extend(pa.field(column, pa.float32()) for column in feature_cols)
    return pa.schema(fields)


def _iter_raw_chunks(source: Path, columns: list[str], batch_size: int):
    return _parquet_iter(source, columns, batch_size)


def _parquet_iter(path: Path, columns: list[str], batch_size: int = 250000):
    parquet_file = pq.ParquetFile(path)
    for batch in parquet_file.iter_batches(batch_size=batch_size, columns=columns):
        yield batch.to_pandas()


def clean_dataset() -> dict:
    ensure_dirs()
    cfg = config()
    clean_cfg = cfg["cleaning"]
    inspect_summary = read_json(path_for("inspect_summary"))
    if not inspect_summary:
        raise FileNotFoundError(
            f"inspect_summary.json not found at {path_for('inspect_summary')}; run python -m ml.ids2025.inspect first."
        )
    raw_columns = list(inspect_summary["columns"])
    label_col = inspect_summary["label_column"]
    ts_col = inspect_summary["timestamp_column"]
    live = feature_names()
    missing = [column for column in live if column not in raw_columns]
    if missing:
        raise ValueError(f"Live features missing from raw data: {missing}")
    identifiers_present = list(inspect_summary.get("identifier_columns_present", []))
    identifiers_dropped = [c for c in identifiers_present if c not in live]
    non_negative = [c for c in cfg["inspect"].get("non_negative_columns", []) if c in live]

    raw_parquet_dir = path_for("raw_parquet_dir")
    parquet_files = sorted(raw_parquet_dir.glob("*.parquet"))
    if not parquet_files:
        raise FileNotFoundError(f"No parquet files in {raw_parquet_dir}; run inspect first.")
    file_map = {
        Path(item["parquet_file"]).name: {
            "csv": item["file"],
            "capture_day": item.get("capture_day_filename") or item["file"].split("-")[-1].replace(".csv", ""),
        }
        for item in inspect_summary["files"]
    }

    stats: dict[str, Any] = {
        "steps": [],
        "rows_in": 0,
        "rows_removed_repeated_header": 0,
        "rows_removed_invalid_timestamp": 0,
        "rows_removed_duplicates": 0,
        "inf_replaced": 0,
        "negatives_to_nan": 0,
        "negatives_by_column": Counter(),
        "constant_columns_dropped": [],
        "all_nan_columns": [],
        "identifier_columns_dropped": identifiers_dropped,
        "label_classes": {},
        "original_label_counts": {},
        "missing_after_clean": {},
        "feature_count_before_constant_drop": len(live),
        "feature_count_final": None,
        "final_rows": 0,
    }

    temp_path = path_for("processed_dir") / "_clean_tmp.parquet"
    final_path = path_for("clean_parquet")
    temp_path.parent.mkdir(parents=True, exist_ok=True)
    temp_schema = _schema(live, label_col, ts_col)
    writer = pq.ParquetWriter(temp_path, temp_schema, compression="snappy")

    valid_min = pd.Timestamp(str(clean_cfg.get("valid_timestamp_min", "2018-01-01")))
    valid_max = pd.Timestamp(str(clean_cfg.get("valid_timestamp_max", "2019-12-31"))) + pd.Timedelta(days=1)
    needed_columns = [label_col, ts_col] + [column for column in live if column not in {label_col, ts_col}]
    seen_hashes: set[int] = set()
    first_value: dict[str, float | None] = {}
    constant_equal: dict[str, bool] = {column: True for column in live}
    saw_value: dict[str, bool] = {column: False for column in live}
    missing_after: Counter = Counter()
    original_counts: Counter = Counter()
    class_counts: Counter = Counter()
    chunk_count = 0
    t0 = time.time()

    for source in parquet_files:
        info = file_map.get(source.name, {"csv": source.stem + ".csv", "capture_day": "unknown"})
        reader = _iter_raw_chunks(source, needed_columns, int(cfg["inspect"].get("chunksize", 250000)))
        for chunk in reader:
            chunk.columns = [str(c).strip() for c in chunk.columns]
            stats["rows_in"] += len(chunk)
            if not len(chunk):
                continue

            # 1) Repeated header rows.
            label_text = chunk[label_col].astype(str).str.strip().str.casefold()
            ts_text = chunk[ts_col].astype(str).str.strip().str.casefold()
            header_mask = label_text.isin({label_col.casefold(), ts_col.casefold()})
            if live and chunk[live[0]].dtype == object:
                header_mask = header_mask | chunk[live[0]].apply(
                    lambda v: isinstance(v, str) and v.strip().casefold() == live[0].casefold()
                )
            if header_mask.any():
                stats["rows_removed_repeated_header"] += int(header_mask.sum())
                chunk = chunk.loc[~header_mask].copy()
            if not len(chunk):
                continue

            # 2) Normalize label text.
            chunk["original_label"] = chunk[label_col].map(
                lambda v: " ".join(str(v).strip().split()) if pd.notna(v) else ""
            )

            # 3) Parse timestamps, drop invalid / out-of-domain timestamps (they are rows removed).
            parsed_ts = pd.to_datetime(chunk[ts_col], errors="coerce")
            if getattr(parsed_ts.dt, "tz", None) is not None:
                parsed_ts = parsed_ts.dt.tz_localize(None)
            parsed_ts = parsed_ts.astype("datetime64[ns]")
            valid_ts = parsed_ts.notna() & (parsed_ts >= valid_min) & (parsed_ts < valid_max)
            if clean_cfg.get("drop_invalid_timestamps", True):
                removed_ts = int((~valid_ts).sum())
                if removed_ts:
                    stats["rows_removed_invalid_timestamp"] += removed_ts
                    chunk = chunk.loc[valid_ts.to_numpy()].copy()
                    parsed_ts = parsed_ts.loc[valid_ts.to_numpy()]
                else:
                    chunk = chunk.copy()
            else:
                chunk = chunk.copy()
            if not len(chunk):
                continue
            chunk[ts_col] = parsed_ts

            # 4) Coerce numerics, replace inf/-inf with NaN, fix impossible negatives.
            for column in live:
                numeric = pd.to_numeric(chunk[column], errors="coerce").astype("float64")
                inf_mask = np.isinf(numeric.to_numpy(dtype=np.float64, na_value=np.nan))
                if inf_mask.any():
                    count = int(inf_mask.sum())
                    stats["inf_replaced"] += count
                    numeric = numeric.mask(pd.Series(inf_mask, index=chunk.index), np.nan)
                if clean_cfg.get("negative_to_nan", True) and column in non_negative:
                    neg_mask = numeric < 0
                    neg_count = int(neg_mask.sum())
                    if neg_count:
                        stats["negatives_to_nan"] += neg_count
                        stats["negatives_by_column"][column] += neg_count
                        numeric = numeric.mask(neg_mask, np.nan)
                chunk[column] = numeric.astype("float32")

            # 5) Drop exact duplicates globally (features + normalized original label).
            hash_frame = chunk[live + ["original_label"]].copy()
            hashes = pd.util.hash_pandas_object(hash_frame, index=False).to_numpy(dtype=np.uint64)
            keep = np.ones(len(chunk), dtype=bool)
            for index, value in enumerate(hashes):
                iv = int(value)
                if iv in seen_hashes:
                    keep[index] = False
                else:
                    seen_hashes.add(iv)
            removed_dups = int((~keep).sum())
            if removed_dups:
                stats["rows_removed_duplicates"] += removed_dups
                chunk = chunk.loc[keep].copy()
            if not len(chunk):
                continue

            # 6) Map labels; fail loudly on any unmapped label.
            unique_labels = chunk["original_label"].unique().tolist()
            lookup = {}
            for raw_label in unique_labels:
                lookup[raw_label] = map_label(raw_label)
            chunk["label"] = chunk["original_label"].map(lookup)
            chunk["binary_label"] = chunk["label"].map(binary_label)
            class_counts.update(chunk["label"].value_counts().to_dict())
            original_counts.update(chunk["original_label"].value_counts().to_dict())
            chunk["source_file"] = info["csv"]
            chunk["capture_day"] = str(info["capture_day"])

            # 7) Constant-column tracking across all kept rows.
            for column in live:
                non_null = chunk[column].dropna()
                missing_after[column] += int(chunk[column].isna().sum())
                if not len(non_null):
                    continue
                values = non_null.to_numpy(dtype=np.float32)
                if not saw_value[column]:
                    first_value[column] = float(values[0])
                    saw_value[column] = True
                if constant_equal[column]:
                    if not np.all(values == np.float32(first_value[column])):
                        constant_equal[column] = False

            # 8) Write the cleaned chunk to a temporary parquet file.
            ordered = chunk[temp_schema.names].copy()
            table = pa.Table.from_pandas(ordered, preserve_index=False, schema=temp_schema)
            writer.write_table(table)
            chunk_count += 1
            if chunk_count % 8 == 0:
                print(
                    f"[clean] processed {stats['rows_in']:,} raw rows, kept so far {stats['rows_in'] - stats['rows_removed_repeated_header'] - stats['rows_removed_invalid_timestamp'] - stats['rows_removed_duplicates']:,} ({time.time() - t0:.1f}s)",
                    flush=True,
                )

    writer.close()

    # 9) Determine constant columns from the whole cleaned dataset and rewrite without them.
    constant_dropped = [column for column in live if constant_equal[column]]
    all_nan = [column for column in live if not saw_value[column]]
    final_features = [column for column in live if column not in constant_dropped]
    stats["constant_columns_dropped"] = constant_dropped
    stats["all_nan_columns"] = all_nan
    stats["feature_count_final"] = len(final_features)
    stats["missing_after_clean"] = dict(missing_after)
    stats["label_classes"] = {k: int(v) for k, v in sorted(class_counts.items())}
    stats["original_label_counts"] = {k: int(v) for k, v in sorted(original_counts.items())}

    final_schema = _schema(final_features, label_col, ts_col)
    final_writer = pq.ParquetWriter(final_path, final_schema, compression="snappy")
    final_rows = 0
    for chunk in _iter_raw_chunks(temp_path, final_schema.names, int(cfg["inspect"].get("chunksize", 250000))):
        if not len(chunk):
            continue
        table = pa.Table.from_pandas(chunk[final_schema.names].copy(), preserve_index=False, schema=final_schema)
        final_writer.write_table(table)
        final_rows += len(chunk)
    final_writer.close()
    if temp_path.exists():
        temp_path.unlink()
    stats["final_rows"] = int(final_rows)

    # 10) Save final feature contract for models / live detector.
    features_path = write_features_json(model_features_path(), final_features)
    stats["features_json"] = str(features_path.relative_to(ROOT))
    stats["final_features"] = final_features
    stats["steps"] = [
        {"step": "1_read_raw_parquet", "rows": stats["rows_in"]},
        {"step": "2_strip_column_names", "rows": stats["rows_in"], "note": "already stripped in inspect; re-checked"},
        {"step": "3_drop_repeated_header_rows", "removed": stats["rows_removed_repeated_header"]},
        {"step": "4_drop_invalid_timestamps", "removed": stats["rows_removed_invalid_timestamp"]},
        {"step": "5_replace_inf_with_nan", "cells": stats["inf_replaced"]},
        {"step": "6_fix_impossible_negatives_to_nan", "cells": stats["negatives_to_nan"]},
        {"step": "7_drop_exact_duplicates", "removed": stats["rows_removed_duplicates"]},
        {"step": "8_drop_identifiers_from_features", "columns": identifiers_dropped},
        {"step": "9_drop_constant_columns", "columns": constant_dropped},
        {"step": "10_map_labels", "classes": stats["label_classes"]},
        {"step": "11_write_clean_parquet", "rows": stats["final_rows"]},
    ]
    stats["elapsed_seconds"] = round(time.time() - t0, 2)
    stats["clean_parquet"] = str(final_path.relative_to(ROOT))
    write_json(path_for("clean_report"), stats)

    print("[clean] steps:")
    for step in stats["steps"]:
        print("  -", step)
    print(f"[clean] final rows={stats['final_rows']:,}; features={len(final_features)}; classes={stats['label_classes']}")
    print(f"[clean] constant columns dropped: {constant_dropped}")
    print(f"[clean] saved {final_path}")
    print(f"[clean] saved {features_path}")
    return stats


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    clean_dataset()


if __name__ == "__main__":
    main()
