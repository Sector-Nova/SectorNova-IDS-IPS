"""STEP 1: Inspect raw IDS2025 CSVs, downcast dtypes, and write parquet files.

Run: python -m ml.ids2025.inspect
Outputs:
  - data/processed/ids2025/raw_parquet/*.parquet
  - data/processed/ids2025/inspect_summary.json
  - docs/ids2025_report.md
"""
from __future__ import annotations

import argparse
import json
import math
import re
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

from ml.ids2025.common import (
    LabelMappingError,
    ROOT,
    config,
    ensure_dirs,
    feature_names,
    label_map,
    map_label,
    path_for,
    read_json,
    write_json,
)


def _canonical(value: Any) -> str:
    if value is None or (isinstance(value, float) and math.isnan(value)):
        return ""
    return re.sub(r"\s+", " ", str(value).strip())


def _detect_columns(columns: list[str], cfg: dict) -> tuple[str, str]:
    inspect_cfg = cfg["inspect"]
    stripped = [str(c).strip() for c in columns]
    lowered = {c.casefold(): c for c in stripped}
    label_col = None
    for candidate in [inspect_cfg.get("label_column"), *inspect_cfg.get("candidate_label_columns", [])]:
        if candidate and candidate.casefold() in lowered:
            label_col = lowered[candidate.casefold()]
            break
    if label_col is None:
        # Fallback: last object-like column whose name mentions label.
        for candidate in stripped:
            if "label" in candidate.casefold():
                label_col = candidate
                break
    ts_col = None
    for candidate in [inspect_cfg.get("timestamp_column"), *inspect_cfg.get("candidate_timestamp_columns", [])]:
        if candidate and candidate.casefold() in lowered:
            ts_col = lowered[candidate.casefold()]
            break
    if label_col is None or ts_col is None:
        raise ValueError(
            "Could not detect label/timestamp columns. "
            f"Found columns: {stripped}. Set label_column/timestamp_column in config.yaml."
        )
    return label_col, ts_col


def _capture_day_from_name(name: str) -> str | None:
    match = re.search(r"(\d{2})-(\d{2})-(\d{4})", name)
    if not match:
        return None
    day, month, year = match.groups()
    return f"{year}-{month}-{day}"


def inspect_file(csv_path: Path, cfg: dict) -> dict:
    inspect_cfg = cfg["inspect"]
    chunksize = int(inspect_cfg.get("chunksize", 250000))
    header = pd.read_csv(csv_path, nrows=2, low_memory=False)
    raw_columns = [str(c) for c in header.columns]
    stripped_columns = [c.strip() for c in raw_columns]
    duplicated_headers = [c for c, n in Counter(stripped_columns).items() if n > 1]
    if duplicated_headers:
        raise ValueError(f"Duplicate column names after stripping in {csv_path.name}: {duplicated_headers}")
    label_col, ts_col = _detect_columns(raw_columns, cfg)
    feature_cols = [c for c in stripped_columns if c not in {label_col, ts_col}]
    identifier_cols = [c for c in inspect_cfg.get("identifier_columns", []) if c in stripped_columns]
    non_negative = [c for c in inspect_cfg.get("non_negative_columns", []) if c in stripped_columns]
    missing_non_negative_config = sorted(
        set(inspect_cfg.get("non_negative_columns", [])) - set(stripped_columns)
    )

    out_path = path_for("raw_parquet_dir") / f"{csv_path.stem}.parquet"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    writer = pq.ParquetWriter(out_path, _parquet_schema(stripped_columns, label_col, ts_col), compression="snappy")

    stats: dict[str, Any] = {
        "file": csv_path.name,
        "path": str(csv_path.relative_to(ROOT)),
        "size_bytes": csv_path.stat().st_size,
        "size_mb": round(csv_path.stat().st_size / (1024 * 1024), 2),
        "parquet_file": str(out_path.relative_to(ROOT)),
        "columns": stripped_columns,
        "n_columns": len(stripped_columns),
        "label_column": label_col,
        "timestamp_column": ts_col,
        "feature_columns": feature_cols,
        "identifier_columns_present": identifier_cols,
        "rows_raw": 0,
        "rows_after_header_removal": 0,
        "repeated_header_rows": 0,
        "label_distribution": Counter(),
        "unmapped_labels": Counter(),
        "mapped_distribution": Counter(),
        "missing_values": Counter(),
        "inf_values": Counter(),
        "negative_values": Counter(),
        "negative_non_negative_columns": Counter(),
        "timestamp_parse_failures": 0,
        "timestamp_out_of_domain": 0,
        "timestamp_min": None,
        "timestamp_max": None,
        "valid_timestamp_min": None,
        "valid_timestamp_max": None,
        "non_numeric_values": Counter(),
        "duplicate_rows": 0,
        "hash_columns": feature_cols + [label_col],
        "capture_day_filename": _capture_day_from_name(csv_path.name),
        "constant_columns": [],
        "all_nan_columns": [],
        "observed_dtypes": {},
    }
    first_value: dict[str, Any] = {}
    is_constant: dict[str, bool] = {c: True for c in stripped_columns}
    saw_value: dict[str, bool] = {c: False for c in stripped_columns}
    seen_hashes: set[int] = set()
    observed_dtype_set: dict[str, Counter] = defaultdict(Counter)
    valid_min_dt = pd.Timestamp(str(inspect_cfg.get("valid_timestamp_min", "2018-01-01")))
    valid_max_dt = pd.Timestamp(str(inspect_cfg.get("valid_timestamp_max", "2019-12-31"))) + pd.Timedelta(days=1)

    t0 = time.time()
    reader = pd.read_csv(
        csv_path,
        chunksize=chunksize,
        low_memory=False,
        on_bad_lines="skip",
        dtype=str if False else None,
    )
    for chunk_index, chunk in enumerate(reader):
        stats["rows_raw"] += len(chunk)
        chunk.columns = [str(c).strip() for c in chunk.columns]

        # 1) Repeated header rows embedded in the data.
        if len(chunk):
            label_text = chunk[label_col].astype(str).str.strip().str.casefold()
            ts_text = chunk[ts_col].astype(str).str.strip().str.casefold()
            header_mask = (
                (label_text == label_col.casefold())
                | (ts_text == ts_col.casefold())
                | (chunk.iloc[:, 0].astype(str).str.strip().str.casefold() == stripped_columns[0].casefold())
            )
            # Guard against legitimate values matching the first column name (never in this schema).
            repeated = int(header_mask.sum())
            if repeated:
                stats["repeated_header_rows"] += repeated
                chunk = chunk.loc[~header_mask].copy()
        stats["rows_after_header_removal"] += len(chunk)
        if not len(chunk):
            continue

        for column in stripped_columns:
            if column in (label_col, ts_col):
                observed_dtype_set[column]["object"] += len(chunk)
            else:
                observed_dtype_set[column][str(chunk[column].dtype)] += len(chunk)

        # 2) Normalize label text and collect raw label distribution.
        labels = chunk[label_col].map(_canonical)
        chunk[label_col] = labels
        label_counts = labels.value_counts(dropna=False).to_dict()
        for key, value in label_counts.items():
            stats["label_distribution"][str(key)] += int(value)
        for label_text_value in label_counts:
            try:
                mapped = map_label(label_text_value)
                stats["mapped_distribution"][mapped] += int(label_counts[label_text_value])
            except LabelMappingError:
                stats["unmapped_labels"][str(label_text_value)] += int(label_counts[label_text_value])

        # 3) Duplicate hash using feature columns + normalized label (works even if header row
        #    made a numeric column object; cast to numeric first for stable hashing).
        hash_frame = pd.DataFrame(index=chunk.index)
        for column in feature_cols:
            hash_frame[column] = pd.to_numeric(chunk[column], errors="coerce").astype("float32")
        hash_frame[label_col] = labels
        hashes = pd.util.hash_pandas_object(hash_frame, index=False).to_numpy(dtype=np.uint64)
        new_hashes = 0
        for value in hashes:
            iv = int(value)
            if iv not in seen_hashes:
                seen_hashes.add(iv)
                new_hashes += 1
        stats["duplicate_rows"] += len(chunk) - new_hashes
        del hash_frame

        # 4) Timestamp parsing and range.
        ts_raw = chunk[ts_col]
        parsed_ts = pd.to_datetime(
            ts_raw,
            format="mixed",
            dayfirst=bool(inspect_cfg.get("timestamp_dayfirst", True)),
            errors="coerce",
        )
        stats["timestamp_parse_failures"] += int(parsed_ts.isna().sum())
        # Values are written as datetime64[ns]; NaT for bad timestamps.
        chunk[ts_col] = parsed_ts
        valid_mask = parsed_ts.notna()
        if valid_mask.any():
            local_min = parsed_ts[valid_mask].min()
            local_max = parsed_ts[valid_mask].max()
            stats["timestamp_min"] = _min_dt(stats["timestamp_min"], local_min)
            stats["timestamp_max"] = _max_dt(stats["timestamp_max"], local_max)
            in_domain = valid_mask & (parsed_ts >= valid_min_dt) & (parsed_ts < valid_max_dt)
            stats["timestamp_out_of_domain"] += int((valid_mask & ~in_domain).sum())
            if in_domain.any():
                stats["valid_timestamp_min"] = _min_dt(stats["valid_timestamp_min"], parsed_ts[in_domain].min())
                stats["valid_timestamp_max"] = _max_dt(stats["valid_timestamp_max"], parsed_ts[in_domain].max())

        # 5) Coerce numeric columns; count non-numeric junk, missing, inf, negatives.
        for column in feature_cols:
            original = chunk[column]
            numeric = pd.to_numeric(original, errors="coerce")
            original_missing = original.isna()
            non_numeric_mask = numeric.isna() & ~original_missing.astype(bool)
            # Header rows were removed; any remaining non-numeric token is a data problem.
            if non_numeric_mask.any():
                stats["non_numeric_values"][column] += int(non_numeric_mask.sum())
            missing_count = int(numeric.isna().sum())
            stats["missing_values"][column] += missing_count
            inf_mask = np.isinf(numeric.to_numpy(dtype=np.float64, na_value=np.nan))
            inf_count = int(inf_mask.sum())
            stats["inf_values"][column] += inf_count
            if inf_count:
                numeric = numeric.mask(pd.Series(inf_mask, index=chunk.index), np.nan)
            stats["missing_values"][column] += inf_count
            negative_mask = numeric < 0
            negative_count = int(negative_mask.sum())
            if negative_count:
                stats["negative_values"][column] += negative_count
                if column in non_negative:
                    stats["negative_non_negative_columns"][column] += negative_count
            values = numeric.astype("float32")
            chunk[column] = values
            if not saw_value[column]:
                non_null = values.dropna()
                if len(non_null):
                    first_value[column] = float(non_null.iloc[0])
                    saw_value[column] = True
            if is_constant[column] and saw_value[column]:
                non_null = values.dropna()
                if len(non_null):
                    compare = non_null.to_numpy(dtype=np.float32)
                    if not np.all(compare == np.float32(first_value[column])):
                        is_constant[column] = False

        # Timestamp constant tracking (parsed values) and label constant tracking.
        for column in (ts_col, label_col):
            if not saw_value[column]:
                non_null = chunk[column].dropna()
                if len(non_null):
                    first_value[column] = non_null.iloc[0]
                    saw_value[column] = True
            if is_constant[column] and saw_value[column]:
                non_null = chunk[column].dropna()
                if len(non_null):
                    if not non_null.astype(str).eq(str(first_value[column])).all():
                        is_constant[column] = False

        # 6) Write the downcast chunk to parquet.
        ordered = chunk[stripped_columns].copy()
        table = pa.Table.from_pandas(ordered, preserve_index=False, schema=_parquet_schema(stripped_columns, label_col, ts_col))
        writer.write_table(table)
        if (chunk_index + 1) % 4 == 0:
            print(
                f"  {csv_path.name}: {stats['rows_after_header_removal']:,} rows inspected "
                f"({time.time() - t0:.1f}s)",
                flush=True,
            )

    writer.close()

    # Constant/all-NaN columns (exclude metadata columns from 'constant feature' list; report all).
    constants = []
    all_nan = []
    for column in stripped_columns:
        missing_total = stats["missing_values"].get(column, 0)
        if column in (label_col, ts_col):
            if not saw_value[column]:
                all_nan.append(column)
            elif is_constant.get(column, False):
                constants.append(column)
            continue
        if not saw_value[column] and stats["missing_values"].get(column, 0) >= stats["rows_after_header_removal"] > 0:
            all_nan.append(column)
        elif is_constant.get(column, False) and saw_value[column]:
            constants.append(column)
    stats["constant_columns"] = constants
    stats["all_nan_columns"] = all_nan
    stats["observed_dtypes"] = {
        column: dict(counter.most_common(2)) for column, counter in observed_dtype_set.items()
    }
    stats["inferred_dtypes"] = {
        column: ("datetime64[ns]" if column == ts_col else "string" if column == label_col else "float32")
        for column in stripped_columns
    }
    stats["missing_total"] = int(sum(stats["missing_values"].values()))
    stats["inf_total"] = int(sum(stats["inf_values"].values()))
    stats["negative_total"] = int(sum(stats["negative_values"].values()))
    stats["negative_impossible_total"] = int(sum(stats["negative_non_negative_columns"].values()))
    stats["negative_impossible_columns"] = dict(stats["negative_non_negative_columns"])
    stats["non_numeric_total"] = int(sum(stats["non_numeric_values"].values()))
    stats["duplicate_rate"] = (
        stats["duplicate_rows"] / stats["rows_after_header_removal"]
        if stats["rows_after_header_removal"] else 0.0
    )
    stats["unique_rows"] = stats["rows_after_header_removal"] - stats["duplicate_rows"]
    stats["label_distribution"] = dict(stats["label_distribution"])
    stats["mapped_distribution"] = dict(stats["mapped_distribution"])
    stats["unmapped_labels"] = dict(stats["unmapped_labels"])
    stats["missing_values"] = dict(stats["missing_values"])
    stats["inf_values"] = dict(stats["inf_values"])
    stats["negative_values"] = dict(stats["negative_values"])
    stats["negative_non_negative_columns"] = dict(stats["negative_non_negative_columns"])
    stats["non_numeric_values"] = dict(stats["non_numeric_values"])
    stats["missing_non_negative_config"] = missing_non_negative_config
    stats["unique_timestamps_min"] = _iso(stats["timestamp_min"])
    stats["unique_timestamps_max"] = _iso(stats["timestamp_max"])
    stats["valid_timestamps_min"] = _iso(stats["valid_timestamp_min"])
    stats["valid_timestamps_max"] = _iso(stats["valid_timestamp_max"])
    stats.pop("timestamp_min", None)
    stats.pop("timestamp_max", None)
    stats.pop("valid_timestamp_min", None)
    stats.pop("valid_timestamp_max", None)
    print(
        f"[inspect] {csv_path.name}: rows={stats['rows_after_header_removal']:,}, "
        f"dups={stats['duplicate_rate']:.2%}, labels={stats['label_distribution']}",
        flush=True,
    )
    return stats


def _min_dt(current: Any, value: pd.Timestamp) -> pd.Timestamp:
    return value if current is None or value < current else current


def _max_dt(current: Any, value: pd.Timestamp) -> pd.Timestamp:
    return value if current is None or value > current else current


def _iso(value: Any) -> str | None:
    if value is None or (isinstance(value, float) and math.isnan(value)):
        return None
    return pd.Timestamp(value).isoformat()


def _parquet_schema(columns: list[str], label_col: str, ts_col: str) -> pa.Schema:
    fields = []
    for column in columns:
        if column == ts_col:
            fields.append(pa.field(column, pa.timestamp("ns")))
        elif column == label_col:
            fields.append(pa.field(column, pa.string()))
        else:
            fields.append(pa.field(column, pa.float32()))
    return pa.schema(fields)


def build_report(summary: dict) -> str:
    cfg = config()
    files = summary["files"]
    lines: list[str] = []
    lines.append("# IDS2025 Dataset Inspection Report")
    lines.append("")
    lines.append(f"Generated: {summary['generated_at']}")
    lines.append(f"Raw directory: `{cfg['paths']['raw_dir']}`")
    lines.append(f"Processed parquet directory: `{cfg['paths']['raw_parquet_dir']}`")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- Files inspected: **{len(files)}**")
    lines.append(f"- Total rows (after removing embedded repeated headers): **{summary['total_rows']:,}**")
    lines.append(f"- Raw bytes: **{summary['total_size_bytes'] / (1024 ** 3):.2f} GB**")
    lines.append(f"- Duplicate rows (features + label): **{summary['total_duplicates']:,}** "
                 f"({summary['total_duplicates'] / summary['total_rows']:.2%})" if summary['total_rows'] else "- No rows")
    lines.append(f"- Missing values: **{summary['total_missing']:,}**; inf values: **{summary['total_inf']:,}**")
    lines.append(f"- Impossible negative values: **{summary['total_impossible_negatives']:,}**")
    lines.append(f"- Repeated header rows inside CSVs: **{summary['total_repeated_headers']:,}**")
    lines.append(f"- Label column: `{summary['label_column']}`; timestamp column: `{summary['timestamp_column']}`")
    lines.append(f"- Columns ({summary['n_columns']}): `{', '.join(summary['columns'])}`")
    lines.append("")
    lines.append("## Files")
    lines.append("")
    lines.append("| File | Size MB | Rows | Cols | Duplicate rate | Missing | Inf | Impossible neg | Repeated headers | Capture range (valid) |")
    lines.append("|---|---:|---:|---:|---:|---:|---:|---:|---:|---|")
    for item in files:
        lines.append(
            f"| {item['file']} | {item['size_mb']:.2f} | {item['rows_after_header_removal']:,} | "
            f"{item['n_columns']} | {item['duplicate_rate']:.2%} | {item['missing_total']:,} | "
            f"{item['inf_total']:,} | {item['negative_impossible_total']:,} | "
            f"{item['repeated_header_rows']:,} | "
            f"{item['valid_timestamps_min'] or 'n/a'} → {item['valid_timestamps_max'] or 'n/a'} |"
        )
    lines.append("")
    lines.append("## Columns and dtypes (after downcast)")
    lines.append("")
    lines.append("| Column | Stored dtype | Missing | Inf | Negative values | Impossible negative | Constant? |")
    lines.append("|---|---|---:|---:|---:|---:|---|")
    total_missing_by_col = Counter()
    total_inf_by_col = Counter()
    total_neg_by_col = Counter()
    total_imp_by_col = Counter()
    for item in files:
        total_missing_by_col.update(item["missing_values"])
        total_inf_by_col.update(item["inf_values"])
        total_neg_by_col.update(item["negative_values"])
        total_imp_by_col.update(item["negative_non_negative_columns"])
    first = files[0] if files else None
    constant_cols = sorted({c for item in files for c in item["constant_columns"]})
    all_nan_cols = sorted({c for item in files for c in item["all_nan_columns"]})
    if first:
        for column in first["columns"]:
            lines.append(
                f"| {column} | {first['inferred_dtypes'].get(column, '')} | "
                f"{total_missing_by_col.get(column, 0):,} | {total_inf_by_col.get(column, 0):,} | "
                f"{total_neg_by_col.get(column, 0):,} | {total_imp_by_col.get(column, 0):,} | "
                f"{'yes' if column in constant_cols else 'no'} |"
            )
    lines.append("")
    lines.append("Observed raw pandas dtypes before downcast:")
    lines.append("")
    if first:
        for column in first["columns"]:
            lines.append(f"- `{column}`: {first['observed_dtypes'].get(column, {})}")
    lines.append("")
    lines.append("Constant columns (any file): " + (", ".join(f"`{c}`" for c in constant_cols) if constant_cols else "none"))
    lines.append("")
    lines.append("All-NaN columns (any file): " + (", ".join(f"`{c}`" for c in all_nan_cols) if all_nan_cols else "none"))
    lines.append("")
    lines.append("Identifier columns present in raw data (excluded from features): "
                 + ", ".join(f"`{c}`" for c in summary["identifier_columns_present"]))
    lines.append("")
    lines.append("## Label distribution per file")
    lines.append("")
    all_labels = sorted({label for item in files for label in item["label_distribution"]})
    lines.append("| Raw label | Mapped class | " + " | ".join(item["file"].replace(".csv", "") for item in files) + " | Total |")
    lines.append("|---|---|" + "---:|" * len(files) + "---:|")
    label_totals: Counter = Counter()
    for label in all_labels:
        try:
            mapped = map_label(label)
        except LabelMappingError:
            mapped = "UNMAPPED"
        row = [item["label_distribution"].get(label, 0) for item in files]
        label_totals[label] = sum(row)
        lines.append(f"| {label} | {mapped} | " + " | ".join(f"{v:,}" for v in row) + f" | {sum(row):,} |")
    lines.append("")
    lines.append("Class totals after mapping:")
    lines.append("")
    mapped_totals = Counter()
    for item in files:
        mapped_totals.update(item["mapped_distribution"])
    lines.append("| Class | Rows |")
    lines.append("|---|---:|")
    for cls in label_map()["classes"]:
        lines.append(f"| {cls} | {mapped_totals.get(cls, 0):,} |")
    lines.append("")
    lines.append("Unmapped labels: " + (
        ", ".join(f"`{k}` ({v})" for k, v in summary["unmapped_labels"].items())
        if summary["unmapped_labels"] else "none"
    ))
    lines.append("")
    lines.append("## Time ranges and timestamp anomalies")
    lines.append("")
    lines.append("| File | Min timestamp | Max timestamp | Parse failures | Out-of-domain (<2018 or >=2020) |")
    lines.append("|---|---|---|---:|---:|")
    for item in files:
        lines.append(
            f"| {item['file']} | {item['unique_timestamps_min']} | {item['unique_timestamps_max']} | "
            f"{item['timestamp_parse_failures']:,} | {item['timestamp_out_of_domain']:,} |"
        )
    lines.append("")
    lines.append("## Data quality findings")
    lines.append("")
    lines.append("- Reading was chunked; numeric columns were downcast to float32 and written to parquet.")
    lines.append("- Columns that cannot physically be negative were checked from `config.yaml`; counts above are converted to NaN during cleaning.")
    lines.append("- Duplicate rate uses exact hashes of feature columns + normalized label within each file; global deduplication happens in `clean.py` before splitting.")
    lines.append("- Timestamp values in 1970 are parseable but out-of-domain; cleaning drops those rows as invalid timestamps.")
    lines.append("- `PortScan` is not present in this dataset. Current raw labels map to 7 classes: Normal, DoS, DDoS, BruteForce, WebAttack, Botnet, Infiltration.")
    low_support = mapped_totals.get("WebAttack", 0)
    lines.append(f"- Low-support class flagged for review: **WebAttack** ({low_support:,} raw rows; SQL Injection has very few examples).")
    lines.append("")
    lines.append("## Split note (leak-free plan)")
    lines.append("")
    lines.append("- Training days: " + ", ".join(f"`{x}`" for x in cfg["split"]["train_files"]))
    lines.append("- Held-out validation/test days: " + ", ".join(f"`{x}`" for x in cfg["split"]["val_test_files"]))
    lines.append("- Single-day classes split by contiguous time blocks: " + ", ".join(f"`{x}`" for x in cfg["split"]["single_day_files"]))
    lines.append("")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chunksize", type=int, default=None)
    args = parser.parse_args()
    ensure_dirs()
    cfg = config()
    if args.chunksize:
        cfg = json.loads(json.dumps(cfg))
        cfg["inspect"]["chunksize"] = args.chunksize
    raw_dir = path_for("raw_dir")
    csv_files = sorted(raw_dir.glob("*.csv"))
    if not csv_files:
        raise FileNotFoundError(f"No CSV files found in {raw_dir}")
    print(f"[inspect] Found {len(csv_files)} CSV files in {raw_dir}")
    files = []
    t0 = time.time()
    for csv_path in csv_files:
        files.append(inspect_file(csv_path, cfg))
    # Compare column sets across files.
    column_sets = {tuple(item["columns"]) for item in files}
    if len(column_sets) > 1:
        raise ValueError("CSV files do not share identical column sets; inspect each schema before continuing.")
    columns = list(files[0]["columns"])
    identifier_present = sorted({c for item in files for c in item["identifier_columns_present"]})
    summary = {
        "generated_at": pd.Timestamp.now().isoformat(timespec="seconds"),
        "raw_dir": str(path_for("raw_dir").relative_to(ROOT)),
        "processed_parquet_dir": str(path_for("raw_parquet_dir").relative_to(ROOT)),
        "label_column": files[0]["label_column"],
        "timestamp_column": files[0]["timestamp_column"],
        "columns": columns,
        "n_columns": len(columns),
        "identifier_columns_present": identifier_present,
        "files": files,
        "total_rows": sum(item["rows_after_header_removal"] for item in files),
        "total_size_bytes": sum(item["size_bytes"] for item in files),
        "total_duplicates": sum(item["duplicate_rows"] for item in files),
        "total_missing": sum(item["missing_total"] for item in files),
        "total_inf": sum(item["inf_total"] for item in files),
        "total_impossible_negatives": sum(item["negative_impossible_total"] for item in files),
        "total_repeated_headers": sum(item["repeated_header_rows"] for item in files),
        "unmapped_labels": {},
        "class_totals": {},
        "elapsed_seconds": None,
    }
    for item in files:
        for key, value in item["unmapped_labels"].items():
            summary["unmapped_labels"][key] = summary["unmapped_labels"].get(key, 0) + value
    mapped_totals: Counter = Counter()
    for item in files:
        mapped_totals.update(item["mapped_distribution"])
    summary["class_totals"] = dict(mapped_totals)
    summary["elapsed_seconds"] = round(time.time() - t0, 2)
    summary_path = path_for("inspect_summary")
    write_json(summary_path, summary)
    report = build_report(summary)
    path_for("inspect_report").write_text(report, encoding="utf-8")
    print(f"[inspect] Summary written to {summary_path}")
    print(f"[inspect] Report written to {path_for('inspect_report')}")
    print(f"[inspect] Total rows={summary['total_rows']:,}; classes={summary['class_totals']}")
    if summary["unmapped_labels"]:
        raise LabelMappingError(f"Unmapped labels found during inspection: {summary['unmapped_labels']}")


if __name__ == "__main__":
    main()
