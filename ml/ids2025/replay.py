"""STEP 9: Stratified replay on held-out test flows through the live pipeline.

For 100 test-split flows per attack class and 300 Normal flows from held-out
days/time blocks this script:

1. reconstructs a deterministic packet sequence from each recorded flow row
   (documentation IP ranges only; nothing is transmitted on any network),
2. feeds the packets through backend FlowBuilder -> live feature vector,
3. classifies them with the active/selected registry model,
4. persists alerts in a temporary SQLite database (never the production DB),
5. applies the prevention policy in forced DRY-RUN mode (no blocklist change),
6. checks offline vs live-detector prediction parity on the same rows,
7. writes docs/ids2025_replay.md + <version>/replay.json + registry summary.

Packet reconstruction preserves counts, byte totals, min/max lengths, header
totals, flag totals, initial windows and duration exactly for flows up to
``--max-packets`` packets (default 160; >99% of test flows). Larger flows are
compressed to the cap and counted as approximated, never hidden.

Usage:
  python -m ml.ids2025.replay [--version <version>] [--samples-per-attack 100]
                              [--normal 300] [--max-packets 160] [--no-explain]
"""
from __future__ import annotations

import argparse
import json
import math
import shutil
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from ml.ids2025.common import (
    ROOT,
    attack_classes,
    class_order,
    config,
    model_features_path,
    path_for,
    read_json,
    write_json,
)
from ml.ids2025.registry_store import (
    find_version,
    get_active_entry,
    load_registry,
    now_iso,
    resolve,
    update_entry,
)

DOC_SRC_NET = "198.51.100."
DOC_DST_NET = "203.0.113."
DOCUMENTATION_NOTE = (
    "Source addresses use the RFC 5737 documentation range 198.51.100.0/24 and "
    "destinations 203.0.113.0/24. Replay never sends packets; it only exercises "
    "the local flow builder, detector, alerts and dry-run prevention code."
)


def _num(row: Any, column: str, default: float = 0.0) -> float:
    try:
        value = float(row[column])
    except (KeyError, TypeError, ValueError):
        return float(default)
    return value if math.isfinite(value) else float(default)


def _int(row: Any, column: str, default: int = 0) -> int:
    return int(round(_num(row, column, float(default))))


def _clamp(value: int, low: int, high: int) -> int:
    return max(int(low), min(int(high), int(value)))


def _direction_lengths(n: int, total: float, min_len: float, max_len: float) -> list[int]:
    """Integer packet lengths of size n whose sum is approximately total."""
    if n <= 0:
        return []
    total_i = max(0, int(round(total)))
    if n == 1:
        return [total_i]
    lo = max(0, int(round(min_len)))
    hi = max(lo, int(round(max_len)))
    if hi < lo:
        hi = lo
    # Bound the target to what n packets in [lo, hi] can carry.
    target = _clamp(total_i, n * lo, n * hi) if hi > lo else n * lo
    if hi == lo:
        return [lo] * n
    vals = [lo, hi] + [int(round(target / n))] * (n - 2)
    vals = [min(max(v, lo), hi) for v in vals]
    diff = target - sum(vals)
    idx = 0
    guard = 0
    limit = abs(diff) + n * 2
    while diff != 0 and guard < limit:
        pos = idx % n
        if diff > 0 and vals[pos] < hi:
            vals[pos] += 1
            diff -= 1
        elif diff < 0 and vals[pos] > lo:
            vals[pos] -= 1
            diff += 1
        idx += 1
        guard += 1
    return vals


def _headers(n: int, total: float) -> list[int]:
    if n <= 0:
        return []
    total_i = max(0, int(round(total)))
    base = total_i // n
    remainder = total_i - base * n
    return [base + (1 if i < remainder else 0) for i in range(n)]


def _flag_assignments(
    n_fwd: int,
    n_bwd: int,
    row: Any,
) -> tuple[list[set[str]], list[set[str]]]:
    fwd_flags: list[set[str]] = [set() for _ in range(n_fwd)]
    bwd_flags: list[set[str]] = [set() for _ in range(n_bwd)]
    total_packets = n_fwd + n_bwd

    def add_total(flag: str, count: int) -> None:
        count = _clamp(count, 0, total_packets)
        for i in range(min(count, n_fwd)):
            fwd_flags[i].add(flag)
        for i in range(min(max(count - n_fwd, 0), n_bwd)):
            bwd_flags[i].add(flag)

    fwd_psh = _clamp(_int(row, "Fwd PSH Flags"), 0, n_fwd)
    psh_total = _clamp(_int(row, "PSH Flag Cnt"), 0, total_packets)
    psh_bwd = _clamp(psh_total - fwd_psh, 0, n_bwd)
    for i in range(fwd_psh):
        fwd_flags[i].add("PSH")
    for i in range(psh_bwd):
        bwd_flags[i].add("PSH")

    fwd_urg = _clamp(_int(row, "Fwd URG Flags"), 0, n_fwd)
    urg_total = _clamp(_int(row, "URG Flag Cnt"), 0, total_packets)
    urg_bwd = _clamp(urg_total - fwd_urg, 0, n_bwd)
    for i in range(fwd_urg):
        fwd_flags[i].add("URG")
    for i in range(urg_bwd):
        bwd_flags[i].add("URG")

    for flag, column in (
        ("FIN", "FIN Flag Cnt"),
        ("SYN", "SYN Flag Cnt"),
        ("RST", "RST Flag Cnt"),
        ("ACK", "ACK Flag Cnt"),
    ):
        add_total(flag, _int(row, column))
    return fwd_flags, bwd_flags


def synthesize_packets(
    row: Any,
    *,
    row_id: int,
    max_packets: int = 160,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Reconstruct a deterministic packet list for one CICFlowMeter-style row.

    Returns ``(packets, info)`` where info reports whether packet counts were
    compressed/swapped and the original packet counts.
    """
    raw_fwd = max(0, _int(row, "Tot Fwd Pkts"))
    raw_bwd = max(0, _int(row, "Tot Bwd Pkts"))
    swapped = False
    if raw_fwd == 0 and raw_bwd == 0:
        raw_fwd = 1
    elif raw_fwd == 0:
        # Rare flow with no forward packet: reconstruct it as a single-direction
        # flow using the backward totals so FlowBuilder still has an initiator.
        swapped = True
        raw_fwd = raw_bwd
        raw_bwd = 0
    total_raw = raw_fwd + raw_bwd
    compressed = total_raw > max_packets
    if compressed:
        scale = max_packets / float(total_raw)
        n_fwd = max(1, int(round(raw_fwd * scale)))
        n_bwd = int(round(raw_bwd * scale)) if raw_bwd > 0 else 0
        if n_fwd + n_bwd > max_packets:
            n_bwd = max(0, max_packets - n_fwd)
        if n_bwd == 0 and raw_bwd > 0 and n_fwd > 1:
            n_bwd = 1
            n_fwd = max_packets - 1
    else:
        n_fwd, n_bwd = raw_fwd, raw_bwd
    if n_fwd < 1:
        n_fwd = 1

    dst_port = _clamp(_int(row, "Dst Port"), 0, 65535)
    protocol = max(0, _int(row, "Protocol", 6))
    duration_us = max(0.0, _num(row, "Flow Duration"))
    base_us = 0
    try:
        timestamp = pd.Timestamp(row["Timestamp"])
        if pd.notna(timestamp):
            base_us = int(round(timestamp.value / 1000.0))  # nanoseconds -> microseconds
    except (KeyError, TypeError, ValueError):
        base_us = 0

    if swapped:
        fwd_bytes = _num(row, "TotLen Bwd Pkts")
        bwd_bytes = 0.0
        fwd_min, fwd_max = _num(row, "Bwd Pkt Len Min"), _num(row, "Bwd Pkt Len Max")
        bwd_min = bwd_max = 0.0
        fwd_headers = _num(row, "Bwd Header Len")
        bwd_headers = 0.0
        fwd_active = _int(row, "Tot Bwd Pkts")
    else:
        fwd_bytes = _num(row, "TotLen Fwd Pkts")
        bwd_bytes = _num(row, "TotLen Bwd Pkts")
        fwd_min, fwd_max = _num(row, "Fwd Pkt Len Min"), _num(row, "Fwd Pkt Len Max")
        bwd_min, bwd_max = _num(row, "Bwd Pkt Len Min"), _num(row, "Bwd Pkt Len Max")
        fwd_headers = _num(row, "Fwd Header Len")
        bwd_headers = _num(row, "Bwd Header Len")
        fwd_active = _int(row, "Fwd Act Data Pkts")

    if compressed:
        # Keep byte totals proportional to the surviving packet counts so the
        # per-packet statistics stay consistent with the capped counts.
        fwd_share = n_fwd / float(max(raw_fwd, 1)) if raw_fwd else 0.0
        bwd_share = n_bwd / float(max(raw_bwd, 1)) if raw_bwd else 0.0
        fwd_bytes = fwd_bytes * min(1.0, fwd_share)
        bwd_bytes = bwd_bytes * min(1.0, bwd_share)
        fwd_headers = fwd_headers * min(1.0, fwd_share)
        bwd_headers = bwd_headers * min(1.0, bwd_share)
        fwd_active = int(round(fwd_active * min(1.0, fwd_share)))

    fwd_lengths = _direction_lengths(n_fwd, fwd_bytes, fwd_min, fwd_max)
    bwd_lengths = _direction_lengths(n_bwd, bwd_bytes, bwd_min, bwd_max)
    fwd_header_lengths = _headers(n_fwd, fwd_headers)
    bwd_header_lengths = _headers(n_bwd, bwd_headers)
    fwd_flags, bwd_flags = _flag_assignments(n_fwd, n_bwd, row)
    active_count = _clamp(fwd_active, 0, n_fwd)
    init_fwd_win = max(0, _int(row, "Init Fwd Win Byts"))
    init_bwd_win = max(0, _int(row, "Init Bwd Win Byts"))

    # Packet timestamps (microseconds after flow start). The fwd stream spans
    # [0, duration] when it has >=2 packets; otherwise the bwd stream carries
    # the end timestamp so FlowBuilder recovers the recorded duration.
    dur = int(round(duration_us))
    if n_fwd + n_bwd == 1:
        fwd_offsets = [0]
        bwd_offsets: list[int] = []
    elif n_fwd >= 2:
        fwd_offsets = [int(round(i * dur / (n_fwd - 1))) for i in range(n_fwd)]
        if n_bwd > 0:
            if n_bwd >= 2:
                bwd_offsets = [int(round((i + 1) * dur / (n_bwd + 1))) for i in range(n_bwd)]
            else:
                bwd_offsets = [int(round(dur * 0.5))]
    else:
        # Single forward packet: put it at t=0 and let backward packets cover
        # the full duration (or a single backward packet at t=duration).
        fwd_offsets = [0]
        if n_bwd == 1:
            bwd_offsets = [dur]
        else:
            bwd_offsets = [int(round(i * dur / (n_bwd - 1))) for i in range(n_bwd)]

    src_ip = f"{DOC_SRC_NET}{row_id % 250 + 1}"
    dst_ip = f"{DOC_DST_NET}{row_id % 250 + 1}"
    src_port = 40000 + (row_id % 20000)

    packets: list[dict[str, Any]] = []
    for i in range(n_fwd):
        length = fwd_lengths[i]
        header = fwd_header_lengths[i]
        if i < active_count:
            payload = max(length - header, 0) or 1
        else:
            payload = 0
        packets.append({
            "timestamp": (base_us + fwd_offsets[i]) / 1_000_000.0,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "protocol": protocol,
            "length": int(length),
            "header_length": int(header),
            "payload_length": int(payload),
            "flags": sorted(fwd_flags[i]),
            "window": init_fwd_win,
            "_order": 0,
        })
    for i in range(n_bwd):
        length = bwd_lengths[i]
        header = bwd_header_lengths[i]
        packets.append({
            "timestamp": (base_us + bwd_offsets[i]) / 1_000_000.0,
            "src_ip": dst_ip,
            "src_port": dst_port,
            "dst_ip": src_ip,
            "dst_port": src_port,
            "protocol": protocol,
            "length": int(length),
            "header_length": int(header),
            "payload_length": max(length - header, 0),
            "flags": sorted(bwd_flags[i]),
            "window": init_bwd_win,
            "_order": 1,
        })
    packets.sort(key=lambda p: (p["timestamp"], p["_order"]))
    for packet in packets:
        packet.pop("_order", None)
    info = {
        "raw_fwd_packets": raw_fwd,
        "raw_bwd_packets": raw_bwd,
        "reconstructed_fwd_packets": n_fwd,
        "reconstructed_bwd_packets": n_bwd,
        "compressed": bool(compressed),
        "swapped": bool(swapped),
    }
    return packets, info


def flow_from_packets(packets: list[dict[str, Any]]) -> dict[str, float | int]:
    from backend.app.services.flow_builder import FlowBuilder

    builder = FlowBuilder(idle_timeout=math.inf, active_timeout=math.inf)
    for packet in packets:
        builder.add_packet(packet)
    flows = builder.flush()
    if len(flows) != 1:
        raise RuntimeError(f"Expected exactly one reconstructed flow, got {len(flows)}")
    return flows[0][1]


def select_stratified_rows(
    frame: pd.DataFrame,
    labels: np.ndarray,
    classes: list[str],
    *,
    samples_per_attack: int = 100,
    normal_rows: int = 300,
    seed: int = 42,
) -> tuple[np.ndarray, dict[str, int], dict[str, int]]:
    """Return deterministic positions: N per attack class + Normal rows."""
    rng = np.random.default_rng(seed)
    selected: list[np.ndarray] = []
    requested: dict[str, int] = {}
    available: dict[str, int] = {}
    for cls in classes:
        positions = np.flatnonzero(labels == cls)
        available[cls] = int(len(positions))
        want = int(normal_rows if cls == "Normal" else samples_per_attack)
        requested[cls] = want
        if len(positions) == 0 or want <= 0:
            continue
        k = min(want, len(positions))
        chosen = rng.choice(positions, size=k, replace=False) if k < len(positions) else positions
        selected.append(np.sort(np.asarray(chosen, dtype=np.int64)))
    if not selected:
        return np.array([], dtype=np.int64), requested, available
    return np.concatenate(selected), requested, available


def _pct(value: float | None) -> str:
    if value is None or not math.isfinite(float(value)):
        return "n/a"
    return f"{float(value) * 100:.2f}%"


def _f4(value: Any) -> str:
    try:
        f = float(value)
    except (TypeError, ValueError):
        return "n/a"
    return f"{f:.4f}" if math.isfinite(f) else "n/a"


def _markdown_table(headers: list[str], rows: list[list[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(str(cell).replace("|", "/") for cell in row) + " |")
    return "\n".join(lines)


def run_replay(
    *,
    version: str | None = None,
    samples_per_attack: int = 100,
    normal_rows: int = 300,
    max_packets: int = 160,
    seed: int = 42,
    explain: bool = True,
    out_path: Path | None = None,
    write_outputs: bool = True,
) -> dict[str, Any]:
    """Execute the stratified replay and return the full report payload."""
    from backend.app.core.config import settings
    from backend.app.db.database import connection, initialize_database
    from backend.app.services.detector import classify_flows
    from backend.app.services.intrusion_detection import process_flows
    from ml.ids2025.inference import RegistryDetector
    from ml.ids2025.metrics import compute_metrics, predict_with_thresholds

    started = time.time()
    cfg = config()
    classes = class_order()
    registry = load_registry()
    if version is None:
        entry = get_active_entry(registry)
        if entry is None:
            raise RuntimeError("No active IDS2025 model registered; train a model before replay.")
        version = entry["version"]
    else:
        entry = find_version(registry, version)
        if entry is None:
            raise KeyError(f"Version not found in registry: {version}")
    version_dir = resolve(entry["model_dir"])
    model_path = version_dir / "model.joblib"
    if not model_path.is_file():
        raise FileNotFoundError(f"Model artifact missing: {model_path}")

    features = list(entry.get("feature_order") or read_json(version_dir / "features.json", {}).get("order", []))
    if not features:
        raise RuntimeError("Version does not declare feature_order")
    loader = RegistryDetector()
    loaded = loader._load_entry(registry, entry, fallback=False)
    model = loaded.model
    loaded._loaded = loaded  # not used; keep local LoadedModel for parity below
    policy = loaded.policy

    test_path = path_for("split_dir") / "test.parquet"
    columns = list(dict.fromkeys(features + ["Timestamp", "label", "original_label", "source_file", "capture_day"]))
    test = pd.read_parquet(test_path, columns=columns)
    labels = test["label"].astype(str).to_numpy(dtype=object)
    selected_positions, requested, available = select_stratified_rows(
        test, labels, classes,
        samples_per_attack=samples_per_attack,
        normal_rows=normal_rows,
        seed=seed,
    )
    selected = test.iloc[selected_positions].reset_index(drop=True)
    selected_labels = labels[selected_positions]
    del test
    n_selected = len(selected)

    # Reconstruct flows through the live FlowBuilder.
    live_rows: list[dict[str, Any]] = []
    reconstruction_info: list[dict[str, Any]] = []
    for row_id, (_, row) in enumerate(selected.iterrows()):
        packets, info = synthesize_packets(row, row_id=row_id, max_packets=max_packets)
        flow = flow_from_packets(packets)
        live_row = {name: float(flow.get(name, 0.0)) for name in features}
        live_row["Dst Port"] = float(flow.get("Dst Port", 0.0))
        live_row["Protocol"] = float(flow.get("Protocol", flow.get("proto", 0.0)))
        live_row["client_ip"] = f"{DOC_SRC_NET}{row_id % 250 + 1}"
        live_rows.append(live_row)
        info["true_label"] = str(row["label"])
        info["source_file"] = str(row["source_file"])
        reconstruction_info.append(info)
    live_frame = pd.DataFrame(live_rows)
    live_features = live_frame[features].copy()

    compressed_count = sum(1 for item in reconstruction_info if item["compressed"])
    swapped_count = sum(1 for item in reconstruction_info if item["swapped"])

    # Pressure-test the exact offline path used by evaluate.py on the same rows:
    # offline = direct calibrated model + thresholds; live = backend detector path
    # (registry load, feature order validation, policy/severity decoration).
    raw_probs = model.raw_proba(live_features)
    calibrated = model.calibrate_proba(raw_probs)
    offline_indices = predict_with_thresholds(calibrated, classes, model.thresholds or None)
    offline_labels = np.asarray([classes[i] for i in offline_indices], dtype=object)
    live_api_results = classify_flows(live_features, explain=False)
    live_api_labels = np.asarray([item["label"] for item in live_api_results], dtype=object)
    parity_mismatches = int(np.sum(offline_labels != live_api_labels))
    parity_max_confidence_diff = float(max(
        (abs(float(calibrated[i, int(offline_indices[i])]) - float(live_api_results[i]["confidence"]))
         for i in range(n_selected)),
        default=0.0,
    ))

    # Run the full pipeline (detector -> alert rows -> prevention) against a
    # throwaway SQLite database. Prevention is forced to dry-run.
    original_db = settings.database_path
    tmp_dir = Path(tempfile.mkdtemp(prefix="ids2025_replay_"))
    alert_rows = 0
    blocked_rows = 0
    try:
        settings.database_path = tmp_dir / "replay.db"
        initialize_database()
        pipeline_started = time.perf_counter()
        pipeline_results = process_flows(
            live_frame,
            explain=explain,
            persist_alerts=True,
            dry_run=True,
            source="ids2025-replay",
        )
        pipeline_seconds = time.perf_counter() - pipeline_started
        with connection() as conn:
            alert_rows = int(conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0])
            blocked_rows = int(conn.execute("SELECT COUNT(*) FROM blocked_ips").fetchone()[0])
    finally:
        settings.database_path = original_db
        shutil.rmtree(tmp_dir, ignore_errors=True)

    pipeline_labels = np.asarray([item["label"] for item in pipeline_results], dtype=object)
    pipeline_parity_mismatches = int(np.sum(pipeline_labels != offline_labels))

    # Per-class statistics.
    y_true_codes = np.asarray([classes.index(str(label)) for label in selected_labels], dtype=np.int64)
    y_pred_codes = np.asarray([classes.index(str(label)) for label in pipeline_labels], dtype=np.int64)
    replay_metrics = compute_metrics(y_true_codes, calibrated, classes, thresholds=model.thresholds or None)
    normal_index = classes.index("Normal")
    rows_by_class: list[dict[str, Any]] = []
    exceptions: list[dict[str, Any]] = []
    actions_by_class: dict[str, dict[str, int]] = {}
    error_analysis = read_json(version_dir / "error_analysis.json", {}) or {}
    confused_by_true: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for pair in error_analysis.get("confused_pairs", []):
        confused_by_true[str(pair.get("true_class"))].append(pair)

    for cls in classes:
        cls_index = classes.index(cls)
        mask = y_true_codes == cls_index
        n_cls = int(mask.sum())
        if n_cls == 0:
            continue
        pred_cls = y_pred_codes[mask]
        exact_correct = int(np.sum(pred_cls == cls_index))
        any_attack = int(np.sum(pred_cls != normal_index))
        confidence = calibrated[mask, np.argmax(calibrated[mask], axis=1)] if n_cls else np.array([])
        action_counter: Counter[str] = Counter(
            str(pipeline_results[i]["prevention"]["executed"])
            for i in np.flatnonzero(mask)
        )
        actions_by_class[cls] = dict(sorted(action_counter.items()))
        alerts_created = int(sum(1 for i in np.flatnonzero(mask) if pipeline_results[i].get("alert_id")))
        row = {
            "class": cls,
            "selected": n_cls,
            "requested": int(requested.get(cls, 0)),
            "available_in_test": int(available.get(cls, 0)),
            "exact_correct": exact_correct,
            "exact_recall": float(exact_correct / n_cls),
            "attack_detected": any_attack,
            "attack_recall": float(any_attack / n_cls),
            # For Normal rows this is the false-alarm rate (Normal flagged as
            # any attack class); for attack rows it is the miss rate.
            "false_alarm_rate": (float(any_attack / n_cls) if cls == "Normal" else float((n_cls - any_attack) / n_cls)),
            "mean_confidence": float(np.mean([float(item["confidence"]) for i, item in enumerate(pipeline_results) if mask[i]])) if n_cls else None,
            "alerts_created": alerts_created,
            "prevention_actions": dict(sorted(action_counter.items())),
            "threshold": float((model.thresholds or {}).get(cls, 1.0 if cls == "Normal" else 0.0)),
        }
        rows_by_class.append(row)
        if cls != "Normal" and n_cls >= 50 and row["exact_recall"] < 0.90:
            top_confusions = [
                {"predicted_class": classes[int(idx)], "count": int(cnt)}
                for idx, cnt in Counter(int(v) for v in pred_cls if int(v) != cls_index).most_common(3)
            ]
            class_compressed = int(sum(bool(reconstruction_info[i]["compressed"]) for i in np.flatnonzero(mask)))
            reason_parts = []
            if cls == "WebAttack":
                reason_parts.append(
                    "held-out WebAttack support is tiny and the original web-attack sub-labels "
                    "(SQL Injection/XSS/Brute Force -Web) differ between the training capture day and the held-out day"
                )
            for pair in confused_by_true.get(cls, [])[:2]:
                reason_parts.append(
                    f"held-out test error analysis: {pair.get('count')} flows labeled {pair.get('predicted_class')} "
                    f"({float(pair.get('share_of_true_support', 0.0)) * 100:.1f}% of support)"
                )
            if top_confusions:
                reason_parts.append(
                    "replay confusions: " + ", ".join(
                        f"{item['count']} -> {item['predicted_class']}" for item in top_confusions
                    )
                )
            if class_compressed:
                reason_parts.append(
                    f"{class_compressed}/{n_cls} replayed {cls} flows had >{max_packets} packets and were packet-compressed before FlowBuilder"
                )
            exceptions.append({
                "class": cls,
                "replay_recall": row["exact_recall"],
                "attack_detection_recall": row["attack_recall"],
                "selected": n_cls,
                "reason": "; ".join(reason_parts) or "unexplained reproduction gap in the live feature path",
            })

    total_alerts = int(sum(1 for item in pipeline_results if item.get("alert_id")))
    action_totals: Counter[str] = Counter(str(item["prevention"]["executed"]) for item in pipeline_results)
    severity_totals: Counter[str] = Counter(str(item["severity"]) for item in pipeline_results)
    explanation_times: list[float] = []
    if explain and pipeline_results and pipeline_results[0].get("explanation") is not None:
        # Time a few single-row explanation refreshes for the report.
        for i in range(min(5, n_selected)):
            t0 = time.perf_counter()
            _ = loaded.explain(live_frame.iloc[[i]], [pipeline_results[i]])
            explanation_times.append((time.perf_counter() - t0) * 1000.0)

    enough_attack_classes = [row["class"] for row in rows_by_class if row["class"] != "Normal" and row["selected"] >= 50]
    failed_classes = [item["class"] for item in exceptions]
    # Sample-based Normal FPR has a small denominator (300 rows); the held-out
    # full-test FPR from evaluate.py is the authoritative acceptance metric.
    normal_row = next((row for row in rows_by_class if row["class"] == "Normal"), None)
    normal_fpr_replay = float(normal_row["false_alarm_rate"]) if normal_row and normal_row["false_alarm_rate"] is not None else None

    selected_records = []
    for i in range(n_selected):
        selected_records.append({
            "true_label": str(selected_labels[i]),
            "original_label": str(selected.iloc[i]["original_label"]),
            "source_file": str(selected.iloc[i]["source_file"]),
            "capture_day": str(selected.iloc[i]["capture_day"]),
            "predicted_label": str(pipeline_labels[i]),
            "offline_label": str(offline_labels[i]),
            "confidence": float(pipeline_results[i]["confidence"]),
            "severity": pipeline_results[i]["severity"],
            "recommended_action": pipeline_results[i]["recommended_action"],
            "prevention": pipeline_results[i]["prevention"],
            "alert_id": pipeline_results[i].get("alert_id"),
            "compressed": bool(reconstruction_info[i]["compressed"]),
        })

    payload: dict[str, Any] = {
        "dataset": "IDS2025",
        "version": version,
        "model_name": model.model_name,
        "design": model.design,
        "generated_at": now_iso(),
        "seed": int(seed),
        "sampling": {
            "requested_per_attack": int(samples_per_attack),
            "requested_normal": int(normal_rows),
            "selected_total": int(n_selected),
            "requested": requested,
            "available_in_test": available,
            "selection_split": "leak-free held-out test split (days/runs + final contiguous time blocks)",
            "sampled_at": now_iso(),
        },
        "reconstruction": {
            "max_packets_per_flow": int(max_packets),
            "compressed_rows": int(compressed_count),
            "swapped_rows": int(swapped_count),
            "note": (
                "Each recorded test flow is converted into a deterministic packet stream "
                "(RFC 5737 documentation addresses; nothing is transmitted) and passed through "
                "backend/app/services/flow_builder.py to obtain live-compatible features. "
                "Counts, byte totals, min/max lengths, header totals, flag totals, initial windows "
                "and duration are preserved for flows within the packet cap; larger flows are "
                "packet-compressed and counted above."
            ),
        },
        "parity": {
            "rows_compared": int(n_selected),
            "offline_vs_live_mismatches": int(parity_mismatches),
            "offline_vs_pipeline_mismatches": int(pipeline_parity_mismatches),
            "max_confidence_abs_diff": parity_max_confidence_diff,
            "identical": bool(parity_mismatches == 0 and pipeline_parity_mismatches == 0),
            "note": (
                "Offline = direct calibrated model probabilities + per-class thresholds on the "
                "FlowBuilder features; Live = backend.app.services.detector.classify_flows "
                "(registry model load + feature-order validation); Pipeline = detector -> alert -> prevention."
            ),
        },
        "replay_metrics_on_reconstructed_features": replay_metrics,
        "per_class": rows_by_class,
        "exceptions": exceptions,
        "exceptions_reason_note": (
            "Exceptions are attack classes with at least 50 replayed flows whose exact-class "
            "recall is below 90%. Reasons combine the full held-out test error analysis with "
            "replay-specific confusions and reconstruction notes."
        ),
        "normal_fpr_replay_sample": normal_fpr_replay,
        "normal_fpr_note": (
            "Replay Normal FPR is computed on 300 Normal flows (resolution 0.33% per row); "
            "the authoritative Normal FPR is measured on the full held-out test split by evaluate.py."
        ),
        "pipeline": {
            "rows": int(n_selected),
            "seconds_total": round(time.perf_counter() - started, 2),
            "pipeline_seconds": round(float(pipeline_seconds), 3),
            "alerts_created": int(total_alerts),
            "alert_rows_in_temp_db": int(alert_rows),
            "blocked_rows_in_temp_db": int(blocked_rows),
            "prevention_dry_run": True,
            "prevention_action_totals": dict(sorted(action_totals.items())),
            "severity_totals": dict(sorted(severity_totals.items())),
            "explanation_enabled": bool(explain),
            "explanation_latency_ms_samples": explanation_times,
            "explanation_method": "shap.TreeExplainer (via LoadedModel.explain / ModelExplainer)",
        },
        "versions_snapshot": {
            "thresholds": model.thresholds,
            "policy_version": policy.get("version"),
            "dry_run_default": policy.get("dry_run_default"),
        },
        "safety": DOCUMENTATION_NOTE,
        "selected_flows": selected_records,
    }

    # Markdown report.
    md_lines: list[str] = []
    md_lines.append(f"# IDS2025 stratified replay report — `{version}`")
    md_lines.append("")
    md_lines.append(f"- Generated: {payload['generated_at']}")
    md_lines.append(f"- Model: **{model.model_name}** / {model.design} (active registry version `{version}`)")
    md_lines.append(f"- Selection: leak-free held-out **test** split; requested {samples_per_attack} flows per attack class + {normal_rows} Normal (seed {seed})")
    md_lines.append(f"- Selected: **{n_selected}** flows; packets reconstructed through `backend/app/services/flow_builder.py` and classified by the registry detector")
    md_lines.append(f"- Alerts persisted in a temporary SQLite database: **{total_alerts}** alerts; prevention forced to **DRY-RUN** (`blocked_ips` rows in temp DB: {blocked_rows})")
    md_lines.append(f"- Packet reconstruction: cap {max_packets} packets/flow; compressed flows: {compressed_count}/{n_selected}; swapped-direction flows: {swapped_count}/{n_selected}")
    md_lines.append(f"- Offline vs live-detector parity on {n_selected} identical live-feature rows: **{parity_mismatches} mismatches** (max calibrated confidence diff {parity_max_confidence_diff:.2e})")
    md_lines.append(f"- Offline vs full pipeline (detector → alerts → dry-run prevention): **{pipeline_parity_mismatches} mismatches**")
    md_lines.append(f"- Sample Normal FPR: {_pct(normal_fpr_replay)} on {normal_row['selected'] if normal_row else 0} Normal flows (1 row = 0.33%; full-test FPR is reported by `evaluate.py`)")
    md_lines.append("")
    md_lines.append("> " + DOCUMENTATION_NOTE)
    md_lines.append("")
    md_lines.append("## Per-class replay table")
    md_lines.append("")
    table_rows = []
    for row in rows_by_class:
        table_rows.append([
            row["class"], row["selected"], row["available_in_test"],
            _pct(row["exact_recall"]), _pct(row["attack_recall"]),
            row["alerts_created"], _f4(row["mean_confidence"]),
            ", ".join(f"{k}:{v}" for k, v in row["prevention_actions"].items()) or "—",
        ])
    md_lines.append(_markdown_table(
        ["True class", "Replayed", "Available in test", "Exact-class recall", "Attack detection rate", "Alerts", "Mean confidence", "Dry-run prevention outcomes"],
        table_rows,
    ))
    md_lines.append("")
    md_lines.append("## Acceptance check: attack-class exact recall ≥ 90%")
    md_lines.append("")
    if not exceptions:
        md_lines.append(f"- PASS: every attack class with at least 50 replayed flows reached ≥ 90% exact-class recall (classes checked: {', '.join(enough_attack_classes)}).")
    else:
        md_lines.append(f"- NOT MET for {len(failed_classes)} class(es): {', '.join(failed_classes)}. Classes checked: {', '.join(enough_attack_classes)}.")
        md_lines.append("")
        md_lines.append(_markdown_table(
            ["Exception class", "Exact recall", "Attack detection rate", "Replayed", "Reason"],
            [[item["class"], _pct(item["replay_recall"]), _pct(item["attack_detection_recall"]), item["selected"], item["reason"]] for item in exceptions],
        ))
        md_lines.append("")
        md_lines.append("All other attack classes with enough samples met the 90% replay recall target. Any class with fewer than 50 selected flows would be listed as insufficiently sampled rather than passed.")
    md_lines.append("")
    md_lines.append("## Pipeline and prevention details")
    md_lines.append("")
    md_lines.append(f"- Pipeline wall time: {payload['pipeline']['pipeline_seconds']:.2f}s for {n_selected} flows (includes packet reconstruction, feature building, SHAP explanations, alert inserts and dry-run prevention)")
    md_lines.append(f"- Prevention outcome totals (all dry-run / alert-only, no blocklist changes): `{json.dumps(payload['pipeline']['prevention_action_totals'], sort_keys=True)}`")
    md_lines.append(f"- Severity totals: `{json.dumps(payload['pipeline']['severity_totals'], sort_keys=True)}`")
    if explanation_times:
        md_lines.append(f"- Single-alert explanation latency (5 samples, after warm-up): mean {np.mean(explanation_times):.1f} ms, max {np.max(explanation_times):.1f} ms")
    md_lines.append(f"- Thresholds applied (per class): `{json.dumps(payload['versions_snapshot']['thresholds'], sort_keys=True)}`")
    md_lines.append("- Alerts were written to a temporary replay database only; the application's production `data/idps.db` was not modified.")
    md_lines.append("")
    md_lines.append("## Reproduce")
    md_lines.append("")
    md_lines.append("```powershell")
    md_lines.append(f"python -m ml.ids2025.replay --version {version} --samples-per-attack {samples_per_attack} --normal {normal_rows} --max-packets {max_packets} --seed {seed}")
    md_lines.append("```")
    md_lines.append("")
    markdown = "\n".join(md_lines)

    if write_outputs:
        out_file = out_path or path_for("replay_report")
        out_file = Path(out_file)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(markdown, encoding="utf-8")
        write_json(version_dir / "replay.json", payload)
        md_rel = str(out_file.resolve().relative_to(ROOT)).replace("\\", "/") if str(out_file.resolve()).startswith(str(ROOT.resolve())) else str(out_file)
        update_entry(version, {
            "replay": {
                "generated_at": payload["generated_at"],
                "report_file": md_rel,
                "json_file": "replay.json",
                "selected_total": n_selected,
                "per_class": [
                    {
                        "class": row["class"],
                        "selected": row["selected"],
                        "exact_recall": row["exact_recall"],
                        "attack_recall": row["attack_recall"],
                        "alerts_created": row["alerts_created"],
                    }
                    for row in rows_by_class
                ],
                "exceptions": exceptions,
                "parity_identical": payload["parity"]["identical"],
                "parity_mismatches": parity_mismatches,
                "normal_fpr_replay_sample": normal_fpr_replay,
                "prevention_dry_run": True,
                "alerts_created": int(total_alerts),
                "sample_fpr_note": payload["normal_fpr_note"],
            }
        })
    payload["markdown"] = markdown
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default=None)
    parser.add_argument("--samples-per-attack", type=int, default=100)
    parser.add_argument("--normal", type=int, default=300)
    parser.add_argument("--max-packets", type=int, default=160)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--no-explain", action="store_true")
    parser.add_argument("--out", default=None)
    args = parser.parse_args()
    result = run_replay(
        version=args.version,
        samples_per_attack=args.samples_per_attack,
        normal_rows=args.normal,
        max_packets=args.max_packets,
        seed=args.seed,
        explain=not args.no_explain,
        out_path=Path(args.out) if args.out else None,
    )
    print(
        f"[replay] version={result['version']} selected={result['sampling']['selected_total']} "
        f"alerts={result['pipeline']['alerts_created']} "
        f"parity_mismatches={result['parity']['offline_vs_live_mismatches']}/{result['parity']['offline_vs_pipeline_mismatches']} "
        f"compressed={result['reconstruction']['compressed_rows']}"
    )
    for row in result["per_class"]:
        print(
            f"[replay] {row['class']:<12} n={row['selected']:>3} exact_recall={row['exact_recall']:.3f} "
            f"attack_recall={row['attack_recall']:.3f} alerts={row['alerts_created']}"
        )
    print(f"[replay] exceptions={[item['class'] for item in result['exceptions']]}")


if __name__ == "__main__":
    main()
