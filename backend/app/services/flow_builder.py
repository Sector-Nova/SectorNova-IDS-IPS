"""Authorized packet-to-flow feature builder.

The feature contract is shared with the offline IDS2025 model:
``ml/models/ids2025/features.json`` (and ``live_features`` in
``ml/ids2025/config.yaml``).  Every feature in this module is computed from
packet events using the same units as the CICFlowMeter-style IDS2025 CSVs:

* timestamps arrive in seconds, durations/IAT features are emitted in
  microseconds;
* rates are bytes or packets per second;
* packet/byte counts are for the forward (first-seen) and backward directions.

The builder does not capture packets itself and never sends traffic.  It is
the infrastructure that live capture / replay code feeds.
"""
from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

# Keep this list in the exact order of ml/ids2025/config.yaml live_features.
FEATURE_ORDER: list[str] = [
    "Dst Port",
    "Protocol",
    "Flow Duration",
    "Tot Fwd Pkts",
    "Tot Bwd Pkts",
    "TotLen Fwd Pkts",
    "TotLen Bwd Pkts",
    "Fwd Pkt Len Max",
    "Fwd Pkt Len Min",
    "Fwd Pkt Len Mean",
    "Fwd Pkt Len Std",
    "Bwd Pkt Len Max",
    "Bwd Pkt Len Min",
    "Bwd Pkt Len Mean",
    "Bwd Pkt Len Std",
    "Flow Byts/s",
    "Flow Pkts/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Tot",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Tot",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Len",
    "Bwd Header Len",
    "Fwd Pkts/s",
    "Bwd Pkts/s",
    "Pkt Len Min",
    "Pkt Len Max",
    "Pkt Len Mean",
    "Pkt Len Std",
    "Pkt Len Var",
    "FIN Flag Cnt",
    "SYN Flag Cnt",
    "RST Flag Cnt",
    "PSH Flag Cnt",
    "ACK Flag Cnt",
    "URG Flag Cnt",
    "Pkt Size Avg",
    "Fwd Seg Size Avg",
    "Bwd Seg Size Avg",
    "Init Fwd Win Byts",
    "Init Bwd Win Byts",
    "Fwd Act Data Pkts",
]

TCP_FLAG_BITS = {
    "FIN": 0x01,
    "SYN": 0x02,
    "RST": 0x04,
    "PSH": 0x08,
    "ACK": 0x10,
    "URG": 0x20,
    "ECE": 0x40,
    "CWR": 0x80,
}


@dataclass(frozen=True)
class Packet:
    """Normalized packet observation consumed by :class:`FlowBuilder`."""

    timestamp: float  # epoch seconds
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: int
    length: int = 0  # packet/segment bytes (IP payload or wire length as provided)
    header_length: int | None = None
    payload_length: int | None = None
    flags: str | int | Iterable[str] | None = None
    window: int | None = None


def parse_flags(flags: Any) -> set[str]:
    if flags is None:
        return set()
    if isinstance(flags, str):
        parts = [part.strip().upper() for part in flags.replace("|", ",").replace(" ", ",").split(",")]
        return {part for part in parts if part}
    if isinstance(flags, Mapping):
        return {str(key).upper() for key, value in flags.items() if value}
    if isinstance(flags, (set, frozenset, list, tuple)):
        return {str(item).strip().upper() for item in flags if str(item).strip()}
    if isinstance(flags, (int, float)):
        bits = int(flags)
        return {name for name, bit in TCP_FLAG_BITS.items() if bits & bit}
    return {str(flags).strip().upper()}


def _as_int(value: Any, default: int = 0) -> int:
    try:
        if value is None or value == "":
            return default
        return int(value)
    except (TypeError, ValueError):
        try:
            return int(float(value))
        except (TypeError, ValueError):
            return default


def _as_float(value: Any, default: float = 0.0) -> float:
    try:
        if value is None or value == "":
            return default
        result = float(value)
        return result if math.isfinite(result) else default
    except (TypeError, ValueError):
        return default


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(key, default)
    return getattr(obj, key, default)


def normalize_packet(packet: Any) -> Packet:
    """Accept a Packet, mapping, simple object, or scapy-like packet object."""
    if isinstance(packet, Packet):
        return packet
    # Simple mapping/object contract.
    if isinstance(packet, Mapping) or not hasattr(packet, "__contains__"):
        timestamp = _as_float(_get(packet, "timestamp", _get(packet, "ts", None)), default=None)  # type: ignore[arg-type]
        if timestamp is None:
            raise ValueError("Packet timestamp is required (seconds).")
        src_ip = str(_get(packet, "src_ip", _get(packet, "src", "")) or "")
        dst_ip = str(_get(packet, "dst_ip", _get(packet, "dst", "")) or "")
        src_port = _as_int(_get(packet, "src_port", _get(packet, "sport", 0)))
        dst_port = _as_int(_get(packet, "dst_port", _get(packet, "dport", 0)))
        protocol = _as_int(_get(packet, "protocol", _get(packet, "proto", 0)))
        length = _as_int(_get(packet, "length", _get(packet, "len", 0)))
        header_length = _get(packet, "header_length", _get(packet, "hdr_len", None))
        payload_length = _get(packet, "payload_length", _get(packet, "payload_len", None))
        window = _get(packet, "window", _get(packet, "win", None))
        flags = _get(packet, "flags", None)
        return _complete_packet(
            timestamp=float(timestamp), src_ip=src_ip, src_port=src_port,
            dst_ip=dst_ip, dst_port=dst_port, protocol=protocol,
            length=length, header_length=header_length,
            payload_length=payload_length, flags=flags, window=window,
        )

    # Scapy-like packet object: try layers by name without importing scapy.
    return _normalize_scapy_like(packet)


def _normalize_scapy_like(packet: Any) -> Packet:
    layers = list(packet.layers()) if hasattr(packet, "layers") else []

    def has(name: str) -> bool:
        try:
            return name in packet or name in layers
        except Exception:
            return False

    timestamp = _get(packet, "time", _get(packet, "timestamp", None))
    if timestamp is None:
        raise ValueError("Packet timestamp is required (seconds).")
    ip_layer = packet["IP"] if has("IP") else packet["IPv6"] if has("IPv6") else None
    if ip_layer is None:
        raise ValueError("Only IP/IPv6 packets can be converted to flows.")
    src_ip = str(_get(ip_layer, "src", ""))
    dst_ip = str(_get(ip_layer, "dst", ""))
    proto = _as_int(_get(ip_layer, "proto", 0))
    length = _as_int(_get(packet, "len", _get(ip_layer, "len", 0)))
    header_length = None
    payload_length = None
    window = None
    flags = None
    src_port = dst_port = 0
    if has("TCP"):
        tcp = packet["TCP"]
        src_port = _as_int(_get(tcp, "sport", 0))
        dst_port = _as_int(_get(tcp, "dport", 0))
        proto = 6
        try:
            header_length = int(tcp.dataofs) * 4
        except Exception:
            header_length = None
        window = _get(tcp, "window", None)
        raw_flags = _get(tcp, "flags", 0)
        flag_names = _get(tcp, "flags", None)
        # Scapy flags might be a FlagValue (int-like) or string.
        flags = flag_names if isinstance(raw_flags, str) else int(raw_flags) if raw_flags is not None else None
    elif has("UDP"):
        udp = packet["UDP"]
        src_port = _as_int(_get(udp, "sport", 0))
        dst_port = _as_int(_get(udp, "dport", 0))
        proto = 17
        header_length = 8
    if has("Raw"):
        raw = packet["Raw"]
        payload_length = len(bytes(_get(raw, "load", b"")))
    if length <= 0 and payload_length is not None and header_length is not None:
        length = payload_length + header_length
    return _complete_packet(
        timestamp=float(timestamp), src_ip=src_ip, src_port=src_port,
        dst_ip=dst_ip, dst_port=dst_port, protocol=proto, length=length,
        header_length=header_length, payload_length=payload_length,
        flags=flags, window=window,
    )


def _complete_packet(
    *, timestamp: float, src_ip: str, src_port: int, dst_ip: str, dst_port: int,
    protocol: int, length: int, header_length: Any, payload_length: Any,
    flags: Any, window: Any,
) -> Packet:
    default_header = 20 if protocol == 6 else 8 if protocol == 17 else 0
    header = _as_int(header_length, default_header) if header_length not in (None, "") else default_header
    if length <= 0:
        payload = _as_int(payload_length, 0)
        length = payload + header
    if payload_length in (None, ""):
        payload = max(length - header, 0) if header else length
    else:
        payload = max(_as_int(payload_length, 0), 0)
    if header_length in (None, ""):
        header = max(length - payload, 0) if payload else default_header
    window_int = _as_int(window, 0) if window not in (None, "") else 0
    return Packet(
        timestamp=timestamp, src_ip=src_ip, src_port=src_port,
        dst_ip=dst_ip, dst_port=dst_port, protocol=protocol,
        length=max(length, 0), header_length=max(header, 0),
        payload_length=payload, flags=tuple(sorted(parse_flags(flags))),
        window=max(window_int, 0),
    )


@dataclass(frozen=True)
class FlowKey:
    endpoint_a: tuple[str, int]
    endpoint_b: tuple[str, int]
    protocol: int

    @staticmethod
    def from_packet(packet: Packet) -> "FlowKey":
        first = (packet.src_ip, packet.src_port)
        second = (packet.dst_ip, packet.dst_port)
        a, b = sorted((first, second))
        return FlowKey(endpoint_a=a, endpoint_b=b, protocol=packet.protocol)


@dataclass
class _DirectionState:
    timestamps_us: list[int] = field(default_factory=list)
    lengths: list[int] = field(default_factory=list)
    header_lengths: list[int] = field(default_factory=list)
    payload_lengths: list[int] = field(default_factory=list)
    flags: list[set[str]] = field(default_factory=list)
    windows: list[int] = field(default_factory=list)


def _mean_std(values: list[float]) -> tuple[float, float]:
    n = len(values)
    if n == 0:
        return 0.0, 0.0
    mean = sum(values) / n
    if n < 2:
        return mean, 0.0
    variance = sum((value - mean) ** 2 for value in values) / (n - 1)
    return mean, math.sqrt(max(variance, 0.0))


def _stats(values: list[float]) -> tuple[float, float]:
    return _mean_std(values)


def _iat_stats(timestamps_us: list[int]) -> dict[str, float]:
    if len(timestamps_us) < 2:
        return {"tot": 0.0, "mean": 0.0, "std": 0.0, "max": 0.0, "min": 0.0}
    ordered = sorted(timestamps_us)
    diffs = [float(b - a) for a, b in zip(ordered, ordered[1:])]
    mean, std = _mean_std(diffs)
    return {
        "tot": float(sum(diffs)),
        "mean": mean,
        "std": std,
        "max": float(max(diffs)),
        "min": float(min(diffs)),
    }


@dataclass
class FlowState:
    key: FlowKey
    initiator: tuple[str, int]
    destination: tuple[str, int]
    dst_port: int
    protocol: int
    first_timestamp_us: int
    last_timestamp_us: int
    forward: _DirectionState = field(default_factory=_DirectionState)
    backward: _DirectionState = field(default_factory=_DirectionState)

    def add(self, packet: Packet, timestamp_us: int) -> None:
        direction = self.forward if (packet.src_ip, packet.src_port) == self.initiator else self.backward
        direction.timestamps_us.append(timestamp_us)
        direction.lengths.append(int(packet.length))
        direction.header_lengths.append(int(packet.header_length or 0))
        direction.payload_lengths.append(int(packet.payload_length or 0))
        direction.flags.append(set(packet.flags if isinstance(packet.flags, (set, tuple, list)) else parse_flags(packet.flags)))
        direction.windows.append(int(packet.window or 0))
        self.last_timestamp_us = max(self.last_timestamp_us, timestamp_us)

    def to_features(self) -> dict[str, float | int]:
        fwd = self.forward
        bwd = self.backward
        all_timestamps = fwd.timestamps_us + bwd.timestamps_us
        all_lengths = fwd.lengths + bwd.lengths
        n_fwd, n_bwd = len(fwd.lengths), len(bwd.lengths)
        n_total = n_fwd + n_bwd
        bytes_fwd = float(sum(fwd.lengths))
        bytes_bwd = float(sum(bwd.lengths))
        total_bytes = bytes_fwd + bytes_bwd
        duration_us = float(max(self.last_timestamp_us - self.first_timestamp_us, 0))
        seconds = duration_us / 1_000_000.0 if duration_us > 0 else 0.0

        fwd_mean, fwd_std = _stats([float(v) for v in fwd.lengths])
        bwd_mean, bwd_std = _stats([float(v) for v in bwd.lengths])
        pkt_mean, pkt_std = _stats([float(v) for v in all_lengths])
        flow_iat = _iat_stats(all_timestamps)
        fwd_iat = _iat_stats(fwd.timestamps_us)
        bwd_iat = _iat_stats(bwd.timestamps_us)

        def count_with(flag: str) -> int:
            return sum(1 for f in fwd.flags if flag in f) + sum(1 for f in bwd.flags if flag in f)

        fwd_psh = sum(1 for f in fwd.flags if "PSH" in f)
        bwd_psh = sum(1 for f in bwd.flags if "PSH" in f)
        fwd_urg = sum(1 for f in fwd.flags if "URG" in f)
        bwd_urg = sum(1 for f in bwd.flags if "URG" in f)
        fwd_active = sum(1 for payload in fwd.payload_lengths if payload > 0)
        init_fwd_win = fwd.windows[0] if fwd.windows else 0
        init_bwd_win = bwd.windows[0] if bwd.windows else 0

        features: dict[str, float | int] = {
            "Dst Port": int(self.dst_port),
            "Protocol": int(self.protocol),
            "Flow Duration": duration_us,
            "Tot Fwd Pkts": n_fwd,
            "Tot Bwd Pkts": n_bwd,
            "TotLen Fwd Pkts": bytes_fwd,
            "TotLen Bwd Pkts": bytes_bwd,
            "Fwd Pkt Len Max": float(max(fwd.lengths)) if fwd.lengths else 0.0,
            "Fwd Pkt Len Min": float(min(fwd.lengths)) if fwd.lengths else 0.0,
            "Fwd Pkt Len Mean": fwd_mean,
            "Fwd Pkt Len Std": fwd_std,
            "Bwd Pkt Len Max": float(max(bwd.lengths)) if bwd.lengths else 0.0,
            "Bwd Pkt Len Min": float(min(bwd.lengths)) if bwd.lengths else 0.0,
            "Bwd Pkt Len Mean": bwd_mean,
            "Bwd Pkt Len Std": bwd_std,
            "Flow Byts/s": total_bytes / seconds if seconds > 0 else 0.0,
            "Flow Pkts/s": n_total / seconds if seconds > 0 else 0.0,
            "Flow IAT Mean": flow_iat["mean"],
            "Flow IAT Std": flow_iat["std"],
            "Flow IAT Max": flow_iat["max"],
            "Flow IAT Min": flow_iat["min"],
            "Fwd IAT Tot": fwd_iat["tot"],
            "Fwd IAT Mean": fwd_iat["mean"],
            "Fwd IAT Std": fwd_iat["std"],
            "Fwd IAT Max": fwd_iat["max"],
            "Fwd IAT Min": fwd_iat["min"],
            "Bwd IAT Tot": bwd_iat["tot"],
            "Bwd IAT Mean": bwd_iat["mean"],
            "Bwd IAT Std": bwd_iat["std"],
            "Bwd IAT Max": bwd_iat["max"],
            "Bwd IAT Min": bwd_iat["min"],
            "Fwd PSH Flags": fwd_psh,
            "Bwd PSH Flags": bwd_psh,
            "Fwd URG Flags": fwd_urg,
            "Bwd URG Flags": bwd_urg,
            "Fwd Header Len": int(sum(fwd.header_lengths)),
            "Bwd Header Len": int(sum(bwd.header_lengths)),
            "Fwd Pkts/s": n_fwd / seconds if seconds > 0 else 0.0,
            "Bwd Pkts/s": n_bwd / seconds if seconds > 0 else 0.0,
            "Pkt Len Min": float(min(all_lengths)) if all_lengths else 0.0,
            "Pkt Len Max": float(max(all_lengths)) if all_lengths else 0.0,
            "Pkt Len Mean": pkt_mean,
            "Pkt Len Std": pkt_std,
            "Pkt Len Var": pkt_std * pkt_std,
            "FIN Flag Cnt": count_with("FIN"),
            "SYN Flag Cnt": count_with("SYN"),
            "RST Flag Cnt": count_with("RST"),
            "PSH Flag Cnt": count_with("PSH"),
            "ACK Flag Cnt": count_with("ACK"),
            "URG Flag Cnt": count_with("URG"),
            "Pkt Size Avg": total_bytes / n_total if n_total else 0.0,
            "Fwd Seg Size Avg": bytes_fwd / n_fwd if n_fwd else 0.0,
            "Bwd Seg Size Avg": bytes_bwd / n_bwd if n_bwd else 0.0,
            "Init Fwd Win Byts": int(init_fwd_win),
            "Init Bwd Win Byts": int(init_bwd_win),
            "Fwd Act Data Pkts": fwd_active,
        }
        # Preserve the canonical contract order.
        return {name: features[name] for name in FEATURE_ORDER}


class FlowBuilder:
    """Bidirectional flow table keyed by 5-tuple (IPs, ports, protocol)."""

    def __init__(
        self,
        idle_timeout: float = 120.0,
        active_timeout: float = 600.0,
        tick_seconds: float = 1.0,
    ) -> None:
        self.idle_timeout = float(idle_timeout)
        self.active_timeout = float(active_timeout)
        self.tick_seconds = float(tick_seconds)
        self._flows: dict[FlowKey, FlowState] = {}
        self._last_tick: float | None = None

    def add_packet(self, packet: Any, now: float | None = None) -> FlowKey:
        normalized = normalize_packet(packet)
        key = FlowKey.from_packet(normalized)
        timestamp_us = int(round(normalized.timestamp * 1_000_000))
        state = self._flows.get(key)
        if state is None:
            state = FlowState(
                key=key,
                initiator=(normalized.src_ip, normalized.src_port),
                destination=(normalized.dst_ip, normalized.dst_port),
                dst_port=normalized.dst_port,
                protocol=normalized.protocol,
                first_timestamp_us=timestamp_us,
                last_timestamp_us=timestamp_us,
            )
            self._flows[key] = state
        state.add(normalized, timestamp_us)
        state.first_timestamp_us = min(state.first_timestamp_us, timestamp_us)
        state.last_timestamp_us = max(state.last_timestamp_us, timestamp_us)
        return key

    def finalize(self, key: FlowKey) -> dict[str, float | int]:
        state = self._flows.pop(key)
        return state.to_features()

    def complete(self, key: FlowKey) -> dict[str, float | int]:
        return self._flows[key].to_features()

    def expire(self, now: float | None = None) -> list[tuple[FlowKey, dict[str, float | int]]]:
        now = time.time() if now is None else float(now)
        expired: list[FlowKey] = []
        for key, state in self._flows.items():
            last_seconds = state.last_timestamp_us / 1_000_000.0
            first_seconds = state.first_timestamp_us / 1_000_000.0
            if now - last_seconds >= self.idle_timeout or now - first_seconds >= self.active_timeout:
                expired.append(key)
        return [(key, self.finalize(key)) for key in expired]

    def flush(self) -> list[tuple[FlowKey, dict[str, float | int]]]:
        keys = list(self._flows.keys())
        return [(key, self.finalize(key)) for key in keys]

    def __len__(self) -> int:
        return len(self._flows)


def flow_features_from_packets(packets: Iterable[Any]) -> list[dict[str, float | int]]:
    """Build one feature dict per flow from an iterable of packet observations."""
    builder = FlowBuilder(idle_timeout=math.inf, active_timeout=math.inf)
    for packet in packets:
        builder.add_packet(packet)
    return [features for _, features in builder.flush()]


def packet_to_flow(packet: Any) -> dict[str, float | int]:
    """Convert a single packet observation into its one-packet flow feature dict."""
    builder = FlowBuilder(idle_timeout=math.inf, active_timeout=math.inf)
    key = builder.add_packet(packet)
    return builder.finalize(key)
