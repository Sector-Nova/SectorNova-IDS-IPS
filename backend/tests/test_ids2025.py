import ml.ids2025  # noqa: F401  (must precede pandas/lightgbm on Windows)

import json
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from ml.ids2025.common import (
    LabelMappingError,
    build_preprocessor,
    class_order,
    map_label,
    model_feature_names,
    validate_label_map,
)
from ml.ids2025.thresholds import policy_from_config

ROOT = Path(__file__).resolve().parents[2]


def _synthetic_frame(n_rows: int, offset: float = 0.0) -> pd.DataFrame:
    features = model_feature_names()
    rng = np.random.default_rng(7)
    data = {}
    for j, name in enumerate(features):
        if name == "Dst Port":
            data[name] = [443.0] * n_rows
        elif name == "Protocol":
            data[name] = [6.0] * n_rows
        else:
            data[name] = rng.normal(loc=float(j) + offset, scale=1.0, size=n_rows)
    return pd.DataFrame(data, columns=features)


class LabelMapTests(unittest.TestCase):
    def test_label_map_is_complete_and_valid(self):
        validate_label_map()  # raises if any class/original is inconsistent
        self.assertEqual(map_label("Benign"), "Normal")
        self.assertEqual(map_label("Bot"), "Botnet")
        self.assertEqual(map_label("Infilteration"), "Infiltration")
        self.assertEqual(map_label("SQL Injection"), "WebAttack")

    def test_unmapped_label_fails_loudly(self):
        with self.assertRaises(LabelMappingError):
            map_label("TotallyNewAttack")

    def test_all_inspected_originals_are_mapped(self):
        summary = json.loads((ROOT / "data/processed/ids2025/inspect_summary.json").read_text(encoding="utf-8"))
        mapping_keys = summary.get("class_totals", {})
        # Every canonical class that appeared in the raw data must be in the map.
        for canonical in mapping_keys:
            self.assertIn(canonical, class_order())


class FeatureContractTests(unittest.TestCase):
    def test_features_json_has_no_identifiers(self):
        path = ROOT / "ml/models/ids2025/features.json"
        payload = json.loads(path.read_text(encoding="utf-8"))
        features = payload["features"] if isinstance(payload.get("features"), list) else payload.get("order", [])
        self.assertEqual(len(features), 54)
        for identifier in ["Flow ID", "Src IP", "Dst IP", "Src Port", "Timestamp", "label", "original_label"]:
            self.assertNotIn(identifier, features)
        self.assertEqual(features, model_feature_names())


class PreprocessorFitTests(unittest.TestCase):
    def test_scaler_is_fit_on_train_only(self):
        train = _synthetic_frame(60, offset=0.0)
        val = _synthetic_frame(20, offset=100.0)  # very different distribution
        pre = build_preprocessor(scale=True, min_category_frequency=2)
        pre.fit(train)
        scaler = pre.named_transformers_["num"].named_steps["scaler"]
        numeric = [c for c in model_feature_names() if c not in ("Dst Port", "Protocol")]
        expected_mean = train[numeric].to_numpy(dtype=float).mean(axis=0)
        np.testing.assert_allclose(scaler.mean_, expected_mean, rtol=1e-5, atol=1e-5)

        # Transforming the shifted validation rows must use TRAIN statistics,
        # so values stay far from zero rather than being re-centred.
        transformed = np.asarray(pre.transform(val), dtype=float)
        self.assertGreater(float(np.abs(transformed[:, 0]).mean()), 10.0)


class FlowBuilderTests(unittest.TestCase):
    def test_flow_builder_produces_live_feature_contract(self):
        from backend.app.services.flow_builder import flow_features_from_packets

        packets = [
            {"timestamp": 1_700_000_000.0, "src_ip": "198.51.100.1", "src_port": 50000,
             "dst_ip": "198.51.100.2", "dst_port": 443, "protocol": 6, "length": 60,
             "header_length": 20, "payload_length": 40, "flags": "S", "window": 65535},
            {"timestamp": 1_700_000_000.1, "src_ip": "198.51.100.2", "src_port": 443,
             "dst_ip": "198.51.100.1", "dst_port": 50000, "protocol": 6, "length": 60,
             "header_length": 20, "payload_length": 40, "flags": "SA", "window": 65535},
            {"timestamp": 1_700_000_000.2, "src_ip": "198.51.100.1", "src_port": 50000,
             "dst_ip": "198.51.100.2", "dst_port": 443, "protocol": 6, "length": 100,
             "header_length": 20, "payload_length": 80, "flags": "PA", "window": 65535},
        ]
        flows = flow_features_from_packets(packets)
        self.assertEqual(len(flows), 1)
        flow = flows[0]
        for feature in model_feature_names():
            self.assertIn(feature, flow)
        self.assertEqual(int(flow["Tot Fwd Pkts"]), 2)
        self.assertEqual(int(flow["Tot Bwd Pkts"]), 1)
        self.assertEqual(int(flow["Dst Port"]), 443)


class ThresholdPolicyTests(unittest.TestCase):
    def test_policy_loading_and_dry_run_default(self):
        thresholds = {name: 0.7 for name in class_order()}
        thresholds["Normal"] = 1.0
        policy = policy_from_config("test-version", thresholds)
        self.assertTrue(policy["dry_run_default"])
        self.assertEqual(policy["classes"]["Normal"]["recommended_action"], "allow")
        self.assertEqual(policy["classes"]["BruteForce"]["threshold"], 0.7)
        self.assertEqual(policy["classes"]["WebAttack"]["high_confidence_action"], "block_and_alert")
        self.assertEqual(policy["classes"]["DDoS"]["low_confidence_action"], "alert_only")
        self.assertIn("never auto-blocked", policy["whitelist_policy"])


class ReplaySelectionTests(unittest.TestCase):
    def test_stratified_selection_counts(self):
        from ml.ids2025.replay import select_stratified_rows

        rng = np.random.default_rng(0)
        labels = np.concatenate([
            np.full(300, "Normal"),
            np.full(50, "DoS"),
            np.full(50, "WebAttack"),
        ])
        frame = pd.DataFrame({"label": labels, "x": rng.normal(size=len(labels))})
        selected, requested, available = select_stratified_rows(frame, labels, ["Normal", "DoS", "WebAttack"])
        counts = pd.Series(labels[selected]).value_counts().to_dict()
        self.assertEqual(counts["DoS"], 50)  # request was 100 but only 50 available
        self.assertEqual(counts["WebAttack"], 50)
        self.assertLessEqual(counts["Normal"], 300)
        self.assertEqual(requested["DoS"], 100)
        self.assertEqual(available["Normal"], 300)


class RegistryFallbackTests(unittest.TestCase):
    def test_corrupt_version_dir_raises_load_error(self):
        from ml.ids2025.inference import ModelLoadError, load_model_from_version

        import tempfile

        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ModelLoadError):
                load_model_from_version(Path(tmp))


if __name__ == "__main__":
    unittest.main()
