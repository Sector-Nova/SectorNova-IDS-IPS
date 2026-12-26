"""Evaluate a fitted pipeline and emit standard classification metrics."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, roc_auc_score

from ml.config import MODEL_DIR, TARGET_COLUMN
from ml.preprocessing import clean_frame


def evaluate(model_path: Path, input_path: Path, target: str = TARGET_COLUMN) -> dict:
    model = joblib.load(model_path)
    frame = clean_frame(pd.read_csv(input_path, low_memory=False))
    if target not in frame:
        raise ValueError(f"Target column {target!r} is missing.")
    labels = frame.pop(target).astype(str)
    predictions = model.predict(frame)
    class_names = model.named_steps["classifier"].classes_
    roc_auc = None
    if len(class_names) > 2 and set(labels) == set(class_names):
        roc_auc = float(
            roc_auc_score(
                labels,
                model.predict_proba(frame),
                labels=class_names,
                multi_class="ovr",
                average="weighted",
            )
        )
    elif len(class_names) == 2 and set(labels) == set(class_names):
        positive_scores = model.predict_proba(frame)[:, 1]
        roc_auc = float(roc_auc_score(labels, positive_scores))
    return {
        "accuracy": float(accuracy_score(labels, predictions)),
        "roc_auc": roc_auc,
        "report": classification_report(labels, predictions, output_dict=True, zero_division=0),
        "confusion_matrix": confusion_matrix(labels, predictions).tolist(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--model", type=Path, default=MODEL_DIR / "flow_classifier.joblib")
    parser.add_argument("--target", default=TARGET_COLUMN)
    args = parser.parse_args()
    print(json.dumps(evaluate(args.model, args.input, args.target), indent=2))


if __name__ == "__main__":
    main()
