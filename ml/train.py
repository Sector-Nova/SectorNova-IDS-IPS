"""Train a baseline RandomForest flow classifier."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline

from ml.config import MODEL_DIR, RANDOM_STATE, TARGET_COLUMN
from ml.preprocessing import clean_frame, make_preprocessor


def train(input_path: Path, output_dir: Path, target: str = TARGET_COLUMN) -> Path:
    frame = clean_frame(pd.read_csv(input_path, low_memory=False))
    if target not in frame.columns:
        raise ValueError(f"Target column {target!r} is missing from {input_path}.")
    frame = frame.dropna(subset=[target])
    labels = frame.pop(target).astype(str)
    if labels.nunique() < 2:
        raise ValueError("Training requires at least two distinct target labels.")
    features = frame.drop(columns=[column for column in frame if frame[column].isna().all()])
    if features.empty:
        raise ValueError("Training data contains no usable feature columns.")

    pipeline = Pipeline(
        [
            ("preprocessor", make_preprocessor(features)),
            (
                "classifier",
                RandomForestClassifier(
                    n_estimators=150,
                    class_weight="balanced",
                    random_state=RANDOM_STATE,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    pipeline.fit(features, labels)
    output_dir.mkdir(parents=True, exist_ok=True)
    model_path = output_dir / "flow_classifier.joblib"
    joblib.dump(pipeline, model_path)
    metadata = {
        "target_column": target,
        "features": features.columns.tolist(),
        "classes": pipeline.named_steps["classifier"].classes_.tolist(),
        "training_rows": len(features),
        "model": "RandomForestClassifier",
    }
    (output_dir / "model_metadata.json").write_text(
        json.dumps(metadata, indent=2), encoding="utf-8"
    )
    return model_path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, default=MODEL_DIR)
    parser.add_argument("--target", default=TARGET_COLUMN)
    args = parser.parse_args()
    print(f"Saved model: {train(args.input, args.output, args.target)}")


if __name__ == "__main__":
    main()
