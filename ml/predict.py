"""Small model wrapper for tabular flow inference."""
from pathlib import Path
import joblib
import pandas as pd

from ml.config import MODEL_DIR
from ml.preprocessing import clean_frame


class FlowDetector:
    def __init__(self, model_path: Path = MODEL_DIR / "flow_classifier.joblib"):
        if not model_path.is_file():
            raise FileNotFoundError(f"Trained model not found: {model_path}")
        self.model = joblib.load(model_path)

    def predict(self, flows: pd.DataFrame) -> list[dict]:
        frame = clean_frame(flows)
        predictions = self.model.predict(frame)
        probabilities = self.model.predict_proba(frame)
        classes = self.model.named_steps["classifier"].classes_
        return [
            {
                "label": str(label),
                "confidence": float(row.max()),
                "probabilities": {str(name): float(score) for name, score in zip(classes, row)},
            }
            for label, row in zip(predictions, probabilities)
        ]
