"""Model-agnostic feature importance helpers."""
from pathlib import Path
import joblib
import pandas as pd

from ml.config import MODEL_DIR
from ml.preprocessing import clean_frame


def global_importance(model_path: Path = MODEL_DIR / "flow_classifier.joblib") -> list[dict]:
    model = joblib.load(model_path)
    classifier = model.named_steps["classifier"]
    preprocessor = model.named_steps["preprocessor"]
    names = preprocessor.get_feature_names_out()
    scores = classifier.feature_importances_
    return [
        {"feature": str(name), "importance": float(score)}
        for name, score in sorted(zip(names, scores), key=lambda item: item[1], reverse=True)
    ]


def explain_row(row: pd.DataFrame, model_path: Path = MODEL_DIR / "flow_classifier.joblib") -> list[dict]:
    """Return a transparent transformed-feature importance summary, not SHAP values."""
    model = joblib.load(model_path)
    transformed = model.named_steps["preprocessor"].transform(clean_frame(row))
    classifier = model.named_steps["classifier"]
    names = model.named_steps["preprocessor"].get_feature_names_out()
    values = transformed.toarray()[0] if hasattr(transformed, "toarray") else transformed[0]
    weighted = [
        {"feature": str(name), "contribution_proxy": float(value * importance)}
        for name, value, importance in zip(names, values, classifier.feature_importances_)
    ]
    return sorted(weighted, key=lambda item: abs(item["contribution_proxy"]), reverse=True)[:10]
