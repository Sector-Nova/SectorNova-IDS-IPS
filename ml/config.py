"""Shared ML configuration."""
from pathlib import Path
import os

ROOT = Path(__file__).resolve().parents[1]
MODEL_DIR = Path(os.getenv("MODEL_DIR", ROOT / "ml" / "models"))
if not MODEL_DIR.is_absolute():
    MODEL_DIR = ROOT / MODEL_DIR
TARGET_COLUMN = os.getenv("TARGET_COLUMN", "Label")
RANDOM_STATE = 42
