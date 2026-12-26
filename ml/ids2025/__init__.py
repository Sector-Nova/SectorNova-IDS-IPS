"""IDS2025 pipeline package.

LightGBM is preloaded here on purpose. On this Windows setup LightGBM's native
library crashes (access violation in LGBM_DatasetSetField / LGBM_BoosterPredictForMat)
when lightgbm is imported after pandas/pyarrow. Importing the package is the
first thing that happens for every ``ml.ids2025.*`` module, so loading LightGBM
here guarantees the safe import order everywhere (pipeline, backend service,
tests, replay worker). Backend entry points also ``import ml.ids2025`` before
pandas.
"""
try:  # pragma: no cover - environment specific import-order workaround
    import lightgbm as _lightgbm_preload  # noqa: F401
except Exception:  # pragma: no cover - LightGBM is an optional dependency
    _lightgbm_preload = None
