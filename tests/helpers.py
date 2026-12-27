"""Small sklearn-only models so most tests do not need XGBoost or LightGBM."""
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline

from ml.feature_pipeline import SCHEMA, build_matrix
from ml.prepare_dataset import clean, read_labelled
from ml.stacking import GroupStacking

FIXTURE = Path(__file__).parent / "fixtures" / "synthetic_urls.csv"


def fixture_data():
    df = clean(read_labelled(FIXTURE, "url", "label", False, False))
    y = df["label"].to_numpy(dtype=int)
    return df, build_matrix(df["url"].tolist(), "url_only"), y


def tiny_estimators():
    def pipe(model):
        return Pipeline([("impute", SimpleImputer(keep_empty_features=True)), ("clf", model)])

    return {"rf": pipe(RandomForestClassifier(20, max_depth=6, random_state=1)),
            "xgb": pipe(ExtraTreesClassifier(20, max_depth=6, random_state=2)),
            "lgbm": pipe(RandomForestClassifier(20, max_depth=4, random_state=3))}


def save_tiny_model(models_dir):
    df, X, y = fixture_data()
    stack = GroupStacking(tiny_estimators(), cv=3).fit(X, y, df["registrable_domain"])
    bundle = {
        "mode": "url_only", "model": stack, "features": list(X.columns),
        "thresholds": {"low": 0.35, "high": 0.7}, "train_mean": X.mean().to_numpy(),
        "train_std": X.std().replace(0, 1).to_numpy(), "feature_sign": np.ones(X.shape[1]),
        "is_synthetic": True, "schema_version": SCHEMA["version"], "trained_at": "test",
    }
    joblib.dump(bundle, Path(models_dir) / "model_url_only.joblib")
