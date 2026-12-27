import json
import sys

import numpy as np
import pandas as pd
import pytest

from ml.prepare_dataset import clean, map_label
from ml.stacking import GroupStacking
from ml.train import best_threshold, fpr_at, grouped_split, risk_thresholds
from tests.helpers import FIXTURE, fixture_data, tiny_estimators


def test_label_mapping():
    assert map_label("benign") == 0 and map_label("phishing") == 1
    assert map_label("defacement") is None
    assert map_label("defacement", include_malicious=True) == 1
    assert map_label(1, invert=True) == 0  # PhiUSIIL uses 1 for legitimate


def test_clean_drops_duplicates_and_conflicts():
    df = pd.DataFrame({"url": ["a.example/x", "http://a.example/x/", "b.example", "b.example",
                               "javascript:1"],
                       "label": [0, 0, 0, 1, 1]})
    assert clean(df)["registrable_domain"].tolist() == ["a.example"]


def test_grouped_split_has_no_shared_domains():
    groups = np.array([f"d{i // 4}" for i in range(800)])
    y = np.array([(i // 4) % 2 for i in range(800)])
    train, val, test = grouped_split(y, groups, seed=42)
    sets = [set(groups[part]) for part in (train, val, test)]
    assert not sets[0] & sets[1] and not sets[0] & sets[2] and not sets[1] & sets[2]
    assert len(train) + len(val) + len(test) == 800


def test_thresholds_respect_fpr_cap():
    rng = np.random.default_rng(1)
    y = rng.integers(0, 2, 2000)
    p = np.clip(y * 0.5 + rng.normal(0.25, 0.2, 2000), 0, 1)
    assert fpr_at(y, p, best_threshold(y, p, 0.02)) <= 0.02
    cut = risk_thresholds(y, p, 0.02)
    assert 0 < cut["low"] < cut["high"]


def test_stacking_fit_predict():
    df, X, y = fixture_data()
    stack = GroupStacking(tiny_estimators(), cv=3).fit(X, y, df["registrable_domain"])
    proba = stack.predict_proba(X.head(10))
    assert proba.shape == (10, 2)
    assert np.allclose(proba.sum(axis=1), 1)
    assert set(stack.base_proba(X.head(1))) == {"rf", "xgb", "lgbm"}
    assert sum(abs(w) for w in stack.meta_weights().values()) == pytest.approx(1)


def test_full_training_run(tmp_path, monkeypatch):
    pytest.importorskip("xgboost")
    pytest.importorskip("lightgbm")
    from ml import prepare_dataset, train

    data = tmp_path / "urls.csv"
    monkeypatch.setattr(sys, "argv", ["prepare", "--input-csv", str(FIXTURE), "--output", str(data)])
    prepare_dataset.main()
    monkeypatch.setattr(sys, "argv", ["train", "--data", str(data), "--models-dir", str(tmp_path),
                                      "--cv", "3"])
    train.main()
    report = json.loads((tmp_path / "metrics.json").read_text())
    assert report["is_synthetic_smoke_test"] is True
    assert set(report["modes"]["url_only"]["models"]) == {
        "logreg", "rf", "xgb", "lgbm", "voting", "stacking"}
    assert (tmp_path / "model_url_only.joblib").exists()
