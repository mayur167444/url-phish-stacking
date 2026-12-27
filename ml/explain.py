"""Meta-weighted TreeSHAP across the three base models.

This is an approximation. Each base model's SHAP values are scaled to sum to 1
in absolute value (RF explains probability, the boosters explain log-odds, so
raw values cannot be added), then weighted by the meta-learner coefficients.
"""
import logging

import numpy as np

try:
    import shap
except ImportError:
    shap = None

log = logging.getLogger(__name__)

SHAP_METHOD = "meta-weighted TreeSHAP approximation across RF/XGB/LGBM"
ZSCORE_METHOD = "z-score deviation from training data (SHAP unavailable)"


def _positive_class(values):
    if isinstance(values, list):
        values = values[-1]
    values = np.asarray(values)
    return values[:, :, -1] if values.ndim == 3 else values


def shap_matrix(stack, X, explainers):
    total = np.zeros((len(X), X.shape[1]))
    for name, weight in stack.meta_weights().items():
        pipe = stack.base_models_[name]
        if name not in explainers:
            explainers[name] = shap.TreeExplainer(pipe.named_steps["clf"])
        data = pipe.named_steps["impute"].transform(X)
        values = _positive_class(explainers[name].shap_values(data))
        scale = np.abs(values).sum(axis=1, keepdims=True)
        total += weight * values / np.where(scale == 0, 1, scale)
    return total


def explain_row(bundle, X, explainers):
    """Signed contribution per feature for a single row. Positive raises risk."""
    if shap is not None:
        try:
            return shap_matrix(bundle["model"], X, explainers)[0], SHAP_METHOD
        except Exception as exc:
            log.warning("SHAP failed, using z-scores: %s", exc)
    values = np.nan_to_num(X.to_numpy()[0].astype(float), nan=0.0)
    z = (values - bundle["train_mean"]) / bundle["train_std"]
    z = np.where(np.isnan(X.to_numpy()[0]), 0.0, z)
    scores = np.clip(z, -5, 5) * bundle["feature_sign"]
    total = np.abs(scores).sum() or 1.0
    return scores / total, ZSCORE_METHOD


def global_importance(stack, X, y):
    if shap is not None:
        try:
            values = np.abs(shap_matrix(stack, X, {})).mean(axis=0)
            return {"method": "mean |meta-weighted TreeSHAP| on test rows",
                    "values": dict(zip(X.columns, values.round(6).tolist()))}
        except Exception as exc:
            log.warning("SHAP failed for global importance: %s", exc)
    # permutation importance: how much the average error grows when a column is shuffled
    rng = np.random.default_rng(0)
    base = np.mean((stack.predict_proba(X)[:, 1] - y) ** 2)
    out = {}
    for column in X.columns:
        shuffled = X.copy()
        shuffled[column] = rng.permutation(shuffled[column].to_numpy())
        error = np.mean((stack.predict_proba(shuffled)[:, 1] - y) ** 2)
        out[column] = round(float(max(error - base, 0)), 6)
    return {"method": "permutation importance, Brier increase on test rows", "values": out}
