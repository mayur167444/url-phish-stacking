"""Train the baselines, voting and stacking models and write metrics.json.

    python -m ml.train --mode url_only
    python -m ml.train --mode url_dns --fresh-dns-only
"""
import argparse
import json
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (accuracy_score, average_precision_score, brier_score_loss,
                             confusion_matrix, f1_score, precision_recall_curve,
                             precision_score, recall_score, roc_auc_score, roc_curve)
from sklearn.model_selection import StratifiedGroupKFold, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ml import config
from ml.explain import global_importance
from ml.feature_pipeline import SCHEMA, build_matrix, extract_features
from ml.stacking import GroupStacking


def _imputed(model):
    step = SimpleImputer(strategy="median", keep_empty_features=True)
    return Pipeline([("impute", step), ("clf", model)])


def make_base_models(y, seed, n_jobs, balanced):
    from lightgbm import LGBMClassifier
    from xgboost import XGBClassifier

    pos_weight = float((y == 0).sum() / max((y == 1).sum(), 1)) if balanced else 1.0
    weight = "balanced" if balanced else None
    rf = RandomForestClassifier(n_estimators=200, max_depth=18, min_samples_leaf=2,
                                max_features="sqrt", class_weight=weight,
                                n_jobs=n_jobs, random_state=seed)
    xgb = XGBClassifier(n_estimators=300, max_depth=6, learning_rate=0.08, subsample=0.9,
                        colsample_bytree=0.8, tree_method="hist", eval_metric="logloss",
                        scale_pos_weight=pos_weight, n_jobs=n_jobs, random_state=seed)
    lgbm = LGBMClassifier(n_estimators=300, num_leaves=31, max_depth=8, learning_rate=0.05,
                          class_weight=weight, n_jobs=n_jobs, random_state=seed, verbose=-1)
    return {"rf": _imputed(rf), "xgb": _imputed(xgb), "lgbm": _imputed(lgbm)}


def make_logreg(balanced):
    return Pipeline([
        ("impute", SimpleImputer(strategy="median", keep_empty_features=True)),
        ("scale", StandardScaler()),
        ("clf", LogisticRegression(max_iter=2000, class_weight="balanced" if balanced else None)),
    ])


def grouped_split(y, groups, seed):
    """Roughly 60/20/20 train/validation/test with no domain shared between them."""
    idx = np.arange(len(y))
    rest, test = next(StratifiedGroupKFold(5, shuffle=True, random_state=seed)
                      .split(idx, y, groups))
    tr, val = next(StratifiedGroupKFold(4, shuffle=True, random_state=seed)
                   .split(rest, y[rest], groups[rest]))
    return rest[tr], rest[val], test


def random_split(y, seed):
    idx = np.arange(len(y))
    rest, test = train_test_split(idx, test_size=0.2, stratify=y, random_state=seed)
    train, val = train_test_split(rest, test_size=0.25, stratify=y[rest], random_state=seed)
    return train, val, test


def fpr_at(y, p, threshold):
    negatives = p[y == 0]
    return float((negatives >= threshold).mean()) if len(negatives) else 0.0


def best_threshold(y, p, max_fpr):
    """Highest F1 among thresholds that keep the false positive rate under the cap."""
    best, best_f1 = config.DEFAULT_HIGH, -1.0
    for t in np.unique(np.quantile(p, np.linspace(0, 1, 401))):
        if fpr_at(y, p, t) > max_fpr:
            continue
        score = f1_score(y, p >= t, zero_division=0)
        if score > best_f1:
            best, best_f1 = float(t), score
    return best


def risk_thresholds(y_val, p_val, max_fpr, recall_target=0.97):
    high = best_threshold(y_val, p_val, max_fpr)
    # below "low" we should have missed very few phishing URLs
    low = float(np.quantile(p_val[y_val == 1], 1 - recall_target))
    if not 0 < low < high:
        low = high / 2
    return {"low": round(low, 6), "high": round(high, 6)}


def _thin(xs, ys, points=120):
    keep = np.unique(np.linspace(0, len(xs) - 1, min(points, len(xs))).astype(int))
    return {"x": np.round(xs[keep], 5).tolist(), "y": np.round(ys[keep], 5).tolist()}


def evaluate(y, p, threshold):
    pred = (p >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    fpr, tpr, _ = roc_curve(y, p)
    precision, recall, _ = precision_recall_curve(y, p)
    bins = np.minimum((p * 10).astype(int), 9)
    calibration = [{"mean_predicted": float(p[bins == b].mean()),
                    "fraction_positive": float(y[bins == b].mean()),
                    "count": int((bins == b).sum())} for b in range(10) if (bins == b).any()]
    return {
        "threshold": float(threshold),
        "accuracy": float(accuracy_score(y, pred)),
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y, p)),
        "pr_auc": float(average_precision_score(y, p)),
        "fpr": float(fp / (fp + tn)) if fp + tn else 0.0,
        "specificity": float(tn / (fp + tn)) if fp + tn else 0.0,
        "brier": float(brier_score_loss(y, p)),
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "roc_curve": _thin(fpr, tpr),
        "pr_curve": _thin(recall[::-1], precision[::-1]),
        "calibration": calibration,
    }


def fit_and_score(X, y, groups, split, args):
    train, val, test = split
    base = make_base_models(y[train], args.seed, args.n_jobs, not args.no_balance)
    stack = GroupStacking(base, cv=args.cv, C=args.meta_c, seed=args.seed)
    stack.fit(X.iloc[train], y[train], groups[train])
    logreg = make_logreg(not args.no_balance).fit(X.iloc[train], y[train])

    probs = {}
    for name, part in (("val", val), ("test", test)):
        per_model = stack.base_proba(X.iloc[part])
        probs[name] = {
            "logreg": logreg.predict_proba(X.iloc[part])[:, 1],
            "rf": per_model["rf"],
            "xgb": per_model["xgb"],
            "lgbm": per_model["lgbm"],
            # same result as a soft VotingClassifier on these three fitted models
            "voting": np.mean(list(per_model.values()), axis=0),
            "stacking": stack.combine(per_model),
        }
    models = {}
    for name, p_val in probs["val"].items():
        threshold = best_threshold(y[val], p_val, args.max_fpr)
        models[name] = evaluate(y[test], probs["test"][name], threshold)
    thresholds = risk_thresholds(y[val], probs["val"]["stacking"], args.max_fpr)
    return stack, models, thresholds


def summary(models):
    keys = ("accuracy", "precision", "recall", "f1", "roc_auc", "pr_auc", "fpr", "brier")
    return {k: models["stacking"][k] for k in keys}


def measure_latency(stack, urls, names, count=100):
    times = []
    for url in urls[:count]:
        start = time.perf_counter()
        row = extract_features(url)
        stack.predict_proba(pd.DataFrame([[row[n] for n in names]], columns=names, dtype=np.float32))
        times.append((time.perf_counter() - start) * 1000)
    return [round(t, 3) for t in times]


def load_data(path, fresh_dns_only, mode):
    df = pd.read_csv(path, low_memory=False)
    if fresh_dns_only and mode == "url_dns":
        if "dns_status" not in df.columns:
            raise SystemExit("--fresh-dns-only needs a dns_status column (use --enrich-dns).")
        before = len(df)
        df = df[df["dns_status"] == "ok"]
        print(f"Fresh DNS only: kept {len(df)} of {before} rows")
    df = df.reset_index(drop=True)
    for label in (0, 1):
        domains = df.loc[df["label"] == label, "registrable_domain"].nunique()
        if domains < 10:
            raise SystemExit(f"Only {domains} domains with label {label}; need at least 10.")
    return df


def train_mode(mode, args):
    df = load_data(args.data, args.fresh_dns_only, mode)
    y = df["label"].to_numpy(dtype=np.int32)
    groups = df["registrable_domain"].astype(str).to_numpy()
    print(f"[{mode}] extracting features for {len(df)} URLs")
    X = build_matrix(df["url"].tolist(), mode, dns_frame=df)
    y_arr = np.asarray(y)
    r0 = float(X["is_https"].to_numpy()[y_arr == 0].mean()) if (y_arr == 0).any() else 0.0
    r1 = float(X["is_https"].to_numpy()[y_arr == 1].mean()) if (y_arr == 1).any() else 0.0
    scheme_skewed = abs(r1 - r0) > 0.05 or (max(r0, r1) >= 0.02 and max(r0, r1) / max(min(r0, r1), 1e-6) >= 3.0)
    if ("scheme_confounded" in df.columns and df["scheme_confounded"].max() == 1) or scheme_skewed:
        print(f"Scheme presence differs by class (benign {r0:.1%}, phishing {r1:.1%}), so is_https is not used.")
        X["is_https"] = 0.0

    notes = []
    if mode == "url_dns" and "dns_status" in df.columns:
        failed = df.assign(bad=df["dns_status"] != "ok").groupby("label")["bad"].mean()
        if abs(failed.get(0, 0) - failed.get(1, 0)) > 0.1:
            note = (f"DNS failure rate differs by class (benign {failed.get(0, 0):.0%}, phishing "
                    f"{failed.get(1, 0):.0%}). Results are inflated; use --fresh-dns-only.")
            print("Warning:", note)
            notes.append(note)

    split = grouped_split(y, groups, args.seed)
    train, _, test = split
    assert not set(groups[train]) & set(groups[test])
    print(f"[{mode}] training on {len(train)} rows, testing on {len(test)}")
    stack, models, thresholds = fit_and_score(X, y, groups, split, args)

    splits = {"domain_grouped": summary(models)}
    if not args.skip_random:
        print(f"[{mode}] random split for comparison")
        _, random_models, _ = fit_and_score(X, y, groups, random_split(y, args.seed), args)
        splits["random_stratified"] = summary(random_models)

    importance = global_importance(stack, X.iloc[test].head(300), y[test][:300])
    by_group = {g: float(sum(importance["values"].get(f, 0) for f in names))
                for g, names in SCHEMA["groups"].items()}
    latency = measure_latency(stack, df["url"].iloc[test].tolist(), list(X.columns))
    synthetic = bool("synthetic" in df.columns and df["synthetic"].fillna(0).astype(int).max() == 1)

    ablation = None
    if mode == "url_dns":
        print(f"[{mode}] URL-only model on the same rows for ablation")
        url_cols = [c for c in X.columns if c not in SCHEMA["groups"]["dns"]]
        _, url_models, _ = fit_and_score(X[url_cols], y, groups, split, args)
        ablation = {"rows": int(len(df)), "url_only": summary(url_models), "url_dns": summary(models)}

    Xtr = X.iloc[train].fillna(0)
    sign = np.sign([np.nan_to_num(np.corrcoef(Xtr[c], y[train])[0, 1]) if Xtr[c].std() else 0.0
                    for c in Xtr.columns])
    trained_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    bundle = {
        "mode": mode, "model": stack, "features": list(X.columns), "thresholds": thresholds,
        "train_mean": Xtr.mean().to_numpy(), "train_std": Xtr.std().replace(0, 1).to_numpy(),
        "feature_sign": sign, "is_synthetic": synthetic, "schema_version": SCHEMA["version"],
        "trained_at": trained_at,
    }
    models_dir = Path(args.models_dir)
    models_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, models_dir / f"model_{mode}.joblib", compress=3)

    result = {
        "split_type": "StratifiedGroupKFold by registrable_domain",
        "trained_at": trained_at,
        "is_synthetic_smoke_test": synthetic,
        "dataset": {"file": Path(args.data).name, "rows": int(len(df)),
                    "unique_domains": int(df["registrable_domain"].nunique()),
                    "fresh_dns_only": bool(args.fresh_dns_only and mode == "url_dns")},
        "sample_counts": {"train": len(split[0]), "validation": len(split[1]), "test": len(split[2])},
        "class_distribution": {"benign": int((y == 0).sum()), "phishing": int((y == 1).sum())},
        "thresholds": thresholds,
        "meta_weights": {k: float(v) for k, v in stack.meta_weights().items()},
        "models": models,
        "split_comparison": splits,
        "shap": importance,
        "feature_group_importance": by_group,
        "latency_ms": {"mean": float(np.mean(latency)), "samples": latency},
        "notes": notes,
    }
    s = models["stacking"]
    print(f"[{mode}] stacking: F1 {s['f1']:.4f}  ROC-AUC {s['roc_auc']:.4f}  FPR {s['fpr']:.4f}")
    if synthetic:
        print("This was synthetic smoke-test data. The numbers say nothing about real URLs.")
    return result, ablation


def write_metrics(models_dir, mode, result, ablation):
    path = Path(models_dir) / "metrics.json"
    report = json.loads(path.read_text()) if path.exists() else {"modes": {}, "ablation": None}
    report["modes"][mode] = result
    if ablation:
        report["ablation"] = ablation
    report["schema_version"] = SCHEMA["version"]
    report["is_synthetic_smoke_test"] = any(m["is_synthetic_smoke_test"]
                                            for m in report["modes"].values())
    path.write_text(json.dumps(report, indent=2))
    (Path(models_dir) / "feature_schema.json").write_text(json.dumps(SCHEMA, indent=2))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--data", default=str(config.PROCESSED_CSV))
    ap.add_argument("--mode", choices=["url_only", "url_dns"], default="url_only")
    ap.add_argument("--models-dir", default=str(config.MODELS_DIR))
    ap.add_argument("--fresh-dns-only", action="store_true")
    ap.add_argument("--skip-random", action="store_true")
    ap.add_argument("--no-balance", action="store_true")
    ap.add_argument("--cv", type=int, default=5)
    ap.add_argument("--meta-c", type=float, default=1.0)
    ap.add_argument("--max-fpr", type=float, default=config.MAX_VAL_FPR)
    ap.add_argument("--n-jobs", type=int, default=2)
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    if not Path(args.data).exists():
        raise SystemExit(f"{args.data} not found. Run python -m ml.prepare_dataset first.")
    result, ablation = train_mode(args.mode, args)
    write_metrics(args.models_dir, args.mode, result, ablation)
    print(f"Saved model and metrics to {args.models_dir}")


if __name__ == "__main__":
    main()
