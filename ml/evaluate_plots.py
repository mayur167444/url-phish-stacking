"""Draw report figures from models/metrics.json.

    python -m ml.evaluate_plots
"""
import argparse
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

from ml.config import FIGURES_DIR, MODELS_DIR

LABELS = {"logreg": "LogReg", "rf": "Random Forest", "xgb": "XGBoost", "lgbm": "LightGBM",
          "voting": "Soft Voting", "stacking": "Stacking"}
SHOWN = ("accuracy", "f1", "roc_auc", "pr_auc")


def save(fig, out, name, synthetic):
    if synthetic:
        fig.text(0.5, 0.5, "SYNTHETIC SMOKE TEST", ha="center", va="center", fontsize=28,
                 color="red", alpha=0.18, rotation=25)
    fig.tight_layout()
    fig.savefig(out / name, dpi=150)
    plt.close(fig)


def curves(models, key, xlabel, ylabel, out, name, synthetic):
    fig, ax = plt.subplots(figsize=(6.5, 5))
    score = "roc_auc" if key == "roc_curve" else "pr_auc"
    for model, m in models.items():
        ax.plot(m[key]["x"], m[key]["y"], label=f"{LABELS[model]} ({m[score]:.3f})", linewidth=1.3)
    ax.set(xlabel=xlabel, ylabel=ylabel)
    ax.legend(fontsize=8)
    save(fig, out, name, synthetic)


def grouped_bars(rows, out, name, title, synthetic):
    fig, ax = plt.subplots(figsize=(7, 4))
    x = np.arange(len(SHOWN))
    width = 0.8 / len(rows)
    for i, (label, values) in enumerate(rows.items()):
        ax.bar(x + i * width, [values[k] for k in SHOWN], width, label=label)
    ax.set_xticks(x + width * (len(rows) - 1) / 2, SHOWN)
    ax.set(ylim=(0, 1.05), title=title)
    ax.legend(fontsize=8, loc="lower right")
    save(fig, out, name, synthetic)


def plot_mode(mode, data, out):
    models = data["models"]
    synthetic = data["is_synthetic_smoke_test"]
    curves(models, "roc_curve", "False positive rate", "True positive rate",
           out, f"{mode}_roc.png", synthetic)
    curves(models, "pr_curve", "Recall", "Precision", out, f"{mode}_pr.png", synthetic)

    fig, axes = plt.subplots(2, 3, figsize=(9, 6))
    for ax, (model, m) in zip(axes.flat, models.items()):
        cm = np.array(m["confusion_matrix"])
        ax.imshow(cm, cmap="Greys")
        for (i, j), value in np.ndenumerate(cm):
            ax.text(j, i, value, ha="center", va="center",
                    color="white" if value > cm.max() / 2 else "black")
        ax.set_title(LABELS[model], fontsize=10)
        ax.set_xticks([0, 1], ["benign", "phish"])
        ax.set_yticks([0, 1], ["benign", "phish"])
    save(fig, out, f"{mode}_confusion.png", synthetic)

    fig, ax = plt.subplots(figsize=(5.5, 5))
    ax.plot([0, 1], [0, 1], "--", color="grey", linewidth=1)
    for model in ("logreg", "voting", "stacking"):
        bins = models[model]["calibration"]
        ax.plot([b["mean_predicted"] for b in bins], [b["fraction_positive"] for b in bins],
                marker="o", label=f"{LABELS[model]} (Brier {models[model]['brier']:.3f})")
    ax.set(xlabel="Mean predicted probability", ylabel="Observed phishing fraction")
    ax.legend(fontsize=8)
    save(fig, out, f"{mode}_calibration.png", synthetic)

    top = sorted(data["shap"]["values"].items(), key=lambda kv: kv[1])[-20:]
    fig, ax = plt.subplots(figsize=(7, 6))
    ax.barh([k for k, _ in top], [v for _, v in top], color="#555")
    ax.set_title(data["shap"]["method"], fontsize=9)
    save(fig, out, f"{mode}_top_features.png", synthetic)

    groups = data["feature_group_importance"]
    if mode == "url_only":
        groups = {k: v for k, v in groups.items() if k != "dns"}
    fig, ax = plt.subplots(figsize=(5, 3.5))
    ax.bar(list(groups), list(groups.values()), color="#555")
    ax.set_title("Importance by feature group", fontsize=10)
    save(fig, out, f"{mode}_feature_groups.png", synthetic)

    if len(data["split_comparison"]) > 1:
        grouped_bars(data["split_comparison"], out, f"{mode}_split_comparison.png",
                     "Stacking: domain-grouped vs random split", synthetic)

    fig, ax = plt.subplots(figsize=(6, 3.5))
    ax.hist(data["latency_ms"]["samples"], bins=25, color="#555")
    ax.set(xlabel="ms per URL (features + model)", ylabel="count")
    save(fig, out, f"{mode}_latency.png", synthetic)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--metrics", default=str(MODELS_DIR / "metrics.json"))
    ap.add_argument("--out", default=str(FIGURES_DIR))
    args = ap.parse_args()
    if not Path(args.metrics).exists():
        raise SystemExit("No metrics.json yet. Run python -m ml.train first.")
    report = json.loads(Path(args.metrics).read_text())
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for mode, data in report["modes"].items():
        plot_mode(mode, data, out)
    if report.get("ablation"):
        rows = {"URL only": report["ablation"]["url_only"], "URL + DNS": report["ablation"]["url_dns"]}
        grouped_bars(rows, out, "ablation_url_vs_dns.png", "Same rows, same split",
                     report["is_synthetic_smoke_test"])
    print(f"Figures written to {out}")


if __name__ == "__main__":
    main()
