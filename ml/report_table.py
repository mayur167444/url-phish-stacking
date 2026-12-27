"""Copy the numbers from metrics.json into the results section of the report draft.

    python -m ml.report_table
"""
import json
import re

from ml.config import MODELS_DIR, ROOT

REPORT = ROOT / "docs" / "project_report_outline.md"
COLUMNS = ["accuracy", "precision", "recall", "f1", "roc_auc", "pr_auc", "fpr", "brier"]


def build_table(report):
    lines = []
    if report["is_synthetic_smoke_test"]:
        lines.append("These rows come from the synthetic smoke test and must not go in the report.\n")
    for mode, data in report["modes"].items():
        n = data["sample_counts"]
        lines.append(f"Mode `{mode}`, {data['dataset']['file']}, {n['train']} train / "
                     f"{n['validation']} validation / {n['test']} test rows.\n")
        lines.append("| Model | " + " | ".join(COLUMNS) + " |")
        lines.append("|---" * (len(COLUMNS) + 1) + "|")
        for name, m in data["models"].items():
            lines.append(f"| {name} | " + " | ".join(f"{m[c]:.4f}" for c in COLUMNS) + " |")
        lines.append("")
        for split, m in data["split_comparison"].items():
            lines.append(f"- {split}: F1 {m['f1']:.4f}, ROC-AUC {m['roc_auc']:.4f}")
        lines.append("")
    return "\n".join(lines).strip()


def main():
    path = MODELS_DIR / "metrics.json"
    if not path.exists():
        raise SystemExit("No metrics.json yet. Run python -m ml.train first.")
    table = build_table(json.loads(path.read_text()))
    text = REPORT.read_text()
    text = re.sub(r"(<!-- results:start -->).*?(<!-- results:end -->)",
                  lambda m: f"{m.group(1)}\n{table}\n{m.group(2)}", text, flags=re.S)
    REPORT.write_text(text)
    print(f"Updated {REPORT}")


if __name__ == "__main__":
    main()
