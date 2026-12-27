import { useEffect, useState } from "react";
import { getMetrics } from "../api/client.js";
import CurveChart from "../components/CurveChart.jsx";

const NAMES = { logreg: "LogReg", rf: "Random Forest", xgb: "XGBoost", lgbm: "LightGBM", voting: "Soft Voting", stacking: "Stacking" };
const COLS = [["accuracy", "Accuracy"], ["precision", "Precision"], ["recall", "Recall"], ["f1", "F1"],
  ["roc_auc", "ROC-AUC"], ["pr_auc", "PR-AUC"], ["fpr", "FPR"], ["brier", "Brier"]];

function Limits() {
  return (
    <div className="panel">
      <h3>Limitations</h3>
      <ul className="list-disc pl-5 text-muted">
        <li>Shortened links hide the real destination and are not expanded.</li>
        <li>A hacked genuine site with a clean looking URL will usually pass.</li>
        <li>Old phishing domains are often dead, which distorts DNS results.</li>
        <li>An attacker who knows the features can write URLs that avoid them.</li>
      </ul>
    </div>
  );
}

function ScoreTable({ rows }) {
  return (
    <div className="overflow-x-auto">
      <table>
        <thead><tr><th>Model</th>{COLS.map(([k, label]) => <th key={k}>{label}</th>)}</tr></thead>
        <tbody>
          {rows.map(([name, m]) => (
            <tr key={name}>
              <td>{name}</td>
              {COLS.map(([k]) => <td key={k} className="mono">{m[k].toFixed(4)}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function EvalPage() {
  const [report, setReport] = useState(null);
  const [error, setError] = useState(null);
  const [mode, setMode] = useState("");

  useEffect(() => {
    getMetrics().then(setReport).catch(setError);
  }, []);

  if (error) {
    return (
      <div className="space-y-3">
        <p className="panel">
          {error.status === 404 ? "Model not trained yet. Run " : error.message}
          {error.status === 404 && <code className="mono">python -m ml.train</code>}
        </p>
        <Limits />
      </div>
    );
  }
  if (!report) return <p className="text-muted">Loading metrics...</p>;

  const modes = Object.keys(report.modes);
  const current = report.modes[mode] ? mode : modes[0];
  const data = report.modes[current];
  const models = Object.entries(data.models);
  const series = (key) => models.map(([id, m]) => ({ name: NAMES[id], ...m[key] }));

  return (
    <div className="space-y-3">
      {report.is_synthetic_smoke_test === true && (
        <p className="bg-warn text-page font-semibold rounded p-2">
          Synthetic smoke-test data. These numbers do not measure phishing detection.
        </p>
      )}
      <div className="panel">
        <div className="flex gap-3 flex-wrap items-center mb-2">
          <select className="field" value={current} onChange={(e) => setMode(e.target.value)}>
            {modes.map((m) => <option key={m}>{m}</option>)}
          </select>
          <span className="text-muted mono text-xs">
            {data.dataset.file} | test rows {data.sample_counts.test} | benign {data.class_distribution.benign},
            phishing {data.class_distribution.phishing} | {data.split_type}
          </span>
        </div>
        <ScoreTable rows={models.map(([id, m]) => [NAMES[id], m])} />
        {data.notes.map((n) => <p key={n} className="text-warn mt-2">{n}</p>)}
      </div>
      <div className="grid md:grid-cols-2 gap-3">
        <CurveChart title="ROC" series={series("roc_curve")} xLabel="false positive rate" yLabel="true positive rate" />
        <CurveChart title="Precision-recall" series={series("pr_curve")} xLabel="recall" yLabel="precision" />
      </div>
      <div className="grid sm:grid-cols-3 gap-3">
        {models.map(([id, m]) => {
          const [[tn, fp], [fn, tp]] = m.confusion_matrix;
          return (
            <div key={id} className="panel">
              <h3>{NAMES[id]}</h3>
              <table className="mono text-xs">
                <thead><tr><th /><th>pred benign</th><th>pred phish</th></tr></thead>
                <tbody>
                  <tr><th>benign</th><td>{tn}</td><td>{fp}</td></tr>
                  <tr><th>phish</th><td>{fn}</td><td>{tp}</td></tr>
                </tbody>
              </table>
            </div>
          );
        })}
      </div>
      <div className="panel">
        <h3>Domain-grouped vs random split (stacking)</h3>
        <ScoreTable rows={Object.entries(data.split_comparison)} />
      </div>
      {report.ablation && (
        <div className="panel">
          <h3>URL only vs URL + DNS (same {report.ablation.rows} rows)</h3>
          <ScoreTable rows={[["URL only", report.ablation.url_only], ["URL + DNS", report.ablation.url_dns]]} />
        </div>
      )}
      <Limits />
    </div>
  );
}
