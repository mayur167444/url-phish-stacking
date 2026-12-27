import { useState } from "react";
import FeatureTable from "./FeatureTable.jsx";
import ModelScoresChart from "./ModelScoresChart.jsx";
import RiskMeter, { Verdict } from "./RiskMeter.jsx";
import ShapChart from "./ShapChart.jsx";

export default function ScanResult({ result }) {
  const [copied, setCopied] = useState(false);
  const dns = { timeout: "DNS lookup timed out (2s)", nxdomain: "domain does not resolve" };

  async function copySummary() {
    const text = `${result.verdict} (${result.risk_score}/100) ${result.defanged_url} [${result.mode_used}]`;
    await navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  }

  return (
    <div className="space-y-3">
      {result.is_synthetic_smoke_test && (
        <p className="border border-warn text-warn rounded p-2">
          This model was trained on synthetic test data. Ignore the verdict.
        </p>
      )}
      <div className="panel space-y-2">
        <RiskMeter score={result.risk_score} verdict={result.verdict} thresholds={result.thresholds} />
        <div className="flex flex-wrap items-center gap-4 text-muted">
          <Verdict value={result.verdict} />
          <span className="mono">{result.latency_ms} ms</span>
          <span>DNS: {dns[result.dns_status] || result.dns_status}</span>
          <span>mode: {result.mode_used}</span>
          <button className="btn ml-auto text-ink" onClick={copySummary}>
            {copied ? "Copied" : "Copy summary"}
          </button>
        </div>
        <p className="mono break-all">{result.defanged_url}</p>
        {result.warnings.map((w) => (
          <p key={w} className="text-warn">{w}</p>
        ))}
      </div>
      <div className="panel">
        <h2 className="mb-2">P(phishing) per model</h2>
        <ModelScoresChart base={result.base_probabilities} meta={result.meta_probability} />
      </div>
      <div className="panel overflow-x-auto">
        <h2>Top features</h2>
        <p className="text-muted text-xs mb-2">{result.explanation_method}</p>
        <ShapChart reasons={result.top_reasons} />
      </div>
      <FeatureTable groups={result.features_grouped} />
    </div>
  );
}
