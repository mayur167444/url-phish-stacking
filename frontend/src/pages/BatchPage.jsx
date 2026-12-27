import { useState } from "react";
import { analyzeBatch, defang, saveText } from "../api/client.js";
import { Bars } from "../components/ModelScoresChart.jsx";
import { Verdict } from "../components/RiskMeter.jsx";

const TEMPLATE = "url\nhttps://www.gitam.edu/\nhxxp://login-verify[.]test/account\n";
const COLORS = { Authentic: "bg-safe", Suspicious: "bg-warn", Phishing: "bg-bad", Invalid: "bg-muted" };

export default function BatchPage({ health }) {
  const [file, setFile] = useState(null);
  const [mode, setMode] = useState("url_only");
  const [data, setData] = useState(null);
  const [filter, setFilter] = useState("");
  const [sort, setSort] = useState("row");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const isDemo = Boolean(health?.public_demo);

  async function upload() {
    setBusy(true);
    setError("");
    setData(null);
    try {
      setData(await analyzeBatch(file, mode));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  const rows = (data?.rows || [])
    .filter((r) => !filter || (r.verdict || "Invalid") === filter)
    .sort((a, b) => (sort === "row" ? a.row - b.row : (b.risk_score ?? -1) - (a.risk_score ?? -1)));

  return (
    <div className="space-y-3">
      <div className="panel space-y-2">
        <p className="text-muted">CSV with a column named url. Up to 500 rows and 5 MB.</p>
        {isDemo && (
          <p className="text-muted text-xs">
            Batch CSV upload is disabled in the public demo. Download the template and run locally for batch scans.
          </p>
        )}
        <div className="flex gap-2 flex-wrap items-center">
          <input type="file" accept=".csv" className="field" disabled={isDemo}
            onChange={(e) => setFile(e.target.files[0])} />
          <select className="field" value={mode} disabled={isDemo} onChange={(e) => setMode(e.target.value)}>
            <option value="url_only">URL only</option>
            <option value="url_dns">URL + DNS (slower)</option>
          </select>
          <button className="btn" disabled={isDemo || !file || busy} onClick={upload}>
            {busy ? "Scoring..." : "Upload and check"}
          </button>
          <button className="btn" onClick={() => saveText("template.csv", TEMPLATE)}>Sample template</button>
        </div>
      </div>
      {error && <p className="panel text-bad">{error}</p>}
      {data && (
        <>
          <div className="panel">
            <p className="mb-2"><span className="mono">{data.total}</span> rows checked</p>
            <Bars rows={Object.entries(data.counts).map(([label, value]) => ({ label, value, color: COLORS[label] }))} />
          </div>
          <div className="panel overflow-x-auto">
            <div className="flex gap-2 mb-2">
              <select className="field" value={filter} onChange={(e) => setFilter(e.target.value)}>
                <option value="">All verdicts</option>
                {Object.keys(COLORS).map((v) => <option key={v}>{v}</option>)}
              </select>
              <select className="field" value={sort} onChange={(e) => setSort(e.target.value)}>
                <option value="row">File order</option>
                <option value="risk">Highest risk first</option>
              </select>
              <button className="btn ml-auto" onClick={() => saveText("results.csv", data.csv)}>Export CSV</button>
            </div>
            <table>
              <thead><tr><th>#</th><th>URL</th><th>Verdict</th><th>Score</th></tr></thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.row}>
                    <td className="mono">{r.row}</td>
                    <td className="mono break-all">{defang(r.url)}</td>
                    <td>{r.verdict ? <Verdict value={r.verdict} /> : <span className="text-muted">{r.error}</span>}</td>
                    <td className="mono">{r.risk_score ?? "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
