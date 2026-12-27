import { useCallback, useEffect, useState } from "react";
import { defang, deleteScan, exportUrl, getScan, listScans } from "../api/client.js";
import { Verdict } from "../components/RiskMeter.jsx";
import ScanResult from "../components/ScanResult.jsx";

const PAGE_SIZE = 20;

export default function HistoryPage() {
  const [data, setData] = useState({ total: 0, items: [] });
  const [search, setSearch] = useState("");
  const [verdict, setVerdict] = useState("");
  const [offset, setOffset] = useState(0);
  const [detail, setDetail] = useState(null);
  const [error, setError] = useState("");

  const load = useCallback(() => {
    const params = { limit: PAGE_SIZE, offset };
    if (search) params.search = search;
    if (verdict) params.verdict = verdict;
    listScans(params)
      .then((d) => { setData(d); setError(""); })
      .catch((e) => setError(e.message));
  }, [search, verdict, offset]);

  useEffect(load, [load]);

  async function remove(event, id) {
    event.stopPropagation();
    if (!window.confirm(`Delete scan ${id}?`)) return;
    try {
      await deleteScan(id);
      if (detail?.scan_id === id) setDetail(null);
      load();
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <div className="space-y-3">
      <div className="panel overflow-x-auto">
        <div className="flex gap-2 mb-2 flex-wrap">
          <input className="field" placeholder="Search URL" value={search}
            onChange={(e) => { setSearch(e.target.value); setOffset(0); }} />
          <select className="field" value={verdict} onChange={(e) => { setVerdict(e.target.value); setOffset(0); }}>
            <option value="">All verdicts</option>
            <option>Authentic</option>
            <option>Suspicious</option>
            <option>Phishing</option>
          </select>
          <a className="btn ml-auto" href={exportUrl}>Export CSV</a>
        </div>
        {error && <p className="text-bad">{error}</p>}
        {!error && data.total === 0 ? (
          <p className="text-muted">No scans yet</p>
        ) : (
          <table>
            <thead><tr><th>Time</th><th>URL</th><th>Verdict</th><th>Score</th><th>Mode</th><th /></tr></thead>
            <tbody>
              {data.items.map((s) => (
                <tr key={s.id} className="cursor-pointer hover:bg-page"
                  onClick={() => getScan(s.id).then(setDetail).catch((e) => setError(e.message))}>
                  <td className="mono text-xs whitespace-nowrap">{new Date(s.timestamp).toLocaleString()}</td>
                  <td className="mono break-all">{defang(s.url)}</td>
                  <td><Verdict value={s.verdict} /></td>
                  <td className="mono">{s.risk_score}</td>
                  <td className="mono text-xs">{s.mode_used}</td>
                  <td><button className="text-muted underline cursor-pointer" onClick={(e) => remove(e, s.id)}>delete</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <div className="flex gap-2 items-center mt-2">
          <button className="btn" disabled={offset === 0} onClick={() => setOffset(offset - PAGE_SIZE)}>Previous</button>
          <button className="btn" disabled={offset + PAGE_SIZE >= data.total} onClick={() => setOffset(offset + PAGE_SIZE)}>Next</button>
          <span className="text-muted mono">{data.total} total</span>
        </div>
      </div>
      {detail && (
        <div className="space-y-2">
          <button className="btn" onClick={() => setDetail(null)}>Close scan {detail.scan_id}</button>
          <ScanResult result={detail} />
        </div>
      )}
    </div>
  );
}
