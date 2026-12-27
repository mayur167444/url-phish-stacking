import { useState } from "react";
import { analyze } from "../api/client.js";
import ScanResult from "../components/ScanResult.jsx";

// phishing-style samples are made up, defanged and on the reserved .test TLD
const SAMPLES = [
  ["https://www.gitam.edu/", "real"],
  ["https://github.com/login", "real"],
  ["hxxp://paypal[.]account-verify[.]test/login/update.php?id=4471", "made up"],
  ["hxxps://sbi-kyc-update[.]test/netbanking/confirm", "made up"],
];

export default function ScanPage() {
  const [url, setUrl] = useState("");
  const [mode, setMode] = useState("url_only");
  const [whois, setWhois] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setError("");
    setResult(null);
    try {
      setResult(await analyze(url, mode, whois && mode === "url_dns"));
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-3">
      <form onSubmit={submit} className="panel space-y-2">
        <label htmlFor="url">Check a URL</label>
        <div className="flex gap-2">
          <input id="url" className="field mono flex-1 min-w-0" value={url} maxLength={2100}
            placeholder="https://example.com/path" onChange={(e) => setUrl(e.target.value)} />
          <button className="btn" disabled={busy || !url.trim()}>
            {busy ? "Checking..." : "Check URL"}
          </button>
        </div>
        <div className="flex gap-4 flex-wrap">
          {[["url_only", "URL only"], ["url_dns", "URL + DNS"]].map(([value, label]) => (
            <label key={value} className="flex gap-1">
              <input type="radio" checked={mode === value} onChange={() => setMode(value)} />
              {label}
            </label>
          ))}
          <label className={`flex gap-1 ${mode !== "url_dns" ? "text-muted" : ""}`}>
            <input type="checkbox" checked={whois} disabled={mode !== "url_dns"}
              onChange={(e) => setWhois(e.target.checked)} />
            Include WHOIS
          </label>
        </div>
        <div className="flex flex-wrap gap-2 text-xs">
          {SAMPLES.map(([sample, kind]) => (
            <button type="button" key={sample} className="btn mono" onClick={() => setUrl(sample)}>
              {sample.length > 44 ? sample.slice(0, 44) + "..." : sample}
              <span className="text-muted"> ({kind})</span>
            </button>
          ))}
        </div>
      </form>
      {error && <p className="panel text-bad">{error}</p>}
      {result && <ScanResult result={result} />}
    </div>
  );
}
