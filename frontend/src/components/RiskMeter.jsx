export const VERDICT_COLOR = {
  Authentic: "text-safe",
  Suspicious: "text-warn",
  Phishing: "text-bad",
  Invalid: "text-muted",
};

export function Verdict({ value }) {
  return (
    <span className={`border border-current rounded px-2 text-xs ${VERDICT_COLOR[value]}`}>{value}</span>
  );
}

// the two tick marks are the thresholds picked on the validation split
export default function RiskMeter({ score, verdict, thresholds }) {
  const fill = { Authentic: "bg-safe", Suspicious: "bg-warn", Phishing: "bg-bad" }[verdict];
  return (
    <div className="flex items-center gap-3">
      <span className={`mono text-3xl ${VERDICT_COLOR[verdict]}`}>{score}</span>
      <div className="relative h-2 flex-1 bg-line">
        <div className={`h-2 ${fill}`} style={{ width: `${score}%` }} />
        {[thresholds.low, thresholds.high].map((t, i) => (
          <div key={i} className="absolute -top-1 h-4 w-px bg-muted" style={{ left: `${t * 100}%` }} />
        ))}
      </div>
    </div>
  );
}
