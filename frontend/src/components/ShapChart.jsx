export default function ShapChart({ reasons }) {
  if (!reasons.length) return <p className="text-muted">No feature stood out.</p>;
  const top = Math.max(...reasons.map((r) => Math.abs(r.contribution)));
  return (
    <div className="space-y-1">
      <div className="flex text-xs text-muted">
        <span className="w-64" />
        <span className="flex-1 text-right pr-2">lowers risk</span>
        <span className="flex-1 pl-2">raises risk</span>
        <span className="w-16" />
      </div>
      {reasons.map((r) => {
        const width = `${(Math.abs(r.contribution) / top) * 100}%`;
        const up = r.direction === "raises";
        return (
          <div key={r.feature} className="flex items-center">
            <span className="w-64 truncate" title={r.feature}>
              {r.description} <span className="mono text-muted">= {r.value ?? "n/a"}</span>
            </span>
            <div className="flex-1 flex justify-end border-r border-line h-3">
              {!up && <div className="h-3 bg-safe" style={{ width }} />}
            </div>
            <div className="flex-1 h-3">{up && <div className="h-3 bg-bad" style={{ width }} />}</div>
            <span className="mono w-16 text-right">
              {up ? "+" : ""}
              {r.contribution.toFixed(3)}
            </span>
          </div>
        );
      })}
    </div>
  );
}
