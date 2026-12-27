export function Bars({ rows, max }) {
  const top = max || Math.max(1, ...rows.map((r) => r.value));
  return (
    <div className="space-y-1">
      {rows.map((row) => (
        <div key={row.label} className="flex items-center gap-2">
          <span className="w-28 text-muted">{row.label}</span>
          <div className="flex-1 bg-page h-3">
            <div className={`h-3 ${row.color || "bg-muted"}`} style={{ width: `${(row.value / top) * 100}%` }} />
          </div>
          <span className="mono w-14 text-right">{row.text ?? row.value}</span>
        </div>
      ))}
    </div>
  );
}

export default function ModelScoresChart({ base, meta }) {
  const rows = [
    ["Random Forest", base.rf],
    ["XGBoost", base.xgb],
    ["LightGBM", base.lgbm],
    ["Stacking meta", meta],
  ].map(([label, value]) => ({
    label,
    value,
    text: value.toFixed(3),
    color: label === "Stacking meta" ? "bg-ink" : "bg-muted",
  }));
  return <Bars rows={rows} max={1} />;
}
