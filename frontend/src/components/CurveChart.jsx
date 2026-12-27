const STROKES = ["#8b939c", "#6c8ebf", "#4f9d69", "#c99a3a", "#a77fb5", "#e4e6e8"];

export default function CurveChart({ title, series, xLabel, yLabel }) {
  const x = (v) => 30 + v * 260;
  const y = (v) => 270 - v * 260;
  return (
    <div className="panel">
      <h3>{title}</h3>
      <svg viewBox="0 0 300 300" className="w-full max-w-sm" role="img" aria-label={title}>
        {[0, 0.5, 1].map((t) => (
          <g key={t} stroke="#2a2f36">
            <line x1={x(0)} x2={x(1)} y1={y(t)} y2={y(t)} />
            <line x1={x(t)} x2={x(t)} y1={y(0)} y2={y(1)} />
            <text x={x(t)} y="283" fill="#8b939c" stroke="none" fontSize="9" textAnchor="middle">{t}</text>
            <text x="24" y={y(t) + 3} fill="#8b939c" stroke="none" fontSize="9" textAnchor="end">{t}</text>
          </g>
        ))}
        {series.map((s, i) => (
          <polyline key={s.name} fill="none" stroke={STROKES[i]} strokeWidth="1.5"
            points={s.x.map((v, j) => `${x(v)},${y(s.y[j])}`).join(" ")} />
        ))}
        <text x="160" y="297" fill="#8b939c" fontSize="9" textAnchor="middle">{xLabel}</text>
        <text transform="translate(8 140) rotate(-90)" fill="#8b939c" fontSize="9" textAnchor="middle">{yLabel}</text>
      </svg>
      <div className="flex flex-wrap gap-x-3 text-xs">
        {series.map((s, i) => (
          <span key={s.name} style={{ color: STROKES[i] }}>{s.name}</span>
        ))}
      </div>
    </div>
  );
}
