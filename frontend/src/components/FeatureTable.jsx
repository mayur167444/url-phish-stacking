const TITLES = { lexical: "Lexical", entropy_brand: "Entropy and brand check", dns: "DNS" };

export default function FeatureTable({ groups }) {
  return Object.entries(groups)
    .filter(([, values]) => Object.keys(values).length)
    .map(([group, values]) => (
      <details key={group} className="panel">
        <summary className="cursor-pointer">
          {TITLES[group]} <span className="text-muted mono">({Object.keys(values).length})</span>
        </summary>
        <div className="grid sm:grid-cols-2 gap-x-6 mt-2">
          {Object.entries(values).map(([name, value]) => (
            <div key={name} className="flex justify-between border-b border-line py-0.5 mono text-xs">
              <span className="text-muted">{name}</span>
              <span>{value ?? "n/a"}</span>
            </div>
          ))}
        </div>
      </details>
    ));
}
