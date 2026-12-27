export const PAGES = [
  ["scan", "Scan"],
  ["batch", "Batch CSV"],
  ["history", "History"],
  ["eval", "Evaluation"],
];

export default function Navbar({ page, health }) {
  let status = "API not reachable";
  if (health) {
    status = health.loaded_modes.length
      ? `models: ${health.loaded_modes.join(", ")}${health.public_demo ? " (demo)" : ""}`
      : "Model not trained yet";
  }
  return (
    <header className="border-b border-line bg-panel">
      <div className="max-w-5xl mx-auto px-4 py-2 flex items-center gap-5 flex-wrap">
        <span className="mono">url-phish-stacking</span>
        <nav className="flex gap-4">
          {PAGES.map(([id, label]) => (
            <a key={id} href={`#${id}`} className={page === id ? "underline underline-offset-4" : "text-muted"}>
              {label}
            </a>
          ))}
        </nav>
        <span className="ml-auto text-muted mono text-xs">{status}</span>
      </div>
    </header>
  );
}
