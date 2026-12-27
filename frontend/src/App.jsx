import { useEffect, useState } from "react";
import { getHealth } from "./api/client.js";
import Navbar, { PAGES } from "./components/Navbar.jsx";
import BatchPage from "./pages/BatchPage.jsx";
import EvalPage from "./pages/EvalPage.jsx";
import HistoryPage from "./pages/HistoryPage.jsx";
import ScanPage from "./pages/ScanPage.jsx";

const VIEWS = { scan: ScanPage, batch: BatchPage, history: HistoryPage, eval: EvalPage };

const fromHash = () => {
  const id = window.location.hash.slice(1);
  return PAGES.some(([p]) => p === id) ? id : "scan";
};

export default function App() {
  const [page, setPage] = useState(fromHash);
  const [health, setHealth] = useState(null);

  useEffect(() => {
    const onHash = () => setPage(fromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  useEffect(() => {
    getHealth().then(setHealth).catch(() => setHealth(null));
  }, [page]);

  const View = VIEWS[page];
  return (
    <>
      <Navbar page={page} health={health} />
      <main className="max-w-5xl mx-auto px-4 py-4">
        {health && health.loaded_modes.length === 0 && (
          <p className="panel text-warn mb-3">
            Model not trained yet. Run <code className="mono">python -m ml.train</code>, then restart the API.
          </p>
        )}
        <View health={health} />
      </main>
    </>
  );
}
