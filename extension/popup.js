const out = document.getElementById("out");

document.getElementById("check").addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.url || !/^https?:/.test(tab.url)) {
    out.textContent = "Only http and https pages can be checked.";
    return;
  }
  out.textContent = "Checking...";
  try {
    const res = await fetch("http://localhost:8000/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: tab.url, mode: "url_only" }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail);
    const note = data.is_synthetic_smoke_test ? "\nTest model, ignore this result." : "";
    out.textContent = `${data.verdict} (${data.risk_score}/100)\n${data.defanged_url}${note}`;
  } catch (err) {
    out.textContent = err.message || "Could not reach the local API.";
  }
});
