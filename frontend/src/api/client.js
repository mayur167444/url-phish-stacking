export const API = import.meta.env.VITE_API_URL || "http://localhost:8000";

async function request(path, options) {
  let res;
  try {
    res = await fetch(API + path, options);
  } catch {
    throw new Error(`Cannot reach the API at ${API}. Is uvicorn running?`);
  }
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = typeof body.detail === "string" ? body.detail : "Request was not accepted";
    const error = new Error(detail);
    error.status = res.status;
    throw error;
  }
  return body;
}

export const getHealth = () => request("/api/health");
export const getMetrics = () => request("/api/metrics");
export const getScan = (id) => request(`/api/scans/${id}`);
export const deleteScan = (id) => request(`/api/scans/${id}`, { method: "DELETE" });
export const listScans = (params) => request("/api/scans?" + new URLSearchParams(params));
export const exportUrl = API + "/api/export/scans.csv";

export const analyze = (url, mode, enableWhois) =>
  request("/api/analyze", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url, mode, enable_whois: enableWhois }),
  });

export function analyzeBatch(file, mode) {
  const form = new FormData();
  form.append("file", file);
  return request(`/api/analyze/batch?mode=${mode}`, { method: "POST", body: form });
}

export function saveText(name, text) {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([text], { type: "text/csv" }));
  link.download = name;
  link.click();
  URL.revokeObjectURL(link.href);
}

// same rule as ml.url_normalizer.defang: only the scheme and host change
export const defang = (url) =>
  url.replace(/^(http)?(s?:\/\/)?([^/?#]*)/, (_, http, sep = "", host) =>
    (http ? "hxxp" : "") + sep + host.replaceAll(".", "[.]"));
