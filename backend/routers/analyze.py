import csv
import io
import logging

from fastapi import APIRouter, File, HTTPException, Request, UploadFile

from backend.database import to_csv
from backend.predictor import ModelNotReady
from backend.schemas import AnalyzeRequest, AnalyzeResponse, Mode
from ml import config
from ml.url_normalizer import URLError

router = APIRouter(prefix="/api/analyze")
log = logging.getLogger("analyze")

BATCH_COLUMNS = ["row", "url", "verdict", "risk_score", "registrable_domain", "mode_used",
                 "dns_status", "scan_id", "error"]


def run_scan(request, url, mode, enable_whois):
    result = request.app.state.predictor.analyze(url, mode, enable_whois)
    result["scan_id"] = request.app.state.store.add(result)
    log.info("scan id=%s verdict=%s url=%s", result["scan_id"], result["verdict"],
             result["defanged_url"][:200])
    return result


@router.post("", response_model=AnalyzeResponse)
def analyze(body: AnalyzeRequest, request: Request):
    if getattr(request.app.state, "public_demo", False):
        if body.mode != "url_only" or body.enable_whois:
            raise HTTPException(
                403, "Only url_only mode without WHOIS is enabled in the public demo"
            )
    try:
        return run_scan(request, body.url, body.mode, body.enable_whois)
    except URLError as exc:
        raise HTTPException(422, str(exc))
    except ModelNotReady as exc:
        raise HTTPException(503, str(exc))


def read_urls(data):
    try:
        text = data.decode("utf-8-sig")
        rows = list(csv.reader(io.StringIO(text)))
    except (UnicodeDecodeError, csv.Error):
        raise HTTPException(400, "File is not a readable UTF-8 CSV")
    if not rows:
        raise HTTPException(400, "CSV is empty")
    header = [h.strip().lower() for h in rows[0]]
    if "url" not in header:
        raise HTTPException(400, "CSV needs a column named url")
    col = header.index("url")
    urls = [row[col].strip() for row in rows[1:] if len(row) > col and row[col].strip()]
    if not urls:
        raise HTTPException(400, "No URLs found in the url column")
    if len(urls) > config.MAX_CSV_ROWS:
        raise HTTPException(400, f"Too many rows ({len(urls)}). Limit is {config.MAX_CSV_ROWS}")
    return urls


@router.post("/batch")
def analyze_batch(request: Request, file: UploadFile = File(...), mode: Mode = "url_only"):
    if getattr(request.app.state, "public_demo", False):
        raise HTTPException(403, "Batch CSV upload is disabled in the public demo")
    data = file.file.read(config.MAX_CSV_BYTES + 1)
    if len(data) > config.MAX_CSV_BYTES:
        raise HTTPException(413, "File is larger than 5 MB")

    rows = []
    counts = {"Authentic": 0, "Suspicious": 0, "Phishing": 0, "Invalid": 0}
    for number, url in enumerate(read_urls(data), 1):
        try:
            result = run_scan(request, url, mode, False)
        except URLError as exc:
            counts["Invalid"] += 1
            rows.append({"row": number, "url": url[:300], "error": str(exc)})
            continue
        except ModelNotReady as exc:
            raise HTTPException(503, str(exc))
        counts[result["verdict"]] += 1
        rows.append({"row": number, **{k: result[k] for k in BATCH_COLUMNS[1:-1]}})
    return {"total": len(rows), "counts": counts, "rows": rows,
            "csv": to_csv(rows, BATCH_COLUMNS)}
