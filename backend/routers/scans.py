from typing import Literal

from fastapi import APIRouter, HTTPException, Query, Request, Response

from backend.database import COLUMNS, to_csv

router = APIRouter(prefix="/api")


@router.get("/scans")
def list_scans(request: Request,
               limit: int = Query(25, ge=1, le=200),
               offset: int = Query(0, ge=0),
               verdict: Literal["Authentic", "Suspicious", "Phishing"] | None = None,
               search: str | None = Query(None, max_length=200)):
    total, items = request.app.state.store.list(limit, offset, verdict, search)
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@router.get("/scans/{scan_id}")
def get_scan(scan_id: int, request: Request):
    scan = request.app.state.store.get(scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return scan


@router.delete("/scans/{scan_id}")
def delete_scan(scan_id: int, request: Request):
    if getattr(request.app.state, "public_demo", False):
        raise HTTPException(403, "Disabled in the public demo")
    if not request.app.state.store.delete(scan_id):
        raise HTTPException(404, "Scan not found")
    return {"deleted": scan_id}


@router.get("/export/scans.csv")
def export_scans(request: Request):
    if getattr(request.app.state, "public_demo", False):
        raise HTTPException(403, "CSV export is disabled in the public demo")
    body = to_csv(request.app.state.store.all_rows(), COLUMNS)
    return Response(body, media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="scans.csv"'})
