from fastapi import APIRouter, HTTPException, Request

from ml.feature_pipeline import SCHEMA

router = APIRouter(prefix="/api")


@router.get("/health")
def health(request: Request):
    predictor = request.app.state.predictor
    return {"status": "ok", "loaded_modes": list(predictor.bundles),
            "schema_version": SCHEMA["version"],
            "is_synthetic_smoke_test": predictor.is_synthetic,
            "dns_cache_rows": request.app.state.dns_cache.stats()["rows"],
            "public_demo": bool(getattr(request.app.state, "public_demo", False))}


@router.get("/metrics")
def metrics(request: Request):
    data = request.app.state.predictor.metrics()
    if data is None:
        raise HTTPException(404, "Model not trained yet. Run: python -m ml.train")
    return data


@router.get("/dns-cache/stats")
def cache_stats(request: Request):
    return request.app.state.dns_cache.stats()


@router.post("/dns-cache/clear")
def cache_clear(request: Request):
    if getattr(request.app.state, "public_demo", False):
        raise HTTPException(403, "Disabled in the public demo")
    return {"cleared": request.app.state.dns_cache.clear()}
