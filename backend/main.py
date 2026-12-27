"""uvicorn backend.main:app --reload"""
import logging
import os
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.database import ScanStore
from backend.predictor import Predictor
from backend.routers import analyze, meta, scans
from ml import config
from ml.features_dns import DnsCache

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("api")


def create_app(models_dir=None, db_path=None, resolver=None):
    db_path = db_path or config.DB_PATH
    public_demo = os.getenv("PUBLIC_DEMO", "0").lower() in ("1", "true", "yes")
    rate_limit_per_min = int(os.getenv("RATE_LIMIT_PER_MIN") or "30")

    @asynccontextmanager
    async def lifespan(app):
        app.state.store = ScanStore(db_path)
        app.state.dns_cache = DnsCache(db_path)
        app.state.predictor = Predictor(models_dir, app.state.dns_cache, resolver)
        app.state.predictor.load()
        yield

    app = FastAPI(title="URL phishing check", lifespan=lifespan)
    app.state.public_demo = public_demo

    if public_demo:
        buckets = defaultdict(deque)

        @app.middleware("http")
        async def rate_limit(request: Request, call_next):
            if request.method == "POST" and request.url.path.startswith("/api/analyze"):
                forwarded = request.headers.get("x-forwarded-for", "")
                client_ip = forwarded.split(",")[0].strip() if forwarded else (
                    request.client.host if request.client else "unknown"
                )
                now = time.monotonic()
                if len(buckets) > 5000:
                    stale = [k for k, q in buckets.items() if not q or now - q[-1] > 60]
                    for k in stale:
                        del buckets[k]
                q = buckets[client_ip]
                while q and now - q[0] > 60:
                    q.popleft()
                if len(q) >= rate_limit_per_min:
                    return JSONResponse(
                        {"detail": "Rate limit exceeded. Try again in a minute."},
                        status_code=429,
                    )
                q.append(now)
            return await call_next(request)

    origins = os.getenv("ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=[o.strip() for o in origins.split(",") if o.strip()],
        allow_methods=["GET", "POST"] if public_demo else ["GET", "POST", "DELETE"],
        allow_headers=["Content-Type"],
    )

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        log.error("error on %s", request.url.path, exc_info=exc)
        return JSONResponse({"detail": "Internal error, check the server log"}, status_code=500)

    for module in (analyze, scans, meta):
        app.include_router(module.router)
    return app


app = create_app()
