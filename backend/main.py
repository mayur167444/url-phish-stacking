"""uvicorn backend.main:app --reload"""
import logging
import os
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

    @asynccontextmanager
    async def lifespan(app):
        app.state.store = ScanStore(db_path)
        app.state.dns_cache = DnsCache(db_path)
        app.state.predictor = Predictor(models_dir, app.state.dns_cache, resolver)
        app.state.predictor.load()
        yield

    app = FastAPI(title="URL phishing check", lifespan=lifespan)
    origins = os.getenv("ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
    app.add_middleware(CORSMiddleware,
                       allow_origins=[o.strip() for o in origins.split(",") if o.strip()],
                       allow_methods=["GET", "POST", "DELETE"], allow_headers=["Content-Type"])

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception):
        log.error("error on %s", request.url.path, exc_info=exc)
        return JSONResponse({"detail": "Internal error, check the server log"}, status_code=500)

    for module in (analyze, scans, meta):
        app.include_router(module.router)
    return app


app = create_app()
