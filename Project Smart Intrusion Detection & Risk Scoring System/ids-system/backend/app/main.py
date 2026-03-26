"""
Smart Intrusion Detection & Risk Scoring — FastAPI application entrypoint.
"""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session

from app.database import check_mysql_connection, get_db, init_db
from app.routers import alerts, dashboard
from app.schemas import HealthOut, ReloadResult
from app.services import log_watcher
from app.utils import config

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

_frontend_root = Path(__file__).resolve().parent.parent.parent / "frontend"


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    if os.getenv("ENABLE_EVE_WATCHER", "").lower() in ("1", "true", "yes"):
        log_watcher.start_background_watcher(interval_sec=5.0)
        logger.info("Eve file watcher enabled")
    yield
    log_watcher.stop_background_watcher()


app = FastAPI(title=config.API_TITLE, version=config.API_VERSION, lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(alerts.router)
app.include_router(dashboard.router)


@app.get("/health", response_model=HealthOut, tags=["system"])
def health() -> HealthOut:
    chk = check_mysql_connection()
    ok = chk.get("mysql") == "connected"
    return HealthOut(
        status="ok" if ok else "degraded",
        service="ids-risk-api",
        version=config.API_VERSION,
        mysql=str(chk.get("mysql", "unknown")),
        mysql_database=config.MYSQL_DB if ok else "",
        mysql_detail=None if ok else str(chk.get("detail", "")),
    )


@app.post("/logs/reload", response_model=ReloadResult, tags=["logs"])
def reload_logs(db: Session = Depends(get_db)) -> ReloadResult:
    """Re-parse the full Suricata eve.json from disk and upsert new rows."""
    processed, inserted, dups, errors = log_watcher.reload_full_eve(db)
    msg = (
        f"Processed {processed} lines, inserted {inserted}, "
        f"skipped {dups} duplicates, {errors} errors."
    )
    return ReloadResult(
        processed_lines=processed,
        inserted=inserted,
        skipped_duplicates=dups,
        errors=errors,
        message=msg,
    )


@app.post("/logs/tail", response_model=ReloadResult, tags=["logs"])
def tail_logs(db: Session = Depends(get_db)) -> ReloadResult:
    """Ingest only new lines after the last saved file offset (for live tailing)."""
    processed, inserted, dups, errors = log_watcher.tail_new_lines(db)
    msg = f"Tail: {processed} lines, {inserted} new, {dups} dupes, {errors} errors."
    return ReloadResult(
        processed_lines=processed,
        inserted=inserted,
        skipped_duplicates=dups,
        errors=errors,
        message=msg,
    )


# Static frontend
if _frontend_root.is_dir():
    app.mount("/static", StaticFiles(directory=str(_frontend_root / "assets")), name="static")

    @app.get("/", include_in_schema=False)
    async def root_index():
        return FileResponse(_frontend_root / "index.html")

    @app.get("/dashboard.html", include_in_schema=False)
    async def page_dashboard():
        return FileResponse(_frontend_root / "dashboard.html")

    @app.get("/alerts.html", include_in_schema=False)
    async def page_alerts():
        return FileResponse(_frontend_root / "alerts.html")


def run_dev():
    """Entry point for `python -m app.main` style runs."""
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=False,
    )


if __name__ == "__main__":
    run_dev()
