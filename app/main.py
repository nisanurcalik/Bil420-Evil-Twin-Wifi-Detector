"""FastAPI uygulaması — lifespan'da scanner background task'ı başlatır (README §1, §5).

Tek process: uygulama açılırken SQLite şeması kurulur ve seçili backend ile
periyodik tarama döngüsü bir asyncio task olarak çalışır (bloklayan tarama
çağrıları `asyncio.to_thread` ile ayrı thread'de yapılır). Sunucu yalnızca
localhost'a bind edilmelidir (README §10).
"""

from __future__ import annotations

import asyncio
import contextlib
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

from app import __version__
from app.api import alerts, auth, metrics, networks, survey, trials, trusted, ws
from app.config import get_settings
from app.db import repository
from app.db.schema import get_connection, init_db
from app.scanner import build_scanner

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

# Scanner'ın canlı durumu — /api/health burayı okur.
scanner_state: dict = {
    "status": "init",      # init | ok | error
    "backend": None,
    "last_scan_at": None,
    "last_bss_count": None,
    "error": None,
}


async def _scanner_loop(app: FastAPI) -> None:
    """Her SCAN_INTERVAL_T saniyede bir tarama yapıp DB'ye yazar."""
    settings = get_settings()
    scanner = build_scanner(settings)
    scanner_state["backend"] = scanner.name
    conn = get_connection(settings.db_path)
    try:
        while True:
            try:
                result = await asyncio.to_thread(scanner.scan)
                repository.insert_scan(conn, result)
                scanner_state.update(
                    status="error" if result.error else "ok",
                    last_scan_at=datetime.now(timezone.utc).isoformat(),
                    last_bss_count=result.bss_count,
                    error=result.error,
                )
            except NotImplementedError as exc:
                # Örn. wlanapi backend henüz yok — döngüyü çökertme, durumu bildir.
                scanner_state.update(status="error", error=str(exc))
            except Exception as exc:  # noqa: BLE001 — durumu raporla, döngü sürsün
                scanner_state.update(status="error", error=repr(exc))
            await asyncio.sleep(settings.scan_interval_t)
    finally:
        conn.close()
        with contextlib.suppress(Exception):
            scanner.close()


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    init_db(settings.db_path)
    task = asyncio.create_task(_scanner_loop(app))
    try:
        yield
    finally:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Sıkı CSP + temel güvenlik başlıkları (README §5.3)."""

    async def dispatch(self, request, call_next):
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; img-src 'self' data:; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response


app = FastAPI(title="Evil Twin Detector", version=__version__, lifespan=lifespan)
app.add_middleware(SecurityHeadersMiddleware)

# Router'lar (README §5.2)
app.include_router(auth.router)
app.include_router(networks.router)
app.include_router(trusted.router)
app.include_router(alerts.router)
app.include_router(survey.router)
app.include_router(metrics.router)
app.include_router(trials.router)
app.include_router(ws.router)


@app.get("/api/health")
def health() -> dict:
    """Scanner durumu ve location permission hatasını raporlar (README §5.2)."""
    return {"version": __version__, "scanner": scanner_state}


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


# Dashboard statik dosyaları (/static/app.js, /static/styles.css)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
