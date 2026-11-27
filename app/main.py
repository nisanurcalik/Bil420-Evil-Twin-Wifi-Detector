"""FastAPI uygulaması — lifespan'da scanner background task'ı başlatır (README §1, §5).

Tek process: uygulama açılırken SQLite şeması kurulur ve seçili backend ile
periyodik tarama döngüsü bir asyncio task olarak çalışır (bloklayan tarama
çağrıları `asyncio.to_thread` ile ayrı thread'de yapılır). Sunucu yalnızca
localhost'a bind edilmelidir (README §10).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

from app import __version__
from app.api import alerts, auth, metrics, networks, survey, trusted, warnings, ws
from app.api.events import hub
from app.auth.security import ALLOWED_ALG
from app.config import get_settings
from app.db import repository
from app.db.schema import get_connection, init_db
from app.detection.engine import DetectionEngine, EngineResult
from app.scanner import build_scanner
from app.scanner.base import ScanResult

log = logging.getLogger("evil_twin")
_DEFAULT_SECRETS = {"", "change-me-in-production"}

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

# Scanner'ın canlı durumu — /api/health burayı okur.
scanner_state: dict = {
    "status": "init",      # init | ok | error
    "backend": None,
    "last_scan_at": None,
    "last_bss_count": None,
    "error": None,
}


def _scan_once(scanner, engine: DetectionEngine, conn) -> tuple[int, ScanResult, EngineResult]:
    """Bloklayan kısım (thread'de): tarama + DB yazma + detection."""
    result = scanner.scan()
    # Aktif survey oturumu varsa gözlemler onunla etiketlenir (README §6).
    scan_id = repository.insert_scan(conn, result, repository.active_survey_tag(conn))
    detection = engine.process(conn, result)
    return scan_id, result, detection


async def _publish(scan_id: int, result: ScanResult, detection: EngineResult) -> None:
    """Tarama sonucunu WebSocket istemcilerine iter (README §5.2)."""
    if result.error:
        await hub.broadcast({"type": "scanner_error", "error": result.error,
                             "at": result.completed_at.isoformat()})
    await hub.broadcast({
        "type": "scan_update",
        "scan_id": scan_id,
        "bss_count": result.bss_count,
        "completed_at": result.completed_at.isoformat(),
        "auto_learned": len(detection.auto_learned),
        "pending": len(detection.pending),
    })
    for alert in detection.alerts:
        await hub.broadcast({"type": "alert", "alert": alert.to_dict()}, user_id=alert.user_id)
    for warning in detection.warnings:
        # Güvenilmeyen SSID uyarıları ortam düzeyinde → tüm kullanıcılara.
        await hub.broadcast({"type": "warning", "warning": warning.to_dict()})


async def _scanner_loop(app: FastAPI) -> None:
    """Her SCAN_INTERVAL_T saniyede bir tarama yapar, engine'e ve DB'ye işler."""
    settings = get_settings()
    scanner = build_scanner(settings)
    engine = DetectionEngine(confirm_n=settings.confirm_n,
                             reappear_after_s=settings.alert_reappear_s)
    scanner_state["backend"] = scanner.name
    conn = get_connection(settings.db_path)
    last_purge = 0.0
    try:
        while True:
            try:
                scan_id, result, detection = await asyncio.to_thread(
                    _scan_once, scanner, engine, conn
                )
                scanner_state.update(
                    status="error" if result.error else "ok",
                    last_scan_at=datetime.now(timezone.utc).isoformat(),
                    last_bss_count=result.bss_count,
                    error=result.error,
                )
                await _publish(scan_id, result, detection)
                if time.monotonic() - last_purge > 3600:
                    last_purge = time.monotonic()
                    await asyncio.to_thread(
                        repository.purge_old_observations, conn,
                        settings.observation_retention_h,
                    )
            except NotImplementedError as exc:
                scanner_state.update(status="error", error=str(exc))
            except Exception as exc:  # noqa: BLE001 — durumu raporla, döngü sürsün
                scanner_state.update(status="error", error=repr(exc))
                log.exception("scanner döngüsü hatası")
                await hub.broadcast({"type": "scanner_error", "error": repr(exc)})
            await asyncio.sleep(settings.scan_interval_t)
    finally:
        conn.close()
        with contextlib.suppress(Exception):
            scanner.close()


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    if settings.jwt_alg != ALLOWED_ALG:
        raise RuntimeError(f"JWT_ALG yalnızca {ALLOWED_ALG} olabilir")
    if settings.jwt_secret in _DEFAULT_SECRETS or len(settings.jwt_secret) < 8:
        log.warning("JWT_SECRET varsayılan/zayıf — .env'de güçlü bir değer verin")
    init_db(settings.db_path)
    conn = get_connection(settings.db_path)
    try:
        # Evaluation araçları (scripts/run_trial.py) T6 için gerçek değerleri buradan okur.
        repository.set_runtime_config(conn, {
            "scan_interval_t": settings.scan_interval_t,
            "confirm_n": settings.confirm_n,
            "scanner_backend": settings.scanner_backend,
            "started_at": repository.now_iso(),
        })
    finally:
        conn.close()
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
        # Dashboard dosyaları her açılışta yeniden doğrulansın: güncellemeden sonra
        # tarayıcı eski app.js'i önbellekten çalıştırmasın (ETag ile 304 döner).
        if request.url.path == "/" or request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-cache"
        return response


app = FastAPI(title="Evil Twin Detector", version=__version__, lifespan=lifespan)
app.add_middleware(SecurityHeadersMiddleware)

# Router'lar (README §5.2)
app.include_router(auth.router)
app.include_router(networks.router)
app.include_router(trusted.router)
app.include_router(alerts.router)
app.include_router(warnings.router)
app.include_router(survey.router)
app.include_router(metrics.router)
app.include_router(ws.router)


@app.get("/api/health")
def health() -> dict:
    """Scanner durumu ve location permission hatasını raporlar (README §5.2).

    Kimlik doğrulama gerektirmez (dashboard login öncesi de durum gösterir);
    tarama verisi içermez.
    """
    return {"version": __version__, "scanner": scanner_state, "ws_clients": hub.count}


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


# Dashboard statik dosyaları (/static/app.js, /static/styles.css)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
