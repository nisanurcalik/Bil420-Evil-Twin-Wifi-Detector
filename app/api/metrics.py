"""GET /api/metrics — scan sayısı, ort. scan süresi, alarm/saat (README §5.2, §7).

Faz 1'de scan sayısı çalışır; latency/alarm metrikleri Faz 7'de eklenir.
"""

from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends

from app.api import get_db
from app.db import repository

router = APIRouter(prefix="/api", tags=["metrics"])


@router.get("/metrics")
def metrics(conn: sqlite3.Connection = Depends(get_db)) -> dict:
    return {
        "scan_count": repository.scan_count(conn),
        "avg_scan_duration_sec": None,   # TODO(Faz 7)
        "alerts_per_hour": None,         # TODO(Faz 7)
    }
