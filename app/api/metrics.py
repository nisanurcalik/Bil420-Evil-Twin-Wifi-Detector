"""GET /api/metrics — scan sayısı, ort. scan süresi, alarm/saat (README §5.2, §7).

Detection latency / detection rate gibi evaluation metrikleri Faz 7'de
(`scripts/eval_report.py`) hesaplanır.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends

from app.api import get_db
from app.auth import CurrentUser, get_current_user
from app.db import repository

router = APIRouter(prefix="/api", tags=["metrics"])


@router.get("/metrics")
def metrics(
    conn: sqlite3.Connection = Depends(get_db), user: CurrentUser = Depends(get_current_user)
) -> dict:
    stats = repository.scan_stats(conn)
    hour_ago = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    auto = conn.execute(
        "SELECT COUNT(*) AS c FROM known_bssids k JOIN trusted_networks t "
        "ON t.id = k.trusted_network_id WHERE t.user_id = ? AND k.source = 'auto_learned'",
        (user.id,),
    ).fetchone()["c"]
    return {
        **stats,
        "alerts_last_hour": repository.alert_count_since(conn, user.id, hour_ago),
        "auto_learned_count": int(auto),
    }
