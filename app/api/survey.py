"""Security survey endpoint'leri (README §6).

Oturum akışı: kullanıcı bir konum adıyla oturum başlatır → scanner döngüsü
o sürede gelen gözlemleri oturum etiketiyle kaydeder → oturum bitirilir.
Aynı anda tek aktif oturum olabilir (tek Wi-Fi adaptörü).
"""

from __future__ import annotations

import re
import sqlite3
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.api import get_db
from app.auth import CurrentUser, get_current_user
from app.config import get_settings
from app.db import repository
from app.survey import aggregation

router = APIRouter(prefix="/api/survey", tags=["survey"])


class SessionBody(BaseModel):
    name: str = Field(min_length=1, max_length=64)


def session_to_dict(row: sqlite3.Row) -> dict:
    keys = row.keys()
    return {
        "id": row["id"],
        "name": row["name"],
        "started_at": row["started_at"],
        "ended_at": row["ended_at"],
        "active": row["ended_at"] is None,
        "scan_count": row["scan_count"] if "scan_count" in keys else None,
        "bssid_count": row["bssid_count"] if "bssid_count" in keys else None,
    }


def _owned(conn: sqlite3.Connection, session_id: int, user: CurrentUser) -> sqlite3.Row:
    row = repository.get_survey_session(conn, session_id)
    if row is None or row["user_id"] != user.id:
        raise HTTPException(status_code=404, detail="Survey oturumu bulunamadı")
    return row


@router.get("")
def survey(
    session: str = Query("all", max_length=16, description="all | live | <oturum id>"),
    format: str = Query("json", pattern="^(json|csv)$"),
    conn: sqlite3.Connection = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
):
    """Security type dağılımı (README §6).

    - `all`: kullanıcının tüm oturumları birlikte
    - `live`: son BSSID_EXPIRE penceresindeki taramalar (oturumdan bağımsız, anlık)
    - `<id>`: tek oturum
    """
    since = None
    if session == "all":
        ids: list[str] | None = [str(r["id"]) for r in repository.list_survey_sessions(conn, user.id)]
        label = "all"
    elif session == "live":
        ids = None
        since = (datetime.now(timezone.utc)
                 - timedelta(seconds=get_settings().bssid_expire)).isoformat()
        label = "live"
    elif session.isdigit():
        row = _owned(conn, int(session), user)
        ids = [str(row["id"])]
        label = str(row["id"])
    else:
        raise HTTPException(status_code=422, detail="session: all, live veya oturum id olmalı")

    if format == "csv":
        body = aggregation.to_csv(aggregation.bssid_rows(conn, ids, since))
        safe = re.sub(r"[^A-Za-z0-9_-]", "", label)
        return Response(
            content=body,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="survey-{safe}.csv"'},
        )
    return {"session": label, **aggregation.summarize(conn, ids, since)}


@router.get("/sessions")
def list_sessions(
    conn: sqlite3.Connection = Depends(get_db), user: CurrentUser = Depends(get_current_user)
) -> dict:
    active = repository.active_survey_session(conn)
    return {
        "sessions": [session_to_dict(r) for r in repository.list_survey_sessions(conn, user.id)],
        # Başka kullanıcının aktif oturumu varsa yalnızca varlığı bildirilir.
        "active_id": active["id"] if active and active["user_id"] == user.id else None,
        "busy": active is not None and active["user_id"] != user.id,
    }


@router.post("/sessions", status_code=status.HTTP_201_CREATED)
def start_session(
    body: SessionBody,
    conn: sqlite3.Connection = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> dict:
    if repository.active_survey_session(conn) is not None:
        raise HTTPException(status_code=409, detail="Zaten aktif bir survey oturumu var")
    sid = repository.create_survey_session(conn, user.id, body.name.strip() or body.name)
    return session_to_dict(repository.get_survey_session(conn, sid))


@router.post("/sessions/{session_id}/stop")
def stop_session(
    session_id: int,
    conn: sqlite3.Connection = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> dict:
    _owned(conn, session_id, user)
    repository.end_survey_session(conn, session_id)
    return session_to_dict(repository.get_survey_session(conn, session_id))


@router.delete("/sessions/{session_id}")
def delete_session(
    session_id: int,
    conn: sqlite3.Connection = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> dict:
    _owned(conn, session_id, user)
    repository.delete_survey_session(conn, session_id)
    return {"deleted": session_id}
