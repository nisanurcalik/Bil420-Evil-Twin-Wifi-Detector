"""Alarm endpoint'leri: list / ack / false-positive / trust-bssid (README §3.2, §5.2)."""

from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api import get_db
from app.auth import CurrentUser, get_current_user
from app.db import repository

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


def _owned(conn: sqlite3.Connection, alert_id: int, user: CurrentUser) -> sqlite3.Row:
    row = repository.get_alert_for_user(conn, alert_id, user.id)
    if row is None:
        raise HTTPException(status_code=404, detail="Alarm bulunamadı")
    return row


@router.get("")
def list_alerts(
    status: str = Query("open", pattern="^(open|acked|false_positive|all)$"),
    conn: sqlite3.Connection = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> dict:
    rows = repository.list_alerts(conn, user.id, None if status == "all" else status)
    return {"alerts": [repository.alert_to_dict(r) for r in rows]}


@router.post("/{alert_id}/ack")
def ack(
    alert_id: int,
    conn: sqlite3.Connection = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> dict:
    _owned(conn, alert_id, user)
    repository.set_alert_status(conn, alert_id, "acked")
    return repository.alert_to_dict(repository.get_alert(conn, alert_id))


@router.post("/{alert_id}/false-positive")
def false_positive(
    alert_id: int,
    conn: sqlite3.Connection = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> dict:
    _owned(conn, alert_id, user)
    repository.set_alert_status(conn, alert_id, "false_positive")
    return repository.alert_to_dict(repository.get_alert(conn, alert_id))


@router.post("/{alert_id}/trust-bssid")
def trust_bssid(
    alert_id: int,
    conn: sqlite3.Connection = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> dict:
    """BSSID'yi `user_trusted` olarak bilinenlere ekler; alarm false_positive olur.

    Yalnızca bu BSSID güvenilir olur — profilin OUI / security type kümeleri
    genişletilmez (aynı üreticiden başka sahte AP'ler hâlâ yakalanır).
    """
    row = _owned(conn, alert_id, user)
    repository.add_known_bssid(
        conn, row["trusted_network_id"], row["bssid"], "user_trusted", repository.now_iso()
    )
    repository.set_alert_status(conn, alert_id, "false_positive")
    return repository.alert_to_dict(repository.get_alert(conn, alert_id))
