"""Alarm endpoint'leri: list / ack / false-positive / trust-bssid / trust-oui (README §3.2, §5.2)."""

from __future__ import annotations

import json
import sqlite3

from fastapi import APIRouter, Depends, HTTPException, Query

from app.api import get_db
from app.auth import CurrentUser, get_current_user
from app.db import repository
from app.detection.profile import oui_of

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


def only_unknown_oui(reasons: list[str]) -> bool:
    return bool(reasons) and all(r.startswith("unknown_oui") for r in reasons)


@router.post("/{alert_id}/trust-oui")
def trust_oui(
    alert_id: int,
    conn: sqlite3.Connection = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> dict:
    """BSSID'nin üreticisini (OUI) profile ekler (README §3.1).

    Profil "güven" anındaki tek taramadan çıkarıldığı için o an görünmeyen
    meşru bir üretici eksik kalabilir; sonra görülen gerçek AP `unknown_oui`
    alarmı verir. Yalnızca TEK sebebi `unknown_oui` olan alarmlarda izin
    verilir: güvenlik türü düşük ya da LAA ise üreticiye güvenmek bir sahte
    AP'yi aklayabilir. Aynı ağda aynı OUI'den yalnızca bu sebeple açık olan
    diğer alarmlar da kapatılır ve BSSID'leri güvenilir olur.
    """
    row = _owned(conn, alert_id, user)
    if not only_unknown_oui(json.loads(row["reasons"])):
        raise HTTPException(
            status_code=409,
            detail="Üreticiye yalnızca tek sebebi unknown_oui olan alarmlarda güvenilebilir",
        )
    tid = int(row["trusted_network_id"])
    oui = oui_of(row["bssid"])
    ts = repository.now_iso()
    repository.add_trusted_oui(conn, tid, oui)
    resolved = []
    for a in repository.latest_alerts_by_bssid(conn, tid).values():
        if (a["status"] == "open" or a["id"] == alert_id) and oui_of(a["bssid"]) == oui \
                and only_unknown_oui(json.loads(a["reasons"])):
            repository.add_known_bssid(conn, tid, a["bssid"], "user_trusted", ts)
            repository.set_alert_status(conn, int(a["id"]), "false_positive")
            resolved.append(int(a["id"]))
    conn.commit()
    return {"oui": oui, "resolved_alert_ids": sorted(resolved)}
