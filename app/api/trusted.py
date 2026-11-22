"""Trusted network yönetimi (README §3.1, §5.2)."""

from __future__ import annotations

import json
import sqlite3

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.api import get_db
from app.auth import CurrentUser, get_current_user
from app.db import repository
from app.detection.profile import SEVERITY_MEDIUM, build_profile

router = APIRouter(prefix="/api/trusted", tags=["trusted"])


class TrustBody(BaseModel):
    ssid: str = Field(min_length=1, max_length=64)


def trusted_to_dict(conn: sqlite3.Connection, row: sqlite3.Row) -> dict:
    tid = row["id"]
    return {
        "id": tid,
        "ssid": row["ssid"],
        "ouis": json.loads(row["ouis"]),
        "security_types": json.loads(row["security_types"]),
        "sibling_ssids": json.loads(row["sibling_ssids"]),
        "allow_laa": bool(row["allow_laa"]),
        "bands": json.loads(row["bands"]),
        "created_at": row["created_at"],
        "known_bssids": [dict(r) for r in repository.known_bssids(conn, tid)],
        "pending_bssids": [dict(r) for r in repository.list_pending(conn, tid)],
    }


def _owned(conn: sqlite3.Connection, trusted_id: int, user: CurrentUser) -> sqlite3.Row:
    row = repository.get_trusted(conn, trusted_id)
    if row is None or row["user_id"] != user.id:
        raise HTTPException(status_code=404, detail="Trusted ağ bulunamadı")
    return row


@router.get("")
def list_trusted(
    conn: sqlite3.Connection = Depends(get_db), user: CurrentUser = Depends(get_current_user)
) -> dict:
    return {"trusted": [trusted_to_dict(conn, r) for r in repository.list_trusted(conn, user.id)]}


@router.post("", status_code=status.HTTP_201_CREATED)
def add_trusted(
    body: TrustBody,
    conn: sqlite3.Connection = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> dict:
    """O an görünür BSSID'lerden profil çıkarıp SSID'yi güvenilir yapar (README §3.1).

    "O an" = hatasız son tarama. Son BSSID_EXPIRE penceresi kullanılmaz: birkaç
    dakika önce görülmüş bir sahte AP profile sızmasın.
    """
    if repository.find_trusted_by_ssid(conn, user.id, body.ssid) is not None:
        raise HTTPException(status_code=409, detail="Bu SSID zaten güvenilir listede")
    scan_id = repository.latest_ok_scan_id(conn)
    visible = repository.observations_for_scan(conn, scan_id) if scan_id else []
    try:
        profile = build_profile(body.ssid, visible)
    except ValueError:
        raise HTTPException(
            status_code=404, detail="SSID şu an görünmüyor; profil çıkarılamadı"
        ) from None
    tid = repository.insert_trusted(conn, user.id, profile)
    return trusted_to_dict(conn, repository.get_trusted(conn, tid))


@router.delete("/{trusted_id}")
def delete_trusted(
    trusted_id: int,
    conn: sqlite3.Connection = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> dict:
    _owned(conn, trusted_id, user)
    repository.delete_trusted(conn, trusted_id)
    return {"deleted": trusted_id}


@router.delete("/{trusted_id}/bssids/{bssid}")
def revoke_bssid(
    trusted_id: int,
    bssid: str,
    conn: sqlite3.Connection = Depends(get_db),
    user: CurrentUser = Depends(get_current_user),
) -> dict:
    """Bilinen bir BSSID'nin güvenini geri alır (README §3.2 "kullanıcı geri alabilir").

    BSSID listeden çıkarılır ve açık bir MEDIUM alarm kaydedilir; böylece bir
    sonraki taramada sessizce yeniden öğrenilmez (dedup) ve alarm panelinde görünür.
    """
    row = _owned(conn, trusted_id, user)
    bssid = bssid.lower()
    removed = repository.remove_known_bssid(conn, trusted_id, bssid)
    if removed is None:
        raise HTTPException(status_code=404, detail="BSSID bu ağın bilinenleri arasında yok")
    ts = repository.now_iso()
    reason = f"user_revoked: kullanıcı {removed['source']} BSSID'nin güvenini geri aldı"
    existing = repository.latest_alert_for_bssid(conn, trusted_id, bssid)
    if existing is None:
        alert_id = repository.insert_alert(
            conn, trusted_id, row["ssid"], bssid, SEVERITY_MEDIUM, [reason], ts, ts,
        )
    else:
        # Dedup: aynı BSSID için ikinci alarm üretilmez; eski alarm (örn. daha önce
        # "BSSID'ye güven" ile kapatılmış) yeniden açılır ve sebep eklenir.
        alert_id = int(existing["id"])
        repository.reopen_alert(conn, alert_id, reason, ts)
    conn.commit()
    return {"revoked": bssid, "alert_id": alert_id}
