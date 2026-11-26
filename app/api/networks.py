"""GET /api/networks — aktif ağlar, SSID'ye göre gruplu (README §3.3, §5.2, §5.3).

Son BSSID_EXPIRE saniyede görülen her BSSID'nin en güncel gözlemi döner.
Kullanıcının trusted ağları için her BSSID'ye durum eklenir:
known (initial/auto_learned/user_trusted) | pending | alert.
"""

from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends

from app.api import get_db
from app.auth import CurrentUser, get_current_user
from app.config import get_settings
from app.db import repository

router = APIRouter(prefix="/api", tags=["networks"])


@router.get("/networks")
def list_networks(
    conn: sqlite3.Connection = Depends(get_db), user: CurrentUser = Depends(get_current_user)
) -> dict:
    trusted = {r["ssid"]: r for r in repository.list_trusted(conn, user.id)}
    user_alerts = repository.list_alerts(conn, user.id, None)
    annotations: dict[str, dict[str, dict]] = {}
    for ssid, row in trusted.items():
        tid = row["id"]
        ann: dict[str, dict] = {}
        for k in repository.known_bssids(conn, tid):
            ann[k["bssid"]] = {"state": "known", "source": k["source"]}
        for p in repository.list_pending(conn, tid):
            ann[p["bssid"]] = {"state": "pending", "consecutive_seen": p["consecutive_seen"]}
        for a in user_alerts:   # en yeni önce → BSSID başına ilk görülen alarm
            if a["trusted_network_id"] != tid:
                continue
            cur = ann.get(a["bssid"])
            # Bilinen bir BSSID'nin alarmı (kopyalama) "known" etiketini ezer; ancak
            # "BSSID'ye güven" ile kapatılmış (false_positive) alarm known'u ezmez.
            if cur is None or (cur["state"] == "known" and a["status"] != "false_positive"):
                ann[a["bssid"]] = {"state": "alert", "severity": a["severity"],
                                   "alert_status": a["status"], "alert_id": a["id"]}
        annotations[ssid] = ann
    warnings = {w["ssid"]: w for w in repository.list_warnings(conn, "open")}

    latest_ok = repository.latest_ok_scan_id(conn)
    latest_at = None
    if latest_ok is not None:
        latest_at = conn.execute(
            "SELECT completed_at FROM scans WHERE id = ?", (latest_ok,)
        ).fetchone()["completed_at"]

    groups: dict[str, list[dict]] = {}
    for row in repository.recent_observations(conn, get_settings().bssid_expire):
        entry = {
            "bssid": row["bssid"],
            "rssi": row["rssi"],
            "channel": row["channel"],
            "band": row["band"],
            "security_type": row["security_type"],
            "cipher": row["cipher"],
            "pmf": row["pmf"],
            "is_laa": bool(row["is_laa"]),
            "last_seen": row["last_seen"],
            # Son taramada yok ama BSSID_EXPIRE penceresinde → "eski" (soluk gösterilir)
            "stale": row["last_seen"] != latest_at,
        }
        ssid = row["ssid"] or ""
        if ssid in annotations:
            entry["status"] = annotations[ssid].get(row["bssid"], {"state": "new"})
        groups.setdefault(ssid, []).append(entry)

    networks = [
        {
            "ssid": ssid,
            "trusted_id": trusted[ssid]["id"] if ssid in trusted else None,
            "warning_id": warnings[ssid]["id"] if ssid in warnings else None,
            "bssids": bssids,
        }
        for ssid, bssids in sorted(groups.items())
    ]
    return {"scan_id": repository.latest_scan_id(conn), "networks": networks}
