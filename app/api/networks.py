"""GET /api/networks — son taramadaki aktif ağlar, SSID'ye göre gruplu (README §5.2)."""

from __future__ import annotations

import sqlite3

from fastapi import APIRouter, Depends

from app.api import get_db
from app.db import repository

router = APIRouter(prefix="/api", tags=["networks"])


@router.get("/networks")
def list_networks(conn: sqlite3.Connection = Depends(get_db)) -> dict:
    """En son taramanın gözlemlerini SSID gruplarına ayırıp döndürür."""
    scan_id = repository.latest_scan_id(conn)
    if scan_id is None:
        return {"scan_id": None, "networks": []}

    groups: dict[str, list[dict]] = {}
    for row in repository.observations_for_scan(conn, scan_id):
        entry = {
            "bssid": row["bssid"],
            "rssi": row["rssi"],
            "channel": row["channel"],
            "band": row["band"],
            "security_type": row["security_type"],
            "cipher": row["cipher"],
            "pmf": row["pmf"],
            "is_laa": bool(row["is_laa"]),
        }
        groups.setdefault(row["ssid"], []).append(entry)

    networks = [
        {"ssid": ssid, "bssids": bssids} for ssid, bssids in sorted(groups.items())
    ]
    return {"scan_id": scan_id, "networks": networks}
