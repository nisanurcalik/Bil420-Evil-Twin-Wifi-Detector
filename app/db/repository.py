"""DB erişim fonksiyonları (README §4). Faz 1 için scan/observation yazma+okuma."""

from __future__ import annotations

import sqlite3

from app.scanner.base import ScanResult


def insert_scan(conn: sqlite3.Connection, result: ScanResult) -> int:
    """Bir ScanResult'ı `scans` + `observations` tablolarına yazar, scan_id döner."""
    cur = conn.execute(
        "INSERT INTO scans (requested_at, completed_at, backend, bss_count, error) "
        "VALUES (?, ?, ?, ?, ?)",
        (
            result.requested_at.isoformat(),
            result.completed_at.isoformat(),
            result.backend,
            result.bss_count,
            result.error,
        ),
    )
    scan_id = int(cur.lastrowid)
    conn.executemany(
        "INSERT INTO observations "
        "(scan_id, ssid, bssid, rssi, channel, band, security_type, cipher, pmf, is_laa) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                scan_id, o.ssid, o.bssid, o.rssi, o.channel, o.band,
                o.security_type, o.cipher, o.pmf, int(o.is_laa),
            )
            for o in result.observations
        ],
    )
    conn.commit()
    return scan_id


def latest_scan_id(conn: sqlite3.Connection) -> int | None:
    row = conn.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    return int(row["id"]) if row else None


def observations_for_scan(conn: sqlite3.Connection, scan_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT ssid, bssid, rssi, channel, band, security_type, cipher, pmf, is_laa "
        "FROM observations WHERE scan_id = ? ORDER BY ssid, rssi DESC",
        (scan_id,),
    ).fetchall()


def scan_count(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT COUNT(*) AS c FROM scans").fetchone()["c"])
