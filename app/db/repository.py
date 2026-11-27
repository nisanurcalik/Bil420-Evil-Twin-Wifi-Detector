"""DB erişim fonksiyonları (README §4).

Tüm zaman damgaları Python tarafında ISO-8601 (UTC, `+00:00`) olarak yazılır;
SQLite'ın `datetime('now')` varsayılanlarına güvenilmez (biçim farkı).
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

from app.detection.profile import TrustedProfile
from app.scanner.base import ScanResult


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# --------------------------------------------------------------------------- runtime config


def set_runtime_config(conn: sqlite3.Connection, values: dict) -> None:
    """Çalışan sunucunun ayarlarını yazar (evaluation araçları gerçek değeri okusun)."""
    ts = now_iso()
    conn.executemany(
        "INSERT INTO runtime_config (key, value, updated_at) VALUES (?, ?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
        [(k, str(v), ts) for k, v in values.items()],
    )
    conn.commit()


def get_runtime_config(conn: sqlite3.Connection) -> dict[str, str]:
    return {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM runtime_config")}


# --------------------------------------------------------------------------- scans


def insert_scan(
    conn: sqlite3.Connection, result: ScanResult, survey_session: str | None = None
) -> int:
    """Bir ScanResult'ı `scans` + `observations` tablolarına yazar, scan_id döner.

    `survey_session` verilirse gözlemler o oturumla etiketlenir (README §6) ve
    retention ile silinmez.
    """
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
        "(scan_id, ssid, bssid, rssi, channel, band, security_type, cipher, pmf, is_laa, "
        "survey_session) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                scan_id, o.ssid, o.bssid, o.rssi, o.channel, o.band,
                o.security_type, o.cipher, o.pmf, int(o.is_laa), survey_session,
            )
            for o in result.observations
        ],
    )
    conn.commit()
    return scan_id


def latest_scan_id(conn: sqlite3.Connection) -> int | None:
    row = conn.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    return int(row["id"]) if row else None


def latest_ok_scan_id(conn: sqlite3.Connection) -> int | None:
    """Hatasız en son taramanın id'si."""
    row = conn.execute(
        "SELECT id FROM scans WHERE error IS NULL ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return int(row["id"]) if row else None


def observations_for_scan(conn: sqlite3.Connection, scan_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT ssid, bssid, rssi, channel, band, security_type, cipher, pmf, is_laa "
        "FROM observations WHERE scan_id = ? ORDER BY ssid, rssi DESC",
        (scan_id,),
    ).fetchall()


def recent_observations(conn: sqlite3.Connection, expire_sec: int) -> list[sqlite3.Row]:
    """Son `expire_sec` saniyede görülen her BSSID'nin en güncel gözlemi (README §3.3).

    BSSID_EXPIRE süresince görünmeyen BSSID'ler aktif listeden düşer.
    """
    cutoff = (datetime.now(timezone.utc) - timedelta(seconds=expire_sec)).isoformat()
    return conn.execute(
        """
        SELECT o.ssid, o.bssid, o.rssi, o.channel, o.band, o.security_type,
               o.cipher, o.pmf, o.is_laa, s.completed_at AS last_seen
        FROM observations o
        JOIN scans s ON s.id = o.scan_id
        WHERE o.id IN (
            SELECT MAX(o2.id) FROM observations o2
            JOIN scans s2 ON s2.id = o2.scan_id
            WHERE s2.completed_at >= ? AND s2.error IS NULL
            GROUP BY o2.bssid, o2.ssid
        )
        ORDER BY o.ssid, o.rssi DESC
        """,
        (cutoff,),
    ).fetchall()


def scan_count(conn: sqlite3.Connection) -> int:
    return int(conn.execute("SELECT COUNT(*) AS c FROM scans").fetchone()["c"])


def scan_stats(conn: sqlite3.Connection) -> dict:
    rows = conn.execute("SELECT requested_at, completed_at, error FROM scans").fetchall()
    durations = []
    failed = 0
    for r in rows:
        if r["error"]:
            failed += 1
            continue
        try:
            d = datetime.fromisoformat(r["completed_at"]) - datetime.fromisoformat(r["requested_at"])
            durations.append(d.total_seconds())
        except ValueError:
            pass
    return {
        "scan_count": len(rows),
        "failed_scans": failed,
        "avg_scan_duration_sec": round(sum(durations) / len(durations), 3) if durations else None,
    }


def purge_old_observations(conn: sqlite3.Connection, retention_hours: int = 24) -> int:
    """Survey session'ı olmayan eski ham gözlemleri siler (README §4 retention)."""
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=retention_hours)).isoformat()
    cur = conn.execute(
        "DELETE FROM observations WHERE survey_session IS NULL AND scan_id IN "
        "(SELECT id FROM scans WHERE completed_at < ?)",
        (cutoff,),
    )
    conn.commit()
    return cur.rowcount


# --------------------------------------------------------------------------- survey


def create_survey_session(conn: sqlite3.Connection, user_id: int, name: str) -> int:
    cur = conn.execute(
        "INSERT INTO survey_sessions (user_id, name, started_at) VALUES (?, ?, ?)",
        (user_id, name, now_iso()),
    )
    conn.commit()
    return int(cur.lastrowid)


def active_survey_session(conn: sqlite3.Connection) -> sqlite3.Row | None:
    """Aktif (bitmemiş) survey oturumu — tüm kullanıcılar için tek (tek adaptör)."""
    return conn.execute(
        "SELECT * FROM survey_sessions WHERE ended_at IS NULL ORDER BY id DESC LIMIT 1"
    ).fetchone()


def active_survey_tag(conn: sqlite3.Connection) -> str | None:
    """Scanner döngüsü için: aktif oturum varsa gözlemlere yazılacak etiket."""
    row = active_survey_session(conn)
    return str(row["id"]) if row else None


def get_survey_session(conn: sqlite3.Connection, session_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM survey_sessions WHERE id = ?", (session_id,)).fetchone()


def list_survey_sessions(conn: sqlite3.Connection, user_id: int) -> list[sqlite3.Row]:
    """Kullanıcının oturumları, tarama ve unique BSSID sayılarıyla (en yeni önce)."""
    return conn.execute(
        """
        SELECT ss.*,
               (SELECT COUNT(DISTINCT o.scan_id) FROM observations o
                 WHERE o.survey_session = CAST(ss.id AS TEXT)) AS scan_count,
               (SELECT COUNT(DISTINCT o.bssid) FROM observations o
                 WHERE o.survey_session = CAST(ss.id AS TEXT)) AS bssid_count
        FROM survey_sessions ss WHERE ss.user_id = ? ORDER BY ss.id DESC
        """,
        (user_id,),
    ).fetchall()


def end_survey_session(conn: sqlite3.Connection, session_id: int) -> None:
    conn.execute(
        "UPDATE survey_sessions SET ended_at = ? WHERE id = ? AND ended_at IS NULL",
        (now_iso(), session_id),
    )
    conn.commit()


def delete_survey_session(conn: sqlite3.Connection, session_id: int) -> None:
    """Oturumu siler; gözlemlerin etiketi kaldırılır (retention ile temizlenirler).

    Gözlemler doğrudan silinmez: son taramalara ait olabilirler ve canlı ağ
    listesi (BSSID_EXPIRE penceresi) onları kullanır.
    """
    conn.execute(
        "UPDATE observations SET survey_session = NULL WHERE survey_session = ?",
        (str(session_id),),
    )
    conn.execute("DELETE FROM survey_sessions WHERE id = ?", (session_id,))
    conn.commit()


# --------------------------------------------------------------------------- users


def create_user(conn: sqlite3.Connection, username: str, password_hash: str) -> int:
    cur = conn.execute(
        "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?)",
        (username, password_hash, now_iso()),
    )
    conn.commit()
    return int(cur.lastrowid)


def get_user_by_username(conn: sqlite3.Connection, username: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT id, username, password_hash FROM users WHERE username = ?", (username,)
    ).fetchone()


# --------------------------------------------------------------------------- trusted


def _profile_from_row(row: sqlite3.Row, bssids: set[str]) -> TrustedProfile:
    return TrustedProfile(
        ssid=row["ssid"],
        ouis=set(json.loads(row["ouis"])),
        security_types=set(json.loads(row["security_types"])),
        sibling_ssids=set(json.loads(row["sibling_ssids"])),
        allow_laa=bool(row["allow_laa"]),
        bands=set(json.loads(row["bands"])),
        bssids=bssids,
    )


def insert_trusted(conn: sqlite3.Connection, user_id: int, profile: TrustedProfile) -> int:
    ts = now_iso()
    cur = conn.execute(
        "INSERT INTO trusted_networks "
        "(user_id, ssid, ouis, security_types, sibling_ssids, allow_laa, bands, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            user_id,
            profile.ssid,
            json.dumps(sorted(profile.ouis)),
            json.dumps(sorted(profile.security_types)),
            json.dumps(sorted(profile.sibling_ssids)),
            int(profile.allow_laa),
            json.dumps(sorted(profile.bands)),
            ts,
        ),
    )
    tid = int(cur.lastrowid)
    conn.executemany(
        "INSERT INTO known_bssids (trusted_network_id, bssid, source, first_seen, last_seen) "
        "VALUES (?, ?, 'initial', ?, ?)",
        [(tid, b, ts, ts) for b in sorted(profile.bssids)],
    )
    conn.commit()
    return tid


def get_trusted(conn: sqlite3.Connection, trusted_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM trusted_networks WHERE id = ?", (trusted_id,)).fetchone()


def list_trusted(conn: sqlite3.Connection, user_id: int | None = None) -> list[sqlite3.Row]:
    if user_id is None:
        return conn.execute("SELECT * FROM trusted_networks ORDER BY id").fetchall()
    return conn.execute(
        "SELECT * FROM trusted_networks WHERE user_id = ? ORDER BY id", (user_id,)
    ).fetchall()


def find_trusted_by_ssid(conn: sqlite3.Connection, user_id: int, ssid: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM trusted_networks WHERE user_id = ? AND ssid = ?", (user_id, ssid)
    ).fetchone()


def load_profiles(conn: sqlite3.Connection) -> list[tuple[sqlite3.Row, TrustedProfile]]:
    """Tüm trusted ağları profil + bilinen BSSID kümesiyle yükler (engine için)."""
    out = []
    for row in list_trusted(conn):
        bssids = {r["bssid"] for r in known_bssids(conn, row["id"])}
        out.append((row, _profile_from_row(row, bssids)))
    return out


def add_trusted_oui(conn: sqlite3.Connection, trusted_id: int, oui: str) -> None:
    """Profilin OUI kümesine bir üretici ekler (README §3.1, alarmdan "üreticiye güven")."""
    row = get_trusted(conn, trusted_id)
    ouis = set(json.loads(row["ouis"])) | {oui.lower()}
    conn.execute(
        "UPDATE trusted_networks SET ouis = ? WHERE id = ?", (json.dumps(sorted(ouis)), trusted_id)
    )


def profile_of(conn: sqlite3.Connection, row: sqlite3.Row) -> TrustedProfile:
    bssids = {r["bssid"] for r in known_bssids(conn, row["id"])}
    return _profile_from_row(row, bssids)


def delete_trusted(conn: sqlite3.Connection, trusted_id: int) -> None:
    for table in ("known_bssids", "pending_bssids", "alerts"):
        conn.execute(f"DELETE FROM {table} WHERE trusted_network_id = ?", (trusted_id,))
    conn.execute("DELETE FROM trusted_networks WHERE id = ?", (trusted_id,))
    conn.commit()


# --------------------------------------------------------------------------- known / pending


def known_bssids(conn: sqlite3.Connection, trusted_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT bssid, source, first_seen, last_seen FROM known_bssids "
        "WHERE trusted_network_id = ? ORDER BY bssid",
        (trusted_id,),
    ).fetchall()


def add_known_bssid(
    conn: sqlite3.Connection, trusted_id: int, bssid: str, source: str, ts: str
) -> None:
    conn.execute(
        "INSERT INTO known_bssids (trusted_network_id, bssid, source, first_seen, last_seen) "
        "VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT(trusted_network_id, bssid) DO UPDATE SET source = excluded.source, "
        "last_seen = excluded.last_seen",
        (trusted_id, bssid, source, ts, ts),
    )


def remove_known_bssid(conn: sqlite3.Connection, trusted_id: int, bssid: str) -> sqlite3.Row | None:
    row = conn.execute(
        "SELECT bssid, source FROM known_bssids WHERE trusted_network_id = ? AND bssid = ?",
        (trusted_id, bssid),
    ).fetchone()
    if row:
        conn.execute(
            "DELETE FROM known_bssids WHERE trusted_network_id = ? AND bssid = ?",
            (trusted_id, bssid),
        )
    return row


def touch_known(conn: sqlite3.Connection, trusted_id: int, bssids: list[str], ts: str) -> None:
    conn.executemany(
        "UPDATE known_bssids SET last_seen = ? WHERE trusted_network_id = ? AND bssid = ?",
        [(ts, trusted_id, b) for b in bssids],
    )


def pending_for(conn: sqlite3.Connection, trusted_id: int) -> dict[str, sqlite3.Row]:
    rows = conn.execute(
        "SELECT bssid, consecutive_seen, first_seen FROM pending_bssids "
        "WHERE trusted_network_id = ?",
        (trusted_id,),
    ).fetchall()
    return {r["bssid"]: r for r in rows}


def list_pending(conn: sqlite3.Connection, trusted_id: int) -> list[sqlite3.Row]:
    return list(pending_for(conn, trusted_id).values())


def upsert_pending(
    conn: sqlite3.Connection, trusted_id: int, bssid: str, count: int, first_seen: str
) -> None:
    conn.execute(
        "INSERT INTO pending_bssids (trusted_network_id, bssid, consecutive_seen, first_seen) "
        "VALUES (?, ?, ?, ?) ON CONFLICT(trusted_network_id, bssid) "
        "DO UPDATE SET consecutive_seen = excluded.consecutive_seen",
        (trusted_id, bssid, count, first_seen),
    )


def delete_pending(conn: sqlite3.Connection, trusted_id: int, bssid: str) -> None:
    conn.execute(
        "DELETE FROM pending_bssids WHERE trusted_network_id = ? AND bssid = ?",
        (trusted_id, bssid),
    )


# --------------------------------------------------------------------------- alerts

ALERT_STATUSES = ("open", "acked", "false_positive")


def latest_alerts_by_bssid(conn: sqlite3.Connection, trusted_id: int) -> dict[str, sqlite3.Row]:
    """Bu trusted ağ için alarm üretilmiş her BSSID'nin en son alarmı (dedup, README §3.2)."""
    rows = conn.execute(
        "SELECT * FROM alerts WHERE id IN (SELECT MAX(id) FROM alerts "
        "WHERE trusted_network_id = ? GROUP BY bssid)",
        (trusted_id,),
    ).fetchall()
    return {r["bssid"]: r for r in rows}


def insert_alert(
    conn: sqlite3.Connection,
    trusted_id: int,
    ssid: str,
    bssid: str,
    severity: str,
    reasons: list[str],
    first_seen_at: str,
    alerted_at: str,
    status: str = "open",
    security_types: set[str] | None = None,
) -> int:
    cur = conn.execute(
        "INSERT INTO alerts (trusted_network_id, ssid, bssid, severity, reasons, "
        "first_seen_at, alerted_at, status, last_seen, security_types) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (trusted_id, ssid, bssid, severity, json.dumps(reasons), first_seen_at,
         alerted_at, status, alerted_at, json.dumps(sorted(security_types or ()))),
    )
    return int(cur.lastrowid)


def touch_alerts(conn: sqlite3.Connection, trusted_id: int, bssids: list[str], ts: str) -> None:
    conn.executemany(
        "UPDATE alerts SET last_seen = ? WHERE trusted_network_id = ? AND bssid = ?",
        [(ts, trusted_id, b) for b in bssids],
    )


def alert_to_dict(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "trusted_network_id": row["trusted_network_id"],
        "ssid": row["ssid"],
        "bssid": row["bssid"],
        "severity": row["severity"],
        "reasons": json.loads(row["reasons"]),
        "first_seen_at": row["first_seen_at"],
        "alerted_at": row["alerted_at"],
        "status": row["status"],
        "last_seen": row["last_seen"],
        "security_types": json.loads(row["security_types"] or "[]"),
    }


def get_alert_for_user(conn: sqlite3.Connection, alert_id: int, user_id: int) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT a.* FROM alerts a JOIN trusted_networks t ON t.id = a.trusted_network_id "
        "WHERE a.id = ? AND t.user_id = ?",
        (alert_id, user_id),
    ).fetchone()


def get_alert(conn: sqlite3.Connection, alert_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()


def list_alerts(conn: sqlite3.Connection, user_id: int, status: str | None) -> list[sqlite3.Row]:
    sql = (
        "SELECT a.* FROM alerts a JOIN trusted_networks t ON t.id = a.trusted_network_id "
        "WHERE t.user_id = ?"
    )
    params: list = [user_id]
    if status is not None:
        sql += " AND a.status = ?"
        params.append(status)
    sql += " ORDER BY a.alerted_at DESC, a.id DESC"
    return conn.execute(sql, params).fetchall()


def latest_alert_for_bssid(
    conn: sqlite3.Connection, trusted_id: int, bssid: str
) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM alerts WHERE trusted_network_id = ? AND bssid = ? "
        "ORDER BY id DESC LIMIT 1",
        (trusted_id, bssid),
    ).fetchone()


def reopen_alert(
    conn: sqlite3.Connection,
    alert_id: int,
    reason: str,
    ts: str,
    severity: str | None = None,
    security_types: set[str] | None = None,
) -> None:
    """Kapalı bir alarmı tekrar `open` yapar; sebebi (yoksa) ekler.

    `severity` / `security_types` verilirse güncellenir (alarm sonrası görülen
    güvenlik türleri kayda eklenir). `alerted_at` değişmez — evaluation
    latency'si ilk tespit anına göre ölçülür.
    """
    row = conn.execute(
        "SELECT reasons, severity, security_types FROM alerts WHERE id = ?", (alert_id,)
    ).fetchone()
    reasons = json.loads(row["reasons"]) if row else []
    if reason not in reasons:
        reasons.append(reason)
    types = set(json.loads(row["security_types"] or "[]")) if row else set()
    types |= security_types or set()
    conn.execute(
        "UPDATE alerts SET status = 'open', reasons = ?, last_seen = ?, severity = ?, "
        "security_types = ? WHERE id = ?",
        (json.dumps(reasons), ts, severity or (row["severity"] if row else None),
         json.dumps(sorted(types)), alert_id),
    )


def set_alert_status(conn: sqlite3.Connection, alert_id: int, status: str) -> None:
    conn.execute("UPDATE alerts SET status = ? WHERE id = ?", (status, alert_id))
    conn.commit()


# --------------------------------------------------------------------------- ssid warnings

WARNING_STATUSES = ("open", "dismissed")


def get_warning_by_ssid(conn: sqlite3.Connection, ssid: str) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM ssid_warnings WHERE ssid = ?", (ssid,)).fetchone()


def get_warning(conn: sqlite3.Connection, warning_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM ssid_warnings WHERE id = ?", (warning_id,)).fetchone()


def insert_warning(
    conn: sqlite3.Connection, ssid: str, reasons: list[str], details: dict,
    first_seen_at: str, ts: str,
) -> int:
    cur = conn.execute(
        "INSERT INTO ssid_warnings (ssid, reasons, details, first_seen_at, alerted_at, last_seen) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (ssid, json.dumps(reasons), json.dumps(details), first_seen_at, ts, ts),
    )
    return int(cur.lastrowid)


def touch_warning(conn: sqlite3.Connection, warning_id: int, details: dict, ts: str) -> None:
    """Dedup: mevcut uyarının son görülme ve BSSID dökümünü günceller."""
    conn.execute(
        "UPDATE ssid_warnings SET last_seen = ?, details = ? WHERE id = ?",
        (ts, json.dumps(details), warning_id),
    )


def list_warnings(conn: sqlite3.Connection, status: str | None) -> list[sqlite3.Row]:
    if status is None:
        return conn.execute(
            "SELECT * FROM ssid_warnings ORDER BY alerted_at DESC, id DESC").fetchall()
    return conn.execute(
        "SELECT * FROM ssid_warnings WHERE status = ? ORDER BY alerted_at DESC, id DESC",
        (status,),
    ).fetchall()


def set_warning_status(conn: sqlite3.Connection, warning_id: int, status: str) -> None:
    conn.execute("UPDATE ssid_warnings SET status = ? WHERE id = ?", (status, warning_id))
    conn.commit()


def warning_to_dict(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "ssid": row["ssid"],
        "reasons": json.loads(row["reasons"]),
        "details": json.loads(row["details"]),
        "first_seen_at": row["first_seen_at"],
        "alerted_at": row["alerted_at"],
        "last_seen": row["last_seen"],
        "status": row["status"],
    }


def alert_count_since(conn: sqlite3.Connection, user_id: int, since_iso: str) -> int:
    row = conn.execute(
        "SELECT COUNT(*) AS c FROM alerts a JOIN trusted_networks t "
        "ON t.id = a.trusted_network_id WHERE t.user_id = ? AND a.alerted_at >= ?",
        (user_id, since_iso),
    ).fetchone()
    return int(row["c"])
