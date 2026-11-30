"""Evaluation denemelerinin veritabanı işlemleri (README §7). Ürünün dışında.

Bir deneme oturumu (`start` … `end`) bir senaryoyu ve o anki ayarları
(`SCAN_INTERVAL_T`, `CONFIRM_N`) kaydeder. Saldırı senaryolarında oturum içinde
birden fazla saldırı denemesi olur: her biri bir `attack_on` / `attack_off`
çifti. Saldırısız oturumlar (ör. T4) yanlış alarm gözlem penceresidir.

`attack_off` anında o denemede yakalanan alarm `detail` kolonuna JSON olarak
kopyalanır. Böylece `clear` ile alarm kaydı silinse bile ölçüm kaybolmaz.
Telefonlar hotspot'ta aynı rastgele MAC'i tekrar kullanabildiği için silme
gereklidir: aksi halde dedup yüzünden sonraki denemede yeni alarm açılmaz.
"""

from __future__ import annotations

import json
import sqlite3
import sys
from datetime import datetime, timezone


class TrialError(RuntimeError):
    """Kullanıcıya gösterilecek, akış hatası (ör. açık deneme yok)."""


def utf8_stdout() -> None:
    """Windows konsolu / dosyaya yönlendirmede Türkçe karakter ve → yazılabilsin."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


# --------------------------------------------------------------------------- oturumlar


def active_trial(conn: sqlite3.Connection) -> sqlite3.Row | None:
    """`end` olayı olmayan en son oturumun start satırı."""
    return conn.execute(
        "SELECT * FROM trial_events s WHERE s.event = 'start' AND NOT EXISTS "
        "(SELECT 1 FROM trial_events e WHERE e.trial_id = s.id AND e.event = 'end') "
        "ORDER BY s.id DESC LIMIT 1"
    ).fetchone()


def trial_events(conn: sqlite3.Connection, trial_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM trial_events WHERE trial_id = ? ORDER BY id", (trial_id,)
    ).fetchall()


def all_trials(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM trial_events WHERE event = 'start' ORDER BY id"
    ).fetchall()


def require_active(conn: sqlite3.Connection) -> sqlite3.Row:
    trial = active_trial(conn)
    if trial is None:
        raise TrialError("Açık deneme oturumu yok; önce `start` ile başlatın.")
    return trial


def _insert(conn: sqlite3.Connection, trial: sqlite3.Row, event: str, at: str,
            detail: dict | None = None) -> int:
    cur = conn.execute(
        "INSERT INTO trial_events (trial_id, scenario, ssid, event, at, scan_interval_t, "
        "confirm_n, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (trial["id"], trial["scenario"], trial["ssid"], event, at, trial["scan_interval_t"],
         trial["confirm_n"], json.dumps(detail, ensure_ascii=False) if detail else None),
    )
    conn.commit()
    return int(cur.lastrowid)


def start_trial(conn: sqlite3.Connection, scenario: str, ssid: str, scan_interval_t: int,
                confirm_n: int, note: str | None = None, at: str | None = None) -> int:
    if active_trial(conn) is not None:
        raise TrialError("Zaten açık bir deneme oturumu var; önce `end` ile bitirin.")
    cur = conn.execute(
        "INSERT INTO trial_events (scenario, ssid, event, at, scan_interval_t, confirm_n, "
        "detail) VALUES (?, ?, 'start', ?, ?, ?, ?)",
        (scenario, ssid, at or now_iso(), scan_interval_t, confirm_n,
         json.dumps({"note": note}, ensure_ascii=False) if note else None),
    )
    tid = int(cur.lastrowid)
    conn.execute("UPDATE trial_events SET trial_id = ? WHERE id = ?", (tid, tid))
    conn.commit()
    return tid


def _last_event(conn: sqlite3.Connection, trial_id: int) -> sqlite3.Row:
    return trial_events(conn, trial_id)[-1]


def attack_on(conn: sqlite3.Connection, at: str | None = None) -> str:
    """Saldırının (sahte AP'nin açıldığı) anı işaretler; işaretlenen zamanı döner."""
    trial = require_active(conn)
    if _last_event(conn, trial["id"])["event"] == "attack_on":
        raise TrialError("Saldırı zaten açık işaretli; önce `off`.")
    at = at or now_iso()
    _insert(conn, trial, "attack_on", at)
    return at


def attack_off(conn: sqlite3.Connection, at: str | None = None, clear: bool = True) -> dict:
    """Saldırının bittiğini işaretler, yakalanan alarmı kaydeder; `clear` ile siler."""
    trial = require_active(conn)
    on = _last_event(conn, trial["id"])
    if on["event"] != "attack_on":
        raise TrialError("Açık saldırı yok; önce `on`.")
    at = at or now_iso()
    snap = detection_snapshot(conn, trial["ssid"], on["at"], at)
    if clear and snap["detected"]:
        clear_bssid(conn, trial["ssid"], snap["bssid"])
        snap["cleared"] = True
    _insert(conn, trial, "attack_off", at, snap)
    return snap


def end_trial(conn: sqlite3.Connection, at: str | None = None) -> int:
    trial = require_active(conn)
    if _last_event(conn, trial["id"])["event"] == "attack_on":
        raise TrialError("Saldırı hâlâ açık işaretli; önce `off`.")
    _insert(conn, trial, "end", at or now_iso())
    return int(trial["id"])


# --------------------------------------------------------------------------- alarm eşleme


def alerts_between(conn: sqlite3.Connection, ssid: str, since: str,
                   until: str | None = None) -> list[sqlite3.Row]:
    """`ssid` için `alerted_at` ∈ [since, until] olan alarmlar (until None → şimdiye kadar)."""
    lo = parse_ts(since)
    hi = parse_ts(until) if until else None
    rows = conn.execute("SELECT * FROM alerts WHERE ssid = ? ORDER BY id", (ssid,)).fetchall()
    return [r for r in rows
            if lo <= parse_ts(r["alerted_at"]) and (hi is None or parse_ts(r["alerted_at"]) <= hi)]


def pick_detection(alerts: list[sqlite3.Row]) -> sqlite3.Row | None:
    """Denemenin sahte AP alarmı: en erken CRITICAL, yoksa en erken alarm.

    T1/T2'de sahte AP güvenlik düşürdüğü için CRITICAL beklenir; aynı pencerede
    oluşan bir HIGH yanlış alarm (ör. unknown_oui) tespit sayılmasın diye
    CRITICAL önceliklidir.
    """
    if not alerts:
        return None
    critical = [a for a in alerts if a["severity"] == "CRITICAL"]
    pool = critical or alerts
    return min(pool, key=lambda a: parse_ts(a["alerted_at"]))


def stale_bssids(conn: sqlite3.Connection, ssid: str, since: str) -> list[str]:
    """Deneme başlamadan önce alarmı açılmış ama pencerede yeniden görülen BSSID'ler.

    Telefon aynı MAC'i tekrar kullanmış ve eski alarm temizlenmemiş demektir;
    dedup yüzünden yeni alarm açılmaz, deneme geçersizdir.
    """
    lo = parse_ts(since)
    rows = conn.execute(
        "SELECT bssid, alerted_at, last_seen FROM alerts WHERE ssid = ?", (ssid,)
    ).fetchall()
    return sorted({r["bssid"] for r in rows
                   if parse_ts(r["alerted_at"]) < lo and r["last_seen"]
                   and parse_ts(r["last_seen"]) >= lo})


def detection_snapshot(conn: sqlite3.Connection, ssid: str, on_at: str,
                       off_at: str | None) -> dict:
    alerts = alerts_between(conn, ssid, on_at, off_at)
    det = pick_detection(alerts)
    snap: dict = {
        "detected": det is not None,
        "other_alert_bssids": sorted({a["bssid"] for a in alerts
                                      if det is None or a["bssid"] != det["bssid"]}),
        "stale_bssids": [] if det is not None else stale_bssids(conn, ssid, on_at),
    }
    if det is not None:
        snap.update(
            alert_id=det["id"], bssid=det["bssid"], severity=det["severity"],
            reasons=json.loads(det["reasons"]), first_seen_at=det["first_seen_at"],
            alerted_at=det["alerted_at"],
        )
    return snap


def clear_alerts(conn: sqlite3.Connection, ssid: str, bssid: str | None = None) -> list[str]:
    """SSID'deki duran alarm kayıtlarını (ya da yalnızca `bssid`'inkini) siler.

    Deneme başlamadan önce açılmış bir sahte AP alarmı, dedup yüzünden sonraki
    denemelerde yeni alarmı engeller; bu durumdan çıkış yolu budur.
    """
    rows = conn.execute("SELECT DISTINCT bssid FROM alerts WHERE ssid = ?", (ssid,)).fetchall()
    targets = sorted(r["bssid"] for r in rows if bssid is None or r["bssid"] == bssid.lower())
    for b in targets:
        clear_bssid(conn, ssid, b)
    return targets


def scans_without(conn: sqlite3.Connection, bssid: str) -> int:
    """`bssid`'in en son görüldüğü taramadan sonraki başarılı tarama sayısı.

    Windows kapanan bir AP'yi tarama önbelleğinde bir süre daha gösterir; alarm
    kaydı ancak AP birkaç taramadır görünmüyorsa güvenle silinebilir.
    """
    row = conn.execute("SELECT MAX(scan_id) AS last FROM observations WHERE bssid = ?",
                       (bssid.lower(),)).fetchone()
    last = row["last"] if row and row["last"] is not None else 0
    return int(conn.execute("SELECT COUNT(*) FROM scans WHERE id > ? AND error IS NULL",
                            (last,)).fetchone()[0])


def lingering_bssids(conn: sqlite3.Connection, ssid: str) -> list[str]:
    """SSID'de CRITICAL alarm kaydı duran BSSID'ler (sonraki denemeyi dedup ile bozar).

    T1/T2 sahte AP'si hep CRITICAL'dır; HIGH olanlar gerçek AP yanlış alarmı
    olabilir (hep yayında) ve beklenirse deneme hiç başlamaz.
    """
    rows = conn.execute("SELECT DISTINCT bssid FROM alerts WHERE ssid = ? AND severity = "
                        "'CRITICAL'", (ssid,)).fetchall()
    return sorted(r["bssid"] for r in rows)


def clear_bssid(conn: sqlite3.Connection, ssid: str, bssid: str) -> int:
    """Bir sahte AP'nin bu SSID'deki alarm ve pending kayıtlarını siler.

    Sahte AP kapatıldıktan sonra çağrılmalı: hâlâ yayındaysa sonraki taramalarda
    yeniden pending olur ve yeni alarm açılır.
    """
    n = conn.execute("DELETE FROM alerts WHERE ssid = ? AND bssid = ?", (ssid, bssid)).rowcount
    conn.execute(
        "DELETE FROM pending_bssids WHERE bssid = ? AND trusted_network_id IN "
        "(SELECT id FROM trusted_networks WHERE ssid = ?)",
        (bssid, ssid),
    )
    conn.commit()
    return n
