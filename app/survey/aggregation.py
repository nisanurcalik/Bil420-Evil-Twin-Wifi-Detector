"""Survey aggregation (README §6).

Yalnızca pasif gözlem verisi (observations) kullanılır. Her BSSID bir kez sayılır
(en güncel gözlemi esas alınır); SSID bazında sayımda büyük kurumsal ağlar tek
SSID olarak görünür, böylece sonucu ezmez.

Gizlilik: dışa aktarımda BSSID'ler maskelenir (son 3 byte) ve kişisel hotspot
gibi görünen SSID'ler `hotspot-N` olarak anonimleştirilir.
"""

from __future__ import annotations

import csv
import io
import re
import sqlite3
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence

from app.detection.profile import security_rank

# Grafiklerde sabit sıra (README §6). Listede olmayan tipler sona eklenir.
SECURITY_ORDER = [
    "OPEN",
    "OWE",
    "WEP",
    "WPA (legacy)",
    "WPA2-Personal",
    "WPA2/WPA3-Transition",
    "WPA3-Personal",
    "WPA2-Enterprise",
    "WPA3-Enterprise",
]
BAND_ORDER = ["2.4", "5", "6"]
PMF_ORDER = ["required", "capable", "none"]

# Telefon / kişisel hotspot SSID kalıpları (anonimleştirme için, README §6).
_HOTSPOT_RE = re.compile(
    r"iphone|ipad|android|galaxy|redmi|xiaomi|poco|huawei|honor|oppo|vivo|realme|"
    r"oneplus|pixel|nokia|moto|tecno|infinix|hotspot|['’]s\b",
    re.IGNORECASE,
)


def _filter_sql(session_ids: Sequence[str] | None, since_iso: str | None) -> tuple[str, list]:
    """WHERE parçası: session listesi veya (canlı mod için) zaman penceresi."""
    clauses = ["s.error IS NULL"]
    params: list = []
    if session_ids is not None:
        if not session_ids:
            clauses.append("0")  # boş liste → boş sonuç
        else:
            clauses.append(f"o2.survey_session IN ({','.join('?' * len(session_ids))})")
            params.extend(session_ids)
    if since_iso is not None:
        clauses.append("s.completed_at >= ?")
        params.append(since_iso)
    return " AND ".join(clauses), params


def bssid_rows(
    conn: sqlite3.Connection,
    session_ids: Sequence[str] | None = None,
    since_iso: str | None = None,
) -> list[dict]:
    """Her unique BSSID için tek satır: en güncel gözlem + görülme sayısı + max RSSI."""
    where, params = _filter_sql(session_ids, since_iso)
    rows = conn.execute(
        f"""
        SELECT o.ssid, o.bssid, o.security_type, o.cipher, o.pmf, o.band, o.channel,
               o.is_laa, agg.seen, agg.max_rssi, agg.scans
        FROM observations o
        JOIN (
            SELECT o2.bssid, MAX(o2.id) AS last_id, COUNT(*) AS seen,
                   MAX(o2.rssi) AS max_rssi, COUNT(DISTINCT o2.scan_id) AS scans
            FROM observations o2 JOIN scans s ON s.id = o2.scan_id
            WHERE {where}
            GROUP BY o2.bssid
        ) agg ON o.id = agg.last_id
        ORDER BY o.ssid, o.bssid
        """,
        params,
    ).fetchall()
    return [dict(r) for r in rows]


def scan_count(
    conn: sqlite3.Connection,
    session_ids: Sequence[str] | None = None,
    since_iso: str | None = None,
) -> int:
    where, params = _filter_sql(session_ids, since_iso)
    row = conn.execute(
        f"SELECT COUNT(DISTINCT o2.scan_id) AS c FROM observations o2 "
        f"JOIN scans s ON s.id = o2.scan_id WHERE {where}",
        params,
    ).fetchone()
    return int(row["c"])


def _is_hidden(ssid: str | None) -> bool:
    return ssid is None or ssid == ""


def _ordered(counter: Counter, order: list[str]) -> list[dict]:
    """Sabit sırada (sıfırlar dahil) + listede olmayanlar sona, [{key, count}]."""
    keys = list(order) + sorted(k for k in counter if k not in order)
    return [{"key": k, "count": int(counter.get(k, 0))} for k in keys]


def _ratio(part: int, total: int) -> float | None:
    return round(part / total, 4) if total else None


def ssid_security(rows: Iterable[dict]) -> dict[str, str]:
    """SSID → temsilci security type (BSSID'lerinde en sık olan).

    Eşitlikte daha zayıf tip seçilir (temkinli: risk eksik gösterilmesin).
    Gizli SSID'ler dahil edilmez — birbirinden ayırt edilemezler.
    """
    per_ssid: dict[str, Counter] = defaultdict(Counter)
    for r in rows:
        if not _is_hidden(r["ssid"]):
            per_ssid[r["ssid"]][r["security_type"] or "UNKNOWN"] += 1
    out = {}
    for ssid, c in per_ssid.items():
        out[ssid] = min(c, key=lambda t: (-c[t], security_rank(t), t))
    return out


def aggregate(rows: list[dict]) -> dict:
    """BSSID satırlarından survey özetini hesaplar (README §6 çıktıları)."""
    total = len(rows)
    sec_bssid = Counter(r["security_type"] or "UNKNOWN" for r in rows)
    by_ssid = ssid_security(rows)
    sec_ssid = Counter(by_ssid.values())
    pmf = Counter(r["pmf"] or "unknown" for r in rows)
    bands = Counter(r["band"] or "unknown" for r in rows)
    hidden = sum(1 for r in rows if _is_hidden(r["ssid"]))
    return {
        "unique_bssids": total,
        "unique_ssids": len(by_ssid),
        "hidden_bssids": hidden,
        "laa_bssids": sum(1 for r in rows if r["is_laa"]),
        "security_by_bssid": _ordered(sec_bssid, SECURITY_ORDER),
        "security_by_ssid": _ordered(sec_ssid, SECURITY_ORDER),
        "pmf": _ordered(pmf, PMF_ORDER),
        "bands": _ordered(bands, BAND_ORDER),
        "open_bssid_ratio": _ratio(sec_bssid.get("OPEN", 0), total),
        "open_ssid_ratio": _ratio(sec_ssid.get("OPEN", 0), len(by_ssid)),
        "pmf_required_ratio": _ratio(pmf.get("required", 0), total),
        "wpa3_bssid_ratio": _ratio(
            sum(v for k, v in sec_bssid.items() if "WPA3" in k), total
        ),
    }


def summarize(
    conn: sqlite3.Connection,
    session_ids: Sequence[str] | None = None,
    since_iso: str | None = None,
) -> dict:
    rows = bssid_rows(conn, session_ids, since_iso)
    return {"scan_count": scan_count(conn, session_ids, since_iso), **aggregate(rows)}


def aggregate_session(conn: sqlite3.Connection, session: str) -> dict:
    """Tek bir survey oturumunun özeti."""
    return summarize(conn, [str(session)])


# --------------------------------------------------------------------------- gizlilik


def mask_bssid(bssid: str) -> str:
    """Son 3 byte'ı maskeler: a4:3e:51:11:22:33 → a4:3e:51:xx:xx:xx (OUI kalır)."""
    parts = bssid.lower().split(":")
    return ":".join(parts[:3] + ["xx"] * (len(parts) - 3))


def looks_like_hotspot(ssid: str, is_laa: bool, bssid_count: int, security_type: str | None) -> bool:
    """Kişisel hotspot sezgisi: telefon adı kalıbı, ya da tek BSSID'li, rastgele
    (LAA) MAC'li ve Enterprise olmayan bir SSID (modern telefonlar hotspot'ta
    rastgele MAC kullanır)."""
    if _HOTSPOT_RE.search(ssid):
        return True
    return is_laa and bssid_count == 1 and "Enterprise" not in (security_type or "")


def anonymize_ssids(rows: list[dict]) -> dict[str, str]:
    """Hotspot gibi görünen SSID'ler için SSID → `hotspot-N` eşlemesi.

    Numara sıralı verilir (hash değil): kısa isimler sözlükle geri çözülemesin.
    """
    counts = Counter(r["ssid"] for r in rows if not _is_hidden(r["ssid"]))
    candidates = sorted({
        r["ssid"] for r in rows
        if not _is_hidden(r["ssid"])
        and looks_like_hotspot(r["ssid"], bool(r["is_laa"]), counts[r["ssid"]], r["security_type"])
    })
    return {ssid: f"hotspot-{i}" for i, ssid in enumerate(candidates, 1)}


def _csv_safe(value) -> str:
    """CSV/formula injection'a karşı: =,+,-,@ ile başlayan hücreler ' ile başlar.

    SSID saldırgan kontrollü veridir (README §5.3); Excel'de formül olarak çalışmasın.
    """
    s = "" if value is None else str(value)
    if s and s[0] in "=+-@\t\r":
        return "'" + s
    return s


CSV_COLUMNS = [
    "ssid", "bssid_masked", "security_type", "cipher", "pmf", "band", "channel",
    "is_laa", "max_rssi", "seen_count",
]


def to_csv(rows: list[dict]) -> str:
    """BSSID satırlarını anonimleştirilmiş CSV'ye çevirir."""
    alias = anonymize_ssids(rows)
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(CSV_COLUMNS)
    for r in rows:
        ssid = "<hidden>" if _is_hidden(r["ssid"]) else alias.get(r["ssid"], r["ssid"])
        # Yalnızca SSID dışarıdan gelir; RSSI gibi negatif sayılar dokunulmadan kalır.
        w.writerow([
            _csv_safe(ssid), mask_bssid(r["bssid"]), r["security_type"], r["cipher"],
            r["pmf"], r["band"], r["channel"], int(bool(r["is_laa"])), r["max_rssi"],
            r["seen"],
        ])
    return buf.getvalue()
