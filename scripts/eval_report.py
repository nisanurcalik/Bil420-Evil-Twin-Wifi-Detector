"""Deneme kayıtlarından evaluation metriklerini hesaplar (README §7.3).

    python -m scripts.eval_report                 # Markdown'ı ekrana yazar
    python -m scripts.eval_report --out eval_out  # + report.md, attempts.csv, windows.csv

Metrikler:
- Detection rate ve gecikme (saldırı→alarm, ilk görülme→alarm; median / p95),
  senaryo başına ve `SCAN_INTERVAL_T` × `CONFIRM_N` kombinasyonu başına (T6).
- Her oturum penceresi için yanlış alarm / saat (alarm ve güvenilmeyen ağ
  uyarısı ayrı), auto-learn sayısı, tarama istatistikleri. Saldırısız
  oturumlar (T4) yanlış alarm ölçümünün kendisidir.

Sınırlılık: yeniden açılan alarmlar `alerted_at`'i korur, bu yüzden pencere
içinde yeniden açılan eski bir alarm yanlış alarm olarak sayılmaz.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import sqlite3
import statistics
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import get_settings  # noqa: E402
from app.db.schema import get_connection, init_db  # noqa: E402
from scripts import trial_db  # noqa: E402
from scripts.trial_db import parse_ts  # noqa: E402


@dataclass
class Attempt:
    trial_id: int
    scenario: str
    ssid: str
    scan_interval_t: int
    confirm_n: int
    no: int
    attack_on_at: str
    attack_off_at: str | None
    detected: bool
    invalid: bool                    # eski alarm dedup yüzünden yeni alarmı engelledi
    severity: str | None = None
    bssid: str | None = None
    first_seen_at: str | None = None
    alerted_at: str | None = None
    attack_latency_s: float | None = None    # attack_on → alarm
    engine_latency_s: float | None = None    # ilk görülme → alarm
    reasons: str = ""


@dataclass
class Window:
    trial_id: int
    scenario: str
    ssid: str
    scan_interval_t: int
    confirm_n: int
    start: str
    end: str | None
    hours: float
    attempts: int
    detected: int
    false_alerts: int                # pencerede açılan, sahte AP'ye ait olmayan alarm (BSSID başına)
    warnings: int
    auto_learned: int
    scans: int
    failed_scans: int
    avg_scan_s: float | None
    false_alert_bssids: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- yükleme


def _in(ts: str | None, lo, hi) -> bool:
    return bool(ts) and lo <= parse_ts(ts) <= hi


def load(conn: sqlite3.Connection) -> tuple[list[Attempt], list[Window]]:
    attempts: list[Attempt] = []
    windows: list[Window] = []
    alerts = conn.execute("SELECT ssid, bssid, alerted_at FROM alerts").fetchall()
    warnings = conn.execute("SELECT ssid, alerted_at FROM ssid_warnings").fetchall()
    learned = conn.execute(
        "SELECT bssid, first_seen FROM known_bssids WHERE source = 'auto_learned'").fetchall()
    scans = conn.execute("SELECT requested_at, completed_at, error FROM scans").fetchall()

    for t in trial_db.all_trials(conn):
        events = trial_db.trial_events(conn, t["id"])
        end = next((e["at"] for e in events if e["event"] == "end"), None)
        hi = parse_ts(end or trial_db.now_iso())
        lo = parse_ts(t["at"])
        mine: list[Attempt] = []
        on = None
        for e in events:
            if e["event"] == "attack_on":
                on = e
            elif e["event"] == "attack_off" and on is not None:
                mine.append(_attempt(t, len(mine) + 1, on["at"], e["at"],
                                     json.loads(e["detail"] or "{}")))
                on = None
        if on is not None:   # kapanmamış saldırı → canlı alarm tablosundan
            mine.append(_attempt(t, len(mine) + 1, on["at"], None,
                                 trial_db.detection_snapshot(conn, t["ssid"], on["at"], None)))
        attempts += mine

        fake = {a.bssid for a in mine if a.detected}
        false_bssids = sorted({f"{a['ssid']} {a['bssid']}" for a in alerts
                               if _in(a["alerted_at"], lo, hi) and a["bssid"] not in fake})
        win_scans = [s for s in scans if _in(s["completed_at"], lo, hi)]
        durations = [(parse_ts(s["completed_at"]) - parse_ts(s["requested_at"])).total_seconds()
                     for s in win_scans if not s["error"]]
        windows.append(Window(
            trial_id=t["id"], scenario=t["scenario"], ssid=t["ssid"],
            scan_interval_t=t["scan_interval_t"], confirm_n=t["confirm_n"],
            start=t["at"], end=end, hours=(hi - lo).total_seconds() / 3600,
            attempts=len(mine), detected=sum(a.detected for a in mine),
            false_alerts=len(false_bssids), false_alert_bssids=false_bssids,
            warnings=sum(1 for w in warnings if _in(w["alerted_at"], lo, hi)),
            auto_learned=len({k["bssid"] for k in learned if _in(k["first_seen"], lo, hi)}),
            scans=len(win_scans), failed_scans=sum(1 for s in win_scans if s["error"]),
            avg_scan_s=statistics.fmean(durations) if durations else None,
        ))
    return attempts, windows


def _attempt(t, no: int, on_at: str, off_at: str | None, snap: dict) -> Attempt:
    a = Attempt(
        trial_id=t["id"], scenario=t["scenario"], ssid=t["ssid"],
        scan_interval_t=t["scan_interval_t"], confirm_n=t["confirm_n"], no=no,
        attack_on_at=on_at, attack_off_at=off_at, detected=bool(snap.get("detected")),
        invalid=not snap.get("detected") and bool(snap.get("stale_bssids")),
    )
    if a.detected:
        a.severity, a.bssid = snap["severity"], snap["bssid"]
        a.first_seen_at, a.alerted_at = snap["first_seen_at"], snap["alerted_at"]
        a.reasons = "; ".join(r.split(":")[0] for r in snap.get("reasons", []))
        alerted = parse_ts(a.alerted_at)
        a.attack_latency_s = round((alerted - parse_ts(on_at)).total_seconds(), 1)
        if a.first_seen_at:
            a.engine_latency_s = round((alerted - parse_ts(a.first_seen_at)).total_seconds(), 1)
    return a


# --------------------------------------------------------------------------- istatistik


def p95(values: list[float]) -> float | None:
    """Nearest-rank p95 (küçük örneklemde enterpolasyonsuz, savunulabilir)."""
    if not values:
        return None
    s = sorted(values)
    return s[max(0, math.ceil(0.95 * len(s)) - 1)]


def median(values: list[float]) -> float | None:
    return statistics.median(values) if values else None


def _f(x: float | None, digits: int = 1) -> str:
    return "–" if x is None else f"{x:.{digits}f}"


def theory_s(t: int, n: int) -> int:
    """İlk görülme → alarm teorik süresi ≈ (CONFIRM_N − 1) × T (+ tarama süresi), README §3.5."""
    return (n - 1) * t


def summarize(attempts: list[Attempt]) -> dict:
    valid = [a for a in attempts if not a.invalid]
    det = [a for a in valid if a.detected]
    atk = [a.attack_latency_s for a in det if a.attack_latency_s is not None]
    eng = [a.engine_latency_s for a in det if a.engine_latency_s is not None]
    sev: dict[str, int] = {}
    for a in det:
        sev[a.severity] = sev.get(a.severity, 0) + 1
    return {
        "n": len(valid), "invalid": len(attempts) - len(valid), "detected": len(det),
        "rate": len(det) / len(valid) if valid else None,
        "atk_median": median(atk), "atk_p95": p95(atk),
        "eng_median": median(eng), "eng_p95": p95(eng),
        "severity": sev,
    }


# --------------------------------------------------------------------------- rapor


def render_markdown(attempts: list[Attempt], windows: list[Window]) -> str:
    out = ["# Evaluation raporu", "", f"Oluşturulma: {trial_db.now_iso()[:19]} UTC", ""]

    out += ["## Saldırı senaryoları (detection rate, gecikme)", ""]
    if not attempts:
        out += ["Saldırı denemesi yok.", ""]
    else:
        out += ["| Senaryo | T (sn) | N | Deneme | Yakalanan | Oran | Saldırı→alarm median / p95 (sn) "
                "| İlk görülme→alarm median / p95 (sn) | Teorik (sn) | Severity | Geçersiz |",
                "|---|---|---|---|---|---|---|---|---|---|---|"]
        groups: dict[tuple, list[Attempt]] = {}
        for a in attempts:
            groups.setdefault((a.scenario, a.scan_interval_t, a.confirm_n), []).append(a)
        for (sc, t, n), group in sorted(groups.items()):
            s = summarize(group)
            sev = ", ".join(f"{k} {v}" for k, v in sorted(s["severity"].items())) or "–"
            out.append(
                f"| {sc} | {t} | {n} | {s['n']} | {s['detected']} | "
                f"{_f(None if s['rate'] is None else 100 * s['rate'], 0)}% | "
                f"{_f(s['atk_median'])} / {_f(s['atk_p95'])} | "
                f"{_f(s['eng_median'])} / {_f(s['eng_p95'])} | ~{theory_s(t, n)} | {sev} | "
                f"{s['invalid']} |")
        out += ["", "Teorik değer ilk görülme→alarm içindir: (`CONFIRM_N` − 1) × `SCAN_INTERVAL_T`, "
                "artı tarama süresi. Geçersiz = eski alarm temizlenmediği için dedup'a takılan deneme "
                "(orana katılmaz).", ""]

    obs = [w for w in windows if w.attempts == 0]
    out += ["## Yanlış alarm (saldırısız oturumlar, T4)", ""]
    if not obs:
        out += ["Saldırısız oturum yok.", ""]
    else:
        out += ["| Oturum | Senaryo | T | N | Süre (sa) | Alarm | Alarm/sa | Uyarı | Uyarı/sa "
                "| Auto-learn | Tarama | Başarısız | Ort. tarama (sn) |",
                "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
        for w in obs:
            out.append(
                f"| #{w.trial_id} | {w.scenario} | {w.scan_interval_t} | {w.confirm_n} | "
                f"{w.hours:.2f} | {w.false_alerts} | {_rate(w.false_alerts, w.hours)} | "
                f"{w.warnings} | {_rate(w.warnings, w.hours)} | {w.auto_learned} | {w.scans} | "
                f"{_pct(w.failed_scans, w.scans)} | {_f(w.avg_scan_s, 2)} |")
        tot_h = sum(w.hours for w in obs)
        out += ["", f"Toplam {tot_h:.2f} saat: {sum(w.false_alerts for w in obs)} alarm "
                f"({_rate(sum(w.false_alerts for w in obs), tot_h)}/sa), "
                f"{sum(w.warnings for w in obs)} uyarı ({_rate(sum(w.warnings for w in obs), tot_h)}/sa).",
                ""]
        listed = [(w.trial_id, b) for w in obs for b in w.false_alert_bssids]
        if listed:
            out += ["Yanlış alarm veren BSSID'ler: " + ", ".join(f"#{t} {b}" for t, b in listed), ""]

    if attempts:
        out += ["## Ayar duyarlılığı (T6: `SCAN_INTERVAL_T` × `CONFIRM_N`)", "",
                "| T (sn) | N | Deneme | Oran | Saldırı→alarm median (sn) | İlk görülme→alarm median (sn) "
                "| Teorik (sn) | Alarm/sa (saldırısız) |",
                "|---|---|---|---|---|---|---|---|"]
        combos: dict[tuple, list[Attempt]] = {}
        for a in attempts:
            combos.setdefault((a.scan_interval_t, a.confirm_n), []).append(a)
        for (t, n), group in sorted(combos.items()):
            s = summarize(group)
            same = [w for w in obs if (w.scan_interval_t, w.confirm_n) == (t, n)]
            fa = _rate(sum(w.false_alerts for w in same), sum(w.hours for w in same)) if same else "–"
            out.append(f"| {t} | {n} | {s['n']} | "
                       f"{_f(None if s['rate'] is None else 100 * s['rate'], 0)}% | "
                       f"{_f(s['atk_median'])} | {_f(s['eng_median'])} | ~{theory_s(t, n)} | {fa} |")
        out.append("")

    attack_wins = [w for w in windows if w.attempts > 0]
    if attack_wins:
        out += ["## Saldırı oturumlarında ek alarmlar", "",
                "Sahte AP dışında aynı pencerede açılan alarmlar (yanlış alarm adayı).", "",
                "| Oturum | Senaryo | Süre (sa) | Ek alarm | BSSID'ler | Tarama | Başarısız |",
                "|---|---|---|---|---|---|---|"]
        for w in attack_wins:
            out.append(f"| #{w.trial_id} | {w.scenario} | {w.hours:.2f} | {w.false_alerts} | "
                       f"{', '.join(w.false_alert_bssids) or '–'} | {w.scans} | "
                       f"{_pct(w.failed_scans, w.scans)} |")
        out.append("")
    return "\n".join(out)


def _rate(count: int, hours: float) -> str:
    return "–" if hours <= 0 else f"{count / hours:.2f}"


def _pct(part: int, whole: int) -> str:
    return "–" if whole == 0 else f"{100 * part / whole:.1f}%"


def write_csv(path: Path, rows: list) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        if not rows:
            return
        dicts = [asdict(r) for r in rows]
        for d in dicts:
            for k, v in d.items():
                if isinstance(v, list):
                    d[k] = "; ".join(v)
        w = csv.DictWriter(f, fieldnames=list(dicts[0]))
        w.writeheader()
        w.writerows(dicts)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Evaluation rapor üreticisi (README §7.3)")
    p.add_argument("--db", default=None, help="Veritabanı (varsayılan: DB_PATH / evil_twin.db)")
    p.add_argument("--out", help="report.md, attempts.csv ve windows.csv'nin yazılacağı klasör")
    args = p.parse_args(argv)
    trial_db.utf8_stdout()
    db = args.db or get_settings().db_path
    init_db(db)
    conn = get_connection(db)
    try:
        attempts, windows = load(conn)
    finally:
        conn.close()
    md = render_markdown(attempts, windows)
    print(md)
    if args.out:
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "report.md").write_text(md, encoding="utf-8")
        write_csv(out / "attempts.csv", attempts)
        write_csv(out / "windows.csv", windows)
        print(f"\nYazıldı: {out / 'report.md'}, attempts.csv, windows.csv", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
