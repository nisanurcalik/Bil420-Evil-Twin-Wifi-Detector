"""Evaluation denemelerini işaretler (README §7.4). Doğrudan veritabanına yazar.

Sunucu (`uvicorn app.main:app`) ayrı pencerede çalışırken kullanılır:

    python -m scripts.run_trial start T1                 # oturum aç (ayarlar sunucudan okunur)
    python -m scripts.run_trial attempt                  # etkileşimli tek deneme (önerilen)
    python -m scripts.run_trial attempt                  # … ≥10 kez
    python -m scripts.run_trial end
    python -m scripts.run_trial status

Elle işaretleme: `on` (sahte AP açıldı) ve `off` (kapandı). `attempt` ikisini
birleştirir: Enter → attack_on, alarmı canlı bekler ve süreyi yazar, Enter →
attack_off. `off` varsayılan olarak yakalanan sahte AP'nin alarm kaydını siler
(ölçüm `trial_events`'e kopyalandıktan sonra), çünkü telefonlar aynı rastgele
MAC'i tekrar kullanabilir; `--keep` ile silinmez.

T4 (yanlış alarm) için saldırısız oturum: `start T4`, bekle, `end`.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import get_settings  # noqa: E402
from app.db import repository  # noqa: E402
from app.db.schema import get_connection, init_db  # noqa: E402
from scripts import trial_db  # noqa: E402
from scripts.trial_db import TrialError, parse_ts  # noqa: E402


def server_params(conn) -> tuple[int | None, int | None, str]:
    """Çalışan sunucunun SCAN_INTERVAL_T / CONFIRM_N değeri (runtime_config)."""
    cfg = repository.get_runtime_config(conn)
    if "scan_interval_t" in cfg and "confirm_n" in cfg:
        return int(cfg["scan_interval_t"]), int(cfg["confirm_n"]), cfg.get("started_at", "?")
    return None, None, ""


def warn_if_scanner_idle(conn, interval: int) -> None:
    row = conn.execute("SELECT completed_at FROM scans ORDER BY id DESC LIMIT 1").fetchone()
    if row is None:
        print("UYARI: hiç tarama yok — sunucu çalışıyor mu?")
        return
    age = (parse_ts(trial_db.now_iso()) - parse_ts(row["completed_at"])).total_seconds()
    if age > 3 * interval:
        print(f"UYARI: son tarama {age:.0f} sn önce — sunucu çalışıyor mu?")


def fmt_snap(snap: dict, on_at: str) -> str:
    if not snap["detected"]:
        msg = "alarm yok"
        if snap.get("stale_bssids"):
            msg += (f" — DİKKAT: eski alarmı olan BSSID yeniden görüldü {snap['stale_bssids']}; "
                    "dedup yeni alarmı engelledi, deneme geçersiz. Sahte AP kapalıyken "
                    "`clear` ile temizleyip tekrar deneyin.")
        return msg
    lat = (parse_ts(snap["alerted_at"]) - parse_ts(on_at)).total_seconds()
    eng = (parse_ts(snap["alerted_at"]) - parse_ts(snap["first_seen_at"])).total_seconds()
    return (f"{snap['severity']} {snap['bssid']} — saldırı→alarm {lat:.1f} sn, "
            f"ilk görülme→alarm {eng:.1f} sn")


# --------------------------------------------------------------------------- komutlar


def cmd_start(conn, args) -> None:
    interval, confirm, started = server_params(conn)
    if args.scan_interval is not None:
        interval = args.scan_interval
    if args.confirm_n is not None:
        confirm = args.confirm_n
    if interval is None or confirm is None:
        s = get_settings()
        interval, confirm = s.scan_interval_t, s.confirm_n
        print("UYARI: sunucunun ayarları DB'de yok (sunucu bu sürümle hiç başlatılmadı mı?); "
              f"bu pencerenin ayarları kullanılıyor: T={interval}, N={confirm}")
    else:
        print(f"Sunucu ayarları (başlangıç {started}): T={interval} sn, N={confirm}")
    warn_if_scanner_idle(conn, interval)
    tid = trial_db.start_trial(conn, args.scenario, args.ssid, interval, confirm, args.note)
    print(f"Oturum #{tid} başladı: {args.scenario}, SSID={args.ssid}")


def cmd_on(conn, args) -> None:
    at = trial_db.attack_on(conn)
    print(f"attack_on {at}")


def cmd_off(conn, args) -> None:
    trial = trial_db.require_active(conn)
    on_at = trial_db.trial_events(conn, trial["id"])[-1]["at"]
    snap = trial_db.attack_off(conn, clear=not args.keep)
    print("attack_off —", fmt_snap(snap, on_at))
    if snap.get("cleared"):
        print("  (alarm kaydı ölçüm kopyalandıktan sonra silindi)")


GONE_SCANS = 3  # AP bu kadar ardışık taramada görünmezse "kapandı" sayılır
GONE_TIMEOUT_S = 180


def wait_gone_and_clear(conn, ssid: str, bssids: list[str]) -> bool:
    """AP'ler GONE_SCANS taramadır görünmeyene kadar bekler, sonra alarm kayıtlarını siler.

    Erken silinirse Windows önbelleğindeki kapanmış AP yeniden alarm açar ve
    sonraki deneme dedup yüzünden geçersiz olur.
    """
    if not bssids:
        return True
    print(f"Sahte AP'nin tarama listesinden düşmesi bekleniyor ({GONE_SCANS} tarama)… "
          "(Ctrl+C: vazgeç)")
    deadline = time.monotonic() + GONE_TIMEOUT_S
    try:
        while time.monotonic() < deadline:
            counts = {b: trial_db.scans_without(conn, b) for b in bssids}
            if all(c >= GONE_SCANS for c in counts.values()):
                print()
                for b in bssids:
                    trial_db.clear_bssid(conn, ssid, b)
                print(f"  temizlendi: {bssids} — sonraki deneme için hazır.")
                return True
            print(f"\r  görünmediği tarama: {min(counts.values())}/{GONE_SCANS}", end="",
                  flush=True)
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    print()
    print(f"UYARI: {bssids} hâlâ görünüyor; sahte AP gerçekten kapalı mı? "
          "Kapatıp `attempt`'i yeniden çalıştırın (başta yine beklenir).")
    return False


def cmd_attempt(conn, args) -> None:
    trial = trial_db.require_active(conn)
    lingering = trial_db.lingering_bssids(conn, trial["ssid"])
    if lingering:
        print(f"Önceki denemeden kalan alarm kaydı: {lingering}")
        if not wait_gone_and_clear(conn, trial["ssid"], lingering):
            return
    n = sum(1 for e in trial_db.trial_events(conn, trial["id"]) if e["event"] == "attack_on")
    print(f"Oturum #{trial['id']} {trial['scenario']} — deneme {n + 1}. "
          f"Sahte AP kapalı olmalı.")
    input("Sahte AP'yi AÇTIĞINIZ AN Enter'a basın… ")
    on_at = trial_db.attack_on(conn)
    print("attack_on işaretlendi; alarm bekleniyor (Ctrl+C: beklemeyi bırak)")
    deadline = time.monotonic() + args.timeout
    snap = None
    interrupted = False
    try:
        while time.monotonic() < deadline:
            snap = trial_db.detection_snapshot(conn, trial["ssid"], on_at, None)
            if snap["detected"]:
                break
            elapsed = args.timeout - (deadline - time.monotonic())
            print(f"\r  {elapsed:5.0f} sn…", end="", flush=True)
            time.sleep(1)
    except KeyboardInterrupt:
        interrupted = True
    print()
    if snap and snap["detected"]:
        print("ALARM:", fmt_snap(snap, on_at))
    elif interrupted:
        print("Bekleme durduruldu; alarm henüz gelmedi (kapatınca yine kontrol edilir).")
    else:
        print(f"{args.timeout} sn içinde alarm gelmedi.")
    input("Sahte AP'yi KAPATIN, sonra Enter'a basın… ")
    snap = trial_db.attack_off(conn, clear=False)
    print("attack_off —", fmt_snap(snap, on_at))
    if not args.keep:
        wait_gone_and_clear(conn, trial["ssid"], trial_db.lingering_bssids(conn, trial["ssid"]))


def cmd_clear(conn, args) -> None:
    trial = trial_db.active_trial(conn)
    ssid = args.ssid or (trial["ssid"] if trial else None)
    if ssid is None:
        raise TrialError("Açık oturum yok; --ssid verin.")
    cleared = trial_db.clear_alerts(conn, ssid, args.bssid)
    print(f"{ssid}: alarm kaydı silindi {cleared}" if cleared
          else f"{ssid}: silinecek alarm kaydı yok")


def cmd_end(conn, args) -> None:
    tid = trial_db.end_trial(conn)
    print(f"Oturum #{tid} bitti.")


def cmd_status(conn, args) -> None:
    active = trial_db.active_trial(conn)
    for t in trial_db.all_trials(conn)[-args.last:]:
        ev = trial_db.trial_events(conn, t["id"])
        ons = sum(1 for e in ev if e["event"] == "attack_on")
        det = sum(1 for e in ev if e["event"] == "attack_off"
                  and json.loads(e["detail"] or "{}").get("detected"))
        mark = " (AÇIK)" if active and active["id"] == t["id"] else ""
        print(f"#{t['id']} {t['scenario']:<4} {t['ssid']:<12} T={t['scan_interval_t']} "
              f"N={t['confirm_n']} {t['at'][:19]}  saldırı={ons} yakalanan={det}{mark}")


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Evaluation deneme işaretleyici (README §7.4)")
    p.add_argument("--db", default=None, help="Veritabanı (varsayılan: DB_PATH / evil_twin.db)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("start", help="deneme oturumu aç")
    s.add_argument("scenario", help="T1, T2, T4, T6 …")
    s.add_argument("--ssid", default="TOBB-ETU", help="saldırılan güvenilen SSID")
    s.add_argument("--note")
    s.add_argument("--scan-interval", type=int, help="sunucunun değerini ezer")
    s.add_argument("--confirm-n", type=int, help="sunucunun değerini ezer")

    sub.add_parser("on", help="sahte AP açıldı")
    o = sub.add_parser("off", help="sahte AP kapandı")
    o.add_argument("--keep", action="store_true", help="yakalanan alarm kaydını silme")
    a = sub.add_parser("attempt", help="etkileşimli tek saldırı denemesi")
    a.add_argument("--timeout", type=int, default=120)
    a.add_argument("--keep", action="store_true", help="yakalanan alarm kaydını silme")
    cl = sub.add_parser("clear", help="SSID'deki duran alarm kayıtlarını sil (sahte AP kapalıyken)")
    cl.add_argument("--bssid", help="yalnızca bu BSSID")
    cl.add_argument("--ssid", help="varsayılan: açık oturumun SSID'si")
    sub.add_parser("end", help="oturumu bitir")
    st = sub.add_parser("status", help="son oturumlar")
    st.add_argument("--last", type=int, default=10)

    args = p.parse_args(argv)
    trial_db.utf8_stdout()
    db = args.db or get_settings().db_path
    init_db(db)
    conn = get_connection(db)
    handlers = {"start": cmd_start, "on": cmd_on, "off": cmd_off, "attempt": cmd_attempt,
                "clear": cmd_clear, "end": cmd_end, "status": cmd_status}
    try:
        handlers[args.cmd](conn, args)
    except TrialError as e:
        print("HATA:", e, file=sys.stderr)
        return 1
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
