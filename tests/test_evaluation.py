"""Evaluation araçları testleri: scripts/trial_db.py, run_trial, eval_report (README §7)."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from app.db import repository
from app.db.schema import init_schema
from app.detection.engine import DetectionEngine
from app.detection.profile import build_profile
from app.scanner.base import BssObservation, ScanResult
from scripts import eval_report, run_trial, trial_db
from scripts.trial_db import TrialError

T0 = datetime(2026, 11, 28, 10, 0, tzinfo=timezone.utc)


def at(sec: float) -> str:
    return (T0 + timedelta(seconds=sec)).isoformat()


def obs(ssid, bssid, sec):
    return BssObservation(ssid=ssid, bssid=bssid, rssi=-50, channel=6, band="2.4",
                          security_type=sec, is_laa=bool(int(bssid[:2], 16) & 2))


CAMPUS = [obs("CAMPUS", "bc:ab:f5:00:00:01", "WPA3-Enterprise"),
          obs("CAMPUS", "bc:ab:f5:00:00:02", "WPA3-Enterprise")]
FAKE = obs("CAMPUS", "ba:2c:fd:c6:f1:04", "OPEN")       # telefon: LAA, düşürülmüş


@pytest.fixture
def conn():
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    init_schema(c)
    uid = repository.create_user(c, "alice", "x")
    repository.insert_trusted(c, uid, build_profile("CAMPUS", CAMPUS))
    yield c
    c.close()


class Scanner:
    def __init__(self, conn, confirm_n=2):
        self.conn = conn
        self.engine = DetectionEngine(confirm_n=confirm_n)

    def at(self, sec, observations, error=None):
        t = T0 + timedelta(seconds=sec)
        r = ScanResult(backend="test", requested_at=t - timedelta(seconds=2), completed_at=t,
                       observations=list(observations), error=error)
        repository.insert_scan(self.conn, r)
        return self.engine.process(self.conn, r)


def test_attack_trial_end_to_end(conn):
    sc = Scanner(conn)
    trial_db.start_trial(conn, "T1", "CAMPUS", 10, 2, at=at(0))
    sc.at(0, CAMPUS)
    sc.at(10, CAMPUS)

    # Deneme 1: sahte AP 15. sn'de açılıyor, 20'de ilk görülme, 30'da alarm.
    trial_db.attack_on(conn, at=at(15))
    sc.at(20, CAMPUS + [FAKE])
    live = trial_db.detection_snapshot(conn, "CAMPUS", at(15), None)
    assert not live["detected"]
    sc.at(30, CAMPUS + [FAKE])
    snap = trial_db.attack_off(conn, at=at(35))
    assert snap["detected"] and snap["severity"] == "CRITICAL" and snap["cleared"]
    assert snap["first_seen_at"] == at(20) and snap["alerted_at"] == at(30)
    assert conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 0   # temizlendi

    # Deneme 2: aynı MAC — temizlendiği için yeni alarm açılır. Bu sefer silinmiyor.
    sc.at(40, CAMPUS)
    trial_db.attack_on(conn, at=at(45))
    sc.at(50, CAMPUS + [FAKE])
    sc.at(60, CAMPUS + [FAKE])
    assert trial_db.attack_off(conn, at=at(65), clear=False)["detected"]

    # Deneme 3: eski alarm duruyor → dedup, yeni alarm yok → geçersiz deneme.
    sc.at(70, CAMPUS)
    trial_db.attack_on(conn, at=at(75))
    sc.at(80, CAMPUS + [FAKE])
    sc.at(90, CAMPUS + [FAKE])
    snap3 = trial_db.attack_off(conn, at=at(95))
    assert not snap3["detected"] and snap3["stale_bssids"] == [FAKE.bssid]
    trial_db.end_trial(conn, at=at(100))

    attempts, windows = eval_report.load(conn)
    assert [(a.no, a.detected, a.invalid) for a in attempts] == [
        (1, True, False), (2, True, False), (3, False, True)]
    assert [a.attack_latency_s for a in attempts[:2]] == [15.0, 15.0]
    assert [a.engine_latency_s for a in attempts[:2]] == [10.0, 10.0]
    s = eval_report.summarize(attempts)
    assert (s["n"], s["detected"], s["rate"], s["invalid"]) == (2, 2, 1.0, 1)
    assert s["atk_median"] == 15.0 and s["eng_p95"] == 10.0

    (w,) = windows
    assert (w.attempts, w.detected, w.false_alerts) == (3, 2, 0)   # sahte AP yanlış alarm sayılmaz
    assert w.scans == 10 and w.avg_scan_s == 2.0

    md = eval_report.render_markdown(attempts, windows)
    assert "| T1 | 10 | 2 | 2 | 2 | 100% | 15.0 / 15.0 | 10.0 / 10.0 | ~10 |" in md


def test_observation_window_counts_false_alarms(conn):
    sc = Scanner(conn, confirm_n=1)
    trial_db.start_trial(conn, "T4", "CAMPUS", 10, 1, at=at(0))
    real_far = obs("CAMPUS", "5c:b1:2e:9a:18:6f", "WPA3-Enterprise")  # profilde olmayan üretici
    roaming = obs("CAMPUS", "bc:ab:f5:00:00:99", "WPA3-Enterprise")
    sc.at(10, CAMPUS + [roaming])
    sc.at(20, CAMPUS + [real_far])
    sc.at(30, [], error="scan_timeout")
    trial_db.end_trial(conn, at=at(3600))

    attempts, windows = eval_report.load(conn)
    assert attempts == []
    (w,) = windows
    assert w.hours == 1.0 and w.false_alerts == 1 and w.auto_learned == 1
    assert w.false_alert_bssids == ["CAMPUS 5c:b1:2e:9a:18:6f"]
    assert (w.scans, w.failed_scans) == (3, 1)
    md = eval_report.render_markdown(attempts, windows)
    assert "Toplam 1.00 saat: 1 alarm (1.00/sa)" in md


def test_detection_prefers_critical_over_earlier_false_alarm(conn):
    sc = Scanner(conn, confirm_n=1)
    trial_db.start_trial(conn, "T2", "CAMPUS", 10, 1, at=at(0))
    trial_db.attack_on(conn, at=at(5))
    sc.at(10, CAMPUS + [obs("CAMPUS", "5c:b1:2e:9a:18:6f", "WPA3-Enterprise")])  # HIGH
    sc.at(20, CAMPUS + [obs("CAMPUS", "ba:2c:fd:c6:f1:04", "WPA2-Personal")])    # CRITICAL
    snap = trial_db.attack_off(conn, at=at(25))
    assert snap["bssid"] == "ba:2c:fd:c6:f1:04"
    assert snap["other_alert_bssids"] == ["5c:b1:2e:9a:18:6f"]


def test_clear_recovers_from_alert_opened_before_attempt(conn):
    # Sahte AP deneme başlamadan görünüp alarm açtırdı (mock döngüsünde yaşandı):
    # sonraki deneme dedup'a takılır; `clear` sonrası deneme yeniden geçerli olur.
    sc = Scanner(conn)
    trial_db.start_trial(conn, "T1", "CAMPUS", 10, 2, at=at(0))
    sc.at(10, CAMPUS + [FAKE])
    sc.at(20, CAMPUS + [FAKE])                              # deneme dışı alarm
    sc.at(30, CAMPUS)
    trial_db.attack_on(conn, at=at(35))
    sc.at(40, CAMPUS + [FAKE])
    sc.at(50, CAMPUS + [FAKE])
    assert trial_db.attack_off(conn, at=at(55))["stale_bssids"] == [FAKE.bssid]

    assert trial_db.clear_alerts(conn, "CAMPUS") == [FAKE.bssid]
    assert trial_db.clear_alerts(conn, "CAMPUS") == []
    sc.at(60, CAMPUS)
    trial_db.attack_on(conn, at=at(65))
    sc.at(70, CAMPUS + [FAKE])
    sc.at(80, CAMPUS + [FAKE])
    assert trial_db.attack_off(conn, at=at(85))["detected"]


def test_flow_errors(conn):
    with pytest.raises(TrialError):
        trial_db.attack_on(conn)
    trial_db.start_trial(conn, "T1", "CAMPUS", 10, 2)
    with pytest.raises(TrialError):
        trial_db.start_trial(conn, "T1", "CAMPUS", 10, 2)
    with pytest.raises(TrialError):
        trial_db.attack_off(conn)
    trial_db.attack_on(conn)
    with pytest.raises(TrialError):
        trial_db.attack_on(conn)
    with pytest.raises(TrialError):
        trial_db.end_trial(conn)            # saldırı açıkken bitirilemez
    trial_db.attack_off(conn)
    trial_db.end_trial(conn)
    assert trial_db.active_trial(conn) is None


def test_p95_nearest_rank():
    assert eval_report.p95([]) is None
    assert eval_report.p95([5.0]) == 5.0
    assert eval_report.p95([float(x) for x in range(1, 11)]) == 10.0
    assert eval_report.p95([float(x) for x in range(1, 21)]) == 19.0


def test_cli_uses_server_runtime_config(tmp_path, capsys):
    db = str(tmp_path / "e.db")
    c = repository  # kısaltma
    from app.db.schema import get_connection, init_db
    init_db(db)
    conn = get_connection(db)
    c.set_runtime_config(conn, {"scan_interval_t": 5, "confirm_n": 3, "started_at": "x"})
    conn.close()

    assert run_trial.main(["--db", db, "start", "T6", "--ssid", "CAMPUS"]) == 0
    assert "T=5 sn, N=3" in capsys.readouterr().out
    assert run_trial.main(["--db", db, "on"]) == 0
    assert run_trial.main(["--db", db, "end"]) == 1            # saldırı açık → hata
    assert run_trial.main(["--db", db, "off"]) == 0
    assert run_trial.main(["--db", db, "end"]) == 0
    assert run_trial.main(["--db", db, "clear"]) == 1          # açık oturum yok, --ssid yok
    assert run_trial.main(["--db", db, "clear", "--ssid", "CAMPUS"]) == 0
    assert run_trial.main(["--db", db, "status"]) == 0
    out = capsys.readouterr().out
    assert "T6" in out and "T=5 N=3" in out and "saldırı=1 yakalanan=0" in out

    assert eval_report.main(["--db", db, "--out", str(tmp_path / "rep")]) == 0
    assert (tmp_path / "rep" / "report.md").exists()
    assert (tmp_path / "rep" / "attempts.csv").read_text(encoding="utf-8").startswith("trial_id,")


def test_legacy_trial_events_table_is_replaced():
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    c.executescript(
        "CREATE TABLE trusted_networks (id INTEGER PRIMARY KEY, user_id INTEGER, ssid TEXT, "
        "ouis TEXT, security_types TEXT, sibling_ssids TEXT, allow_laa INTEGER, created_at TEXT);"
        "CREATE TABLE alerts (id INTEGER PRIMARY KEY, trusted_network_id INTEGER, ssid TEXT, "
        "bssid TEXT, severity TEXT, reasons TEXT, first_seen_at TEXT, alerted_at TEXT, "
        "status TEXT, last_seen TEXT);"
        "CREATE TABLE trial_events (id INTEGER PRIMARY KEY AUTOINCREMENT, scenario TEXT NOT NULL, "
        "event TEXT NOT NULL CHECK (event IN ('start','hotspot_on','hotspot_off','end')), "
        "at TEXT NOT NULL);"
    )
    init_schema(c)
    cols = {r[1] for r in c.execute("PRAGMA table_info(trial_events)")}
    assert {"trial_id", "ssid", "scan_interval_t", "confirm_n", "detail"} <= cols
    trial_db.start_trial(c, "T1", "X", 10, 2)
    trial_db.attack_on(c)                                    # yeni enum kabul ediliyor
