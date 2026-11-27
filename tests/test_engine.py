"""Detection engine testleri (README §3, §7.2).

Eski adlar → yeni test kimlikleri: s1 → T1/T2 (güvenlik düşürme), s2 → aynı/güçlü
seviyede şifreli klon, s3 → T4 (yanlış alarm), s4 → T5 (dedup). BSSID kopyalama
(T3) ve güvenilmeyen SSID uyarıları (T7) ayrı bölümlerde.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from app.db import repository
from app.db.schema import init_schema
from app.detection.engine import DetectionEngine
from app.detection.profile import build_profile
from app.scanner.base import BssObservation, ScanResult

T0 = datetime(2026, 11, 1, 12, 0, tzinfo=timezone.utc)


def obs(ssid, bssid, sec, band="5", rssi=-50, channel=36):
    return BssObservation(
        ssid=ssid, bssid=bssid, rssi=rssi, channel=channel, band=band, security_type=sec,
        is_laa=bool(int(bssid[:2], 16) & 2),
    )


CAMPUS = [
    obs("CAMPUS", "a4:3e:51:11:22:30", "WPA2-Enterprise"),
    obs("CAMPUS", "a4:3e:51:11:22:40", "WPA2-Enterprise", band="2.4"),
    obs("eduroam", "a4:3e:51:11:22:31", "WPA2-Enterprise"),
]
HOME = [obs("HomeNet", "dc:a6:32:00:00:01", "WPA2-Personal")]


@pytest.fixture
def conn():
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    init_schema(c)
    uid = repository.create_user(c, "alice", "x")
    yield c, uid
    c.close()


def trust(c, uid, ssid, visible):
    return repository.insert_trusted(c, uid, build_profile(ssid, visible))


class Runner:
    def __init__(self, conn, confirm_n=2, reappear_after_s=300):
        self.conn = conn
        self.engine = DetectionEngine(confirm_n=confirm_n, reappear_after_s=reappear_after_s)
        self.i = 0

    def scan(self, observations, error=None):
        t = T0 + timedelta(seconds=10 * self.i)
        self.i += 1
        result = ScanResult(backend="test", requested_at=t, completed_at=t,
                            observations=list(observations), error=error)
        repository.insert_scan(self.conn, result)
        return self.engine.process(self.conn, result)


# ----------------------------------------------------------------- senaryolar


def test_s1_open_clone_is_critical(conn):
    c, uid = conn
    tid = trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=2)
    fake = obs("CAMPUS", "02:aa:bb:cc:dd:ee", "OPEN", band="2.4", rssi=-30)

    r1 = run.scan(CAMPUS + [fake])
    assert r1.alerts == []                       # confirm-n: ilk görülmede karar yok
    assert r1.pending == [(tid, "02:aa:bb:cc:dd:ee", 1)]

    r2 = run.scan(CAMPUS + [fake])
    assert len(r2.alerts) == 1
    a = r2.alerts[0]
    assert a.severity == "CRITICAL"
    assert any(x.startswith("security_downgrade") for x in a.reasons)
    assert any(x.startswith("unknown_oui") for x in a.reasons)
    assert any(x.startswith("laa_bssid") for x in a.reasons)
    assert a.first_seen_at == T0.isoformat()     # pending'e ilk girdiği an
    assert a.alerted_at == (T0 + timedelta(seconds=10)).isoformat()


def test_s1_psk_clone_of_enterprise_is_critical(conn):
    c, uid = conn
    trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=1)
    r = run.scan(CAMPUS + [obs("CAMPUS", "a4:3e:51:99:99:99", "WPA2-Personal")])
    # OUI aynı olsa bile Enterprise → PSK düşüşü CRITICAL
    assert [a.severity for a in r.alerts] == ["CRITICAL"]
    assert len(r.alerts[0].reasons) == 1


def test_s2_encrypted_clone_is_high(conn):
    c, uid = conn
    trust(c, uid, "HomeNet", HOME)
    run = Runner(c, confirm_n=2)
    hotspot = obs("HomeNet", "06:11:22:33:44:55", "WPA2-Personal")  # telefon, LAA
    run.scan(HOME + [hotspot])
    r = run.scan(HOME + [hotspot])
    assert len(r.alerts) == 1
    assert r.alerts[0].severity == "HIGH"
    kinds = {x.split(":")[0] for x in r.alerts[0].reasons}
    assert kinds == {"unknown_oui", "laa_bssid"}


def test_s2_stronger_security_mismatch_is_high(conn):
    c, uid = conn
    trust(c, uid, "HomeNet", HOME)
    run = Runner(c, confirm_n=1)
    r = run.scan(HOME + [obs("HomeNet", "dc:a6:32:00:00:09", "WPA3-Personal")])
    assert [a.severity for a in r.alerts] == ["HIGH"]
    assert r.alerts[0].reasons[0].startswith("security_mismatch")


def test_laa_only_is_medium(conn):
    c, uid = conn
    trust(c, uid, "HomeNet", HOME)
    run = Runner(c, confirm_n=1)
    # Aynı OUI ama LAA biti set (dc ^ 0x02 = de) → OUI de farklı olur; bu yüzden
    # OUI'yi profile ekleyip yalnızca LAA kuralını izole ediyoruz.
    c.execute("UPDATE trusted_networks SET ouis = ?", ('["dc:a6:32", "de:a6:32"]',))
    r = run.scan(HOME + [obs("HomeNet", "de:a6:32:00:00:02", "WPA2-Personal")])
    assert [a.severity for a in r.alerts] == ["MEDIUM"]


def test_s3_roaming_no_alert(conn):
    c, uid = conn
    tid = trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=2)
    new_ap = [obs("CAMPUS", "a4:3e:51:77:00:10", "WPA2-Enterprise"),
              obs("CAMPUS", "a4:3e:51:77:00:20", "WPA2-Enterprise", band="2.4")]
    for _ in range(5):
        r = run.scan(new_ap)
        assert r.alerts == []
    sources = {row["bssid"]: row["source"] for row in repository.known_bssids(c, tid)}
    assert sources["a4:3e:51:77:00:10"] == "auto_learned"
    assert sources["a4:3e:51:77:00:20"] == "auto_learned"
    assert sources["a4:3e:51:11:22:30"] == "initial"


def test_s4_dedup_no_repeat_alert(conn):
    c, uid = conn
    trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=2)
    fake = obs("CAMPUS", "02:aa:bb:cc:dd:ee", "OPEN")
    total = 0
    # açık / kapalı / tekrar açık — aynı BSSID için tek alarm
    for present in [1, 1, 1, 0, 0, 1, 1, 1]:
        r = run.scan(CAMPUS + ([fake] if present else []))
        total += len(r.alerts)
    assert total == 1
    row = c.execute("SELECT last_seen FROM alerts").fetchone()
    assert row["last_seen"] == (T0 + timedelta(seconds=70)).isoformat()


# ----------------------------------------------------------------- kapatılmış alarmın yeniden açılması


def _alert_and_close(c, run, observations, status):
    alerts = []
    while not alerts:
        alerts = run.scan(observations).alerts
    repository.set_alert_status(c, alerts[0].id, status)
    return alerts[0]


def test_acked_alert_reopens_when_same_bssid_downgrades(conn):
    # Saha bulgusu (27.11.2026): T2'de onaylanan hotspot aynı MAC ile Open açıldı, alarm gelmedi.
    c, uid = conn
    trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=2)
    wpa2 = obs("CAMPUS", "ba:2c:fd:c6:f1:04", "WPA2-Personal", band="2.4")
    first = _alert_and_close(c, run, CAMPUS + [wpa2], "acked")
    assert first.severity == "CRITICAL"

    open_ = obs("CAMPUS", "ba:2c:fd:c6:f1:04", "OPEN", band="2.4")
    r = run.scan(CAMPUS + [open_])                    # onaylanmış BSSID → ek onay beklenmez
    assert len(r.alerts) == 1
    a = r.alerts[0]
    assert a.id == first.id and a.reopened and a.severity == "CRITICAL"
    assert a.reasons[-1] == ("reopened_security_changed: alarm sonrası güvenlik türü "
                             "değişti (WPA2-Personal → OPEN)")
    assert a.alerted_at == first.alerted_at           # latency ilk tespite göre kalır
    row = repository.get_alert(c, first.id)
    assert row["status"] == "open"
    assert c.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] == 1
    assert run.scan(CAMPUS + [open_]).alerts == []    # zaten açık → tekrar bildirilmez


def test_acked_alert_reopen_raises_severity(conn):
    c, uid = conn
    trust(c, uid, "HomeNet", HOME)
    run = Runner(c, confirm_n=1)
    # Aynı tür, telefon → HIGH; sonra aynı MAC şifresiz → CRITICAL'a yükselir.
    first = _alert_and_close(c, run, HOME + [obs("HomeNet", "06:11:22:33:44:55", "WPA2-Personal")],
                             "acked")
    assert first.severity == "HIGH"
    r = run.scan(HOME + [obs("HomeNet", "06:11:22:33:44:55", "OPEN")])
    assert [(a.id, a.severity) for a in r.alerts] == [(first.id, "CRITICAL")]


def test_acked_alert_stays_closed_when_nothing_changes(conn):
    c, uid = conn
    trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=1, reappear_after_s=300)
    fake = obs("CAMPUS", "02:aa:bb:cc:dd:ee", "OPEN")
    _alert_and_close(c, run, CAMPUS + [fake], "acked")
    for present in [1, 0, 0, 1, 1]:                    # kısa kesinti (< 300 sn)
        assert run.scan(CAMPUS + ([fake] if present else [])).alerts == []


def test_acked_alert_reopens_after_long_absence(conn):
    c, uid = conn
    trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=1, reappear_after_s=30)   # tarama aralığı 10 sn
    fake = obs("CAMPUS", "02:aa:bb:cc:dd:ee", "OPEN")
    first = _alert_and_close(c, run, CAMPUS + [fake], "acked")
    for _ in range(3):
        run.scan(CAMPUS)                               # 40 sn görünmedi
    r = run.scan(CAMPUS + [fake])
    assert [a.id for a in r.alerts] == [first.id]
    assert r.alerts[0].reasons[-1].startswith("reopened_reappeared")


def test_false_positive_is_not_reopened_on_reappearance(conn):
    c, uid = conn
    trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=1, reappear_after_s=30)
    fake = obs("CAMPUS", "02:aa:bb:cc:dd:ee", "OPEN")
    _alert_and_close(c, run, CAMPUS + [fake], "false_positive")
    for _ in range(3):
        run.scan(CAMPUS)
    assert run.scan(CAMPUS + [fake]).alerts == []


def test_clone_alert_not_reopened_when_real_ap_returns(conn):
    # Bilinen BSSID'nin Open klonu alarm verdi ve onaylandı; gerçek AP aynı BSSID'yle
    # profile uygun türde (Enterprise) görülünce alarm yeniden açılmamalı.
    c, uid = conn
    trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=1)
    clone = obs("CAMPUS", "a4:3e:51:11:22:30", "OPEN")
    _alert_and_close(c, run, CAMPUS[1:] + [clone], "acked")
    assert run.scan(CAMPUS).alerts == []


def test_pending_resets_when_not_consecutive(conn):
    c, uid = conn
    trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=2)
    fake = obs("CAMPUS", "02:aa:bb:cc:dd:ee", "OPEN")
    assert run.scan(CAMPUS + [fake]).alerts == []
    assert run.scan(CAMPUS).alerts == []            # kayboldu → sayaç sıfır
    assert run.scan(CAMPUS + [fake]).alerts == []   # yeniden 1
    assert len(run.scan(CAMPUS + [fake]).alerts) == 1


def test_failed_scan_does_not_reset_pending(conn):
    c, uid = conn
    trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=2)
    fake = obs("CAMPUS", "02:aa:bb:cc:dd:ee", "OPEN")
    run.scan(CAMPUS + [fake])
    run.scan([], error="scan_timeout")
    assert len(run.scan(CAMPUS + [fake]).alerts) == 1


@pytest.mark.parametrize("n", [1, 2, 3])
def test_confirm_n_controls_latency(conn, n):
    c, uid = conn
    trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=n)
    fake = obs("CAMPUS", "02:aa:bb:cc:dd:ee", "OPEN")
    for k in range(1, 5):
        if run.scan(CAMPUS + [fake]).alerts:
            break
    assert k == n


def test_untrusted_ssid_is_ignored(conn):
    c, uid = conn
    trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=1)
    r = run.scan(CAMPUS + [obs("Cafe", "02:00:00:00:00:01", "OPEN")])
    assert r.alerts == [] and r.auto_learned == [] and r.pending == []
    assert r.warnings == []


# ----------------------------------------------------------------- A1: BSSID kopyalama


def test_cloned_known_bssid_with_open_is_critical(conn):
    c, uid = conn
    tid = trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=2)
    # Saldırgan gerçek AP'nin BSSID'sini birebir kopyalıyor (OUI/LAA aynı) ama şifresiz.
    clone = obs("CAMPUS", "a4:3e:51:11:22:30", "OPEN", channel=6, band="2.4")
    real_without_first = CAMPUS[1:]

    r1 = run.scan(real_without_first + [clone])
    assert r1.alerts == [] and r1.pending == [(tid, "a4:3e:51:11:22:30", 1)]
    r2 = run.scan(real_without_first + [clone])
    assert [a.severity for a in r2.alerts] == ["CRITICAL"]
    assert r2.alerts[0].reasons[0].startswith("bssid_clone_downgrade")
    # BSSID bilinenlerde kalır, alarm tekrar üretilmez (dedup)
    assert "a4:3e:51:11:22:30" in {k["bssid"] for k in repository.known_bssids(c, tid)}
    assert run.scan(real_without_first + [clone]).alerts == []


def test_known_bssid_stronger_security_change_is_high(conn):
    c, uid = conn
    trust(c, uid, "HomeNet", HOME)
    run = Runner(c, confirm_n=1)
    r = run.scan([obs("HomeNet", "dc:a6:32:00:00:01", "WPA3-Personal")])
    assert [a.severity for a in r.alerts] == ["HIGH"]
    assert r.alerts[0].reasons[0].startswith("bssid_security_changed")


def test_known_bssid_transient_mismatch_resets(conn):
    c, uid = conn
    tid = trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=2)
    clone = obs("CAMPUS", "a4:3e:51:11:22:30", "OPEN")
    assert run.scan(CAMPUS[1:] + [clone]).alerts == []
    assert run.scan(CAMPUS).alerts == []                    # normale döndü → sayaç sıfır
    assert repository.pending_for(c, tid) == {}
    assert run.scan(CAMPUS[1:] + [clone]).alerts == []      # yeniden 1


def test_same_bssid_on_two_channels_is_flagged(conn):
    c, uid = conn
    trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=1)
    # Gerçek AP + aynı BSSID ve aynı güvenlikle başka kanalda bir kopya, aynı taramada.
    twin = obs("CAMPUS", "a4:3e:51:11:22:30", "WPA2-Enterprise", channel=149)
    r = run.scan(CAMPUS + [twin])
    assert [a.severity for a in r.alerts] == ["HIGH"]
    assert r.alerts[0].reasons == [
        "duplicate_bssid: aynı BSSID aynı taramada 2 farklı kanalda (36, 149) "
        "— BSSID kopyalanmış olabilir"]


def test_both_entries_of_duplicate_bssid_are_kept(conn):
    c, uid = conn
    trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=1)
    # Yeni BSSID iki girdiyle: biri Enterprise, biri OPEN → en zayıfı esas alınır.
    new = "a4:3e:51:55:55:55"
    r = run.scan(CAMPUS + [obs("CAMPUS", new, "WPA2-Enterprise"),
                           obs("CAMPUS", new, "OPEN", channel=1)])
    assert [a.severity for a in r.alerts] == ["CRITICAL"]
    kinds = {x.split(":")[0] for x in r.alerts[0].reasons}
    assert kinds == {"security_downgrade", "duplicate_bssid"}


# ----------------------------------------------------------------- A2: güvenilmeyen ağlar


def test_untrusted_open_and_enterprise_mix_warns(conn):
    c, _ = conn
    run = Runner(c, confirm_n=2)
    cafe = [obs("Airport", "a4:3e:51:00:00:01", "WPA2-Enterprise"),
            obs("Airport", "a4:3e:51:00:00:02", "WPA2-Enterprise")]
    fake = obs("Airport", "06:11:22:33:44:55", "OPEN")
    assert run.scan(cafe).warnings == []
    assert run.scan(cafe + [fake]).warnings == []          # confirm-n
    r = run.scan(cafe + [fake])
    assert len(r.warnings) == 1
    w = r.warnings[0]
    assert w.ssid == "Airport" and w.reasons[0].startswith("open_and_encrypted")
    assert w.details == {"OPEN": ["06:11:22:33:44:55"],
                         "WPA2-Enterprise": ["a4:3e:51:00:00:01", "a4:3e:51:00:00:02"]}
    assert run.scan(cafe + [fake]).warnings == []          # dedup
    assert len(repository.list_warnings(c, "open")) == 1


def test_untrusted_enterprise_personal_mix_warns(conn):
    c, _ = conn
    run = Runner(c, confirm_n=1)
    r = run.scan([obs("Corp", "a4:3e:51:00:00:01", "WPA3-Enterprise"),
                  obs("Corp", "06:00:00:00:00:01", "WPA2-Personal")])
    assert [w.reasons[0].split(":")[0] for w in r.warnings] == ["enterprise_and_personal"]


@pytest.mark.parametrize("types", [
    ["WPA2-Personal", "WPA3-Personal"],          # meşru WPA3 geçişi
    ["WPA2-Personal", "WPA2/WPA3-Transition"],
    ["OPEN", "OPEN"],
])
def test_untrusted_benign_mixes_do_not_warn(conn, types):
    c, _ = conn
    run = Runner(c, confirm_n=1)
    r = run.scan([obs("Net", f"10:00:00:00:00:0{i}", t) for i, t in enumerate(types)])
    assert r.warnings == []


def test_trusted_and_hidden_ssids_are_not_warned(conn):
    c, uid = conn
    trust(c, uid, "CAMPUS", CAMPUS)
    run = Runner(c, confirm_n=1)
    r = run.scan(CAMPUS + [obs("CAMPUS", "02:aa:bb:cc:dd:ee", "OPEN"),
                           obs("", "10:00:00:00:00:01", "OPEN"),
                           obs("", "10:00:00:00:00:02", "WPA2-Enterprise")])
    assert r.warnings == [] and len(r.alerts) == 1


def test_untrusted_suspect_counter_requires_consecutive(conn):
    c, _ = conn
    run = Runner(c, confirm_n=2)
    mix = [obs("X", "a4:3e:51:00:00:01", "WPA2-Enterprise"), obs("X", "06:00:00:00:00:01", "OPEN")]
    assert run.scan(mix).warnings == []
    assert run.scan(mix[:1]).warnings == []                 # çakışma kayboldu → sıfır
    assert run.scan(mix).warnings == []
    assert len(run.scan(mix).warnings) == 1


def test_untrusted_duplicate_bssid_warns(conn):
    c, _ = conn
    run = Runner(c, confirm_n=1)
    r = run.scan([obs("Kafe", "10:00:00:00:00:01", "WPA2-Personal", channel=1),
                  obs("Kafe", "10:00:00:00:00:01", "WPA2-Personal", channel=11)])
    assert len(r.warnings) == 1
    assert r.warnings[0].reasons[0].startswith("duplicate_bssid")
