"""Detection engine testleri — S1/S2/S3/S4 mock senaryoları (README §3.2, §7.1)."""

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


def obs(ssid, bssid, sec, band="5", rssi=-50):
    return BssObservation(
        ssid=ssid, bssid=bssid, rssi=rssi, channel=36, band=band, security_type=sec,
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
    def __init__(self, conn, confirm_n=2):
        self.conn = conn
        self.engine = DetectionEngine(confirm_n=confirm_n)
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
