"""Survey modülü testleri (README §6): aggregation, gizlilik, oturum akışı, API."""

from __future__ import annotations

import csv
import io
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from app.auth.rate_limit import login_limiter
from app.config import get_settings
from app.db import repository
from app.db.schema import get_connection, init_db, init_schema
from app.scanner.base import BssObservation, ScanResult
from app.survey import aggregation

PASSWORD = "very-secret-pass"


def o(ssid, bssid, sec, band="5", pmf="none", rssi=-50):
    return BssObservation(ssid=ssid, bssid=bssid, rssi=rssi, channel=36, band=band,
                          security_type=sec, pmf=pmf, is_laa=bool(int(bssid[:2], 16) & 2))


def scan(conn, observations, tag=None, at=None, error=None):
    t = at or datetime.now(timezone.utc)
    r = ScanResult(backend="test", requested_at=t, completed_at=t,
                   observations=observations, error=error)
    return repository.insert_scan(conn, r, tag)


@pytest.fixture
def conn():
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    init_schema(c)
    yield c
    c.close()


CAMPUS = [
    o("CAMPUS", "a4:3e:51:11:22:30", "WPA2-Enterprise", pmf="capable"),
    o("CAMPUS", "a4:3e:51:11:22:40", "WPA2-Enterprise", band="2.4", pmf="capable"),
    o("CAMPUS", "a4:3e:51:11:22:50", "WPA2-Enterprise", pmf="capable"),
    o("Kafe", "10:20:30:40:50:60", "OPEN", band="2.4"),
    o("Ev", "10:20:30:40:50:70", "WPA3-Personal", band="6", pmf="required"),
    o("", "10:20:30:40:50:80", "WPA2-Personal"),
]


# ------------------------------------------------------------------ aggregation


def counts(items):
    return {i["key"]: i["count"] for i in items}


def test_aggregate_counts_bssid_and_ssid_separately(conn):
    scan(conn, CAMPUS, "1")
    scan(conn, CAMPUS, "1")  # tekrar görülmeler iki kez sayılmaz
    s = aggregation.aggregate_session(conn, "1")
    assert s["scan_count"] == 2
    assert s["unique_bssids"] == 6
    assert s["unique_ssids"] == 3          # gizli SSID SSID sayımına girmez
    assert s["hidden_bssids"] == 1
    by_bssid = counts(s["security_by_bssid"])
    assert by_bssid["WPA2-Enterprise"] == 3 and by_bssid["OPEN"] == 1
    assert by_bssid["WPA3-Enterprise"] == 0            # sıfırlar da listelenir
    by_ssid = counts(s["security_by_ssid"])
    assert by_ssid["WPA2-Enterprise"] == 1             # büyük ağ tek SSID
    assert s["open_bssid_ratio"] == round(1 / 6, 4)
    assert s["open_ssid_ratio"] == round(1 / 3, 4)
    assert s["pmf_required_ratio"] == round(1 / 6, 4)
    assert counts(s["bands"]) == {"2.4": 2, "5": 3, "6": 1}
    assert [i["key"] for i in s["security_by_bssid"]][:2] == ["OPEN", "OWE"]


def test_ssid_security_majority_tie_goes_to_weaker():
    rows = [
        {"ssid": "X", "security_type": "WPA2-Personal"},
        {"ssid": "X", "security_type": "OPEN"},
        {"ssid": "Y", "security_type": "WPA3-Personal"},
        {"ssid": "Y", "security_type": "WPA3-Personal"},
        {"ssid": "Y", "security_type": "OPEN"},
    ]
    assert aggregation.ssid_security(rows) == {"X": "OPEN", "Y": "WPA3-Personal"}


def test_bssid_uses_latest_observation(conn):
    scan(conn, [o("AP", "10:00:00:00:00:01", "WPA2-Personal")], "1")
    scan(conn, [o("AP", "10:00:00:00:00:01", "WPA3-Personal", rssi=-40)], "1")
    rows = aggregation.bssid_rows(conn, ["1"])
    assert len(rows) == 1
    assert rows[0]["security_type"] == "WPA3-Personal"
    assert rows[0]["seen"] == 2 and rows[0]["max_rssi"] == -40


def test_filters_sessions_live_window_and_errors(conn):
    old = datetime.now(timezone.utc) - timedelta(hours=1)
    scan(conn, [o("A", "10:00:00:00:00:01", "OPEN")], "1", at=old)
    scan(conn, [o("B", "10:00:00:00:00:02", "OPEN")], "2")
    scan(conn, [o("C", "10:00:00:00:00:03", "OPEN")])  # oturumsuz
    scan(conn, [], "1", error="scan_fail")              # hatalı tarama sayılmaz
    assert aggregation.summarize(conn, ["1"])["unique_bssids"] == 1
    assert aggregation.summarize(conn, ["1"])["scan_count"] == 1
    assert aggregation.summarize(conn, ["1", "2"])["unique_bssids"] == 2
    assert aggregation.summarize(conn, [])["unique_bssids"] == 0
    since = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    live = aggregation.summarize(conn, None, since)
    assert live["unique_bssids"] == 2      # B ve C; eski A pencere dışında
    empty = aggregation.summarize(conn, ["99"])
    assert empty["open_bssid_ratio"] is None and empty["unique_ssids"] == 0


# ------------------------------------------------------------------ gizlilik


def test_mask_bssid():
    assert aggregation.mask_bssid("A4:3E:51:11:22:33") == "a4:3e:51:xx:xx:xx"


def test_hotspot_detection():
    assert aggregation.looks_like_hotspot("Nisanur's iPhone", False, 1, "WPA2-Personal")
    assert aggregation.looks_like_hotspot("AndroidAP_1234", False, 1, "WPA2-Personal")
    assert aggregation.looks_like_hotspot("Ahmet", True, 1, "WPA2-Personal")  # LAA, tek BSSID
    assert not aggregation.looks_like_hotspot("Ahmet", True, 3, "WPA2-Personal")
    assert not aggregation.looks_like_hotspot("CAMPUS", True, 1, "WPA2-Enterprise")
    assert not aggregation.looks_like_hotspot("Kafe", False, 1, "OPEN")


def test_csv_masks_anonymizes_and_blocks_formula_injection(conn):
    scan(conn, CAMPUS + [
        o("Zeynep's iPhone", "6a:00:00:00:00:01", "WPA2-Personal"),
        o("Ali", "6a:00:00:00:00:02", "WPA3-Personal"),
        o("=HYPERLINK(\"http://x\")", "10:00:00:00:00:09", "OPEN", rssi=-71),
    ], "1")
    text = aggregation.to_csv(aggregation.bssid_rows(conn, ["1"]))
    rows = list(csv.DictReader(io.StringIO(text)))
    assert list(rows[0].keys()) == aggregation.CSV_COLUMNS
    assert all(r["bssid_masked"].endswith(":xx:xx:xx") for r in rows)
    assert "11:22:30" not in text
    ssids = {r["ssid"] for r in rows}
    assert {"hotspot-1", "hotspot-2"} <= ssids
    assert "Zeynep's iPhone" not in text and "Ali" not in ssids
    assert "<hidden>" in ssids and "CAMPUS" in ssids
    inj = next(r for r in rows if "HYPERLINK" in r["ssid"])
    assert inj["ssid"].startswith("'=")
    assert inj["max_rssi"] == "-71"        # sayılar kaçışlanmaz


# ------------------------------------------------------------------ oturum + scanner


def test_scanner_tags_observations_with_active_session(conn):
    from app.main import _scan_once

    class FakeScanner:
        def scan(self):
            t = datetime.now(timezone.utc)
            return ScanResult(backend="fake", requested_at=t, completed_at=t,
                              observations=[o("A", "10:00:00:00:00:01", "OPEN")])

    class NoEngine:
        def process(self, conn, result):
            return None

    uid = repository.create_user(conn, "u", "x")
    _scan_once(FakeScanner(), NoEngine(), conn)
    sid = repository.create_survey_session(conn, uid, "Kütüphane")
    _scan_once(FakeScanner(), NoEngine(), conn)
    _scan_once(FakeScanner(), NoEngine(), conn)
    repository.end_survey_session(conn, sid)
    _scan_once(FakeScanner(), NoEngine(), conn)

    tags = [r[0] for r in conn.execute("SELECT survey_session FROM observations ORDER BY id")]
    assert tags == [None, str(sid), str(sid), None]
    s = repository.list_survey_sessions(conn, uid)[0]
    assert s["scan_count"] == 2 and s["bssid_count"] == 1

    # retention survey verisini silmez
    conn.execute("UPDATE scans SET completed_at = '2000-01-01T00:00:00+00:00'")
    repository.purge_old_observations(conn, 24)
    tags = [r[0] for r in conn.execute("SELECT survey_session FROM observations")]
    assert tags == [str(sid), str(sid)]


# ------------------------------------------------------------------ API


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setenv("JWT_SECRET", "test-secret-0123456789")
    get_settings.cache_clear()
    login_limiter.reset()
    init_db(get_settings().db_path)
    from app.main import app

    client = TestClient(app)
    c = get_connection(get_settings().db_path)
    yield client, c
    c.close()
    get_settings.cache_clear()


def login(client, username="alice"):
    client.post("/api/auth/register", json={"username": username, "password": PASSWORD})
    r = client.post("/api/auth/login", json={"username": username, "password": PASSWORD})
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_survey_requires_auth(env):
    client, _ = env
    assert client.get("/api/survey").status_code == 401
    assert client.get("/api/survey/sessions").status_code == 401
    assert client.post("/api/survey/sessions", json={"name": "x"}).status_code == 401


def test_session_lifecycle_and_summary(env):
    client, conn = env
    h = login(client)

    assert client.post("/api/survey/sessions", json={"name": ""}, headers=h).status_code == 422
    r = client.post("/api/survey/sessions", json={"name": "Kütüphane"}, headers=h)
    assert r.status_code == 201 and r.json()["active"] is True
    sid = r.json()["id"]
    # tek aktif oturum (tek adaptör) — başka kullanıcı da başlatamaz
    assert client.post("/api/survey/sessions", json={"name": "B"}, headers=h).status_code == 409
    h2 = login(client, "bob")
    assert client.post("/api/survey/sessions", json={"name": "B"}, headers=h2).status_code == 409
    assert client.get("/api/survey/sessions", headers=h2).json() == {
        "sessions": [], "active_id": None, "busy": True}

    scan(conn, CAMPUS, repository.active_survey_tag(conn))
    lst = client.get("/api/survey/sessions", headers=h).json()
    assert lst["active_id"] == sid and lst["sessions"][0]["bssid_count"] == 6

    s = client.get(f"/api/survey?session={sid}", headers=h).json()
    assert s["session"] == str(sid) and s["unique_bssids"] == 6
    assert client.get("/api/survey", headers=h).json()["unique_bssids"] == 6   # all
    assert client.get("/api/survey?session=live", headers=h).json()["unique_bssids"] == 6
    assert client.get("/api/survey", headers=h2).json()["unique_bssids"] == 0  # bob'un oturumu yok
    assert client.get(f"/api/survey?session={sid}", headers=h2).status_code == 404
    assert client.get("/api/survey?session=abc", headers=h).status_code == 422
    assert client.get("/api/survey?format=xml", headers=h).status_code == 422

    assert client.post(f"/api/survey/sessions/{sid}/stop", headers=h2).status_code == 404
    r = client.post(f"/api/survey/sessions/{sid}/stop", headers=h)
    assert r.json()["active"] is False and r.json()["ended_at"]
    scan(conn, CAMPUS, repository.active_survey_tag(conn))   # oturum bitti → etiketsiz
    assert client.get(f"/api/survey?session={sid}", headers=h).json()["scan_count"] == 1

    r = client.get(f"/api/survey?session={sid}&format=csv", headers=h)
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert f'survey-{sid}.csv' in r.headers["content-disposition"]
    assert "a4:3e:51:xx:xx:xx" in r.text and "11:22:30" not in r.text

    assert client.delete(f"/api/survey/sessions/{sid}", headers=h2).status_code == 404
    assert client.delete(f"/api/survey/sessions/{sid}", headers=h).status_code == 200
    assert client.get("/api/survey/sessions", headers=h).json()["sessions"] == []
    tagged = conn.execute(
        "SELECT COUNT(*) FROM observations WHERE survey_session IS NOT NULL").fetchone()[0]
    assert tagged == 0
