"""REST + WebSocket entegrasyon testleri (README §5)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.auth.rate_limit import login_limiter
from app.config import get_settings
from app.db import repository
from app.db.schema import get_connection, init_db
from app.detection.engine import DetectionEngine
from app.scanner.base import BssObservation, ScanResult

PASSWORD = "very-secret-pass"


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setenv("JWT_SECRET", "test-secret-0123456789")
    get_settings.cache_clear()
    login_limiter.reset()
    init_db(get_settings().db_path)
    from app.main import app

    client = TestClient(app)  # lifespan çalışmaz → scanner döngüsü başlamaz
    conn = get_connection(get_settings().db_path)
    yield client, conn
    conn.close()
    get_settings.cache_clear()


def o(ssid, bssid, sec):
    return BssObservation(ssid=ssid, bssid=bssid, rssi=-50, channel=36, band="5",
                          security_type=sec, is_laa=bool(int(bssid[:2], 16) & 2))


def scan(conn, observations, engine=None):
    t = datetime.now(timezone.utc)
    r = ScanResult(backend="test", requested_at=t, completed_at=t, observations=observations)
    repository.insert_scan(conn, r)
    if engine:
        return engine.process(conn, r)


def login(client, username="alice", password=PASSWORD):
    client.post("/api/auth/register", json={"username": username, "password": password})
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


CAMPUS = [o("CAMPUS", "a4:3e:51:11:22:30", "WPA2-Enterprise"),
          o("eduroam", "a4:3e:51:11:22:31", "WPA2-Enterprise")]
XSS_SSID = "<img src=x onerror=alert(1)>"


def test_register_validation_and_duplicate(env):
    client, _ = env
    assert client.post("/api/auth/register", json={"username": "al", "password": PASSWORD}).status_code == 422
    assert client.post("/api/auth/register", json={"username": "alice", "password": "short"}).status_code == 422
    assert client.post("/api/auth/register", json={"username": "alice", "password": PASSWORD}).status_code == 201
    assert client.post("/api/auth/register", json={"username": "alice", "password": PASSWORD}).status_code == 409


def test_login_rate_limit(env):
    client, _ = env
    client.post("/api/auth/register", json={"username": "bob", "password": PASSWORD})
    for _ in range(5):
        r = client.post("/api/auth/login", json={"username": "bob", "password": "wrong-password"})
        assert r.status_code == 401
    r = client.post("/api/auth/login", json={"username": "bob", "password": PASSWORD})
    assert r.status_code == 429 and "retry-after" in r.headers


def test_protected_endpoints_require_token(env):
    client, _ = env
    for path in ["/api/networks", "/api/trusted", "/api/alerts", "/api/metrics", "/api/auth/me"]:
        assert client.get(path).status_code == 401, path
    bad = {"Authorization": "Bearer abc.def.ghi"}
    assert client.get("/api/networks", headers=bad).status_code == 401
    assert client.get("/api/health").status_code == 200


def test_security_headers(env):
    client, _ = env
    r = client.get("/")
    csp = r.headers["content-security-policy"]
    assert "default-src 'self'" in csp and "script-src 'self'" in csp
    assert "unsafe-inline" not in csp
    assert r.headers["x-content-type-options"] == "nosniff"
    # Güncellemeden sonra eski dashboard kodu önbellekten çalışmasın.
    assert r.headers["cache-control"] == "no-cache"
    assert client.get("/static/app.js").headers["cache-control"] == "no-cache"
    assert "cache-control" not in client.get("/api/health").headers


def test_full_detection_flow(env):
    client, conn = env
    h = login(client)
    scan(conn, CAMPUS + [o(XSS_SSID, "02:11:22:33:44:55", "OPEN")])

    nets = client.get("/api/networks", headers=h).json()["networks"]
    assert {n["ssid"] for n in nets} == {"CAMPUS", "eduroam", XSS_SSID}  # ham JSON, escape yok

    assert client.post("/api/trusted", json={"ssid": "YOK"}, headers=h).status_code == 404
    r = client.post("/api/trusted", json={"ssid": "CAMPUS"}, headers=h)
    assert r.status_code == 201
    t = r.json()
    assert t["security_types"] == ["WPA2-Enterprise"] and t["sibling_ssids"] == ["eduroam"]
    assert client.post("/api/trusted", json={"ssid": "CAMPUS"}, headers=h).status_code == 409

    engine = DetectionEngine(confirm_n=2)
    fake = o("CAMPUS", "02:aa:bb:cc:dd:ee", "OPEN")
    scan(conn, CAMPUS + [fake], engine)
    nets = {n["ssid"]: n for n in client.get("/api/networks", headers=h).json()["networks"]}
    states = {b["bssid"]: b["status"]["state"] for b in nets["CAMPUS"]["bssids"]}
    assert states == {"a4:3e:51:11:22:30": "known", "02:aa:bb:cc:dd:ee": "pending"}

    res = scan(conn, CAMPUS + [fake], engine)
    assert res.alerts[0].severity == "CRITICAL"

    alerts = client.get("/api/alerts", headers=h).json()["alerts"]
    assert len(alerts) == 1 and alerts[0]["severity"] == "CRITICAL"
    aid = alerts[0]["id"]

    # başka kullanıcı bu alarmı göremez / değiştiremez
    h2 = login(client, "mallory")
    assert client.get("/api/alerts", headers=h2).json()["alerts"] == []
    assert client.post(f"/api/alerts/{aid}/ack", headers=h2).status_code == 404

    assert client.post(f"/api/alerts/{aid}/ack", headers=h).json()["status"] == "acked"
    assert client.get("/api/alerts", headers=h).json()["alerts"] == []
    assert len(client.get("/api/alerts?status=all", headers=h).json()["alerts"]) == 1

    r = client.post(f"/api/alerts/{aid}/trust-bssid", headers=h).json()
    assert r["status"] == "false_positive"
    known = {k["bssid"]: k["source"] for k in
             client.get("/api/trusted", headers=h).json()["trusted"][0]["known_bssids"]}
    assert known["02:aa:bb:cc:dd:ee"] == "user_trusted"

    m = client.get("/api/metrics", headers=h).json()
    assert m["scan_count"] == 3 and m["alerts_last_hour"] == 1


def test_revoke_auto_learned_creates_alert(env):
    client, conn = env
    h = login(client)
    scan(conn, CAMPUS)
    tid = client.post("/api/trusted", json={"ssid": "CAMPUS"}, headers=h).json()["id"]
    engine = DetectionEngine(confirm_n=1)
    res = scan(conn, CAMPUS + [o("CAMPUS", "a4:3e:51:77:00:10", "WPA2-Enterprise")], engine)
    assert res.auto_learned == [(tid, "a4:3e:51:77:00:10")]

    r = client.delete(f"/api/trusted/{tid}/bssids/A4:3E:51:77:00:10", headers=h)
    assert r.status_code == 200 and r.json()["alert_id"]
    # tekrar görülünce sessizce yeniden öğrenilmez
    res = scan(conn, CAMPUS + [o("CAMPUS", "a4:3e:51:77:00:10", "WPA2-Enterprise")], engine)
    assert res.auto_learned == [] and res.alerts == []

    # Kullanıcının senaryosu: alarmı "BSSID'ye güven" ile kapat → tekrar geri al.
    aid = r.json()["alert_id"]
    client.post(f"/api/alerts/{aid}/trust-bssid", headers=h)
    assert client.get("/api/alerts", headers=h).json()["alerts"] == []
    r2 = client.delete(f"/api/trusted/{tid}/bssids/a4:3e:51:77:00:10", headers=h)
    assert r2.json()["alert_id"] == aid          # yeni alarm değil, aynı alarm
    open_alerts = client.get("/api/alerts", headers=h).json()["alerts"]
    assert [a["id"] for a in open_alerts] == [aid]
    assert open_alerts[0]["reasons"][0].startswith("user_revoked")

    assert client.delete(f"/api/trusted/{tid}", headers=h).status_code == 200
    assert client.get("/api/trusted", headers=h).json()["trusted"] == []


def test_known_bssid_clone_shows_as_alert_in_networks(env):
    client, conn = env
    h = login(client)
    scan(conn, CAMPUS)
    client.post("/api/trusted", json={"ssid": "CAMPUS"}, headers=h)
    engine = DetectionEngine(confirm_n=1)
    clone = o("CAMPUS", "a4:3e:51:11:22:30", "OPEN")
    res = scan(conn, [CAMPUS[1], clone], engine)
    assert res.alerts[0].severity == "CRITICAL"
    nets = {n["ssid"]: n for n in client.get("/api/networks", headers=h).json()["networks"]}
    st = {b["bssid"]: b["status"] for b in nets["CAMPUS"]["bssids"]}["a4:3e:51:11:22:30"]
    assert st["state"] == "alert" and st["severity"] == "CRITICAL"

    # "BSSID'ye güven" ile kapatılınca yeniden known görünür
    client.post(f"/api/alerts/{res.alerts[0].id}/trust-bssid", headers=h)
    nets = {n["ssid"]: n for n in client.get("/api/networks", headers=h).json()["networks"]}
    st = {b["bssid"]: b["status"] for b in nets["CAMPUS"]["bssids"]}["a4:3e:51:11:22:30"]
    assert st["state"] == "known"


def test_trust_oui_resolves_unknown_oui_false_alarms(env):
    # Saha bulgusu (27.11.2026): profil güven anında 5c:b1:2e'yi görmedi → uzak gerçek AP HIGH.
    client, conn = env
    h = login(client)
    scan(conn, CAMPUS)
    tid = client.post("/api/trusted", json={"ssid": "CAMPUS"}, headers=h).json()["id"]
    engine = DetectionEngine(confirm_n=1)
    real1 = o("CAMPUS", "5c:b1:2e:9a:18:6f", "WPA2-Enterprise")
    real2 = o("CAMPUS", "5c:b1:2e:9a:18:70", "WPA2-Enterprise")
    fake = o("CAMPUS", "5c:b1:2e:00:00:01", "OPEN")          # aynı OUI ama düşürülmüş
    res = scan(conn, CAMPUS + [real1, real2, fake], engine)
    ids = {a.bssid: a.id for a in res.alerts}
    assert {a.bssid: a.severity for a in res.alerts} == {
        real1.bssid: "HIGH", real2.bssid: "HIGH", fake.bssid: "CRITICAL"}

    # Sebebi yalnızca unknown_oui olmayan alarmda üreticiye güvenilemez.
    assert client.post(f"/api/alerts/{ids[fake.bssid]}/trust-oui", headers=h).status_code == 409

    r = client.post(f"/api/alerts/{ids[real1.bssid]}/trust-oui", headers=h)
    assert r.status_code == 200
    assert r.json() == {"oui": "5c:b1:2e",
                        "resolved_alert_ids": sorted([ids[real1.bssid], ids[real2.bssid]])}
    t = client.get("/api/trusted", headers=h).json()["trusted"][0]
    assert "5c:b1:2e" in t["ouis"]
    open_alerts = client.get("/api/alerts", headers=h).json()["alerts"]
    assert [a["bssid"] for a in open_alerts] == [fake.bssid]   # sahte AP açık kalır

    # Aynı üreticiden yeni gerçek AP artık alarm üretmez, öğrenilir.
    res = scan(conn, CAMPUS + [o("CAMPUS", "5c:b1:2e:11:11:11", "WPA2-Enterprise")], engine)
    assert res.alerts == [] and res.auto_learned == [(tid, "5c:b1:2e:11:11:11")]


def test_untrusted_warnings_api(env):
    client, conn = env
    h = login(client)
    assert client.get("/api/warnings").status_code == 401
    engine = DetectionEngine(confirm_n=1)
    mix = [o("Airport", "a4:3e:51:00:00:01", "WPA2-Enterprise"),
           o("Airport", "06:11:22:33:44:55", "OPEN")]
    res = scan(conn, mix, engine)
    wid = res.warnings[0].id

    ws = client.get("/api/warnings", headers=h).json()["warnings"]
    assert [w["ssid"] for w in ws] == ["Airport"]
    assert ws[0]["details"]["OPEN"] == ["06:11:22:33:44:55"]
    nets = {n["ssid"]: n for n in client.get("/api/networks", headers=h).json()["networks"]}
    assert nets["Airport"]["warning_id"] == wid
    assert nets["Airport"]["trusted_id"] is None

    # başka kullanıcı da görür (ortam düzeyinde)
    h2 = login(client, "bob")
    assert len(client.get("/api/warnings", headers=h2).json()["warnings"]) == 1

    assert client.post("/api/warnings/999/dismiss", headers=h).status_code == 404
    assert client.post(f"/api/warnings/{wid}/dismiss", headers=h).json()["status"] == "dismissed"
    assert client.get("/api/warnings", headers=h).json()["warnings"] == []
    assert len(client.get("/api/warnings?status=all", headers=h).json()["warnings"]) == 1
    nets = {n["ssid"]: n for n in client.get("/api/networks", headers=h).json()["networks"]}
    assert nets["Airport"]["warning_id"] is None
    assert scan(conn, mix, engine).warnings == []          # kapatılan uyarı tekrar açılmaz


def test_ws_requires_auth(env):
    client, _ = env
    with client.websocket_connect("/ws") as ws:
        ws.send_json({"type": "auth", "token": "bogus"})
        with pytest.raises(WebSocketDisconnect) as exc:
            ws.receive_json()
        assert exc.value.code == 1008


def test_ws_hello_with_valid_token(env):
    client, _ = env
    token = login(client)["Authorization"].split()[1]
    with client.websocket_connect("/ws") as ws:
        ws.send_json({"type": "auth", "token": token})
        assert ws.receive_json() == {"type": "hello", "user": "alice"}


def test_hub_routes_alerts_to_owner():
    from app.api.events import EventHub
    from app.auth import CurrentUser

    class FakeWs:
        def __init__(self):
            self.sent = []

        async def send_json(self, data):
            self.sent.append(data)

        async def close(self, code=1000, reason=""):
            self.closed = code

    hub = EventHub()
    a, b, old = FakeWs(), FakeWs(), FakeWs()
    far = 2**31
    hub.add(a, CurrentUser(1, "a", far))
    hub.add(b, CurrentUser(2, "b", far))
    hub.add(old, CurrentUser(1, "a", 0))  # süresi dolmuş

    asyncio.run(hub.broadcast({"type": "alert"}, user_id=1))
    asyncio.run(hub.broadcast({"type": "scan_update"}))
    assert a.sent == [{"type": "alert"}, {"type": "scan_update"}]
    assert b.sent == [{"type": "scan_update"}]
    assert old.sent == [] and old.closed == 1008 and hub.count == 2
