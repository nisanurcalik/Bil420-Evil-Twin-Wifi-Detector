"""Detection engine — confirm-n, profil kuralları, severity, dedup (README §3.2).

Her başarılı tarama `DetectionEngine.process` ile işlenir. Durum (pending,
known, alerts) SQLite'ta tutulur; böylece API ile paylaşılır ve yeniden
başlatmada kaybolmaz.

Bir trusted SSID için taramada görülen her BSSID:
  - known_bssids'te → last_seen güncellenir.
  - daha önce alarm üretilmiş → yalnızca alarmın last_seen'i güncellenir (dedup).
  - yeni → pending; art arda CONFIRM_N taramada görülünce profil kontrolü:
      uyumsuz → severity'li alarm, uyumlu → auto_learned.
Taramada görülmeyen pending BSSID'lerin sayacı sıfırlanır ("art arda" şartı).
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field

from app.db import repository
from app.detection.profile import (  # noqa: F401 — engine üzerinden de erişilsin
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    check_new_bssid,
    max_severity,
)
from app.scanner.base import ScanResult


@dataclass(slots=True)
class Alert:
    id: int | None
    trusted_network_id: int
    user_id: int
    ssid: str
    bssid: str
    severity: str
    reasons: list[str] = field(default_factory=list)
    first_seen_at: str | None = None
    alerted_at: str | None = None

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "trusted_network_id": self.trusted_network_id,
            "ssid": self.ssid,
            "bssid": self.bssid,
            "severity": self.severity,
            "reasons": list(self.reasons),
            "first_seen_at": self.first_seen_at,
            "alerted_at": self.alerted_at,
            "status": "open",
        }


@dataclass(slots=True)
class EngineResult:
    alerts: list[Alert] = field(default_factory=list)
    auto_learned: list[tuple[int, str]] = field(default_factory=list)  # (trusted_id, bssid)
    pending: list[tuple[int, str, int]] = field(default_factory=list)  # (tid, bssid, count)


class DetectionEngine:
    def __init__(self, confirm_n: int = 2) -> None:
        if confirm_n < 1:
            raise ValueError("confirm_n >= 1 olmalı")
        self.confirm_n = confirm_n

    def process(self, conn: sqlite3.Connection, result: ScanResult) -> EngineResult:
        """Bir tarama turunu işler; yeni alarmları ve auto-learn'leri döndürür."""
        out = EngineResult()
        if result.error:
            # Başarısız tarama "görülmedi" sayılmaz — pending sayaçlarına dokunma.
            return out

        ts = result.completed_at.isoformat()
        by_ssid: dict[str, dict[str, object]] = {}
        for o in result.observations:
            by_ssid.setdefault(o.ssid, {})[o.bssid.lower()] = o

        for row, profile in repository.load_profiles(conn):
            tid = int(row["id"])
            seen = by_ssid.get(profile.ssid, {})
            known = profile.bssids
            alerted = repository.alert_bssids(conn, tid)
            pending = repository.pending_for(conn, tid)

            repository.touch_known(conn, tid, [b for b in seen if b in known], ts)
            repository.touch_alerts(conn, tid, [b for b in seen if b in alerted], ts)

            for bssid, obs in seen.items():
                if bssid in known or bssid in alerted:
                    continue
                prev = pending.get(bssid)
                count = (int(prev["consecutive_seen"]) if prev else 0) + 1
                first_seen = prev["first_seen"] if prev else ts

                if count < self.confirm_n:
                    repository.upsert_pending(conn, tid, bssid, count, first_seen)
                    out.pending.append((tid, bssid, count))
                    continue

                repository.delete_pending(conn, tid, bssid)
                severity, reasons = check_new_bssid(profile, bssid, obs.security_type)
                if severity is None:
                    repository.add_known_bssid(conn, tid, bssid, "auto_learned", ts)
                    out.auto_learned.append((tid, bssid))
                else:
                    alert_id = repository.insert_alert(
                        conn, tid, profile.ssid, bssid, severity, reasons, first_seen, ts
                    )
                    out.alerts.append(
                        Alert(
                            id=alert_id,
                            trusted_network_id=tid,
                            user_id=int(row["user_id"]),
                            ssid=profile.ssid,
                            bssid=bssid,
                            severity=severity,
                            reasons=reasons,
                            first_seen_at=first_seen,
                            alerted_at=ts,
                        )
                    )

            # Art arda görülme şartı: bu taramada görünmeyen pending'ler sıfırlanır.
            for bssid in pending:
                if bssid not in seen:
                    repository.delete_pending(conn, tid, bssid)

        conn.commit()
        return out
