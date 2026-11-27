"""Detection engine — confirm-n, profil kuralları, severity, dedup (README §3).

Her başarılı tarama `DetectionEngine.process` ile işlenir. Durum (pending,
known, alerts, warnings) SQLite'ta tutulur; böylece API ile paylaşılır ve
yeniden başlatmada kaybolmaz.

Güvenilen (trusted) bir SSID için taramada görülen her BSSID:
  - daha önce alarm üretilmiş → yeni alarm üretilmez, last_seen güncellenir (dedup);
    kapatılmış alarm şüpheli güvenlik türü değişiminde ya da uzun aradan sonra
    yeniden görülünce tekrar açılır (`_maybe_reopen`).
  - known_bssids'te → last_seen güncellenir ve BSSID kopyalama kontrolü yapılır
    (güvenlik türü profilden sapıyor mu, aynı BSSID birden fazla kanalda mı).
  - yeni → profil kontrolü (güvenlik, OUI, LAA).
  Uyumsuzluk art arda CONFIRM_N taramada görülünce alarm üretilir; yeni BSSID
  uyumluysa auto_learned olur. Taramada görülmeyen pending'ler sıfırlanır.

Güvenilmeyen SSID'ler için profil gerektirmeyen şüphe kontrolü (README §3.4):
aynı SSID'nin Open + şifreli ya da Enterprise + Enterprise-dışı yayınlanması,
aynı BSSID'nin birden fazla kanalda görülmesi → `ssid_warnings`.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime

from app.db import repository
from app.detection.profile import (  # noqa: F401 — engine üzerinden de erişilsin
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    check_known_bssid,
    check_new_bssid,
    check_untrusted_ssid,
    duplicate_bssid_reason,
    max_severity,
    security_rank,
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
    reopened: bool = False      # kapatılmış alarm yeniden açıldı (yeni alarm değil)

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
            "reopened": self.reopened,
        }


@dataclass(slots=True)
class SsidWarning:
    id: int
    ssid: str
    reasons: list[str]
    details: dict[str, list[str]]
    first_seen_at: str
    alerted_at: str

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "ssid": self.ssid,
            "reasons": list(self.reasons),
            "details": dict(self.details),
            "first_seen_at": self.first_seen_at,
            "alerted_at": self.alerted_at,
            "last_seen": self.alerted_at,
            "status": "open",
        }


@dataclass(slots=True)
class EngineResult:
    alerts: list[Alert] = field(default_factory=list)
    auto_learned: list[tuple[int, str]] = field(default_factory=list)  # (trusted_id, bssid)
    pending: list[tuple[int, str, int]] = field(default_factory=list)  # (tid, bssid, count)
    warnings: list[SsidWarning] = field(default_factory=list)


class DetectionEngine:
    def __init__(self, confirm_n: int = 2, reappear_after_s: int = 300) -> None:
        if confirm_n < 1:
            raise ValueError("confirm_n >= 1 olmalı")
        self.confirm_n = confirm_n
        self.reappear_after_s = reappear_after_s
        # Güvenilmeyen SSID şüpheleri için art arda görülme sayacı: ssid → (count, first_seen).
        # Bellekte tutulur; yeniden başlatmada sıfırlanması yalnızca CONFIRM_N tur gecikme demek.
        self._suspect: dict[str, tuple[int, str]] = {}

    def process(self, conn: sqlite3.Connection, result: ScanResult) -> EngineResult:
        """Bir tarama turunu işler; yeni alarmları, uyarıları ve auto-learn'leri döndürür."""
        out = EngineResult()
        if result.error:
            # Başarısız tarama "görülmedi" sayılmaz — pending sayaçlarına dokunma.
            return out

        ts = result.completed_at.isoformat()
        # SSID → BSSID → bu taramadaki gözlemler. Aynı BSSID birden fazla girdiyle
        # gelebilir (kopyalanmış BSSID); hiçbiri ezilmez.
        by_ssid: dict[str, dict[str, list]] = {}
        for o in result.observations:
            by_ssid.setdefault(o.ssid, {}).setdefault(o.bssid.lower(), []).append(o)

        profiles = repository.load_profiles(conn)
        for row, profile in profiles:
            self._process_trusted(conn, row, profile, by_ssid.get(profile.ssid, {}), ts, out)

        trusted_ssids = {profile.ssid for _, profile in profiles}
        self._process_untrusted(conn, by_ssid, trusted_ssids, ts, out)

        conn.commit()
        return out

    # ------------------------------------------------------------------ trusted

    def _process_trusted(self, conn, row, profile, seen: dict[str, list], ts: str,
                         out: EngineResult) -> None:
        tid = int(row["id"])
        known = profile.bssids
        # touch_alerts'ten ÖNCE okunur: yeniden görülme boşluğu eski last_seen'e göre ölçülür.
        alerted = repository.latest_alerts_by_bssid(conn, tid)
        pending = repository.pending_for(conn, tid)

        repository.touch_known(conn, tid, [b for b in seen if b in known], ts)
        repository.touch_alerts(conn, tid, [b for b in seen if b in alerted], ts)

        for bssid, group in seen.items():
            if bssid in alerted:
                self._maybe_reopen(conn, row, profile, bssid, group, alerted[bssid], ts, out)
                continue
            channels = {o.channel for o in group}
            if bssid in known:
                severity, reasons = check_known_bssid(
                    profile, {o.security_type for o in group}, channels)
                if severity is None:
                    if bssid in pending:      # sapma geçti → sayaç sıfır
                        repository.delete_pending(conn, tid, bssid)
                    continue
            else:
                # Aynı BSSID birden fazla güvenlik türüyle geldiyse en zayıfı esas alınır.
                weakest = min(group, key=lambda o: security_rank(o.security_type))
                severity, reasons = check_new_bssid(profile, bssid, weakest.security_type)
                dup = duplicate_bssid_reason(channels)
                if dup:
                    reasons.append(dup)
                    severity = max_severity([s for s in (severity, SEVERITY_HIGH) if s])

            prev = pending.get(bssid)
            count = (int(prev["consecutive_seen"]) if prev else 0) + 1
            first_seen = prev["first_seen"] if prev else ts
            if count < self.confirm_n:
                repository.upsert_pending(conn, tid, bssid, count, first_seen)
                out.pending.append((tid, bssid, count))
                continue

            repository.delete_pending(conn, tid, bssid)
            if severity is None:
                repository.add_known_bssid(conn, tid, bssid, "auto_learned", ts)
                out.auto_learned.append((tid, bssid))
                continue
            alert_id = repository.insert_alert(
                conn, tid, profile.ssid, bssid, severity, reasons, first_seen, ts,
                security_types={o.security_type for o in group if o.security_type},
            )
            out.alerts.append(Alert(
                id=alert_id, trusted_network_id=tid, user_id=int(row["user_id"]),
                ssid=profile.ssid, bssid=bssid, severity=severity, reasons=reasons,
                first_seen_at=first_seen, alerted_at=ts,
            ))

        # Art arda görülme şartı: bu taramada görünmeyen pending'ler sıfırlanır.
        for bssid in pending:
            if bssid not in seen:
                repository.delete_pending(conn, tid, bssid)

    def _maybe_reopen(self, conn, row, profile, bssid: str, group: list, alert,
                      ts: str, out: EngineResult) -> None:
        """Kapatılmış bir alarmı gerekiyorsa yeniden açar (README §3.2 dedup).

        Dedup aynı BSSID için ikinci alarm üretmez; ama kapatılmış alarm şu
        durumlarda yeniden açılır:
          - BSSID, alarmdan sonra profile göre şüpheli YENİ bir güvenlik türüyle
            görüldü (ör. WPA2-Personal sahte AP'nin aynı MAC ile Open'a geçmesi).
          - Onaylanmış (acked) alarmın BSSID'si `reappear_after_s` görünmedikten
            sonra geri geldi. "Yanlış alarm" işaretlenenler bu yolla açılmaz.
        Bu BSSID zaten bir kez CONFIRM_N ile doğrulandığından ek onay beklenmez.
        """
        if alert["status"] == "open":
            return
        types_now = {o.security_type for o in group if o.security_type}
        recorded = set(json.loads(alert["security_types"] or "[]"))
        new_types = types_now - recorded if recorded else set()

        severity, reason = None, None
        if new_types:
            if bssid in profile.bssids:
                severity, _ = check_known_bssid(profile, new_types, set())
            else:
                weakest = min(new_types, key=security_rank)
                severity, _ = check_new_bssid(profile, bssid, weakest)
            if severity is not None:
                reason = (f"reopened_security_changed: alarm sonrası güvenlik türü değişti "
                          f"({', '.join(sorted(recorded))} → {', '.join(sorted(new_types))})")
        if reason is None and alert["status"] == "acked" and alert["last_seen"]:
            gap = (datetime.fromisoformat(ts)
                   - datetime.fromisoformat(alert["last_seen"])).total_seconds()
            if gap >= self.reappear_after_s:
                reason = ("reopened_reappeared: onaylanmış alarmın BSSID'si "
                          f"{self.reappear_after_s} sn'den uzun süre görünmedikten sonra geri geldi")
        if reason is None:
            return

        severity = max_severity([s for s in (alert["severity"], severity) if s])
        repository.reopen_alert(conn, int(alert["id"]), reason, ts,
                                severity=severity, security_types=types_now)
        reasons = json.loads(alert["reasons"])
        if reason not in reasons:
            reasons.append(reason)
        out.alerts.append(Alert(
            id=int(alert["id"]), trusted_network_id=int(row["id"]), user_id=int(row["user_id"]),
            ssid=profile.ssid, bssid=bssid, severity=severity, reasons=reasons,
            first_seen_at=alert["first_seen_at"], alerted_at=alert["alerted_at"], reopened=True,
        ))

    # ------------------------------------------------------------------ untrusted

    def _process_untrusted(self, conn, by_ssid: dict[str, dict[str, list]],
                           trusted_ssids: set[str], ts: str, out: EngineResult) -> None:
        suspect: dict[str, tuple[int, str]] = {}
        for ssid, bssids in by_ssid.items():
            if not ssid or ssid in trusted_ssids:   # gizli SSID'ler ayırt edilemez
                continue
            reasons, details = check_untrusted_ssid(bssids)
            if not reasons:
                continue
            existing = repository.get_warning_by_ssid(conn, ssid)
            if existing is not None:               # dedup
                repository.touch_warning(conn, int(existing["id"]), details, ts)
                continue
            count, first_seen = self._suspect.get(ssid, (0, ts))
            count += 1
            if count < self.confirm_n:
                suspect[ssid] = (count, first_seen)
                continue
            wid = repository.insert_warning(conn, ssid, reasons, details, first_seen, ts)
            out.warnings.append(SsidWarning(
                id=wid, ssid=ssid, reasons=reasons, details=details,
                first_seen_at=first_seen, alerted_at=ts,
            ))
        self._suspect = suspect
