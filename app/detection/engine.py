"""Detection engine — confirm-n, profil kuralları, severity, dedup (README §3.2).

Faz 3'te implemente edilecek. Her tarama sonucu `evaluate` ile işlenir;
trusted SSID'lerde yeni BSSID'ler CONFIRM_N kez görülünce profil kontrollerine
sokulur, uymazsa severity'li alarm (CRITICAL/HIGH/MEDIUM) üretilir.
"""

from __future__ import annotations

from dataclasses import dataclass, field

# README §3.2 severity seviyeleri
SEVERITY_CRITICAL = "CRITICAL"
SEVERITY_HIGH = "HIGH"
SEVERITY_MEDIUM = "MEDIUM"


@dataclass(slots=True)
class Alert:
    ssid: str
    bssid: str
    severity: str
    reasons: list[str] = field(default_factory=list)


class DetectionEngine:
    def __init__(self, confirm_n: int = 2) -> None:
        self.confirm_n = confirm_n

    def evaluate(self, scan_result) -> list[Alert]:
        """Bir tarama turunu işler, yeni alarmları döndürür (Faz 3)."""
        raise NotImplementedError("DetectionEngine Faz 3'te implemente edilecek")
