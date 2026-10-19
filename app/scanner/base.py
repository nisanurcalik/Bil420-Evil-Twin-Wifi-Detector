"""Scanner arayüzü ve ham gözlem veri modelleri (README §2, §4)."""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from datetime import datetime, timezone


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(slots=True)
class BssObservation:
    """Tek bir BSS (AP yayını) gözlemi — bir WLAN_BSS_ENTRY karşılığı.

    Alanlar README §4 `observations` tablosuyla uyumludur.
    """

    ssid: str
    bssid: str                 # normalize: "aa:bb:cc:dd:ee:ff"
    rssi: int                  # dBm (negatif)
    channel: int
    band: str                  # "2.4" | "5" | "6"
    security_type: str         # README §2.2 sınıfları
    cipher: str | None = None  # CCMP / GCMP / TKIP
    pmf: str | None = None     # "none" | "capable" | "required"
    is_laa: bool = False       # locally administered BSSID (2. bit)

    @property
    def oui(self) -> str:
        """BSSID'nin ilk 3 byte'ı (üretici öneki)."""
        return ":".join(self.bssid.split(":")[:3])


@dataclass(slots=True)
class ScanResult:
    """Bir tarama turunun sonucu (README §2.1 adım 6)."""

    backend: str
    requested_at: datetime = field(default_factory=_now)
    completed_at: datetime = field(default_factory=_now)
    observations: list[BssObservation] = field(default_factory=list)
    error: str | None = None

    @property
    def bss_count(self) -> int:
        return len(self.observations)


class Scanner(abc.ABC):
    """Tüm backend'lerin uyguladığı tarama arayüzü."""

    name: str = "base"

    @abc.abstractmethod
    def scan(self) -> ScanResult:
        """Bir tarama turu çalıştırır (bloklayabilir — thread'de çağrılır)."""
        raise NotImplementedError

    def close(self) -> None:
        """Handle/kaynakları serbest bırakır (varsayılan: no-op)."""
        return None
