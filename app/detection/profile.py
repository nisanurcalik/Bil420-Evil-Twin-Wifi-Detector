"""Trusted network profili ve BSSID/OUI/LAA yardımcıları (README §3.1).

`oui_of` ve `is_laa` küçük, saf fonksiyonlar olduğu için burada çalışır halde
verilir (Faz 1'de test edilebilir). Profil çıkarma `build_profile` Faz 3'te
observation listesinden tam doldurulacak.
"""

from __future__ import annotations

from dataclasses import dataclass, field


def oui_of(bssid: str) -> str:
    """BSSID'nin ilk 3 byte'ını (OUI) döndürür. Girdi 'aa:bb:cc:dd:ee:ff'."""
    return ":".join(bssid.lower().split(":")[:3])


def is_laa(bssid: str) -> bool:
    """BSSID locally administered mı? İlk oktetin 2. biti (0x02) set ise evet."""
    first_octet = int(bssid.split(":")[0], 16)
    return bool(first_octet & 0x02)


@dataclass(slots=True)
class TrustedProfile:
    """Bir SSID için güvenilir profil (README §3.1)."""

    ssid: str
    ouis: set[str] = field(default_factory=set)
    security_types: set[str] = field(default_factory=set)
    sibling_ssids: set[str] = field(default_factory=set)
    allow_laa: bool = False
    bands: set[str] = field(default_factory=set)


def build_profile(ssid: str, observations: list) -> TrustedProfile:
    """Görünür BSSID'lerden trusted profili çıkarır (README §3.1).

    Faz 3'te implemente edilecek.
    """
    raise NotImplementedError("build_profile Faz 3'te implemente edilecek")
