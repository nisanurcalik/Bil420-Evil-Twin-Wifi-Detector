"""802.11 Information Element parser — RSN/WPA → security type (README §2.2).

Faz 2'de implemente edilecek. IE byte dizisinden:
  - RSN IE (ID 48) → AKM suite'leri → security_type
  - pairwise cipher (CCMP/GCMP/TKIP)
  - MFP/PMF capable/required bitleri
çıkarılır.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class SecurityInfo:
    security_type: str
    cipher: str | None = None
    pmf: str | None = None  # "none" | "capable" | "required"


def parse_security(ie_bytes: bytes, privacy_bit: bool) -> SecurityInfo:
    """IE byte dizisini güvenlik sınıfına çevirir (README §2.2 tablosu).

    Faz 2'de implemente edilecek.
    """
    raise NotImplementedError("ie_parser Faz 2'de implemente edilecek")
