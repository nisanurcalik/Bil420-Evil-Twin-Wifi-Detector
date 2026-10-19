"""802.11 Information Element parser — RSN/WPA → security type (README §2.2).

WlanGetNetworkBssList'ten gelen ham IE byte dizisinden:
  - RSN IE (ID 48) → AKM suite'leri → security_type (README §2.2 tablosu)
  - pairwise cipher (CCMP / GCMP / TKIP)
  - RSN Capabilities'ten MFP/PMF capable/required bitleri
çıkarılır. WPA (legacy) için vendor IE (ID 221, OUI 00:50:F2) de tanınır.

Referans: IEEE 802.11 RSNE yapısı.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

# Information Element ID'leri
EID_RSN = 48          # 0x30
EID_VENDOR = 221      # 0xDD

# Suite seçici OUI'leri (cipher/AKM suite'lerinin ilk 3 byte'ı)
OUI_RSN = b"\x00\x0f\xac"      # 00:0F:AC — RSN (WPA2/WPA3)
OUI_MSFT = b"\x00\x50\xf2"     # 00:50:F2 — Microsoft/WPA (legacy) ve WMM

# RSN Capabilities bit maskeleri
RSN_CAP_MFPR = 0x0040   # Management Frame Protection Required
RSN_CAP_MFPC = 0x0080   # Management Frame Protection Capable

# Cipher suite type -> okunur ad (OUI 00:0F:AC altında)
_CIPHER_NAMES = {
    0: "GROUP",
    1: "WEP-40",
    2: "TKIP",
    4: "CCMP",        # CCMP-128
    5: "WEP-104",
    8: "GCMP",        # GCMP-128
    9: "GCMP-256",
    10: "CCMP-256",
}
# Güçlüden zayıfa cipher tercih sırası (birden fazla pairwise varsa)
_CIPHER_PREFERENCE = ["GCMP-256", "GCMP", "CCMP-256", "CCMP", "TKIP"]


@dataclass(slots=True)
class SecurityInfo:
    security_type: str
    cipher: str | None = None
    pmf: str | None = None  # "none" | "capable" | "required"


@dataclass(slots=True)
class _RsnData:
    """RSN/WPA IE'den çözülen ham alanlar."""

    akms: set[int]
    ciphers: list[str]
    mfpr: bool
    mfpc: bool


def iter_information_elements(ie_bytes: bytes):
    """Ham IE blob'unu (id, data) çiftlerine ayırır.

    Her IE: [id: 1B][length: 1B][data: length B]. Hatalı/eksik uzunlukta durur.
    """
    i = 0
    n = len(ie_bytes)
    while i + 2 <= n:
        eid = ie_bytes[i]
        length = ie_bytes[i + 1]
        start = i + 2
        end = start + length
        if end > n:
            break  # bozuk IE — güvenli şekilde dur
        yield eid, ie_bytes[start:end]
        i = end


def _parse_suite_list(data: bytes, offset: int, oui: bytes) -> tuple[list[int], int]:
    """offset'teki [count: 2B LE][suite: 4B]* listesini okur.

    Yalnızca verilen `oui` ile eşleşen suite'lerin type byte'larını döndürür.
    (count, yeni_offset) yerine (type_list, yeni_offset) verir.
    """
    if offset + 2 > len(data):
        return [], offset
    (count,) = struct.unpack_from("<H", data, offset)
    offset += 2
    types: list[int] = []
    for _ in range(count):
        if offset + 4 > len(data):
            break
        suite_oui = data[offset : offset + 3]
        suite_type = data[offset + 3]
        if suite_oui == oui:
            types.append(suite_type)
        offset += 4
    return types, offset


def _parse_rsn(data: bytes) -> _RsnData:
    """RSN IE gövdesini (version'dan sonrası dahil) çözer.

    Yapı: version(2) | group cipher(4) | pairwise count+list | akm count+list |
          rsn capabilities(2, opsiyonel) | ...
    """
    akms: set[int] = set()
    ciphers: list[str] = []
    mfpr = mfpc = False

    if len(data) < 2:
        return _RsnData(akms, ciphers, mfpr, mfpc)
    offset = 2  # version'ı atla

    # Group cipher (4B) — pairwise listesi için atlanır
    offset += 4

    # Pairwise cipher listesi
    cipher_types, offset = _parse_suite_list(data, offset, OUI_RSN)
    ciphers = [_CIPHER_NAMES.get(t, f"0x{t:02x}") for t in cipher_types]

    # AKM listesi
    akm_types, offset = _parse_suite_list(data, offset, OUI_RSN)
    akms = set(akm_types)

    # RSN Capabilities (opsiyonel)
    if offset + 2 <= len(data):
        (cap,) = struct.unpack_from("<H", data, offset)
        mfpr = bool(cap & RSN_CAP_MFPR)
        mfpc = bool(cap & RSN_CAP_MFPC)

    return _RsnData(akms, ciphers, mfpr, mfpc)


def _parse_wpa_vendor(data: bytes) -> _RsnData | None:
    """WPA (legacy) vendor IE gövdesini çözer. OUI 00:50:F2, type 1 değilse None.

    Yapı: OUI(3)=00:50:F2 | type(1)=1 | version(2) | group(4) |
          pairwise count+list | akm count+list
    """
    if len(data) < 6 or data[0:3] != OUI_MSFT or data[3] != 0x01:
        return None
    offset = 4 + 2  # OUI+type + version
    offset += 4     # group cipher
    cipher_types, offset = _parse_suite_list(data, offset, OUI_MSFT)
    akm_types, offset = _parse_suite_list(data, offset, OUI_MSFT)
    ciphers = [_CIPHER_NAMES.get(t, f"0x{t:02x}") for t in cipher_types]
    return _RsnData(set(akm_types), ciphers, False, False)


def _pick_cipher(ciphers: list[str]) -> str | None:
    """Pairwise cipher listesinden en güçlüsünü seçer."""
    for pref in _CIPHER_PREFERENCE:
        if pref in ciphers:
            return pref
    return ciphers[0] if ciphers else None


def _pmf_label(mfpr: bool, mfpc: bool) -> str:
    if mfpr:
        return "required"
    if mfpc:
        return "capable"
    return "none"


def _classify_rsn(rsn: _RsnData) -> str:
    """AKM/MFP bilgisinden security_type'ı belirler (README §2.2)."""
    akms = rsn.akms
    has_sae = bool(akms & {8, 9, 24})        # SAE (WPA3-Personal)
    has_psk = bool(akms & {2, 6})            # PSK (WPA2-Personal)
    has_owe = 18 in akms                     # OWE (Enhanced Open)
    has_1x = bool(akms & {1, 5})             # 802.1X (Enterprise)
    has_suiteb = bool(akms & {11, 12, 13})   # Suite-B (WPA3-Enterprise)

    if has_psk and has_sae:
        return "WPA2/WPA3-Transition"
    if has_sae:
        return "WPA3-Personal"
    if has_owe:
        return "OWE"
    if has_psk:
        return "WPA2-Personal"
    if has_suiteb or (has_1x and rsn.mfpr):
        return "WPA3-Enterprise"
    if has_1x:
        return "WPA2-Enterprise"
    return "RSN-UNKNOWN"


def parse_security(ie_bytes: bytes, privacy_bit: bool) -> SecurityInfo:
    """IE byte dizisini güvenlik sınıfına çevirir (README §2.2 tablosu).

    privacy_bit: Capability Information'daki Privacy biti (RSN yoksa WEP/OPEN ayrımı).
    """
    rsn: _RsnData | None = None
    wpa: _RsnData | None = None

    for eid, data in iter_information_elements(ie_bytes):
        if eid == EID_RSN and rsn is None:
            rsn = _parse_rsn(data)
        elif eid == EID_VENDOR and wpa is None:
            parsed = _parse_wpa_vendor(data)
            if parsed is not None:
                wpa = parsed

    if rsn is not None:
        return SecurityInfo(
            security_type=_classify_rsn(rsn),
            cipher=_pick_cipher(rsn.ciphers),
            pmf=_pmf_label(rsn.mfpr, rsn.mfpc),
        )

    if wpa is not None:
        return SecurityInfo(
            security_type="WPA (legacy)",
            cipher=_pick_cipher(wpa.ciphers),
            pmf="none",
        )

    # RSN/WPA yok: privacy bitine göre WEP mi OPEN mı
    if privacy_bit:
        return SecurityInfo(security_type="WEP", cipher="WEP-40", pmf="none")
    return SecurityInfo(security_type="OPEN", cipher=None, pmf="none")
