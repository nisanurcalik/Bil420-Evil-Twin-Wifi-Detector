"""RSN/WPA IE parser testleri (README §2.2).

RSN IE byte dizileri elle kurulur (IEEE 802.11 RSNE yapısı), böylece Windows
olmadan güvenlik sınıflandırması doğrulanır.
"""

import struct

from app.scanner.ie_parser import (
    SecurityInfo,
    iter_information_elements,
    parse_security,
)

OUI_RSN = b"\x00\x0f\xac"
OUI_MSFT = b"\x00\x50\xf2"


def _suite(oui: bytes, type_: int) -> bytes:
    return oui + bytes([type_])


def _suite_list(oui: bytes, types: list[int]) -> bytes:
    out = struct.pack("<H", len(types))
    for t in types:
        out += _suite(oui, t)
    return out


def rsn_ie(
    *,
    pairwise: list[int],
    akm: list[int],
    group: int = 4,
    caps: int | None = None,
) -> bytes:
    """Tam RSN IE (id+len+body) üretir. Cipher/AKM type'ları OUI 00:0F:AC altında."""
    body = struct.pack("<H", 1)                 # version = 1
    body += _suite(OUI_RSN, group)              # group cipher
    body += _suite_list(OUI_RSN, pairwise)      # pairwise list
    body += _suite_list(OUI_RSN, akm)           # akm list
    if caps is not None:
        body += struct.pack("<H", caps)         # RSN capabilities
    return bytes([48, len(body)]) + body


def wpa_vendor_ie(*, pairwise: list[int], akm: list[int], group: int = 2) -> bytes:
    """Tam WPA (legacy) vendor IE (id 221, OUI 00:50:F2 type 1)."""
    body = OUI_MSFT + bytes([1])                 # OUI + type 1 (WPA)
    body += struct.pack("<H", 1)                 # version
    body += _suite(OUI_MSFT, group)              # group cipher
    body += _suite_list(OUI_MSFT, pairwise)      # pairwise
    body += _suite_list(OUI_MSFT, akm)           # akm
    return bytes([221, len(body)]) + body


# --- security type sınıflandırma (README §2.2) ---

def test_open_no_rsn_no_privacy():
    info = parse_security(b"", privacy_bit=False)
    assert info == SecurityInfo(security_type="OPEN", cipher=None, pmf="none")


def test_wep_no_rsn_with_privacy():
    info = parse_security(b"", privacy_bit=True)
    assert info.security_type == "WEP"


def test_wpa2_personal_psk():
    ie = rsn_ie(pairwise=[4], akm=[2])  # CCMP + PSK
    info = parse_security(ie, privacy_bit=True)
    assert info.security_type == "WPA2-Personal"
    assert info.cipher == "CCMP"
    assert info.pmf == "none"


def test_wpa2_personal_psk_sha256_akm6():
    info = parse_security(rsn_ie(pairwise=[4], akm=[6]), privacy_bit=True)
    assert info.security_type == "WPA2-Personal"


def test_wpa3_personal_sae_with_pmf_required():
    caps = 0x0040 | 0x0080  # MFPR + MFPC
    info = parse_security(rsn_ie(pairwise=[4], akm=[8], caps=caps), privacy_bit=True)
    assert info.security_type == "WPA3-Personal"
    assert info.pmf == "required"


def test_transition_psk_and_sae():
    info = parse_security(rsn_ie(pairwise=[4], akm=[2, 8]), privacy_bit=True)
    assert info.security_type == "WPA2/WPA3-Transition"


def test_owe_akm18():
    info = parse_security(rsn_ie(pairwise=[4], akm=[18]), privacy_bit=False)
    assert info.security_type == "OWE"


def test_wpa2_enterprise_8021x():
    info = parse_security(rsn_ie(pairwise=[4], akm=[1], caps=0x0000), privacy_bit=True)
    assert info.security_type == "WPA2-Enterprise"
    assert info.pmf == "none"


def test_wpa3_enterprise_via_suiteb():
    info = parse_security(rsn_ie(pairwise=[8], akm=[12]), privacy_bit=True)
    assert info.security_type == "WPA3-Enterprise"


def test_wpa3_enterprise_via_1x_plus_mfpr():
    info = parse_security(rsn_ie(pairwise=[4], akm=[1], caps=0x00C0), privacy_bit=True)
    assert info.security_type == "WPA3-Enterprise"


def test_wpa_legacy_vendor_ie():
    info = parse_security(wpa_vendor_ie(pairwise=[2], akm=[2]), privacy_bit=True)
    assert info.security_type == "WPA (legacy)"
    assert info.cipher == "TKIP"


def test_rsn_preferred_over_wpa_vendor_when_both_present():
    blob = rsn_ie(pairwise=[4], akm=[2]) + wpa_vendor_ie(pairwise=[2], akm=[2])
    info = parse_security(blob, privacy_bit=True)
    assert info.security_type == "WPA2-Personal"  # RSN kazanır


# --- cipher seçimi ---

def test_cipher_prefers_gcmp_over_tkip():
    info = parse_security(rsn_ie(pairwise=[2, 8], akm=[8]), privacy_bit=True)
    assert info.cipher == "GCMP"


# --- IE iterasyonu sağlamlığı ---

def test_iter_handles_truncated_ie():
    # id=48, len=10 ama yalnızca 2 byte veri -> güvenle durmalı, patlamamalı
    truncated = bytes([48, 10, 0x01, 0x00])
    assert list(iter_information_elements(truncated)) == []


def test_iter_parses_multiple_elements():
    blob = bytes([0, 3, 65, 66, 67]) + bytes([48, 2, 0x01, 0x00])
    eids = [eid for eid, _ in iter_information_elements(blob)]
    assert eids == [0, 48]
