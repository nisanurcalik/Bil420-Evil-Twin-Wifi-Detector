"""profile.py testleri (README §3.1, §3.2)."""

import pytest

from app.detection.profile import (
    build_profile,
    check_new_bssid,
    is_laa,
    oui_of,
    same_radio,
    security_rank,
)
from app.scanner.base import BssObservation


def o(ssid, bssid, sec="WPA2-Enterprise", band="5"):
    return BssObservation(ssid=ssid, bssid=bssid, rssi=-50, channel=36, band=band,
                          security_type=sec)


def test_oui_of_extracts_first_three_bytes():
    assert oui_of("A4:3E:51:11:22:33") == "a4:3e:51"


def test_is_laa_true_when_second_bit_set():
    # 0x02 -> locally administered
    assert is_laa("02:11:22:33:44:55") is True
    assert is_laa("06:aa:bb:cc:dd:ee") is True


def test_is_laa_false_for_globally_unique():
    assert is_laa("a4:3e:51:11:22:33") is False
    assert is_laa("dc:a6:32:aa:bb:cc") is False


def test_same_radio():
    assert same_radio("a4:3e:51:11:22:30", "a4:3e:51:11:22:31")
    assert same_radio("a4:3e:51:11:22:30", "a6:3e:51:11:22:3f")  # LAA varyantı
    assert not same_radio("a4:3e:51:11:22:30", "a4:3e:51:11:23:30")
    assert not same_radio("a4:3e:51:11:22:30", "a4:3e:51:11:22:30")


def test_security_rank_order():
    assert security_rank("OPEN") < security_rank("WPA2-Personal") < security_rank("WPA3-Personal")
    assert security_rank("WPA3-Personal") < security_rank("WPA2-Enterprise")
    assert security_rank("bilinmeyen") == 0


def test_build_profile():
    visible = [
        o("CAMPUS", "A4:3E:51:11:22:30"),
        o("CAMPUS", "a4:3e:51:11:22:40", band="2.4"),
        o("eduroam", "a4:3e:51:11:22:31"),
        o("Guest", "a6:3e:51:11:22:42", sec="OPEN"),
        o("Other", "dc:a6:32:00:00:01"),
        o("", "a4:3e:51:11:22:32"),  # gizli SSID sibling sayılmaz
    ]
    p = build_profile("CAMPUS", visible)
    assert p.ouis == {"a4:3e:51"}
    assert p.security_types == {"WPA2-Enterprise"}
    assert p.sibling_ssids == {"eduroam", "Guest"}
    assert p.allow_laa is False
    assert p.bands == {"5", "2.4"}
    assert p.bssids == {"a4:3e:51:11:22:30", "a4:3e:51:11:22:40"}


def test_build_profile_allows_laa_when_present():
    p = build_profile("X", [o("X", "02:3e:51:11:22:30"), o("X", "a4:3e:51:11:22:30")])
    assert p.allow_laa is True
    sev, reasons = check_new_bssid(p, "06:3e:51:11:22:99", "WPA2-Enterprise")
    assert not any(r.startswith("laa_bssid") for r in reasons)


def test_build_profile_rejects_invisible_ssid():
    with pytest.raises(ValueError):
        build_profile("YOK", [o("CAMPUS", "a4:3e:51:11:22:30")])


def test_check_new_bssid_matching_profile_is_none():
    p = build_profile("CAMPUS", [o("CAMPUS", "a4:3e:51:11:22:30")])
    assert check_new_bssid(p, "a4:3e:51:99:99:99", "WPA2-Enterprise") == (None, [])
