"""profile.py yardımcı fonksiyon testleri (README §3.1). Faz 1'de çalışır."""

from app.detection.profile import is_laa, oui_of


def test_oui_of_extracts_first_three_bytes():
    assert oui_of("A4:3E:51:11:22:33") == "a4:3e:51"


def test_is_laa_true_when_second_bit_set():
    # 0x02 -> locally administered
    assert is_laa("02:11:22:33:44:55") is True
    assert is_laa("06:aa:bb:cc:dd:ee") is True


def test_is_laa_false_for_globally_unique():
    assert is_laa("a4:3e:51:11:22:33") is False
    assert is_laa("dc:a6:32:aa:bb:cc") is False
