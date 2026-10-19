"""Detection engine testleri — S1/S2/S3 mock senaryoları (README §7.1) — Faz 3."""

import pytest

pytestmark = pytest.mark.skip(reason="DetectionEngine Faz 3'te implemente edilecek")


def test_s1_open_clone_is_critical():
    ...  # TODO(Faz 3): trusted WPA2-Enterprise -> aynı SSID OPEN -> CRITICAL


def test_s2_encrypted_clone_is_high():
    ...  # TODO(Faz 3): aynı SSID WPA2-Personal -> HIGH


def test_s3_roaming_no_alert():
    ...  # TODO(Faz 3): meşru yeni BSSID -> alarm yok, auto_learned
