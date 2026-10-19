"""netsh çıktı parser testleri (README §2.4)."""

from app.scanner.netsh import parse_netsh_output, signal_percent_to_dbm

SAMPLE_EN = """\
Interface name : Wi-Fi
There are 2 networks currently visible.

SSID 1 : TOBB-ETU
    Network type            : Infrastructure
    Authentication          : WPA2-Enterprise
    Encryption              : CCMP
    BSSID 1                 : 00:dc:b2:5e:c0:20
         Signal             : 70%
         Radio type         : 802.11n
         Band               : 2.4 GHz
         Channel            : 1
    BSSID 2                 : 00:dc:b2:5e:f1:30
         Signal             : 40%
         Radio type         : 802.11ac
         Band               : 5 GHz
         Channel            : 36

SSID 2 : Cafe-Free
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : 02:11:22:33:44:55
         Signal             : 90%
         Radio type         : 802.11n
         Band               : 2.4 GHz
         Channel            : 6
"""

SAMPLE_TR = """\
Arabirim adı : Wi-Fi

SSID 1 : EvAgi
    Ağ türü                 : Altyapı
    Kimlik Doğrulama        : WPA3-Personal
    Şifreleme               : CCMP
    BSSID 1                 : a4:3e:51:11:22:33
         Sinyal             : 80%
         Radyo türü         : 802.11ax
         Bant                : 5 GHz
         Kanal               : 44
"""


def test_signal_percent_to_dbm():
    assert signal_percent_to_dbm(70) == -65
    assert signal_percent_to_dbm(100) == -50
    assert signal_percent_to_dbm(0) == -100


def test_parse_en_counts_and_fields():
    obs = parse_netsh_output(SAMPLE_EN)
    assert len(obs) == 3  # 2 + 1 BSSID

    first = obs[0]
    assert first["ssid"] == "TOBB-ETU"
    assert first["bssid"] == "00:dc:b2:5e:c0:20"
    assert first["security_type"] == "WPA2-Enterprise"
    assert first["cipher"] == "CCMP"
    assert first["rssi"] == -65
    assert first["band"] == "2.4"
    assert first["channel"] == 1
    assert first["is_laa"] is False


def test_parse_en_second_bssid_inherits_ssid():
    obs = parse_netsh_output(SAMPLE_EN)
    assert obs[1]["ssid"] == "TOBB-ETU"
    assert obs[1]["band"] == "5"
    assert obs[1]["channel"] == 36


def test_parse_en_open_network():
    obs = parse_netsh_output(SAMPLE_EN)
    cafe = obs[2]
    assert cafe["ssid"] == "Cafe-Free"
    assert cafe["security_type"] == "OPEN"
    assert cafe["is_laa"] is True  # 02:.. locally administered


def test_parse_turkish_labels():
    obs = parse_netsh_output(SAMPLE_TR)
    assert len(obs) == 1
    net = obs[0]
    assert net["ssid"] == "EvAgi"
    assert net["security_type"] == "WPA3-Personal"
    assert net["band"] == "5"
    assert net["channel"] == 44
    assert net["rssi"] == -60


def test_parse_empty_output():
    assert parse_netsh_output("") == []
