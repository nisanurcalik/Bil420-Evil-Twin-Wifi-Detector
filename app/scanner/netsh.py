"""netsh backend — `netsh wlan show networks mode=bssid` parser'ı (README §2.4).

Yalnızca debug ve test fixture üretmek için; cache sorunu nedeniyle latency
ölçümünde kullanılmaz (README §2.4). Çıktı locale'e göre değişebildiğinden
parser hem İngilizce hem Türkçe etiketleri tanır; bulamadığı alanı atlar.
"""

from __future__ import annotations

import re
import subprocess
from datetime import datetime, timezone

from app.scanner.base import BssObservation, ScanResult, Scanner

# "SSID 3 : Ağ Adı" / "BSSID 1 : 00:11:.." — numara + iki nokta sonrası değer
_SSID_RE = re.compile(r"^\s*SSID\s+\d+\s*:\s?(.*)$")
_BSSID_RE = re.compile(r"^\s*BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})\s*$")

# Etiket -> alan (İngilizce + Türkçe). Değer ':' sonrası alınır.
_AUTH_LABELS = ("Authentication", "Kimlik Doğrulama", "Kimlik dogrulama")
_ENC_LABELS = ("Encryption", "Şifreleme", "Sifreleme")
_SIGNAL_LABELS = ("Signal", "Sinyal")
_CHANNEL_LABELS = ("Channel", "Kanal")
_BAND_LABELS = ("Band", "Bant")

# netsh Authentication etiketi -> README §2.2 security_type sınıfı
_AUTH_MAP = {
    "open": "OPEN",
    "açık": "OPEN",
    "wpa2-personal": "WPA2-Personal",
    "wpa2-enterprise": "WPA2-Enterprise",
    "wpa3-personal": "WPA3-Personal",
    "wpa3-sae": "WPA3-Personal",
    "wpa3-enterprise": "WPA3-Enterprise",
    "owe": "OWE",
    "wpa-personal": "WPA (legacy)",
    "wpa-enterprise": "WPA (legacy)",
}


def signal_percent_to_dbm(percent: int) -> int:
    """netsh sinyal yüzdesini yaklaşık dBm'e çevirir (quality/2 - 100)."""
    return percent // 2 - 100


def _value_after_colon(line: str) -> str:
    return line.split(":", 1)[1].strip()


def _matches(line: str, labels: tuple[str, ...]) -> bool:
    before = line.split(":", 1)[0].strip().lower()
    return any(before == lab.lower() for lab in labels)


def _map_auth(auth: str) -> str:
    return _AUTH_MAP.get(auth.strip().lower(), auth.strip() or "OPEN")


def _is_laa(bssid: str) -> bool:
    return bool(int(bssid.split(":")[0], 16) & 0x02)


def parse_netsh_output(text: str) -> list[dict]:
    """netsh çıktı metnini gözlem dict'lerine çevirir (mock fixture biçimi)."""
    observations: list[dict] = []
    cur_ssid: str | None = None
    cur_auth = "OPEN"
    cur_enc: str | None = None
    cur: dict | None = None

    def flush() -> None:
        nonlocal cur
        if cur is not None:
            observations.append(cur)
            cur = None

    for line in text.splitlines():
        m = _SSID_RE.match(line)
        if m:
            flush()
            cur_ssid = m.group(1).strip()
            cur_auth, cur_enc = "OPEN", None
            continue

        m = _BSSID_RE.match(line)
        if m:
            flush()
            bssid = m.group(1).lower()
            cur = {
                "ssid": cur_ssid or "",
                "bssid": bssid,
                "rssi": -100,
                "channel": 0,
                "band": "?",
                "security_type": _map_auth(cur_auth),
                "cipher": cur_enc,
                "pmf": None,
                "is_laa": _is_laa(bssid),
            }
            continue

        if _matches(line, _AUTH_LABELS):
            cur_auth = _value_after_colon(line)
            if cur is not None:
                cur["security_type"] = _map_auth(cur_auth)
        elif _matches(line, _ENC_LABELS):
            cur_enc = _value_after_colon(line) or None
            if cur is not None:
                cur["cipher"] = cur_enc
        elif cur is not None and _matches(line, _SIGNAL_LABELS):
            pct = _value_after_colon(line).rstrip("%")
            if pct.isdigit():
                cur["rssi"] = signal_percent_to_dbm(int(pct))
        elif cur is not None and _matches(line, _CHANNEL_LABELS):
            val = _value_after_colon(line)
            if val.isdigit():
                cur["channel"] = int(val)
        elif cur is not None and _matches(line, _BAND_LABELS):
            band = _value_after_colon(line).replace("GHz", "").replace("GHZ", "").strip()
            cur["band"] = band

    flush()
    return observations


class NetshScanner(Scanner):
    name = "netsh"

    def scan(self) -> ScanResult:
        result = ScanResult(backend=self.name)
        try:
            completed = subprocess.run(
                ["netsh", "wlan", "show", "networks", "mode=bssid"],
                capture_output=True, timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            result.error = f"netsh çalıştırılamadı: {exc}"
            result.completed_at = datetime.now(timezone.utc)
            return result

        # netsh çıktısı OEM codepage olabilir; kayıpsız çözmek için replace.
        text = completed.stdout.decode("utf-8", errors="replace")
        if "�" in text:
            text = completed.stdout.decode("cp1254", errors="replace")

        for o in parse_netsh_output(text):
            result.observations.append(
                BssObservation(
                    ssid=o["ssid"], bssid=o["bssid"], rssi=o["rssi"],
                    channel=o["channel"], band=o["band"],
                    security_type=o["security_type"], cipher=o["cipher"],
                    pmf=o["pmf"], is_laa=o["is_laa"],
                )
            )
        result.completed_at = datetime.now(timezone.utc)
        return result
