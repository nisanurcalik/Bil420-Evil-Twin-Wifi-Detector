"""netsh backend — `netsh wlan show networks mode=bssid` parser'ı (README §2.4).

Yalnızca debug ve test fixture üretmek için; cache sorunu nedeniyle latency
ölçümünde kullanılmaz. Faz 2'de implemente edilecek.
"""

from __future__ import annotations

from app.scanner.base import ScanResult, Scanner


class NetshScanner(Scanner):
    name = "netsh"

    def scan(self) -> ScanResult:
        # TODO(Faz 2): subprocess ile netsh çalıştır + çıktıyı parse et
        raise NotImplementedError("netsh backend Faz 2'de implemente edilecek")


def parse_netsh_output(text: str) -> list[dict]:
    """netsh çıktı metnini gözlem dict'lerine çevirir (Faz 2)."""
    raise NotImplementedError("netsh parser Faz 2'de implemente edilecek")
