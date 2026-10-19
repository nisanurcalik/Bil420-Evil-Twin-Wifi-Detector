"""Gerçek Windows tarama backend'i (ctypes + wlanapi) — Faz 2.

README §2.1: WlanOpenHandle → WlanEnumInterfaces → WlanRegisterNotification →
WlanScan → scan_complete bekle → WlanGetNetworkBssList → her WLAN_BSS_ENTRY'den
BssObservation üret. IE parse için `app.scanner.ie_parser` kullanılır.

Location permission (§2.3) hatası access-denied döndüğünde yakalanıp
ScanResult.error ile raporlanır (sessizce boş liste dönülmez).
"""

from __future__ import annotations

from app.scanner.base import ScanResult, Scanner


class WlanApiScanner(Scanner):
    name = "wlanapi"

    def __init__(self, scan_timeout: int = 5) -> None:
        self.scan_timeout = scan_timeout
        # TODO(Faz 2): WlanOpenHandle + EnumInterfaces + RegisterNotification

    def scan(self) -> ScanResult:
        # TODO(Faz 2): WlanScan + scan_complete bekleme + BssList parse
        raise NotImplementedError("wlanapi backend Faz 2'de implemente edilecek")

    def close(self) -> None:
        # TODO(Faz 2): WlanCloseHandle
        return None
