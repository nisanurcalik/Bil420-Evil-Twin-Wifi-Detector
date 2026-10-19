"""Gerçek Windows tarama backend'i (ctypes + wlanapi) — README §2.1.

Akış: WlanOpenHandle → WlanEnumInterfaces → WlanRegisterNotification (ACM) →
WlanScan → scan_complete/scan_fail bekle (timeout) → WlanGetNetworkBssList →
her WLAN_BSS_ENTRY'den BssObservation üret. IE blob'u `ie_parser`'a verilir.

Location permission (§2.3): Windows 11'de konum izni kapalıyken WinAPI
ERROR_ACCESS_DENIED (5) döner; bu durum `LocationPermissionError` ile
yakalanıp scanner tarafından açık bir hata olarak raporlanır (boş liste değil).
"""

from __future__ import annotations

import ctypes
import sys
import threading
from ctypes import POINTER, wintypes
from datetime import datetime, timezone

from app.scanner.base import BssObservation, ScanResult, Scanner
from app.scanner.ie_parser import parse_security

# --- Win32 sabitleri ---
WLAN_API_VERSION_2_0 = 2
WLAN_NOTIFICATION_SOURCE_ACM = 0x00000008
ERROR_SUCCESS = 0
ERROR_ACCESS_DENIED = 5

# WLAN_NOTIFICATION_ACM kodları (README §2.1 adım 4)
WLAN_NOTIFICATION_ACM_SCAN_COMPLETE = 7
WLAN_NOTIFICATION_ACM_SCAN_FAIL = 8

# Capability Information — Privacy biti (WEP/OPEN ayrımı için)
CAP_PRIVACY = 0x0010

# DOT11_BSS_TYPE
DOT11_BSS_TYPE_ANY = 3

DOT11_MAC_ADDRESS = ctypes.c_ubyte * 6


class LocationPermissionError(PermissionError):
    """Windows 11 konum izni kapalı (ERROR_ACCESS_DENIED)."""


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class WLAN_INTERFACE_INFO(ctypes.Structure):
    _fields_ = [
        ("InterfaceGuid", GUID),
        ("strInterfaceDescription", wintypes.WCHAR * 256),
        ("isState", wintypes.DWORD),
    ]


class WLAN_INTERFACE_INFO_LIST(ctypes.Structure):
    _fields_ = [
        ("dwNumberOfItems", wintypes.DWORD),
        ("dwIndex", wintypes.DWORD),
        ("InterfaceInfo", WLAN_INTERFACE_INFO * 1),  # değişken uzunluk
    ]


class DOT11_SSID(ctypes.Structure):
    _fields_ = [
        ("uSSIDLength", wintypes.ULONG),
        ("ucSSID", ctypes.c_ubyte * 32),
    ]


class WLAN_RATE_SET(ctypes.Structure):
    _fields_ = [
        ("uRateSetLength", wintypes.ULONG),
        ("usRateSet", wintypes.USHORT * 126),
    ]


class WLAN_BSS_ENTRY(ctypes.Structure):
    _fields_ = [
        ("dot11Ssid", DOT11_SSID),
        ("uPhyId", wintypes.ULONG),
        ("dot11Bssid", DOT11_MAC_ADDRESS),
        ("dot11BssType", wintypes.DWORD),
        ("dot11BssPhyType", wintypes.DWORD),
        ("lRssi", wintypes.LONG),
        ("uLinkQuality", wintypes.ULONG),
        ("bInRegDomain", ctypes.c_ubyte),            # BOOLEAN (1 byte)
        ("usBeaconPeriod", wintypes.USHORT),
        ("ullTimestamp", ctypes.c_ulonglong),
        ("ullHostTimestamp", ctypes.c_ulonglong),
        ("usCapabilityInformation", wintypes.USHORT),
        ("ulChCenterFrequency", wintypes.ULONG),
        ("wlanRateSet", WLAN_RATE_SET),
        ("ulIeOffset", wintypes.ULONG),
        ("ulIeSize", wintypes.ULONG),
    ]


class WLAN_BSS_LIST(ctypes.Structure):
    _fields_ = [
        ("dwTotalSize", wintypes.DWORD),
        ("dwNumberOfItems", wintypes.DWORD),
        ("wlanBssEntries", WLAN_BSS_ENTRY * 1),      # değişken uzunluk
    ]


class WLAN_NOTIFICATION_DATA(ctypes.Structure):
    _fields_ = [
        ("NotificationSource", wintypes.DWORD),
        ("NotificationCode", wintypes.DWORD),
        ("InterfaceGuid", GUID),
        ("dwDataSize", wintypes.DWORD),
        ("pData", ctypes.c_void_p),
    ]


# WINFUNCTYPE yalnızca Windows'ta tanımlıdır; non-Windows'ta modül yine import
# edilebilsin diye (paket taraması vb.) koşullu tanımlanır.
if sys.platform == "win32":
    WLAN_NOTIFICATION_CALLBACK = ctypes.WINFUNCTYPE(
        None, POINTER(WLAN_NOTIFICATION_DATA), ctypes.c_void_p
    )
    _wlanapi = ctypes.WinDLL("wlanapi")
else:  # pragma: no cover - sadece Windows dışı import kolaylığı
    WLAN_NOTIFICATION_CALLBACK = None
    _wlanapi = None


def _configure_prototypes(dll) -> None:
    dll.WlanOpenHandle.argtypes = [
        wintypes.DWORD, ctypes.c_void_p, POINTER(wintypes.DWORD),
        POINTER(wintypes.HANDLE),
    ]
    dll.WlanOpenHandle.restype = wintypes.DWORD

    dll.WlanEnumInterfaces.argtypes = [
        wintypes.HANDLE, ctypes.c_void_p, POINTER(POINTER(WLAN_INTERFACE_INFO_LIST)),
    ]
    dll.WlanEnumInterfaces.restype = wintypes.DWORD

    dll.WlanRegisterNotification.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL,
        WLAN_NOTIFICATION_CALLBACK, ctypes.c_void_p, ctypes.c_void_p,
        POINTER(wintypes.DWORD),
    ]
    dll.WlanRegisterNotification.restype = wintypes.DWORD

    dll.WlanScan.argtypes = [
        wintypes.HANDLE, POINTER(GUID), ctypes.c_void_p, ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    dll.WlanScan.restype = wintypes.DWORD

    dll.WlanGetNetworkBssList.argtypes = [
        wintypes.HANDLE, POINTER(GUID), ctypes.c_void_p, wintypes.DWORD,
        wintypes.BOOL, ctypes.c_void_p, POINTER(POINTER(WLAN_BSS_LIST)),
    ]
    dll.WlanGetNetworkBssList.restype = wintypes.DWORD

    dll.WlanFreeMemory.argtypes = [ctypes.c_void_p]
    dll.WlanFreeMemory.restype = None

    dll.WlanCloseHandle.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    dll.WlanCloseHandle.restype = wintypes.DWORD


if _wlanapi is not None:
    _configure_prototypes(_wlanapi)


# --- yardımcılar ---

def freq_to_channel_band(khz: int) -> tuple[int, str]:
    """ulChCenterFrequency (kHz) → (channel, band). Band: '2.4' | '5' | '6'."""
    mhz = khz // 1000
    if 2412 <= mhz <= 2484:
        channel = 14 if mhz == 2484 else (mhz - 2407) // 5
        return channel, "2.4"
    if 5925 <= mhz <= 7125:
        return (mhz - 5950) // 5, "6"
    if 5000 <= mhz < 5925:
        return (mhz - 5000) // 5, "5"
    return 0, "?"


def _format_bssid(mac: DOT11_MAC_ADDRESS) -> str:
    return ":".join(f"{b:02x}" for b in mac)


def _decode_ssid(ssid: DOT11_SSID) -> str:
    raw = bytes(ssid.ucSSID[: ssid.uSSIDLength])
    return raw.decode("utf-8", errors="replace")


def _ie_bytes(entry_addr: int, entry: WLAN_BSS_ENTRY) -> bytes:
    if entry.ulIeSize == 0:
        return b""
    return ctypes.string_at(entry_addr + entry.ulIeOffset, entry.ulIeSize)


class WlanApiScanner(Scanner):
    name = "wlanapi"

    def __init__(self, scan_timeout: int = 5, interface_guid: str | None = None) -> None:
        if _wlanapi is None:
            raise RuntimeError("wlanapi backend yalnızca Windows'ta çalışır")
        self.scan_timeout = scan_timeout
        self._dll = _wlanapi
        self._handle = wintypes.HANDLE()
        self._guid: GUID | None = None
        self._scan_event = threading.Event()
        self._scan_failed = False

        negotiated = wintypes.DWORD()
        ret = self._dll.WlanOpenHandle(
            WLAN_API_VERSION_2_0, None, ctypes.byref(negotiated),
            ctypes.byref(self._handle),
        )
        self._raise_for_error(ret, "WlanOpenHandle")

        self._guid = self._select_interface(interface_guid)

        # ACM notification'larına bir kere abone ol (README §2.1 adım 2)
        self._callback = WLAN_NOTIFICATION_CALLBACK(self._on_notification)
        ret = self._dll.WlanRegisterNotification(
            self._handle, WLAN_NOTIFICATION_SOURCE_ACM, False,
            self._callback, None, None, None,
        )
        self._raise_for_error(ret, "WlanRegisterNotification")

    # --- notification callback (ayrı thread'de çağrılır) ---
    def _on_notification(self, data_ptr, _context) -> None:
        data = data_ptr.contents
        if data.NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM:
            return
        if data.NotificationCode == WLAN_NOTIFICATION_ACM_SCAN_COMPLETE:
            self._scan_failed = False
            self._scan_event.set()
        elif data.NotificationCode == WLAN_NOTIFICATION_ACM_SCAN_FAIL:
            self._scan_failed = True
            self._scan_event.set()

    def _select_interface(self, interface_guid: str | None) -> GUID:
        ptr = POINTER(WLAN_INTERFACE_INFO_LIST)()
        ret = self._dll.WlanEnumInterfaces(self._handle, None, ctypes.byref(ptr))
        self._raise_for_error(ret, "WlanEnumInterfaces")
        try:
            info = ptr.contents
            if info.dwNumberOfItems == 0:
                raise RuntimeError("Wi-Fi interface bulunamadı")
            base = ctypes.addressof(info) + type(info).InterfaceInfo.offset
            # İlk interface'i seç (config ile override README'de öngörülmüş; MVP ilk).
            first = WLAN_INTERFACE_INFO.from_address(base)
            guid = GUID()
            ctypes.memmove(ctypes.byref(guid), ctypes.byref(first.InterfaceGuid),
                           ctypes.sizeof(GUID))
            return guid
        finally:
            self._dll.WlanFreeMemory(ptr)

    def scan(self) -> ScanResult:
        result = ScanResult(backend=self.name)
        self._scan_event.clear()
        self._scan_failed = False

        ret = self._dll.WlanScan(self._handle, ctypes.byref(self._guid),
                                 None, None, None)
        if ret == ERROR_ACCESS_DENIED:
            result.error = self._location_hint()
            return result
        if ret != ERROR_SUCCESS:
            result.error = f"WlanScan hata kodu {ret}"
            return result

        # scan_complete / scan_fail bekle (README §2.1 adım 4)
        completed = self._scan_event.wait(timeout=self.scan_timeout)
        if not completed:
            result.error = "scan timeout (scan_complete gelmedi)"
        elif self._scan_failed:
            result.error = "scan_fail bildirimi alındı"

        try:
            result.observations = self._get_bss_list()
        except LocationPermissionError:
            result.observations = []
            result.error = self._location_hint()
        result.completed_at = datetime.now(timezone.utc)
        return result

    def _get_bss_list(self) -> list[BssObservation]:
        ptr = POINTER(WLAN_BSS_LIST)()
        ret = self._dll.WlanGetNetworkBssList(
            self._handle, ctypes.byref(self._guid), None, DOT11_BSS_TYPE_ANY,
            False, None, ctypes.byref(ptr),
        )
        if ret == ERROR_ACCESS_DENIED:
            raise LocationPermissionError(self._location_hint())
        self._raise_for_error(ret, "WlanGetNetworkBssList")
        try:
            return list(self._iter_observations(ptr.contents))
        finally:
            self._dll.WlanFreeMemory(ptr)

    def _iter_observations(self, bss_list: WLAN_BSS_LIST):
        base = ctypes.addressof(bss_list) + type(bss_list).wlanBssEntries.offset
        stride = ctypes.sizeof(WLAN_BSS_ENTRY)
        for i in range(bss_list.dwNumberOfItems):
            addr = base + i * stride
            entry = WLAN_BSS_ENTRY.from_address(addr)
            channel, band = freq_to_channel_band(entry.ulChCenterFrequency)
            bssid = _format_bssid(entry.dot11Bssid)
            privacy = bool(entry.usCapabilityInformation & CAP_PRIVACY)
            sec = parse_security(_ie_bytes(addr, entry), privacy)
            yield BssObservation(
                ssid=_decode_ssid(entry.dot11Ssid),
                bssid=bssid,
                rssi=entry.lRssi,
                channel=channel,
                band=band,
                security_type=sec.security_type,
                cipher=sec.cipher,
                pmf=sec.pmf,
                is_laa=bool(int(bssid.split(":")[0], 16) & 0x02),
            )

    def _location_hint(self) -> str:
        return (
            "Konum izni gerekli (ERROR_ACCESS_DENIED). Windows 11'de "
            "Settings → Privacy & security → Location → Location services ve "
            "'Let desktop apps access your location' açık olmalı (README §2.3)."
        )

    def _raise_for_error(self, code: int, where: str) -> None:
        if code == ERROR_SUCCESS:
            return
        if code == ERROR_ACCESS_DENIED:
            raise LocationPermissionError(self._location_hint())
        raise OSError(f"{where} başarısız (Win32 hata kodu {code})")

    def close(self) -> None:
        if self._handle and self._handle.value:
            self._dll.WlanCloseHandle(self._handle, None)
            self._handle = wintypes.HANDLE()
