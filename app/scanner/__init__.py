"""Scanner backend'leri: wlanapi (gerçek), netsh (debug), mock (fixture)."""

from __future__ import annotations

from app.config import Settings
from app.scanner.base import Scanner


def build_scanner(settings: Settings) -> Scanner:
    """Config'deki `scanner_backend` değerine göre uygun Scanner'ı kurar."""
    backend = settings.scanner_backend.lower()
    if backend == "mock":
        from app.scanner.mock import MockScanner

        return MockScanner(fixture_path=settings.mock_fixture)
    if backend == "netsh":
        from app.scanner.netsh import NetshScanner

        return NetshScanner()
    if backend == "wlanapi":
        from app.scanner.wlanapi import WlanApiScanner

        return WlanApiScanner(scan_timeout=settings.scan_timeout)
    raise ValueError(f"Bilinmeyen SCANNER_BACKEND: {settings.scanner_backend!r}")
