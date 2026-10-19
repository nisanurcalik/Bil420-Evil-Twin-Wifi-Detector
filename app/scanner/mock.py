"""Mock scanner — JSON fixture'dan tarama oynatır (README §2.4).

Windows olmadan geliştirme, test ve dashboard çalışması için kullanılır.
Fixture ya tek bir tarama (obj) ya da art arda oynatılacak tarama listesidir.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from app.scanner.base import BssObservation, ScanResult, Scanner


class MockScanner(Scanner):
    name = "mock"

    def __init__(self, fixture_path: str) -> None:
        self._path = Path(fixture_path)
        self._rounds: list[list[dict]] = self._load()
        self._i = 0

    def _load(self) -> list[list[dict]]:
        if not self._path.exists():
            return [[]]
        data = json.loads(self._path.read_text(encoding="utf-8"))
        # Desteklenen biçimler:
        #   {"observations": [...]}            -> tek tur
        #   {"rounds": [[...], [...]]}         -> çok tur
        #   [ {...}, {...} ]                   -> tek tur (düz liste)
        if isinstance(data, dict) and "rounds" in data:
            return [list(r) for r in data["rounds"]]
        if isinstance(data, dict) and "observations" in data:
            return [list(data["observations"])]
        if isinstance(data, list):
            return [list(data)]
        raise ValueError(f"Tanınmayan fixture biçimi: {self._path}")

    def scan(self) -> ScanResult:
        requested = datetime.now(timezone.utc)
        raw = self._rounds[self._i % len(self._rounds)]
        self._i += 1
        observations = [
            BssObservation(
                ssid=o.get("ssid", ""),
                bssid=o["bssid"].lower(),
                rssi=int(o.get("rssi", -70)),
                channel=int(o.get("channel", 0)),
                band=str(o.get("band", "2.4")),
                security_type=o.get("security_type", "OPEN"),
                cipher=o.get("cipher"),
                pmf=o.get("pmf"),
                is_laa=bool(o.get("is_laa", False)),
            )
            for o in raw
        ]
        return ScanResult(
            backend=self.name,
            requested_at=requested,
            completed_at=datetime.now(timezone.utc),
            observations=observations,
        )
