"""Survey aggregation (README §6) — Faz 6.

survey_session bazında unique BSSID/SSID sayımı, security type dağılımı,
PMF required oranı, band dağılımı, open ağ oranı. BSSID maskeleme (son 3 byte).
"""

from __future__ import annotations


def aggregate_session(conn, session: str) -> dict:
    """Bir survey session'ın güvenlik dağılımını hesaplar. Faz 6."""
    raise NotImplementedError("survey aggregation Faz 6'da implemente edilecek")
