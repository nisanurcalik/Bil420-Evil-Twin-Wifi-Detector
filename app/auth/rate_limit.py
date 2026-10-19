"""Login rate limiter (README §5.1) — Faz 4.

IP + username başına örn. 5 deneme / 5 dk → 429.
"""

from __future__ import annotations


class RateLimiter:
    def __init__(self, max_attempts: int = 5, window_sec: int = 300) -> None:
        self.max_attempts = max_attempts
        self.window_sec = window_sec

    def check(self, key: str) -> bool:
        """Deneme izinliyse True; limit aşıldıysa False. Faz 4."""
        raise NotImplementedError("RateLimiter Faz 4'te implemente edilecek")
