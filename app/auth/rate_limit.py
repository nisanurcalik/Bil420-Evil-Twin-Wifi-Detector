"""Login rate limiter (README §5.1).

IP + username başına kayan pencere: `window_sec` içinde `max_attempts` başarısız
deneme → sonraki istekler 429. Başarılı giriş sayacı temizler. Bellek içi
(tek process, localhost uygulaması için yeterli).
"""

from __future__ import annotations

import threading
import time
from collections import deque


class RateLimiter:
    def __init__(self, max_attempts: int = 5, window_sec: int = 300) -> None:
        self.max_attempts = max_attempts
        self.window_sec = window_sec
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _prune(self, key: str, now: float) -> deque[float]:
        q = self._hits.setdefault(key, deque())
        while q and now - q[0] >= self.window_sec:
            q.popleft()
        return q

    def check(self, key: str, now: float | None = None) -> bool:
        """Deneme izinliyse True; limit aşıldıysa False (sayacı artırmaz)."""
        now = time.monotonic() if now is None else now
        with self._lock:
            return len(self._prune(key, now)) < self.max_attempts

    def retry_after(self, key: str, now: float | None = None) -> int:
        now = time.monotonic() if now is None else now
        with self._lock:
            q = self._prune(key, now)
            if len(q) < self.max_attempts:
                return 0
            return max(1, int(self.window_sec - (now - q[0])) + 1)

    def hit(self, key: str, now: float | None = None) -> None:
        """Başarısız bir denemeyi kaydeder."""
        now = time.monotonic() if now is None else now
        with self._lock:
            self._prune(key, now).append(now)

    def reset(self, key: str | None = None) -> None:
        with self._lock:
            if key is None:
                self._hits.clear()
            else:
                self._hits.pop(key, None)


login_limiter = RateLimiter()
