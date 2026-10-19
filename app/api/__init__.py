"""REST + WebSocket router'ları (README §5.2). Faz 1'de yalnızca networks çalışır.

`get_db` tüm router'ların kullandığı ortak bağlantı dependency'sidir.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator

from app.config import get_settings
from app.db.schema import get_connection


def get_db() -> Iterator[sqlite3.Connection]:
    """İstek başına bir SQLite bağlantısı sağlar (FastAPI dependency)."""
    conn = get_connection(get_settings().db_path)
    try:
        yield conn
    finally:
        conn.close()
