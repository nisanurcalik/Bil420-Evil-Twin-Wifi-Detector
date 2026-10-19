"""SQLite şema tanımı ve init (README §4).

Sade `sqlite3` kullanılır. `init_db()` tüm tabloları (yoksa) oluşturur.
"""

from __future__ import annotations

import sqlite3

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS trusted_networks (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER NOT NULL REFERENCES users(id),
    ssid            TEXT NOT NULL,
    ouis            TEXT NOT NULL DEFAULT '[]',   -- JSON
    security_types  TEXT NOT NULL DEFAULT '[]',   -- JSON
    sibling_ssids   TEXT NOT NULL DEFAULT '[]',   -- JSON
    allow_laa       INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS known_bssids (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    trusted_network_id  INTEGER NOT NULL REFERENCES trusted_networks(id),
    bssid               TEXT NOT NULL,
    source              TEXT NOT NULL CHECK (source IN ('initial','auto_learned','user_trusted')),
    first_seen          TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen           TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS scans (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    requested_at  TEXT NOT NULL,
    completed_at  TEXT NOT NULL,
    backend       TEXT NOT NULL,
    bss_count     INTEGER NOT NULL DEFAULT 0,
    error         TEXT
);

CREATE TABLE IF NOT EXISTS observations (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id         INTEGER NOT NULL REFERENCES scans(id),
    ssid            TEXT,
    bssid           TEXT NOT NULL,
    rssi            INTEGER,
    channel         INTEGER,
    band            TEXT,
    security_type   TEXT,
    cipher          TEXT,
    pmf             TEXT,
    is_laa          INTEGER NOT NULL DEFAULT 0,
    survey_session  TEXT
);

CREATE TABLE IF NOT EXISTS pending_bssids (
    trusted_network_id  INTEGER NOT NULL REFERENCES trusted_networks(id),
    bssid               TEXT NOT NULL,
    consecutive_seen    INTEGER NOT NULL DEFAULT 1,
    first_seen          TEXT NOT NULL DEFAULT (datetime('now')),
    PRIMARY KEY (trusted_network_id, bssid)
);

CREATE TABLE IF NOT EXISTS alerts (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    trusted_network_id  INTEGER NOT NULL REFERENCES trusted_networks(id),
    ssid                TEXT NOT NULL,
    bssid               TEXT NOT NULL,
    severity            TEXT NOT NULL,
    reasons             TEXT NOT NULL DEFAULT '[]',  -- JSON
    first_seen_at       TEXT,
    alerted_at          TEXT NOT NULL DEFAULT (datetime('now')),
    status              TEXT NOT NULL DEFAULT 'open'
                        CHECK (status IN ('open','acked','false_positive')),
    last_seen           TEXT
);

CREATE TABLE IF NOT EXISTS trial_events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    scenario  TEXT NOT NULL,
    event     TEXT NOT NULL CHECK (event IN ('start','hotspot_on','hotspot_off','end')),
    at        TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_observations_scan ON observations(scan_id);
CREATE INDEX IF NOT EXISTS idx_observations_session ON observations(survey_session);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
"""


def get_connection(db_path: str) -> sqlite3.Connection:
    """Foreign key'leri açık, Row factory'li bir bağlantı döndürür."""
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db(db_path: str) -> None:
    """Şemayı (yoksa) oluşturur."""
    conn = get_connection(db_path)
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()
