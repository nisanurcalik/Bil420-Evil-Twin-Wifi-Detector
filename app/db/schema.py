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
    bands           TEXT NOT NULL DEFAULT '[]',   -- JSON (bilgi amaçlı)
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
    last_seen           TEXT,
    security_types      TEXT NOT NULL DEFAULT '[]'   -- JSON: alarmlı BSSID'nin görüldüğü türler
);

-- Güvenilmeyen SSID'ler için şüphe uyarıları (README §3.4). Profil gerektirmez,
-- tüm kullanıcılar görür. SSID başına tek kayıt (dedup).
CREATE TABLE IF NOT EXISTS ssid_warnings (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    ssid            TEXT NOT NULL UNIQUE,
    reasons         TEXT NOT NULL DEFAULT '[]',   -- JSON
    details         TEXT NOT NULL DEFAULT '{}',   -- JSON {security_type: [bssid]}
    first_seen_at   TEXT NOT NULL,
    alerted_at      TEXT NOT NULL,
    last_seen       TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open','dismissed'))
);

-- Survey oturumu (README §6). observations.survey_session = CAST(id AS TEXT).
-- Aynı anda en fazla bir aktif (ended_at IS NULL) oturum olur: tek adaptör.
CREATE TABLE IF NOT EXISTS survey_sessions (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id),
    name        TEXT NOT NULL,
    started_at  TEXT NOT NULL,
    ended_at    TEXT
);

-- Evaluation denemeleri (README §7). Yalnızca scripts/run_trial.py yazar.
-- Bir deneme oturumu = start … end; arasında birden fazla attack_on/attack_off çifti.
CREATE TABLE IF NOT EXISTS trial_events (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    trial_id         INTEGER,           -- oturumun start olayının id'si
    scenario         TEXT NOT NULL,     -- T1, T2, T4, T6 …
    ssid             TEXT NOT NULL,     -- saldırılan güvenilen SSID
    event            TEXT NOT NULL CHECK (event IN ('start','attack_on','attack_off','end')),
    at               TEXT NOT NULL,
    scan_interval_t  INTEGER,
    confirm_n        INTEGER,
    detail           TEXT               -- JSON: attack_off'ta yakalanan alarmın kopyası, not
);

-- Çalışan sunucunun gerçek ayarları (lifespan'da yazılır); evaluation araçları okur.
CREATE TABLE IF NOT EXISTS runtime_config (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL,
    updated_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_observations_scan ON observations(scan_id);
CREATE INDEX IF NOT EXISTS idx_observations_session ON observations(survey_session);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_net_bssid ON alerts(trusted_network_id, bssid);
CREATE UNIQUE INDEX IF NOT EXISTS idx_known_net_bssid ON known_bssids(trusted_network_id, bssid);
CREATE INDEX IF NOT EXISTS idx_scans_completed ON scans(completed_at);
CREATE INDEX IF NOT EXISTS idx_trial_events_trial ON trial_events(trial_id);
"""

# Eski DB dosyalarına sonradan eklenen kolonlar: (tablo, kolon, tanım)
_MIGRATIONS = [
    ("trusted_networks", "bands", "TEXT NOT NULL DEFAULT '[]'"),
    ("alerts", "security_types", "TEXT NOT NULL DEFAULT '[]'"),
]


def _migrate(conn: sqlite3.Connection) -> None:
    # Faz 7: trial_events'in eski biçimi (hotspot_on/off, trial_id yok). Eski tabloya
    # hiç yazılmadı (API stub'ı 501 dönüyordu); boşsa silinip yenisi kurulur,
    # değilse kenara alınır.
    old = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='trial_events'"
    ).fetchone()
    if old and "hotspot_on" in old[0]:
        if conn.execute("SELECT COUNT(*) FROM trial_events").fetchone()[0] == 0:
            conn.execute("DROP TABLE trial_events")
        else:
            conn.execute("ALTER TABLE trial_events RENAME TO trial_events_legacy")
    for table, column, ddl in _MIGRATIONS:
        cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")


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
        init_schema(conn)
    finally:
        conn.close()


def init_schema(conn: sqlite3.Connection) -> None:
    """Var olan bir bağlantı üzerinde şemayı kurar (testlerde :memory: için)."""
    # Migration önce: eski tabloya kolon eklenmeden yeni index'ler kurulamayabilir.
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    if "trusted_networks" in tables:
        _migrate(conn)
    conn.executescript(SCHEMA)
    conn.commit()

