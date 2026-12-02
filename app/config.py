"""Uygulama konfigürasyonu — env / .env'den okunur."""

from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Tüm ayarlar; ortam değişkenleri ya da .env dosyasından gelir."""

    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    # Scanner backend: wlanapi | netsh | mock
    scanner_backend: str = "mock"

    # Scan / detection timing (saniye)
    scan_interval_t: int = 5    # saha ölçümü ve demo aynı ayarla
    confirm_n: int = 2
    scan_timeout: int = 5
    bssid_expire: int = 300
    # Onaylanmış alarmın BSSID'si bu kadar görünmeyip geri gelirse alarm yeniden açılır
    alert_reappear_s: int = 300

    # Auth
    jwt_secret: str = "change-me-in-production"
    jwt_alg: str = "HS256"
    jwt_ttl_min: int = 60
    allow_registration: bool = True

    # Ham gözlem retention (survey session'ı olmayanlar)
    observation_retention_h: int = 24

    # Storage
    db_path: str = "evil_twin.db"

    # Mock backend fixture
    mock_fixture: str = "tests/fixtures/sample_scan.json"

    # Server — yalnızca localhost'a bind edilir
    host: str = "127.0.0.1"
    port: int = 8000


@lru_cache
def get_settings() -> Settings:
    """Cache'lenmiş Settings örneği döndürür."""
    return Settings()
