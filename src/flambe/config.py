"""Runtime settings, read from environment variables (prefix FLAMBE_)."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="FLAMBE_", env_file=".env", extra="ignore")

    database_url: str = "postgresql+psycopg://flambe_web:flambe@localhost:5432/flambe"

    # Public URL as seen through Stile; used for links in emails and, later, the SSO callback.
    base_url: str = "http://localhost:8000"

    # Sign-in. "local" today; "entra" is reserved for Phase 4.
    auth_mode: str = "local"
    session_hours: int = 8
    session_idle_minutes: int = 60
    # Set false only for local development without TLS.
    cookie_secure: bool = True
    lockout_threshold: int = 5
    lockout_minutes: int = 15
    totp_issuer: str = "Flambe"

    # Ingest
    max_sbom_mb: int = 50
    max_json_depth: int = 64

    # Feeds
    osv_base_url: str = "https://osv-vulnerabilities.storage.googleapis.com"
    osv_api_url: str = "https://api.osv.dev"
    kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    # FIRST EPSS daily bulk file (https://www.first.org/epss/data). It redirects; the
    # host the worker finally reaches must be on the firewall allowlist.
    epss_url: str = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
    http_timeout_seconds: float = 60.0

    # Worker schedule, in minutes
    osv_sync_minutes: int = 60
    kev_sync_minutes: int = 360
    epss_sync_minutes: int = 1440
    full_rematch_minutes: int = 1440
    worker_poll_seconds: float = 5.0

    # Backups. The backup service reads these from .env; web shows them on
    # Admin > Backups so the page says what the service is doing.
    backup_hour: int = 2
    backup_keep_days: int = 14


@lru_cache
def get_settings() -> Settings:
    return Settings()
