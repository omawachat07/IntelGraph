"""
Configuration Management for IntelGraph.
Provides centralized, validated configuration with environment variable support.
"""

from pathlib import Path
from typing import Any, Literal

from dotenv import load_dotenv
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# Load .env file if present
load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent


class IntelGraphConfig(BaseSettings):
    """Platform configuration settings with sensible security defaults."""

    # Application settings
    app_name: str = "IntelGraph"
    app_version: str = "1.0.0"
    app_mode: Literal["local", "hosted"] = "local"
    env: Literal["development", "testing", "production", "qa"] = "development"
    debug: bool = False
    log_level: str = "INFO"

    # Base paths
    base_dir: Path = BASE_DIR
    data_dir: Path = BASE_DIR / "data"
    samples_dir: Path = BASE_DIR / "data" / "samples"
    exports_dir: Path = BASE_DIR / "data" / "exports"
    sessions_dir: Path = BASE_DIR / "data" / "sessions"
    db_path: Path = BASE_DIR / "data" / "intelgraph.db"
    qa_db_path: Path = BASE_DIR / "data" / "intelgraph_qa.db"
    database_url: str | None = Field(default=None, description="Shared PostgreSQL or SQLite connection URL")

    # Threat Intelligence Feed Providers
    threatfox_api_key: str | None = Field(default=None)
    urlhaus_api_key: str | None = Field(default=None)
    provider_timeout_seconds: float = Field(default=10.0, ge=1.0, le=60.0)
    provider_max_response_bytes: int = Field(default=10485760, ge=1024)
    provider_rate_limit_per_minute: int = Field(default=60, ge=1)
    threatfox_enabled: bool = Field(default=True)
    urlhaus_enabled: bool = Field(default=True)
    misp_enabled: bool = Field(default=False)
    sync_interval_hours: int = Field(default=6, ge=1)
    sync_max_retries: int = Field(default=3, ge=1)
    sync_retry_backoff_seconds: float = Field(default=5.0, ge=1.0)

    # Authentication & OIDC Configuration
    auth_enabled: bool = Field(default=False, description="Enable genuine OIDC authentication")
    oidc_issuer: str | None = Field(default=None)
    oidc_client_id: str | None = Field(default=None)
    oidc_jwks_uri: str | None = Field(default=None)
    oidc_audience: str | None = Field(default=None)

    # AlienVault OTX Enrichment Configuration
    otx_api_key: str | None = Field(default=None)
    otx_timeout_seconds: float = Field(default=5.0, ge=1.0, le=30.0)
    otx_max_response_bytes: int = Field(default=524288, ge=1024)  # 512 KB safe upper bound

    # Aging defaults (in days)
    # Active: observed within 14 days
    # Aging: observed between 14 and 60 days
    # Stale: older than 60 days
    aging_active_days: int = Field(default=14, ge=1)
    aging_stale_days: int = Field(default=60, ge=1)

    # Explainable confidence scoring weights (must sum to 1.0)
    weight_reliability: float = Field(default=0.35, ge=0.0, le=1.0)
    weight_corroboration: float = Field(default=0.25, ge=0.0, le=1.0)
    weight_recency: float = Field(default=0.25, ge=0.0, le=1.0)
    weight_completeness: float = Field(default=0.15, ge=0.0, le=1.0)

    # Streamlit configuration
    server_port: int = 8501
    server_address: str = "localhost"

    model_config = SettingsConfigDict(env_prefix="INTELGRAPH_", env_file=".env", extra="ignore")

    def model_post_init(self, __context: Any) -> None:
        import os

        if self.env == "qa" and self.app_mode == "hosted":
            raise ValueError(
                "QA environment mode ('INTELGRAPH_ENV=qa') is strictly prohibited in hosted deployments "
                "('INTELGRAPH_APP_MODE=hosted'). Refusing startup."
            )

        if not self.database_url and os.environ.get("DATABASE_URL"):
            self.database_url = os.environ.get("DATABASE_URL")
        if not self.threatfox_api_key and os.environ.get("THREATFOX_API_KEY"):
            self.threatfox_api_key = os.environ.get("THREATFOX_API_KEY")
        if not self.urlhaus_api_key and os.environ.get("URLHAUS_API_KEY"):
            self.urlhaus_api_key = os.environ.get("URLHAUS_API_KEY")
        if not self.otx_api_key and os.environ.get("OTX_API_KEY"):
            self.otx_api_key = os.environ.get("OTX_API_KEY")

    def ensure_directories(self) -> None:
        """Ensure necessary runtime directories exist."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.samples_dir.mkdir(parents=True, exist_ok=True)
        self.exports_dir.mkdir(parents=True, exist_ok=True)
        self.sessions_dir.mkdir(parents=True, exist_ok=True)


# Global singleton instance
config = IntelGraphConfig()
