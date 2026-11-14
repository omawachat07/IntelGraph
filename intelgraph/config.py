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
    abusech_api_key: str | None = Field(default=None)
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
    oidc_client_secret: str | None = Field(default=None)
    oidc_redirect_uri: str | None = Field(default=None)
    oidc_authorization_endpoint: str | None = Field(default=None)
    oidc_token_endpoint: str | None = Field(default=None)
    oidc_userinfo_endpoint: str | None = Field(default=None)
    oidc_end_session_endpoint: str | None = Field(default=None)
    oidc_jwks_uri: str | None = Field(default=None)
    oidc_audience: str | None = Field(default=None)
    oidc_session_max_age_seconds: int = Field(default=3600, ge=60)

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
    cors_allowed_origins: str = Field(default="", description="Comma-separated trusted browser origins for the API")

    # API & CORS Security Configuration
    cors_origins: list[str] = Field(
        default=[
            "http://localhost:8501",
            "http://localhost:8502",
            "http://localhost:8504",
            "http://127.0.0.1:8501",
            "http://127.0.0.1:8502",
            "http://127.0.0.1:8504",
        ]
    )

    model_config = SettingsConfigDict(env_prefix="INTELGRAPH_", env_file=".env", extra="ignore")

    def _sanitize_credential(self, val: str | None) -> str | None:
        """Sanitize an API credential by stripping whitespace, quotes, and accidental placeholder prefixes."""
        if not val:
            return None
        cleaned = val.strip().strip("'\"")
        if "=" in cleaned:
            cleaned = cleaned.split("=")[-1].strip().strip("'\"")
        if not cleaned or cleaned.lower().startswith("your_"):
            return None
        return cleaned

    def model_post_init(self, __context: Any) -> None:
        import os

        if self.env == "qa" and self.app_mode == "hosted":
            raise ValueError(
                "QA environment mode ('INTELGRAPH_ENV=qa') is strictly prohibited in hosted deployments "
                "('INTELGRAPH_APP_MODE=hosted'). Refusing startup."
            )

        # Derive OIDC endpoints if issuer is provided
        if self.oidc_issuer:
            clean_issuer = self.oidc_issuer.rstrip("/")
            if not self.oidc_authorization_endpoint:
                self.oidc_authorization_endpoint = f"{clean_issuer}/authorize"
            if not self.oidc_token_endpoint:
                self.oidc_token_endpoint = f"{clean_issuer}/oauth/token"
            if not self.oidc_jwks_uri:
                self.oidc_jwks_uri = f"{clean_issuer}/.well-known/jwks.json"
            if not self.oidc_end_session_endpoint:
                self.oidc_end_session_endpoint = f"{clean_issuer}/protocol/openid-connect/logout"

        # Configurable CORS allowlist parsing
        env_cors = os.environ.get("INTELGRAPH_CORS_ORIGINS") or os.environ.get("CORS_ORIGINS")
        if env_cors:
            cleaned_origins = [o.strip() for o in env_cors.split(",") if o.strip()]
            if cleaned_origins:
                self.cors_origins = cleaned_origins

        # Database URL resolution with safe credential quoting
        if not self.database_url:
            db_url = os.environ.get("INTELGRAPH_DATABASE_URL") or os.environ.get("DATABASE_URL")
            if db_url:
                self.database_url = db_url
            elif os.environ.get("POSTGRES_PASSWORD"):
                from sqlalchemy.engine import URL

                pg_user = os.environ.get("POSTGRES_USER", "intelgraph_user")
                pg_pass = os.environ.get("POSTGRES_PASSWORD")
                pg_host = os.environ.get("POSTGRES_HOST", "postgres")
                try:
                    pg_port = int(os.environ.get("POSTGRES_PORT", "5432"))
                except ValueError:
                    pg_port = 5432
                pg_db = os.environ.get("POSTGRES_DB", "intelgraph_db")

                self.database_url = URL.create(
                    "postgresql+psycopg",
                    username=pg_user,
                    password=pg_pass,
                    host=pg_host,
                    port=pg_port,
                    database=pg_db,
                ).render_as_string(hide_password=False)

        # Resolve abuse.ch credentials with unified cross-service fallback
        self._resolve_abusech_credentials()

        if not self.otx_api_key and os.environ.get("OTX_API_KEY"):
            self.otx_api_key = os.environ.get("OTX_API_KEY")
        if self.otx_api_key:
            self.otx_api_key = self._sanitize_credential(self.otx_api_key)

    def _resolve_abusech_credentials(self) -> None:
        import os

        # Check all possible alias names for abuse.ch credentials
        abuse_aliases = [
            "INTELGRAPH_ABUSECH_API_KEY",
            "INTELGRAPH_ABUSE_CH_API_KEY",
            "ABUSECH_API_KEY",
            "ABUSE_CH_API_KEY",
            "INTELGRAPH_AUTH_KEY",
            "AUTH_KEY",
        ]
        if not self.abusech_api_key:
            for alias in abuse_aliases:
                val = os.environ.get(alias)
                if val and val.strip():
                    self.abusech_api_key = self._sanitize_credential(val)
                    break

        if not self.threatfox_api_key and os.environ.get("THREATFOX_API_KEY"):
            self.threatfox_api_key = os.environ.get("THREATFOX_API_KEY")
        if not self.urlhaus_api_key and os.environ.get("URLHAUS_API_KEY"):
            self.urlhaus_api_key = os.environ.get("URLHAUS_API_KEY")

        # Clean credentials
        self.threatfox_api_key = self._sanitize_credential(self.threatfox_api_key)
        self.urlhaus_api_key = self._sanitize_credential(self.urlhaus_api_key)
        self.abusech_api_key = self._sanitize_credential(self.abusech_api_key)

    def get_threatfox_api_key(self) -> str | None:
        """Resolve effective ThreatFox API key, falling back to shared abuse.ch credential."""
        key = self.threatfox_api_key or self.abusech_api_key or self.urlhaus_api_key
        return self._sanitize_credential(key)

    def get_urlhaus_api_key(self) -> str | None:
        """Resolve effective URLhaus API key, falling back to shared abuse.ch credential."""
        key = self.urlhaus_api_key or self.abusech_api_key or self.threatfox_api_key
        return self._sanitize_credential(key)

    def has_abusech_auth(self, provider_id: str | None = None) -> bool:
        """Check whether valid abuse.ch authentication is configured."""
        if provider_id == "threatfox":
            return self.get_threatfox_api_key() is not None
        elif provider_id == "urlhaus":
            return self.get_urlhaus_api_key() is not None
        return (self.get_threatfox_api_key() is not None) or (self.get_urlhaus_api_key() is not None)

    def reload_env(self) -> None:
        """Reload configuration from disk / .env to pick up runtime credential updates."""
        import os

        from dotenv import load_dotenv

        load_dotenv(override=True)
        self.threatfox_api_key = os.environ.get("INTELGRAPH_THREATFOX_API_KEY") or os.environ.get("THREATFOX_API_KEY")
        self.urlhaus_api_key = os.environ.get("INTELGRAPH_URLHAUS_API_KEY") or os.environ.get("URLHAUS_API_KEY")
        self.abusech_api_key = (
            os.environ.get("INTELGRAPH_ABUSECH_API_KEY")
            or os.environ.get("ABUSECH_API_KEY")
            or os.environ.get("INTELGRAPH_AUTH_KEY")
        )
        self.otx_api_key = os.environ.get("INTELGRAPH_OTX_API_KEY") or os.environ.get("OTX_API_KEY")
        self._resolve_abusech_credentials()
        if self.otx_api_key:
            self.otx_api_key = self._sanitize_credential(self.otx_api_key)

    def ensure_directories(self) -> None:
        """Ensure necessary runtime directories exist."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.samples_dir.mkdir(parents=True, exist_ok=True)
        self.exports_dir.mkdir(parents=True, exist_ok=True)
        self.sessions_dir.mkdir(parents=True, exist_ok=True)


# Global singleton instance
config = IntelGraphConfig()
