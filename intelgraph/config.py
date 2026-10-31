"""
Configuration Management for IntelGraph.
Provides centralized, validated configuration with environment variable support.
"""

from pathlib import Path
from typing import Literal
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict
from dotenv import load_dotenv

# Load .env file if present
load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent


class IntelGraphConfig(BaseSettings):
    """Platform configuration settings with sensible security defaults."""

    # Application settings
    app_name: str = "IntelGraph"
    app_version: str = "1.0.0"
    env: Literal["development", "testing", "production"] = "development"
    debug: bool = False
    log_level: str = "INFO"

    # Base paths
    base_dir: Path = BASE_DIR
    data_dir: Path = BASE_DIR / "data"
    samples_dir: Path = BASE_DIR / "data" / "samples"
    exports_dir: Path = BASE_DIR / "data" / "exports"
    db_path: Path = BASE_DIR / "data" / "intelgraph.db"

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

    model_config = SettingsConfigDict(
        env_prefix="INTELGRAPH_",
        env_file=".env",
        extra="ignore"
    )

    def ensure_directories(self) -> None:
        """Ensure necessary runtime directories exist."""
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.samples_dir.mkdir(parents=True, exist_ok=True)
        self.exports_dir.mkdir(parents=True, exist_ok=True)


# Global singleton instance
config = IntelGraphConfig()
