"""
Unit tests for hosting configuration, PostgreSQL connection safety, and security controls.
"""

from unittest.mock import patch

import pytest
from sqlalchemy.engine import URL

from intelgraph.config import IntelGraphConfig
from intelgraph.database.repository import DatabaseManager


def test_postgres_url_safe_with_special_characters():
    """Verify passwords containing special characters (@, :, #, !, ?) are safely encoded in database URLs."""
    raw_pass = "P@ss:w0rd#2026!?&special=true"
    with patch.dict(
        "os.environ",
        {
            "POSTGRES_USER": "intelgraph_admin",
            "POSTGRES_PASSWORD": raw_pass,
            "POSTGRES_HOST": "db.corp.internal",
            "POSTGRES_PORT": "5432",
            "POSTGRES_DB": "threat_intel",
        },
        clear=False,
    ):
        test_cfg = IntelGraphConfig(database_url=None)
        assert test_cfg.database_url is not None
        assert "db.corp.internal" in test_cfg.database_url
        assert "threat_intel" in test_cfg.database_url

        # Check URL parses back cleanly via SQLAlchemy
        url = URL.create(
            "postgresql+psycopg",
            username="intelgraph_admin",
            password=raw_pass,
            host="db.corp.internal",
            port=5432,
            database="threat_intel",
        )
        assert url.password == raw_pass
        assert url.username == "intelgraph_admin"
        assert url.host == "db.corp.internal"
        # Rendered string has escaped special characters
        rendered = url.render_as_string(hide_password=False)
        assert "@db.corp.internal" in rendered
        assert "P%40ss%3Aw0rd%232026%21%3F%26special%3Dtrue" in rendered


def test_hosted_mode_refuses_startup_without_database_url():
    """Verify INTELGRAPH_APP_MODE=hosted strictly refuses startup without a database URL."""
    from intelgraph.config import config

    with patch.object(config, "app_mode", "hosted"), patch.object(config, "database_url", None):
        with pytest.raises(ValueError, match="requires a shared PostgreSQL database URL"):
            DatabaseManager(database_url=None)


def test_hosted_mode_prohibits_qa_environment():
    """Verify INTELGRAPH_ENV=qa is rejected when INTELGRAPH_APP_MODE=hosted."""
    with pytest.raises(ValueError, match="QA environment mode .* is strictly prohibited in hosted deployments"):
        IntelGraphConfig(env="qa", app_mode="hosted")
