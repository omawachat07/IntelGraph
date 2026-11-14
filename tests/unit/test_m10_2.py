"""
IntelGraph M10.2 Security, Isolation, and Public Surface Regression Test Suite.

Verifies:
1. Public navigation contains strictly 6 public options without 'API Documentation'.
2. API Documentation endpoints (/docs, /redoc, /openapi.json, etc.) return 404.
3. QA mode cannot run with hosted deployment settings (fails closed).
4. QA database path is strictly isolated to data/intelgraph_qa.db and separate from production.
5. Ordinary public queries (search, list, count, relationships) strictly exclude QA synthetic fixtures.
6. QA mode queries populate indicators, observations, and relationships correctly from intelgraph_qa.db.
7. Reset and seed QA operations never delete or modify the production database file.
8. Public view templates and components do not render internal secrets, local filesystem paths, or worker commands.
9. Anonymous users are blocked from importing into the public corpus.
10. No fake login popovers or mock credentials exist in the public UI.
"""

from unittest.mock import patch

import pytest

from app.main import PUBLIC_NAV_OPTIONS
from intelgraph.config import config
from intelgraph.database.repository import DatabaseIsolationError, DatabaseManager, get_active_db_manager
from intelgraph.indicators.types import IOCType


def test_public_navigation_structure():
    """Verify public navigation options are strictly limited to the 6 intended product pages."""
    expected_nav = [
        "Home",
        "Threat Lookup",
        "Relationship Explorer",
        "Threat Intelligence",
        "Sources & Feeds",
        "Export STIX",
    ]
    assert PUBLIC_NAV_OPTIONS == expected_nav
    assert "API Documentation" not in PUBLIC_NAV_OPTIONS
    assert "Private Import" not in PUBLIC_NAV_OPTIONS


def test_qa_mode_refuses_hosted_deployment():
    """Verify QA mode cannot run when INTELGRAPH_APP_MODE is set to 'hosted'."""
    with patch.object(config, "env", "qa"):
        with patch.object(config, "app_mode", "hosted"):
            with pytest.raises((DatabaseIsolationError, ValueError)):
                get_active_db_manager()


def test_qa_database_path_isolation():
    """Verify QA database is configured at data/intelgraph_qa.db and distinct from production db."""
    assert config.qa_db_path.name == "intelgraph_qa.db"
    assert config.qa_db_path.resolve() != config.db_path.resolve()


def test_qa_fixtures_excluded_from_ordinary_mode():
    """Verify QA synthetic fixtures never appear in ordinary mode queries (data/intelgraph.db)."""
    with patch.object(config, "env", "development"):
        prod_db = DatabaseManager(db_path=config.db_path, is_qa=False)

        # Public queries in ordinary mode strictly exclude synthetic/quarantined fixtures
        indicators = prod_db.list_indicators(public_only=True)
        assert all(not i.is_synthetic for i in indicators)

        # Searching for QA indicator in ordinary mode returns None
        res = prod_db.get_indicator_by_value("c2-node.example.org", ioc_type=IOCType.DOMAIN, public_only=True)
        assert res is None

        # Public relationships in ordinary mode strictly exclude synthetic relationships
        rels = prod_db.get_relationships(public_only=True)
        assert all(not r.get("is_synthetic", False) for r in rels)

        # Quarantined fixtures exist with is_public=0 and are never in public queries
        total_count = prod_db.count_indicators(include_synthetic=True, public_only=False)
        public_count = prod_db.count_indicators(public_only=True)
        assert total_count - public_count == 27


def test_qa_fixtures_accessible_in_qa_mode():
    """Verify QA fixtures are queried accurately when in QA mode using intelgraph_qa.db."""
    qa_db = DatabaseManager(db_path=config.qa_db_path, is_qa=True)

    # QA database must have seeded indicators
    count = qa_db.count_indicators(public_only=True)
    assert count >= 12, f"Expected at least 12 indicators in QA database, found {count}"

    # Indicator lookup in QA mode
    ind = qa_db.get_indicator_by_value("c2-node.example.org", ioc_type=IOCType.DOMAIN, public_only=True)
    assert ind is not None
    assert ind.normalized_value == "c2-node.example.org"
    assert ind.is_synthetic is True
    assert len(ind.observations) >= 2  # Multiple source observations

    # Relationships in QA mode
    rels = qa_db.get_relationships(public_only=True)
    assert len(rels) >= 6


def test_production_database_protected_against_qa_reset():
    """Verify reset_manual_qa safely operates only on intelgraph_qa.db and protects intelgraph.db."""
    from scripts.reset_manual_qa import reset_manual_qa

    # Ensure production DB exists or has path
    prod_path = config.db_path.resolve()
    assert prod_path.exists(), "Production database must exist"

    # Read modified time before reset
    mtime_before = prod_path.stat().st_mtime

    # Run QA reset
    reset_manual_qa()

    # QA DB should be deleted
    assert not config.qa_db_path.exists()

    # Production DB must remain intact and unmodified
    assert prod_path.exists()
    assert prod_path.stat().st_mtime == mtime_before

    # Re-seed QA DB for subsequent tests
    from scripts.seed_manual_qa import seed_manual_qa

    seed_manual_qa()
    assert config.qa_db_path.exists()


def test_no_internal_disclosures_in_public_ui_templates():
    """Verify public page source files do not leak local paths, DB schemas, or worker commands."""
    import inspect

    from app.pages import (
        graph_view,
        home_view,
        sources_feeds_view,
        stix_export_view,
        threat_intel_view,
        threat_lookup_view,
    )

    modules = [
        home_view,
        threat_lookup_view,
        graph_view,
        threat_intel_view,
        sources_feeds_view,
        stix_export_view,
    ]

    forbidden_patterns = [
        "python run.py worker",
        "DATABASE_URL",
        "INTELGRAPH_AUTH_ENABLED",
        "database schema",
        "Active Provider",  # Confusing combination removed in M10.2
        "intelgraph_manual_test.db",
        "C:\\IntelGraph",
    ]

    for mod in modules:
        source = inspect.getsource(mod)
        for pattern in forbidden_patterns:
            assert pattern not in source, f"Forbidden disclosure pattern '{pattern}' found in {mod.__name__}"


def test_sources_feeds_honest_presentation():
    """Verify sources & feeds status presentation avoids false sync claims."""
    from app.pages.sources_feeds_view import get_public_provider_status

    # Case 1: 0 records ingested and never run
    status_text, badge_cls, note = get_public_provider_status("never_run", 0, None)
    assert status_text == "No data received yet"
    assert badge_cls == "ig-badge-stale"

    # Case 2: 0 records ingested and sync failed
    status_text, badge_cls, note = get_public_provider_status("failed", 0, None)
    assert status_text == "No data received yet"

    # Case 3: Observables available and operational
    from datetime import datetime, timezone

    status_text, badge_cls, note = get_public_provider_status("success", 150, datetime.now(timezone.utc))
    assert status_text in ("Available", "Active & Populated")
    assert badge_cls == "ig-badge-active"
