"""
Unit tests for M10 Public/Private Data Segregation, Fail-Closed Security,
User Authentication Boundaries, and Feed Sync Checkpoints.
"""

import tempfile
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest

from intelgraph.config import config
from intelgraph.database.repository import (
    DatabaseIsolationError,
    DatabaseManager,
    get_active_db_manager,
)
from intelgraph.indicators.models import (
    IndicatorRecord,
    Observation,
)
from intelgraph.indicators.types import IOCType


@pytest.fixture
def isolated_db():
    """Create a temporary isolated DatabaseManager for testing."""
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_m10_isolated.db"
        mgr = DatabaseManager(db_path=db_path)
        yield mgr


def test_hosted_mode_fail_closed_without_postgres():
    """
    Verify that in hosted mode, if PostgreSQL DATABASE_URL is not configured,
    get_active_db_manager() raises DatabaseIsolationError and strictly fails closed.
    """
    with patch.object(config, "app_mode", "hosted"):
        with patch.object(config, "database_url", None):
            with pytest.raises(DatabaseIsolationError) as exc_info:
                get_active_db_manager()
            assert "Hosted mode requires a configured shared PostgreSQL database" in str(exc_info.value)


def test_hosted_mode_fail_closed_on_unreachable_postgres():
    """
    Verify that in hosted mode with unreachable PostgreSQL DATABASE_URL,
    get_active_db_manager() fails closed and NEVER falls back to local SQLite.
    """
    with patch.object(config, "app_mode", "hosted"):
        with patch.object(
            config,
            "database_url",
            "postgresql+psycopg://baduser:badpass@127.0.0.1:54329/unreachable_intelgraph_db",
        ):
            with pytest.raises(DatabaseIsolationError) as exc_info:
                get_active_db_manager()
            assert "Shared hosted database unreachable" in str(exc_info.value)


def test_public_vs_private_indicator_isolation(isolated_db: DatabaseManager):
    """
    Verify:
    1. Public visitors only receive public indicators.
    2. Private indicators created by User A are invisible to anonymous visitors and User B.
    3. User A can view their own private indicators.
    """
    user_a_id = str(uuid.uuid4())
    user_b_id = str(uuid.uuid4())

    # 1. Ingest Public Indicator
    pub_obs = Observation(
        source_name="ThreatFox",
        source_ref="TF-101",
        source_reliability=0.9,
        is_public=True,
    )
    pub_ind = IndicatorRecord(
        id="pub-ind-1",
        raw_value="c2-public-feed-c2.org",
        normalized_value="c2-public-feed-c2.org",
        type=IOCType.DOMAIN,
        is_public=True,
        observations=[pub_obs],
    )
    isolated_db.save_indicator(pub_ind, is_public=True)

    # 2. Ingest Private Indicator owned by User A
    priv_obs_a = Observation(
        source_name="Analyst Notes",
        source_ref="INCIDENT-77",
        source_reliability=1.0,
        is_public=False,
        owner_id=user_a_id,
        data_classification="TLP:RED",
    )
    priv_ind_a = IndicatorRecord(
        id="priv-ind-a",
        raw_value="internal-compromised.corp.local",
        normalized_value="internal-compromised.corp.local",
        type=IOCType.DOMAIN,
        is_public=False,
        owner_id=user_a_id,
        observations=[priv_obs_a],
    )
    isolated_db.save_indicator(priv_ind_a, is_public=False, owner_id=user_a_id)

    # Test Query 1: Public Anonymous Visitor (public_only=True)
    anon_results = isolated_db.list_indicators(public_only=True)
    anon_values = [i.normalized_value for i in anon_results]
    assert "c2-public-feed-c2.org" in anon_values
    assert "internal-compromised.corp.local" not in anon_values

    # Test Query 2: Direct lookup by anonymous visitor
    pub_lookup = isolated_db.get_indicator_by_value("internal-compromised.corp.local", public_only=True)
    assert pub_lookup is None, "Private indicator leaked to public search query!"

    # Test Query 3: User B Query (cannot see User A's private indicator)
    user_b_results = isolated_db.list_indicators(owner_id=user_b_id, public_only=False)
    user_b_values = [i.normalized_value for i in user_b_results]
    assert "internal-compromised.corp.local" not in user_b_values

    # Test Query 4: User A Query (sees their own private indicator)
    user_a_results = isolated_db.list_indicators(owner_id=user_a_id, public_only=False)
    user_a_values = [i.normalized_value for i in user_a_results]
    assert "internal-compromised.corp.local" in user_a_values


def test_user_watchlist_persistence(isolated_db: DatabaseManager):
    """Verify user creation, indicator saving to watchlist, and removal."""
    user = isolated_db.save_user("analyst_jane", "jane@example.com", "argon2_hash_mock_123")
    assert user.username == "analyst_jane"

    # Create indicator to save
    ind = IndicatorRecord(
        id="ind-watch-1",
        raw_value="198.51.100.99",
        normalized_value="198.51.100.99",
        type=IOCType.IPV4,
        is_public=True,
    )
    isolated_db.save_indicator(ind)

    # Save to watchlist
    saved_id = isolated_db.save_indicator_to_watchlist(user.id, "ind-watch-1", notes="Tracking active beaconing")
    assert saved_id is not None

    watchlist = isolated_db.get_saved_indicators(user.id)
    assert len(watchlist) == 1
    assert watchlist[0]["indicator_id"] == "ind-watch-1"
    assert watchlist[0]["notes"] == "Tracking active beaconing"

    # Remove from watchlist
    removed = isolated_db.remove_saved_indicator(user.id, "ind-watch-1")
    assert removed is True
    assert len(isolated_db.get_saved_indicators(user.id)) == 0


def test_feed_sync_status_checkpointing(isolated_db: DatabaseManager):
    """Verify feed synchronization checkpointing and audit persistence."""
    isolated_db.update_feed_sync_status(
        provider_id="threatfox",
        provider_name="abuse.ch ThreatFox",
        status="success",
        indicators_added=42,
    )

    status = isolated_db.get_feed_sync_status("threatfox")
    assert status is not None
    assert status["provider_name"] == "abuse.ch ThreatFox"
    assert status["last_sync_status"] == "success"
    assert status["total_indicators_ingested"] == 42
    assert status["last_batch_count"] == 42
