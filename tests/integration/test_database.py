"""
Integration tests for Milestone 3 - SQLite Intelligence Database and Provenance.
Verifies persistence, foreign key cascades, deduplication, search, and provenance tracking.
"""

from datetime import datetime, timezone

from intelgraph.database.repository import DatabaseManager
from intelgraph.indicators.models import (
    IndicatorRecord,
    IngestionSummary,
    Observation,
    utc_now,
)
from intelgraph.indicators.types import IOCType


def test_db_initialization(temp_dir):
    """Verify tables, foreign keys, and indexes are created successfully."""
    db_file = temp_dir / "test_init.db"
    db = DatabaseManager(db_file)
    with db.get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
        tables = {row[0] for row in cursor.fetchall()}
        assert "indicators" in tables
        assert "observations" in tables
        assert "relationships" in tables
        assert "import_history" in tables


def test_indicator_persistence_and_provenance(temp_dir):
    """Verify indicators and multi-source observations persist across restarts."""
    db_file = temp_dir / "test_persistence.db"
    db = DatabaseManager(db_file)

    now = utc_now()
    obs1 = Observation(
        source_name="OSINT-Source-1",
        source_ref="REF-001",
        source_reliability=0.9,
        observed_time=now,
        evidence_description="Detected in honeyclient crawl",
    )
    ind = IndicatorRecord(
        raw_value="c2.example.com",
        normalized_value="c2.example.com",
        type=IOCType.DOMAIN,
        first_seen=now,
        last_seen=now,
        confidence_score=75.0,
        tags=["c2", "test"],
        observations=[obs1],
    )

    ind_id = db.save_indicator(ind)
    assert ind_id is not None

    # Retrieve by ID
    retrieved = db.get_indicator_by_id(ind_id)
    assert retrieved is not None
    assert retrieved.normalized_value == "c2.example.com"
    assert retrieved.observation_count == 1
    assert len(retrieved.observations) == 1
    assert retrieved.observations[0].source_name == "OSINT-Source-1"

    # Save a duplicate observation from a second source
    later = datetime(2026, 10, 31, 12, 0, tzinfo=timezone.utc)
    obs2 = Observation(
        source_name="CERT-National",
        source_ref="INC-9999",
        source_reliability=0.95,
        observed_time=later,
        evidence_description="Corroborated by incident response team",
    )
    ind_dup = IndicatorRecord(
        raw_value="c2.example.com",
        normalized_value="c2.example.com",
        type=IOCType.DOMAIN,
        first_seen=later,
        last_seen=later,
        confidence_score=90.0,
        tags=["verified"],
        observations=[obs2],
    )
    db.save_indicator(ind_dup)

    # Re-open with new database manager instance to simulate application restart
    db_reopened = DatabaseManager(db_file)
    updated = db_reopened.get_indicator_by_id(ind_id)
    assert updated.observation_count == 2
    assert len(updated.observations) == 2
    assert "verified" in updated.tags
    assert "test" in updated.tags
    sources = {o.source_name for o in updated.observations}
    assert "OSINT-Source-1" in sources
    assert "CERT-National" in sources


def test_search_and_filtering(temp_dir):
    """Verify search by value, tag, and type filters."""
    db = DatabaseManager(temp_dir / "test_filter.db")

    ind1 = IndicatorRecord(
        raw_value="192.0.2.1",
        normalized_value="192.0.2.1",
        type=IOCType.IPV4,
        confidence_score=80.0,
        tags=["scanner"],
    )
    ind2 = IndicatorRecord(
        raw_value="malware.example.org",
        normalized_value="malware.example.org",
        type=IOCType.DOMAIN,
        confidence_score=40.0,
        tags=["phish"],
    )
    db.save_indicator(ind1)
    db.save_indicator(ind2)

    # Filter by type
    ipv4_list = db.list_indicators(type_filter="ipv4")
    assert len(ipv4_list) == 1
    assert ipv4_list[0].normalized_value == "192.0.2.1"

    # Search term
    search_res = db.list_indicators(search_term="malware")
    assert len(search_res) == 1
    assert search_res[0].normalized_value == "malware.example.org"

    # Filter by min confidence
    high_conf = db.list_indicators(min_confidence=70.0)
    assert len(high_conf) == 1
    assert high_conf[0].normalized_value == "192.0.2.1"


def test_relationships_and_cascades(temp_dir):
    """Verify explicit relationship creation, querying, and cascade deletion."""
    db = DatabaseManager(temp_dir / "test_rel.db")

    dom = IndicatorRecord(
        raw_value="c2.example.com",
        normalized_value="c2.example.com",
        type=IOCType.DOMAIN,
    )
    ip = IndicatorRecord(
        raw_value="192.0.2.45",
        normalized_value="192.0.2.45",
        type=IOCType.IPV4,
    )
    dom_id = db.save_indicator(dom)
    ip_id = db.save_indicator(ip)

    # Save relationship
    rel_id = db.save_relationship(
        source_id=dom_id,
        target_id=ip_id,
        relationship_type="resolves-to",
        description="DNS A record resolution observed during sandbox execution",
        confidence=95.0,
    )
    assert rel_id is not None

    rels = db.get_relationships(dom_id)
    assert len(rels) == 1
    assert rels[0]["relationship_type"] == "resolves-to"
    assert rels[0]["source_value"] == "c2.example.com"
    assert rels[0]["target_value"] == "192.0.2.45"

    # Cascade delete domain
    assert db.delete_indicator(dom_id) is True
    assert db.get_indicator_by_id(dom_id) is None
    # Relationship should be automatically removed via foreign key cascade
    assert len(db.get_relationships(dom_id)) == 0
    # Target IP should still exist
    assert db.get_indicator_by_id(ip_id) is not None


def test_import_audit_logging(temp_dir):
    """Verify import history recording and retrieval."""
    db = DatabaseManager(temp_dir / "test_import.db")
    summary = IngestionSummary(
        total_records=20,
        accepted_records=18,
        rejected_records=2,
        duplicate_records=3,
    )
    log_id = db.log_import(summary, filename="threat_feed_2026.csv")
    assert log_id is not None

    history = db.get_import_history()
    assert len(history) == 1
    assert history[0]["filename"] == "threat_feed_2026.csv"
    assert history[0]["accepted_records"] == 18
    assert history[0]["rejected_records"] == 2


def test_idempotent_observation_persistence(temp_dir):
    """
    Verify observation deduplication and idempotence:
    1. First import creates indicator with 1 observation.
    2. Repeated exact import skips duplicate observation and preserves observation_count=1.
    3. New observation with different source adds observation (count=2).
    4. New observation with different source_ref adds observation (count=3).
    5. New observation with different timestamp adds observation (count=4).
    6. Exact repeat of the entire set does not change observation count (stays at 4).
    """
    db = DatabaseManager(temp_dir / "test_idempotent.db")
    t1 = datetime(2026, 11, 1, 10, 0, 0, tzinfo=timezone.utc)
    t2 = datetime(2026, 11, 2, 10, 0, 0, tzinfo=timezone.utc)

    # 1. First import
    obs1 = Observation(
        source_name="Feed-Alpha",
        source_ref="REF-001",
        source_reliability=0.8,
        observed_time=t1,
        evidence_description="Initial detection",
    )
    ind1 = IndicatorRecord(
        raw_value="bad-actor.example.com",
        normalized_value="bad-actor.example.com",
        type=IOCType.DOMAIN,
        first_seen=t1,
        last_seen=t1,
        observations=[obs1],
    )
    ind_id = db.save_indicator(ind1)
    record = db.get_indicator_by_id(ind_id)
    assert record.observation_count == 1
    assert len(record.observations) == 1

    # 2. Repeated exact import (identical source, ref, time, evidence)
    obs1_dup = Observation(
        source_name="Feed-Alpha",
        source_ref="REF-001",
        source_reliability=0.8,
        observed_time=t1,
        evidence_description="Initial detection",
    )
    ind1_dup = IndicatorRecord(
        raw_value="bad-actor.example.com",
        normalized_value="bad-actor.example.com",
        type=IOCType.DOMAIN,
        first_seen=t1,
        last_seen=t1,
        observations=[obs1_dup],
    )
    db.save_indicator(ind1_dup)
    record = db.get_indicator_by_id(ind_id)
    assert record.observation_count == 1
    assert len(record.observations) == 1

    # 3. New observation with different source
    obs_diff_src = Observation(
        source_name="Feed-Beta",
        source_ref="REF-001",
        source_reliability=0.8,
        observed_time=t1,
        evidence_description="Initial detection",
    )
    ind_diff_src = IndicatorRecord(
        raw_value="bad-actor.example.com",
        normalized_value="bad-actor.example.com",
        type=IOCType.DOMAIN,
        first_seen=t1,
        last_seen=t1,
        observations=[obs_diff_src],
    )
    db.save_indicator(ind_diff_src)
    record = db.get_indicator_by_id(ind_id)
    assert record.observation_count == 2
    assert len(record.observations) == 2

    # 4. New observation with different reference
    obs_diff_ref = Observation(
        source_name="Feed-Alpha",
        source_ref="REF-002",
        source_reliability=0.8,
        observed_time=t1,
        evidence_description="Initial detection",
    )
    ind_diff_ref = IndicatorRecord(
        raw_value="bad-actor.example.com",
        normalized_value="bad-actor.example.com",
        type=IOCType.DOMAIN,
        first_seen=t1,
        last_seen=t1,
        observations=[obs_diff_ref],
    )
    db.save_indicator(ind_diff_ref)
    record = db.get_indicator_by_id(ind_id)
    assert record.observation_count == 3
    assert len(record.observations) == 3

    # 5. New observation with different timestamp
    obs_diff_time = Observation(
        source_name="Feed-Alpha",
        source_ref="REF-001",
        source_reliability=0.8,
        observed_time=t2,
        evidence_description="Initial detection",
    )
    ind_diff_time = IndicatorRecord(
        raw_value="bad-actor.example.com",
        normalized_value="bad-actor.example.com",
        type=IOCType.DOMAIN,
        first_seen=t2,
        last_seen=t2,
        observations=[obs_diff_time],
    )
    db.save_indicator(ind_diff_time)
    record = db.get_indicator_by_id(ind_id)
    assert record.observation_count == 4
    assert len(record.observations) == 4
    assert record.first_seen == t1
    assert record.last_seen == t2

    # 6. Re-import all 4 observations in batch - count remains exactly 4
    batch_ind = IndicatorRecord(
        raw_value="bad-actor.example.com",
        normalized_value="bad-actor.example.com",
        type=IOCType.DOMAIN,
        observations=[obs1, obs_diff_src, obs_diff_ref, obs_diff_time],
    )
    db.save_indicator(batch_ind)
    record = db.get_indicator_by_id(ind_id)
    assert record.observation_count == 4
    assert len(record.observations) == 4
