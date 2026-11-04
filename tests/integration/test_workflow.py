"""
End-to-End Workflow Integration Tests for IntelGraph.
Validates the complete threat intelligence lifecycle:
Ingestion -> Normalization -> Persistence -> Provenance -> Scoring -> Graph Correlation -> STIX 2.1 Export & Re-Validation.
"""

from pathlib import Path
from datetime import datetime, timezone
from intelgraph.config import IntelGraphConfig
from intelgraph.indicators.types import IOCType
from intelgraph.ingestion.parser import IngestionEngine
from intelgraph.database.repository import DatabaseManager
from intelgraph.scoring.model import ConfidenceScorer
from intelgraph.aging.lifecycle import IndicatorAgingEngine
from intelgraph.correlation.graph import IntelligenceGraph
from intelgraph.correlation.seeder import seed_synthetic_relationships
from intelgraph.stix.exporter import STIXExporter
from intelgraph.stix.validator import STIXValidator


def test_complete_intelligence_investigation_lifecycle(temp_dir):
    """Execute complete end-to-end threat intelligence lifecycle."""
    test_db_file = temp_dir / "lifecycle_test.db"
    exports_dir = temp_dir / "exports"
    exports_dir.mkdir(parents=True, exist_ok=True)

    db = DatabaseManager(test_db_file)
    engine = IngestionEngine(default_source="Sandbox-Feed")
    sample_file = Path("data/samples/threat_intel_sample.json")
    assert sample_file.exists(), "Sample dataset missing"

    # Step 1: Ingestion and Normalization
    indicators, summary = engine.ingest_json(sample_file)
    assert summary.accepted_records == 11
    assert summary.rejected_records == 3
    assert summary.duplicate_records == 1

    # Step 2: Relational Persistence and Provenance
    saved_count = db.save_indicators_batch(indicators)
    assert saved_count == 11
    assert db.count_indicators() == 11

    # Step 3: Confidence Scoring & Aging
    scorer = ConfidenceScorer()
    aging = IndicatorAgingEngine()
    now = datetime(2026, 10, 31, 12, 0, tzinfo=timezone.utc)

    for ind in db.list_indicators():
        score_eval = scorer.calculate_score(ind, as_of=now)
        aging_eval = aging.evaluate_indicator(ind, as_of=now)
        assert 0.0 <= score_eval.score <= 100.0
        assert aging_eval.status in ("active", "aging", "stale")

    # Step 4: Evidence-Backed Graph Correlation
    seeded_rels = seed_synthetic_relationships(db)
    assert seeded_rels >= 3

    graph = IntelligenceGraph()
    graph.build_from_database(db)
    assert graph.graph.number_of_nodes() == 11
    assert graph.graph.number_of_edges() >= 3

    # Step 5: Graph Exploration and Pathfinding
    c2_ind = db.get_indicator_by_value("c2-listener.example.org")
    ip_ind = db.get_indicator_by_value("192.0.2.45")
    assert c2_ind is not None
    assert ip_ind is not None

    path = graph.find_relationship_path(c2_ind.id, ip_ind.id)
    assert path is not None
    assert len(path) == 2

    # Step 6: Standards-Compliant STIX 2.1 Export
    exporter = STIXExporter(exports_dir=exports_dir)
    bundle, serialized, out_file = exporter.export_indicators(
        indicators=db.list_indicators(),
        relationships=db.get_relationships(),
        bundle_name="e2e_lifecycle_bundle.json",
        include_identities=True,
    )
    assert out_file.exists()

    # Step 7: STIX 2.1 Re-Validation
    validator = STIXValidator()
    report = validator.validate_bundle(out_file)
    assert report.is_valid is True
    assert report.stix_version == "2.1"
    assert report.total_objects >= 11
    assert len(report.errors) == 0
    assert len(report.broken_references) == 0
