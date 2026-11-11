"""
Unit tests for Milestone M9 Data Accuracy, Product Quality, and Security Requirements.
Covers:
- Ingestion timestamp honesty (no fabrication of utc_now).
- Timezone offset conversion to UTC.
- Unassessed source reliability (Grade F / None).
- Graph HTML entity escaping (XSS prevention).
- Graph association classes (Direct Evidence vs. Analytical Hypothesis).
- STIX directory traversal prevention.
- STIX export with undated indicators.
"""

from datetime import datetime, timezone

from intelgraph.aging.lifecycle import AgingStatus, aging_engine
from intelgraph.correlation.graph import IntelligenceGraph, normalize_association_class
from intelgraph.indicators.models import IndicatorRecord, Observation
from intelgraph.indicators.types import IOCType
from intelgraph.ingestion.parser import (
    parse_reliability,
    parse_timestamp,
)
from intelgraph.scoring.model import confidence_scorer
from intelgraph.stix.exporter import STIXExporter
from intelgraph.stix.validator import stix_validator


def test_timestamp_honesty_missing_and_invalid():
    # Empty string must return None, not current time
    dt, raw, err = parse_timestamp("")
    assert dt is None
    assert raw is None
    assert err is None

    # None must return None, not current time
    dt, raw, err = parse_timestamp(None)
    assert dt is None
    assert raw is None
    assert err is None

    # Invalid timestamp must return None with raw value preserved and error message
    dt, raw, err = parse_timestamp("not-a-valid-date")
    assert dt is None
    assert raw == "not-a-valid-date"
    assert err is not None
    assert "Malformed" in err


def test_timestamp_timezone_conversion():
    # Timezone with +05:30 offset
    dt, raw, err = parse_timestamp("2026-10-20T15:30:00+05:30")
    assert dt is not None
    assert err is None
    assert dt.tzinfo == timezone.utc
    # 15:30 +05:30 is 10:00 UTC
    assert dt.hour == 10
    assert dt.minute == 0


def test_unassessed_source_reliability():
    # Grade F / unknown should return None
    assert parse_reliability("F") is None
    assert parse_reliability("unknown") is None
    assert parse_reliability(None) is None
    assert parse_reliability("") is None

    # Known grades
    assert parse_reliability("A") == 0.95
    assert parse_reliability("B") == 0.80
    assert parse_reliability("0.75") == 0.75


def test_confidence_scorer_with_undated_and_unrated_indicator():
    # Indicator with no observation timestamp and unrated source
    obs = Observation(
        source_name="Unknown-Sensor",
        source_reliability=None,  # Grade F
        observed_time=None,  # Undated
        evidence_description="Observed anomaly without timestamp",
    )
    ind = IndicatorRecord(
        raw_value="c2.example.com",
        normalized_value="c2.example.com",
        type=IOCType.DOMAIN,
        observations=[obs],
        first_seen=None,
        last_seen=None,
    )

    score_res = confidence_scorer.calculate_score(ind)
    assert score_res.score > 0
    # Source reliability factor should state unassessed Grade F
    assert "Grade F" in score_res.factors["source_reliability"].rationale
    # Recency factor should state unavailable
    assert "unavailable" in score_res.factors["observation_recency"].rationale.lower()

    # Aging engine should also handle gracefully
    aging_res = aging_engine.evaluate_indicator(ind)
    assert aging_res.status == AgingStatus.STALE
    assert aging_res.days_since_last_seen == -1
    assert "Undated" in aging_res.status_label


def test_graph_xss_prevention():
    graph = IntelligenceGraph()

    # Create indicator with potentially malicious script payload in value and description
    malicious_val = "<script>alert('xss')</script>.example.com"
    obs = Observation(
        source_name="Sensor<img src=x onerror=alert(1)>",
        source_reliability=0.8,
        observed_time=datetime(2026, 10, 20, 12, 0, tzinfo=timezone.utc),
        evidence_description="<script>document.cookie</script>",
    )
    ind = IndicatorRecord(
        id="test-xss-node-1",
        raw_value=malicious_val,
        normalized_value=malicious_val,
        type=IOCType.DOMAIN,
        observations=[obs],
        first_seen=datetime(2026, 10, 20, 12, 0, tzinfo=timezone.utc),
        last_seen=datetime(2026, 10, 20, 12, 0, tzinfo=timezone.utc),
    )

    graph.add_indicator_node(ind)
    node_data = graph.get_node_details(ind.id)
    assert node_data is not None
    # Verify title attribute was HTML escaped
    title_html = node_data["title"]
    assert "<script>" not in title_html
    assert "&lt;script&gt;" in title_html
    assert "<img src=x" not in title_html


def test_graph_association_classes():
    assert normalize_association_class("direct-evidence") == "DIRECT_EVIDENCE"
    assert normalize_association_class("analytical-association") == "ANALYTICAL_HYPOTHESIS"
    assert normalize_association_class("corroborates") == "CORROBORATED"
    assert normalize_association_class(None) == "LEGACY_UNVERIFIED"

    graph = IntelligenceGraph()
    ind1 = IndicatorRecord(
        id="test-node-1", raw_value="test1.example.com", normalized_value="test1.example.com", type=IOCType.DOMAIN
    )
    ind2 = IndicatorRecord(id="test-node-2", raw_value="192.0.2.1", normalized_value="192.0.2.1", type=IOCType.IPV4)
    graph.add_indicator_node(ind1)
    graph.add_indicator_node(ind2)

    graph.add_evidence_edge(
        source_id=ind1.id,
        target_id=ind2.id,
        relationship_type="resolves-to",
        evidence_description="DNS resolution",
        association_class="DIRECT_EVIDENCE",
    )

    neighbors = graph.get_neighbors(ind1.id)
    assert len(neighbors) == 1
    assert neighbors[0]["association_class"] == "DIRECT_EVIDENCE"


def test_stix_directory_traversal_prevention(tmp_path):
    exporter = STIXExporter(exports_dir=tmp_path)
    ind = IndicatorRecord(raw_value="safe.example.com", normalized_value="safe.example.com", type=IOCType.DOMAIN)

    # Attempt directory traversal filename
    # Should either sanitize the basename or raise ValueError if escapes
    bundle, json_str, out_path = exporter.export_indicators([ind], bundle_name="../../traversal_attack")
    assert out_path.parent == tmp_path.resolve()
    assert ".." not in out_path.name


def test_stix_export_with_undated_indicator(tmp_path):
    exporter = STIXExporter(exports_dir=tmp_path)
    ind = IndicatorRecord(
        raw_value="undated.example.com",
        normalized_value="undated.example.com",
        type=IOCType.DOMAIN,
        first_seen=None,
        last_seen=None,
    )

    bundle, json_str, out_path = exporter.export_indicators([ind])
    assert out_path.exists()

    report = stix_validator.validate_bundle(json_str)
    assert report.is_valid is True
    assert report.total_objects >= 1
