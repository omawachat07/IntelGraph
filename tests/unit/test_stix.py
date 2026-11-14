"""
Unit tests for Milestone 6 - STIX 2.1 Export and Validation.
Tests standard pattern generation, bundle serialization, referential integrity, and re-parse validation.
"""

from datetime import timedelta

from intelgraph.indicators.models import IndicatorRecord, Observation, utc_now
from intelgraph.indicators.types import IOCType
from intelgraph.stix.exporter import STIXExporter, build_stix_pattern
from intelgraph.stix.validator import STIXValidator


def test_stix_pattern_generation():
    """Verify STIX 2.1 observable pattern construction for all IOC types."""
    assert build_stix_pattern(IOCType.DOMAIN, "example.com") == "[domain-name:value = 'example.com']"
    assert build_stix_pattern(IOCType.IPV4, "192.0.2.1") == "[ipv4-addr:value = '192.0.2.1']"
    assert build_stix_pattern(IOCType.IPV6, "2001:db8::1") == "[ipv6-addr:value = '2001:db8::1']"
    assert (
        build_stix_pattern(IOCType.MD5, "44d88612fea8a8f36de82e1278abb02f")
        == "[file:hashes.'MD5' = '44d88612fea8a8f36de82e1278abb02f']"
    )
    assert (
        build_stix_pattern(IOCType.SHA1, "3395856ce81f2b7382dee72602f798b642f14140")
        == "[file:hashes.'SHA-1' = '3395856ce81f2b7382dee72602f798b642f14140']"
    )
    assert (
        build_stix_pattern(IOCType.SHA256, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
        == "[file:hashes.'SHA-256' = '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f']"
    )


def test_stix_bundle_export_and_validation(temp_dir):
    """Verify complete STIX 2.1 bundle generation, file output, and re-parse validation."""
    now = utc_now()
    obs1 = Observation(
        source_name="CERT-National",
        source_ref="INC-8812",
        source_reliability=0.95,
        observed_time=now,
        evidence_description="C2 endpoint observation",
    )
    ind1 = IndicatorRecord(
        id="ind-dom-001",
        raw_value="c2.example.com",
        normalized_value="c2.example.com",
        type=IOCType.DOMAIN,
        first_seen=now,
        last_seen=now,
        confidence_score=88.0,
        tags=["c2", "synthetic"],
        observations=[obs1],
    )

    obs2 = Observation(
        source_name="Firewall-Telemetry",
        source_ref="FW-LOG-1",
        source_reliability=0.85,
        observed_time=now,
    )
    ind2 = IndicatorRecord(
        id="ind-ip-001",
        raw_value="192.0.2.45",
        normalized_value="192.0.2.45",
        type=IOCType.IPV4,
        first_seen=now,
        last_seen=now,
        confidence_score=85.0,
        tags=["infrastructure"],
        observations=[obs2],
    )

    relationships = [
        {
            "source_indicator_id": "ind-dom-001",
            "target_indicator_id": "ind-ip-001",
            "relationship_type": "resolves-to",
            "description": "DNS resolution",
        }
    ]

    exporter = STIXExporter(exports_dir=temp_dir)
    bundle, serialized, out_path = exporter.export_indicators(
        indicators=[ind1, ind2],
        relationships=relationships,
        bundle_name="test_bundle.json",
        include_identities=True,
    )

    assert out_path.exists()
    assert "bundle--" in out_path.read_text(encoding="utf-8")

    # Validate bundle
    validator = STIXValidator()
    report = validator.validate_bundle(out_path)

    assert report.is_valid is True
    assert report.stix_version == "2.1"
    assert report.total_objects >= 4  # 2 indicators + 1 relationship + at least 1 identity
    assert report.object_breakdown.get("indicator") == 2
    assert report.object_breakdown.get("relationship") == 1
    assert report.valid_patterns == 2
    assert len(report.broken_references) == 0
    assert len(report.errors) == 0


def test_validator_detects_malformed_bundle():
    """Verify STIX validator catches corrupted patterns and broken references."""
    malformed_bundle = {
        "type": "bundle",
        "id": "bundle--a1b2c3d4-e5f6-4a1b-8c2d-3e4f5a6b7c8d",
        "objects": [
            {
                "type": "indicator",
                "id": "indicator--b1c2d3e4-f5a6-4b1c-9d2e-4f5a6b7c8d9e",
                "spec_version": "2.1",
                "created": "2026-10-31T00:00:00.000Z",
                "modified": "2026-10-31T00:00:00.000Z",
                "pattern": "bad pattern without brackets",
                "pattern_type": "stix",
                "pattern_version": "2.1",
                "valid_from": "2026-10-31T00:00:00Z",
            },
            {
                "type": "relationship",
                "id": "relationship--c1d2e3f4-a5b6-4c1d-8e2f-5a6b7c8d9e0f",
                "spec_version": "2.1",
                "created": "2026-10-31T00:00:00.000Z",
                "modified": "2026-10-31T00:00:00.000Z",
                "relationship_type": "indicates",
                "source_ref": "indicator--b1c2d3e4-f5a6-4b1c-9d2e-4f5a6b7c8d9e",
                "target_ref": "malware--d1e2f3a4-b5c6-4d1e-9f2a-6b7c8d9e0f1a",  # Missing target reference
            },
        ],
    }

    validator = STIXValidator()
    report = validator.validate_bundle(malformed_bundle)

    assert report.is_valid is False
    assert len(report.errors) >= 1 or report.invalid_patterns >= 1 or len(report.broken_references) >= 1


def test_stix_external_reference_deduplication_and_custom_props(temp_dir):
    """
    Verify STIX exporter:
    1. Deduplicates identical external references on the same indicator.
    2. Dynamic assessment is calculated and preserved in x_intelgraph_evidence_score.
    3. Retains referential integrity for relationships.
    """
    now = utc_now()
    # Two observations with the exact same source_name and source_ref
    obs1 = Observation(
        source_name="OSINT-Lab",
        source_ref="https://osint.example.org/report/1",
        source_reliability=0.9,
        observed_time=now,
        evidence_description="Initial observation",
    )
    obs2 = Observation(
        source_name="OSINT-Lab",
        source_ref="https://osint.example.org/report/1",
        source_reliability=0.9,
        observed_time=now,
        evidence_description="Duplicate telemetry sighting",
    )
    ind = IndicatorRecord(
        id="ind-dup-ref-1",
        raw_value="phish.example.com",
        normalized_value="phish.example.com",
        type=IOCType.DOMAIN,
        first_seen=now,
        last_seen=now,
        confidence_score=50.0,
        observation_count=2,
        observations=[obs1, obs2],
    )

    exporter = STIXExporter(exports_dir=temp_dir)
    bundle, serialized, out_path = exporter.export_indicators(
        indicators=[ind],
        relationships=[],
        bundle_name="dedup_test.json",
    )

    stix_ind = [obj for obj in bundle.objects if obj.type == "indicator"][0]
    # Verify external references deduplicated to exactly 1
    assert hasattr(stix_ind, "external_references")
    assert len(stix_ind.external_references) == 1
    assert stix_ind.external_references[0].source_name == "OSINT-Lab"
    assert stix_ind.external_references[0].url == "https://osint.example.org/report/1"

    # Verify custom properties and dynamically calculated evidence score
    assert hasattr(stix_ind, "x_intelgraph_evidence_score")
    assert stix_ind.x_intelgraph_evidence_score > 0
    assert stix_ind.x_intelgraph_observation_count == 2
    # Standard STIX confidence omitted by default when unasserted
    assert not hasattr(stix_ind, "confidence") or stix_ind.confidence is None

    # Validate output bundle
    validator = STIXValidator()
    report = validator.validate_bundle(out_path)
    assert report.is_valid is True


def test_stix_confidence_semantics_and_dynamic_score_override(temp_dir):
    """
    Verify:
    1. Where stored default confidence_score is 50.0, the exporter calculates the dynamic assessment (~83).
    2. Preserves the dynamic calculated assessment as x_intelgraph_evidence_score.
    3. Omits standard STIX confidence unless explicitly asserted by the creator/analyst.
    4. Populates standard STIX confidence when asserted_confidence is explicitly provided.
    5. Description never describes evidence confidence as probability of maliciousness.
    """
    now = utc_now()
    t_12d = now - timedelta(days=12)

    obs1 = Observation(
        source_name="SAMPLE-Firewall",
        source_ref="FW-001",
        source_reliability=0.80,
        observed_time=t_12d,
        evidence_description="Observed outbound beacon",
    )
    obs2 = Observation(
        source_name="SAMPLE-DNS-Sensor",
        source_ref="DNS-002",
        source_reliability=0.75,
        observed_time=t_12d,
        evidence_description="Observed domain lookup",
    )

    # Indicator with default stored score 50.0 and NO asserted confidence
    ind_unasserted = IndicatorRecord(
        id="ind-dynamic-83",
        raw_value="beacon.example.com",
        normalized_value="beacon.example.com",
        type=IOCType.DOMAIN,
        first_seen=t_12d,
        last_seen=t_12d,
        confidence_score=50.0,  # Default stored value in database
        tags=["beacon", "c2"],
        observations=[obs1, obs2],
    )

    # Indicator with asserted confidence 90
    ind_asserted = IndicatorRecord(
        id="ind-asserted-90",
        raw_value="verified.example.com",
        normalized_value="verified.example.com",
        type=IOCType.DOMAIN,
        first_seen=t_12d,
        last_seen=t_12d,
        confidence_score=50.0,
        asserted_confidence=90,  # Explicit analyst assertion
        tags=["verified"],
        observations=[obs1, obs2],
    )

    exporter = STIXExporter(exports_dir=temp_dir)
    bundle, serialized, out_path = exporter.export_indicators(
        indicators=[ind_unasserted, ind_asserted],
        relationships=[],
        bundle_name="confidence_semantics_test.json",
    )

    stix_unasserted = [obj for obj in bundle.objects if obj.name.endswith("beacon.example.com")][0]
    stix_asserted = [obj for obj in bundle.objects if obj.name.endswith("verified.example.com")][0]

    # 1. Stored default is 50, but calculated assessment is 83.1
    assert round(stix_unasserted.x_intelgraph_evidence_score) == 83
    assert stix_unasserted.x_intelgraph_evidence_score != 50.0
    assert (
        "83.1" in str(stix_unasserted.x_intelgraph_evidence_score)
        or round(stix_unasserted.x_intelgraph_evidence_score) == 83
    )

    # 2. Standard STIX confidence omitted on unasserted indicator
    assert not hasattr(stix_unasserted, "confidence") or stix_unasserted.confidence is None

    # 3. Standard STIX confidence populated on explicitly asserted indicator
    assert hasattr(stix_asserted, "confidence")
    assert stix_asserted.confidence == 90
    assert round(stix_asserted.x_intelgraph_evidence_score) == 83

    # 4. Description does NOT describe evidence confidence as probability of maliciousness
    assert "probability of maliciousness" not in stix_unasserted.description.lower().replace(
        "does not represent probability of maliciousness", ""
    )
    assert "does not represent probability of maliciousness" in stix_unasserted.description

    # 5. Schema validation passes
    validator = STIXValidator()
    report = validator.validate_bundle(out_path)
    assert report.is_valid is True
    assert report.object_breakdown.get("indicator") == 2


def test_export_relationships_are_scoped_to_selected_indicators(temp_dir):
    """Only relationships whose two endpoints are selected are serialized."""
    from intelgraph.stix.exporter import filter_relationships_for_indicator_scope

    now = utc_now()
    indicators = [
        IndicatorRecord(
            id="scope-a",
            raw_value="a.example",
            normalized_value="a.example",
            type=IOCType.DOMAIN,
            first_seen=now,
            last_seen=now,
            observations=[],
        ),
        IndicatorRecord(
            id="scope-b",
            raw_value="b.example",
            normalized_value="b.example",
            type=IOCType.DOMAIN,
            first_seen=now,
            last_seen=now,
            observations=[],
        ),
    ]
    relationships = [
        {"source_indicator_id": "scope-a", "target_indicator_id": "scope-b", "relationship_type": "resolves-to"},
        {"source_indicator_id": "scope-a", "target_indicator_id": "not-selected", "relationship_type": "related-to"},
        {"source_indicator_id": "not-selected", "target_indicator_id": "scope-b", "relationship_type": "related-to"},
    ]

    displayed_scope = filter_relationships_for_indicator_scope(indicators, relationships)
    bundle, _, _ = STIXExporter(exports_dir=temp_dir).export_indicators(
        indicators=indicators,
        relationships=relationships,
        include_identities=False,
    )
    serialized_scope = [obj for obj in bundle.objects if obj.type == "relationship"]

    assert len(displayed_scope) == 1
    assert len(serialized_scope) == len(displayed_scope)
