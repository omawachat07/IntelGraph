"""Regression tests for full-corpus STIX export scope and relationship counts."""

from types import SimpleNamespace
from unittest.mock import Mock

from app.pages.stix_export_view import load_stix_export_indicators
from intelgraph.stix.exporter import filter_relationships_for_indicator_scope


def test_public_stix_export_uses_database_count_instead_of_fixed_limit():
    """Public STIX exports request enough rows to cover the complete current corpus."""
    db = Mock()
    records = [object() for _ in range(1920)]
    db.count_indicators.return_value = 1920
    db.list_indicators.return_value = records

    result = load_stix_export_indicators(db)

    assert result is records
    db.count_indicators.assert_called_once_with(public_only=True)
    db.list_indicators.assert_called_once_with(limit=1920, public_only=True)


def test_authenticated_stix_export_preserves_owner_scope_and_full_count():
    """Authenticated exports use the same owner-scoped count and list filters."""
    db = Mock()
    records = [object() for _ in range(1205)]
    db.count_indicators.return_value = 1205
    db.list_indicators.return_value = records

    result = load_stix_export_indicators(db, current_user="analyst-1")

    assert result is records
    db.count_indicators.assert_called_once_with(owner_id="analyst-1")
    db.list_indicators.assert_called_once_with(limit=1205, owner_id="analyst-1")


def test_stix_relationship_scope_counts_only_edges_with_both_exported_endpoints():
    """Relationship scope mirrors the endpoint mapping used by STIX serialization."""
    indicators = [
        SimpleNamespace(id="indicator-a", normalized_value="alpha.example"),
        SimpleNamespace(id="indicator-b", normalized_value="beta.example"),
    ]
    relationships = [
        {
            "id": "by-id",
            "source_indicator_id": "indicator-a",
            "target_indicator_id": "indicator-b",
        },
        {
            "id": "by-value",
            "source_value": "alpha.example",
            "target_value": "beta.example",
        },
        {
            "id": "mixed-endpoints",
            "source_indicator_id": "indicator-a",
            "source_value": "unknown.example",
            "target_indicator_id": "unknown-target-id",
            "target_value": "beta.example",
        },
        {
            "id": "outside-scope",
            "source_indicator_id": "indicator-a",
            "target_indicator_id": "indicator-c",
        },
        {
            "id": "missing-endpoint",
            "source_indicator_id": "indicator-a",
        },
    ]

    scoped = filter_relationships_for_indicator_scope(indicators, relationships)

    assert [relationship["id"] for relationship in scoped] == ["by-id", "by-value", "mixed-endpoints"]


def test_stix_exporter_serialized_relationships_match_scoped_count(tmp_path):
    """The number of generated STIX relationships strictly equals the filtered scope count."""
    from datetime import datetime, timezone

    from intelgraph.indicators.models import IndicatorRecord, IOCType
    from intelgraph.stix.exporter import STIXExporter

    now = datetime.now(timezone.utc)
    ind_a = IndicatorRecord(
        id="ind-uuid-1",
        type=IOCType.DOMAIN,
        raw_value="example.com",
        normalized_value="example.com",
        created_at=now,
    )
    ind_b = IndicatorRecord(
        id="ind-uuid-2",
        type=IOCType.IPV4,
        raw_value="192.0.2.1",
        normalized_value="192.0.2.1",
        created_at=now,
    )
    indicators = [ind_a, ind_b]

    relationships = [
        {
            "id": "rel-1",
            "source_indicator_id": "ind-uuid-1",
            "target_indicator_id": "ind-uuid-2",
            "relationship_type": "communicates_with",
        },
        {
            "id": "rel-2",
            "source_indicator_id": "mismatched-id",
            "source_value": "example.com",
            "target_indicator_id": "ind-uuid-2",
            "relationship_type": "resolves_to",
        },
        {
            "id": "rel-outside",
            "source_indicator_id": "ind-uuid-1",
            "target_indicator_id": "missing-uuid-999",
            "relationship_type": "communicates_with",
        },
    ]

    scoped = filter_relationships_for_indicator_scope(indicators, relationships)
    assert len(scoped) == 2

    exporter = STIXExporter(exports_dir=tmp_path)
    bundle, json_str, file_path = exporter.export_indicators(
        indicators=indicators,
        relationships=scoped,
        include_identities=False,
    )

    stix_relationships = [obj for obj in bundle.objects if obj.type == "relationship"]
    assert len(stix_relationships) == len(scoped) == 2
