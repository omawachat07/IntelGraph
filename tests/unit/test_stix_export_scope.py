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

    assert [relationship["id"] for relationship in scoped] == ["by-id", "by-value"]
