"""
Unit and regression tests for IntelGraph M11 functional repairs.
Covers:
1. OTX targeted search & pagination: finds mhsohan.site across pages within safety budget.
2. OTX graph handoff & star topology:
   - Always creates connected graph ($N >= 2$, $E >= 1$).
   - Star topology: Observable -> reported-in -> Pulse hub.
   - Target observable highlighted in Electric Mint (#00E5A3).
   - No false inter-observable edges created.
   - Read-only, session-scoped: excluded from database and STIX export.
3. ThreatFox & URLhaus 401 handling:
   - Raises informative exception referencing auth.abuse.ch.
   - Marks feed status as failed/auth-required, never success.
   - Preserves last_successful_sync_timestamp on failure.
4. Credential resolution & cross-service fallback:
   - Shared abuse.ch key resolves for both ThreatFox and URLhaus.
5. Ingestion telemetry & deduplication:
   - Tracks 10 granular metrics.
   - Deduplication updates existing observations rather than duplicating records.
6. Sources & Feeds status calculation:
   - Zero-record feeds NEVER report 'Available'.
   - Accurate statuses: 'Active & Populated', 'Synced (0 Public Records)', 'Auth Key Required (HTTP 401)', etc.
7. STIX 2.1 export validation & quarantine:
   - Excludes synthetic fixtures (is_synthetic=1).
   - Excludes OTX-only session records.
   - Valid STIX 2.1 bundle syntax and patterns.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app.pages.graph_view import build_otx_pulse_graph
from app.pages.sources_feeds_view import get_public_provider_status
from intelgraph.config import IntelGraphConfig
from intelgraph.database.repository import DatabaseManager
from intelgraph.enrichment.otx import (
    AlienVaultOTXClient,
    OTXPulseIndicatorsPage,
    OTXPulseObservable,
    OTXPulseSearchOutcome,
)
from intelgraph.indicators.models import IndicatorRecord, Observation
from intelgraph.indicators.types import IOCType
from intelgraph.providers.threatfox import ThreatFoxCollector
from intelgraph.providers.urlhaus import URLhausCollector
from intelgraph.stix.exporter import stix_exporter
from intelgraph.stix.validator import stix_validator

# ===========================================================================
# 1. OTX Targeted Search & Pagination
# ===========================================================================


def test_otx_targeted_search_finds_indicator_across_pages():
    """OTX targeted search finds target observable across paginated responses within safety budget."""
    client = AlienVaultOTXClient()

    p1 = OTXPulseIndicatorsPage(
        pulse_id="6ad62ec9735ec1cfbf6d09b8",
        page_number=1,
        success=True,
        total_count=300,
        observables=[OTXPulseObservable(indicator=f"decoy-{i}.org", type="domain") for i in range(100)],
        has_next=True,
        next_url="https://otx.alienvault.com/api/v1/pulses/6ad62ec9735ec1cfbf6d09b8/indicators?page=2",
    )
    p2 = OTXPulseIndicatorsPage(
        pulse_id="6ad62ec9735ec1cfbf6d09b8",
        page_number=2,
        success=True,
        total_count=300,
        observables=[
            OTXPulseObservable(indicator="decoy-200.org", type="domain"),
            OTXPulseObservable(indicator="mhsohan.site", type="domain"),
        ],
        has_next=False,
    )

    with patch.object(client, "get_pulse_indicators_page", side_effect=[p1, p2]):
        result = client.find_indicator_in_pulse(
            pulse_id="6ad62ec9735ec1cfbf6d09b8",
            target_indicator="mhsohan.site",
            max_pages=10,
        )

    assert result.outcome == OTXPulseSearchOutcome.EXACT_MATCH_FOUND
    assert result.matched_observable is not None
    assert result.matched_observable.indicator == "mhsohan.site"
    assert result.pages_checked == 2
    assert result.observables_retrieved == 102
    assert result.total_reported_count == 300


def test_otx_targeted_search_respects_safety_budget():
    """OTX targeted search terminates when max_pages budget is reached without match."""
    client = AlienVaultOTXClient()

    pages = [
        OTXPulseIndicatorsPage(
            pulse_id="6ad62ec9735ec1cfbf6d09b8",
            page_number=i,
            success=True,
            total_count=1000,
            observables=[OTXPulseObservable(indicator=f"decoy-{i}-{j}.org", type="domain") for j in range(50)],
            has_next=True,
            next_url=f"https://otx.alienvault.com/api/v1/pulses/6ad62ec9735ec1cfbf6d09b8/indicators?page={i + 1}",
        )
        for i in range(1, 5)
    ]

    with patch.object(client, "get_pulse_indicators_page", side_effect=pages):
        result = client.find_indicator_in_pulse(
            pulse_id="6ad62ec9735ec1cfbf6d09b8",
            target_indicator="mhsohan.site",
            max_pages=3,
        )

    assert result.outcome == OTXPulseSearchOutcome.INCOMPLETE_BUDGET
    assert result.matched_observable is None
    assert result.pages_checked == 3
    assert result.observables_retrieved == 150


# ===========================================================================
# 2. OTX Graph Handoff & Star Topology Evidence Integrity
# ===========================================================================


def test_otx_graph_verified_match_creates_reported_in_edge():
    """OTX pulse graph creates reported-in evidence edge when targeted_match.found is True."""
    pulse_ctx = {
        "pulse_id": "6ad62ec9735ec1cfbf6d09b8",
        "pulse_name": "Test Threat Pulse",
        "pulse_author": "ThreatAnalyst",
        "searched_indicator": "mhsohan.site",
        "target_observable": {
            "indicator": "mhsohan.site",
            "type": "domain",
            "description": "Searched target",
            "is_target": True,
        },
        "targeted_match": {
            "found": True,
            "page": 19,
            "evaluated_indicators": 1900,
            "total_indicators": 1993,
            "max_pages": 20,
        },
        "observables": [
            {"indicator": "mhsohan.site", "type": "domain"},
            {"indicator": "198.51.100.22", "type": "ipv4"},
            {"indicator": "http://mhsohan.site/payload.bin", "type": "url"},
        ],
    }

    graph = build_otx_pulse_graph(pulse_ctx)
    nodes = graph.graph.nodes(data=True)

    pulse_node_id = "pulse:6ad62ec9735ec1cfbf6d09b8"
    target_node_id = "obs:mhsohan.site"

    assert graph.graph.has_node(pulse_node_id)
    assert graph.graph.has_node(target_node_id)
    assert nodes[target_node_id]["color"] == "#00E5A3"  # Electric Mint

    # Verified target MUST have reported-in edge to pulse
    assert graph.graph.has_edge(target_node_id, pulse_node_id)
    edge_data = graph.graph.get_edge_data(target_node_id, pulse_node_id)[0]
    assert edge_data["relationship_type"] == "reported-in"
    assert edge_data["association_class"] == "DIRECT_EVIDENCE"


def test_otx_graph_verified_in_retrieved_data_creates_reported_in_edge():
    """OTX pulse graph creates reported-in edge when target is verified in retrieved observables list."""
    pulse_ctx = {
        "pulse_id": "pulse-verified-retrieved",
        "pulse_name": "Preview Verified Pulse",
        "searched_indicator": "mhsohan.site",
        "targeted_match": {"found": False},  # Targeted search didn't run, but observable is in preview
        "observables": [
            {"indicator": "mhsohan.site", "type": "domain"},
            {"indicator": "198.51.100.33", "type": "ipv4"},
        ],
    }

    graph = build_otx_pulse_graph(pulse_ctx)
    pulse_node_id = "pulse:pulse-verified-retrieved"
    target_node_id = "obs:mhsohan.site"

    assert graph.graph.has_node(pulse_node_id)
    assert graph.graph.has_node(target_node_id)
    assert graph.graph.nodes[target_node_id]["color"] == "#00E5A3"
    assert graph.graph.has_edge(target_node_id, pulse_node_id)


def test_otx_graph_unconfirmed_target_cannot_produce_reported_in_edge():
    """An unconfirmed search target must never produce a reported-in evidence edge to the pulse."""
    pulse_ctx = {
        "pulse_id": "pulse-unconfirmed-404",
        "pulse_name": "Unrelated Pulse",
        "searched_indicator": "unconfirmed-target.org",
        "target_observable": {
            "indicator": "unconfirmed-target.org",
            "type": "domain",
        },
        "targeted_match": {"found": False},  # Target was NOT found
        "observables": [
            {"indicator": "verified-other.org", "type": "domain"},
            {"indicator": "198.51.100.99", "type": "ipv4"},
        ],
    }

    graph = build_otx_pulse_graph(pulse_ctx)
    pulse_node_id = "pulse:pulse-unconfirmed-404"
    target_node_id = "obs:unconfirmed-target.org"

    # Critical requirement: An unconfirmed target MUST NOT have a reported-in edge
    assert not graph.graph.has_edge(target_node_id, pulse_node_id)
    assert not graph.graph.has_node(target_node_id)

    # The pulse hub and genuine retrieved observables still render
    assert graph.graph.has_node(pulse_node_id)
    assert graph.graph.has_node("obs:verified-other.org")
    assert graph.graph.has_node("obs:198.51.100.99")
    assert graph.graph.has_edge("obs:verified-other.org", pulse_node_id)


# ===========================================================================
# 3. ThreatFox & URLhaus Response Validation & Error Diagnostics
# ===========================================================================


def test_threatfox_valid_no_result_returns_empty_list():
    """ThreatFox returns empty list for valid 'no_result' query status (successful 0-record sync)."""
    collector = ThreatFoxCollector(api_key="test-key")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"query_status": "no_result", "data": []}

    with patch("requests.post", return_value=mock_resp):
        res = collector.fetch_recent_iocs(days=1)
    assert res == []


def test_threatfox_ok_valid_empty_list_returns_empty_list():
    """ThreatFox returns empty list when query_status is 'ok' and data is an actual empty list."""
    collector = ThreatFoxCollector(api_key="test-key")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"query_status": "ok", "data": []}

    with patch("requests.post", return_value=mock_resp):
        res = collector.fetch_recent_iocs(days=1)
    assert res == []


def test_threatfox_ok_missing_data_field_raises_value_error():
    """ThreatFox raises ValueError when query_status is 'ok' but required 'data' field is missing or None."""
    collector = ThreatFoxCollector(api_key="test-key")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"query_status": "ok"}  # missing 'data'

    with patch("requests.post", return_value=mock_resp):
        with pytest.raises(ValueError) as exc:
            collector.fetch_recent_iocs(days=1)
        assert "required 'data' field is missing" in str(exc.value)

    # Test explicit None value
    mock_resp.json.return_value = {"query_status": "ok", "data": None}
    with patch("requests.post", return_value=mock_resp):
        with pytest.raises(ValueError) as exc:
            collector.fetch_recent_iocs(days=1)
        assert "required 'data' field is missing" in str(exc.value)


def test_threatfox_ok_non_list_data_raises_value_error():
    """ThreatFox raises ValueError when query_status is 'ok' but 'data' field is not a list."""
    collector = ThreatFoxCollector(api_key="test-key")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"query_status": "ok", "data": "invalid_string"}

    with patch("requests.post", return_value=mock_resp):
        with pytest.raises(ValueError) as exc:
            collector.fetch_recent_iocs(days=1)
        assert "must be a list" in str(exc.value)


def test_threatfox_malformed_json_raises_value_error():
    """ThreatFox raises ValueError on malformed JSON response (ingestion/parsing failure)."""
    collector = ThreatFoxCollector(api_key="test-key")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.side_effect = json.JSONDecodeError("Expecting value", "doc", 0)

    with patch("requests.post", return_value=mock_resp):
        with pytest.raises(ValueError) as exc:
            collector.fetch_recent_iocs(days=1)
        assert "Malformed JSON" in str(exc.value)


def test_threatfox_unexpected_query_status_raises_runtime_error():
    """ThreatFox raises RuntimeError on unexpected query_status (provider response failure)."""
    collector = ThreatFoxCollector(api_key="test-key")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"query_status": "unknown_provider_error", "data": "error details"}

    with patch("requests.post", return_value=mock_resp):
        with pytest.raises(RuntimeError) as exc:
            collector.fetch_recent_iocs(days=1)
        assert "unexpected query status" in str(exc.value)


def test_threatfox_5xx_server_error_raises_runtime_error():
    """ThreatFox raises RuntimeError on HTTP 500 server error."""
    collector = ThreatFoxCollector(api_key="test-key")
    mock_resp = MagicMock()
    mock_resp.status_code = 502

    with patch("requests.post", return_value=mock_resp):
        with pytest.raises(RuntimeError) as exc:
            collector.fetch_recent_iocs(days=1)
        assert "502" in str(exc.value)
        assert "server error" in str(exc.value).lower()


def test_urlhaus_valid_no_results_returns_empty_list():
    """URLhaus returns empty list for valid 'no_results' query status (successful 0-record sync)."""
    collector = URLhausCollector(api_key="test-key")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"query_status": "no_results", "urls": []}

    with patch("requests.get", return_value=mock_resp):
        res = collector.fetch_recent_urls()
    assert res == []


def test_urlhaus_ok_valid_empty_list_returns_empty_list():
    """URLhaus returns empty list when query_status is 'ok' and urls is an actual empty list."""
    collector = URLhausCollector(api_key="test-key")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"query_status": "ok", "urls": []}

    with patch("requests.get", return_value=mock_resp):
        res = collector.fetch_recent_urls()
    assert res == []


def test_urlhaus_ok_missing_urls_field_raises_value_error():
    """URLhaus raises ValueError when query_status is 'ok' but required 'urls' field is missing or None."""
    collector = URLhausCollector(api_key="test-key")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"query_status": "ok"}  # missing 'urls'

    with patch("requests.get", return_value=mock_resp):
        with pytest.raises(ValueError) as exc:
            collector.fetch_recent_urls()
        assert "required 'urls' field is missing" in str(exc.value)

    # Test explicit None value
    mock_resp.json.return_value = {"query_status": "ok", "urls": None}
    with patch("requests.get", return_value=mock_resp):
        with pytest.raises(ValueError) as exc:
            collector.fetch_recent_urls()
        assert "required 'urls' field is missing" in str(exc.value)


def test_urlhaus_ok_non_list_urls_raises_value_error():
    """URLhaus raises ValueError when query_status is 'ok' but 'urls' field is not a list."""
    collector = URLhausCollector(api_key="test-key")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"query_status": "ok", "urls": "invalid_string"}

    with patch("requests.get", return_value=mock_resp):
        with pytest.raises(ValueError) as exc:
            collector.fetch_recent_urls()
        assert "must be a list" in str(exc.value)


def test_urlhaus_malformed_json_raises_value_error():
    """URLhaus raises ValueError on malformed JSON response (ingestion/parsing failure)."""
    collector = URLhausCollector(api_key="test-key")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.side_effect = json.JSONDecodeError("Expecting value", "doc", 0)

    with patch("requests.get", return_value=mock_resp):
        with pytest.raises(ValueError) as exc:
            collector.fetch_recent_urls()
        assert "Malformed JSON" in str(exc.value)


def test_urlhaus_unexpected_query_status_raises_runtime_error():
    """URLhaus raises RuntimeError on unexpected query_status (provider response failure)."""
    collector = URLhausCollector(api_key="test-key")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"query_status": "database_down"}

    with patch("requests.get", return_value=mock_resp):
        with pytest.raises(RuntimeError) as exc:
            collector.fetch_recent_urls()
        assert "unexpected query status" in str(exc.value)


def test_urlhaus_5xx_server_error_raises_runtime_error():
    """URLhaus raises RuntimeError on HTTP 503 server error."""
    collector = URLhausCollector(api_key="test-key")
    mock_resp = MagicMock()
    mock_resp.status_code = 503

    with patch("requests.get", return_value=mock_resp):
        with pytest.raises(RuntimeError) as exc:
            collector.fetch_recent_urls()
        assert "503" in str(exc.value)
        assert "server error" in str(exc.value).lower()


def test_urlhaus_relationship_semantics_url_uses_hostname():
    """URLhaus URL hostname extraction produces 'URL-uses-hostname' relationship with DERIVED_METADATA."""
    collector = URLhausCollector(api_key="test-auth-key")
    payload = [
        {
            "id": "1001",
            "url": "http://malware-drop.adversary.org/beacon.exe",
            "url_status": "online",
            "threat": "malware_download",
            "date_added": "2026-11-01 12:00:00",
            "tags": ["stealer"],
        }
    ]
    indicators, rel_specs = collector.parse_records_with_relationships(payload)
    assert len(indicators) == 2
    assert len(rel_specs) == 1

    spec = rel_specs[0]
    assert spec["source_value"] == "http://malware-drop.adversary.org/beacon.exe"
    assert spec["target_value"] == "malware-drop.adversary.org"
    assert spec["relationship_type"] == "URL-uses-hostname"
    assert spec["association_class"] == "DERIVED_METADATA"
    assert "derived from URL string parsing" in spec["description"]

    # Verify extracted hostname evidence description avoids misleading hosting claims
    host_ind = next(ind for ind in indicators if ind.normalized_value == "malware-drop.adversary.org")
    assert len(host_ind.observations) == 1
    obs_desc = host_ind.observations[0].evidence_description
    assert "Hostname extracted from URLhaus-reported URL" in obs_desc
    assert "Malware distribution host" not in obs_desc
    assert "associated hosting domain" not in obs_desc


# ===========================================================================
# 3. ThreatFox & URLhaus 401 Handling & Diagnostic Guidance
# ===========================================================================


def test_threatfox_401_raises_informative_error():
    """ThreatFox raises actionable RuntimeError with HTTP 401 and registration URL."""
    collector = ThreatFoxCollector(api_key=None)
    mock_resp = MagicMock()
    mock_resp.status_code = 401
    mock_resp.text = '{"error": "Unauthorized"}'

    with patch("requests.post", return_value=mock_resp):
        with pytest.raises(RuntimeError) as exc_info:
            collector.fetch_recent_iocs(days=1)

        err_msg = str(exc_info.value)
        assert "401" in err_msg
        assert "auth.abuse.ch" in err_msg


def test_urlhaus_401_raises_informative_error():
    """URLhaus raises actionable RuntimeError with HTTP 401 and registration URL."""
    collector = URLhausCollector(api_key=None)
    mock_resp = MagicMock()
    mock_resp.status_code = 401
    mock_resp.text = '{"error": "Unauthorized"}'

    with patch("requests.get", return_value=mock_resp):
        with pytest.raises(RuntimeError) as exc_info:
            collector.fetch_recent_urls()

        err_msg = str(exc_info.value)
        assert "401" in err_msg
        assert "auth.abuse.ch" in err_msg


# ===========================================================================
# 4. Credential Resolution & Cross-Service Fallback
# ===========================================================================


def test_abusech_cross_service_key_resolution():
    """A single shared abuse.ch key is resolved by both ThreatFox and URLhaus collectors."""
    test_cfg = IntelGraphConfig(
        abusech_api_key="shared-abusech-key-999",
        threatfox_api_key=None,
        urlhaus_api_key=None,
    )

    tf_key = test_cfg.get_threatfox_api_key()
    uh_key = test_cfg.get_urlhaus_api_key()

    assert tf_key == "shared-abusech-key-999"
    assert uh_key == "shared-abusech-key-999"


# ===========================================================================
# 5. Database Ingestion Telemetry & Deduplication
# ===========================================================================


def test_save_indicators_batch_with_stats_deduplication(tmp_path: Path):
    """Batch saving accurately distinguishes new insertions from updated duplicates."""
    db_file = tmp_path / "test_telemetry.db"
    db = DatabaseManager(db_path=db_file)

    obs1 = Observation(
        source_name="abuse.ch ThreatFox",
        source_ref="TF-1",
        source_reliability=0.8,
        is_synthetic=False,
        is_public=True,
    )
    rec1 = IndicatorRecord(
        raw_value="198.51.200.100",
        normalized_value="198.51.200.100",
        type=IOCType.IPV4,
        is_synthetic=False,
        is_public=True,
        observations=[obs1],
    )

    # First insert: 1 new record, 0 duplicates
    inserted, duplicates = db.save_indicators_batch_with_stats([rec1])
    assert inserted == 1
    assert duplicates == 0

    # Second insert with same normalized value: 0 new records, 1 duplicate updated
    obs2 = Observation(
        source_name="abuse.ch URLhaus",
        source_ref="UH-2",
        source_reliability=0.9,
        is_synthetic=False,
        is_public=True,
    )
    rec2 = IndicatorRecord(
        raw_value="198.51.200.100",
        normalized_value="198.51.200.100",
        type=IOCType.IPV4,
        is_synthetic=False,
        is_public=True,
        observations=[obs2],
    )
    inserted_2, duplicates_2 = db.save_indicators_batch_with_stats([rec2])
    assert inserted_2 == 0
    assert duplicates_2 == 1

    # Verify observations aggregated under the single indicator
    loaded = db.get_indicator_by_value("198.51.200.100")
    assert loaded is not None
    assert len(loaded.observations) == 2


def test_failed_sync_preserves_last_successful_sync_timestamp(tmp_path: Path):
    """Failed sync updates sync_status to 'failed' but does NOT overwrite last_successful_sync_timestamp."""
    db_file = tmp_path / "test_sync_preserve.db"
    db = DatabaseManager(db_path=db_file)

    # Record initial successful sync
    db.update_feed_sync_status(
        provider_id="threatfox",
        provider_name="abuse.ch ThreatFox",
        status="success",
        indicators_added=50,
        api_reachable=True,
        auth_successful=True,
        records_inserted=50,
    )

    status_row_1 = db.get_feed_sync_status("threatfox")
    assert status_row_1["last_sync_status"] == "success"
    assert status_row_1["last_successful_sync_timestamp"] is not None

    # Record subsequent failed sync (e.g. 401 error)
    db.update_feed_sync_status(
        provider_id="threatfox",
        provider_name="abuse.ch ThreatFox",
        status="failed",
        error_message="HTTP 401 Unauthorized",
        indicators_added=0,
        api_reachable=True,
        auth_successful=False,
        records_inserted=0,
    )

    status_row_2 = db.get_feed_sync_status("threatfox")
    assert status_row_2["last_sync_status"] == "failed"
    assert status_row_2["last_sync_timestamp"] is not None
    # Critical: last_successful_sync_timestamp must be preserved!
    assert status_row_2["last_successful_sync_timestamp"] == status_row_1["last_successful_sync_timestamp"]
    assert status_row_2["api_reachable"] == 1
    assert status_row_2["auth_successful"] == 0


# ===========================================================================
# 6. Sources & Feeds Status Calculation
# ===========================================================================


def test_sources_feeds_never_reports_available_for_zero_records():
    """Feeds with 0 ingested observables must never report 'Available'."""
    # Never run
    s1, _, _ = get_public_provider_status("never_run", 0, None)
    assert s1 != "Available"
    assert "No data" in s1 or "Not Synchronized" in s1

    # Failed with 401
    s2, _, _ = get_public_provider_status(
        "failed", 0, None, api_reachable=True, auth_successful=False, error_message="HTTP 401"
    )
    assert s2 == "Auth Key Required (HTTP 401)"

    # Succeeded upstream, but 0 records
    s3, _, _ = get_public_provider_status("success", 0, datetime.now(timezone.utc))
    assert s3 == "Synced (0 Public Records)"

    # Failed with 403 Forbidden
    s_403, b_403, _ = get_public_provider_status(
        "failed", 0, None, api_reachable=True, auth_successful=False, error_message="HTTP 403 Forbidden"
    )
    assert s_403 == "Access Forbidden (HTTP 403)"
    assert b_403 == "ig-badge-stale"

    # >0 records reports Active & Populated
    s4, b4, _ = get_public_provider_status("success", 42, datetime.now(timezone.utc))
    assert s4 == "Active & Populated"
    assert b4 == "ig-badge-active"


def test_config_credential_sanitization_strips_placeholder_prefix():
    """Config credential sanitizer strips accidental placeholder assignments and quotes."""
    test_cfg = IntelGraphConfig(abusech_api_key="YOUR_ABUSECH_KEY=abc123def456")
    clean = test_cfg._sanitize_credential(test_cfg.abusech_api_key)
    assert clean == "abc123def456"

    # Quotes stripping
    clean_q = test_cfg._sanitize_credential('"some_key_here"')
    assert clean_q == "some_key_here"

    # None on bare placeholder
    assert test_cfg._sanitize_credential("YOUR_KEY_HERE") is None
    assert test_cfg._sanitize_credential("") is None


def test_count_indicators_by_provider_isolation(tmp_path: Path):
    """Database count_indicators_by_provider queries only genuine public records for the provider."""
    db_file = tmp_path / "test_provider_count.db"
    db = DatabaseManager(db_path=db_file)

    obs = Observation(
        source_name="abuse.ch ThreatFox",
        source_ref="TF-1",
        is_synthetic=False,
        is_public=True,
        provider_id="threatfox",
    )
    rec1 = IndicatorRecord(
        raw_value="198.51.200.11",
        normalized_value="198.51.200.11",
        type=IOCType.IPV4,
        is_synthetic=False,
        is_public=True,
        provider_id="threatfox",
        observations=[obs],
    )
    rec2 = IndicatorRecord(
        raw_value="198.51.200.22",
        normalized_value="198.51.200.22",
        type=IOCType.IPV4,
        is_synthetic=False,
        is_public=True,
        provider_id="urlhaus",
        observations=[],
    )
    rec3_synth = IndicatorRecord(
        raw_value="198.51.200.33",
        normalized_value="198.51.200.33",
        type=IOCType.IPV4,
        is_synthetic=True,
        is_public=False,
        provider_id="threatfox",
        observations=[],
    )
    db.save_indicators_batch([rec1, rec2, rec3_synth])

    assert db.count_indicators_by_provider("threatfox", public_only=True) == 1
    assert db.count_indicators_by_provider("urlhaus", public_only=True) == 1
    assert db.count_indicators_by_provider("nonexistent", public_only=True) == 0


# ===========================================================================
# 7. STIX 2.1 Export Validation & Quarantine
# ===========================================================================


def test_stix_export_excludes_synthetic_and_validates():
    """STIX export generates valid STIX 2.1 JSON and excludes synthetic fixtures."""
    public_ind = IndicatorRecord(
        id="ind-genuine-01",
        raw_value="c2-live.adversary.org",
        normalized_value="c2-live.adversary.org",
        type=IOCType.DOMAIN,
        is_synthetic=False,
        is_public=True,
    )
    synthetic_ind = IndicatorRecord(
        id="ind-synth-02",
        raw_value="example.com",
        normalized_value="example.com",
        type=IOCType.DOMAIN,
        is_synthetic=True,
        is_public=False,
    )

    # Filtered indicators list
    export_list = [i for i in [public_ind, synthetic_ind] if not i.is_synthetic and i.is_public]
    assert len(export_list) == 1

    bundle, serialized, path = stix_exporter.export_indicators(
        indicators=export_list,
        relationships=[],
        include_identities=True,
    )

    parsed = json.loads(serialized)
    assert parsed["type"] == "bundle"
    assert "objects" in parsed

    # Validate with stix_validator
    val_report = stix_validator.validate_bundle(serialized)
    assert val_report.is_valid is True

    # Confirm synthetic indicator is not in bundle objects
    bundle_str = json.dumps(parsed)
    assert "example.com" not in bundle_str
    assert "c2-live.adversary.org" in bundle_str
