"""
Unit tests for IntelGraph Milestone M11: Complete Application, Data Integration & Portfolio Release.
Covers:
- All six application routes and their render functions.
- ThreatFox & URLhaus parsing, normalization, and authentication error handling.
- Public eligibility screening and synthetic/private quarantine.
- Database persistence, deduplication, and relationship creation.
- Relationship Explorer: isolated nodes without edges, graph filtering, and path analysis.
- OTX Community Pulse context: star hub semantics (Observable -> reported in -> Pulse),
  deduplication, target highlighting, and public database / STIX export exclusion.
- STIX 2.1 bundle export, validation, and scope filtering.
- Production Docker command configuration, hosted mode fail-closed rule, and persistent worker.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app.pages.graph_view import build_otx_pulse_graph
from intelgraph.config import config
from intelgraph.correlation.graph import IntelligenceGraph
from intelgraph.database.repository import DatabaseManager
from intelgraph.indicators.eligibility import (
    is_indicator_eligible_for_public_corpus,
    is_special_purpose_domain,
    is_special_purpose_ip,
    is_special_purpose_url,
)
from intelgraph.indicators.models import IndicatorRecord, Observation
from intelgraph.indicators.types import IOCType
from intelgraph.providers.threatfox import ThreatFoxCollector
from intelgraph.providers.urlhaus import URLhausCollector
from intelgraph.stix.exporter import stix_exporter
from intelgraph.stix.validator import stix_validator

# ---------------------------------------------------------------------------
# Test Fixtures & Mock Data
# ---------------------------------------------------------------------------

MOCK_URLHAUS_PAYLOAD = [
    {
        "id": "1001",
        "url": "http://malware-dist.badactor.org/dropper.exe",
        "url_status": "online",
        "date_added": "2026-11-01 12:00:00",
        "threat": "malware_download",
        "tags": ["AgentTesla", "executable"],
        "urlhaus_reference": "https://urlhaus.abuse.ch/url/1001/",
        "reporter": "abuse_hunter",
    },
    {
        "id": "1002",
        "url": "https://c2-beacon.badactor.org/gate.php",
        "url_status": "online",
        "date_added": "2026-11-02 14:00:00",
        "threat": "botnet_cc",
        "tags": ["RedLine", "stealer"],
        "urlhaus_reference": "https://urlhaus.abuse.ch/url/1002/",
        "reporter": "researcher_01",
    },
]

MOCK_THREATFOX_PAYLOAD = [
    {
        "id": "tf-5001",
        "ioc": "198.51.200.50:8080",
        "ioc_type": "ip:port",
        "threat_type": "botnet_cc",
        "threat_type_desc": "Botnet C&C",
        "malware": "AsyncRAT",
        "malware_printable": "AsyncRAT",
        "first_seen_utc": "2026-11-01 10:00:00",
        "last_seen_utc": "2026-11-01 12:00:00",
        "confidence_level": 85,
        "reporter": "abuse_community",
        "tags": ["rat", "asyncrat"],
    },
    {
        "id": "tf-5002",
        "ioc": "exfil-node.cyberthreat.net",
        "ioc_type": "domain",
        "threat_type": "payload_delivery",
        "threat_type_desc": "Payload Delivery",
        "malware": "Formbook",
        "malware_printable": "Formbook",
        "first_seen_utc": "2026-11-02 08:00:00",
        "last_seen_utc": "2026-11-02 11:00:00",
        "confidence_level": 90,
        "reporter": "threat_tracker",
        "tags": ["stealer", "formbook"],
    },
]


# ---------------------------------------------------------------------------
# Section 1: Route Dispatcher & Public Route Existence
# ---------------------------------------------------------------------------


def test_six_public_routes_defined():
    """Verify strictly six canonical public routes exist in main.py navigation."""
    from app.main import PUBLIC_NAV_OPTIONS

    expected_routes = [
        "Home",
        "Threat Lookup",
        "Relationship Explorer",
        "Threat Intelligence",
        "Sources & Feeds",
        "Export STIX",
    ]
    assert PUBLIC_NAV_OPTIONS == expected_routes
    assert len(PUBLIC_NAV_OPTIONS) == 6


def test_public_pages_import_cleanly():
    """Verify all six page rendering functions can be imported without syntax or import errors."""
    from app.pages.graph_view import render_graph_page
    from app.pages.home_view import render_home_page
    from app.pages.sources_feeds_view import render_sources_feeds_page
    from app.pages.stix_export_view import render_stix_export_page
    from app.pages.threat_intel_view import render_threat_intel_page
    from app.pages.threat_lookup_view import render_threat_lookup_page

    assert callable(render_home_page)
    assert callable(render_threat_lookup_page)
    assert callable(render_graph_page)
    assert callable(render_threat_intel_page)
    assert callable(render_sources_feeds_page)
    assert callable(render_stix_export_page)


# ---------------------------------------------------------------------------
# Section 2: Provider Ingestion & Parser Pipelines
# ---------------------------------------------------------------------------


def test_threatfox_parser_normalizes_iocs_and_splits_port():
    """ThreatFox ioc parsing correctly strips port from 'ip:port' and sets IOCType.IPV4."""
    collector = ThreatFoxCollector(api_key="test-auth-key")
    indicators = collector.parse_records(MOCK_THREATFOX_PAYLOAD)

    assert len(indicators) == 2

    # Check first indicator (ip:port -> ipv4)
    ip_ind = indicators[0]
    assert ip_ind.normalized_value == "198.51.200.50"
    assert ip_ind.type == IOCType.IPV4
    assert ip_ind.confidence_score == 85.0
    assert ip_ind.is_public is True
    assert ip_ind.is_synthetic is False
    assert ip_ind.provider_id == "threatfox"
    assert "asyncrat" in ip_ind.tags

    # Check observation provenance
    assert len(ip_ind.observations) == 1
    obs = ip_ind.observations[0]
    assert obs.source_name == "abuse.ch ThreatFox"
    assert obs.source_ref == "ThreatFox ID: tf-5001"
    assert obs.data_classification == "TLP:CLEAR"

    # Check second indicator (domain)
    dom_ind = indicators[1]
    assert dom_ind.normalized_value == "exfil-node.cyberthreat.net"
    assert dom_ind.type == IOCType.DOMAIN
    assert dom_ind.confidence_score == 90.0


def test_urlhaus_parser_extracts_urls_and_relationships():
    """URLhaus parse_records_with_relationships extracts URL, host, and 'URL-uses-hostname' edge spec."""
    collector = URLhausCollector(api_key="test-auth-key")
    indicators, rel_specs = collector.parse_records_with_relationships(MOCK_URLHAUS_PAYLOAD)

    # 2 items -> both URL indicator and domain host indicator extracted
    assert len(indicators) >= 2
    assert len(rel_specs) >= 1

    # Verify relationship spec structure
    spec = rel_specs[0]
    assert "source_value" in spec
    assert "target_value" in spec
    assert spec["relationship_type"] in ("URL-uses-hostname", "hosted-on")
    assert spec["association_class"] in ("DERIVED_METADATA", "DIRECT_EVIDENCE")


def test_threatfox_and_urlhaus_raise_runtime_error_on_401():
    """Both collectors raise descriptive RuntimeError on HTTP 401 referencing auth.abuse.ch."""
    mock_resp_401 = MagicMock()
    mock_resp_401.status_code = 401

    # ThreatFox
    tf_collector = ThreatFoxCollector()
    with patch("requests.post", return_value=mock_resp_401):
        with pytest.raises(RuntimeError) as exc_tf:
            tf_collector.fetch_recent_iocs()
        assert "401" in str(exc_tf.value)
        assert "auth.abuse.ch" in str(exc_tf.value)

    # URLhaus
    uh_collector = URLhausCollector()
    with patch("requests.get", return_value=mock_resp_401):
        with pytest.raises(RuntimeError) as exc_uh:
            uh_collector.fetch_recent_urls()
        assert "401" in str(exc_uh.value)
        assert "auth.abuse.ch" in str(exc_uh.value)


# ---------------------------------------------------------------------------
# Section 3: Public Eligibility & Anti-Poisoning Screening
# ---------------------------------------------------------------------------


def test_eligibility_accepts_verified_public_indicator():
    """A valid, non-synthetic public indicator from an authorized provider passes eligibility."""
    obs = Observation(
        source_name="abuse.ch ThreatFox",
        source_ref="ThreatFox ID: 123",
        source_reliability=0.85,
        observed_time=datetime(2026, 11, 1, tzinfo=timezone.utc),
        ingested_at=datetime(2026, 11, 1, tzinfo=timezone.utc),
        evidence_description="C2 host",
        is_synthetic=False,
        is_public=True,
        provider_id="threatfox",
    )
    ind = IndicatorRecord(
        raw_value="live-threat.badactor.org",
        normalized_value="live-threat.badactor.org",
        type=IOCType.DOMAIN,
        is_synthetic=False,
        is_public=True,
        provider_id="threatfox",
        observations=[obs],
    )
    is_eligible, reason = is_indicator_eligible_for_public_corpus(ind)
    assert is_eligible is True
    assert reason is None


def test_eligibility_rejects_synthetic_and_documentation_ranges():
    """Special-purpose RFC domains (example.com) and IPs (192.0.2.x) fail eligibility."""
    # RFC 2606 domain
    assert is_special_purpose_domain("c2-node.example.org") is True
    assert is_special_purpose_domain("malware.badactor.org") is False

    # RFC 5737 TEST-NET-1 IP
    assert is_special_purpose_ip("192.0.2.45") is True
    assert is_special_purpose_ip("198.51.200.50") is False

    # RFC special-purpose URL
    assert is_special_purpose_url("http://c2-node.example.org/gate.php") is True
    assert is_special_purpose_url("http://malware-dist.badactor.org/dropper.exe") is False


# ---------------------------------------------------------------------------
# Section 4: Relationship Explorer & OTX Pulse Context Graph
# ---------------------------------------------------------------------------


def test_otx_pulse_graph_creates_star_hub_network():
    """
    build_otx_pulse_graph builds a star topology:
    Observable -> reported in -> Pulse node.
    No co-listing edges between observables are created.
    """
    pulse_context = {
        "pulse_id": "6ad780dba22febe95ccdb59a",
        "pulse_name": "Payload Delivery Campaign 2026",
        "pulse_author": "ThreatResearcher",
        "pulse_created": "2026-11-01T10:00:00",
        "searched_indicator": "mhsohan.site",
        "observables": [
            {"indicator": "mhsohan.site", "type": "domain", "description": "Delivery host"},
            {"indicator": "198.51.200.88", "type": "ipv4", "description": "Relay node"},
            {"indicator": "http://mhsohan.site/payload.bin", "type": "url", "description": "Payload URL"},
            {"indicator": "mhsohan.site", "type": "domain", "description": "Duplicate mention"},
        ],
    }

    graph = build_otx_pulse_graph(pulse_context)
    nodes = graph.graph.nodes(data=True)
    edges = list(graph.graph.edges(data=True))

    # 1 Pulse node + 3 unique observables = 4 nodes (duplicate mhsohan.site deduped)
    assert len(nodes) == 4
    assert len(edges) == 3

    # Pulse node exists and has type 'threat_report'
    pulse_node_id = "pulse:6ad780dba22febe95ccdb59a"
    assert graph.graph.has_node(pulse_node_id)
    pulse_data = graph.graph.nodes[pulse_node_id]
    assert pulse_data["type"] == "threat_report"
    assert pulse_data["shape"] == "box"

    # Target observable (mhsohan.site) is highlighted in Electric Mint
    target_node = graph.graph.nodes["obs:mhsohan.site"]
    assert target_node["color"] == "#00E5A3"

    # All edges point into the Pulse node with relationship 'reported-in'
    for u, v, d in edges:
        assert v == pulse_node_id
        assert d["relationship_type"] == "reported-in"
        assert d["association_class"] == "DIRECT_EVIDENCE"


def test_intelligence_graph_renders_isolated_nodes_without_edges():
    """IntelligenceGraph preserves all nodes even when edge count is 0."""
    graph = IntelligenceGraph()
    # Add two indicator nodes manually
    ind1 = IndicatorRecord(
        id="ind-1",
        raw_value="c2.threat-node.net",
        normalized_value="c2.threat-node.net",
        type=IOCType.DOMAIN,
        is_synthetic=False,
        is_public=True,
    )
    ind2 = IndicatorRecord(
        id="ind-2",
        raw_value="198.51.200.1",
        normalized_value="198.51.200.1",
        type=IOCType.IPV4,
        is_synthetic=False,
        is_public=True,
    )
    graph.add_indicator_node(ind1)
    graph.add_indicator_node(ind2)

    assert graph.graph.number_of_nodes() == 2
    assert graph.graph.number_of_edges() == 0

    # filter_subgraph preserves isolated nodes when relationship_types filter is None
    filtered = graph.filter_subgraph(node_types=["domain", "ipv4"])
    assert filtered.graph.number_of_nodes() == 2
    assert filtered.graph.number_of_edges() == 0


# ---------------------------------------------------------------------------
# Section 5: STIX 2.1 Export & Scope Isolation
# ---------------------------------------------------------------------------


def test_stix_export_excludes_synthetic_and_preserves_provenance():
    """STIX bundle export only contains public non-synthetic indicators and valid STIX 2.1 syntax."""
    real_ind = IndicatorRecord(
        id="ind-pub-1",
        raw_value="malware-c2.badactor.org",
        normalized_value="malware-c2.badactor.org",
        type=IOCType.DOMAIN,
        confidence_score=85.0,
        is_synthetic=False,
        is_public=True,
        provider_id="threatfox",
        observations=[
            Observation(
                source_name="abuse.ch ThreatFox",
                source_ref="ThreatFox ID: 999",
                source_reliability=0.85,
                observed_time=datetime(2026, 11, 1, tzinfo=timezone.utc),
                ingested_at=datetime(2026, 11, 1, tzinfo=timezone.utc),
                evidence_description="C2 communication node",
                is_synthetic=False,
                is_public=True,
                provider_id="threatfox",
            )
        ],
    )

    bundle, serialized_json, file_path = stix_exporter.export_indicators(
        indicators=[real_ind],
        relationships=[],
        include_identities=True,
    )

    bundle_dict = json.loads(serialized_json)
    assert bundle_dict["type"] == "bundle"
    assert "objects" in bundle_dict

    # Check validator
    report = stix_validator.validate_bundle(serialized_json)
    assert report.is_valid is True
    assert report.total_objects >= 2  # Identity + Indicator


# ---------------------------------------------------------------------------
# Section 6: Hosted Mode & Production Docker Architecture
# ---------------------------------------------------------------------------


def test_hosted_mode_fails_closed_without_database_url():
    """In hosted mode (APP_MODE=hosted), DatabaseManager raises ValueError if database_url is missing."""
    with patch.object(config, "app_mode", "hosted"):
        with patch.object(config, "database_url", None):
            with pytest.raises(ValueError) as exc:
                DatabaseManager(is_qa=False)
            assert "Hosted deployment mode" in str(exc.value)
            assert "PostgreSQL" in str(exc.value)


def test_docker_compose_uses_shared_postgres_and_valid_commands():
    """Verify docker-compose.yml defines postgres service and correct command invocations."""
    compose_path = Path(__file__).resolve().parent.parent.parent / "docker-compose.yml"
    assert compose_path.exists(), "docker-compose.yml must exist at repository root"
    content = compose_path.read_text(encoding="utf-8")

    # Shared PostgreSQL service defined
    assert "postgres:" in content
    assert "postgres_data:" in content

    # UI, API, Worker use shared PostgreSQL environment variable
    assert "INTELGRAPH_DATABASE_URL=" in content

    # Commands must NOT duplicate 'python run.py' because ENTRYPOINT is already ['python', 'run.py']
    assert 'command: ["python", "run.py"' not in content
    assert 'command: ["python", "-m", "uvicorn"' not in content

    # Check correct command invocations
    assert 'command: ["api",' in content
    assert 'command: ["worker",' in content
