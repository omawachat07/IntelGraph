"""
Unit tests for Threat Intelligence Providers (ThreatFox, URLhaus) and Ingestion Worker.
Tests parsing, normalization, checkpointing, and error resilience using mock fixtures.
"""

import tempfile
from pathlib import Path

import pytest

from intelgraph.database.repository import DatabaseManager
from intelgraph.indicators.types import IOCType
from intelgraph.ingestion.worker import ThreatFeedIngestionWorker
from intelgraph.providers.registry import ProviderRegistry
from intelgraph.providers.threatfox import ThreatFoxCollector
from intelgraph.providers.urlhaus import URLhausCollector


@pytest.fixture
def temp_db():
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "test_providers.db"
        yield DatabaseManager(db_path=db_path)


def test_threatfox_parsing():
    """Verify ThreatFox collector correctly normalizes IP:port, domain, and tags."""
    collector = ThreatFoxCollector()
    mock_data = {
        "query_status": "ok",
        "data": [
            {
                "id": "1001",
                "ioc": "198.51.100.55:8443",
                "threat_type": "botnet_cc",
                "threat_type_desc": "Botnet C&C server",
                "ioc_type": "ip:port",
                "malware_printable": "Cobalt Strike",
                "confidence_level": 90,
                "first_seen_utc": "2026-11-10 12:00:00",
                "tags": ["cobalt-strike", "c2"],
            },
            {
                "id": "1002",
                "ioc": "bad-update-node.example.org",
                "threat_type": "payload_delivery",
                "threat_type_desc": "Payload delivery domain",
                "ioc_type": "domain",
                "malware_printable": "RedLine Stealer",
                "confidence_level": 80,
                "first_seen_utc": "2026-11-11 15:30:00",
                "tags": "redline,stealer",
            },
        ],
    }

    records = collector.parse_records(mock_data["data"])
    assert len(records) == 2

    # Check IP:port converted to IPv4
    ip_rec = records[0]
    assert ip_rec.normalized_value == "198.51.100.55"
    assert ip_rec.type == IOCType.IPV4
    assert ip_rec.is_public is True
    assert ip_rec.provider_id == "threatfox"
    assert len(ip_rec.observations) == 1
    assert ip_rec.observations[0].source_reliability == 0.90
    assert "Cobalt Strike" in ip_rec.observations[0].evidence_description

    # Check Domain
    dom_rec = records[1]
    assert dom_rec.normalized_value == "bad-update-node.example.org"
    assert dom_rec.type == IOCType.DOMAIN
    assert "redline" in dom_rec.tags


def test_urlhaus_parsing():
    """Verify URLhaus collector extracts hostname observable and preserves URL context."""
    collector = URLhausCollector()
    mock_data = {
        "query_status": "ok",
        "urls": [
            {
                "id": "2001",
                "url": "http://payload-drop.org/bin/loader.exe",
                "url_status": "online",
                "threat": "malware_download",
                "date_added": "2026-11-12 08:00:00",
                "tags": ["exe", "dropper"],
            }
        ],
    }

    records = collector.parse_records(mock_data["urls"])
    assert len(records) == 2
    host_rec = [r for r in records if r.type != IOCType.URL][0]
    url_rec = [r for r in records if r.type == IOCType.URL][0]

    assert host_rec.normalized_value == "payload-drop.org"
    assert host_rec.type == IOCType.DOMAIN
    assert host_rec.is_public is True

    assert url_rec.normalized_value == "http://payload-drop.org/bin/loader.exe"
    assert url_rec.type == IOCType.URL
    assert url_rec.is_public is True


def test_worker_sync_lifecycle(temp_db: DatabaseManager):
    """Verify worker persists threat feeds and updates feed_sync_status checkpoints."""
    worker = ThreatFeedIngestionWorker(db=temp_db)

    tf_mock = {
        "query_status": "ok",
        "data": [
            {
                "id": "3001",
                "ioc": "185.220.101.5",
                "threat_type": "botnet_cc",
                "threat_type_desc": "C2 Server",
                "confidence_level": 85,
                "first_seen_utc": "2026-11-12 10:00:00",
                "malware_printable": "AsyncRAT",
            }
        ],
    }

    saved = worker.sync_threatfox(mock_payload=tf_mock)
    assert saved == 1

    # Check indicator in database
    ind = temp_db.get_indicator_by_value("185.220.101.5", public_only=True)
    assert ind is not None
    assert ind.provider_id == "threatfox"
    assert ind.is_public is True

    # Check checkpoint in feed_sync_status
    status = temp_db.get_feed_sync_status("threatfox")
    assert status is not None
    assert status["last_sync_status"] == "success"
    assert status["total_indicators_ingested"] == 1


def test_provider_registry_synchronization(temp_db: DatabaseManager):
    """Verify provider registry correctly reflects database sync state without fake data."""
    reg = ProviderRegistry()
    summary = reg.get_public_sources_summary(db=temp_db)
    assert len(summary) >= 2  # ThreatFox and URLhaus enabled

    tf_summary = [s for s in summary if s["provider_id"] == "threatfox"][0]
    assert tf_summary["sync_status"] == "never_run"
    assert tf_summary["last_update"] == "Not synchronized yet"
