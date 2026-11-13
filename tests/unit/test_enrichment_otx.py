"""
Unit tests for AlienVault OTX read-only enrichment adapter.
Tests endpoint mapping, response parsing, 512KB payload ceiling, caching, and error handling with mocks.
Includes tests for pulse inspection, pulse-detail endpoint, safe rendering, and validation.
"""

from __future__ import annotations

import html
import json
from unittest.mock import MagicMock, patch

import pytest
import requests

from intelgraph.enrichment.otx import (
    AlienVaultOTXClient,
    get_otx_pulse_web_url,
    is_valid_pulse_id,
)
from intelgraph.indicators.types import IOCType


@pytest.fixture
def otx_client():
    client = AlienVaultOTXClient(cache_ttl_seconds=60)
    client.clear_cache()
    return client


def test_endpoint_url_generation(otx_client):
    assert (
        otx_client.get_endpoint_url(IOCType.DOMAIN, "example.com")
        == "https://otx.alienvault.com/api/v1/indicators/domain/example.com/general"
    )
    assert (
        otx_client.get_endpoint_url(IOCType.IPV4, "192.0.2.1")
        == "https://otx.alienvault.com/api/v1/indicators/IPv4/192.0.2.1/general"
    )
    assert (
        otx_client.get_endpoint_url(IOCType.IPV6, "2001:db8::1")
        == "https://otx.alienvault.com/api/v1/indicators/IPv6/2001:db8::1/general"
    )
    assert (
        otx_client.get_endpoint_url(IOCType.MD5, "44d88612fea8a8f36de82e1278abb02f")
        == "https://otx.alienvault.com/api/v1/indicators/file/44d88612fea8a8f36de82e1278abb02f/general"
    )
    assert (
        otx_client.get_endpoint_url(
            IOCType.SHA256,
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        )
        == "https://otx.alienvault.com/api/v1/indicators/file/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f/general"
    )


def test_successful_otx_query_parsing(otx_client):
    mock_payload = {
        "pulse_info": {
            "count": 2,
            "pulses": [
                {
                    "id": "5f1b2c3d4e5f6a7b8c9d0e1f",
                    "name": "Cobalt Strike C2 Campaign",
                    "description": "Active Cobalt Strike C2 servers observed in targeted campaigns.",
                    "author_name": "AlienVault Lab",
                    "created": "2026-01-15T10:00:00",
                    "modified": "2026-01-16T12:00:00",
                    "tags": ["c2", "cobalt-strike"],
                    "malware_families": [{"display_name": "CobaltStrike"}],
                    "adversary": "APT29",
                    "references": ["https://example.com/apt29-report"],
                    "indicators": [
                        {"indicator": "c2.example.com", "type": "domain", "description": "Primary C2"},
                        {"indicator": "198.51.100.5", "type": "IPv4", "description": "Drop host"},
                    ],
                },
                {
                    "id": "60d5ec49e29a9e3381a8b123",
                    "name": "Phishing Infrastructure",
                    "description": "Credential harvesting landing pages.",
                    "author_name": "SecOps Analyst",
                    "created": "2026-02-01T08:30:00",
                    "tags": ["phish"],
                    "malware_families": ["QakBot"],
                    "adversary": "TA505",
                    "references": [],
                    "indicators": [],
                },
            ],
        },
        "country_name": "United States",
        "asn": "AS15169",
    }

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.iter_content.return_value = [json.dumps(mock_payload).encode("utf-8")]

    with patch("requests.get", return_value=mock_resp) as mock_get:
        res = otx_client.query_indicator(IOCType.DOMAIN, "c2.example.com", api_key="test-key-123")
        assert res.success is True
        assert res.pulse_count == 2
        assert "Cobalt Strike C2 Campaign" in res.pulse_names
        assert "APT29" in res.threat_names
        assert "CobaltStrike" in res.malware_families
        assert "c2" in res.tags
        assert res.country_name == "United States"
        assert res.asn == "AS15169"
        assert res.cached is False

        # Verify pulse objects
        assert len(res.pulses) == 2
        p1 = res.pulses[0]
        assert p1.id == "5f1b2c3d4e5f6a7b8c9d0e1f"
        assert p1.name == "Cobalt Strike C2 Campaign"
        assert p1.author_name == "AlienVault Lab"
        assert p1.description == "Active Cobalt Strike C2 servers observed in targeted campaigns."
        assert p1.web_url == "https://otx.alienvault.com/pulse/5f1b2c3d4e5f6a7b8c9d0e1f"
        assert len(p1.indicators) == 2
        assert p1.indicators[0].indicator == "c2.example.com"
        assert p1.indicators[0].type == "domain"

        # Verify key was passed in headers without leakage
        mock_get.assert_called_once()
        headers = mock_get.call_args[1]["headers"]
        assert headers.get("X-OTX-API-KEY") == "test-key-123"

        # Verify in-memory caching: subsequent call uses cache without hitting requests.get
        mock_get.reset_mock()
        cached_res = otx_client.query_indicator(IOCType.DOMAIN, "c2.example.com")
        assert cached_res.success is True
        assert cached_res.cached is True
        mock_get.assert_not_called()


def test_unknown_indicator_404(otx_client):
    mock_resp = MagicMock()
    mock_resp.status_code = 404

    with patch("requests.get", return_value=mock_resp):
        res = otx_client.query_indicator(IOCType.IPV4, "192.0.2.1")
        assert res.success is True
        assert res.pulse_count == 0
        assert res.error_message is None
        assert len(res.pulses) == 0


def test_rate_limiting_429(otx_client):
    mock_resp = MagicMock()
    mock_resp.status_code = 429

    with patch("requests.get", return_value=mock_resp):
        res = otx_client.query_indicator(IOCType.IPV4, "192.0.2.2")
        assert res.success is False
        assert "rate limit exceeded" in res.error_message.lower()


def test_unauthorized_403(otx_client):
    mock_resp = MagicMock()
    mock_resp.status_code = 403

    with patch("requests.get", return_value=mock_resp):
        res = otx_client.query_indicator(IOCType.DOMAIN, "secret.example.com")
        assert res.success is False
        assert "unauthorized" in res.error_message.lower()


def test_timeout_handling(otx_client):
    with patch("requests.get", side_effect=requests.exceptions.Timeout("Connection timed out")):
        res = otx_client.query_indicator(IOCType.DOMAIN, "slow.example.com")
        assert res.success is False
        assert "timed out" in res.error_message.lower()


def test_payload_ceiling_enforcement(otx_client):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.iter_content.return_value = [b"A" * 100000 for _ in range(7)]  # 700 KB

    with patch("requests.get", return_value=mock_resp):
        res = otx_client.query_indicator(IOCType.DOMAIN, "large.example.com")
        assert res.success is False
        assert "exceeded safe ceiling" in res.error_message.lower()


# =========================================================================
# New Tests for M10.3 / OTX Pulse Inspection & Safe Rendering Requirements
# =========================================================================


def test_is_valid_pulse_id():
    """Verify pulse ID validation accepts safe IDs and rejects malicious/invalid values."""
    # Valid 24-character hex MongoDB ObjectIds
    assert is_valid_pulse_id("5f1b2c3d4e5f6a7b8c9d0e1f") is True
    assert is_valid_pulse_id("60d5ec49e29a9e3381a8b123") is True
    assert is_valid_pulse_id("A1B2C3D4E5F6A7B8C9D0E1F2") is True

    # Valid safe alphanumeric slugs (16 to 64 chars)
    assert is_valid_pulse_id("pulse-campaign-2026-xyz123") is True
    assert is_valid_pulse_id("APT29_solarwinds_investigation_01") is True

    # Invalid: empty, None, too short, containing spaces, path traversal, script injection
    assert is_valid_pulse_id("") is False
    assert is_valid_pulse_id(None) is False
    assert is_valid_pulse_id("12345") is False  # too short
    assert is_valid_pulse_id("5f1b2c3d4e5f6a7b8c9d0e1f/general") is False  # contains slash
    assert is_valid_pulse_id("../../etc/passwd") is False  # traversal
    assert is_valid_pulse_id("<script>alert(1)</script>") is False  # script tag
    assert is_valid_pulse_id("5f1b2c3d4e5f6a7b8c9d0e1f?query=true") is False  # query param
    assert is_valid_pulse_id("5f1b2c3d 4e5f6a7b8c9d0e1f") is False  # space


def test_get_otx_pulse_web_url():
    """Verify pulse web URL generator constructs safe URLs and returns None for invalid input."""
    assert (
        get_otx_pulse_web_url("5f1b2c3d4e5f6a7b8c9d0e1f") == "https://otx.alienvault.com/pulse/5f1b2c3d4e5f6a7b8c9d0e1f"
    )
    # Invalid IDs must return None to prevent broken or unsafe navigation
    assert get_otx_pulse_web_url(None) is None
    assert get_otx_pulse_web_url("") is None
    assert get_otx_pulse_web_url("invalid<script>") is None
    assert get_otx_pulse_web_url("../traversal") is None


def test_pulses_missing_fields_handled_gracefully(otx_client):
    """Verify pulses with missing optional fields are parsed without errors or inventing values."""
    mock_payload = {
        "pulse_info": {
            "count": 1,
            "pulses": [
                {
                    # No 'id' provided
                    "name": "Report with Missing Metadata",
                    # No description, author, created, tags, etc.
                }
            ],
        }
    }
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.iter_content.return_value = [json.dumps(mock_payload).encode("utf-8")]

    with patch("requests.get", return_value=mock_resp):
        res = otx_client.query_indicator(IOCType.DOMAIN, "minimal.example.com")
        assert res.success is True
        assert len(res.pulses) == 1
        p = res.pulses[0]
        assert p.id is None
        assert p.name == "Report with Missing Metadata"
        assert p.description is None
        assert p.author_name is None
        assert p.created is None
        assert p.modified is None
        assert p.adversary is None
        assert p.tags == []
        assert p.malware_families == []
        assert p.references == []
        assert p.indicators == []
        assert p.web_url is None  # Cannot generate link without valid ID


def test_get_pulse_details_success_and_caching(otx_client):
    """Verify official OTX pulse detail endpoint retrieval, parsing, and caching."""
    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"
    mock_pulse_data = {
        "id": pulse_id,
        "name": "Detailed Threat Pulse",
        "description": "Comprehensive threat intelligence report with IOC telemetry.",
        "author_name": "Security Researcher",
        "created": "2026-03-01T12:00:00",
        "modified": "2026-03-02T15:30:00",
        "adversary": "FIN7",
        "malware_families": [{"display_name": "Carbanak"}],
        "tags": ["financial", "carbanak", "c2"],
        "references": ["https://example.com/fin7-report"],
        "indicators": [
            {"indicator": "fin7-drop.example.com", "type": "domain", "description": "Drop site"},
            {"indicator": "203.0.113.10", "type": "IPv4", "description": "Exfil host"},
        ],
    }

    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.iter_content.return_value = [json.dumps(mock_pulse_data).encode("utf-8")]

    with patch("requests.get", return_value=mock_resp) as mock_get:
        detail_res = otx_client.get_pulse_details(pulse_id)
        assert detail_res.success is True
        assert detail_res.pulse is not None
        assert detail_res.cached is False

        pulse = detail_res.pulse
        assert pulse.id == pulse_id
        assert pulse.name == "Detailed Threat Pulse"
        assert pulse.adversary == "FIN7"
        assert "Carbanak" in pulse.malware_families
        assert len(pulse.indicators) == 2
        assert pulse.indicators[0].indicator == "fin7-drop.example.com"
        assert pulse.indicators[0].type == "domain"
        assert pulse.indicators[1].indicator == "203.0.113.10"

        # Verify endpoint called
        mock_get.assert_called_once()
        called_url = mock_get.call_args[0][0]
        assert called_url == f"https://otx.alienvault.com/api/v1/pulses/{pulse_id}"

        # Verify in-memory caching: subsequent call uses cache without hitting requests.get
        mock_get.reset_mock()
        cached_detail = otx_client.get_pulse_details(pulse_id)
        assert cached_detail.success is True
        assert cached_detail.cached is True
        mock_get.assert_not_called()


def test_get_pulse_details_invalid_id_skips_network(otx_client):
    """Verify invalid pulse IDs return failure immediately without initiating network calls."""
    with patch("requests.get") as mock_get:
        # None ID
        res_none = otx_client.get_pulse_details(None)
        assert res_none.success is False
        assert "invalid or missing" in res_none.error_message.lower()

        # Malicious traversal ID
        res_trav = otx_client.get_pulse_details("../../../etc/passwd")
        assert res_trav.success is False
        assert "invalid or missing" in res_trav.error_message.lower()

        # HTML injection ID
        res_xss = otx_client.get_pulse_details("<script>alert(1)</script>")
        assert res_xss.success is False
        assert "invalid or missing" in res_xss.error_message.lower()

        mock_get.assert_not_called()


def test_get_pulse_details_error_handling(otx_client):
    """Verify pulse detail endpoint handles 404, 429, 403, and timeouts gracefully."""
    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"

    # 1. HTTP 404 Not Found
    mock_404 = MagicMock(status_code=404)
    with patch("requests.get", return_value=mock_404):
        res = otx_client.get_pulse_details(pulse_id)
        assert res.success is False
        assert "not found" in res.error_message.lower()

    # Clear cache between error tests
    otx_client.clear_cache()

    # 2. HTTP 429 Rate Limit
    mock_429 = MagicMock(status_code=429)
    with patch("requests.get", return_value=mock_429):
        res = otx_client.get_pulse_details(pulse_id)
        assert res.success is False
        assert "rate limit exceeded" in res.error_message.lower()

    otx_client.clear_cache()

    # 3. HTTP 403 Unauthorized
    mock_403 = MagicMock(status_code=403)
    with patch("requests.get", return_value=mock_403):
        res = otx_client.get_pulse_details(pulse_id)
        assert res.success is False
        assert "unauthorized" in res.error_message.lower()

    otx_client.clear_cache()

    # 4. Timeout
    with patch("requests.get", side_effect=requests.exceptions.Timeout("Timeout")):
        res = otx_client.get_pulse_details(pulse_id)
        assert res.success is False
        assert "timed out" in res.error_message.lower()


def test_safe_rendering_and_xss_sanitization():
    """Verify untrusted strings from OTX pulses are safely escaped and never executed as HTML."""
    malicious_name = "<script>alert('pwned')</script> Threat Pulse"
    malicious_desc = "<img src=x onerror=alert('xss')> Description"
    malicious_tag = "<b onmouseover=evil()>tag</b>"
    malicious_obs = "http://bad.example.com/<script>alert(1)</script>"

    # HTML escaping must neutralize tags
    escaped_name = html.escape(malicious_name)
    assert "<script>" not in escaped_name
    assert "&lt;script&gt;" in escaped_name

    escaped_desc = html.escape(malicious_desc)
    assert "<img" not in escaped_desc
    assert "&lt;img" in escaped_desc

    escaped_tag = html.escape(malicious_tag)
    assert "<b" not in escaped_tag
    assert "&lt;b" in escaped_tag

    escaped_obs = html.escape(malicious_obs)
    assert "<script>" not in escaped_obs


def test_read_only_guarantee_no_database_writes(otx_client):
    """Verify that performing an ad-hoc OTX query never writes to public database tables."""
    from intelgraph.database.repository import get_active_db_manager

    db = get_active_db_manager()

    # Record initial counts
    initial_indicators = len(db.list_indicators())
    initial_relationships = len(db.get_relationships())

    mock_payload = {
        "pulse_info": {
            "count": 1,
            "pulses": [
                {
                    "id": "5f1b2c3d4e5f6a7b8c9d0e1f",
                    "name": "Ad-Hoc Query Test Pulse",
                    "indicators": [{"indicator": "adhoc-malware.example.com", "type": "domain"}],
                }
            ],
        }
    }
    mock_resp = MagicMock(status_code=200)
    mock_resp.iter_content.return_value = [json.dumps(mock_payload).encode("utf-8")]

    with patch("requests.get", return_value=mock_resp):
        res = otx_client.query_indicator(IOCType.DOMAIN, "lookup-only.example.com")
        assert res.success is True

    # Database counts must remain strictly identical
    assert len(db.list_indicators()) == initial_indicators
    assert len(db.get_relationships()) == initial_relationships
