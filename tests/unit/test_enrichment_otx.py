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
    OTXPulseSearchOutcome,
    get_otx_pulse_web_url,
    is_safe_otx_pagination_url,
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


# =========================================================================
# M10.4.1: OTX Pagination Edge-Case Corrections
# =========================================================================


def test_empty_page_with_next_link_finds_match_on_page_2(otx_client):
    """
    Regression Test (M10.4.1):
    When page 1 returns 0 observables but has a valid next link,
    client must continue pagination and successfully find exact match on page 2.
    """
    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"
    target = "mhsohan.site"

    page1_data = {
        "count": 50,
        "next": f"https://otx.alienvault.com/api/v1/pulses/{pulse_id}/indicators?limit=100&page=2",
        "results": [],  # Empty first page!
    }
    page2_data = {
        "count": 50,
        "next": None,
        "results": [
            {"indicator": "mhsohan.site", "type": "domain", "description": "Targeted C2 node"},
        ],
    }

    def fake_get(url, **kwargs):
        resp = MagicMock(status_code=200)
        if "page=1" in url or "page=2" not in url:
            resp.iter_content.return_value = [json.dumps(page1_data).encode("utf-8")]
        else:
            resp.iter_content.return_value = [json.dumps(page2_data).encode("utf-8")]
        return resp

    with patch("requests.get", side_effect=fake_get):
        res = otx_client.find_indicator_in_pulse(pulse_id, target, max_pages=5)
        # Must NOT prematurely exit with NOT_FOUND_EXHAUSTIVE!
        assert res.outcome == OTXPulseSearchOutcome.EXACT_MATCH_FOUND
        assert res.matched_observable is not None
        assert res.matched_observable.indicator == "mhsohan.site"
        assert res.pages_checked == 2


def test_empty_page_with_no_next_link_is_exhaustive_negative(otx_client):
    """
    Regression Test (M10.4.1):
    When a page is empty and OTX confirms next is None, exhaustive negative is valid.
    """
    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"
    target = "absent.example.org"

    page_data = {
        "count": 0,
        "next": None,
        "results": [],
    }

    mock_resp = MagicMock(status_code=200)
    mock_resp.iter_content.return_value = [json.dumps(page_data).encode("utf-8")]

    with patch("requests.get", return_value=mock_resp):
        res = otx_client.find_indicator_in_pulse(pulse_id, target)
        assert res.outcome == OTXPulseSearchOutcome.NOT_FOUND_EXHAUSTIVE
        assert res.is_complete is True
        assert res.matched_observable is None
        assert res.pages_checked == 1


def test_empty_page_followed_by_repeated_url_reports_incomplete_error(otx_client):
    """
    Regression Test (M10.4.1):
    When an empty page is followed by a repeated/cycling pagination URL,
    client must return an explicit INCOMPLETE_ERROR outcome, never a negative result.
    """
    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"
    target = "mhsohan.site"
    loop_url = f"https://otx.alienvault.com/api/v1/pulses/{pulse_id}/indicators?limit=100&page=2"

    page1_data = {
        "count": 50,
        "next": loop_url,
        "results": [],
    }
    page2_data = {
        "count": 50,
        "next": loop_url,  # Loop points to itself
        "results": [],
    }

    def fake_get(url, **kwargs):
        resp = MagicMock(status_code=200)
        if "page=1" in url:
            resp.iter_content.return_value = [json.dumps(page1_data).encode("utf-8")]
        else:
            resp.iter_content.return_value = [json.dumps(page2_data).encode("utf-8")]
        return resp

    with patch("requests.get", side_effect=fake_get):
        res = otx_client.find_indicator_in_pulse(pulse_id, target, max_pages=5)
        # Must be incomplete error, NEVER not_found_exhaustive!
        assert res.outcome == OTXPulseSearchOutcome.INCOMPLETE_ERROR
        assert res.is_complete is False
        assert "cycle detected" in res.error_message.lower()


def test_bulk_retrieval_cycle_reports_explicit_error(otx_client):
    """
    Regression Test (M10.4.1):
    Verify bulk retrieval explicitly reports pagination cycles with error message and incomplete status.
    """
    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"
    loop_url = f"https://otx.alienvault.com/api/v1/pulses/{pulse_id}/indicators?limit=100&page=1"

    loop_payload = {
        "count": 100,
        "next": loop_url,
        "results": [{"indicator": "node1.org", "type": "domain"}],
    }
    mock_resp = MagicMock(status_code=200)
    mock_resp.iter_content.return_value = [json.dumps(loop_payload).encode("utf-8")]

    with patch("requests.get", return_value=mock_resp):
        res = otx_client.get_all_pulse_indicators(pulse_id, max_pages=5)
        assert res.is_complete is False
        assert res.error_message is not None
        assert "cycle detected" in res.error_message.lower()


# =========================================================================
# M10.4: OTX Paginated Observable Retrieval & Targeted IOC Correlation
# =========================================================================


def test_is_safe_otx_pagination_url():
    """Verify pagination URL safety validator allows only official HTTPS OTX endpoints."""
    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"

    # Valid official endpoint URLs
    valid_url_1 = f"https://otx.alienvault.com/api/v1/pulses/{pulse_id}/indicators"
    valid_url_2 = f"https://otx.alienvault.com/api/v1/pulses/{pulse_id}/indicators?limit=100&page=2"
    assert is_safe_otx_pagination_url(valid_url_1, pulse_id) is True
    assert is_safe_otx_pagination_url(valid_url_2, pulse_id) is True

    # Insecure HTTP scheme
    assert (
        is_safe_otx_pagination_url(f"http://otx.alienvault.com/api/v1/pulses/{pulse_id}/indicators", pulse_id) is False
    )

    # External / third-party domain (SSRF attempt)
    assert (
        is_safe_otx_pagination_url(f"https://attacker.evil.com/api/v1/pulses/{pulse_id}/indicators", pulse_id) is False
    )

    # Mismatched pulse ID in path
    assert (
        is_safe_otx_pagination_url("https://otx.alienvault.com/api/v1/pulses/different_id/indicators", pulse_id)
        is False
    )

    # Wrong path
    assert is_safe_otx_pagination_url(f"https://otx.alienvault.com/api/v1/pulses/{pulse_id}/export", pulse_id) is False

    # None / Empty / Malformed
    assert is_safe_otx_pagination_url(None, pulse_id) is False
    assert is_safe_otx_pagination_url("", pulse_id) is False
    assert is_safe_otx_pagination_url("not_a_url", pulse_id) is False


def test_get_pulse_indicators_page_success_and_caching(otx_client):
    """Verify single page retrieval from /api/v1/pulses/{pulse_id}/indicators and in-memory caching."""
    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"
    mock_page_payload = {
        "count": 250,
        "next": f"https://otx.alienvault.com/api/v1/pulses/{pulse_id}/indicators?limit=100&page=2",
        "previous": None,
        "results": [
            {
                "indicator": "malicious1.example.org",
                "type": "domain",
                "description": "C2 node",
                "created": "2026-03-01T10:00:00",
            },
            {
                "indicator": "198.51.100.22",
                "type": "IPv4",
                "description": "Relay node",
                "created": "2026-03-01T10:05:00",
            },
        ],
    }

    mock_resp = MagicMock(status_code=200)
    mock_resp.iter_content.return_value = [json.dumps(mock_page_payload).encode("utf-8")]

    with patch("requests.get", return_value=mock_resp) as mock_get:
        page_res = otx_client.get_pulse_indicators_page(pulse_id, page=1, limit=100)
        assert page_res.success is True
        assert page_res.page_number == 1
        assert page_res.total_count == 250
        assert len(page_res.observables) == 2
        assert page_res.observables[0].indicator == "malicious1.example.org"
        assert page_res.observables[0].type == "domain"
        assert page_res.has_next is True
        assert page_res.cached is False

        mock_get.assert_called_once()
        expected_url = f"https://otx.alienvault.com/api/v1/pulses/{pulse_id}/indicators?limit=100&page=1"
        assert mock_get.call_args[0][0] == expected_url

        # Cache check
        mock_get.reset_mock()
        cached_res = otx_client.get_pulse_indicators_page(pulse_id, page=1, limit=100)
        assert cached_res.success is True
        assert cached_res.cached is True
        mock_get.assert_not_called()


def test_multipage_observable_retrieval(otx_client):
    """Verify multi-page incremental retrieval aggregates observables up to completion."""
    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"

    page1_data = {
        "count": 3,
        "next": f"https://otx.alienvault.com/api/v1/pulses/{pulse_id}/indicators?limit=2&page=2",
        "results": [
            {"indicator": "alpha.example.com", "type": "domain"},
            {"indicator": "beta.example.com", "type": "domain"},
        ],
    }
    page2_data = {
        "count": 3,
        "next": None,
        "results": [
            {"indicator": "gamma.example.com", "type": "domain"},
        ],
    }

    def fake_get(url, **kwargs):
        resp = MagicMock(status_code=200)
        if "page=1" in url or "page=2" not in url:
            resp.iter_content.return_value = [json.dumps(page1_data).encode("utf-8")]
        else:
            resp.iter_content.return_value = [json.dumps(page2_data).encode("utf-8")]
        return resp

    with patch("requests.get", side_effect=fake_get):
        res = otx_client.get_all_pulse_indicators(pulse_id, max_pages=5, limit=2)
        assert res.success is True
        assert res.total_reported_count == 3
        assert len(res.observables) == 3
        assert [o.indicator for o in res.observables] == ["alpha.example.com", "beta.example.com", "gamma.example.com"]
        assert res.pages_checked == 2
        assert res.is_complete is True


def test_exact_domain_match_on_page_2_stops_immediately(otx_client):
    """Verify targeted matching stops immediately upon finding an exact match on page 2."""
    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"
    target = "mhsohan.site"

    page1_data = {
        "count": 300,
        "next": f"https://otx.alienvault.com/api/v1/pulses/{pulse_id}/indicators?limit=100&page=2",
        "results": [{"indicator": f"noise-{i}.example.org", "type": "domain"} for i in range(100)],
    }
    page2_data = {
        "count": 300,
        "next": f"https://otx.alienvault.com/api/v1/pulses/{pulse_id}/indicators?limit=100&page=3",
        "results": [
            {"indicator": "other-node.com", "type": "domain"},
            {"indicator": "mhsohan.site", "type": "domain", "description": "Confirmed C2 domain"},
            {"indicator": "unreached-node.com", "type": "domain"},
        ],
    }

    calls: list[str] = []

    def fake_get(url, **kwargs):
        calls.append(url)
        resp = MagicMock(status_code=200)
        if "page=1" in url:
            resp.iter_content.return_value = [json.dumps(page1_data).encode("utf-8")]
        else:
            resp.iter_content.return_value = [json.dumps(page2_data).encode("utf-8")]
        return resp

    with patch("requests.get", side_effect=fake_get):
        search_res = otx_client.find_indicator_in_pulse(pulse_id, target, max_pages=10)
        assert search_res.outcome == OTXPulseSearchOutcome.EXACT_MATCH_FOUND
        assert search_res.matched_observable is not None
        assert search_res.matched_observable.indicator == "mhsohan.site"
        assert search_res.matched_observable.description == "Confirmed C2 domain"
        assert search_res.pages_checked == 2
        # Exactly 2 calls made, never called page 3!
        assert len(calls) == 2


def test_exact_match_vs_substring_match(otx_client):
    """Verify that exact matching rejects substring variations (e.g. sub.target.com != target.com)."""
    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"
    target = "target.com"

    page_data = {
        "count": 4,
        "next": None,
        "results": [
            {"indicator": "sub.target.com", "type": "domain"},
            {"indicator": "target.com.evil.org", "type": "domain"},
            {"indicator": "not-target.com", "type": "domain"},
            {"indicator": "target.company", "type": "domain"},
        ],
    }

    mock_resp = MagicMock(status_code=200)
    mock_resp.iter_content.return_value = [json.dumps(page_data).encode("utf-8")]

    with patch("requests.get", return_value=mock_resp):
        search_res = otx_client.find_indicator_in_pulse(pulse_id, target)
        # Substring matches must be rejected; exhaustive search concludes NOT_FOUND
        assert search_res.outcome == OTXPulseSearchOutcome.NOT_FOUND_EXHAUSTIVE
        assert search_res.matched_observable is None
        assert search_res.is_complete is True
        assert search_res.pages_checked == 1


def test_complete_search_with_no_match(otx_client):
    """Verify complete search across all pages reports NOT_FOUND_EXHAUSTIVE when indicator is absent."""
    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"
    target = "clean-indicator.org"

    page_data = {
        "count": 2,
        "next": None,
        "results": [
            {"indicator": "evil1.org", "type": "domain"},
            {"indicator": "evil2.org", "type": "domain"},
        ],
    }

    mock_resp = MagicMock(status_code=200)
    mock_resp.iter_content.return_value = [json.dumps(page_data).encode("utf-8")]

    with patch("requests.get", return_value=mock_resp):
        search_res = otx_client.find_indicator_in_pulse(pulse_id, target)
        assert search_res.outcome == OTXPulseSearchOutcome.NOT_FOUND_EXHAUSTIVE
        assert search_res.is_complete is True
        assert search_res.pages_checked == 1
        assert search_res.observables_retrieved == 2


def test_incomplete_search_due_to_page_budget(otx_client):
    """Verify that hitting the page safety budget reports INCOMPLETE_BUDGET, never a false negative."""
    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"
    target = "unfound-deep.org"

    # Always return has_next=True with 100 noise indicators
    def fake_get(url, **kwargs):
        page_num = 1
        if "page=" in url:
            try:
                page_num = int(url.split("page=")[1].split("&")[0])
            except Exception:
                page_num = 1
        payload = {
            "count": 1993,
            "next": f"https://otx.alienvault.com/api/v1/pulses/{pulse_id}/indicators?limit=100&page={page_num + 1}",
            "results": [{"indicator": f"noise-p{page_num}-{i}.org", "type": "domain"} for i in range(100)],
        }
        resp = MagicMock(status_code=200)
        resp.iter_content.return_value = [json.dumps(payload).encode("utf-8")]
        return resp

    with patch("requests.get", side_effect=fake_get):
        search_res = otx_client.find_indicator_in_pulse(pulse_id, target, max_pages=3)
        assert search_res.outcome == OTXPulseSearchOutcome.INCOMPLETE_BUDGET
        assert search_res.is_complete is False
        assert search_res.pages_checked == 3
        assert search_res.observables_retrieved == 300
        assert search_res.total_reported_count == 1993
        assert "page budget reached" in search_res.error_message.lower()


def test_oversized_individual_page_handled_gracefully(otx_client):
    """Verify that an individual page exceeding 512KB is rejected safely without crashing."""
    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"
    mock_resp = MagicMock(status_code=200)
    mock_resp.iter_content.return_value = [b"X" * 100000 for _ in range(7)]  # 700 KB

    with patch("requests.get", return_value=mock_resp):
        page_res = otx_client.get_pulse_indicators_page(pulse_id, page=1)
        assert page_res.success is False
        assert "exceeded safe ceiling" in page_res.error_message.lower()

        search_res = otx_client.find_indicator_in_pulse(pulse_id, "test.com")
        assert search_res.outcome == OTXPulseSearchOutcome.INCOMPLETE_ERROR


def test_repeated_pagination_url_cycle_protection(otx_client):
    """Verify cycle detection prevents infinite loops when provider returns looping next URLs."""
    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"
    loop_url = f"https://otx.alienvault.com/api/v1/pulses/{pulse_id}/indicators?limit=100&page=1"

    loop_payload = {
        "count": 100,
        "next": loop_url,  # Points back to itself!
        "results": [{"indicator": "sample.org", "type": "domain"}],
    }
    mock_resp = MagicMock(status_code=200)
    mock_resp.iter_content.return_value = [json.dumps(loop_payload).encode("utf-8")]

    with patch("requests.get", return_value=mock_resp):
        search_res = otx_client.find_indicator_in_pulse(pulse_id, "missing.org", max_pages=5)
        assert search_res.outcome == OTXPulseSearchOutcome.INCOMPLETE_ERROR
        assert "cycle detected" in search_res.error_message.lower()


def test_rate_limiting_and_timeouts_during_search(otx_client):
    """Verify HTTP 429 and timeouts during paginated search are reported as incomplete."""
    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"

    # 1. Rate Limit 429
    mock_429 = MagicMock(status_code=429)
    with patch("requests.get", return_value=mock_429):
        search_429 = otx_client.find_indicator_in_pulse(pulse_id, "test.org")
        assert search_429.outcome == OTXPulseSearchOutcome.INCOMPLETE_RATE_LIMITED
        assert search_429.is_complete is False

    otx_client.clear_cache()

    # 2. Timeout
    with patch("requests.get", side_effect=requests.exceptions.Timeout("Timeout")):
        search_timeout = otx_client.find_indicator_in_pulse(pulse_id, "test.org")
        assert search_timeout.outcome == OTXPulseSearchOutcome.INCOMPLETE_TIMEOUT
        assert search_timeout.is_complete is False


def test_no_database_writes_during_paginated_search(otx_client):
    """Verify that paginated indicators retrieval and targeted search never write to the database."""
    from intelgraph.database.repository import get_active_db_manager

    db = get_active_db_manager()
    initial_indicators = len(db.list_indicators())
    initial_relationships = len(db.get_relationships())

    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"
    payload = {
        "count": 1,
        "next": None,
        "results": [{"indicator": "test-read-only.org", "type": "domain"}],
    }
    mock_resp = MagicMock(status_code=200)
    mock_resp.iter_content.return_value = [json.dumps(payload).encode("utf-8")]

    with patch("requests.get", return_value=mock_resp):
        otx_client.get_pulse_indicators_page(pulse_id, page=1)
        otx_client.find_indicator_in_pulse(pulse_id, "test-read-only.org")
        otx_client.get_all_pulse_indicators(pulse_id, max_pages=2)

    assert len(db.list_indicators()) == initial_indicators
    assert len(db.get_relationships()) == initial_relationships


def test_distinguish_otx_authentication_and_authorization_errors(otx_client):
    """Verify client accurately distinguishes missing credentials, invalid credentials, and authorization errors."""
    pulse_id = "5f1b2c3d4e5f6a7b8c9d0e1f"

    # Case 1: Missing credentials (key is None/empty) + HTTP 403
    mock_403 = MagicMock(status_code=403)
    with (
        patch("requests.get", return_value=mock_403),
        patch("intelgraph.enrichment.otx.config.otx_api_key", None),
    ):
        res_missing = otx_client.get_pulse_indicators_page(pulse_id, page=1, api_key=None)
        assert res_missing.success is False
        assert "api key is missing" in res_missing.error_message.lower()
        assert "unauthorized" in res_missing.error_message.lower()

    # Case 2: Configured credentials + HTTP 403 (rejected/unauthorized)
    with patch("requests.get", return_value=mock_403):
        res_rejected = otx_client.get_pulse_indicators_page(pulse_id, page=1, api_key="configured-dummy-key")
        assert res_rejected.success is False
        assert "rejected" in res_rejected.error_message.lower()
        assert "unauthorized" in res_rejected.error_message.lower()

    # Case 3: HTTP 401 Invalid API Key
    mock_401 = MagicMock(status_code=401)
    with patch("requests.get", return_value=mock_401):
        res_401 = otx_client.get_pulse_indicators_page(pulse_id, page=1, api_key="bad-key")
        assert res_401.success is False
        assert "invalid or rejected api key" in res_401.error_message.lower()

    # Case 4: HTTP 404 Endpoint / Resource Not Found
    mock_404 = MagicMock(status_code=404)
    with patch("requests.get", return_value=mock_404):
        res_404 = otx_client.get_pulse_indicators_page(pulse_id, page=1)
        assert res_404.success is False
        assert "not found" in res_404.error_message.lower()
