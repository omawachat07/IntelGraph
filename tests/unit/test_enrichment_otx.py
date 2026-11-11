"""
Unit tests for AlienVault OTX read-only enrichment adapter.
Tests endpoint mapping, response parsing, 512KB payload ceiling, caching, and error handling with mocks.
"""

import json
from unittest.mock import MagicMock, patch

import pytest
import requests

from intelgraph.enrichment.otx import AlienVaultOTXClient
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
        otx_client.get_endpoint_url(IOCType.SHA256, "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
        == "https://otx.alienvault.com/api/v1/indicators/file/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f/general"
    )


def test_successful_otx_query_parsing(otx_client):
    mock_payload = {
        "pulse_info": {
            "count": 2,
            "pulses": [
                {
                    "name": "Cobalt Strike C2 Campaign",
                    "tags": ["c2", "cobalt-strike"],
                    "malware_families": [{"display_name": "CobaltStrike"}],
                    "adversary": "APT29",
                },
                {
                    "name": "Phishing Infrastructure",
                    "tags": ["phish"],
                    "malware_families": ["QakBot"],
                    "adversary": "TA505",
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
    # Simulate oversized response payload exceeding 512 KB
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.iter_content.return_value = [b"A" * 100000 for _ in range(7)]  # 700 KB

    with patch("requests.get", return_value=mock_resp):
        res = otx_client.query_indicator(IOCType.DOMAIN, "large.example.com")
        assert res.success is False
        assert "exceeded safe ceiling" in res.error_message.lower()
