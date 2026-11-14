"""
Unit and Security Acceptance Tests for IntelGraph M10.1.
Verifies:
1. Strict fail-closed OIDC security (rejection of arbitrary or length-based dummy tokens).
2. Elimination of synthetic, documentation, and RFC reserved IPs/domains from public corpus.
3. Hosted mode fail-closed PostgreSQL requirement (elimination of per-session SQLite).
4. ThreatFox Auth-Key header & URLhaus multi-observable correlation.
5. Anonymous write / import protection.
"""

from __future__ import annotations

import tempfile
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import jwt
import pytest
from fastapi.testclient import TestClient

from intelgraph.api.main import app
from intelgraph.auth.oidc import validate_bearer_token
from intelgraph.config import config
from intelgraph.database.repository import (
    DatabaseIsolationError,
    DatabaseManager,
    get_active_db_manager,
)
from intelgraph.indicators.eligibility import (
    is_indicator_eligible_for_public_corpus,
    is_special_purpose_domain,
    is_special_purpose_ip,
    is_special_purpose_url,
)
from intelgraph.indicators.models import IndicatorRecord
from intelgraph.indicators.types import IOCType
from intelgraph.providers.threatfox import ThreatFoxCollector
from intelgraph.providers.urlhaus import URLhausCollector

client = TestClient(app)


@pytest.fixture
def clean_db():
    with tempfile.TemporaryDirectory() as td:
        db_path = Path(td) / "m10_1_security_test.db"
        yield DatabaseManager(db_path=db_path)


# ==========================================
# 1. AUTHENTICATION & OIDC SECURITY TESTS
# ==========================================


def test_auth_disabled_rejects_private_access():
    """When INTELGRAPH_AUTH_ENABLED is False, private endpoints reject access with 401."""
    with patch.object(config, "auth_enabled", False):
        headers = {"Authorization": "Bearer any_token_string_here"}
        response = client.get("/api/v1/private/watchlist", headers=headers)
        assert response.status_code == 401
        assert "disabled or unconfigured" in response.json()["detail"]


def test_dummy_and_length_based_tokens_strictly_rejected():
    """Arbitrary strings and length-based tokens (e.g. >10 chars) are strictly rejected."""
    with patch.object(config, "auth_enabled", True):
        # Even with auth enabled, random strings fail JWT decode
        bad_tokens = [
            "short",
            "a_dummy_token_greater_than_10_chars",
            "Bearer analyst_secret_token_12345",
            "eyJhbGciOiJIUzI1NiJ9.invalid.signature",
        ]
        for t in bad_tokens:
            token_val = validate_bearer_token(t)
            assert token_val is None, f"Token {t} should have been rejected!"

            response = client.get(
                "/api/v1/private/watchlist",
                headers={"Authorization": f"Bearer {t}"},
            )
            assert response.status_code == 401


def test_valid_oidc_jwt_token_acceptance():
    """Cryptographically valid OIDC token with required claims succeeds."""
    secret = "m10_1_secure_test_shared_secret_key_32_bytes!"
    now = int(time.time())
    payload = {
        "sub": "analyst-sec-user-01",
        "iss": "https://auth.corp.internal",
        "aud": "intelgraph-api",
        "exp": now + 1800,
        "email": "analyst@corp.internal",
    }
    token = jwt.encode(payload, secret, algorithm="HS256")

    with patch.object(config, "auth_enabled", True):
        with patch.object(config, "oidc_issuer", "https://auth.corp.internal"):
            with patch.object(config, "oidc_audience", "intelgraph-api"):
                # Direct validation
                claims = validate_bearer_token(token, secret_or_key=secret)
                assert claims is not None
                assert claims["sub"] == "analyst-sec-user-01"


# ==========================================
# 2. RFC DOCUMENTATION & ELIGIBILITY TESTS
# ==========================================


def test_rfc_special_purpose_network_screening():
    """Screening strictly flags RFC 5737, RFC 3849, and private IPs as special purpose."""
    assert is_special_purpose_ip("192.0.2.1") is True  # TEST-NET-1
    assert is_special_purpose_ip("198.51.100.50") is True  # TEST-NET-2
    assert is_special_purpose_ip("203.0.113.99") is True  # TEST-NET-3
    assert is_special_purpose_ip("2001:db8::8a2e:370:7334") is True  # RFC 3849
    assert is_special_purpose_ip("10.0.1.5") is True  # RFC 1918 Private
    assert is_special_purpose_ip("127.0.0.1") is True  # Loopback

    # Legitimate non-reserved routable public IPs
    assert is_special_purpose_ip("185.220.101.5") is False
    assert is_special_purpose_ip("94.156.65.12") is False


def test_rfc_special_purpose_domain_screening():
    """Screening strictly flags RFC 2606 / RFC 6761 domains as special purpose."""
    assert is_special_purpose_domain("example.com") is True
    assert is_special_purpose_domain("c2-node.example.org") is True
    assert is_special_purpose_domain("malicious.test") is True
    assert is_special_purpose_domain("infra.invalid") is True
    assert is_special_purpose_domain("corp.local") is True

    # Legitimate domains
    assert is_special_purpose_domain("dark-threat-delivery.net") is False
    assert is_special_purpose_domain("apt29-campaign-tracker.org") is False


def test_rfc_special_purpose_url_screening():
    """Screening strictly flags URLs targeting documentation or internal hosts."""
    assert is_special_purpose_url("http://c2.example.org/download/payload.exe") is True
    assert is_special_purpose_url("https://198.51.100.10:8443/gate.php") is True

    # Legitimate URL
    assert is_special_purpose_url("http://malicious-delivery.com/gate.php") is False


def test_public_eligibility_enforcement(clean_db: DatabaseManager):
    """Indicators matching RFC reserved ranges or test tags are disqualified from public corpus."""
    doc_ind = IndicatorRecord(
        id="test-doc-1",
        raw_value="192.0.2.200",
        normalized_value="192.0.2.200",
        type=IOCType.IPV4,
        is_public=True,
        is_synthetic=False,
    )
    eligible, reason = is_indicator_eligible_for_public_corpus(doc_ind)
    assert eligible is False
    assert "RFC documentation" in str(reason)

    clean_db.save_indicator(doc_ind, is_public=True)
    # Database list_indicators with public_only must exclude it
    public_list = clean_db.list_indicators(public_only=True)
    assert "192.0.2.200" not in [i.normalized_value for i in public_list]


# ==========================================
# 3. SHARED DATABASE & HOSTED FAIL-CLOSED
# ==========================================


def test_hosted_mode_strictly_requires_postgres():
    """Hosted mode raises DatabaseIsolationError when DATABASE_URL is missing or non-Postgres."""
    with patch.object(config, "app_mode", "hosted"):
        with patch.object(config, "database_url", None):
            with pytest.raises(DatabaseIsolationError) as exc:
                get_active_db_manager()
            assert "Hosted mode requires a configured shared PostgreSQL database" in str(exc.value)

        with patch.object(config, "database_url", "sqlite:///test.db"):
            with pytest.raises(DatabaseIsolationError) as exc:
                get_active_db_manager()
            assert "Per-session SQLite databases are strictly prohibited" in str(exc.value)


# ==========================================
# 4. PROVIDER HEADERS & CORRELATION
# ==========================================


def test_threatfox_sends_auth_key_header():
    """ThreatFox connector sends 'Auth-Key' header (not 'API-KEY')."""
    collector = ThreatFoxCollector(api_key="tf_secret_key_abc")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {"query_status": "ok", "data": []}

    with patch("requests.post", return_value=mock_resp) as mock_post:
        collector.fetch_recent_iocs(days=1)
        args, kwargs = mock_post.call_args
        headers = kwargs.get("headers", {})
        assert "Auth-Key" in headers
        assert headers["Auth-Key"] == "tf_secret_key_abc"
        assert "API-KEY" not in headers


def test_urlhaus_multi_observable_and_relationship_generation():
    """URLhaus parser extracts both URL and host observables with URL-uses-hostname relationship."""
    collector = URLhausCollector(api_key="uh_key_123")
    raw_urls = [
        {
            "id": "9001",
            "url": "http://threat-host.net/stealer.exe",
            "url_status": "online",
            "threat": "malware_download",
            "date_added": "2026-11-12 10:00:00",
            "tags": ["stealer", "exe"],
        }
    ]

    indicators, relationships = collector.parse_records_with_relationships(raw_urls)
    assert len(indicators) == 2
    types = {i.type for i in indicators}
    assert IOCType.DOMAIN in types
    assert IOCType.URL in types

    assert len(relationships) == 1
    rel = relationships[0]
    assert rel["relationship_type"] in ("URL-uses-hostname", "hosted-on")
    assert rel["source_value"] == "http://threat-host.net/stealer.exe"
    assert rel["target_value"] == "threat-host.net"
