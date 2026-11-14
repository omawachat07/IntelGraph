"""
Unit tests for IntelGraph Public REST API.
Verifies health, indicator lookup, 404 warning messages, RFC syntax errors,
STIX 2.1 export, and Bearer authentication for private endpoints.
"""

import time
from unittest.mock import patch

import jwt
from fastapi.testclient import TestClient

from intelgraph.api.main import app
from intelgraph.config import config

client = TestClient(app)


def test_api_health():
    """Verify GET /api/v1/health returns 200 OK and valid health report."""
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert "app_version" in data


def test_api_sources():
    """Verify GET /api/v1/sources returns list of registered providers."""
    response = client.get("/api/v1/sources")
    assert response.status_code == 200
    data = response.json()
    assert isinstance(data, list)
    assert len(data) >= 2


def test_api_invalid_indicator_syntax():
    """Verify RFC invalid indicator returns 400 Bad Request."""
    response = client.get("/api/v1/indicators/ipv4/999.100.500.1")
    assert response.status_code == 400
    assert "Invalid indicator syntax" in response.json()["detail"]


def test_api_indicator_not_found_with_caveat():
    """Verify indicator not found returns 404 with explicit caveat."""
    response = client.get("/api/v1/indicators/domain/non-existent-clean-domain.example.com")
    assert response.status_code == 404
    detail = response.json()["detail"]
    assert "No intelligence found" in detail["message"]
    assert "does not guarantee the indicator is safe" in detail["caveat"]


def test_api_private_endpoint_requires_auth():
    """Verify private endpoints return 401 Unauthorized without valid OIDC authentication."""
    response = client.get("/api/v1/private/watchlist")
    assert response.status_code == 401


def test_api_private_endpoint_rejects_dummy_bearer_token():
    """Verify arbitrary or length-based dummy tokens are strictly rejected."""
    headers = {"Authorization": "Bearer test_secret_token_12345"}
    response = client.get("/api/v1/private/watchlist", headers=headers)
    assert response.status_code == 401


def test_api_private_endpoint_with_valid_oidc_token():
    """Verify private endpoint succeeds with valid cryptographically signed OIDC token."""
    mock_secret = "test-oidc-signing-key-32-chars-long!"
    now = int(time.time())
    payload = {
        "sub": "analyst-uuid-99",
        "iss": "https://auth.intelgraph.internal",
        "aud": "intelgraph-api",
        "exp": now + 3600,
        "email": "analyst@intelgraph.internal",
    }
    valid_jwt = jwt.encode(payload, mock_secret, algorithm="HS256")

    with patch.object(config, "auth_enabled", True):
        with patch.object(config, "oidc_issuer", "https://auth.intelgraph.internal"):
            with patch.object(config, "oidc_audience", "intelgraph-api"):
                with patch(
                    "intelgraph.api.main.validate_bearer_token",
                    return_value={"sub": "analyst-uuid-99"},
                ):
                    headers = {"Authorization": f"Bearer {valid_jwt}"}
                    response = client.get("/api/v1/private/watchlist", headers=headers)
                    assert response.status_code == 200
                    assert isinstance(response.json(), list)


def test_api_stix_export():
    """Verify GET /api/v1/stix/export returns valid STIX 2.1 bundle structure."""
    response = client.get("/api/v1/stix/export?limit=10")
    assert response.status_code == 200
    bundle = response.json()
    assert bundle["type"] == "bundle"
    assert "objects" in bundle


def test_api_sources_and_relationships_enforce_type_consistency():
    """Verify /sources and /relationships endpoints strictly reject type parameter mismatches."""
    # IPv4 indicator passed to /domain/ route
    res_sources = client.get("/api/v1/indicators/domain/198.51.100.1/sources")
    assert res_sources.status_code == 400
    assert "does not match path parameter 'domain'" in res_sources.json()["detail"]

    # Domain indicator passed to /ipv4/ route
    res_rels = client.get("/api/v1/indicators/ipv4/malware-c2.example.com/relationships")
    assert res_rels.status_code == 400
    assert "does not match path parameter 'ipv4'" in res_rels.json()["detail"]

    # Invalid syntax returns 400
    res_bad = client.get("/api/v1/indicators/auto/not_a_valid_ioc_###/sources")
    assert res_bad.status_code == 400
    assert "Invalid indicator syntax" in res_bad.json()["detail"]


def test_api_stix_export_exceeding_1000_indicators():
    """Verify STIX export allows exporting more than 1,000 indicators without an artificial 500 cap."""
    from datetime import datetime, timezone
    from unittest.mock import Mock

    from intelgraph.api.main import get_db
    from intelgraph.indicators.models import IndicatorRecord, IOCType

    mock_db = Mock()
    now = datetime.now(timezone.utc)
    mock_indicators = [
        IndicatorRecord(
            id=f"ind-{i}",
            type=IOCType.IPV4,
            raw_value=f"198.51.100.{i % 250 + 1}",
            normalized_value=f"198.51.100.{i % 250 + 1}",
            created_at=now,
        )
        for i in range(1250)
    ]
    mock_db.count_indicators.return_value = 1250
    mock_db.list_indicators.return_value = mock_indicators
    mock_db.get_relationships.return_value = []

    app.dependency_overrides[get_db] = lambda: mock_db
    try:
        response = client.get("/api/v1/stix/export?limit=1250")
        assert response.status_code == 200
        bundle = response.json()
        assert bundle["type"] == "bundle"
        exported_indicators = [o for o in bundle["objects"] if o["type"] == "indicator"]
        assert len(exported_indicators) == 1250
        mock_db.list_indicators.assert_called_once_with(limit=1250, public_only=True, include_synthetic=False)
    finally:
        app.dependency_overrides.clear()


def test_api_stix_export_default_fetches_full_corpus():
    """Verify omitting the limit parameter exports the complete eligible public corpus."""
    from datetime import datetime, timezone
    from unittest.mock import Mock

    from intelgraph.api.main import get_db
    from intelgraph.indicators.models import IndicatorRecord, IOCType

    mock_db = Mock()
    now = datetime.now(timezone.utc)
    mock_indicators = [
        IndicatorRecord(
            id=f"ind-{i}",
            type=IOCType.DOMAIN,
            raw_value=f"c2-{i}.example.org",
            normalized_value=f"c2-{i}.example.org",
            created_at=now,
        )
        for i in range(1920)
    ]
    mock_db.count_indicators.return_value = 1920
    mock_db.list_indicators.return_value = mock_indicators
    mock_db.get_relationships.return_value = []

    app.dependency_overrides[get_db] = lambda: mock_db
    try:
        response = client.get("/api/v1/stix/export")
        assert response.status_code == 200
        bundle = response.json()
        assert bundle["type"] == "bundle"
        mock_db.count_indicators.assert_called_once_with(public_only=True)
        mock_db.list_indicators.assert_called_once_with(limit=1920, public_only=True, include_synthetic=False)
    finally:
        app.dependency_overrides.clear()


def test_api_cors_origins_configured():
    """Verify CORS middleware is configured with explicit allowlist and not wildcard origin."""
    assert "*" not in config.cors_origins
    assert "http://localhost:8504" in config.cors_origins


def test_api_documentation_routes_disabled():
    """Verify all OpenAPI, Swagger, and ReDoc documentation endpoints return 404 Not Found."""
    disabled_routes = [
        "/docs",
        "/redoc",
        "/openapi.json",
        "/api/v1/docs",
        "/api/v1/redoc",
        "/api/v1/openapi.json",
    ]
    for route in disabled_routes:
        res = client.get(route)
        assert res.status_code == 404, f"Route {route} was expected to return 404, got {res.status_code}"


def test_api_sources_rejects_indicator_type_mismatch():
    """Source provenance endpoint must enforce the requested IOC type."""
    response = client.get("/api/v1/indicators/domain/192.0.2.1/sources")
    assert response.status_code == 400
    assert "does not match path parameter" in response.json()["detail"]


def test_api_relationships_rejects_indicator_type_mismatch():
    """Relationship endpoint must enforce the requested IOC type."""
    response = client.get("/api/v1/indicators/domain/192.0.2.1/relationships")
    assert response.status_code == 400
    assert "does not match path parameter" in response.json()["detail"]
