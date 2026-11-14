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
    response = client.get("/api/v1/stix/export")
    assert response.status_code == 200
    bundle = response.json()
    assert bundle["type"] == "bundle"
    assert "objects" in bundle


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
