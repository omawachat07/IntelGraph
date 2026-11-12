"""
Unit tests for IntelGraph Public REST API.
Verifies health, indicator lookup, 404 warning messages, RFC syntax errors,
STIX 2.1 export, and Bearer authentication for private endpoints.
"""

from fastapi.testclient import TestClient

from intelgraph.api.main import app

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
    """Verify private endpoints return 401 Unauthorized without Bearer token."""
    response = client.get("/api/v1/private/watchlist")
    assert response.status_code == 401
    assert "Authentication required" in response.json()["detail"]


def test_api_private_endpoint_with_auth():
    """Verify private endpoint succeeds with valid Bearer token."""
    headers = {"Authorization": "Bearer test_secret_token_12345"}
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
