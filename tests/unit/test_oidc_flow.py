"""
Comprehensive regression test suite for IntelGraph OIDC Authorization Code Flow & Session Security.
Covers:
- PKCE S256 code challenge generation and verification
- Authorization redirect URL generation with enforced 'openid' scope
- Cryptographic state and nonce generation
- Authorization code token exchange (success and failure modes)
- ID token cryptographic signature verification, issuer, audience, and expiration checks
- Nonce replay protection
- Session creation, expiration enforcement, and invalid session rejection
- RP-initiated logout URL construction
- Fail-closed security behavior
"""

from datetime import datetime, timedelta, timezone
from unittest.mock import Mock, patch

import jwt
import pytest

from intelgraph.auth.oidc import (
    OIDCAuthenticationError,
    build_authorization_url,
    build_end_session_url,
    create_authenticated_session,
    exchange_code_for_tokens,
    generate_nonce,
    generate_pkce_pair,
    generate_state,
    is_session_valid,
    validate_bearer_token,
    validate_id_token,
)
from intelgraph.config import config


@pytest.fixture
def oidc_env():
    """Fixture providing clean OIDC configuration context."""
    with patch.object(config, "auth_enabled", True):
        with patch.object(config, "oidc_issuer", "https://auth.intelgraph.internal"):
            with patch.object(config, "oidc_client_id", "intelgraph-analyst-ui"):
                with patch.object(config, "oidc_client_secret", "test_secret_value_123"):
                    with patch.object(config, "oidc_audience", "intelgraph-analyst-ui"):
                        with patch.object(config, "oidc_redirect_uri", "http://localhost:8504/"):
                            yield


def test_oidc_generate_state_and_nonce():
    """Verify state and nonce are URL-safe with at least 32 characters of high entropy."""
    state1 = generate_state()
    state2 = generate_state()
    nonce1 = generate_nonce()
    nonce2 = generate_nonce()

    assert len(state1) >= 32
    assert len(nonce1) >= 32
    assert state1 != state2
    assert nonce1 != nonce2


def test_oidc_pkce_generation():
    """Verify PKCE S256 code_verifier and code_challenge generation."""
    verifier, challenge = generate_pkce_pair()
    assert len(verifier) >= 43
    assert len(challenge) >= 43

    # Challenge must be base64url(sha256(verifier))
    import base64
    import hashlib

    expected = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    assert challenge == expected


def test_oidc_build_authorization_url(oidc_env):
    """Verify authorization URL builds valid parameters and enforces openid scope."""
    url = build_authorization_url(
        state="test-state-value-123",
        nonce="test-nonce-value-456",
        code_challenge="test-pkce-challenge-789",
    )

    assert "https://auth.intelgraph.internal/authorize" in url
    assert "response_type=code" in url
    assert "client_id=intelgraph-analyst-ui" in url
    assert "redirect_uri=http%3A%2F%2Flocalhost%3A8504%2F" in url
    assert "state=test-state-value-123" in url
    assert "nonce=test-nonce-value-456" in url
    assert "code_challenge=test-pkce-challenge-789" in url
    assert "code_challenge_method=S256" in url
    assert "openid" in url


def test_oidc_build_authorization_url_enforces_openid_scope(oidc_env):
    """Verify 'openid' scope is prepended even if user supplies custom scope without it."""
    url = build_authorization_url(
        state="s1",
        nonce="n1",
        scope="profile email custom_role",
    )
    assert "scope=openid+profile+email+custom_role" in url


def test_oidc_build_authorization_url_fails_closed_when_disabled():
    """Verify building authorization URL fails closed when auth is disabled."""
    with patch.object(config, "auth_enabled", False):
        with pytest.raises(OIDCAuthenticationError, match="disabled"):
            build_authorization_url(state="s", nonce="n")


def test_oidc_exchange_code_for_tokens_success(oidc_env):
    """Verify successful authorization code exchange at the token endpoint."""
    mock_resp = Mock()
    mock_resp.status_code = 200
    mock_resp.json.return_value = {
        "id_token": "mock.id.token",
        "access_token": "mock.access.token",
        "expires_in": 3600,
        "token_type": "Bearer",
    }

    with patch("httpx.post", return_value=mock_resp) as mock_post:
        tokens = exchange_code_for_tokens(
            code="auth-code-xyz",
            code_verifier="pkce-verifier-123",
            redirect_uri="http://localhost:8504/",
        )
        assert tokens["id_token"] == "mock.id.token"
        assert tokens["access_token"] == "mock.access.token"

        mock_post.assert_called_once()
        _, kwargs = mock_post.call_args
        assert kwargs["data"]["grant_type"] == "authorization_code"
        assert kwargs["data"]["code"] == "auth-code-xyz"
        assert kwargs["data"]["code_verifier"] == "pkce-verifier-123"
        assert kwargs["data"]["client_id"] == "intelgraph-analyst-ui"


def test_oidc_exchange_code_for_tokens_failure(oidc_env):
    """Verify token exchange raises OIDCAuthenticationError on HTTP failure or network error."""
    # HTTP error response
    mock_err_resp = Mock()
    mock_err_resp.status_code = 400
    mock_err_resp.text = '{"error": "invalid_grant"}'

    with patch("httpx.post", return_value=mock_err_resp):
        with pytest.raises(OIDCAuthenticationError, match="Token exchange failed with HTTP 400"):
            exchange_code_for_tokens(code="bad-code")

    # Network connection failure
    with patch("httpx.post", side_effect=Exception("Connection refused")):
        with pytest.raises(OIDCAuthenticationError, match="Failed to communicate"):
            exchange_code_for_tokens(code="any-code")


def test_oidc_successful_token_validation_and_session_creation(oidc_env):
    """Verify successful token validation, claim decoding, and session creation."""
    secret = "test-secret-key-32-chars-long-12345678"
    now = datetime.now(timezone.utc)
    payload = {
        "iss": "https://auth.intelgraph.internal",
        "sub": "analyst-uuid-42",
        "aud": "intelgraph-analyst-ui",
        "exp": int((now + timedelta(hours=1)).timestamp()),
        "iat": int(now.timestamp()),
        "nonce": "secure-nonce-99",
        "preferred_username": "threat_hunter",
        "email": "hunter@intelgraph.internal",
        "roles": ["senior_analyst"],
    }
    valid_token = jwt.encode(payload, secret, algorithm="HS256")

    claims = validate_id_token(
        valid_token,
        expected_nonce="secure-nonce-99",
        secret_or_key=secret,
        algorithms=["HS256"],
    )
    assert claims is not None
    assert claims["sub"] == "analyst-uuid-42"
    assert claims["preferred_username"] == "threat_hunter"

    session = create_authenticated_session(claims, id_token=valid_token, max_age_seconds=1800)
    assert session["user_id"] == "analyst-uuid-42"
    assert session["username"] == "threat_hunter"
    assert is_session_valid(session) is True


def test_oidc_invalid_nonce_rejected(oidc_env):
    """Verify ID token is rejected when the nonce claim does not match the expected nonce."""
    secret = "test-secret-key-32-chars-long-12345678"
    now = datetime.now(timezone.utc)
    payload = {
        "iss": "https://auth.intelgraph.internal",
        "sub": "analyst-uuid-42",
        "aud": "intelgraph-analyst-ui",
        "exp": int((now + timedelta(hours=1)).timestamp()),
        "nonce": "nonce-alpha",
    }
    token = jwt.encode(payload, secret, algorithm="HS256")

    # Mismatched nonce
    claims = validate_id_token(
        token,
        expected_nonce="nonce-beta",
        secret_or_key=secret,
        algorithms=["HS256"],
    )
    assert claims is None


def test_oidc_expired_token_rejected(oidc_env):
    """Verify expired token is rejected."""
    secret = "test-secret-key-32-chars-long-12345678"
    now = datetime.now(timezone.utc)
    payload = {
        "iss": "https://auth.intelgraph.internal",
        "sub": "analyst-uuid-42",
        "aud": "intelgraph-analyst-ui",
        "exp": int((now - timedelta(minutes=10)).timestamp()),
        "nonce": "nonce-1",
    }
    expired_token = jwt.encode(payload, secret, algorithm="HS256")

    claims = validate_id_token(
        expired_token,
        expected_nonce="nonce-1",
        secret_or_key=secret,
        algorithms=["HS256"],
    )
    assert claims is None


def test_oidc_invalid_signature_rejected(oidc_env):
    """Verify token signed with an untrusted or incorrect secret is rejected."""
    secret_real = "correct-secret-key-32-chars-123456"
    secret_attacker = "malicious-secret-key-32-chars-123"
    now = datetime.now(timezone.utc)
    payload = {
        "iss": "https://auth.intelgraph.internal",
        "sub": "analyst-uuid-42",
        "aud": "intelgraph-analyst-ui",
        "exp": int((now + timedelta(hours=1)).timestamp()),
        "nonce": "nonce-1",
    }
    tampered_token = jwt.encode(payload, secret_attacker, algorithm="HS256")

    claims = validate_id_token(
        tampered_token,
        expected_nonce="nonce-1",
        secret_or_key=secret_real,
        algorithms=["HS256"],
    )
    assert claims is None


def test_oidc_wrong_issuer_rejected(oidc_env):
    """Verify token from untrusted issuer is rejected."""
    secret = "test-secret-key-32-chars-long-12345678"
    now = datetime.now(timezone.utc)
    payload = {
        "iss": "https://rogue-idp.attacker.internal",
        "sub": "analyst-uuid-42",
        "aud": "intelgraph-analyst-ui",
        "exp": int((now + timedelta(hours=1)).timestamp()),
        "nonce": "nonce-1",
    }
    token = jwt.encode(payload, secret, algorithm="HS256")

    claims = validate_id_token(
        token,
        expected_nonce="nonce-1",
        secret_or_key=secret,
        algorithms=["HS256"],
    )
    assert claims is None


def test_oidc_wrong_audience_rejected(oidc_env):
    """Verify token issued for a different audience is rejected."""
    secret = "test-secret-key-32-chars-long-12345678"
    now = datetime.now(timezone.utc)
    payload = {
        "iss": "https://auth.intelgraph.internal",
        "sub": "analyst-uuid-42",
        "aud": "unrelated-client-application",
        "exp": int((now + timedelta(hours=1)).timestamp()),
        "nonce": "nonce-1",
    }
    token = jwt.encode(payload, secret, algorithm="HS256")

    claims = validate_id_token(
        token,
        expected_nonce="nonce-1",
        secret_or_key=secret,
        algorithms=["HS256"],
    )
    assert claims is None


def test_oidc_session_expiration_enforcement():
    """Verify expired sessions and malformed session structures are invalid."""
    now = datetime.now(timezone.utc).timestamp()

    # Valid session
    valid_session = {
        "user_id": "analyst-1",
        "username": "analyst_one",
        "expires_at": now + 600,
    }
    assert is_session_valid(valid_session) is True

    # Expired session
    expired_session = {
        "user_id": "analyst-1",
        "username": "analyst_one",
        "expires_at": now - 30,
    }
    assert is_session_valid(expired_session) is False

    # Malformed session (missing user_id)
    missing_user = {
        "expires_at": now + 600,
    }
    assert is_session_valid(missing_user) is False

    # None or non-dict
    assert is_session_valid(None) is False
    assert is_session_valid({}) is False


def test_oidc_build_end_session_url(oidc_env):
    """Verify construction of provider logout URL with id_token_hint and redirect."""
    url = build_end_session_url(
        id_token="token-abc",
        post_logout_redirect_uri="http://localhost:8504/",
    )
    assert url is not None
    assert "https://auth.intelgraph.internal/protocol/openid-connect/logout" in url
    assert "id_token_hint=token-abc" in url
    assert "post_logout_redirect_uri=http%3A%2F%2Flocalhost%3A8504%2F" in url


def test_oidc_fail_closed_without_keys(oidc_env):
    """Verify validate_bearer_token fails closed if no secret or JWKS URI is configured."""
    with patch.object(config, "oidc_jwks_uri", None):
        res = validate_bearer_token("header.payload.signature")
        assert res is None
