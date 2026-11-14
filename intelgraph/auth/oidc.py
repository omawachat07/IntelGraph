"""
IntelGraph OIDC (OpenID Connect) & JWT Token Validation Engine.
Provides production-grade implementation of the OIDC Authorization Code Flow with PKCE (S256),
cryptographic token validation (iss, sub, aud, exp, nbf, nonce) via PyJWT/JWKS, secure session
creation, session expiration enforcement, and provider logout integration.
Strictly fails closed: arbitrary or length-based dummy tokens are never accepted.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from jwt.exceptions import PyJWTError

from intelgraph.config import config
from intelgraph.logging_config import logger


class OIDCAuthenticationError(Exception):
    """Raised when an OIDC flow operation or cryptographic validation fails."""


# Cached PyJWKClient instance for remote JWKS discovery
_jwks_client: jwt.PyJWKClient | None = None


def get_jwks_client() -> jwt.PyJWKClient | None:
    """Retrieve or initialize PyJWKClient if jwks_uri is configured."""
    global _jwks_client
    if not config.oidc_jwks_uri:
        return None
    if _jwks_client is None or _jwks_client.uri != config.oidc_jwks_uri:
        try:
            _jwks_client = jwt.PyJWKClient(config.oidc_jwks_uri, cache_keys=True, max_cached_keys=16)
        except Exception as e:
            logger.error(f"Failed to initialize JWKS client for {config.oidc_jwks_uri}: {e}")
            _jwks_client = None
    return _jwks_client


def generate_state() -> str:
    """Generate a cryptographically secure, URL-safe random state parameter for CSRF mitigation."""
    return secrets.token_urlsafe(32)


def generate_nonce() -> str:
    """Generate a cryptographically secure, URL-safe random nonce for replay attack prevention."""
    return secrets.token_urlsafe(32)


def generate_pkce_pair() -> tuple[str, str]:
    """
    Generate PKCE code_verifier and code_challenge using SHA-256 (S256 method).

    Returns:
        tuple[str, str]: (code_verifier, code_challenge)
    """
    code_verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return code_verifier, code_challenge


def build_authorization_url(
    state: str,
    nonce: str,
    code_challenge: str | None = None,
    redirect_uri: str | None = None,
    scope: str = "openid profile email",
) -> str:
    """
    Build the full OIDC authorization redirect URL with state, nonce, and PKCE parameters.

    Raises:
        OIDCAuthenticationError: If auth is disabled, or required endpoints/client_id are unset.
    """
    if not config.auth_enabled:
        raise OIDCAuthenticationError("OIDC authentication is disabled in configuration.")

    endpoint = config.oidc_authorization_endpoint or (
        f"{config.oidc_issuer.rstrip('/')}/authorize" if config.oidc_issuer else None
    )
    if not endpoint:
        raise OIDCAuthenticationError("OIDC authorization endpoint is not configured.")
    if not config.oidc_client_id:
        raise OIDCAuthenticationError("OIDC client_id is not configured.")

    # Strictly enforce inclusion of the 'openid' scope
    scopes = scope.split()
    if "openid" not in scopes:
        scopes.insert(0, "openid")
    enforced_scope = " ".join(scopes)

    effective_redirect = redirect_uri or config.oidc_redirect_uri
    if not effective_redirect:
        raise OIDCAuthenticationError("OIDC redirect_uri must be specified.")

    params: dict[str, str] = {
        "response_type": "code",
        "client_id": config.oidc_client_id,
        "redirect_uri": effective_redirect,
        "scope": enforced_scope,
        "state": state,
        "nonce": nonce,
    }

    if code_challenge:
        params["code_challenge"] = code_challenge
        params["code_challenge_method"] = "S256"

    delimiter = "&" if "?" in endpoint else "?"
    return f"{endpoint}{delimiter}{urlencode(params)}"


def exchange_code_for_tokens(
    code: str,
    code_verifier: str | None = None,
    redirect_uri: str | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """
    Exchange an authorization code for ID and Access tokens at the OIDC token endpoint.

    Raises:
        OIDCAuthenticationError: If exchange fails or returns invalid/unsuccessful payload.
    """
    if not config.auth_enabled:
        raise OIDCAuthenticationError("OIDC authentication is disabled.")

    endpoint = config.oidc_token_endpoint or (
        f"{config.oidc_issuer.rstrip('/')}/oauth/token" if config.oidc_issuer else None
    )
    if not endpoint:
        raise OIDCAuthenticationError("OIDC token endpoint is not configured.")
    if not config.oidc_client_id:
        raise OIDCAuthenticationError("OIDC client_id is not configured.")

    effective_redirect = redirect_uri or config.oidc_redirect_uri
    if not effective_redirect:
        raise OIDCAuthenticationError("OIDC redirect_uri is required for code exchange.")

    payload: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": effective_redirect,
        "client_id": config.oidc_client_id,
    }
    if config.oidc_client_secret:
        payload["client_secret"] = config.oidc_client_secret
    if code_verifier:
        payload["code_verifier"] = code_verifier

    headers = {"Accept": "application/json"}
    try:
        response = httpx.post(endpoint, data=payload, headers=headers, timeout=timeout)
    except Exception as e:
        logger.error(f"Failed to communicate with OIDC token endpoint ({endpoint}): {e}")
        raise OIDCAuthenticationError(f"Failed to communicate with OIDC token endpoint: {e}") from e

    if response.status_code != 200:
        logger.error(f"OIDC token exchange failed (HTTP {response.status_code}): {response.text}")
        raise OIDCAuthenticationError(f"Token exchange failed with HTTP {response.status_code}")

    try:
        tokens = response.json()
    except Exception as e:
        raise OIDCAuthenticationError(f"Invalid JSON returned from token endpoint: {e}") from e

    if not isinstance(tokens, dict):
        raise OIDCAuthenticationError("Token response must be a JSON object.")

    return tokens


def validate_bearer_token(
    token: str,
    secret_or_key: str | bytes | None = None,
    algorithms: list[str] | None = None,
) -> dict[str, Any] | None:
    """
    Validate an OIDC JWT Bearer token against configured identity provider parameters.

    Returns:
        dict[str, Any] of token claims (including 'sub') if valid, or None if rejected.
    """
    if not config.auth_enabled:
        return None

    clean_token = token.strip()
    if not clean_token or clean_token.count(".") != 2:
        return None

    allowed_algs = algorithms or ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "HS256"]

    # Decode options
    req_fields: list[str] = ["exp", "sub"]
    if config.oidc_issuer:
        req_fields.append("iss")
    expected_aud = config.oidc_audience or config.oidc_client_id
    if expected_aud:
        req_fields.append("aud")

    options: dict[str, Any] = {
        "verify_signature": True,
        "require": req_fields,
        "verify_exp": True,
    }

    kwargs: dict[str, Any] = {
        "options": options,
        "algorithms": allowed_algs,
    }

    if config.oidc_issuer:
        kwargs["issuer"] = config.oidc_issuer

    if expected_aud:
        kwargs["audience"] = expected_aud

    # 1. Verification with explicitly supplied secret/key (e.g. tests or pre-shared key)
    if secret_or_key:
        try:
            claims = jwt.decode(clean_token, key=secret_or_key, **kwargs)
            return claims
        except PyJWTError as e:
            logger.warning(f"OIDC validation failed with secret/key: {e}")
            return None

    # 2. Verification via OIDC JWKS endpoint
    jwks_client = get_jwks_client()
    if jwks_client:
        try:
            signing_key = jwks_client.get_signing_key_from_jwt(clean_token)
            claims = jwt.decode(clean_token, key=signing_key.key, **kwargs)
            return claims
        except PyJWTError as e:
            logger.warning(f"OIDC token signature or claims verification failed via JWKS: {e}")
            return None
        except Exception as e:
            logger.error(f"Unexpected error during JWKS token verification: {e}")
            return None

    logger.warning("OIDC authentication is enabled, but neither oidc_jwks_uri nor validation key is configured.")
    return None


def validate_id_token(
    id_token: str,
    expected_nonce: str | None = None,
    secret_or_key: str | bytes | None = None,
    algorithms: list[str] | None = None,
) -> dict[str, Any] | None:
    """
    Validate an OIDC ID token, verifying signature, claims, expiration, and expected nonce.

    Returns:
        dict[str, Any] of token claims if valid, or None if rejected.
    """
    claims = validate_bearer_token(id_token, secret_or_key=secret_or_key, algorithms=algorithms)
    if not claims:
        return None

    if expected_nonce is not None:
        token_nonce = claims.get("nonce")
        if not token_nonce or token_nonce != expected_nonce:
            logger.warning("OIDC ID token nonce mismatch or missing.")
            return None

    return claims


def create_authenticated_session(
    claims: dict[str, Any],
    id_token: str | None = None,
    max_age_seconds: int = 3600,
) -> dict[str, Any]:
    """
    Construct a secure session dictionary with claims, subject identifier, and expiration timestamp.
    """
    now = datetime.now(timezone.utc).timestamp()
    claim_exp = claims.get("exp")
    expires_at = min(claim_exp, now + max_age_seconds) if claim_exp else (now + max_age_seconds)

    username = (
        claims.get("preferred_username") or claims.get("name") or claims.get("email") or claims.get("sub", "analyst")
    )

    return {
        "user_id": str(claims.get("sub", "")),
        "username": str(username),
        "email": claims.get("email"),
        "roles": claims.get("roles") or claims.get("groups") or ["analyst"],
        "claims": claims,
        "id_token": id_token,
        "issued_at": now,
        "expires_at": expires_at,
    }


def is_session_valid(session: dict[str, Any] | None) -> bool:
    """
    Verify whether an analyst session exists, has a valid subject, and has not expired.
    """
    if not session or not isinstance(session, dict):
        return False
    if not session.get("user_id"):
        return False
    expires_at = session.get("expires_at")
    if not isinstance(expires_at, (int, float)):
        return False
    now = datetime.now(timezone.utc).timestamp()
    return now < expires_at


def build_end_session_url(
    id_token: str | None = None,
    post_logout_redirect_uri: str | None = None,
) -> str | None:
    """
    Build the provider RP-Initiated Logout URL if configured.
    """
    endpoint = config.oidc_end_session_endpoint
    if not endpoint and config.oidc_issuer:
        endpoint = f"{config.oidc_issuer.rstrip('/')}/protocol/openid-connect/logout"
    if not endpoint:
        return None

    params: dict[str, str] = {}
    if id_token:
        params["id_token_hint"] = id_token
    if post_logout_redirect_uri:
        params["post_logout_redirect_uri"] = post_logout_redirect_uri

    if params:
        delimiter = "&" if "?" in endpoint else "?"
        return f"{endpoint}{delimiter}{urlencode(params)}"
    return endpoint
