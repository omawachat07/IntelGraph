"""
IntelGraph OIDC (OpenID Connect) & JWT Token Validation Engine.
Provides production-grade validation of cryptographically signed OIDC tokens
(iss, sub, aud, exp, nbf) using PyJWT.
Strictly fails closed: arbitrary or length-based dummy tokens are never accepted.
"""

from __future__ import annotations

from typing import Any

import jwt
from jwt.exceptions import PyJWTError

from intelgraph.config import config
from intelgraph.logging_config import logger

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
        # Standard JWT must have header.payload.signature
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
