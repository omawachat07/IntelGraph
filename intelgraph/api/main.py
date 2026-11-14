"""
IntelGraph Public REST API & OpenAPI Engine.
Provides high-performance, strictly validated REST endpoints for threat intelligence lookup,
provenance exploration, STIX 2.1 export, and authenticated private analyst workflows.
"""

from datetime import datetime, timezone
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from intelgraph.auth.oidc import validate_bearer_token
from intelgraph.config import config
from intelgraph.database.repository import DatabaseManager, get_active_db_manager
from intelgraph.health import check_health
from intelgraph.indicators.types import detect_and_normalize_ioc
from intelgraph.logging_config import logger
from intelgraph.providers.registry import provider_registry
from intelgraph.scoring.model import confidence_scorer
from intelgraph.stix.exporter import STIXExporter, filter_relationships_for_indicator_scope
from intelgraph.stix.validator import stix_validator


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


app = FastAPI(
    title="IntelGraph Threat Intelligence & Infrastructure Explorer API",
    version=config.app_version,
    description="Internal REST API for threat intelligence lookup and STIX 2.1 export.",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

cors_origins_list = (
    [origin.strip() for origin in config.cors_allowed_origins.split(",") if origin.strip()]
    if config.cors_allowed_origins
    else config.cors_origins
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


# --- Dependency Injection ---


def get_db() -> DatabaseManager:
    return get_active_db_manager()


def get_current_user_id(authorization: str | None = Header(default=None)) -> str:
    """Verify OIDC Bearer token for private authenticated endpoints."""
    if not config.auth_enabled:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication is disabled or unconfigured on this instance (INTELGRAPH_AUTH_ENABLED is False).",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not authorization:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Provide 'Authorization: Bearer <oidc_jwt_token>' header.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    parts = authorization.split()
    if len(parts) != 2 or parts[0].lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authorization scheme. Use 'Bearer <oidc_jwt_token>'.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = parts[1].strip()
    claims = validate_bearer_token(token)
    if not claims or "sub" not in claims:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or untrusted OIDC token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return str(claims["sub"])


# --- Response Models ---


class HealthResponse(BaseModel):
    status: str
    app_version: str
    environment: str
    database_connected: bool
    checked_at: str


class IndicatorResponse(BaseModel):
    id: str
    raw_value: str
    normalized_value: str
    type: str
    first_seen: str | None = None
    last_seen: str | None = None
    observation_count: int
    evidence_score: float
    evidence_tier: str
    tags: list[str] = Field(default_factory=list)
    is_public: bool
    notice: str = "Evidence confidence reflects corroboration and does not represent probability of maliciousness."


class SourceObservationResponse(BaseModel):
    id: str | None
    source_name: str
    source_ref: str | None = None
    source_reliability: float | None = None
    observed_time: str | None = None
    evidence_description: str | None = None
    data_classification: str = "TLP:CLEAR"


class RelationshipResponse(BaseModel):
    id: str
    source_value: str
    source_type: str
    target_value: str
    target_type: str
    relationship_type: str
    association_class: str
    confidence: float
    description: str | None = None


# --- Public Read-Only Endpoints ---


@app.get("/api/v1/health", response_model=HealthResponse, tags=["System Health"])
def api_health() -> HealthResponse:
    """Run pre-flight health check across storage and database connectivity."""
    h = check_health()
    details = h.get("details", {})
    return HealthResponse(
        status=h["status"],
        app_version=config.app_version,
        environment=config.env,
        database_connected=details.get("database_connected", False),
        checked_at=utc_now().isoformat(),
    )


@app.get(
    "/api/v1/indicators/{indicator_type}/{indicator_value}",
    response_model=IndicatorResponse,
    tags=["Public Threat Lookup"],
)
def get_indicator(
    indicator_type: str,
    indicator_value: str,
    db: DatabaseManager = Depends(get_db),
) -> IndicatorResponse:
    """
    Search and evaluate a threat indicator by type and normalized value.
    Publicly accessible without authentication.
    """
    clean_val = indicator_value.strip()
    is_valid, normalized, ioc_type, err = detect_and_normalize_ioc(clean_val)
    if not is_valid or not normalized or not ioc_type:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid indicator syntax: {err or 'RFC normalization rejected value.'}",
        )

    # Enforce type match if specific type passed in route
    if indicator_type.lower() != "auto" and indicator_type.lower() != ioc_type.value:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Detected indicator type is '{ioc_type.value}', does not match path parameter '{indicator_type}'.",
        )

    # Public-only query boundary
    ind = db.get_indicator_by_value(normalized, ioc_type=ioc_type, public_only=True)
    if not ind:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "message": f"No intelligence found matching '{clean_val}' in indexed public feeds.",
                "caveat": "Absence of intelligence in currently indexed sources does not guarantee the indicator is safe or benign.",
            },
        )

    assessment = confidence_scorer.calculate_score(ind)

    return IndicatorResponse(
        id=ind.id or "",
        raw_value=ind.raw_value,
        normalized_value=ind.normalized_value,
        type=ind.type.value,
        first_seen=ind.first_seen.isoformat() if ind.first_seen else None,
        last_seen=ind.last_seen.isoformat() if ind.last_seen else None,
        observation_count=ind.observation_count,
        evidence_score=round(assessment.score, 1),
        evidence_tier=assessment.rating_tier,
        tags=ind.tags,
        is_public=ind.is_public,
    )


@app.get(
    "/api/v1/indicators/{indicator_type}/{indicator_value}/sources",
    response_model=list[SourceObservationResponse],
    tags=["Public Threat Lookup"],
)
def get_indicator_sources(
    indicator_type: str,
    indicator_value: str,
    db: DatabaseManager = Depends(get_db),
) -> list[SourceObservationResponse]:
    """Retrieve all provenance observations for an indicator from public sources."""
    clean_val = indicator_value.strip()
    is_valid, normalized, ioc_type, err = detect_and_normalize_ioc(clean_val)
    if not is_valid or not normalized or not ioc_type:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid indicator syntax: {err or 'RFC normalization rejected value.'}",
        )

    # Enforce type match if specific type passed in route
    if indicator_type.lower() != "auto" and indicator_type.lower() != ioc_type.value:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Detected indicator type is '{ioc_type.value}', does not match path parameter '{indicator_type}'.",
        )

    ind = db.get_indicator_by_value(normalized, ioc_type=ioc_type, public_only=True)
    if not ind:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Indicator not found.")

    return [
        SourceObservationResponse(
            id=obs.id,
            source_name=obs.source_name,
            source_ref=obs.source_ref,
            source_reliability=obs.source_reliability,
            observed_time=obs.observed_time.isoformat() if obs.observed_time else None,
            evidence_description=obs.evidence_description,
            data_classification=obs.data_classification,
        )
        for obs in ind.observations
        if obs.is_public
    ]


@app.get(
    "/api/v1/indicators/{indicator_type}/{indicator_value}/relationships",
    response_model=list[RelationshipResponse],
    tags=["Public Threat Lookup"],
)
def get_indicator_relationships(
    indicator_type: str,
    indicator_value: str,
    db: DatabaseManager = Depends(get_db),
) -> list[RelationshipResponse]:
    """Retrieve connected infrastructure relationships for an indicator from public intelligence."""
    clean_val = indicator_value.strip()
    is_valid, normalized, ioc_type, err = detect_and_normalize_ioc(clean_val)
    if not is_valid or not normalized or not ioc_type:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid indicator syntax: {err or 'RFC normalization rejected value.'}",
        )

    # Enforce type match if specific type passed in route
    if indicator_type.lower() != "auto" and indicator_type.lower() != ioc_type.value:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Detected indicator type is '{ioc_type.value}', does not match path parameter '{indicator_type}'.",
        )

    ind = db.get_indicator_by_value(normalized, ioc_type=ioc_type, public_only=True)
    if not ind or not ind.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Indicator not found.")

    rels = db.get_relationships(indicator_id=ind.id, public_only=True)
    return [
        RelationshipResponse(
            id=r["id"],
            source_value=r["source_value"],
            source_type=r["source_type"],
            target_value=r["target_value"],
            target_type=r["target_type"],
            relationship_type=r["relationship_type"],
            association_class=r["association_class"],
            confidence=r["confidence"],
            description=r.get("description"),
        )
        for r in rels
    ]


@app.get("/api/v1/sources", tags=["Sources & Providers"])
def list_public_sources(db: DatabaseManager = Depends(get_db)) -> list[dict[str, Any]]:
    """List all registered threat intelligence providers, licensing status, and sync checkpoints."""
    return provider_registry.get_public_sources_summary(db=db)


@app.get("/api/v1/feeds/status", tags=["Sources & Providers"])
def get_feed_sync_status(db: DatabaseManager = Depends(get_db)) -> list[dict[str, Any]]:
    """Retrieve real-time synchronization checkpoints for all threat feeds."""
    return db.list_all_feed_statuses()


@app.get("/api/v1/stix/export", tags=["STIX 2.1 Export"])
def export_stix_bundle(
    limit: int | None = Query(
        default=None,
        ge=1,
        description="Maximum indicators to export. Defaults to full public corpus.",
    ),
    db: DatabaseManager = Depends(get_db),
) -> dict[str, Any]:
    """Export public threat intelligence in OASIS STIX 2.1 JSON bundle format."""
    if limit is not None:
        indicators = db.list_indicators(limit=limit, public_only=True, include_synthetic=False)
    else:
        # Fetch the full eligible public corpus in bounded pages; never silently truncate.
        page_size = 500
        indicators = []
        offset = 0
        while True:
            page = db.list_indicators(
                limit=page_size,
                offset=offset,
                public_only=True,
                include_synthetic=False,
            )
            indicators.extend(page)
            if len(page) < page_size:
                break
            offset += page_size

    relationships = db.get_relationships(public_only=True, include_synthetic=False)

    scoped_relationships = filter_relationships_for_indicator_scope(indicators, relationships)

    exporter = STIXExporter()
    bundle, serialized, _ = exporter.export_indicators(
        indicators=indicators,
        relationships=scoped_relationships,
        bundle_name="api_export.json",
    )

    # Validate STIX 2.1 bundle before returning
    val_report = stix_validator.validate_bundle(serialized)
    if not val_report.is_valid:
        logger.error(f"API STIX export failed validation: {val_report.errors}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "message": "Generated STIX 2.1 bundle failed specification validation.",
                "errors": val_report.errors,
            },
        )

    import json

    data = json.loads(serialized)
    if "objects" not in data:
        data["objects"] = []
    return data


# --- Authenticated Private Endpoints ---


@app.get("/api/v1/private/watchlist", tags=["Private Workspace"])
def get_user_watchlist(
    user_id: str = Depends(get_current_user_id),
    db: DatabaseManager = Depends(get_db),
) -> list[dict[str, Any]]:
    """Retrieve saved indicators for the authenticated user."""
    return db.get_saved_indicators(user_id=user_id)


@app.get("/api/v1/private/imports", tags=["Private Workspace"])
def get_user_imports(
    user_id: str = Depends(get_current_user_id),
    db: DatabaseManager = Depends(get_db),
) -> list[dict[str, Any]]:
    """List historical private imports performed by the authenticated user."""
    return db.get_import_history(limit=50, owner_id=user_id)
