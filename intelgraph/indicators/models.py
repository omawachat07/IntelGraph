"""
Pydantic Data Models for Threat Intelligence Indicators, Provenance, and User Workspaces.
Ensures rigorous typing, validation, public/private domain segregation, and forensic traceability.
"""

from datetime import datetime, timezone

from pydantic import BaseModel, Field

from intelgraph.indicators.types import IOCType


def utc_now() -> datetime:
    """Current UTC timestamp."""
    return datetime.now(timezone.utc)


class Observation(BaseModel):
    """An individual recorded observation of an indicator with provenance."""

    id: str | None = None
    indicator_id: str | None = None
    source_name: str = Field(..., min_length=1, description="Name of reporting source")
    source_ref: str | None = Field(None, description="External reference URL, feed name, or ticket")
    source_reliability: float | None = Field(
        None, ge=0.0, le=1.0, description="Source reliability score (0.0 - 1.0), or None if unassessed / unknown"
    )
    observed_time: datetime | None = Field(
        None, description="When the source reported observing the indicator (UTC), or None if unavailable"
    )
    raw_observed_time: str | None = Field(
        None, description="Original verbatim timestamp string supplied by the source feed"
    )
    ingested_at: datetime = Field(default_factory=utc_now, description="When IntelGraph ingested this observation")
    evidence_description: str | None = Field(None, description="Context, payload, or observation note")
    raw_payload: str | None = Field(None, description="Raw feed line or original payload")
    is_synthetic: bool = False
    is_public: bool = True
    owner_id: str | None = None
    provider_id: str | None = None
    data_classification: str = "TLP:CLEAR"
    expiration_time: datetime | None = None
    is_revoked: bool = False


class IndicatorRecord(BaseModel):
    """Normalized indicator entity preserving forensic origin and metadata."""

    id: str | None = None
    raw_value: str = Field(..., description="Original raw indicator text before normalization")
    normalized_value: str = Field(..., description="Normalized canonical indicator value")
    type: IOCType
    first_seen: datetime | None = Field(
        None, description="Earliest known observation timestamp, or None if no timestamps reported"
    )
    last_seen: datetime | None = Field(
        None, description="Latest known observation timestamp, or None if no timestamps reported"
    )
    created_at: datetime = Field(
        default_factory=utc_now, description="Internal record creation timestamp in IntelGraph"
    )
    observation_count: int = 1
    confidence_score: float = Field(default=50.0, ge=0.0, le=100.0)
    asserted_confidence: int | None = Field(
        default=None,
        ge=0,
        le=100,
        description="Explicit creator certainty in the exported assertion (STIX confidence), or None if unasserted",
    )
    tags: list[str] = Field(default_factory=list)
    is_synthetic: bool = False
    is_public: bool = True
    owner_id: str | None = None
    provider_id: str | None = None
    expiration_date: datetime | None = None
    revocation_status: str = "active"
    observations: list[Observation] = Field(default_factory=list)


class UserRecord(BaseModel):
    """Authenticated platform user."""

    id: str
    username: str
    email: str
    password_hash: str
    role: str = "analyst"
    created_at: datetime = Field(default_factory=utc_now)
    is_active: bool = True


class SavedIndicatorRecord(BaseModel):
    """An indicator saved to a user's private watchlist."""

    id: str
    user_id: str
    indicator_id: str
    notes: str | None = None
    created_at: datetime = Field(default_factory=utc_now)


class RejectedRecord(BaseModel):
    """Details for a record rejected during ingestion."""

    raw_value: str
    provided_type: str | None = None
    reason: str
    source_name: str | None = None
    line_number: int | None = None


class IngestionSummary(BaseModel):
    """Summary of batch ingestion results."""

    total_records: int = 0
    accepted_records: int = 0
    rejected_records: int = 0
    duplicate_records: int = 0
    accepted_by_type: dict[str, int] = Field(default_factory=dict)
    rejections: list[RejectedRecord] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    ingestion_time: datetime = Field(default_factory=utc_now)
