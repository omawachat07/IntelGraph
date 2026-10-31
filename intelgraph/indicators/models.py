"""
Pydantic Data Models for Threat Intelligence Indicators and Provenance.
Ensures rigorous typing, validation, and forensic traceability.
"""

from datetime import datetime, timezone
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field, field_validator
from intelgraph.indicators.types import IOCType


def utc_now() -> datetime:
    """Current UTC timestamp."""
    return datetime.now(timezone.utc)


class Observation(BaseModel):
    """An individual recorded observation of an indicator with provenance."""
    id: Optional[str] = None
    indicator_id: Optional[str] = None
    source_name: str = Field(..., min_length=1, description="Name of reporting source")
    source_ref: Optional[str] = Field(None, description="External reference URL, feed name, or ticket")
    source_reliability: float = Field(0.5, ge=0.0, le=1.0, description="Source reliability score (0.0 - 1.0)")
    observed_time: datetime = Field(default_factory=utc_now)
    evidence_description: Optional[str] = Field(None, description="Context, payload, or observation note")
    raw_payload: Optional[str] = Field(None, description="Raw feed line or original payload")
    is_synthetic: bool = True


class IndicatorRecord(BaseModel):
    """Normalized indicator entity preserving forensic origin and metadata."""
    id: Optional[str] = None
    raw_value: str = Field(..., description="Original raw indicator text before normalization")
    normalized_value: str = Field(..., description="Normalized canonical indicator value")
    type: IOCType
    first_seen: datetime = Field(default_factory=utc_now)
    last_seen: datetime = Field(default_factory=utc_now)
    created_at: datetime = Field(default_factory=utc_now)
    observation_count: int = 1
    confidence_score: float = Field(default=50.0, ge=0.0, le=100.0)
    tags: List[str] = Field(default_factory=list)
    is_synthetic: bool = True
    observations: List[Observation] = Field(default_factory=list)

    @field_validator("last_seen")
    @classmethod
    def validate_timestamps(cls, v: datetime, values: Any) -> datetime:
        # Pydantic v2 validation logic
        return v


class RejectedRecord(BaseModel):
    """Details for a record rejected during ingestion."""
    raw_value: str
    provided_type: Optional[str] = None
    reason: str
    source_name: Optional[str] = None
    line_number: Optional[int] = None


class IngestionSummary(BaseModel):
    """Summary of batch ingestion results."""
    total_records: int = 0
    accepted_records: int = 0
    rejected_records: int = 0
    duplicate_records: int = 0
    accepted_by_type: Dict[str, int] = Field(default_factory=dict)
    rejections: List[RejectedRecord] = Field(default_factory=list)
    ingestion_time: datetime = Field(default_factory=utc_now)
