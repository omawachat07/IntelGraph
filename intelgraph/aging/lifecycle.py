"""
Indicator Aging and Lifecycle Management Engine.
Categorizes threat indicators into Active, Aging, and Stale tiers based on observation recency.
Ensures transparency and explicitly clarifies that freshness does not prove maliciousness.
"""

from enum import Enum
from datetime import datetime, timezone
from typing import Optional
from pydantic import BaseModel, Field

from intelgraph.config import config
from intelgraph.indicators.models import IndicatorRecord, utc_now


class AgingStatus(str, Enum):
    """Temporal lifecycle classifications."""
    ACTIVE = "active"
    AGING = "aging"
    STALE = "stale"


class AgingAssessment(BaseModel):
    """Detailed temporal freshness assessment."""
    status: AgingStatus
    status_label: str
    days_since_last_seen: int
    last_seen_iso: str
    active_threshold_days: int
    stale_threshold_days: int
    operational_guidance: str
    rationale: str
    caveat: str = (
        "Freshness indicates temporal proximity of observations. "
        "Active status does not guarantee ongoing malicious activity, "
        "and stale status does not guarantee infrastructure remediation."
    )


class IndicatorAgingEngine:
    """Evaluates indicator lifecycle states against configurable time windows."""

    def __init__(
        self,
        active_days: Optional[int] = None,
        stale_days: Optional[int] = None,
    ):
        self.active_days = active_days if active_days is not None else config.aging_active_days
        self.stale_days = stale_days if stale_days is not None else config.aging_stale_days

    def evaluate_indicator(
        self,
        indicator: IndicatorRecord,
        as_of: Optional[datetime] = None,
    ) -> AgingAssessment:
        """Evaluate aging status of a specific indicator."""
        return self.evaluate_timestamp(indicator.last_seen, as_of=as_of)

    def evaluate_timestamp(
        self,
        last_seen: datetime,
        as_of: Optional[datetime] = None,
    ) -> AgingAssessment:
        """Evaluate aging classification from raw timestamp."""
        ref_time = as_of or utc_now()
        if ref_time.tzinfo is None:
            ref_time = ref_time.replace(tzinfo=timezone.utc)
        if last_seen.tzinfo is None:
            last_seen = last_seen.replace(tzinfo=timezone.utc)

        delta = ref_time - last_seen
        days_elapsed = max(0, int(delta.total_seconds() // 86400))

        if days_elapsed <= self.active_days:
            status = AgingStatus.ACTIVE
            label = "Active"
            guidance = "Recent observation within active operational window. Priority candidate for threat detection."
            rationale = f"Last observed {days_elapsed} day(s) ago (<= {self.active_days}d threshold)."
        elif days_elapsed <= self.stale_days:
            status = AgingStatus.AGING
            label = "Aging"
            guidance = "Observation is becoming dated. Require corroborating telemetry before enforcing active blocklists."
            rationale = f"Last observed {days_elapsed} day(s) ago (between {self.active_days}d and {self.stale_days}d thresholds)."
        else:
            status = AgingStatus.STALE
            label = "Stale"
            guidance = "Historical indicator exceeding retention horizon. Ideal for retrospective hunting, not real-time blocking."
            rationale = f"Last observed {days_elapsed} day(s) ago (exceeds {self.stale_days}d stale threshold)."

        return AgingAssessment(
            status=status,
            status_label=label,
            days_since_last_seen=days_elapsed,
            last_seen_iso=last_seen.isoformat(),
            active_threshold_days=self.active_days,
            stale_threshold_days=self.stale_days,
            operational_guidance=guidance,
            rationale=rationale,
        )


# Global aging engine instance
aging_engine = IndicatorAgingEngine()
