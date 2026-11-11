"""
Transparent Heuristic Confidence Scoring Model for Threat Intelligence.
Provides explainable 0-100 scores based on source reliability, independent corroboration,
temporal recency, and evidence completeness.
NOTE: Evidence Confidence measures analytical evidence sufficiency; it does NOT measure maliciousness.
"""

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field

from intelgraph.config import config
from intelgraph.indicators.models import IndicatorRecord, utc_now


class ScoreFactor(BaseModel):
    """Detailed breakdown of a single scoring component."""

    name: str
    weight: float
    raw_value: Any
    normalized_ratio: float  # 0.0 to 1.0
    points_awarded: float
    max_points: float
    rationale: str


class ConfidenceAssessment(BaseModel):
    """Complete, transparent confidence evaluation with full explainability."""

    score: float = Field(..., ge=0.0, le=100.0)
    score_name: str = "Evidence Confidence — Heuristic"
    rating_tier: str  # "Very High", "High", "Moderate", "Low", "Minimal"
    summary_explanation: str
    factors: dict[str, ScoreFactor]
    disclaimer: str = (
        "Evidence Confidence — Heuristic measures analytical evidence sufficiency and source reliability. "
        "It is not a probability of maliciousness, compromise, or confirmed threat, and should not be used "
        "as an automated blocking threshold without analyst review."
    )


class ConfidenceScorer:
    """Heuristic assessment engine computing explainable confidence ratings."""

    def __init__(
        self,
        weight_reliability: float | None = None,
        weight_corroboration: float | None = None,
        weight_recency: float | None = None,
        weight_completeness: float | None = None,
    ):
        self.w_rel = weight_reliability if weight_reliability is not None else config.weight_reliability
        self.w_cor = weight_corroboration if weight_corroboration is not None else config.weight_corroboration
        self.w_rec = weight_recency if weight_recency is not None else config.weight_recency
        self.w_cmp = weight_completeness if weight_completeness is not None else config.weight_completeness

    def calculate_score(
        self,
        indicator: IndicatorRecord,
        as_of: datetime | None = None,
    ) -> ConfidenceAssessment:
        """Calculate explainable confidence score with full factor breakdown."""
        ref_time = as_of or utc_now()
        if ref_time.tzinfo is None:
            ref_time = ref_time.replace(tzinfo=timezone.utc)

        observations = indicator.observations or []

        # 1. Source Reliability Factor (0.0 to 1.0)
        assessed_reliabilities = [obs.source_reliability for obs in observations if obs.source_reliability is not None]

        if assessed_reliabilities:
            max_rel = max(assessed_reliabilities)
            avg_rel = sum(assessed_reliabilities) / len(assessed_reliabilities)
            rel_ratio = min(1.0, (max_rel * 0.7) + (avg_rel * 0.3))
            unrated_count = len(observations) - len(assessed_reliabilities)
            if unrated_count > 0:
                rel_rationale = (
                    f"Evaluated from {len(assessed_reliabilities)} assessed source(s) (max {max_rel:.2f}); "
                    f"{unrated_count} source(s) unrated (Admiralty Grade F - reliability cannot be judged)"
                )
            else:
                rel_rationale = (
                    f"Evaluated from {len(observations)} observation(s); max source reliability {max_rel:.2f}"
                )
        else:
            # Conservative baseline for unassessed sources (Grade F), distinct from confirmed unreliable (Grade E = 0.20)
            rel_ratio = 0.35
            if observations:
                rel_rationale = (
                    f"All {len(observations)} reporting source(s) are unassessed (Admiralty Grade F); "
                    "source reliability cannot be judged without verified track record"
                )
            else:
                rel_rationale = "No explicit observations recorded; reliability unassessed (Admiralty Grade F)"

        rel_pts = round(self.w_rel * 100 * rel_ratio, 2)
        factor_rel = ScoreFactor(
            name="Source Reliability",
            weight=self.w_rel,
            raw_value=rel_ratio,
            normalized_ratio=rel_ratio,
            points_awarded=rel_pts,
            max_points=self.w_rel * 100,
            rationale=rel_rationale,
        )

        # 2. Source Corroboration Factor (0.0 to 1.0)
        unique_sources = {obs.source_name for obs in observations} if observations else set()
        src_count = len(unique_sources)
        if src_count <= 1:
            cor_ratio = 0.40  # Single source reporting
            cor_rationale = "Reported by a single source without independent corroboration"
        elif src_count == 2:
            cor_ratio = 0.70  # Corroborated by 2 distinct source labels
            cor_rationale = (
                f"Corroborated across 2 distinct source labels ({', '.join(sorted(unique_sources))}). "
                "Distinct source labels detected; independence has not been independently verified."
            )
        else:
            cor_ratio = 0.90  # Multi-source reporting
            cor_rationale = (
                f"Corroborated across {src_count} distinct source labels. "
                "Distinct source labels detected; independence has not been independently verified."
            )

        cor_pts = round(self.w_cor * 100 * cor_ratio, 2)
        factor_cor = ScoreFactor(
            name="Source Corroboration",
            weight=self.w_cor,
            raw_value=src_count,
            normalized_ratio=cor_ratio,
            points_awarded=cor_pts,
            max_points=self.w_cor * 100,
            rationale=cor_rationale,
        )

        # 3. Observation Recency Factor (0.0 to 1.0)
        last_seen = indicator.last_seen
        if last_seen is not None:
            if last_seen.tzinfo is None:
                last_seen = last_seen.replace(tzinfo=timezone.utc)

            delta_days = max(0, (ref_time - last_seen).total_seconds() / 86400.0)

            if delta_days <= 7:
                rec_ratio = 1.0
                rec_rationale = f"Observed recently ({delta_days:.1f} days ago; <= 7 days)"
            elif delta_days <= 30:
                rec_ratio = 1.0 - (0.4 * ((delta_days - 7) / 23.0))
                rec_rationale = f"Moderately recent observation ({delta_days:.1f} days ago)"
            elif delta_days <= 90:
                rec_ratio = 0.6 - (0.4 * ((delta_days - 30) / 60.0))
                rec_rationale = f"Aging observation ({delta_days:.1f} days ago; temporal decay applied)"
            else:
                rec_ratio = 0.15
                rec_rationale = f"Historic observation ({delta_days:.1f} days ago; > 90 days)"
        else:
            delta_days = -1.0
            rec_ratio = 0.20
            rec_rationale = (
                "Observation timestamp unavailable from reporting source; temporal recency cannot be verified"
            )

        rec_pts = round(self.w_rec * 100 * rec_ratio, 2)
        factor_rec = ScoreFactor(
            name="Observation Recency",
            weight=self.w_rec,
            raw_value=round(delta_days, 1) if delta_days >= 0 else "Unavailable",
            normalized_ratio=round(rec_ratio, 3),
            points_awarded=rec_pts,
            max_points=self.w_rec * 100,
            rationale=rec_rationale,
        )

        # 4. Evidence Completeness Factor (0.0 to 1.0)
        cmp_points = 0.0
        details = []
        has_ref = any(obs.source_ref for obs in observations)
        has_desc = any(obs.evidence_description for obs in observations)
        has_tags = len(indicator.tags) > 0

        if has_ref:
            cmp_points += 0.35
            details.append("external reference verified")
        if has_desc:
            cmp_points += 0.40
            details.append("context description provided")
        if has_tags:
            cmp_points += 0.25
            details.append(f"{len(indicator.tags)} classification tags present")

        cmp_ratio = min(1.0, cmp_points)
        cmp_pts = round(self.w_cmp * 100 * cmp_ratio, 2)
        factor_cmp = ScoreFactor(
            name="Evidence Completeness",
            weight=self.w_cmp,
            raw_value=details,
            normalized_ratio=round(cmp_ratio, 2),
            points_awarded=cmp_pts,
            max_points=self.w_cmp * 100,
            rationale=f"Evidence metadata completeness: {', '.join(details) or 'minimal context'}",
        )

        total_score = round(rel_pts + cor_pts + rec_pts + cmp_pts, 1)
        total_score = max(0.0, min(100.0, total_score))

        # Rating tier
        if total_score >= 85.0:
            tier = "Very High"
            summary = "Robust evidence backed by high-reliability sources and active observations."
        elif total_score >= 70.0:
            tier = "High"
            summary = "Solid assessment with credible source reporting and good evidence coverage."
        elif total_score >= 50.0:
            tier = "Moderate"
            summary = "Moderate evidence sufficiency; single-source or aging observation."
        elif total_score >= 30.0:
            tier = "Low"
            summary = "Limited supporting evidence or unverified community source claim."
        else:
            tier = "Minimal"
            summary = "Negligible evidence backing; historical or uncorroborated report."

        return ConfidenceAssessment(
            score=total_score,
            score_name="Evidence Confidence — Heuristic",
            rating_tier=tier,
            summary_explanation=summary,
            factors={
                "source_reliability": factor_rel,
                "source_corroboration": factor_cor,
                "observation_recency": factor_rec,
                "evidence_completeness": factor_cmp,
            },
        )


# Global scorer instance
confidence_scorer = ConfidenceScorer()
