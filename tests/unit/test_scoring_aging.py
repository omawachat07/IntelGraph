"""
Unit tests for Milestone 5 - Confidence Scoring and Indicator Aging.
Verifies explainability, factor weights, corroboration boost, recency decay, and aging lifecycle thresholds.
"""

from datetime import datetime, timezone, timedelta
from intelgraph.indicators.types import IOCType
from intelgraph.indicators.models import IndicatorRecord, Observation, utc_now
from intelgraph.scoring.model import ConfidenceScorer, ScoreFactor
from intelgraph.aging.lifecycle import IndicatorAgingEngine, AgingStatus


def test_confidence_scorer_explainability():
    """Verify reproducible confidence score and complete breakdown factors."""
    scorer = ConfidenceScorer()
    now = datetime(2026, 10, 31, 12, 0, tzinfo=timezone.utc)

    obs = Observation(
        source_name="CERT-National",
        source_ref="INC-2026-8812",
        source_reliability=0.95,
        observed_time=now - timedelta(days=2),
        evidence_description="Verified malicious beacon payload",
    )
    ind = IndicatorRecord(
        raw_value="c2.example.com",
        normalized_value="c2.example.com",
        type=IOCType.DOMAIN,
        first_seen=now - timedelta(days=2),
        last_seen=now - timedelta(days=2),
        tags=["c2", "verified"],
        observations=[obs],
    )

    assessment = scorer.calculate_score(ind, as_of=now)

    assert 0.0 <= assessment.score <= 100.0
    assert "source_reliability" in assessment.factors
    assert "source_corroboration" in assessment.factors
    assert "observation_recency" in assessment.factors
    assert "evidence_completeness" in assessment.factors
    assert assessment.disclaimer is not None
    assert "heuristic" in assessment.disclaimer.lower()


def test_corroboration_score_boost():
    """Verify multiple independent sources increase the corroboration factor."""
    scorer = ConfidenceScorer()
    now = datetime(2026, 10, 31, 12, 0, tzinfo=timezone.utc)

    # 1 source
    obs1 = Observation(source_name="Feed-A", source_reliability=0.8, observed_time=now)
    ind1 = IndicatorRecord(
        raw_value="192.0.2.1",
        normalized_value="192.0.2.1",
        type=IOCType.IPV4,
        last_seen=now,
        observations=[obs1],
    )
    res1 = scorer.calculate_score(ind1, as_of=now)

    # 3 sources
    obs2 = Observation(source_name="Feed-B", source_reliability=0.8, observed_time=now)
    obs3 = Observation(source_name="Feed-C", source_reliability=0.8, observed_time=now)
    ind2 = IndicatorRecord(
        raw_value="192.0.2.1",
        normalized_value="192.0.2.1",
        type=IOCType.IPV4,
        last_seen=now,
        observations=[obs1, obs2, obs3],
    )
    res2 = scorer.calculate_score(ind2, as_of=now)

    assert res2.score > res1.score
    assert (
        res2.factors["source_corroboration"].points_awarded
        > res1.factors["source_corroboration"].points_awarded
    )


def test_recency_decay():
    """Verify older observations receive decayed recency factor points."""
    scorer = ConfidenceScorer()
    now = datetime(2026, 10, 31, 12, 0, tzinfo=timezone.utc)

    recent_obs = Observation(source_name="Feed-A", observed_time=now - timedelta(days=2))
    recent_ind = IndicatorRecord(
        raw_value="192.0.2.1",
        normalized_value="192.0.2.1",
        type=IOCType.IPV4,
        last_seen=now - timedelta(days=2),
        observations=[recent_obs],
    )

    old_obs = Observation(source_name="Feed-A", observed_time=now - timedelta(days=120))
    old_ind = IndicatorRecord(
        raw_value="192.0.2.1",
        normalized_value="192.0.2.1",
        type=IOCType.IPV4,
        last_seen=now - timedelta(days=120),
        observations=[old_obs],
    )

    recent_res = scorer.calculate_score(recent_ind, as_of=now)
    old_res = scorer.calculate_score(old_ind, as_of=now)

    assert recent_res.score > old_res.score
    assert (
        recent_res.factors["observation_recency"].points_awarded
        > old_res.factors["observation_recency"].points_awarded
    )


def test_aging_lifecycle_boundaries():
    """Verify Active, Aging, and Stale classifications on threshold boundaries."""
    engine = IndicatorAgingEngine(active_days=14, stale_days=60)
    now = datetime(2026, 10, 31, 12, 0, tzinfo=timezone.utc)

    # Active: 0 days ago
    assert engine.evaluate_timestamp(now, as_of=now).status == AgingStatus.ACTIVE

    # Active boundary: exactly 14 days ago
    assert engine.evaluate_timestamp(now - timedelta(days=14), as_of=now).status == AgingStatus.ACTIVE

    # Aging: 15 days ago
    assert engine.evaluate_timestamp(now - timedelta(days=15), as_of=now).status == AgingStatus.AGING

    # Aging boundary: exactly 60 days ago
    assert engine.evaluate_timestamp(now - timedelta(days=60), as_of=now).status == AgingStatus.AGING

    # Stale: 61 days ago
    assert engine.evaluate_timestamp(now - timedelta(days=61), as_of=now).status == AgingStatus.STALE

    # Stale: 180 days ago
    assert engine.evaluate_timestamp(now - timedelta(days=180), as_of=now).status == AgingStatus.STALE


def test_aging_engine_custom_thresholds():
    """Verify configurable thresholds work as expected."""
    custom_engine = IndicatorAgingEngine(active_days=7, stale_days=30)
    now = datetime(2026, 10, 31, 12, 0, tzinfo=timezone.utc)

    # 10 days is Aging under 7/30 config (would be Active under 14/60)
    res = custom_engine.evaluate_timestamp(now - timedelta(days=10), as_of=now)
    assert res.status == AgingStatus.AGING
    assert res.active_threshold_days == 7
    assert res.stale_threshold_days == 30
