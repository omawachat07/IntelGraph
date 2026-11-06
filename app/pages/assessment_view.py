"""
Intelligence Assessment Page for IntelGraph.
Provides deep-dive transparent confidence evaluation, 4-pillar mathematical factor breakdown,
and temporal aging analysis with humanized analyst explanations within a research workbench aesthetic.
"""

from datetime import datetime, timezone
import streamlit as st

from intelgraph.database.repository import db_manager
from intelgraph.scoring.model import confidence_scorer
from intelgraph.aging.lifecycle import aging_engine
from app.components.ui_cards import (
    render_metric_card,
    get_type_badge,
    get_confidence_pill,
    get_aging_badge,
    render_empty_state,
)


def render_assessment_page():
    st.markdown("""
    <div style="margin-bottom: 20px;">
        <h2 style="margin: 0; color: #282C3D; font-weight: 700; font-size: 1.5rem;">Intelligence Assessment & Explainability</h2>
        <p style="color: #666B7C; margin: 4px 0 0 0; font-size: 0.92rem;">
            Transparent 0–100 heuristic scoring based on evidence sufficiency, independent corroboration, and observation recency.
        </p>
    </div>
    """, unsafe_allow_html=True)

    indicators = db_manager.list_indicators(limit=500)
    if not indicators:
        render_empty_state(
            title="No indicators to evaluate",
            description="Load or import indicators to calculate transparent confidence assessments."
        )
        return

    # Indicator selector
    ind_map = {f"{ind.type.value.upper()}: {ind.normalized_value}": ind for ind in indicators}
    selected_key = st.selectbox("Select Indicator for In-Depth Assessment", list(ind_map.keys()))
    selected_ind = ind_map[selected_key]

    now = datetime.now(timezone.utc)
    assessment = confidence_scorer.calculate_score(selected_ind, as_of=now)
    aging = aging_engine.evaluate_indicator(selected_ind, as_of=now)

    # Top Overview Row
    c1, c2, c3 = st.columns([1.2, 1.2, 1.6])
    with c1:
        render_metric_card(
            title="Confidence Score",
            value=f"{assessment.score:.0f} / 100",
            subtitle=f"Evidence tier: {assessment.rating_tier}",
            badge_text=assessment.rating_tier,
            badge_class="ig-badge-domain" if assessment.score >= 70 else "ig-badge-ipv4",
        )
    with c2:
        render_metric_card(
            title="Aging Status",
            value=aging.status_label,
            subtitle=f"Last observed {aging.days_since_last_seen} days ago",
            badge_text=f"{aging.days_since_last_seen}d",
            badge_class="ig-badge-active" if aging.status.value == "active" else "ig-badge-stale",
        )
    with c3:
        st.markdown('<div class="ig-metric-card" style="height: 100%;">', unsafe_allow_html=True)
        st.markdown(f"""
        <div class="ig-metric-title"><span>Assessment Summary</span></div>
        <div style="font-size: 0.88rem; color: #282C3D; font-weight: 500; margin-top: 6px; line-height: 1.4;">
            {assessment.summary_explanation}
        </div>
        <div style="font-size: 0.78rem; color: #666B7C; margin-top: 6px;">
            Based on {len(selected_ind.observations)} observation(s) across {len({o.source_name for o in selected_ind.observations})} source(s).
        </div>
        """, unsafe_allow_html=True)
        st.markdown('</div>', unsafe_allow_html=True)

    st.markdown("<div style='height: 14px;'></div>", unsafe_allow_html=True)

    # 4-Pillar Factor Breakdown
    st.markdown('<div class="ig-card">', unsafe_allow_html=True)
    st.subheader("Transparent Scoring Pillars")
    st.caption("Heuristic mathematical breakdown showing exact weights, normalization ratios, and points awarded:")

    factors = assessment.factors

    f_cols = st.columns(4)
    for col, (f_key, factor) in zip(f_cols, factors.items()):
        with col:
            st.markdown(f"""
            <div style="background-color: #F8F9FC; padding: 14px; border-radius: 4px; border: 1px solid #DCDDE7; min-height: 180px;">
                <div style="font-size: 0.80rem; font-weight: 600; color: #665F98; text-transform: uppercase;">
                    {factor.name}
                </div>
                <div style="font-size: 1.35rem; font-weight: 700; color: #282C3D; margin: 4px 0;">
                    +{factor.points_awarded:.1f} <span style="font-size: 0.78rem; color: #666B7C; font-weight: 400;">/ {factor.max_points:.0f} pts</span>
                </div>
                <div style="font-size: 0.76rem; color: #898EA0; margin-bottom: 8px;">
                    Weight: {factor.weight * 100:.0f}% | Ratio: {factor.normalized_ratio * 100:.0f}%
                </div>
                <div style="font-size: 0.82rem; color: #282C3D; line-height: 1.35;">
                    {factor.rationale}
                </div>
            </div>
            """, unsafe_allow_html=True)

    # Explicit Guardrail Callouts
    st.markdown("<div style='height: 14px;'></div>", unsafe_allow_html=True)
    st.markdown(f"""
    <div class="ig-callout">
        <b>Intelligence Quality Safeguard:</b> {assessment.disclaimer}
    </div>
    <div class="ig-callout ig-callout-warning">
        <b>Operational Guidance:</b> {aging.operational_guidance}<br>
        <span style="font-size: 0.80rem; color: #666B7C;">{aging.caveat}</span>
    </div>
    """, unsafe_allow_html=True)

    st.markdown('</div>', unsafe_allow_html=True)
