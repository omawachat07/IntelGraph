"""
Intelligence Assessment Page for IntelGraph.
Provides deep-dive transparent confidence evaluation, 4-pillar mathematical factor breakdown,
and temporal aging analysis with humanized analyst explanations within a dark graphite research workbench aesthetic.
"""

from datetime import datetime, timezone

import streamlit as st

from app.components.ui_cards import render_metric_card
from intelgraph.aging.lifecycle import aging_engine
from intelgraph.database.repository import get_active_db_manager
from intelgraph.scoring.model import confidence_scorer


def render_assessment_page():
    st.markdown(
        """
    <div>
        <h2>Intelligence Assessment & Explainability</h2>
        <div class="ig-page-subtitle">
            Transparent 0–100 heuristic scoring based on evidence sufficiency, source corroboration, and observation recency.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    db = get_active_db_manager()
    include_sample = st.session_state.get("include_sample_data", False)
    indicators = db.list_indicators(limit=500, include_synthetic=include_sample)
    synthetic_count = db.count_indicators(include_synthetic=True) - db.count_indicators(include_synthetic=False)

    if include_sample and indicators:
        st.markdown(
            """
            <div class="ig-callout ig-callout-info" style="margin-bottom: 16px;">
                <strong>Sample Data Mode Active:</strong> Assessing synthetic indicators (RFC 5737 / RFC 2606). Uncheck &ldquo;Include sample test data&rdquo; in the sidebar to evaluate operational intelligence exclusively.
            </div>
            """,
            unsafe_allow_html=True,
        )

    if not indicators:
        with st.container(border=True, key="assessment-empty-card"):
            empty_title = (
                "No operational indicators to evaluate"
                if not include_sample and synthetic_count > 0
                else "No indicators to evaluate"
            )
            empty_desc = (
                "IntelGraph is currently filtered to operational indicators. Import an authorized threat feed or enable sample test data in the sidebar."
                if not include_sample and synthetic_count > 0
                else "Load or import indicators to calculate transparent confidence assessments."
            )
            st.markdown(
                f"""
                <div style="text-align: center; padding: 32px 16px;">
                    <h3 style="margin-bottom: 8px; color: #F0F3FA;">{empty_title}</h3>
                    <p style="color: #9BA3B8; max-width: 520px; margin: 0 auto 20px auto; font-size: 0.90rem;">
                        {empty_desc}
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if not include_sample and synthetic_count > 0:
                col_l, col_btn1, col_btn2, col_r = st.columns([1, 1.2, 1.2, 1])
                with col_btn1:
                    if st.button("Go to Data Import", type="primary", use_container_width=True):
                        st.session_state["nav_page"] = "Data Import"
                        st.rerun()
                with col_btn2:
                    if st.button("View Sample Test Data", use_container_width=True):
                        st.session_state["include_sample_data"] = True
                        st.rerun()
            else:
                col_l, col_btn, col_r = st.columns([1.5, 1, 1.5])
                with col_btn:
                    if st.button("Go to Data Import", type="primary", use_container_width=True):
                        st.session_state["nav_page"] = "Data Import"
                        st.rerun()
        return

    # Indicator selector
    ind_map = {f"[{ind.type.value.upper()}] {ind.normalized_value}": ind for ind in indicators}
    selected_key = st.selectbox("Select Indicator for In-Depth Assessment", list(ind_map.keys()))
    selected_ind = ind_map[selected_key]

    now = datetime.now(timezone.utc)
    assessment = confidence_scorer.calculate_score(selected_ind, as_of=now)
    aging = aging_engine.evaluate_indicator(selected_ind, as_of=now)

    # Top Overview Row
    c1, c2, c3 = st.columns([1.2, 1.2, 1.6])
    with c1:
        render_metric_card(
            title="Evidence Confidence — Heuristic",
            value=f"{assessment.score:.0f} / 100",
            subtitle=f"Evidence tier: {assessment.rating_tier}",
            badge_text=assessment.rating_tier,
            badge_class="ig-badge-domain" if assessment.score >= 70 else "ig-badge-ipv4",
        )
    with c2:
        if aging.days_since_last_seen is not None and aging.days_since_last_seen >= 0:
            aging_sub = f"Last observed {aging.days_since_last_seen} days ago"
            aging_badge = f"{aging.days_since_last_seen}d"
        else:
            aging_sub = "Undated observation"
            aging_badge = "Undated"

        render_metric_card(
            title="Aging Status",
            value=aging.status_label,
            subtitle=aging_sub,
            badge_text=aging_badge,
            badge_class="ig-badge-active" if aging.status.value == "active" else "ig-badge-stale",
        )
    with c3:
        st.markdown(
            f"""
            <div class="ig-metric-card" style="height: 100%;">
                <div class="ig-metric-title"><span>Assessment Summary</span></div>
                <div style="font-size: 0.88rem; color: #F0F3FA; font-weight: 500; margin-top: 6px; line-height: 1.4;">
                    {assessment.summary_explanation}
                </div>
                <div style="font-size: 0.78rem; color: #9BA3B8; margin-top: 6px;">
                    Based on {len(selected_ind.observations)} observation(s) across {len({o.source_name for o in selected_ind.observations})} distinct reporting source(s).
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # 4-Pillar Factor Breakdown
    with st.container(border=True, key="assessment-factors-card"):
        st.subheader("Transparent Scoring Pillars")
        st.caption("Heuristic mathematical breakdown showing exact weights, normalization ratios, and points awarded:")

        factors = assessment.factors

        f_cols = st.columns(4)
        for col, (f_key, factor) in zip(f_cols, factors.items()):
            with col:
                st.markdown(
                    f"""
                    <div style="background-color: #13161F; padding: 14px; border-radius: 4px; border: 1px solid #252B3D; min-height: 180px;">
                        <div style="font-size: 0.78rem; font-weight: 600; color: #00E5A3; text-transform: uppercase;">
                            {factor.name}
                        </div>
                        <div style="font-size: 1.4rem; font-weight: 700; color: #F0F3FA; margin: 4px 0;">
                            +{factor.points_awarded:.1f} <span style="font-size: 0.78rem; color: #9BA3B8; font-weight: 400;">/ {factor.max_points:.0f} pts</span>
                        </div>
                        <div style="font-size: 0.74rem; color: #656D84; margin-bottom: 8px;">
                            Weight: {factor.weight * 100:.0f}% | Ratio: {factor.normalized_ratio * 100:.0f}%
                        </div>
                        <div style="font-size: 0.82rem; color: #F0F3FA; line-height: 1.4;">
                            {factor.rationale}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

        # Explicit Guardrail Callouts
        st.markdown(
            f"""
            <div class="ig-callout" style="margin-top: 14px;">
                <b>Analytical Principle:</b> {assessment.disclaimer}
            </div>
            <div class="ig-callout ig-callout-warning">
                <b>Operational Guidance:</b> {aging.operational_guidance}<br>
                <span style="font-size: 0.80rem; color: #9BA3B8;">{aging.caveat}</span>
            </div>
            """,
            unsafe_allow_html=True,
        )
