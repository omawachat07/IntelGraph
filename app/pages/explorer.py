"""
Indicator Explorer Page for IntelGraph.
Provides global search, multi-factor filtering, and contextual indicator detail inspection.
"""

from datetime import datetime, timezone
import pandas as pd
import streamlit as st

from intelgraph.database.repository import db_manager
from intelgraph.aging.lifecycle import aging_engine, AgingStatus
from intelgraph.scoring.model import confidence_scorer
from app.components.ui_cards import (
    render_observation_provenance_card,
    get_type_badge,
    get_confidence_pill,
    get_aging_badge,
    render_empty_state,
)


def render_explorer_page():
    st.markdown("""
    <div style="margin-bottom: 20px;">
        <h2 style="margin: 0; color: #f8fafc; font-weight: 700;">Indicator Explorer</h2>
        <p style="color: #94a3b8; margin: 4px 0 0 0; font-size: 0.95rem;">
            Investigate indicators with full forensic origin, multi-source provenance, and relational evidence.
        </p>
    </div>
    """, unsafe_allow_html=True)

    # Floating Filter & Search Bar
    st.markdown('<div class="ig-card" style="padding: 16px 20px;">', unsafe_allow_html=True)
    c_search, c_type, c_fresh, c_conf = st.columns([2.5, 1.2, 1.2, 1.5])

    with c_search:
        search_query = st.text_input(
            "Global Search",
            placeholder="Search indicator value, domain, or tag...",
            help="Filters canonical indicator values or classification tags"
        )

    with c_type:
        type_options = ["All", "Domain", "IPv4", "IPv6", "MD5", "SHA-1", "SHA-256"]
        selected_type = st.selectbox("IOC Type", type_options)

    with c_fresh:
        fresh_options = ["All", "Active", "Aging", "Stale"]
        selected_fresh = st.selectbox("Freshness", fresh_options)

    with c_conf:
        min_conf = st.slider("Min Confidence", min_value=0, max_value=100, value=0, step=5)

    st.markdown('</div>', unsafe_allow_html=True)

    # Query matching indicators
    type_arg = selected_type if selected_type != "All" else None
    indicators = db_manager.list_indicators(
        type_filter=type_arg,
        min_confidence=float(min_conf),
        search_term=search_query,
        limit=500,
    )

    now = datetime.now(timezone.utc)

    # Apply freshness filter in-memory
    if selected_fresh != "All":
        target_status = selected_fresh.lower()
        indicators = [
            i for i in indicators
            if aging_engine.evaluate_indicator(i, as_of=now).status.value == target_status
        ]

    st.markdown(
        f"<p style='color: #94a3b8; font-size: 0.9rem; margin-bottom: 12px;'>"
        f"<b>{len(indicators)}</b> indicator(s) matching your investigation query."
        f"</p>",
        unsafe_allow_html=True
    )

    if not indicators:
        render_empty_state(
            title="No indicators matched criteria",
            description="Adjust your search query or lower confidence thresholds to broaden your search."
        )
        return

    # Two-column layout: Left = Indicator List, Right = Contextual Detail Drawer
    col_list, col_detail = st.columns([1.4, 1.6])

    with col_list:
        st.markdown('<div class="ig-card" style="padding: 14px;">', unsafe_allow_html=True)
        st.markdown("<b>Select an Indicator to Inspect:</b>", unsafe_allow_html=True)

        # Build selection list
        indicator_options = {
            f"{ind.type.value.upper()}: {ind.normalized_value} ({ind.confidence_score:.0f}%)": ind.id
            for ind in indicators
        }
        selected_label = st.radio(
            "Indicators",
            options=list(indicator_options.keys()),
            label_visibility="collapsed"
        )
        selected_id = indicator_options[selected_label]
        st.markdown('</div>', unsafe_allow_html=True)

    with col_detail:
        selected_ind = db_manager.get_indicator_by_id(selected_id)
        if selected_ind:
            aging_res = aging_engine.evaluate_indicator(selected_ind, as_of=now)
            score_res = confidence_scorer.calculate_score(selected_ind, as_of=now)

            st.markdown('<div class="ig-card">', unsafe_allow_html=True)
            st.markdown(f"""
            <div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 12px;">
                <div>
                    <h3 style="margin: 0; color: #f8fafc; font-size: 1.3rem;">{selected_ind.normalized_value}</h3>
                    <div style="margin-top: 6px; display: flex; gap: 8px;">
                        {get_type_badge(selected_ind.type)}
                        {get_aging_badge(aging_res.status, aging_res.days_since_last_seen)}
                        {get_confidence_pill(score_res.score)}
                    </div>
                </div>
            </div>
            """, unsafe_allow_html=True)

            # Metadata grid
            st.markdown(f"""
            <div style="background: rgba(15, 23, 42, 0.6); padding: 12px 16px; border-radius: 8px; font-size: 0.85rem; color: #cbd5e1; margin-bottom: 16px;">
                <div><b>Forensic Raw Value:</b> <code style="color: #38bdf8;">{selected_ind.raw_value}</code></div>
                <div style="margin-top: 4px;"><b>First Seen:</b> {selected_ind.first_seen.strftime('%Y-%m-%d %H:%M UTC')} &nbsp;|&nbsp; <b>Last Seen:</b> {selected_ind.last_seen.strftime('%Y-%m-%d %H:%M UTC')}</div>
                <div style="margin-top: 4px;"><b>Total Observations:</b> {selected_ind.observation_count} observation(s) recorded</div>
                <div style="margin-top: 4px;"><b>Classification Tags:</b> {', '.join(selected_ind.tags) if selected_ind.tags else 'None'}</div>
            </div>
            """, unsafe_allow_html=True)

            # Operational Guidance Callout
            st.markdown(f"""
            <div class="ig-callout">
                <b>Operational Guidance:</b> {aging_res.operational_guidance}
            </div>
            """, unsafe_allow_html=True)

            # Evidence & Provenance Section
            st.markdown("<h4 style='color: #f8fafc; margin-top: 16px; margin-bottom: 8px;'>Supporting Evidence & Provenance</h4>", unsafe_allow_html=True)
            if selected_ind.observations:
                for idx, obs in enumerate(selected_ind.observations, start=1):
                    render_observation_provenance_card(obs, index=idx)
            else:
                st.caption("No individual observation provenance recorded.")

            # Connected Relationships
            st.markdown("<h4 style='color: #f8fafc; margin-top: 16px; margin-bottom: 8px;'>Correlated Infrastructure</h4>", unsafe_allow_html=True)
            relationships = db_manager.get_relationships(selected_ind.id)
            if relationships:
                for rel in relationships:
                    direction = "➡️ Outgoing" if rel["source_indicator_id"] == selected_ind.id else "⬅️ Incoming"
                    peer_val = rel["target_value"] if rel["source_indicator_id"] == selected_ind.id else rel["source_value"]
                    peer_type = rel["target_type"] if rel["source_indicator_id"] == selected_ind.id else rel["source_type"]
                    st.markdown(f"""
                    <div style="border-left: 3px solid #22c55e; padding: 6px 12px; margin-bottom: 8px; background: rgba(30, 41, 59, 0.4); border-radius: 0 6px 6px 0; font-size: 0.85rem;">
                        <b>{direction}</b>: <code style="color: #22c55e;">{rel['relationship_type']}</code> ➔ <b>{peer_type.upper()}</b> <code>{peer_val}</code><br>
                        <span style="color: #94a3b8; font-size: 0.8rem;">Evidence: {rel.get('description', 'Explicit observation')}</span>
                    </div>
                    """, unsafe_allow_html=True)
            else:
                st.caption("No explicit evidence-backed relationships attached to this indicator.")

            st.markdown('</div>', unsafe_allow_html=True)
