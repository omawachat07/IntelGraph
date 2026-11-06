"""
Indicator Explorer Page - IntelGraph Threat Intelligence Workbench.
Provides observable search, multi-attribute filtering, copyable technical values,
and structured inspector panels detailing provenance and evidence-backed associations.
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
    <div>
        <h2>Indicator Explorer</h2>
        <div class="ig-page-subtitle">
            Observable investigation, source provenance tracking, and relational infrastructure correlation.
        </div>
    </div>
    """, unsafe_allow_html=True)

    # Search and Filter Toolbar
    st.markdown('<div class="ig-card" style="padding: 14px 18px; margin-bottom: 16px;">', unsafe_allow_html=True)
    c_search, c_type, c_fresh, c_conf = st.columns([2.5, 1.2, 1.2, 1.5])

    with c_search:
        search_query = st.text_input(
            "Filter Identifiers & Tags",
            placeholder="Search domain, IP, hash, or tag...",
            help="Case-insensitive lookup across normalized observables and tags."
        )

    with c_type:
        type_options = ["All Types", "Domain", "IPv4", "IPv6", "MD5", "SHA-1", "SHA-256"]
        selected_type = st.selectbox("Observable Class", type_options)

    with c_fresh:
        fresh_options = ["All States", "Active", "Aging", "Stale"]
        selected_fresh = st.selectbox("Lifecycle State", fresh_options)

    with c_conf:
        min_conf = st.slider("Min Confidence Rating", min_value=0, max_value=100, value=0, step=5)

    st.markdown('</div>', unsafe_allow_html=True)

    # Query matching indicators
    type_arg = selected_type.lower() if selected_type != "All Types" else None
    if type_arg and type_arg in ("sha-1", "sha-256"):
        type_arg = type_arg.replace("-", "")

    indicators = db_manager.list_indicators(
        type_filter=type_arg,
        min_confidence=float(min_conf),
        search_term=search_query,
        limit=500,
    )

    now = datetime.now(timezone.utc)

    # Apply freshness filter in-memory
    if selected_fresh != "All States":
        target_status = selected_fresh.lower()
        indicators = [
            i for i in indicators
            if aging_engine.evaluate_indicator(i, as_of=now).status.value == target_status
        ]

    st.markdown(
        f"<div style='color: #666B7C; font-size: 0.84rem; margin-bottom: 12px; font-weight: 500;'>"
        f"Displaying <span class='ig-mono'>{len(indicators)}</span> matching indicator(s) in repository."
        f"</div>",
        unsafe_allow_html=True
    )

    if not indicators:
        render_empty_state(
            title="No indicators matched search parameters",
            description="Adjust your search string or broaden lifecycle filters to locate indicators."
        )
        return

    # Two-column layout: Left = List Selector, Right = Contextual Inspector Panel
    col_list, col_detail = st.columns([1.35, 1.65])

    with col_list:
        st.markdown('<div class="ig-card" style="padding: 14px 16px;">', unsafe_allow_html=True)
        st.markdown("<div style='font-size: 0.80rem; font-weight: 600; text-transform: uppercase; color: #666B7C; margin-bottom: 8px;'>Select Indicator to Inspect</div>", unsafe_allow_html=True)

        indicator_options = {
            f"[{ind.type.value.upper()}] {ind.normalized_value} ({ind.confidence_score:.0f}%)": ind.id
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
            <div style="margin-bottom: 14px;">
                <div style="font-size: 0.75rem; text-transform: uppercase; color: #898EA0; font-weight: 600;">Normalized Observable</div>
                <div class="ig-mono" style="font-size: 1.15rem; font-weight: 600; color: #282C3D; margin: 2px 0 8px 0; word-break: break-all;">{selected_ind.normalized_value}</div>
                <div style="display: flex; gap: 8px; flex-wrap: wrap;">
                    {get_type_badge(selected_ind.type)}
                    {get_aging_badge(aging_res.status, aging_res.days_since_last_seen)}
                    {get_confidence_pill(score_res.score)}
                </div>
            </div>
            """, unsafe_allow_html=True)

            # Metadata Table
            tags_html = " ".join([f"<span class='ig-badge ig-badge-domain'>{t}</span>" for t in selected_ind.tags]) if selected_ind.tags else "<span style='color:#898EA0;'>None</span>"
            st.markdown(f"""
            <div class="ig-card-secondary" style="font-size: 0.82rem; margin-bottom: 14px;">
                <div style="margin-bottom: 4px;"><b>Raw Ingested Value:</b> <code class="ig-mono">{selected_ind.raw_value}</code></div>
                <div style="margin-bottom: 4px;"><b>First Sighting:</b> <span class="ig-mono">{selected_ind.first_seen.strftime('%Y-%m-%d %H:%M:%S UTC')}</span></div>
                <div style="margin-bottom: 4px;"><b>Last Sighting:</b> <span class="ig-mono">{selected_ind.last_seen.strftime('%Y-%m-%d %H:%M:%S UTC')}</span></div>
                <div style="margin-bottom: 4px;"><b>Total Observations:</b> <span class="ig-mono">{selected_ind.observation_count}</span> recorded</div>
                <div><b>Tags:</b> {tags_html}</div>
            </div>
            """, unsafe_allow_html=True)

            # Operational Disposition Callout
            st.markdown(f"""
            <div class="ig-callout ig-callout-review">
                <b>Operational Disposition:</b> {aging_res.operational_guidance}
            </div>
            """, unsafe_allow_html=True)

            # Evidence & Provenance Section
            st.markdown("<h4 style='color: #282C3D; font-size: 0.95rem; margin-top: 16px; margin-bottom: 6px;'>Source Provenance & Observation Records</h4>", unsafe_allow_html=True)
            if selected_ind.observations:
                for idx, obs in enumerate(selected_ind.observations, start=1):
                    render_observation_provenance_card(obs, index=idx)
            else:
                st.caption("No individual observation provenance entries attached.")

            # Connected Infrastructure Relationships
            st.markdown("<h4 style='color: #282C3D; font-size: 0.95rem; margin-top: 16px; margin-bottom: 6px;'>Correlated Infrastructure Relationships</h4>", unsafe_allow_html=True)
            relationships = db_manager.get_relationships(selected_ind.id)
            if relationships:
                for rel in relationships:
                    is_src = rel["source_indicator_id"] == selected_ind.id
                    direction = "Outgoing" if is_src else "Incoming"
                    peer_val = rel["target_value"] if is_src else rel["source_value"]
                    peer_type = rel["target_type"] if is_src else rel["source_type"]
                    st.markdown(f"""
                    <div style="border-left: 3px solid #665F98; padding: 6px 10px; margin-bottom: 6px; background-color: #E9EAF2; border-radius: 0 4px 4px 0; font-size: 0.82rem;">
                        <span style="font-weight: 600; color: #282C3D;">{direction}:</span>
                        <code class="ig-mono" style="color: #665F98;">{rel['relationship_type']}</code>
                        <span>&rarr;</span>
                        <span class="ig-badge ig-badge-domain" style="margin-left: 4px;">{peer_type.upper()}</span>
                        <code class="ig-mono">{peer_val}</code>
                        <div style="color: #666B7C; font-size: 0.76rem; margin-top: 2px;">
                            Evidence: {rel.get('description', 'Explicit observation')} (Confidence: {rel.get('confidence', 50):.0f}%)
                        </div>
                    </div>
                    """, unsafe_allow_html=True)
            else:
                st.caption("No explicit evidence-backed relationships attached to this indicator.")

            st.markdown('</div>', unsafe_allow_html=True)
