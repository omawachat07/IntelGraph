"""
Indicator Lookup Page - IntelGraph Threat Intelligence & Infrastructure Explorer (M9.3 Public Product Edition).
Provides prominent multi-type IOC search, forensic provenance tracking,
copyable technical values, and structured inspector panels detailing evidence-backed associations.
"""

from datetime import datetime, timezone

import streamlit as st

from app.components.ui_cards import (
    get_aging_badge,
    get_confidence_pill,
    get_type_badge,
    render_empty_state,
    render_observation_provenance_card,
)
from intelgraph.aging.lifecycle import AgingStatus, aging_engine
from intelgraph.database.repository import get_active_db_manager
from intelgraph.enrichment.otx import otx_client
from intelgraph.indicators.types import detect_and_normalize_ioc
from intelgraph.scoring.model import confidence_scorer


def render_explorer_page():
    st.markdown(
        """
    <div>
        <h2>Indicator Lookup</h2>
        <div class="ig-page-subtitle">
            Search, inspect, and evaluate domain, IP, and payload indicators across verified intelligence collections.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    db = get_active_db_manager()
    all_indicators = db.list_indicators(limit=1000)

    # Empty State when database contains no indicators
    if not all_indicators:
        with st.container(border=True, key="lookup-empty-card"):
            st.markdown(
                """
                <div style="text-align: center; padding: 40px 20px;">
                    <h3 style="margin-bottom: 8px; color: #F0F3FA;">No indicators in repository</h3>
                    <p style="color: #9BA3B8; max-width: 520px; margin: 0 auto 20px auto; font-size: 0.90rem;">
                        Import an authorized threat intelligence feed (CSV or JSON) to begin exploring indicators.
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )
            col_l, col_btn, col_r = st.columns([1.5, 1, 1.5])
            with col_btn:
                if st.button(
                    "Go to Import Intelligence", type="primary", use_container_width=True, key="lookup_goto_import"
                ):
                    st.session_state["nav_page"] = "Import Intelligence"
                    st.rerun()
        return

    # Prominent Search and Filter Toolbar
    with st.container(border=True, key="lookup-filter-card"):
        c_search, c_type, c_fresh, c_conf = st.columns([2.4, 1.2, 1.2, 1.2])

        with c_search:
            search_query = st.text_input(
                "Search Observable or Hash",
                placeholder="Search domain, IPv4, IPv6, URL, MD5, SHA-1, SHA-256...",
                help="Enter an exact indicator or partial string to locate matching threat intelligence.",
                key="lookup_search_input",
            )

        with c_type:
            type_options = ["All Types", "Domain", "IPv4", "IPv6", "URL", "MD5", "SHA-1", "SHA-256"]
            selected_type = st.selectbox("Observable Class", type_options, key="lookup_type_select")

        with c_fresh:
            fresh_options = ["All States", "Recently Observed", "Aging Observation", "Stale Observation"]
            selected_fresh = st.selectbox("Lifecycle State", fresh_options, key="lookup_fresh_select")

        with c_conf:
            min_conf = st.slider(
                "Min Confidence", min_value=0, max_value=100, value=0, step=5, key="lookup_conf_slider"
            )

    # Syntax Validation Helper if search query is provided
    detected_type = None
    if search_query.strip():
        valid_ioc, _, detected_ioc, _ = detect_and_normalize_ioc(search_query.strip())
        if valid_ioc and detected_ioc:
            detected_type = detected_ioc.value.upper()

    # Query matching indicators across full collection
    type_arg = selected_type.lower() if selected_type != "All Types" else None
    if type_arg and type_arg in ("sha-1", "sha-256"):
        type_arg = type_arg.replace("-", "")

    filtered = db.list_indicators(
        type_filter=type_arg,
        min_confidence=float(min_conf),
        search_term=search_query.strip() if search_query.strip() else None,
        limit=500,
    )

    now = datetime.now(timezone.utc)

    # Apply freshness filter in-memory if set
    if selected_fresh != "All States":
        if selected_fresh == "Recently Observed":
            target_status = AgingStatus.ACTIVE
        elif selected_fresh == "Aging Observation":
            target_status = AgingStatus.AGING
        else:
            target_status = AgingStatus.STALE

        filtered = [i for i in filtered if aging_engine.evaluate_indicator(i, as_of=now).status == target_status]

    # Status Bar
    if search_query.strip() and detected_type:
        st.markdown(
            f"<div style='color: #9BA3B8; font-size: 0.84rem; margin-bottom: 12px; font-weight: 500;'>"
            f"Detected syntax: <span class='ig-badge ig-badge-domain'>{detected_type}</span> &bull; "
            f"Displaying <span class='ig-mono' style='color:#00E5A3;'>{len(filtered)}</span> matching indicator(s)."
            f"</div>",
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            f"<div style='color: #9BA3B8; font-size: 0.84rem; margin-bottom: 12px; font-weight: 500;'>"
            f"Displaying <span class='ig-mono' style='color:#00E5A3;'>{len(filtered)}</span> matching indicator(s) in repository."
            f"</div>",
            unsafe_allow_html=True,
        )

    # Empty Results
    if not filtered:
        if search_query.strip():
            render_empty_state(
                title=f"No intelligence found for '{search_query.strip()}'",
                description="This observable is not currently present in the monitored repository. A lack of recorded observations indicates absence of collection, not confirmed benign status.",
            )
        else:
            render_empty_state(
                title="No indicators matched filter criteria",
                description="Adjust your search parameters, widen confidence thresholds, or reset class filters to view indicators.",
            )
        return

    # Two-column layout: Left = List Selector, Right = Contextual Inspector Panel
    col_list, col_detail = st.columns([1.25, 1.75])

    with col_list:
        with st.container(border=True, key="lookup-list-card"):
            st.markdown(
                "<div style='font-size: 0.76rem; font-weight: 600; text-transform: uppercase; color: #9BA3B8; margin-bottom: 8px;'>Select Indicator to Inspect</div>",
                unsafe_allow_html=True,
            )

            indicator_options = {
                f"[{ind.type.value.upper()}] {ind.normalized_value} ({ind.confidence_score:.0f}%)": ind.id
                for ind in filtered
            }
            selected_label = st.radio(
                "Indicators",
                options=list(indicator_options.keys()),
                label_visibility="collapsed",
                key="lookup_radio_selection",
            )
            selected_id = indicator_options[selected_label]

    with col_detail:
        selected_ind = db.get_indicator_by_id(selected_id)
        if selected_ind:
            aging_res = aging_engine.evaluate_indicator(selected_ind, as_of=now)
            score_res = confidence_scorer.calculate_score(selected_ind, as_of=now)
            relationships = db.get_relationships(selected_ind.id)

            with st.container(border=True, key="lookup-detail-card"):
                st.markdown(
                    f"""
                    <div style="margin-bottom: 14px;">
                        <div style="font-size: 0.72rem; text-transform: uppercase; color: #656D84; font-weight: 600;">Normalized Observable</div>
                        <div class="ig-mono" style="font-size: 1.15rem; font-weight: 600; color: #00E5A3; margin: 2px 0 8px 0; word-break: break-all;">{selected_ind.normalized_value}</div>
                        <div style="display: flex; gap: 8px; flex-wrap: wrap;">
                            {get_type_badge(selected_ind.type)}
                            {get_aging_badge(aging_res.status, aging_res.days_since_last_seen if aging_res.days_since_last_seen is not None and aging_res.days_since_last_seen >= 0 else 0)}
                            {get_confidence_pill(score_res.score)}
                            <span class="ig-badge ig-badge-domain">{len(selected_ind.observations)} Observation(s)</span>
                            <span class="ig-badge ig-badge-ipv4">{len(relationships)} Connection(s)</span>
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                # Metadata Table
                tags_html = (
                    " ".join([f"<span class='ig-badge ig-badge-domain'>{t}</span>" for t in selected_ind.tags])
                    if selected_ind.tags
                    else "<span style='color:#656D84;'>None</span>"
                )
                first_seen_str = (
                    selected_ind.first_seen.strftime("%Y-%m-%d %H:%M:%S UTC")
                    if selected_ind.first_seen
                    else "Undated observation"
                )
                last_seen_str = (
                    selected_ind.last_seen.strftime("%Y-%m-%d %H:%M:%S UTC")
                    if selected_ind.last_seen
                    else "Undated observation"
                )

                st.markdown(
                    f"""
                    <div class="ig-card-secondary" style="font-size: 0.82rem; margin-bottom: 14px;">
                        <div style="margin-bottom: 5px;"><b>Raw Ingested Value:</b> <code class="ig-mono">{selected_ind.raw_value}</code></div>
                        <div style="margin-bottom: 5px;"><b>First Sighting:</b> <span class="ig-mono">{first_seen_str}</span></div>
                        <div style="margin-bottom: 5px;"><b>Last Sighting:</b> <span class="ig-mono">{last_seen_str}</span></div>
                        <div style="margin-bottom: 5px;"><b>Total Observations:</b> <span class="ig-mono">{selected_ind.observation_count}</span> recorded</div>
                        <div><b>Tags:</b> {tags_html}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                # Operational Guidance Callout
                st.markdown(
                    f"""
                    <div class="ig-callout ig-callout-info">
                        <b>Operational Guidance:</b> {aging_res.operational_guidance}
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

                # Cross-Navigation Actions
                act_col1, act_col2 = st.columns(2)
                with act_col1:
                    if st.button(
                        "View in Relationship Graph", use_container_width=True, key=f"btn_graph_{selected_ind.id}"
                    ):
                        st.session_state["nav_page"] = "Relationship Graph"
                        st.session_state["graph_focus_id"] = selected_ind.id
                        st.rerun()
                with act_col2:
                    if st.button(
                        "View Evidence Assessment", use_container_width=True, key=f"btn_assess_{selected_ind.id}"
                    ):
                        st.session_state["nav_page"] = "Evidence Assessment"
                        st.session_state["assess_selected_id"] = selected_ind.id
                        st.rerun()

                # Evidence & Provenance Section
                st.markdown(
                    "<h4 style='color: #F0F3FA; font-size: 0.95rem; margin-top: 16px; margin-bottom: 6px;'>Source Provenance & Observation Records</h4>",
                    unsafe_allow_html=True,
                )
                if selected_ind.observations:
                    for idx, obs in enumerate(selected_ind.observations, start=1):
                        render_observation_provenance_card(obs, index=idx)
                else:
                    st.caption("No individual observation provenance entries attached.")

                # Connected Infrastructure Relationships
                st.markdown(
                    "<h4 style='color: #F0F3FA; font-size: 0.95rem; margin-top: 16px; margin-bottom: 6px;'>Correlated Infrastructure Relationships</h4>",
                    unsafe_allow_html=True,
                )
                if relationships:
                    for rel in relationships:
                        is_src = rel["source_indicator_id"] == selected_ind.id
                        direction = "Outgoing" if is_src else "Incoming"
                        peer_val = rel["target_value"] if is_src else rel["source_value"]
                        peer_type = rel["target_type"] if is_src else rel["source_type"]
                        assoc_cls = rel.get("association_class", "LEGACY_UNVERIFIED")

                        if assoc_cls == "DIRECT_EVIDENCE":
                            assoc_badge = '<span class="ig-badge ig-badge-active">Direct Evidence</span>'
                            border_color = "#00E5A3"
                        elif assoc_cls == "CORROBORATED":
                            assoc_badge = '<span class="ig-badge ig-badge-domain">Corroborated</span>'
                            border_color = "#38BDF8"
                        elif assoc_cls == "ANALYTICAL_HYPOTHESIS":
                            assoc_badge = '<span class="ig-badge ig-badge-aging">Analytical Hypothesis</span>'
                            border_color = "#E5A83B"
                        else:
                            assoc_badge = '<span class="ig-badge ig-badge-stale">Legacy Unverified</span>'
                            border_color = "#656D84"

                        st.markdown(
                            f"""
                            <div style="border-left: 3px solid {border_color}; padding: 8px 12px; margin-bottom: 8px; background-color: #13161F; border-top: 1px solid #252B3D; border-right: 1px solid #252B3D; border-bottom: 1px solid #252B3D; border-radius: 0 4px 4px 0; font-size: 0.82rem;">
                                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
                                    <div>
                                        <span style="font-weight: 600; color: #9BA3B8;">{direction}:</span>
                                        <code class="ig-mono" style="color: #00E5A3; margin-left: 4px;">{rel["relationship_type"]}</code>
                                        <span>&rarr;</span>
                                        <span class="ig-badge ig-badge-domain" style="margin-left: 4px;">{peer_type.upper()}</span>
                                        <code class="ig-mono">{peer_val}</code>
                                    </div>
                                    {assoc_badge}
                                </div>
                                <div style="color: #9BA3B8; font-size: 0.76rem; margin-top: 3px;">
                                    Evidence: {rel.get("description", "Documented relationship")} (Confidence: {rel.get("confidence", 50):.0f}%)
                                </div>
                            </div>
                            """,
                            unsafe_allow_html=True,
                        )
                else:
                    st.caption("No explicit evidence-backed relationships attached to this indicator.")

                # Optional On-Demand Passive Threat Enrichment
                st.markdown(
                    "<h4 style='color: #F0F3FA; font-size: 0.95rem; margin-top: 20px; margin-bottom: 6px;'>External Intelligence Enrichment (AlienVault OTX)</h4>",
                    unsafe_allow_html=True,
                )
                st.caption(
                    "Analyst-initiated query against AlienVault OTX community pulses. Queries are strictly read-only and never triggered automatically during ingestion."
                )

                exp_col1, exp_col2 = st.columns([2, 1])
                with exp_col1:
                    custom_key = st.text_input(
                        "Optional OTX API Key (session only)",
                        type="password",
                        placeholder="Enter key or leave blank if configured in environment",
                        key=f"otx_key_{selected_ind.id}",
                        help="Never stored in database, never logged. Kept in volatile session state.",
                    )
                with exp_col2:
                    enrich_btn = st.button("Query AlienVault OTX", key=f"btn_otx_{selected_ind.id}")

                if enrich_btn:
                    with st.spinner("Querying AlienVault OTX API..."):
                        otx_res = otx_client.query_indicator(
                            ioc_type=selected_ind.type,
                            value=selected_ind.normalized_value,
                            api_key=custom_key if custom_key.strip() else None,
                        )
                    if otx_res.success:
                        cached_label = (
                            "<span class='ig-badge ig-badge-stale'>Cached (1hr TTL)</span>"
                            if otx_res.cached
                            else "<span class='ig-badge ig-badge-active'>Live Result</span>"
                        )
                        st.markdown(
                            f"""
                            <div style="background-color: #13161F; border: 1px solid #252B3D; border-radius: 4px; padding: 12px; margin-top: 8px; font-size: 0.82rem;">
                                <div style="display: flex; justify-content: space-between; margin-bottom: 6px;">
                                    <span style="font-weight: 600; color: #F0F3FA;">OTX Community Pulse Matches: <b>{otx_res.pulse_count}</b></span>
                                    {cached_label}
                                </div>
                                <div style="color: #9BA3B8; margin-bottom: 4px;">
                                    <b>Threat Actors:</b> {", ".join(otx_res.threat_names) if otx_res.threat_names else "None identified"}
                                </div>
                                <div style="color: #9BA3B8; margin-bottom: 4px;">
                                    <b>Malware Families:</b> {", ".join(otx_res.malware_families) if otx_res.malware_families else "None identified"}
                                </div>
                                <div style="color: #9BA3B8; margin-bottom: 4px;">
                                    <b>Associated Tags:</b> {" ".join([f"<span class='ig-badge ig-badge-domain'>{t}</span>" for t in otx_res.tags[:10]]) if otx_res.tags else "None"}
                                </div>
                                {f'<div style="color: #9BA3B8; margin-bottom: 4px;"><b>ASN / Geo:</b> {otx_res.asn or ""} ({otx_res.country_name or ""})</div>' if otx_res.country_name or otx_res.asn else ""}
                                <div style="font-size: 0.74rem; color: #656D84; margin-top: 6px;">
                                    Queried: {otx_res.queried_at}
                                </div>
                            </div>
                            """,
                            unsafe_allow_html=True,
                        )
                    else:
                        st.warning(f"OTX notice: {otx_res.error_message}")
