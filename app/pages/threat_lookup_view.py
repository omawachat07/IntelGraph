"""
Public Threat Lookup Page - IntelGraph Threat Intelligence & Infrastructure Explorer.
Universal search engine for domains, IP addresses, URLs, and file hashes.
Enforces public/private boundaries, displays forensic source provenance,
and provides honest no-result states without falsely declaring indicators benign.
"""

from datetime import datetime, timezone

import streamlit as st

from app.components.ui_cards import (
    get_aging_badge,
    get_type_badge,
    render_metric_card,
    render_observation_provenance_card,
)
from intelgraph.aging.lifecycle import aging_engine
from intelgraph.database.repository import get_active_db_manager
from intelgraph.enrichment.otx import otx_client
from intelgraph.indicators.types import detect_and_normalize_ioc
from intelgraph.scoring.model import confidence_scorer


def render_threat_lookup_page():
    st.markdown(
        """
    <div>
        <h2>Threat Lookup</h2>
        <div class="ig-page-subtitle">
            Search, evaluate, and inspect domains, IP addresses, and file hashes across verified public intelligence collections.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    db = get_active_db_manager()

    # Pre-populate query if forwarded from Home search
    initial_query = st.session_state.pop("lookup_search_query", "")

    # Prominent Search Input Box
    with st.container(border=True, key="lookup-search-container"):
        with st.form("threat_lookup_form", border=False):
            c_input, c_btn = st.columns([3.5, 1])
            with c_input:
                search_input = st.text_input(
                    "Search Observable or Digest",
                    value=initial_query,
                    placeholder="Enter domain, IPv4, IPv6, URL, MD5, SHA-1, SHA-256...",
                    key="threat_search_input",
                )
            with c_btn:
                st.markdown("<div style='height: 28px;'></div>", unsafe_allow_html=True)
                st.form_submit_button("Search Intelligence", type="primary", use_container_width=True)

    # If user provided a search query
    query = search_input.strip()
    if query:
        # Step 1: RFC Format Detection and Validation
        is_valid, normalized, ioc_type, err = detect_and_normalize_ioc(query)

        if not is_valid or not normalized or not ioc_type:
            # OUTCOME: Invalid Indicator Syntax
            st.markdown(
                f"""
                <div class="ig-card" style="border-left: 3px solid #EF4444; padding: 18px 24px; margin-top: 16px;">
                    <div style="font-weight: 600; color: #EF4444; font-size: 0.95rem; margin-bottom: 4px;">
                        Invalid Indicator Format (RFC Validation Failed)
                    </div>
                    <div style="font-size: 0.88rem; color: #F0F3FA; margin-bottom: 6px;">
                        {err or "The supplied query could not be normalized to a recognized indicator format."}
                    </div>
                    <div style="font-size: 0.80rem; color: #9BA3B8;">
                        Please verify the input format. Supported observables: Fully qualified domain names (RFC 1035), IPv4 (RFC 791), IPv6 (RFC 4291), or cryptographic hashes (MD5, SHA-1, SHA-256).
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            return

        # Step 2: Query Public Database (Scoped by Authentication)
        # Unauthenticated queries strictly enforce public_only=True
        is_auth = st.session_state.get("is_authenticated", False)
        current_user = st.session_state.get("authenticated_user") if is_auth else None

        if is_auth and current_user:
            indicator = db.get_indicator_by_value(normalized, ioc_type=ioc_type, owner_id=current_user)
        else:
            indicator = db.get_indicator_by_value(normalized, ioc_type=ioc_type, public_only=True)

        if not indicator:
            # OUTCOME: No Matching Intelligence Found
            st.markdown(
                f"""
                <div class="ig-card" style="border-left: 3px solid #38BDF8; padding: 22px 24px; margin-top: 16px;">
                    <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 6px;">
                        <span class="ig-badge ig-badge-domain">{ioc_type.value.upper()}</span>
                        <code style="font-size: 0.95rem; color: #F0F3FA;">{normalized}</code>
                    </div>
                    <div style="font-weight: 600; color: #F0F3FA; font-size: 1.05rem; margin: 8px 0 4px 0;">
                        No Intelligence Found in Currently Indexed Sources
                    </div>
                    <p style="font-size: 0.88rem; color: #9BA3B8; line-height: 1.5; margin-bottom: 12px;">
                        IntelGraph searched active public threat collections (ThreatFox, URLhaus) and found no reported observations for this observable.
                    </p>
                    <div style="padding: 10px 14px; background: #13161F; border-radius: 4px; border: 1px solid #252B3D; font-size: 0.82rem; color: #E5A83B;">
                        <strong>Important Security Caveat:</strong> The absence of intelligence in currently indexed sources does <em>not</em> guarantee that this observable is benign or safe. New or targeted threats may not yet be cataloged in public feeds.
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            # Optional OTX Community Lookup on-demand
            st.markdown("<div style='margin-top: 18px;'></div>", unsafe_allow_html=True)
            with st.expander("Perform Ad-Hoc Community Lookup (AlienVault OTX)"):
                st.caption(
                    "Query AlienVault OTX community pulses in real-time. Operates read-only; queries are cached for 1 hour."
                )
                if st.button("Check AlienVault OTX", key="otx_check_btn"):
                    with st.spinner("Querying AlienVault OTX REST API..."):
                        otx_res = otx_client.query_indicator(ioc_type, normalized)
                    if otx_res.success:
                        if otx_res.pulse_count > 0:
                            st.success(
                                f"AlienVault OTX reports {otx_res.pulse_count} active threat pulse(s) referencing this indicator."
                            )
                            for p in otx_res.pulse_names[:5]:
                                st.markdown(f"- **{p}**")
                        else:
                            st.info("AlienVault OTX recorded 0 threat pulses for this indicator.")
                    else:
                        st.warning(f"AlienVault OTX: {otx_res.error_message}")
            return

        # OUTCOME: Intelligence Located!
        now = datetime.now(timezone.utc)
        assessment = confidence_scorer.calculate_score(indicator, as_of=now)
        aging = aging_engine.evaluate_indicator(indicator, as_of=now)

        # Overview Header Card
        with st.container(border=True, key="threat-result-card"):
            st.markdown(
                f"""
                <div style="display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: 8px;">
                    <div>
                        <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 6px;">
                            {get_type_badge(indicator.type)}
                            {get_aging_badge(aging.status, aging.days_since_last_seen or 0)}
                            <span class="ig-badge ig-badge-domain" style="text-transform: uppercase;">Public Corpus</span>
                        </div>
                        <h3 style="font-family: 'IBM Plex Mono', monospace; font-size: 1.30rem; color: #F0F3FA; word-break: break-all; margin: 4px 0;">
                            {indicator.normalized_value}
                        </h3>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            # Metrics Row
            m1, m2, m3, m4 = st.columns(4)
            with m1:
                render_metric_card(
                    title="Evidence Rating",
                    value=f"{assessment.score:.0f} / 100",
                    subtitle=f"Evidence tier: {assessment.rating_tier}",
                    badge_text=assessment.rating_tier,
                    badge_class="ig-badge-domain" if assessment.score >= 70 else "ig-badge-ipv4",
                )
            with m2:
                render_metric_card(
                    title="Observations",
                    value=f"{indicator.observation_count}",
                    subtitle=f"Across {len({o.source_name for o in indicator.observations})} source(s)",
                    badge_text="Recorded",
                    badge_class="ig-badge-domain",
                )
            with m3:
                aging_txt = (
                    f"Last observed {aging.days_since_last_seen}d ago"
                    if aging.days_since_last_seen is not None
                    else "Undated observation"
                )
                render_metric_card(
                    title="Freshness",
                    value=aging.status_label,
                    subtitle=aging_txt,
                    badge_text=f"{aging.days_since_last_seen}d" if aging.days_since_last_seen is not None else "N/A",
                    badge_class="ig-badge-active" if aging.status.value == "active" else "ig-badge-stale",
                )
            with m4:
                first_seen_str = (
                    indicator.first_seen.strftime("%Y-%m-%d %H:%M UTC") if indicator.first_seen else "Undated"
                )
                render_metric_card(
                    title="First Seen",
                    value=first_seen_str[:10],
                    subtitle=f"Recorded: {first_seen_str}",
                    badge_text="Initial",
                    badge_class="ig-badge-domain",
                )

        # 4-Pillar Transparent Scoring Breakdown
        with st.container(border=True, key="threat-factors-card"):
            st.subheader("Explainable Confidence Pillars")
            st.caption("Mathematical breakdown showing exact weights, ratios, and awarded evidence points:")
            f_cols = st.columns(4)
            for col, (f_key, factor) in zip(f_cols, assessment.factors.items()):
                with col:
                    st.markdown(
                        f"""
                        <div style="background-color: #13161F; padding: 12px; border-radius: 4px; border: 1px solid #252B3D; min-height: 160px;">
                            <div style="font-size: 0.76rem; font-weight: 600; color: #00E5A3; text-transform: uppercase;">
                                {factor.name}
                            </div>
                            <div style="font-size: 1.3rem; font-weight: 700; color: #F0F3FA; margin: 3px 0;">
                                +{factor.points_awarded:.1f} <span style="font-size: 0.74rem; color: #9BA3B8;">/ {factor.max_points:.0f} pts</span>
                            </div>
                            <div style="font-size: 0.72rem; color: #656D84; margin-bottom: 6px;">
                                Weight: {factor.weight * 100:.0f}%
                            </div>
                            <div style="font-size: 0.78rem; color: #F0F3FA; line-height: 1.35;">
                                {factor.rationale}
                            </div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )

        # Source Provenance & Observations Timeline
        st.markdown(
            f"<h3 style='margin: 24px 0 8px 0; font-size: 1.10rem; color: #F0F3FA;'>Source Provenance ({len(indicator.observations)} Records)</h3>",
            unsafe_allow_html=True,
        )
        for i, obs in enumerate(indicator.observations, 1):
            render_observation_provenance_card(obs, i)

        # Connected Infrastructure Relationships
        rels = db.get_relationships(indicator_id=indicator.id, public_only=True)
        if rels:
            st.markdown(
                f"<h3 style='margin: 24px 0 8px 0; font-size: 1.10rem; color: #F0F3FA;'>Connected Infrastructure ({len(rels)} Relationships)</h3>",
                unsafe_allow_html=True,
            )
            for r in rels:
                other_val = r["target_value"] if r["source_value"] == indicator.normalized_value else r["source_value"]
                other_type = r["target_type"] if r["source_value"] == indicator.normalized_value else r["source_type"]
                assoc_class = r.get("association_class", "ANALYTICAL_HYPOTHESIS")
                st.markdown(
                    f"""
                    <div style="background: #161922; border: 1px solid #252B3D; padding: 10px 14px; border-radius: 4px; margin-bottom: 6px; display: flex; justify-content: space-between; align-items: center;">
                        <div>
                            <span class="ig-badge ig-badge-domain">{assoc_class.replace("_", " ")}</span>
                            <span style="font-size: 0.85rem; color: #9BA3B8; margin: 0 8px;">{r["relationship_type"]}</span>
                            <code style="color: #00E5A3;">{other_val}</code>
                            <span style="font-size: 0.78rem; color: #656D84; margin-left: 6px;">({other_type.upper()})</span>
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

        # Quick Actions Row (Graph exploration & STIX export)
        col_act1, col_act2, col_act3 = st.columns([1.2, 1.2, 2])
        with col_act1:
            if st.button("Explore in Relationship Graph", use_container_width=True, key="explore_in_graph_btn"):
                st.session_state["nav_page"] = "Relationship Explorer"
                st.session_state["graph_focus_node"] = indicator.normalized_value
                st.rerun()
    else:
        # Initial State: Display Public Search Instructions & Popular Samples
        st.markdown(
            """
            <div class="ig-card" style="text-align: center; padding: 36px 20px; margin-top: 12px;">
                <h3 style="margin-bottom: 8px; color: #F0F3FA; font-size: 1.10rem;">Universal Threat Search Engine</h3>
                <p style="color: #9BA3B8; max-width: 580px; margin: 0 auto 18px auto; font-size: 0.88rem; line-height: 1.6;">
                    Enter any suspicious observable into the search bar above to inspect multi-source intelligence, timeline provenance, and relational telemetry.
                </p>
            </div>
            """,
            unsafe_allow_html=True,
        )
