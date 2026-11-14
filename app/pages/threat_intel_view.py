"""
Threat Intelligence Synthesis - IntelGraph Threat Intelligence & Infrastructure Explorer.
Real-time visibility into monitored public infrastructure, observable freshness, and reporting coverage.
Strictly queries public intelligence records to protect private analyst workspaces.
"""

from datetime import datetime, timezone

import pandas as pd
import streamlit as st

from app.components.ui_cards import render_metric_card
from intelgraph.aging.lifecycle import aging_engine
from intelgraph.database.repository import get_active_db_manager


def render_threat_intel_page():
    st.markdown(
        """
    <div>
        <h2>Threat Intelligence Synthesis</h2>
        <div class="ig-page-subtitle">
            Correlated public infrastructure, observable distribution, reporting provenance, and forensic freshness lifecycles.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    db = get_active_db_manager()
    total_count = db.count_indicators(public_only=True)
    indicators = db.list_indicators(limit=10000, public_only=True)

    if total_count == 0:
        with st.container(border=True, key="intel-empty-card"):
            st.markdown(
                """
                <div style="text-align: center; padding: 48px 24px;">
                    <div style="display: inline-block; width: 44px; height: 44px; border-radius: 50%; background: rgba(0, 229, 163, 0.1); border: 1px solid rgba(0, 229, 163, 0.3); line-height: 44px; font-size: 20px; color: #00E5A3; margin-bottom: 12px;">
                        ▤
                    </div>
                    <h3 style="margin-bottom: 8px; color: #F0F3FA;">No Verified Public Indicators Currently Indexed</h3>
                    <p style="color: #9BA3B8; max-width: 560px; margin: 0 auto 20px auto; font-size: 0.90rem; line-height: 1.55;">
                        Public indicators populate incrementally from authorized upstream threat feeds (abuse.ch ThreatFox, abuse.ch URLhaus).
                        Synthetic test fixtures and unverified records are strictly quarantined from public synthesis.
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )
            col_l, col_btn, col_r = st.columns([1.5, 1, 1.5])
            with col_btn:
                if st.button(
                    "Search Threat Indicators", type="primary", use_container_width=True, key="intel_goto_search"
                ):
                    st.session_state["nav_page"] = "Threat Lookup"
                    st.rerun()
        return

    # Count by IOC types
    domains_count = sum(1 for i in indicators if i.type.value == "domain")
    ipv4_count = sum(1 for i in indicators if i.type.value == "ipv4")
    ipv6_count = sum(1 for i in indicators if i.type.value == "ipv6")
    url_count = sum(1 for i in indicators if i.type.value == "url")
    hashes_count = sum(1 for i in indicators if i.type.value in ("md5", "sha1", "sha256"))

    # Compute aging distribution
    now = datetime.now(timezone.utc)
    aging_counts = {"active": 0, "aging": 0, "stale": 0}
    for ind in indicators:
        assessment = aging_engine.evaluate_indicator(ind, as_of=now)
        aging_counts[assessment.status.value] += 1

    # Source distribution
    source_counts: dict[str, int] = {}
    for ind in indicators:
        for obs in ind.observations:
            s_name = obs.source_name
            source_counts[s_name] = source_counts.get(s_name, 0) + 1

    # Top Metric Cards (Row 1: Infrastructure Breakdown)
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_metric_card(
            title="Total Public Indicators",
            value=f"{total_count:,}",
            subtitle="Verified public corpus",
            badge_text="Public Corpus",
            badge_class="ig-badge-domain",
        )
    with c2:
        render_metric_card(
            title="Domains",
            value=f"{domains_count:,}",
            subtitle=f"{domains_count / total_count * 100:.1f}% of infrastructure",
            badge_text="DNS / Host",
            badge_class="ig-badge-domain",
        )
    with c3:
        render_metric_card(
            title="IP Addresses",
            value=f"{(ipv4_count + ipv6_count):,}",
            subtitle=f"{ipv4_count} IPv4, {ipv6_count} IPv6",
            badge_text="Network",
            badge_class="ig-badge-ipv4",
        )
    with c4:
        render_metric_card(
            title="Payloads & URLs",
            value=f"{(hashes_count + url_count):,}",
            subtitle=f"{hashes_count} hashes, {url_count} URLs",
            badge_text="Artifacts",
            badge_class="ig-badge-hash",
        )

    # Aging Distribution Row (Row 2: Temporal Lifecycles)
    st.markdown(
        "<h3 style='margin: 28px 0 12px 0; font-size: 1.15rem; color: #F0F3FA;'>Temporal Lifecycle Aging</h3>",
        unsafe_allow_html=True,
    )
    a1, a2, a3 = st.columns(3)
    with a1:
        render_metric_card(
            title="Recently Observed",
            value=f"{aging_counts['active']:,}",
            subtitle="Active observation within 14 days",
            badge_text="Active",
            badge_class="ig-badge-active",
        )
    with a2:
        render_metric_card(
            title="Aging Observations",
            value=f"{aging_counts['aging']:,}",
            subtitle="Observed 15–60 days ago",
            badge_text="Aging",
            badge_class="ig-badge-aging",
        )
    with a3:
        render_metric_card(
            title="Stale Observations",
            value=f"{aging_counts['stale']:,}",
            subtitle="Older than 60 days (dormant)",
            badge_text="Stale",
            badge_class="ig-badge-stale",
        )

    # Observable Class Distribution Chart
    st.markdown(
        "<h3 style='margin: 28px 0 12px 0; font-size: 1.15rem; color: #F0F3FA;'>Observable Class Distribution</h3>",
        unsafe_allow_html=True,
    )
    with st.container(border=True, key="intel-charts-card"):
        dist_df = pd.DataFrame(
            {
                "Observable Type": ["Domain", "IPv4", "IPv6", "URL", "File Hashes"],
                "Count": [domains_count, ipv4_count, ipv6_count, url_count, hashes_count],
            }
        ).set_index("Observable Type")
        st.bar_chart(dist_df, color="#00E5A3", height=220)

    # Searchable & Filterable Threat Corpus Table
    st.markdown(
        "<h3 style='margin: 28px 0 12px 0; font-size: 1.15rem; color: #F0F3FA;'>Indexed Threat Observables</h3>",
        unsafe_allow_html=True,
    )

    with st.container(border=True, key="intel-filter-card"):
        fc1, fc2 = st.columns([3, 1])
        with fc1:
            table_search = st.text_input(
                "Filter observables",
                placeholder="Type to filter by value, source, or tag...",
                label_visibility="collapsed",
                key="intel_table_search",
            )
        with fc2:
            type_select = st.selectbox(
                "Filter Type",
                options=["All Classes", "domain", "ipv4", "ipv6", "url", "md5", "sha1", "sha256"],
                label_visibility="collapsed",
                key="intel_table_type",
            )

    filtered_indicators = indicators
    if type_select != "All Classes":
        filtered_indicators = [i for i in filtered_indicators if i.type.value == type_select]
    if table_search.strip():
        q_low = table_search.strip().lower()
        filtered_indicators = [
            i
            for i in filtered_indicators
            if q_low in i.normalized_value.lower() or any(q_low in o.source_name.lower() for o in i.observations)
        ]

    rows = []
    for ind in filtered_indicators[:100]:
        last_str = ind.last_seen.strftime("%Y-%m-%d %H:%M UTC") if ind.last_seen else "Undated"
        sources_str = ", ".join(sorted(list({o.source_name for o in ind.observations}))) or "Direct Collection"
        rows.append(
            {
                "Type": ind.type.value.upper(),
                "Observable Value": ind.normalized_value,
                "Observations": ind.observation_count,
                "Sources": sources_str,
                "Last Seen": last_str,
                "Evidence Rating": f"{ind.confidence_score:.0f} / 100",
            }
        )

    if rows:
        df = pd.DataFrame(rows)
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.info("No indicators match the specified filter criteria.")
