"""
Threat Intelligence Overview - IntelGraph Threat Intelligence & Infrastructure Explorer.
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
            Correlated public infrastructure, observable distribution, and forensic freshness lifecycles.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    db = get_active_db_manager()
    # Query public indicators strictly
    indicators = db.list_indicators(limit=1000, public_only=True)
    total_count = len(indicators)

    if total_count == 0:
        with st.container(border=True, key="intel-empty-card"):
            st.markdown(
                """
                <div style="text-align: center; padding: 48px 24px;">
                    <h3 style="margin-bottom: 8px; color: #F0F3FA;">No Verified Public Indicators Currently Indexed</h3>
                    <p style="color: #9BA3B8; max-width: 560px; margin: 0 auto 20px auto; font-size: 0.90rem; line-height: 1.5;">
                        Public indicators populate incrementally from scheduled upstream feeds (abuse.ch ThreatFox, abuse.ch URLhaus).
                        Synthetic demonstration records and manual QA test fixtures are strictly quarantined from public synthesis.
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
    ips_count = sum(1 for i in indicators if "ipv" in i.type.value)
    hashes_count = sum(1 for i in indicators if i.type.value in ("md5", "sha1", "sha256"))

    # Compute aging distribution
    now = datetime.now(timezone.utc)
    aging_counts = {"active": 0, "aging": 0, "stale": 0}
    for ind in indicators:
        assessment = aging_engine.evaluate_indicator(ind, as_of=now)
        aging_counts[assessment.status.value] += 1

    # Top Metric Cards (Row 1)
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
            value=f"{ips_count:,}",
            subtitle=f"{ips_count / total_count * 100:.1f}% of infrastructure",
            badge_text="Network",
            badge_class="ig-badge-ipv4",
        )
    with c4:
        render_metric_card(
            title="File Hashes",
            value=f"{hashes_count:,}",
            subtitle=f"{hashes_count / total_count * 100:.1f}% of infrastructure",
            badge_text="Payloads",
            badge_class="ig-badge-hash",
        )

    # Aging Distribution Row (Row 2)
    st.markdown(
        "<h3 style='margin: 24px 0 10px 0; font-size: 1.10rem; color: #F0F3FA;'>Temporal Lifecycle Aging</h3>",
        unsafe_allow_html=True,
    )
    a1, a2, a3 = st.columns(3)
    with a1:
        render_metric_card(
            title="Recently Observed",
            value=f"{aging_counts['active']:,}",
            subtitle="Seen within last 14 days",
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

    # Recent Intelligence Table
    st.markdown(
        "<h3 style='margin: 28px 0 10px 0; font-size: 1.10rem; color: #F0F3FA;'>Indexed Threat Observables</h3>",
        unsafe_allow_html=True,
    )

    rows = []
    for ind in indicators[:50]:
        last_str = ind.last_seen.strftime("%Y-%m-%d %H:%M") if ind.last_seen else "Undated"
        sources_str = ", ".join(list({o.source_name for o in ind.observations})) or "N/A"
        rows.append(
            {
                "Type": ind.type.value.upper(),
                "Observable Value": ind.normalized_value,
                "Observations": ind.observation_count,
                "Sources": sources_str,
                "Last Seen": last_str,
                "Rating": f"{ind.confidence_score:.0f}",
            }
        )

    df = pd.DataFrame(rows)
    st.dataframe(df, use_container_width=True, hide_index=True)
