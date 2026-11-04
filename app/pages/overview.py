"""
Overview Dashboard Page for IntelGraph.
Provides high-level intelligence metrics, freshness distribution, source coverage, and recent imports.
"""

from datetime import datetime, timezone
import pandas as pd
import streamlit as st
from intelgraph.database.repository import db_manager
from intelgraph.aging.lifecycle import aging_engine, AgingStatus
from app.components.ui_cards import (
    render_metric_card,
    get_type_badge,
    get_confidence_pill,
    get_aging_badge,
)


def render_overview_page():
    st.markdown("""
    <div style="margin-bottom: 24px;">
        <h2 style="margin: 0; color: #f8fafc; font-weight: 700;">Executive Threat Intelligence Overview</h2>
        <p style="color: #94a3b8; margin: 4px 0 0 0; font-size: 0.95rem;">
            Real-time status of normalized indicators, observational freshness, and provenance telemetry.
        </p>
    </div>
    """, unsafe_allow_html=True)

    indicators = db_manager.list_indicators(limit=500)
    total_count = len(indicators)

    if total_count == 0:
        st.info("No indicators currently loaded. Use the Data Import Center or load the synthetic dataset from the sidebar to populate intelligence.")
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

    # Floating Metric Row
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_metric_card(
            title="Total Indicators",
            value=f"{total_count:,}",
            subtitle=f"{total_count} indicators available for active investigation",
            icon="🛡️",
            badge_text="Ready",
            badge_class="ig-badge-domain",
        )
    with c2:
        render_metric_card(
            title="Domains",
            value=f"{domains_count:,}",
            subtitle="C2 endpoints, phish lures, exfil gates",
            icon="🌐",
            badge_text=f"{domains_count/total_count*100:.0f}%" if total_count else "0%",
            badge_class="ig-badge-domain",
        )
    with c3:
        render_metric_card(
            title="IP Addresses",
            value=f"{ips_count:,}",
            subtitle="IPv4 & IPv6 routing infrastructure",
            icon="📍",
            badge_text=f"{ips_count/total_count*100:.0f}%" if total_count else "0%",
            badge_class="ig-badge-ipv4",
        )
    with c4:
        render_metric_card(
            title="File Hashes",
            value=f"{hashes_count:,}",
            subtitle="MD5, SHA-1, SHA-256 signatures",
            icon="📦",
            badge_text=f"{hashes_count/total_count*100:.0f}%" if total_count else "0%",
            badge_class="ig-badge-hash",
        )

    st.markdown("<div style='height: 16px;'></div>", unsafe_allow_html=True)

    # Middle Row: Freshness Breakdown & Source Coverage
    col_fresh, col_sources = st.columns([1, 1])

    with col_fresh:
        st.markdown('<div class="ig-card">', unsafe_allow_html=True)
        st.subheader("Observational Freshness Lifecycle")
        st.caption("Categorized by temporal recency of supporting observations. Freshness measures recency, not malicious intent.")

        fresh_df = pd.DataFrame([
            {"Status": "Active (<= 14 days)", "Count": aging_counts["active"], "Percentage": f"{aging_counts['active']/total_count*100:.1f}%"},
            {"Status": "Aging (15 - 60 days)", "Count": aging_counts["aging"], "Percentage": f"{aging_counts['aging']/total_count*100:.1f}%"},
            {"Status": "Stale (> 60 days)", "Count": aging_counts["stale"], "Percentage": f"{aging_counts['stale']/total_count*100:.1f}%"},
        ])
        st.dataframe(fresh_df, use_container_width=True, hide_index=True)
        st.markdown('</div>', unsafe_allow_html=True)

    with col_sources:
        st.markdown('<div class="ig-card">', unsafe_allow_html=True)
        st.subheader("Source Intelligence Coverage")
        st.caption("Distribution of reporting sources contributing validated telemetry.")

        source_counts = {}
        for ind in indicators:
            for obs in ind.observations:
                src = obs.source_name
                source_counts[src] = source_counts.get(src, 0) + 1

        src_df = pd.DataFrame(
            [{"Source": k, "Observations": v} for k, v in sorted(source_counts.items(), key=lambda x: x[1], reverse=True)]
        )
        if not src_df.empty:
            st.dataframe(src_df.head(6), use_container_width=True, hide_index=True)
        else:
            st.write("No distinct source records recorded.")
        st.markdown('</div>', unsafe_allow_html=True)

    # Bottom Row: Recent Observations & Import History
    st.markdown('<div class="ig-card">', unsafe_allow_html=True)
    st.subheader("Recent Intelligence Observations")
    st.caption("Chronological stream of verified observations and source claims.")

    recent_rows = []
    for ind in indicators[:12]:
        for obs in ind.observations[:2]:
            assessment = aging_engine.evaluate_timestamp(obs.observed_time, as_of=now)
            recent_rows.append({
                "Indicator": ind.normalized_value,
                "Type": ind.type.value.upper(),
                "Source": obs.source_name,
                "Reference": obs.source_ref or "-",
                "Observed": obs.observed_time.strftime("%Y-%m-%d %H:%M"),
                "Freshness": assessment.status_label,
                "Context": obs.evidence_description or "General telemetry",
            })

    if recent_rows:
        st.dataframe(pd.DataFrame(recent_rows), use_container_width=True, hide_index=True)
    else:
        st.write("No observation records available.")

    st.markdown('</div>', unsafe_allow_html=True)

    # Batch Import Audit Log
    history = db_manager.get_import_history(limit=5)
    if history:
        st.markdown('<div class="ig-card">', unsafe_allow_html=True)
        st.subheader("Audit Log: Recent Feed Ingestions")
        hist_df = pd.DataFrame([
            {
                "Batch Filename": h["filename"],
                "Accepted": h["accepted_records"],
                "Duplicates Merged": h["duplicate_records"],
                "Rejected": h["rejected_records"],
                "Import Timestamp": h["imported_at"][:19].replace("T", " ") + " UTC",
            }
            for h in history
        ])
        st.dataframe(hist_df, use_container_width=True, hide_index=True)
        st.markdown('</div>', unsafe_allow_html=True)
