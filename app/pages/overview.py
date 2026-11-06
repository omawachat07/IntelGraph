"""
Overview Page - IntelGraph Threat Intelligence Workbench.
Presents verified repository metrics, observable class distribution,
observational freshness lifecycles, and collection source coverage.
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
    <div>
        <h2>Intelligence Overview</h2>
        <div class="ig-page-subtitle">
            Repository status, observable distribution, collection freshness, and source telemetry.
        </div>
    </div>
    """, unsafe_allow_html=True)

    indicators = db_manager.list_indicators(limit=1000)
    total_count = len(indicators)

    if total_count == 0:
        st.info("No indicators currently loaded. Use the Data Import Center or initialize the synthetic dataset from the navigation sidebar.")
        return

    # Count by IOC types
    domains_count = sum(1 for i in indicators if i.type.value == "domain")
    ips_count = sum(1 for i in indicators if "ipv" in i.type.value)
    hashes_count = sum(1 for i in indicators if i.type.value in ("md5", "sha1", "sha256"))

    # Compute aging distribution & temporal range
    now = datetime.now(timezone.utc)
    aging_counts = {"active": 0, "aging": 0, "stale": 0}
    first_observed_list = [i.first_seen for i in indicators if i.first_seen]
    last_observed_list = [i.last_seen for i in indicators if i.last_seen]

    for ind in indicators:
        assessment = aging_engine.evaluate_indicator(ind, as_of=now)
        aging_counts[assessment.status.value] += 1

    time_span_str = "Collection period active"
    if first_observed_list and last_observed_list:
        min_date = min(first_observed_list).strftime("%Y-%m-%d")
        max_date = max(last_observed_list).strftime("%Y-%m-%d")
        time_span_str = f"Observation span: {min_date} to {max_date}"

    # Metric Row
    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_metric_card(
            title="Total Indicators",
            value=f"{total_count:,}",
            subtitle=time_span_str,
            badge_text="Repository",
            badge_class="ig-badge-domain",
        )
    with c2:
        render_metric_card(
            title="Domains",
            value=f"{domains_count:,}",
            subtitle=f"{domains_count/total_count*100:.1f}% of total observables",
            badge_text="DNS/Host",
            badge_class="ig-badge-domain",
        )
    with c3:
        render_metric_card(
            title="IP Addresses",
            value=f"{ips_count:,}",
            subtitle=f"{ips_count/total_count*100:.1f}% routing infrastructure",
            badge_text="Network",
            badge_class="ig-badge-ipv4",
        )
    with c4:
        render_metric_card(
            title="File Hashes",
            value=f"{hashes_count:,}",
            subtitle=f"{hashes_count/total_count*100:.1f}% cryptographic payloads",
            badge_text="Payload",
            badge_class="ig-badge-hash",
        )

    st.markdown("<div style='height: 12px;'></div>", unsafe_allow_html=True)

    # Middle Row: Freshness Lifecycle & Source Coverage
    col_fresh, col_sources = st.columns([1, 1])

    with col_fresh:
        st.markdown('<div class="ig-card">', unsafe_allow_html=True)
        st.markdown("<h3>Observational Freshness Lifecycle</h3>", unsafe_allow_html=True)
        st.caption("Classified by days elapsed since last verified observation. Freshness measures recency, not confirmed hostility.")

        fresh_df = pd.DataFrame([
            {
                "Lifecycle State": "Active",
                "Window": "<= 14 days",
                "Count": aging_counts["active"],
                "Share": f"{aging_counts['active']/total_count*100:.1f}%",
                "Operational Disposition": "Active operational monitoring candidate",
            },
            {
                "Lifecycle State": "Aging",
                "Window": "15 to 60 days",
                "Count": aging_counts["aging"],
                "Share": f"{aging_counts['aging']/total_count*100:.1f}%",
                "Operational Disposition": "Requires corroboration before blocking",
            },
            {
                "Lifecycle State": "Stale",
                "Window": "> 60 days",
                "Count": aging_counts["stale"],
                "Share": f"{aging_counts['stale']/total_count*100:.1f}%",
                "Operational Disposition": "Retrospective hunting / historic reference",
            },
        ])
        st.dataframe(fresh_df, use_container_width=True, hide_index=True)
        st.markdown('</div>', unsafe_allow_html=True)

    with col_sources:
        st.markdown('<div class="ig-card">', unsafe_allow_html=True)
        st.markdown("<h3>Source Intelligence Coverage</h3>", unsafe_allow_html=True)
        st.caption("Verified reporting entities contributing collected telemetry.")

        source_counts = {}
        source_indicators = {}
        for ind in indicators:
            for obs in ind.observations:
                src = obs.source_name
                source_counts[src] = source_counts.get(src, 0) + 1
                if src not in source_indicators:
                    source_indicators[src] = set()
                source_indicators[src].add(ind.normalized_value)

        src_rows = []
        for src, count in sorted(source_counts.items(), key=lambda x: x[1], reverse=True):
            src_rows.append({
                "Source Entity": src,
                "Observations": count,
                "Unique Indicators": len(source_indicators.get(src, set())),
                "Coverage Share": f"{count / sum(source_counts.values()) * 100:.1f}%",
            })

        if src_rows:
            st.dataframe(pd.DataFrame(src_rows), use_container_width=True, hide_index=True)
        else:
            st.write("No distinct reporting sources recorded.")
        st.markdown('</div>', unsafe_allow_html=True)

    # Bottom Row: Recent Observations
    st.markdown('<div class="ig-card">', unsafe_allow_html=True)
    st.markdown("<h3>Recent Intelligence Observations</h3>", unsafe_allow_html=True)
    st.caption("Chronological stream of observed indicators with explicit source attribution.")

    recent_rows = []
    for ind in indicators[:15]:
        for obs in ind.observations[:2]:
            assessment = aging_engine.evaluate_timestamp(obs.observed_time, as_of=now)
            recent_rows.append({
                "Indicator Value": ind.normalized_value,
                "Type": ind.type.value.upper(),
                "Source": obs.source_name,
                "Reference": obs.source_ref or "-",
                "Observation Time": obs.observed_time.strftime("%Y-%m-%d %H:%M UTC"),
                "Freshness": assessment.status_label,
                "Contextual Evidence": obs.evidence_description or "General observation telemetry",
            })

    if recent_rows:
        st.dataframe(pd.DataFrame(recent_rows), use_container_width=True, hide_index=True)
    else:
        st.write("No observation records available.")

    st.markdown('</div>', unsafe_allow_html=True)

    # Batch Ingestion Audit Log
    history = db_manager.get_import_history(limit=5)
    if history:
        st.markdown('<div class="ig-card">', unsafe_allow_html=True)
        st.markdown("<h3>Batch Ingestion Audit Log</h3>", unsafe_allow_html=True)
        st.caption("Historical log of feed imports with validation outcomes and deduplication counts.")

        hist_df = pd.DataFrame([
            {
                "Batch Identifier": h["filename"],
                "Accepted": h["accepted_records"],
                "Duplicates Merged": h["duplicate_records"],
                "Rejected": h["rejected_records"],
                "Import Timestamp": h["imported_at"][:19].replace("T", " ") + " UTC",
            }
            for h in history
        ])
        st.dataframe(hist_df, use_container_width=True, hide_index=True)
        st.markdown('</div>', unsafe_allow_html=True)
