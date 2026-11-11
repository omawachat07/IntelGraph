"""
Overview Page - IntelGraph Threat Intelligence Workbench.
Presents verified repository metrics, observable class distribution,
observational freshness lifecycles, and collection source coverage.
"""

from datetime import datetime, timezone

import pandas as pd
import streamlit as st

from app.components.ui_cards import render_metric_card
from intelgraph.aging.lifecycle import aging_engine
from intelgraph.database.repository import get_active_db_manager


def render_overview_page():
    st.markdown(
        """
    <div>
        <h2>IntelGraph Dashboard</h2>
        <div class="ig-page-subtitle">
            Your threat intelligence workspace at a glance.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    db = get_active_db_manager()
    include_sample = st.session_state.get("include_sample_data", False)
    indicators = db.list_indicators(limit=1000, include_synthetic=include_sample)
    total_count = len(indicators)
    synthetic_count = db.count_indicators(include_synthetic=True) - db.count_indicators(include_synthetic=False)

    # If sample data is active, show informative banner
    if include_sample and total_count > 0:
        st.markdown(
            """
            <div class="ig-callout ig-callout-info" style="margin-bottom: 16px;">
                <strong>Sample Data Mode Active:</strong> Displaying synthetic test fixtures (RFC 5737 / RFC 2606) for workbench demonstration. Uncheck &ldquo;Include sample test data&rdquo; in the sidebar to view operational intelligence exclusively.
            </div>
            """,
            unsafe_allow_html=True,
        )

    # Empty State when database contains no indicators under current scope
    if total_count == 0:
        with st.container(border=True, key="overview-empty-card"):
            empty_msg = (
                "No operational intelligence collected yet."
                if not include_sample and synthetic_count > 0
                else "No intelligence collected yet."
            )
            empty_desc = (
                "IntelGraph is currently filtered to operational intelligence. You can import an authorized threat feed from the Data Import Center, or enable sample test data to evaluate workbench capabilities."
                if not include_sample and synthetic_count > 0
                else "Import an authorized threat intelligence feed to begin your investigation, or load test fixtures to explore observable correlations."
            )
            st.markdown(
                f"""
                <div style="text-align: center; padding: 36px 16px;">
                    <div style="display: inline-block; width: 44px; height: 44px; border-radius: 50%; background: rgba(0, 229, 163, 0.1); border: 1px solid rgba(0, 229, 163, 0.3); line-height: 44px; font-size: 20px; color: #00E5A3; margin-bottom: 12px;">
                        ◎
                    </div>
                    <h3 style="margin-bottom: 8px; color: #F0F3FA;">{empty_msg}</h3>
                    <p style="color: #9BA3B8; max-width: 520px; margin: 0 auto 20px auto; font-size: 0.90rem; line-height: 1.5;">
                        {empty_desc}
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )
            if not include_sample and synthetic_count > 0:
                col_l, col_btn1, col_btn2, col_r = st.columns([1, 1.2, 1.2, 1])
                with col_btn1:
                    if st.button("Import Threat Intelligence Feed", type="primary", use_container_width=True):
                        st.session_state["nav_page"] = "Data Import"
                        st.rerun()
                with col_btn2:
                    if st.button("View Sample Test Data", use_container_width=True):
                        st.session_state["include_sample_data"] = True
                        st.rerun()
            else:
                col_l, col_btn, col_r = st.columns([1.5, 1, 1.5])
                with col_btn:
                    if st.button("Import Threat Intelligence Feed", type="primary", use_container_width=True):
                        st.session_state["nav_page"] = "Data Import"
                        st.rerun()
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
        time_span_str = f"Span: {min_date} to {max_date}"

    # Top Metric Cards (Row 1)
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
            subtitle=f"{domains_count / total_count * 100:.1f}% of observables",
            badge_text="DNS / Host",
            badge_class="ig-badge-domain",
        )
    with c3:
        render_metric_card(
            title="IP Addresses",
            value=f"{ips_count:,}",
            subtitle=f"{ips_count / total_count * 100:.1f}% routing infrastructure",
            badge_text="Network",
            badge_class="ig-badge-ipv4",
        )
    with c4:
        render_metric_card(
            title="File Hashes",
            value=f"{hashes_count:,}",
            subtitle=f"{hashes_count / total_count * 100:.1f}% cryptographic payloads",
            badge_text="Payload",
            badge_class="ig-badge-hash",
        )

    # Middle Row: Freshness Lifecycle (Left) & Source Coverage (Right)
    col_fresh, col_sources = st.columns([1, 1])

    with col_fresh:
        with st.container(border=True, key="overview-freshness-card"):
            st.markdown("### Observational Freshness Lifecycle")
            st.caption(
                "Freshness measures observation recency, not confirmed maliciousness. Aging or dormant assets may remain active adversary infrastructure."
            )

            fresh_df = pd.DataFrame(
                [
                    {
                        "Lifecycle State": "Recently Observed",
                        "Window": "<= 14 days",
                        "Count": aging_counts["active"],
                        "Share": f"{aging_counts['active'] / total_count * 100:.1f}%",
                        "Operational Context": "Active monitoring candidate",
                    },
                    {
                        "Lifecycle State": "Aging Observation",
                        "Window": "15 to 60 days",
                        "Count": aging_counts["aging"],
                        "Share": f"{aging_counts['aging'] / total_count * 100:.1f}%",
                        "Operational Context": "Corroborate before operational blocking",
                    },
                    {
                        "Lifecycle State": "Stale Observation",
                        "Window": "> 60 days",
                        "Count": aging_counts["stale"],
                        "Share": f"{aging_counts['stale'] / total_count * 100:.1f}%",
                        "Operational Context": "Historical reference / retrospective hunting",
                    },
                ]
            )
            st.table(fresh_df)

    with col_sources:
        with st.container(border=True, key="overview-source-coverage-card"):
            st.markdown("### Source Intelligence Coverage")
            st.caption(
                "Reporting entities contributing observations. Distinct feed names do not guarantee source independence without lineage verification."
            )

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
            total_obs = sum(source_counts.values()) or 1
            for src, count in sorted(source_counts.items(), key=lambda x: x[1], reverse=True):
                src_rows.append(
                    {
                        "Reporting Source": src,
                        "Observations": count,
                        "Unique Indicators": len(source_indicators.get(src, set())),
                        "Contribution Share": f"{count / total_obs * 100:.1f}%",
                    }
                )

            if src_rows:
                st.table(pd.DataFrame(src_rows))
            else:
                st.caption("No distinct reporting sources recorded.")

    # Full-Width Section: Recent Intelligence Observations
    with st.container(border=True, key="overview-recent-observations-card"):
        st.markdown("### Recent Intelligence Observations")
        st.caption("Chronological stream of observed indicators with explicit source attribution.")

        recent_rows = []
        for ind in indicators[:15]:
            for obs in ind.observations[:2]:
                assessment = aging_engine.evaluate_timestamp(obs.observed_time, as_of=now)
                obs_time_str = (
                    obs.observed_time.strftime("%Y-%m-%d %H:%M UTC") if obs.observed_time else "Undated observation"
                )
                recent_rows.append(
                    {
                        "Indicator Value": ind.normalized_value,
                        "Type": ind.type.value.upper(),
                        "Reporting Source": obs.source_name,
                        "Source Reference": obs.source_ref or "-",
                        "Observation Time": obs_time_str,
                        "Freshness State": assessment.status_label,
                        "Evidence Summary": obs.evidence_description or "General observation telemetry",
                    }
                )

        if recent_rows:
            st.dataframe(pd.DataFrame(recent_rows), use_container_width=True, hide_index=True)
        else:
            st.caption("No observation records available.")

    # Full-Width Section: Batch Ingestion Audit Log (Only shown when history exists)
    history = db.get_import_history(limit=5)
    if history:
        with st.container(border=True, key="overview-import-history-card"):
            st.markdown("### Batch Ingestion Audit Log")
            st.caption("Historical log of feed imports with validation outcomes and deduplication counts.")

            hist_df = pd.DataFrame(
                [
                    {
                        "Batch Identifier": h["filename"],
                        "Accepted": h["accepted_records"],
                        "Duplicates Merged": h["duplicate_records"],
                        "Rejected": h["rejected_records"],
                        "Import Timestamp": h["imported_at"][:19].replace("T", " ") + " UTC",
                    }
                ]
                for h in history
            )
            st.dataframe(hist_df, use_container_width=True, hide_index=True)
