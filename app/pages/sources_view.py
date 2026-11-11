"""
Source & Evidence Explorer Page for IntelGraph.
Provides deep provenance inspection, Admiralty source reliability analysis,
and multi-source corroboration metrics within a dark graphite research workbench aesthetic.
"""

import pandas as pd
import streamlit as st

from intelgraph.database.repository import get_active_db_manager


def render_sources_page():
    st.markdown(
        """
    <div>
        <h2>Source & Evidence Explorer</h2>
        <div class="ig-page-subtitle">
            Inspect reporting entities, collection telemetry, Admiralty reliability scores, and observation provenance.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    db = get_active_db_manager()
    include_sample = st.session_state.get("include_sample_data", False)
    indicators = db.list_indicators(limit=1000, include_synthetic=include_sample)
    synthetic_count = db.count_indicators(include_synthetic=True) - db.count_indicators(include_synthetic=False)

    all_observations = []
    for ind in indicators:
        for obs in ind.observations:
            all_observations.append((ind, obs))

    if include_sample and all_observations:
        st.markdown(
            """
            <div class="ig-callout ig-callout-info" style="margin-bottom: 16px;">
                <strong>Sample Data Mode Active:</strong> Displaying source provenance for synthetic fixtures (RFC 5737 / RFC 2606). Uncheck &ldquo;Include sample test data&rdquo; in the sidebar to view operational intelligence exclusively.
            </div>
            """,
            unsafe_allow_html=True,
        )

    if not all_observations:
        with st.container(border=True, key="sources-empty-card"):
            empty_title = (
                "No operational source observations recorded"
                if not include_sample and synthetic_count > 0
                else "No source observations recorded"
            )
            empty_desc = (
                "IntelGraph is currently filtered to operational observations. Import an authorized threat feed or enable sample test data in the sidebar."
                if not include_sample and synthetic_count > 0
                else "Import a threat feed to inspect source reliability and provenance."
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

    # Aggregate by source
    sources_data = {}
    for ind, obs in all_observations:
        src = obs.source_name
        if src not in sources_data:
            sources_data[src] = {
                "count": 0,
                "reliabilities": [],
                "indicators": set(),
                "latest_seen": obs.observed_time,
                "latest_ingested": obs.ingested_at,
            }
        sources_data[src]["count"] += 1
        if obs.source_reliability is not None:
            sources_data[src]["reliabilities"].append(obs.source_reliability)
        sources_data[src]["indicators"].add(ind.normalized_value)
        if obs.observed_time:
            if sources_data[src]["latest_seen"] is None or obs.observed_time > sources_data[src]["latest_seen"]:
                sources_data[src]["latest_seen"] = obs.observed_time

    # Summary table of sources
    with st.container(border=True, key="source-registry-card"):
        st.subheader("Intelligence Source Registry & Admiralty Reliability Ratings")
        st.caption(
            "Source Reliability Scale (NATO / Admiralty Code): "
            "A (0.90–1.00) Completely reliable | B (0.75–0.89) Usually reliable | C (0.55–0.74) Fairly reliable | "
            "D (0.35–0.54) Not usually reliable | E (0.15–0.34) Unreliable | F (Unrated) Reliability cannot be judged"
        )

        table_rows = []
        for src, data in sorted(sources_data.items(), key=lambda x: x[1]["count"], reverse=True):
            if data["reliabilities"]:
                avg_rel = sum(data["reliabilities"]) / len(data["reliabilities"])
                if avg_rel >= 0.9:
                    grade = "A"
                elif avg_rel >= 0.75:
                    grade = "B"
                elif avg_rel >= 0.55:
                    grade = "C"
                elif avg_rel >= 0.35:
                    grade = "D"
                elif avg_rel >= 0.15:
                    grade = "E"
                else:
                    grade = "F"
                rel_str = f"{avg_rel * 100:.0f}% (Grade {grade})"
            else:
                rel_str = "Unassessed (Grade F)"

            if data["latest_seen"]:
                latest_str = data["latest_seen"].strftime("%Y-%m-%d %H:%M UTC")
            else:
                latest_str = "Undated observations"

            table_rows.append(
                {
                    "Reporting Entity": src,
                    "Observations": data["count"],
                    "Unique Indicators": len(data["indicators"]),
                    "Reliability Rating": rel_str,
                    "Latest Activity": latest_str,
                }
            )

        st.dataframe(pd.DataFrame(table_rows), use_container_width=True, hide_index=True)

        st.markdown(
            """
            <div class="ig-callout" style="margin-top: 14px;">
                <b>Analytical Principle — Source Reliability vs. Information Credibility:</b>
                <br>• <b>Source Reliability (A–F):</b> Assesses the reporting entity's historical veracity and collection authenticity, independently of any specific indicator report. Grade F indicates an unrated source whose reliability cannot yet be judged.
                <br>• <b>Information Credibility (1–6):</b> Assesses the specific intelligence claim itself through independent corroboration, cross-feed validation, and temporal recency (1: Confirmed by other sources, 2: Probably true, 3: Possibly true, 4: Doubtful, 5: Improbable, 6: Truth cannot be judged).
            </div>
            """,
            unsafe_allow_html=True,
        )

    # Detailed Observation Log & Filtering
    with st.container(border=True, key="source-evidence-log-card"):
        st.subheader("Observable Evidence & Observation Records")

        c1, c2 = st.columns([1.5, 2])
        with c1:
            source_filter = st.selectbox("Filter by Source Entity", ["All Sources"] + sorted(list(sources_data.keys())))
        with c2:
            search_kw = st.text_input(
                "Filter Evidence Context", placeholder="Keyword search in evidence description..."
            )

        filtered_obs = []
        for ind, obs in all_observations:
            if source_filter != "All Sources" and obs.source_name != source_filter:
                continue
            if search_kw and search_kw.lower() not in (obs.evidence_description or "").lower():
                continue
            filtered_obs.append((ind, obs))

        st.caption(f"Showing {len(filtered_obs)} observation(s) with full provenance.")

        for ind, obs in filtered_obs[:30]:
            if obs.source_reliability is not None:
                if obs.source_reliability >= 0.9:
                    admiralty_grade = "A"
                elif obs.source_reliability >= 0.75:
                    admiralty_grade = "B"
                elif obs.source_reliability >= 0.55:
                    admiralty_grade = "C"
                elif obs.source_reliability >= 0.35:
                    admiralty_grade = "D"
                elif obs.source_reliability >= 0.15:
                    admiralty_grade = "E"
                else:
                    admiralty_grade = "F"
                badge_text = f"{obs.source_name} (Grade {admiralty_grade} - {obs.source_reliability * 100:.0f}%)"
            else:
                badge_text = f"{obs.source_name} (Grade F - Unassessed)"

            if obs.observed_time:
                time_display = obs.observed_time.strftime("%Y-%m-%d %H:%M UTC")
            else:
                raw_tag = f" [Raw: {obs.raw_observed_time}]" if obs.raw_observed_time else ""
                time_display = f"Undated{raw_tag} (Ingested: {obs.ingested_at.strftime('%Y-%m-%d %H:%M UTC')})"

            st.markdown(
                f"""
                <div style="background-color: #13161F; border: 1px solid #252B3D; border-radius: 4px; padding: 12px 16px; margin-bottom: 10px;">
                    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                        <div>
                            <code class="ig-mono" style="font-weight: 600; font-size: 0.90rem; color: #00E5A3;">{ind.normalized_value}</code>
                            <span style="color: #9BA3B8; font-size: 0.78rem; margin-left: 6px;">({ind.type.value.upper()})</span>
                        </div>
                        <span class="ig-badge ig-badge-domain">{badge_text}</span>
                    </div>
                    <div style="font-size: 0.78rem; color: #9BA3B8; margin-bottom: 6px;">
                        Reference: <code class="ig-mono">{obs.source_ref or "None"}</code> &nbsp;|&nbsp;
                        Timestamp: <span class="ig-mono">{time_display}</span>
                    </div>
                    <div style="font-size: 0.84rem; color: #F0F3FA; background-color: #161922; border: 1px solid #252B3D; padding: 8px 12px; border-radius: 4px;">
                        {obs.evidence_description or "No contextual evidence string recorded."}
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
