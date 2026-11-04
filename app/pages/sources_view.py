"""
Source & Evidence Explorer Page for IntelGraph.
Provides deep provenance inspection, Admiralty source reliability analysis,
and multi-source corroboration metrics.
"""

import pandas as pd
import streamlit as st
from intelgraph.database.repository import db_manager
from app.components.ui_cards import render_observation_provenance_card, render_empty_state


def render_sources_page():
    st.markdown("""
    <div style="margin-bottom: 20px;">
        <h2 style="margin: 0; color: #f8fafc; font-weight: 700;">Source & Evidence Explorer</h2>
        <p style="color: #94a3b8; margin: 4px 0 0 0; font-size: 0.95rem;">
            Inspect reporting entities, telemetry sensors, Admiralty reliability scores, and observation provenance.
        </p>
    </div>
    """, unsafe_allow_html=True)

    indicators = db_manager.list_indicators(limit=1000)
    all_observations = []
    for ind in indicators:
        for obs in ind.observations:
            all_observations.append((ind, obs))

    if not all_observations:
        render_empty_state(
            title="No source observations recorded",
            description="Import a threat feed or load the synthetic dataset to inspect source reliability and provenance."
        )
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
            }
        sources_data[src]["count"] += 1
        sources_data[src]["reliabilities"].append(obs.source_reliability)
        sources_data[src]["indicators"].add(ind.normalized_value)
        if obs.observed_time > sources_data[src]["latest_seen"]:
            sources_data[src]["latest_seen"] = obs.observed_time

    # Summary table of sources
    st.markdown('<div class="ig-card">', unsafe_allow_html=True)
    st.subheader("Intelligence Source Registry & Reliability Ratings")
    st.caption("Admiralty Scale: A (0.9-1.0) Completely reliable | B (0.75-0.89) Usually reliable | C (0.5-0.74) Fairly reliable | D (0.3-0.49) Not usually reliable")

    table_rows = []
    for src, data in sorted(sources_data.items(), key=lambda x: x[1]["count"], reverse=True):
        avg_rel = sum(data["reliabilities"]) / len(data["reliabilities"])
        grade = "A" if avg_rel >= 0.9 else ("B" if avg_rel >= 0.75 else ("C" if avg_rel >= 0.55 else "D"))
        table_rows.append({
            "Source Entity": src,
            "Observations": data["count"],
            "Unique Indicators": len(data["indicators"]),
            "Reliability Rating": f"{avg_rel*100:.0f}% (Grade {grade})",
            "Latest Activity": data["latest_seen"].strftime("%Y-%m-%d %H:%M UTC"),
        })

    st.dataframe(pd.DataFrame(table_rows), use_container_width=True, hide_index=True)
    st.markdown('</div>', unsafe_allow_html=True)

    # Detailed Observation Log & Filtering
    st.markdown('<div class="ig-card">', unsafe_allow_html=True)
    st.subheader("Forensic Evidence & Observation Records")

    c1, c2 = st.columns([1.5, 2])
    with c1:
        source_filter = st.selectbox("Filter by Source Entity", ["All Sources"] + sorted(list(sources_data.keys())))
    with c2:
        search_kw = st.text_input("Filter Evidence Context", placeholder="Keyword search in evidence description...")

    filtered_obs = []
    for ind, obs in all_observations:
        if source_filter != "All Sources" and obs.source_name != source_filter:
            continue
        if search_kw and search_kw.lower() not in (obs.evidence_description or "").lower():
            continue
        filtered_obs.append((ind, obs))

    st.caption(f"Showing {len(filtered_obs)} observation(s) with full provenance.")

    for ind, obs in filtered_obs[:20]:
        st.markdown(f"""
        <div style="background: rgba(15, 23, 42, 0.7); border: 1px solid rgba(255, 255, 255, 0.06); border-radius: 8px; padding: 12px 16px; margin-bottom: 10px;">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                <span style="font-weight: 600; color: #38bdf8;">{ind.normalized_value} ({ind.type.value.upper()})</span>
                <span class="ig-badge ig-badge-domain">{obs.source_name} (Grade: {obs.source_reliability*100:.0f}%)</span>
            </div>
            <div style="font-size: 0.82rem; color: #94a3b8; margin-bottom: 6px;">
                Reference: <code>{obs.source_ref or 'None'}</code> &nbsp;|&nbsp; 
                Timestamp: {obs.observed_time.strftime('%Y-%m-%d %H:%M UTC')}
            </div>
            <div style="font-size: 0.85rem; color: #e2e8f0; background: rgba(0, 0, 0, 0.3); padding: 8px 12px; border-radius: 6px;">
                {obs.evidence_description or 'No contextual evidence string recorded.'}
            </div>
        </div>
        """, unsafe_allow_html=True)

    st.markdown('</div>', unsafe_allow_html=True)
