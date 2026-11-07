"""
Source & Evidence Explorer Page for IntelGraph.
Provides deep provenance inspection, Admiralty source reliability analysis,
and multi-source corroboration metrics within a research workbench aesthetic.
"""

import pandas as pd
import streamlit as st
from intelgraph.database.repository import db_manager
from app.components.ui_cards import render_observation_provenance_card, render_empty_state


def render_sources_page():
    st.markdown("""
    <div style="margin-bottom: 20px;">
        <h2 style="margin: 0; color: #282C3D; font-weight: 700; font-size: 1.5rem;">Source & Evidence Explorer</h2>
        <p style="color: #666B7C; margin: 4px 0 0 0; font-size: 0.92rem;">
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
    st.caption("Admiralty Scale: A (0.90–1.00) Completely reliable | B (0.75–0.89) Usually reliable | C (0.55–0.74) Fairly reliable | D (0.35–0.54) Not usually reliable | E (0.15–0.34) Unreliable | F (<0.15) Reliability cannot be judged")

    table_rows = []
    for src, data in sorted(sources_data.items(), key=lambda x: x[1]["count"], reverse=True):
        avg_rel = sum(data["reliabilities"]) / len(data["reliabilities"])
        grade = "A" if avg_rel >= 0.9 else ("B" if avg_rel >= 0.75 else ("C" if avg_rel >= 0.55 else ("D" if avg_rel >= 0.35 else ("E" if avg_rel >= 0.15 else "F"))))
        table_rows.append({
            "Source Entity": src,
            "Observations": data["count"],
            "Unique Indicators": len(data["indicators"]),
            "Reliability Rating": f"{avg_rel * 100:.0f}% (Grade {grade})",
            "Latest Activity": data["latest_seen"].strftime("%Y-%m-%d %H:%M UTC"),
        })

    st.dataframe(pd.DataFrame(table_rows), use_container_width=True, hide_index=True)

    st.markdown("""
    <div class="ig-callout" style="margin-top: 12px;">
        <b>Analytical Principle — Source Reliability vs. Information Credibility:</b> Source reliability assesses the reporting entity's historical track record and telemetry fidelity (Admiralty Grades A–F). Information credibility is evaluated independently through multi-source corroboration and temporal recency in the Intelligence Assessment view.
    </div>
    """, unsafe_allow_html=True)

    st.markdown('</div>', unsafe_allow_html=True)

    # Detailed Observation Log & Filtering
    st.markdown('<div class="ig-card">', unsafe_allow_html=True)
    st.subheader("Observable Evidence & Observation Records")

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

    for ind, obs in filtered_obs[:25]:
        admiralty_grade = "A" if obs.source_reliability >= 0.9 else (
            "B" if obs.source_reliability >= 0.75 else (
                "C" if obs.source_reliability >= 0.55 else (
                    "D" if obs.source_reliability >= 0.35 else (
                        "E" if obs.source_reliability >= 0.15 else "F"
                    )
                )
            )
        )
        st.markdown(f"""
        <div style="background-color: #FFFFFF; border: 1px solid #DCDDE7; border-radius: 4px; padding: 12px 16px; margin-bottom: 10px;">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                <div>
                    <code class="ig-mono" style="font-weight: 600; font-size: 0.90rem; color: #282C3D;">{ind.normalized_value}</code>
                    <span style="color: #666B7C; font-size: 0.78rem; margin-left: 6px;">({ind.type.value.upper()})</span>
                </div>
                <span class="ig-badge ig-badge-domain">{obs.source_name} (Grade {admiralty_grade} - {obs.source_reliability*100:.0f}%)</span>
            </div>
            <div style="font-size: 0.78rem; color: #666B7C; margin-bottom: 6px;">
                Reference: <code class="ig-mono">{obs.source_ref or 'None'}</code> &nbsp;|&nbsp; 
                Timestamp: <span class="ig-mono">{obs.observed_time.strftime('%Y-%m-%d %H:%M UTC')}</span>
            </div>
            <div style="font-size: 0.84rem; color: #282C3D; background-color: #F8F9FC; border: 1px solid #E9EAF2; padding: 8px 12px; border-radius: 4px;">
                {obs.evidence_description or 'No contextual evidence string recorded.'}
            </div>
        </div>
        """, unsafe_allow_html=True)

    st.markdown('</div>', unsafe_allow_html=True)
