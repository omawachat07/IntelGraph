"""
Public Threat Lookup Page - IntelGraph Threat Intelligence & Infrastructure Explorer.
Universal search engine for domains, IP addresses, URLs, and file hashes.
Enforces public/private boundaries, displays forensic source provenance,
Floating UI copy tooltips, and provides honest no-result states without falsely declaring indicators benign.
"""

import html
from datetime import datetime, timezone
from typing import Any

import streamlit as st

from app.components.floating_ui import render_copy_button, render_floating_search_helper
from app.components.ui_cards import (
    get_aging_badge,
    get_confidence_pill,
    get_type_badge,
    render_metric_card,
    render_observation_provenance_card,
)
from intelgraph.aging.lifecycle import aging_engine
from intelgraph.database.repository import get_active_db_manager
from intelgraph.enrichment.otx import (
    OTXPulseSearchOutcome,
    detect_publication_series,
    is_valid_pulse_id,
    otx_client,
)
from intelgraph.indicators.types import detect_and_normalize_ioc
from intelgraph.scoring.model import confidence_scorer


def render_otx_enrichment_section(ioc_type, normalized: str, key_prefix: str = "lookup") -> None:
    """Render interactive AlienVault OTX community intelligence section."""
    st.markdown("<div style='margin-top: 18px;'></div>", unsafe_allow_html=True)
    with st.expander("Perform Ad-Hoc Community Lookup (AlienVault OTX)", expanded=False):
        st.caption(
            "Query AlienVault OTX community pulses in real-time. Operates strictly read-only; queries are cached in-memory for 1 hour and never write into the public threat corpus."
        )

        col_q_btn, col_q_info = st.columns([1.8, 3.2])
        cache_key = f"otx_result_{normalized}"
        query_btn_label = "Refresh AlienVault OTX" if cache_key in st.session_state else "Check AlienVault OTX"

        with col_q_btn:
            if st.button(query_btn_label, key=f"{key_prefix}_otx_check_btn", type="secondary"):
                with st.spinner("Querying AlienVault OTX REST API..."):
                    otx_res = otx_client.query_indicator(ioc_type, normalized)
                    st.session_state[cache_key] = otx_res

        if cache_key in st.session_state:
            otx_res = st.session_state[cache_key]
            if not otx_res.success:
                st.warning(f"AlienVault OTX notice: {html.escape(otx_res.error_message or 'Unknown error')}")
                return

            if otx_res.pulse_count == 0:
                st.info(f"AlienVault OTX recorded 0 community threat pulses referencing {html.escape(normalized)}.")
                return

            cache_label = "Cached (1h TTL)" if otx_res.cached else "Live Query"
            st.markdown(
                f"""
                <div style="display: flex; align-items: center; justify-content: space-between; margin: 12px 0; padding: 10px 14px; background: #161922; border: 1px solid #252B3D; border-radius: 6px; flex-wrap: wrap; gap: 8px;">
                    <div>
                        <span style="font-weight: 600; color: #F0F3FA;">OTX Community Pulse Matches:</span>
                        <b style="color: #00E5A3; margin-left: 6px; font-size: 1.05rem;">{otx_res.pulse_count}</b>
                    </div>
                    <div>
                        <span class="ig-badge ig-badge-domain">{cache_label}</span>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            if otx_res.threat_names or otx_res.malware_families:
                c_adv, c_mal = st.columns(2)
                with c_adv:
                    if otx_res.threat_names:
                        st.markdown(
                            f"<div style='font-size: 0.82rem; margin-bottom: 8px;'><b style='color: #9BA3B8;'>Threat Actors:</b> <span style='color: #E5A83B;'>{html.escape(', '.join(otx_res.threat_names))}</span></div>",
                            unsafe_allow_html=True,
                        )
                with c_mal:
                    if otx_res.malware_families:
                        st.markdown(
                            f"<div style='font-size: 0.82rem; margin-bottom: 8px;'><b style='color: #9BA3B8;'>Malware:</b> <span style='color: #C084FC;'>{html.escape(', '.join(otx_res.malware_families))}</span></div>",
                            unsafe_allow_html=True,
                        )

            # Publication Series Detection (Req 5: Identify repeated automated reports)
            series_groups = detect_publication_series(otx_res.pulses)
            pulse_to_series: dict[str, str] = {}
            for s_name, s_pulses in series_groups.items():
                for p in s_pulses:
                    if p.id:
                        pulse_to_series[p.id] = s_name

            if series_groups:
                series_items_parts = []
                for s_name, p_list in series_groups.items():
                    if s_name.startswith("Author: "):
                        author_val = html.escape(s_name[len("Author: ") :])
                        label = f"<span style='color:#9BA3B8; font-size:0.74rem; text-transform:uppercase;'>Author Attribution</span> <b style='color:#38BDF8;'>{author_val}</b>"
                        note = " <em style='color:#656D84;'>(metadata-based grouping only)</em>"
                    else:
                        label = f"<span style='color:#9BA3B8; font-size:0.74rem; text-transform:uppercase;'>Title Prefix</span> <b style='color:#38BDF8;'>{html.escape(s_name)}</b>"
                        note = ""
                    series_items_parts.append(
                        f"<li>{label}: <span style='color:#F0F3FA;'>{len(p_list)} pulse(s) share this pattern</span>{note}</li>"
                    )
                series_items = "".join(series_items_parts)
                st.markdown(
                    f"""
                    <div style="background: rgba(56, 189, 248, 0.08); border: 1px solid rgba(56, 189, 248, 0.3); border-radius: 6px; padding: 12px 16px; margin: 12px 0;">
                        <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 6px;">
                            <span class="ig-badge ig-badge-domain">Repeated Reporting Pattern</span>
                            <span style="font-weight: 600; color: #38BDF8; font-size: 0.88rem;">Repeated Reporting Pattern Detected</span>
                        </div>
                        <div style="font-size: 0.80rem; color: #D1D5DB; line-height: 1.55;">
                            The following pulses share a common metadata pattern. Groupings are based on title prefix similarity or repeated author attribution — this is a <em>metadata-based inference</em>, not evidence of automated publication or verified common authorship:
                            <ul style="margin: 4px 0 6px 0; padding-left: 20px;">
                                {series_items}
                            </ul>
                            <strong>Corroboration Warning:</strong> Pulses grouped by shared title prefix or author attribution represent repeated tracking records over time, <em>not independent multi-source corroboration</em>. Source identity cannot be verified from metadata alone.
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

            st.markdown(
                "<div style='margin: 14px 0 8px 0; font-size: 0.85rem; color: #9BA3B8; font-weight: 500;'>Detailed Community Pulse Reports:</div>",
                unsafe_allow_html=True,
            )

            for idx, pulse in enumerate(otx_res.pulses[:10]):
                pulse_title = pulse.name or "Untitled Threat Pulse"
                pulse_id_display = f"#{pulse.id[:8]}..." if pulse.id else "No ID"
                pulse_series_badge = (
                    f"  [{pulse_to_series[pulse.id]}]" if pulse.id and pulse.id in pulse_to_series else ""
                )
                with st.expander(f"📋 {pulse_title}  ({pulse_id_display}){pulse_series_badge}", expanded=False):
                    # Header Actions: Explore in Graph & Official OTX Web Link
                    col_act_left, col_act_right = st.columns([1.5, 1.2])
                    with col_act_left:
                        if st.button(
                            "Explore in Relationship Graph ☍",
                            key=f"{key_prefix}_explore_graph_{pulse.id or idx}",
                            help="Visualize this community pulse and its reported observables in the Relationship Explorer",
                            use_container_width=True,
                        ):
                            st.session_state["graph_mode"] = "otx_pulse"

                            # Harvest targeted search match context
                            search_key = f"pulse_search_{pulse.id}_{normalized}"
                            s_res = st.session_state.get(search_key)

                            # Harvest bulk preview cache
                            pulse_obs_key = f"pulse_obs_{pulse.id}"
                            bulk_res = st.session_state.get(pulse_obs_key)

                            preview_observables = []
                            if (
                                bulk_res
                                and getattr(bulk_res, "success", False)
                                and getattr(bulk_res, "observables", None)
                            ):
                                preview_observables = bulk_res.observables
                            elif pulse.indicators:
                                preview_observables = pulse.indicators

                            # Assemble observables list with the exact searched target ALWAYS included
                            obs_list: list[dict[str, Any]] = []
                            seen_ind: set[str] = set()

                            target_type_str = ioc_type.value if hasattr(ioc_type, "value") else str(ioc_type)
                            target_desc = ""
                            if s_res and getattr(s_res, "matched_observable", None):
                                target_type_str = (
                                    getattr(s_res.matched_observable, "type", target_type_str) or target_type_str
                                )
                                target_desc = getattr(s_res.matched_observable, "description", "") or ""

                            obs_list.append(
                                {
                                    "indicator": normalized,
                                    "type": target_type_str,
                                    "description": target_desc,
                                    "is_target": True,
                                }
                            )
                            seen_ind.add(normalized.strip().lower())

                            # Add bounded sample of co-reported observables from preview
                            SAMPLE_CAP = 50
                            sample_count = 0
                            for o in preview_observables:
                                raw_i = getattr(o, "indicator", None) or (
                                    o.get("indicator") if isinstance(o, dict) else str(o)
                                )
                                if not raw_i or raw_i.strip().lower() in seen_ind:
                                    continue
                                seen_ind.add(raw_i.strip().lower())
                                o_type = getattr(o, "type", "domain") or (
                                    o.get("type", "domain") if isinstance(o, dict) else "domain"
                                )
                                o_desc = getattr(o, "description", "") or (
                                    o.get("description", "") if isinstance(o, dict) else ""
                                )
                                obs_list.append(
                                    {
                                        "indicator": raw_i.strip(),
                                        "type": str(o_type),
                                        "description": str(o_desc),
                                        "is_target": False,
                                    }
                                )
                                sample_count += 1
                                if sample_count >= SAMPLE_CAP - 1:
                                    break

                            total_reported = pulse.indicator_count or (
                                getattr(s_res, "total_reported_count", 0) if s_res else len(obs_list)
                            )
                            if bulk_res and getattr(bulk_res, "total_reported_count", 0) > 0:
                                total_reported = bulk_res.total_reported_count

                            st.session_state["otx_pulse_graph_context"] = {
                                "pulse_id": pulse.id or f"pulse-{idx}",
                                "pulse_name": pulse.name or "Untitled Threat Pulse",
                                "pulse_author": pulse.author_name or "Community Contributor",
                                "pulse_created": pulse.created or "Not recorded",
                                "pulse_tags": pulse.tags or [],
                                "pulse_web_url": pulse.web_url,
                                "pulse_indicator_count": total_reported,
                                "searched_indicator": normalized,
                                "searched_type": target_type_str,
                                "targeted_match": {
                                    "found": bool(
                                        s_res
                                        and getattr(s_res, "outcome", None) == OTXPulseSearchOutcome.EXACT_MATCH_FOUND
                                    ),
                                    "page": getattr(s_res, "pages_checked", None) if s_res else None,
                                    "observables_evaluated": getattr(s_res, "observables_retrieved", None)
                                    if s_res
                                    else None,
                                    "total_reported": getattr(s_res, "total_reported_count", total_reported)
                                    if s_res
                                    else total_reported,
                                    "matched_type": getattr(s_res.matched_observable, "type", target_type_str)
                                    if (s_res and getattr(s_res, "matched_observable", None))
                                    else target_type_str,
                                    "matched_description": getattr(s_res.matched_observable, "description", "")
                                    if (s_res and getattr(s_res, "matched_observable", None))
                                    else "",
                                }
                                if s_res
                                else None,
                                "observables": obs_list,
                                "sample_limit": SAMPLE_CAP,
                                "total_preview_loaded": len(preview_observables),
                            }
                            st.session_state["nav_page"] = "Relationship Explorer"
                            st.rerun()

                    with col_act_right:
                        if pulse.web_url:
                            st.markdown(
                                f"""
                                <div style="display: flex; justify-content: flex-end; align-items: center; margin-bottom: 12px;">
                                    <a href="{pulse.web_url}" target="_blank" rel="noopener noreferrer"
                                       style="color: #38BDF8; font-size: 0.82rem; font-weight: 500; text-decoration: none; border: 1px solid rgba(56, 189, 248, 0.3); padding: 4px 10px; border-radius: 4px; background: rgba(56, 189, 248, 0.08); display: inline-flex; align-items: center; gap: 4px;">
                                        Open on AlienVault OTX ↗
                                    </a>
                                </div>
                                """,
                                unsafe_allow_html=True,
                            )
                        else:
                            st.markdown(
                                """
                                <div style="margin-bottom: 12px; font-size: 0.80rem; color: #656D84; font-style: italic;">
                                    External AlienVault OTX link unavailable (valid pulse ID not provided).
                                </div>
                                """,
                                unsafe_allow_html=True,
                            )

                    # Metadata Grid (Req 3, 4 & 5: Clear Provenance)
                    col_m1, col_m2 = st.columns(2)
                    with col_m1:
                        series_meta_html = ""
                        if pulse.id and pulse.id in pulse_to_series:
                            series_meta_html = f"""
                            <div style="font-size: 0.82rem; margin-bottom: 6px;">
                                <b style="color: #9BA3B8;">Reporting Pattern:</b>
                                <span style="color: #38BDF8; font-weight: 500;">{html.escape(pulse_to_series[pulse.id])}</span>
                                <span style="color: #656D84; font-size: 0.74rem; font-style: italic; margin-left: 4px;">(Recurring metadata grouping)</span>
                            </div>
                            """
                        st.markdown(
                            f"""
                            <div style="font-size: 0.82rem; margin-bottom: 6px;">
                                <b style="color: #9BA3B8;">Intelligence Provider:</b>
                                <span style="color: #F0F3FA;">AlienVault OTX (Open Threat Exchange)</span>
                            </div>
                            <div style="font-size: 0.82rem; margin-bottom: 6px;">
                                <b style="color: #9BA3B8;">Pulse ID:</b>
                                {'<code style="color: #00E5A3; font-family: monospace;">' + html.escape(pulse.id) + "</code>" if pulse.id else '<span style="color: #656D84; font-style: italic;">Unavailable</span>'}
                            </div>
                            {series_meta_html}
                            <div style="font-size: 0.82rem; margin-bottom: 6px;">
                                <b style="color: #9BA3B8;">Author / Publisher:</b>
                                <span style="color: #F0F3FA;">{html.escape(pulse.author_name) if pulse.author_name else '<span style="color: #656D84; font-style: italic;">Not specified by community contributor</span>'}</span>
                            </div>
                            <div style="font-size: 0.82rem; margin-bottom: 6px;">
                                <b style="color: #9BA3B8;">Threat Actor:</b>
                                <span style="color: #E5A83B;">{html.escape(pulse.adversary) if pulse.adversary else '<span style="color: #656D84; font-style: italic;">None identified</span>'}</span>
                            </div>
                            """,
                            unsafe_allow_html=True,
                        )
                    with col_m2:
                        st.markdown(
                            f"""
                            <div style="font-size: 0.82rem; margin-bottom: 6px;">
                                <b style="color: #9BA3B8;">Pulse Title:</b>
                                <span style="color: #F0F3FA;">{html.escape(pulse.name)}</span>
                            </div>
                            <div style="font-size: 0.82rem; margin-bottom: 6px;">
                                <b style="color: #9BA3B8;">Created:</b>
                                <span style="color: #9BA3B8;">{html.escape(pulse.created) if pulse.created else '<span style="color: #656D84; font-style: italic;">Not recorded</span>'}</span>
                            </div>
                            <div style="font-size: 0.82rem; margin-bottom: 6px;">
                                <b style="color: #9BA3B8;">Modified:</b>
                                <span style="color: #9BA3B8;">{html.escape(pulse.modified) if pulse.modified else '<span style="color: #656D84; font-style: italic;">Not recorded</span>'}</span>
                            </div>
                            <div style="font-size: 0.82rem; margin-bottom: 6px;">
                                <b style="color: #9BA3B8;">Malware Families:</b>
                                <span style="color: #C084FC;">{html.escape(", ".join(pulse.malware_families)) if pulse.malware_families else '<span style="color: #656D84; font-style: italic;">None identified</span>'}</span>
                            </div>
                            """,
                            unsafe_allow_html=True,
                        )

                    # Report Description
                    st.markdown(
                        "<b style='color: #9BA3B8; font-size: 0.82rem;'>Report Description:</b>", unsafe_allow_html=True
                    )
                    if pulse.description and pulse.description.strip():
                        st.markdown(
                            f"""
                            <div style="background: #0D0F14; border-left: 3px solid #00E5A3; padding: 10px 14px; border-radius: 4px; margin: 6px 0 12px 0; color: #D1D5DB; font-size: 0.84rem; line-height: 1.5; white-space: pre-wrap;">{html.escape(pulse.description)}</div>
                            """,
                            unsafe_allow_html=True,
                        )
                    else:
                        st.markdown(
                            "<div style='color: #656D84; font-style: italic; font-size: 0.82rem; margin: 4px 0 10px 0;'>No description provided by author.</div>",
                            unsafe_allow_html=True,
                        )

                    # Tags
                    st.markdown(
                        "<b style='color: #9BA3B8; font-size: 0.82rem;'>Associated Tags:</b>", unsafe_allow_html=True
                    )
                    if pulse.tags:
                        tags_html = " ".join(
                            [
                                f"<span class='ig-badge ig-badge-domain' style='margin-right: 4px;'>{html.escape(t)}</span>"
                                for t in pulse.tags[:15]
                            ]
                        )
                        st.markdown(f"<div style='margin: 4px 0 12px 0;'>{tags_html}</div>", unsafe_allow_html=True)
                    else:
                        st.markdown(
                            "<div style='color: #656D84; font-style: italic; font-size: 0.82rem; margin: 4px 0 10px 0;'>No tags assigned.</div>",
                            unsafe_allow_html=True,
                        )

                    # References
                    st.markdown(
                        "<b style='color: #9BA3B8; font-size: 0.82rem;'>References:</b>", unsafe_allow_html=True
                    )
                    if pulse.references:
                        ref_items = []
                        for r in pulse.references[:8]:
                            r_str = r.strip()
                            if r_str.startswith("http://") or r_str.startswith("https://"):
                                ref_items.append(
                                    f"<li><a href='{html.escape(r_str)}' target='_blank' rel='noopener noreferrer' style='color: #38BDF8; font-size: 0.80rem; word-break: break-all;'>{html.escape(r_str)} ↗</a></li>"
                                )
                            else:
                                ref_items.append(
                                    f"<li style='color: #9BA3B8; font-size: 0.80rem;'>{html.escape(r_str)}</li>"
                                )
                        st.markdown(
                            f"<ul style='margin: 4px 0 12px 0; padding-left: 20px;'>{''.join(ref_items)}</ul>",
                            unsafe_allow_html=True,
                        )
                    else:
                        st.markdown(
                            "<div style='color: #656D84; font-style: italic; font-size: 0.82rem; margin: 4px 0 10px 0;'>No reference links provided.</div>",
                            unsafe_allow_html=True,
                        )

                    # 1. Targeted Indicator Correlation (Req 2 & 3)
                    st.markdown(
                        "<div style='margin-top: 14px; margin-bottom: 6px; font-weight: 600; font-size: 0.84rem; color: #F0F3FA;'>Targeted Indicator Correlation:</div>",
                        unsafe_allow_html=True,
                    )

                    search_key = f"pulse_search_{pulse.id}_{normalized}"
                    if pulse.id and is_valid_pulse_id(pulse.id):
                        col_s_btn, col_s_info = st.columns([2.2, 2.8])
                        with col_s_btn:
                            if st.button(
                                "Find searched indicator in this pulse",
                                key=f"find_ioc_{key_prefix}_{pulse.id}_{idx}",
                                type="primary",
                            ):
                                with st.spinner(f"Evaluating pulse pages for exact match of '{normalized}'..."):
                                    search_res = otx_client.find_indicator_in_pulse(
                                        pulse.id,
                                        normalized,
                                        max_pages=20,
                                        page_size=100,
                                        pulse_name=pulse.name,
                                        author_name=pulse.author_name,
                                    )
                                    st.session_state[search_key] = search_res
                                    st.rerun()
                        with col_s_info:
                            st.caption("Searches up to 20 pages (2,000 observables) incrementally for exact match.")

                        # Display Search Outcome if performed (Req 3)
                        if search_key in st.session_state:
                            s_res = st.session_state[search_key]
                            if s_res.outcome == OTXPulseSearchOutcome.EXACT_MATCH_FOUND and s_res.matched_observable:
                                m_obs = s_res.matched_observable
                                desc_html = (
                                    f'<div style="font-size: 0.80rem; color: #D1D5DB; margin-bottom: 8px;"><b>Reported Description:</b> {html.escape(m_obs.description)}</div>'
                                    if m_obs.description
                                    else ""
                                )
                                st.markdown(
                                    f"""<div style="background: rgba(0, 229, 163, 0.08); border: 1px solid rgba(0, 229, 163, 0.4); border-radius: 6px; padding: 14px 18px; margin: 12px 0;">
<div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 8px; flex-wrap: wrap; gap: 8px;">
<span style="color: #00E5A3; font-weight: 600; font-size: 0.90rem;">✓ Exact IOC Match Found in OTX Pulse</span>
<span class="ig-badge ig-badge-domain">{html.escape(m_obs.type.upper())}</span>
</div>
<div style="margin-bottom: 6px;">
<code style="font-family: 'IBM Plex Mono', monospace; font-size: 0.95rem; color: #00E5A3;">{html.escape(m_obs.indicator)}</code>
</div>
<div style="font-size: 0.78rem; color: #9BA3B8; margin-bottom: 8px;">
<b>Targeted Indicator:</b> <code style="color: #00E5A3;">{html.escape(s_res.searched_indicator or normalized)}</code> &nbsp;|&nbsp;
<b>Pulse ID:</b> <code>{html.escape(pulse.id or "Unavailable")}</code> &nbsp;|&nbsp;
<b>Pulse Title:</b> <span style="color: #F0F3FA;">{html.escape(pulse.name)}</span>
</div>
{desc_html}
<div style="padding: 10px 12px; background: #0D0F14; border-radius: 4px; border: 1px solid #1E2230; margin-bottom: 10px;">
<div style="font-size: 0.78rem; font-weight: 600; color: #E5A83B; margin-bottom: 2px;">Report Presence Confirmation:</div>
<div style="font-size: 0.76rem; color: #9BA3B8; line-height: 1.5;">
This confirms that the observable is explicitly documented within this community pulse report.
<strong>Notice:</strong> Pulse inclusion establishes report association and threat context, but does <em>not</em> independently verify that this observable is intrinsically malicious (e.g. benign shared infrastructure, sinkholes, research nodes, or legitimate domains cited in evidence may be reported).
</div>
</div>
<div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; padding-top: 8px; border-top: 1px solid rgba(0, 229, 163, 0.2); font-size: 0.76rem;">
<div>
<span style="color: #9BA3B8;">Match Found on Page:</span>
<b style="color: #38BDF8; display: block; font-size: 0.85rem;">{s_res.pages_checked}</b>
</div>
<div>
<span style="color: #9BA3B8;">Observables Evaluated:</span>
<b style="color: #00E5A3; display: block; font-size: 0.85rem;">{s_res.observables_retrieved:,} of {s_res.total_reported_count:,}</b>
</div>
<div>
<span style="color: #9BA3B8;">Pages Evaluated:</span>
<b style="color: #F0F3FA; display: block; font-size: 0.85rem;">{s_res.pages_checked} of 20 safety budget</b>
</div>
</div>
</div>""",
                                    unsafe_allow_html=True,
                                )
                            elif s_res.outcome == OTXPulseSearchOutcome.NOT_FOUND_EXHAUSTIVE:
                                st.markdown(
                                    f"""
                                    <div style="background: rgba(22, 25, 34, 0.8); border: 1px solid #252B3D; border-radius: 6px; padding: 12px 16px; margin: 10px 0;">
                                        <div style="color: #F0F3FA; font-weight: 600; font-size: 0.85rem; margin-bottom: 4px;">
                                            Searched Indicator Not Found in This Pulse
                                        </div>
                                        <div style="font-size: 0.80rem; color: #9BA3B8; line-height: 1.5;">
                                            Exhaustively checked all {s_res.pages_checked} page(s) ({s_res.observables_retrieved} of {s_res.total_reported_count} total observables reported by OTX).
                                            The indicator <code style="color: #00E5A3;">{html.escape(normalized)}</code> is not present in this pulse report.
                                        </div>
                                    </div>
                                    """,
                                    unsafe_allow_html=True,
                                )
                            elif s_res.outcome == OTXPulseSearchOutcome.INCOMPLETE_BUDGET:
                                st.markdown(
                                    f"""
                                    <div style="background: rgba(229, 168, 59, 0.08); border: 1px solid rgba(229, 168, 59, 0.4); border-radius: 6px; padding: 12px 16px; margin: 10px 0;">
                                        <div style="color: #E5A83B; font-weight: 600; font-size: 0.85rem; margin-bottom: 4px;">
                                            ⚠ Search Incomplete: Safety Page Budget Reached
                                        </div>
                                        <div style="font-size: 0.80rem; color: #D1D5DB; line-height: 1.5;">
                                            Evaluated {s_res.observables_retrieved:,} observables across {s_res.pages_checked} page(s) (20-page safety budget) without an exact match.
                                            {s_res.total_reported_count - s_res.observables_retrieved} observables remain unchecked on OTX.
                                            <b>Negative presence cannot be declared.</b>
                                        </div>
                                    </div>
                                    """,
                                    unsafe_allow_html=True,
                                )
                            elif s_res.outcome == OTXPulseSearchOutcome.INCOMPLETE_RATE_LIMITED:
                                st.markdown(
                                    f"""
                                    <div style="background: rgba(239, 68, 68, 0.08); border: 1px solid rgba(239, 68, 68, 0.4); border-radius: 6px; padding: 12px 16px; margin: 10px 0;">
                                        <div style="color: #EF4444; font-weight: 600; font-size: 0.85rem; margin-bottom: 4px;">
                                            ⚠ Search Incomplete: Rate Limit Exceeded
                                        </div>
                                        <div style="font-size: 0.80rem; color: #D1D5DB; line-height: 1.5;">
                                            AlienVault OTX rate limit (HTTP 429) encountered after page {s_res.pages_checked}. Search is incomplete.
                                        </div>
                                    </div>
                                    """,
                                    unsafe_allow_html=True,
                                )
                            else:
                                st.markdown(
                                    f"""
                                    <div style="background: rgba(239, 68, 68, 0.08); border: 1px solid rgba(239, 68, 68, 0.4); border-radius: 6px; padding: 12px 16px; margin: 10px 0;">
                                        <div style="color: #EF4444; font-weight: 600; font-size: 0.85rem; margin-bottom: 4px;">
                                            ⚠ Search Incomplete: Provider Interruption
                                        </div>
                                        <div style="font-size: 0.80rem; color: #D1D5DB; line-height: 1.5;">
                                            Query interrupted: {html.escape(s_res.error_message or "Unknown provider error")}. Search is incomplete.
                                        </div>
                                    </div>
                                    """,
                                    unsafe_allow_html=True,
                                )
                    else:
                        st.markdown(
                            "<div style='color: #656D84; font-style: italic; font-size: 0.80rem; margin-bottom: 8px;'>Targeted indicator correlation unavailable (valid pulse ID not provided).</div>",
                            unsafe_allow_html=True,
                        )

                    # 2. Observables Retrieval & Telemetry (Req 2 & 3: Clearly separated from targeted search)
                    st.markdown(
                        "<div style='margin-top: 18px; margin-bottom: 6px; font-weight: 600; font-size: 0.84rem; color: #F0F3FA;'>Bulk Observable Evidence Preview (Sampled Telemetry):</div>",
                        unsafe_allow_html=True,
                    )

                    st.markdown(
                        """
                        <div style="background: #13161F; border: 1px solid #252B3D; border-radius: 6px; padding: 10px 14px; margin-bottom: 12px; font-size: 0.80rem; color: #9BA3B8; line-height: 1.5;">
                            <strong style="color: #F0F3FA;">Telemetry Scope & Distinction:</strong>
                            The <em>Targeted IOC Correlation</em> above performs an exact single-indicator search across up to 20 pages (2,000 observables) to identify match position without downloading all records.
                            In contrast, this <em>Bulk Observable Preview</em> downloads an initial sample of up to 10 pages (1,000 observables) for analyst browsing of associated infrastructure without downloading entire multi-thousand observable pulse datasets.
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )

                    pulse_obs_key = f"pulse_obs_{pulse.id}"
                    observables_to_show = pulse.indicators
                    pages_retrieved = 0
                    is_retrieval_complete = False
                    total_reported = pulse.indicator_count or len(pulse.indicators)

                    if pulse.id and pulse_obs_key in st.session_state:
                        fetched_res = st.session_state[pulse_obs_key]
                        if fetched_res and fetched_res.success:
                            observables_to_show = fetched_res.observables
                            pages_retrieved = fetched_res.pages_checked
                            is_retrieval_complete = fetched_res.is_complete
                            total_reported = fetched_res.total_reported_count

                    status_str = (
                        "Complete (All loaded)"
                        if is_retrieval_complete
                        else (
                            f"Bounded Sample ({len(observables_to_show):,} of {total_reported:,})"
                            if len(observables_to_show) > 0
                            else "Unloaded Preview"
                        )
                    )
                    status_color = (
                        "#00E5A3"
                        if is_retrieval_complete
                        else ("#38BDF8" if len(observables_to_show) > 0 else "#9BA3B8")
                    )

                    # Bulk Preview Metrics Grid (Req 1 & 2)
                    unloaded_count = max(0, total_reported - len(observables_to_show))
                    tm1, tm2, tm3, tm4, tm5 = st.columns(5)
                    with tm1:
                        st.markdown(
                            f"<div style='font-size: 0.72rem; color: #9BA3B8; text-transform: uppercase;'>Total Reported by OTX</div><div style='font-size: 1.05rem; font-weight: 600; color: #F0F3FA;'>{total_reported:,}</div>",
                            unsafe_allow_html=True,
                        )
                    with tm2:
                        st.markdown(
                            f"<div style='font-size: 0.72rem; color: #9BA3B8; text-transform: uppercase;'>Observables Retrieved</div><div style='font-size: 1.05rem; font-weight: 600; color: #00E5A3;'>{len(observables_to_show):,}</div>",
                            unsafe_allow_html=True,
                        )
                    with tm3:
                        st.markdown(
                            f"<div style='font-size: 0.72rem; color: #9BA3B8; text-transform: uppercase;'>Pages Retrieved</div><div style='font-size: 1.05rem; font-weight: 600; color: #38BDF8;'>{pages_retrieved if pages_retrieved > 0 else (1 if len(observables_to_show) > 0 else 0)}</div>",
                            unsafe_allow_html=True,
                        )
                    with tm4:
                        st.markdown(
                            f"<div style='font-size: 0.72rem; color: #9BA3B8; text-transform: uppercase;'>Preview Completeness</div><div style='font-size: 0.85rem; font-weight: 600; color: {status_color}; margin-top: 2px;'>{status_str}</div>",
                            unsafe_allow_html=True,
                        )
                    with tm5:
                        st.markdown(
                            f"<div style='font-size: 0.72rem; color: #9BA3B8; text-transform: uppercase;'>Additional Unloaded</div><div style='font-size: 1.05rem; font-weight: 600; color: {'#E5A83B' if unloaded_count > 0 else '#656D84'};'>{unloaded_count:,}</div>",
                            unsafe_allow_html=True,
                        )

                    if unloaded_count > 0:
                        st.markdown(
                            f"""
                            <div style="background: rgba(229, 168, 59, 0.08); border-left: 3px solid #E5A83B; padding: 8px 12px; border-radius: 4px; margin: 8px 0 12px 0; font-size: 0.78rem; color: #D1D5DB; line-height: 1.45;">
                                <strong style="color: #E5A83B;">Bounded Preview Scope:</strong> {unloaded_count:,} reported observables remain on AlienVault OTX and are not loaded into this preview. This sampled preview is intended for contextual infrastructure exploration, not an exhaustive export of the entire {total_reported:,}-observable pulse corpus.
                            </div>
                            """,
                            unsafe_allow_html=True,
                        )

                    st.markdown("<div style='margin-bottom: 10px;'></div>", unsafe_allow_html=True)

                    if observables_to_show:
                        st.markdown(
                            f"<div style='color: #9BA3B8; font-size: 0.78rem; margin-bottom: 6px;'>Displaying {len(observables_to_show)} observable(s) associated with this pulse:</div>",
                            unsafe_allow_html=True,
                        )
                        for obs in observables_to_show[:30]:
                            obs_val = html.escape(obs.indicator.strip())
                            obs_type = html.escape(obs.type.strip())
                            obs_desc = html.escape(obs.description.strip()) if obs.description else ""
                            st.markdown(
                                f"""
                                <div style="display: flex; align-items: center; justify-content: space-between; padding: 6px 12px; background: #0D0F14; border: 1px solid #252B3D; border-radius: 4px; margin-bottom: 4px; flex-wrap: wrap; gap: 6px;">
                                    <div>
                                        <code style="font-family: 'IBM Plex Mono', monospace; color: #00E5A3; font-size: 0.82rem;">{obs_val}</code>
                                        <span class="ig-badge ig-badge-domain" style="margin-left: 8px; font-size: 0.70rem;">{obs_type}</span>
                                    </div>
                                    {f'<span style="font-size: 0.78rem; color: #9BA3B8;">{obs_desc}</span>' if obs_desc else ""}
                                </div>
                                """,
                                unsafe_allow_html=True,
                            )
                        if len(observables_to_show) > 30:
                            st.caption(f"... and {len(observables_to_show) - 30} additional loaded observable(s).")

                    # Paginated Observable Retrieval Control (Req 1 & 4)
                    if pulse.id and is_valid_pulse_id(pulse.id):
                        if not is_retrieval_complete and (len(observables_to_show) < total_reported):
                            col_f_btn, col_f_msg = st.columns([2.0, 3.0])
                            with col_f_btn:
                                if st.button(
                                    "Fetch Pulse Observables (Paginated)",
                                    key=f"fetch_obs_{key_prefix}_{pulse.id}_{idx}",
                                ):
                                    with st.spinner("Retrieving observable pages via OTX paginated API..."):
                                        paginated_res = otx_client.get_all_pulse_indicators(
                                            pulse.id, max_pages=10, limit=100
                                        )
                                        st.session_state[pulse_obs_key] = paginated_res
                                        st.rerun()
                            with col_f_msg:
                                st.caption("Queries GET /api/v1/pulses/{id}/indicators incrementally (100/page).")

                            if pulse_obs_key in st.session_state:
                                p_res = st.session_state[pulse_obs_key]
                                if not p_res.success:
                                    st.warning(
                                        f"Could not load observables: {html.escape(p_res.error_message or 'Unknown error')}"
                                    )
                    else:
                        st.markdown(
                            "<div style='color: #656D84; font-style: italic; font-size: 0.82rem; margin-top: 4px;'>No individual observables bundled in this summary report (valid pulse ID unavailable).</div>",
                            unsafe_allow_html=True,
                        )


def render_threat_lookup_page():
    st.markdown(
        """
    <div>
        <h2>Threat Lookup</h2>
        <div class="ig-page-subtitle">
            Search, evaluate, and inspect domains, IP addresses, URLs, and file hashes across verified public threat collections.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    db = get_active_db_manager()

    # Pre-populate query if forwarded from Home search or sample click
    initial_query = st.session_state.pop("lookup_search_query", "")

    # Prominent Search Input Box with Enter-to-search and Clear action
    with st.container(border=True, key="lookup-search-container"):
        with st.form("threat_lookup_form", border=False):
            c_input, c_btn, c_clear = st.columns([3.6, 1.2, 0.8])
            with c_input:
                search_input = st.text_input(
                    "Search Observable or Digest",
                    value=initial_query,
                    placeholder="Enter domain, IPv4, IPv6, URL, MD5, SHA-1, SHA-256...",
                    key="threat_search_input",
                    label_visibility="collapsed",
                )
            with c_btn:
                st.form_submit_button("Search Intelligence", type="primary", use_container_width=True)
            with c_clear:
                cleared = st.form_submit_button("Clear", use_container_width=True)

        if cleared:
            st.session_state["threat_search_input"] = ""
            st.rerun()

        # Floating UI Search Suggestions Panel
        sample_queries = [
            {"value": "c2-node.example.org", "label": "C2 command node in active telemetry", "type": "Domain"},
            {"value": "192.0.2.41", "label": "Fast-flux DNS resolution host", "type": "IPv4"},
            {"value": "https://download-check.example.net/gate.php", "label": "Payload check endpoint", "type": "URL"},
            {"value": "payload-stage.example.net", "label": "Staging server hosting droppers", "type": "Domain"},
            {"value": "2001:db8::1", "label": "Dual-stack relay node", "type": "IPv6"},
            {
                "value": "http://payload-stage.example.net/dropper.bin",
                "label": "Binary dropper delivery URL",
                "type": "URL",
            },
        ]
        render_floating_search_helper(
            sample_queries=sample_queries,
            target_input_selector="[data-testid='stTextInput'] input",
            container_key="lookup-search-floating",
        )

    # Resolve query string
    query = search_input.strip()

    if query:
        # Step 1: RFC Format Detection and Validation
        with st.spinner("Analyzing observable syntax and querying intelligence index..."):
            is_valid, normalized, ioc_type, err = detect_and_normalize_ioc(query)

        if not is_valid or not normalized or not ioc_type:
            # OUTCOME: Invalid Indicator Syntax
            st.markdown(
                f"""
                <div class="ig-card" style="border-left: 3px solid #EF4444; padding: 20px 24px; margin-top: 16px;">
                    <div style="font-weight: 600; color: #EF4444; font-size: 0.95rem; margin-bottom: 4px;">
                        Invalid Indicator Format (RFC Validation Notice)
                    </div>
                    <div style="font-size: 0.88rem; color: #F0F3FA; margin-bottom: 8px;">
                        {err or "The supplied query could not be normalized to a recognized indicator format."}
                    </div>
                    <div style="font-size: 0.80rem; color: #9BA3B8;">
                        Please verify the input format. Supported observables: Fully qualified domain names (RFC 1035), IPv4 (RFC 791), IPv6 (RFC 4291), URLs, or cryptographic hashes (MD5, SHA-1, SHA-256).
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            return

        # Step 2: Query Public Database (Strictly public_only for anonymous users)
        is_auth = st.session_state.get("is_authenticated", False)
        current_user = st.session_state.get("authenticated_user") if is_auth else None

        if is_auth and current_user:
            indicator = db.get_indicator_by_value(normalized, ioc_type=ioc_type, owner_id=current_user)
        else:
            indicator = db.get_indicator_by_value(normalized, ioc_type=ioc_type, public_only=True)

        if not indicator:
            # OUTCOME: No Matching Intelligence Found (Honest Caveat & Clear Boundary Distinction)
            badge_html = get_type_badge(ioc_type)
            norm_escaped = html.escape(normalized)
            st.markdown(
                f"""<div class="ig-card" style="border-left: 3px solid #38BDF8; padding: 22px 24px; margin-top: 16px;">
<div style="display: flex; align-items: center; gap: 8px; margin-bottom: 8px;">
{badge_html}
<code style="font-size: 0.95rem; color: #F0F3FA;">{norm_escaped}</code>
</div>
<div style="font-weight: 600; color: #F0F3FA; font-size: 1.05rem; margin: 8px 0 4px 0;">
No Intelligence Recorded in Currently Indexed Collections
</div>
<p style="font-size: 0.88rem; color: #9BA3B8; line-height: 1.55; margin-bottom: 14px;">
IntelGraph searched active primary threat collections (ThreatFox, URLhaus) and found no reported observations for this observable in the indexed local threat corpus.
</p>
<div style="display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 14px;">
<div style="background: #13161F; padding: 12px 14px; border-radius: 6px; border: 1px solid #252B3D;">
<div style="color: #9BA3B8; font-size: 0.74rem; font-weight: 600; text-transform: uppercase;">Indexed Threat Collections (ThreatFox / URLhaus)</div>
<div style="color: #EF4444; font-size: 0.88rem; font-weight: 600; margin-top: 4px;">0 Observations Indexed</div>
<div style="color: #656D84; font-size: 0.76rem; margin-top: 4px; line-height: 1.4;">No matching observations for this indicator were found in the currently indexed ThreatFox/URLhaus collections.</div>
</div>
<div style="background: #13161F; padding: 12px 14px; border-radius: 6px; border: 1px solid #252B3D;">
<div style="color: #9BA3B8; font-size: 0.74rem; font-weight: 600; text-transform: uppercase;">External OSINT (AlienVault OTX Community)</div>
<div style="color: #00E5A3; font-size: 0.88rem; font-weight: 600; margin-top: 4px;">Ad-Hoc Real-Time Lookup Available</div>
<div style="color: #656D84; font-size: 0.76rem; margin-top: 4px; line-height: 1.4;">External community pulse reports may be queried on demand below. OTX records remain strictly external and read-only.</div>
</div>
</div>
<div style="padding: 12px 16px; background: #13161F; border-radius: 6px; border: 1px solid #252B3D; font-size: 0.82rem; color: #E5A83B; line-height: 1.5;">
<strong>Important Security Caveat:</strong> The absence of intelligence in currently indexed sources does <em>not</em> guarantee that this observable is benign or safe. Targeted or zero-day infrastructure may not yet be recorded in public feeds.
</div>
</div>""",
                unsafe_allow_html=True,
            )

            # Optional OTX Community Lookup on-demand
            render_otx_enrichment_section(ioc_type, normalized, key_prefix="unindexed")
            return

        # OUTCOME: Verified Intelligence Located!
        now = datetime.now(timezone.utc)
        assessment = confidence_scorer.calculate_score(indicator, as_of=now)
        aging = aging_engine.evaluate_indicator(indicator, as_of=now)

        # Overview Header Card with Floating UI Copy Button
        with st.container(border=True, key="threat-result-card"):
            c_hdr_info, c_hdr_act = st.columns([4, 1.2])
            with c_hdr_info:
                st.markdown(
                    f"""
                    <div style="display: flex; align-items: center; gap: 8px; margin-bottom: 6px; flex-wrap: wrap;">
                        {get_type_badge(indicator.type)}
                        {get_aging_badge(aging.status, aging.days_since_last_seen or 0)}
                        {get_confidence_pill(assessment.score)}
                        <span class="ig-badge ig-badge-domain" style="text-transform: uppercase;">Public Corpus</span>
                    </div>
                    <h3 style="font-family: 'IBM Plex Mono', monospace; font-size: 1.30rem; color: #F0F3FA; word-break: break-all; margin: 4px 0 8px 0;">
                        {html.escape(indicator.normalized_value)}
                    </h3>
                    """,
                    unsafe_allow_html=True,
                )
            with c_hdr_act:
                st.markdown("<div style='height: 18px;'></div>", unsafe_allow_html=True)
                render_copy_button(value=indicator.normalized_value, button_id="top-ioc-copy", label="Copy Observable")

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
                        <div style="background-color: #13161F; padding: 14px; border-radius: 6px; border: 1px solid #252B3D; min-height: 160px;">
                            <div style="font-size: 0.76rem; font-weight: 600; color: #00E5A3; text-transform: uppercase;">
                                {factor.name}
                            </div>
                            <div style="font-size: 1.30rem; font-weight: 700; color: #F0F3FA; margin: 4px 0;">
                                +{factor.points_awarded:.1f} <span style="font-size: 0.74rem; color: #9BA3B8;">/ {factor.max_points:.0f} pts</span>
                            </div>
                            <div style="font-size: 0.72rem; color: #656D84; margin-bottom: 6px;">
                                Weight: {factor.weight * 100:.0f}%
                            </div>
                            <div style="font-size: 0.78rem; color: #F0F3FA; line-height: 1.4;">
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
                    <div style="background: #161922; border: 1px solid #252B3D; padding: 12px 16px; border-radius: 6px; margin-bottom: 8px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 8px;">
                        <div>
                            <span class="ig-badge ig-badge-domain">{assoc_class.replace("_", " ")}</span>
                            <span style="font-size: 0.85rem; color: #9BA3B8; margin: 0 8px;">{r["relationship_type"]}</span>
                            <code style="color: #00E5A3;">{html.escape(other_val)}</code>
                            <span style="font-size: 0.78rem; color: #656D84; margin-left: 6px;">({html.escape(other_type.upper())})</span>
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

        # External Threat Intelligence (AlienVault OTX)
        render_otx_enrichment_section(indicator.type, indicator.normalized_value, key_prefix="verified")

        # Quick Actions Row (Graph exploration & STIX export)
        col_act1, col_act2, col_act3 = st.columns([1.5, 1.5, 2])
        with col_act1:
            if st.button(
                "Explore in Relationship Explorer", use_container_width=True, key="explore_in_graph_btn", type="primary"
            ):
                st.session_state["nav_page"] = "Relationship Explorer"
                st.session_state["graph_focus_node"] = indicator.normalized_value
                st.rerun()
        with col_act2:
            if st.button("Export to STIX 2.1", use_container_width=True, key="export_stix_btn"):
                st.session_state["nav_page"] = "Export STIX"
                st.rerun()
    else:
        # Initial State: Compact, helpful empty state
        st.markdown(
            """
            <div class="ig-card" style="text-align: center; padding: 32px 20px; margin-top: 14px;">
                <div style="display: inline-block; width: 44px; height: 44px; border-radius: 50%; background: rgba(0, 229, 163, 0.1); border: 1px solid rgba(0, 229, 163, 0.3); line-height: 44px; font-size: 20px; color: #00E5A3; margin-bottom: 12px;">
                    ⌕
                </div>
                <h3 style="margin-bottom: 8px; color: #F0F3FA; font-size: 1.15rem;">Universal Threat Search</h3>
                <p style="color: #9BA3B8; max-width: 580px; margin: 0 auto 16px auto; font-size: 0.88rem; line-height: 1.6;">
                    Search any suspicious domain, IP address, URL, or cryptographic hash to inspect verified multi-source intelligence, timeline provenance, and relational telemetry.
                </p>
                <div style="display: flex; justify-content: center; gap: 8px; flex-wrap: wrap;">
                    <span class="ig-badge ig-badge-domain">Domains</span>
                    <span class="ig-badge ig-badge-ipv4">IPv4</span>
                    <span class="ig-badge ig-badge-ipv6">IPv6</span>
                    <span class="ig-badge ig-badge-url">URLs</span>
                    <span class="ig-badge ig-badge-hash">MD5 / SHA-1 / SHA-256</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
