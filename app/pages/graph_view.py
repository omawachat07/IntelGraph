"""
Relationship Explorer Page - IntelGraph Threat Intelligence & Infrastructure Explorer (M11 Multi-Mode Edition).
Provides interactive PyVis network exploration across two distinct intelligence modes:
1. Indexed Infrastructure Graph: Evidence-backed correlations from indexed threat corpus.
2. OTX Community Pulse Context: Session-scoped co-reporting graph with pulse hub semantics.
"""

import html
from typing import Any

import streamlit as st
import streamlit.components.v1 as components

from intelgraph.correlation.graph import IntelligenceGraph
from intelgraph.correlation.visualizer import PyVisVisualizer
from intelgraph.database.repository import get_active_db_manager
from intelgraph.logging_config import logger


def build_otx_pulse_graph(pulse_ctx: dict[str, Any]) -> IntelligenceGraph:
    """
    Build a session-scoped star graph with the OTX pulse as the central hub node.
    Strict semantics: Observable -> reported-in -> Pulse.
    Evidence rule: A reported-in edge is created ONLY when targeted_match.found is True
    or the exact observable is independently verified in the pulse's retrieved observable data.
    Co-reporting does NOT imply operational connectivity or common ownership.
    """
    intel_graph = IntelligenceGraph()
    pulse_id = pulse_ctx.get("pulse_id", "pulse-unknown")
    pulse_name = pulse_ctx.get("pulse_name", "Untitled Threat Pulse")
    pulse_author = pulse_ctx.get("pulse_author") or "Community Contributor"
    searched_target = (pulse_ctx.get("searched_indicator") or "").strip()
    searched_target_lower = searched_target.lower()

    pulse_node_id = f"pulse:{pulse_id}"
    safe_pulse_name = html.escape(pulse_name, quote=True)
    safe_pulse_author = html.escape(pulse_author, quote=True)

    pulse_tooltip = (
        f"<div style='font-family:IBM Plex Sans, sans-serif; font-size:12px; color:#F0F3FA; background:#161922; border:1px solid #252B3D; border-radius:5px; padding:10px 12px; line-height:1.4;'>"
        f"<div style='font-size:10px; text-transform:uppercase; color:#818CF8; font-weight:600;'>OTX COMMUNITY PULSE</div>"
        f"<div style='font-size:13px; font-weight:700; color:#F0F3FA; margin:3px 0 5px 0;'>{safe_pulse_name}</div>"
        f"<div style='color:#9BA3B8;'>Author: <span style='color:#F0F3FA;'>{safe_pulse_author}</span></div>"
        f"<div style='color:#9BA3B8;'>Role: <span style='color:#38BDF8;'>Report Hub (Co-reporting context)</span></div>"
        f"</div>"
    )

    # Central pulse node
    intel_graph.graph.add_node(
        pulse_node_id,
        label=f"📋 {pulse_name[:24]}..." if len(pulse_name) > 26 else f"📋 {pulse_name}",
        value=pulse_name,
        type="threat_report",
        color="#818CF8",
        shape="box",
        size=26,
        title=pulse_tooltip,
    )

    seen_indicators: set[str] = set()
    observables = pulse_ctx.get("observables", [])

    # Verify if target observable is confirmed
    target_obs_dict = pulse_ctx.get("target_observable") or {}
    target_val = (target_obs_dict.get("indicator") or searched_target).strip()

    t_match = pulse_ctx.get("targeted_match") or {}
    is_targeted_match = bool(t_match.get("found"))

    is_in_retrieved = False
    if target_val:
        t_lower = target_val.lower()
        for obs in observables:
            raw_val = obs.get("indicator") if isinstance(obs, dict) else getattr(obs, "indicator", str(obs))
            if raw_val and raw_val.strip().lower() == t_lower:
                is_in_retrieved = True
                break

    is_verified_target = is_targeted_match or is_in_retrieved

    # 1. Add verified target observable with prominent Electric Mint styling and reported-in evidence edge
    if target_val and is_verified_target:
        t_clean = target_val
        seen_indicators.add(t_clean.lower())
        t_type = str(target_obs_dict.get("type") or "domain").lower()
        t_node_id = f"obs:{t_clean}"
        safe_t_val = html.escape(t_clean, quote=True)
        safe_t_type = html.escape(t_type.upper(), quote=True)

        t_shape = "dot"
        if "ip" in t_type:
            t_shape = "diamond"
        elif "url" in t_type:
            t_shape = "triangleDown"
        elif any(h in t_type for h in ("md5", "sha1", "sha256", "hash")):
            t_shape = "square"

        t_tooltip = (
            f"<div style='font-family:IBM Plex Sans, sans-serif; font-size:12px; color:#F0F3FA; background:#161922; border:1px solid #252B3D; border-radius:5px; padding:10px 12px; line-height:1.4;'>"
            f"<div style='font-size:10px; text-transform:uppercase; color:#00E5A3; font-weight:700;'>{safe_t_type} &bull; VERIFIED TARGET IOC</div>"
            f"<div style='font-family:IBM Plex Mono, monospace; font-size:13px; color:#00E5A3; font-weight:700; margin:3px 0 5px 0;'>{safe_t_val}</div>"
            f"<div style='color:#9BA3B8;'>Provenance: <span style='color:#F0F3FA;'>AlienVault OTX Community Pulse #{html.escape(pulse_id[:8])}</span></div>"
            f"<div style='color:#9BA3B8;'>Status: <span style='color:#00E5A3; font-weight:600;'>Exact Target Match Confirmed</span></div>"
            f"</div>"
        )

        intel_graph.graph.add_node(
            t_node_id,
            label=f"★ {t_clean}",
            value=t_clean,
            type=t_type,
            color="#00E5A3",  # Electric Mint
            shape=t_shape,
            size=26,
            title=t_tooltip,
        )

        t_edge_tooltip = (
            f"<div style='font-family:IBM Plex Sans, sans-serif; font-size:11px; color:#F0F3FA; background:#161922; border:1px solid #252B3D; border-radius:4px; padding:8px 10px;'>"
            f"<div style='color:#00E5A3; font-weight:700;'>reported in (Exact Match)</div>"
            f"<div style='color:#9BA3B8;'>Target observable documented in community pulse '{safe_pulse_name}'</div>"
            f"</div>"
        )
        intel_graph.graph.add_edge(
            t_node_id,
            pulse_node_id,
            key=0,
            relationship_type="reported-in",
            association_class="DIRECT_EVIDENCE",
            color="#00E5A3",
            dashes=False,
            width=2.5,
            title=t_edge_tooltip,
        )

    # 2. Add sampled co-reported observables from pulse preview
    for obs in observables:
        raw_val = obs.get("indicator") if isinstance(obs, dict) else getattr(obs, "indicator", str(obs))
        if not raw_val:
            continue
        val = raw_val.strip()
        if val.lower() in seen_indicators:
            continue
        seen_indicators.add(val.lower())

        raw_type = obs.get("type", "domain") if isinstance(obs, dict) else getattr(obs, "type", "domain")
        ioc_type_str = str(raw_type).lower()

        # Check if this observable matches the searched target
        is_target = (val.lower() == searched_target_lower) and is_verified_target

        # Style by observable type
        node_color = "#00E5A3" if is_target else "#38BDF8"
        node_shape = "dot"
        if "ip" in ioc_type_str:
            node_shape = "diamond"
            if not is_target:
                node_color = "#38BDF8"
        elif "url" in ioc_type_str:
            node_shape = "triangleDown"
            if not is_target:
                node_color = "#C084FC"
        elif any(h in ioc_type_str for h in ("md5", "sha1", "sha256", "hash")):
            node_shape = "square"
            if not is_target:
                node_color = "#E5A83B"

        obs_node_id = f"obs:{val}"
        safe_val = html.escape(val, quote=True)
        safe_type = html.escape(ioc_type_str.upper(), quote=True)
        target_badge = " <b style='color:#00E5A3;'>[Searched Target]</b>" if is_target else ""

        obs_tooltip = (
            f"<div style='font-family:IBM Plex Sans, sans-serif; font-size:12px; color:#F0F3FA; background:#161922; border:1px solid #252B3D; border-radius:5px; padding:10px 12px; line-height:1.4;'>"
            f"<div style='font-size:10px; text-transform:uppercase; color:#9BA3B8; font-weight:600;'>{safe_type}{target_badge}</div>"
            f"<div style='font-family:IBM Plex Mono, monospace; font-size:12px; color:{node_color}; font-weight:600; margin:3px 0 5px 0;'>{safe_val}</div>"
            f"<div style='color:#9BA3B8;'>Provenance: <span style='color:#F0F3FA;'>AlienVault OTX Community Pulse</span></div>"
            f"</div>"
        )

        intel_graph.graph.add_node(
            obs_node_id,
            label=val,
            value=val,
            type=ioc_type_str,
            color=node_color,
            shape=node_shape,
            size=22 if is_target else 16,
            title=obs_tooltip,
        )

        # Directed edge: Observable -> reported in -> Pulse Hub
        edge_tooltip = (
            f"<div style='font-family:IBM Plex Sans, sans-serif; font-size:11px; color:#F0F3FA; background:#161922; border:1px solid #252B3D; border-radius:4px; padding:8px 10px;'>"
            f"<div style='color:#38BDF8; font-weight:600;'>reported in</div>"
            f"<div style='color:#9BA3B8;'>Observable documented in community pulse '{safe_pulse_name}'</div>"
            f"</div>"
        )
        intel_graph.graph.add_edge(
            obs_node_id,
            pulse_node_id,
            key=0,
            relationship_type="reported-in",
            association_class="DIRECT_EVIDENCE",
            color="#38BDF8",
            dashes=False,
            width=1.6,
            title=edge_tooltip,
        )

    return intel_graph


def render_otx_pulse_graph_view():
    """Render session-scoped OTX Community Pulse Context graph."""
    pulse_ctx = st.session_state.get("otx_pulse_graph_context")

    if not pulse_ctx:
        with st.container(border=True, key="otx-graph-empty-card"):
            st.markdown(
                """
                <div style="text-align: center; padding: 44px 20px;">
                    <div style="display: inline-block; width: 44px; height: 44px; border-radius: 50%; background: rgba(56, 189, 248, 0.1); border: 1px solid rgba(56, 189, 248, 0.3); line-height: 44px; font-size: 20px; color: #38BDF8; margin-bottom: 12px;">
                        📋
                    </div>
                    <h3 style="margin-bottom: 8px; color: #F0F3FA;">No OTX Community Pulse Loaded</h3>
                    <p style="color: #9BA3B8; max-width: 560px; margin: 0 auto 16px auto; font-size: 0.90rem; line-height: 1.55;">
                        To visualize community pulse co-reporting relationships in this graph:
                        <br>1. Navigate to <strong>Threat Lookup</strong> and search an indicator (e.g. <code>mhsohan.site</code>).
                        <br>2. Open any <strong>AlienVault OTX Community Pulse Report</strong>.
                        <br>3. Click <strong>Explore in Relationship Graph ☍</strong> to visualize its co-reported observable network.
                    </p>
                </div>
                """,
                unsafe_allow_html=True,
            )
            col_l, col_btn, col_r = st.columns([1.5, 1, 1.5])
            with col_btn:
                if st.button("Go to Threat Lookup", type="primary", use_container_width=True, key="otx_goto_lookup"):
                    st.session_state["nav_page"] = "Threat Lookup"
                    st.rerun()
        return

    # Metadata & Provenance Banner
    pulse_name = pulse_ctx.get("pulse_name", "Untitled Threat Pulse")
    pulse_id = pulse_ctx.get("pulse_id", "Unknown")
    pulse_author = pulse_ctx.get("pulse_author") or "Not specified by contributor"
    pulse_created = pulse_ctx.get("pulse_created") or "Not recorded"
    pulse_tags = pulse_ctx.get("pulse_tags") or []
    pulse_web_url = pulse_ctx.get("pulse_web_url")
    pulse_count = pulse_ctx.get("pulse_indicator_count", 0)
    target_ind = pulse_ctx.get("searched_indicator", "")
    tags_display = ", ".join(pulse_tags[:6]) if pulse_tags else "None"

    # Build star graph first to obtain precise node and observable counts
    otx_graph = build_otx_pulse_graph(pulse_ctx)
    f_nodes = otx_graph.graph.number_of_nodes()
    f_edges = otx_graph.graph.number_of_edges()
    loaded_obs_count = max(0, f_nodes - 1)  # Subtract 1 for pulse hub

    # Exact match evidence banner (if targeted search confirmed)
    t_match = pulse_ctx.get("targeted_match") or {}
    target_clean = (target_ind or "").strip()
    is_in_retrieved = False
    if target_clean:
        for obs in pulse_ctx.get("observables", []):
            raw_val = obs.get("indicator") if isinstance(obs, dict) else getattr(obs, "indicator", str(obs))
            if raw_val and raw_val.strip().lower() == target_clean.lower():
                is_in_retrieved = True
                break

    if t_match.get("found"):
        page_found = t_match.get("page", 1)
        eval_ind = t_match.get("evaluated_indicators", 0)
        max_pages = t_match.get("max_pages", 20)
        pages_searched = t_match.get("pages_searched", page_found)
        st.markdown(
            f"""
            <div style="background: rgba(0, 229, 163, 0.08); border: 1px solid rgba(0, 229, 163, 0.35); border-radius: 6px; padding: 12px 16px; margin-bottom: 14px;">
                <div style="display: flex; align-items: center; gap: 8px;">
                    <span style="color: #00E5A3; font-size: 1.1rem; font-weight: 700;">✓</span>
                    <span style="color: #00E5A3; font-weight: 700; font-size: 0.92rem;">Exact IOC Match Confirmed in OTX Community Pulse</span>
                </div>
                <div style="margin-top: 6px; font-size: 0.84rem; color: #D1D5DB; line-height: 1.5;">
                    Target observable <code style="color:#00E5A3; font-weight: 600;">{html.escape(target_ind)}</code> was confirmed in this pulse on <strong>page {page_found}</strong>.
                    Search evaluated <strong>{eval_ind:,} of {pulse_count:,}</strong> observables ({pages_searched} pages evaluated out of the {max_pages}-page safety budget).
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    elif is_in_retrieved:
        st.markdown(
            f"""
            <div style="background: rgba(0, 229, 163, 0.08); border: 1px solid rgba(0, 229, 163, 0.35); border-radius: 6px; padding: 12px 16px; margin-bottom: 14px;">
                <div style="display: flex; align-items: center; gap: 8px;">
                    <span style="color: #00E5A3; font-size: 1.1rem; font-weight: 700;">✓</span>
                    <span style="color: #00E5A3; font-weight: 700; font-size: 0.92rem;">Exact IOC Match Verified in Retrieved Pulse Data</span>
                </div>
                <div style="margin-top: 6px; font-size: 0.84rem; color: #D1D5DB; line-height: 1.5;">
                    Target observable <code style="color:#00E5A3; font-weight: 600;">{html.escape(target_ind)}</code> is verified present in the retrieved records of this pulse.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    elif target_clean:
        st.markdown(
            f"""
            <div style="background: rgba(229, 168, 59, 0.08); border: 1px solid rgba(229, 168, 59, 0.35); border-radius: 6px; padding: 12px 16px; margin-bottom: 14px;">
                <div style="display: flex; align-items: center; gap: 8px;">
                    <span style="color: #E5A83B; font-size: 1.1rem; font-weight: 700;">⚠</span>
                    <span style="color: #E5A83B; font-weight: 700; font-size: 0.92rem;">Unconfirmed Search Target (Not Verified in Pulse)</span>
                </div>
                <div style="margin-top: 6px; font-size: 0.84rem; color: #D1D5DB; line-height: 1.5;">
                    The searched observable <code style="color:#E5A83B; font-weight: 600;">{html.escape(target_ind)}</code> was not confirmed as an exact match in this community pulse.
                    It is strictly omitted from the evidence graph, and no <code>reported-in</code> evidence edges are established.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # Sampling state label
    sampling_label = "Sampled" if loaded_obs_count < pulse_count else "Complete"

    st.markdown(
        f"""
        <div style="background: rgba(129, 140, 248, 0.08); border: 1px solid rgba(129, 140, 248, 0.3); border-radius: 6px; padding: 14px 18px; margin-bottom: 16px;">
            <div style="display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: 8px;">
                <div>
                    <div style="font-size: 0.76rem; text-transform: uppercase; color: #818CF8; font-weight: 600; letter-spacing: 0.05em;">
                        OTX Community Pulse Context Mode (Session-Scoped &amp; Read-Only)
                    </div>
                    <div style="font-size: 1.18rem; font-weight: 700; color: #F0F3FA; margin-top: 2px;">
                        📋 {html.escape(pulse_name)}
                    </div>
                    <div style="font-size: 0.82rem; color: #9BA3B8; margin-top: 4px;">
                        <b>Provider:</b> AlienVault OTX &nbsp;|&nbsp; <b>Author:</b> {html.escape(pulse_author)} &nbsp;|&nbsp; <b>Created:</b> {html.escape(pulse_created)} &nbsp;|&nbsp; <b>Tags:</b> {html.escape(tags_display)}
                    </div>
                    <div style="font-size: 0.82rem; color: #9BA3B8; margin-top: 2px;">
                        <b>Pulse Observables Loaded:</b> Loaded {loaded_obs_count} of {pulse_count:,} pulse indicators ({sampling_label}) &nbsp;|&nbsp; <b>Target IOC:</b> <code style="color:#00E5A3;">{html.escape(target_ind)}</code>
                    </div>
                </div>
                <div>
                    {'<a href="' + pulse_web_url + '" target="_blank" rel="noopener noreferrer" style="color: #38BDF8; font-size: 0.82rem; font-weight: 500; text-decoration: none; border: 1px solid rgba(56, 189, 248, 0.3); padding: 5px 12px; border-radius: 4px; background: rgba(56, 189, 248, 0.08); display: inline-flex; align-items: center; gap: 4px;">Open on AlienVault OTX ↗</a>' if pulse_web_url else ""}
                </div>
            </div>
            <div style="margin-top: 10px; font-size: 0.80rem; color: #D1D5DB; line-height: 1.5; border-top: 1px solid rgba(129, 140, 248, 0.2); padding-top: 8px;">
                <strong>Evidence Semantics Note:</strong> This graph models observable co-reporting in community pulse #{html.escape(pulse_id[:8])}...
                Co-reporting indicates mutual citation in open-source threat reports, <em>not verified operational infrastructure connection</em> (e.g. DNS resolution, common hosting, or command-and-control communication).
                Never manufacture relationships between observables. This context is temporary, session-scoped, read-only, and strictly excluded from the public threat database and STIX 2.1 exports.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    col_btn1, col_btn2 = st.columns([1, 4])
    with col_btn1:
        if st.button("Clear Pulse Context", key="clear_otx_pulse_btn", use_container_width=True):
            st.session_state.pop("otx_pulse_graph_context", None)
            st.session_state["graph_mode"] = "indexed"
            st.rerun()

    with st.container(border=True, key="otx-graph-canvas-card"):
        st.caption(
            f"Displaying {f_nodes} nodes (1 Pulse Hub + {loaded_obs_count} co-reported observables) across {f_edges} evidence edges. Target observable highlighted in Electric Mint (#00E5A3)."
        )
        viz = PyVisVisualizer(height="680px", bgcolor="#0D0F14", font_color="#F0F3FA")
        html_content = viz.render_to_html(otx_graph)
        components.html(html_content, height=680, scrolling=False)


def render_graph_page():
    st.markdown(
        """
    <div>
        <h2>Relationship Explorer</h2>
        <div class="ig-page-subtitle">
            Evidence-backed relationship graph mapping C2 infrastructure, resolved domains, payload distributions, and community pulse co-reporting.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    # Mode Selector: Indexed Infrastructure Graph vs OTX Community Pulse Context
    initial_mode = st.session_state.get("graph_mode", "indexed")
    mode_options = ["Indexed Infrastructure Graph", "OTX Community Pulse Context"]
    default_idx = 1 if initial_mode == "otx_pulse" else 0

    col_m1, col_m2 = st.columns([2.5, 1.5])
    with col_m1:
        selected_mode_label = st.radio(
            "Graph Mode",
            options=mode_options,
            index=default_idx,
            horizontal=True,
            label_visibility="collapsed",
            key="graph_mode_selector",
        )

    # Dispatch to OTX Mode if selected
    if selected_mode_label == "OTX Community Pulse Context":
        st.session_state["graph_mode"] = "otx_pulse"
        render_otx_pulse_graph_view()
        return

    st.session_state["graph_mode"] = "indexed"

    # MODE A: Indexed Infrastructure Graph
    db = get_active_db_manager()
    is_auth = st.session_state.get("is_authenticated", False)
    current_user = st.session_state.get("authenticated_user") if is_auth else None

    # Safely query database
    try:
        intel_graph = IntelligenceGraph()
        if is_auth and current_user:
            intel_graph.build_from_database(db, owner_id=current_user, public_only=False)
        else:
            intel_graph.build_from_database(db, public_only=True)
        node_count = intel_graph.graph.number_of_nodes()
        edge_count = intel_graph.graph.number_of_edges()
    except Exception as db_err:
        logger.error(f"Failed to query database for relationship graph: {db_err}")
        st.error("Database query error: Unable to load relationship graph topology. Verify database connectivity.")
        return

    # State 1: Zero public indicators in corpus
    if node_count == 0:
        with st.container(border=True, key="graph-empty-card"):
            st.markdown(
                """
                <div style="text-align: center; padding: 44px 20px;">
                    <div style="display: inline-block; width: 44px; height: 44px; border-radius: 50%; background: rgba(0, 229, 163, 0.1); border: 1px solid rgba(0, 229, 163, 0.3); line-height: 44px; font-size: 20px; color: #00E5A3; margin-bottom: 12px;">
                        ☍
                    </div>
                    <h3 style="margin-bottom: 8px; color: #F0F3FA;">No Verified Public Infrastructure Relationships</h3>
                    <p style="color: #9BA3B8; max-width: 540px; margin: 0 auto 16px auto; font-size: 0.90rem; line-height: 1.55;">
                        No public infrastructure indicators or relational connections are currently indexed in the active corpus.
                        IntelGraph constructs relational telemetry (such as payload URLs linked to C2 hosts) automatically as upstream threat feeds synchronize.
                    </p>
                    <div style="padding: 12px 16px; background: #13161F; border-radius: 6px; border: 1px solid #252B3D; max-width: 620px; margin: 0 auto 20px auto; font-size: 0.82rem; color: #9BA3B8; text-align: left;">
                        <strong>Methodology Note:</strong> Evidence confidence measures corroboration and provenance clarity, not probability of maliciousness. Synthetic fixtures and documentation nodes are strictly quarantined from public graphs.
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            col_l, col_btn, col_r = st.columns([1.5, 1, 1.5])
            with col_btn:
                if st.button(
                    "Search Threat Indicators", type="primary", use_container_width=True, key="graph_goto_search"
                ):
                    st.session_state["nav_page"] = "Threat Lookup"
                    st.rerun()
        return

    # State 2: Indicators exist, but no explicit relationship edges exist
    if edge_count == 0:
        st.markdown(
            f"""
            <div class="ig-callout" style="margin-bottom: 14px; border-left: 3px solid #38BDF8; background: #161922; padding: 12px 16px; border-radius: 6px;">
                <div style="font-weight: 600; color: #38BDF8; font-size: 0.88rem; margin-bottom: 2px;">
                    Indexed Public Indicators Present (No Explicit Relational Edges Recorded)
                </div>
                <div style="font-size: 0.82rem; color: #D1D5DB; line-height: 1.45;">
                    The intelligence repository currently contains <strong>{node_count}</strong> public observables, but no inter-indicator relationships
                    (such as domain-to-IP resolution or payload delivery links) have been recorded yet.
                    Nodes are displayed as individual entities awaiting upstream correlation telemetry.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # Graph Control Toolbar
    with st.container(border=True, key="graph-controls-card"):
        c1, c2, c3 = st.columns([1.3, 1.3, 1.4])

        with c1:
            all_types = ["domain", "ipv4", "ipv6", "url", "md5", "sha1", "sha256"]
            type_filter = st.multiselect(
                "Filter Observable Classes",
                options=all_types,
                default=all_types,
                help="Show or hide specific indicator observable classes",
                key="graph_type_multiselect",
            )

        with c2:
            rel_types = sorted(
                list(
                    {
                        d.get("relationship_type")
                        for u, v, k, d in intel_graph.graph.edges(keys=True, data=True)
                        if d.get("relationship_type")
                    }
                )
            )
            selected_rels = st.multiselect(
                "Filter Relationship Types",
                options=rel_types,
                default=rel_types,
                help="Show or hide specific evidence relationship classes",
                key="graph_rel_multiselect",
            )

        with c3:
            assoc_classes = ["DIRECT_EVIDENCE", "CORROBORATED", "ANALYTICAL_HYPOTHESIS", "LEGACY_UNVERIFIED"]
            selected_classes = st.multiselect(
                "Filter Association Classes",
                options=assoc_classes,
                default=assoc_classes,
                help="Direct Evidence (source-backed), Corroborated, Analytical Hypothesis, or Legacy Unverified",
                key="graph_assoc_multiselect",
            )

    # Apply subgraph filtering
    filtered_graph = intel_graph.filter_subgraph(
        node_types=type_filter if type_filter else None,
        relationship_types=selected_rels if selected_rels else None,
        association_classes=selected_classes if selected_classes else None,
    )

    # Render PyVis Interactive Network with dark graphite canvas
    viz = PyVisVisualizer(height="680px", bgcolor="#0D0F14", font_color="#F0F3FA")
    html_content = viz.render_to_html(filtered_graph)

    with st.container(border=True, key="graph-canvas-card"):
        f_nodes = filtered_graph.graph.number_of_nodes()
        f_edges = filtered_graph.graph.number_of_edges()
        st.caption(
            f"Displaying {f_nodes} nodes and {f_edges} evidence edges. Pan, zoom, and hover nodes to inspect provenance."
        )

        # Relationship Semantics Legend & Node Semantics
        st.markdown(
            """
            <div style="background-color: #13161F; border: 1px solid #252B3D; border-radius: 6px; padding: 10px 14px; margin-bottom: 10px;">
                <div style="display: flex; flex-wrap: wrap; gap: 14px; align-items: center; font-size: 0.76rem; margin-bottom: 6px;">
                    <span style="font-weight: 600; color: #F0F3FA;">Edge Semantics:</span>
                    <span style="display: inline-flex; align-items: center; gap: 6px; color: #F0F3FA;">
                        <span style="display: inline-block; width: 16px; height: 3px; background-color: #00E5A3; border-radius: 2px;"></span>
                        Direct Evidence (Source-Backed)
                    </span>
                    <span style="display: inline-flex; align-items: center; gap: 6px; color: #F0F3FA;">
                        <span style="display: inline-block; width: 16px; height: 3px; background-color: #38BDF8; border-radius: 2px;"></span>
                        Corroborated Relationship
                    </span>
                    <span style="display: inline-flex; align-items: center; gap: 6px; color: #F0F3FA;">
                        <span style="display: inline-block; width: 16px; height: 3px; border-top: 2px dashed #E5A83B;"></span>
                        Analytical Hypothesis
                    </span>
                    <span style="display: inline-flex; align-items: center; gap: 6px; color: #F0F3FA;">
                        <span style="display: inline-block; width: 16px; height: 3px; border-top: 2px dotted #656D84;"></span>
                        Legacy Unverified
                    </span>
                </div>
                <div style="display: flex; flex-wrap: wrap; gap: 12px; align-items: center; font-size: 0.74rem; color: #9BA3B8;">
                    <span style="font-weight: 600; color: #F0F3FA;">Node Semantics:</span>
                    <span>● <span style="color: #38BDF8;">Domain</span> (Circle)</span>
                    <span>◆ <span style="color: #00E5A3;">IPv4</span> (Diamond)</span>
                    <span>▲ <span style="color: #818CF8;">IPv6</span> (Triangle)</span>
                    <span>▼ <span style="color: #C084FC;">URL</span> (Inverted Triangle)</span>
                    <span>■ <span style="color: #E5A83B;">Hashes</span> (Square)</span>
                    <span style="margin-left: auto; color: #656D84;">Use mouse scroll to zoom; drag canvas to pan.</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        components.html(html_content, height=680, scrolling=False)

    # Deep-dive inspection & Path Finder Row
    col_inspect, col_path = st.columns([1, 1])

    with col_inspect:
        with st.container(border=True, key="graph-node-inspector-card"):
            st.subheader("Node Evidence & Neighbor Inspector")

            nodes = sorted([d["value"] for n, d in intel_graph.graph.nodes(data=True)], key=lambda x: str(x))

            # Default node selection index (support focus from Threat Lookup)
            default_index = 0
            focus_val = st.session_state.pop("graph_focus_node", None)
            if focus_val and focus_val in nodes:
                default_index = nodes.index(focus_val)

            if nodes:
                selected_node_val = st.selectbox(
                    "Select Node to Inspect", nodes, index=default_index, key="graph_node_select"
                )

                # Find node ID
                target_node_id = None
                for n, d in intel_graph.graph.nodes(data=True):
                    if d.get("value") == selected_node_val:
                        target_node_id = n
                        break

                if target_node_id:
                    neighbors = intel_graph.get_neighbors(target_node_id)
                    node_data = intel_graph.get_node_details(target_node_id)

                    st.markdown(
                        f"""
                        <div style="background-color: #13161F; border: 1px solid #252B3D; padding: 14px 16px; border-radius: 6px; font-size: 0.85rem; margin-bottom: 14px;">
                            <div style="margin-bottom: 4px;">
                                <span style="color: #9BA3B8; font-size: 0.78rem;">Indicator:</span>
                                <code class="ig-mono" style="font-weight: 600; color: #00E5A3;">{html.escape(str(node_data.get("value")))}</code>
                                <span style="color: #9BA3B8; font-size: 0.78rem; margin-left: 6px;">({html.escape(str(node_data.get("type")).upper())})</span>
                            </div>
                            <div style="font-size: 0.80rem; color: #9BA3B8;">
                                Confidence Score: <b style="color: #F0F3FA;">{node_data.get("confidence_score", 0):.0f}/100</b> &nbsp;|&nbsp;
                                Observations: <b style="color: #F0F3FA;">{node_data.get("observation_count", 1)}</b>
                            </div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )

                    if neighbors:
                        st.markdown(
                            f"<p style='font-size: 0.84rem; font-weight: 600; color: #F0F3FA; margin-bottom: 8px;'>Connected Relationships & Evidence ({len(neighbors)})</p>",
                            unsafe_allow_html=True,
                        )
                        for nb in neighbors:
                            dir_label = "Outgoing" if nb["direction"] == "outgoing" else "Incoming"
                            dir_badge_cls = "ig-badge-domain" if nb["direction"] == "outgoing" else "ig-badge-ipv4"
                            assoc_cls = nb.get("association_class", "LEGACY_UNVERIFIED")

                            if assoc_cls == "DIRECT_EVIDENCE":
                                assoc_badge = '<span class="ig-badge ig-badge-active">Direct Evidence</span>'
                                border_color = "#00E5A3"
                            elif assoc_cls == "CORROBORATED":
                                assoc_badge = '<span class="ig-badge ig-badge-domain">Corroborated</span>'
                                border_color = "#38BDF8"
                            elif assoc_cls == "ANALYTICAL_HYPOTHESIS":
                                assoc_badge = '<span class="ig-badge ig-badge-aging">Analytical Hypothesis</span>'
                                border_color = "#E5A83B"
                            else:
                                assoc_badge = '<span class="ig-badge ig-badge-stale">Legacy Unverified</span>'
                                border_color = "#656D84"

                            st.markdown(
                                f"""
                                <div style="border-left: 3px solid {border_color}; padding: 10px 14px; margin-bottom: 8px; background-color: #13161F; border-top: 1px solid #252B3D; border-right: 1px solid #252B3D; border-bottom: 1px solid #252B3D; border-radius: 0 6px 6px 0; font-size: 0.84rem;">
                                    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px; flex-wrap: wrap; gap: 4px;">
                                        <div>
                                            <span class="ig-badge {dir_badge_cls}">{dir_label}</span>
                                            {assoc_badge}
                                        </div>
                                        <code class="ig-mono" style="color: #00E5A3; font-weight: 600;">{html.escape(str(nb["relationship_type"]))}</code>
                                    </div>
                                    <div style="margin-bottom: 4px;">
                                        <span style="color: #9BA3B8; font-size: 0.78rem;">Target:</span>
                                        <code class="ig-mono" style="color: #F0F3FA;">{html.escape(str(nb["neighbor_value"]))}</code>
                                    </div>
                                    <div style="color: #9BA3B8; font-size: 0.78rem;">
                                        Evidence: {html.escape(str(nb.get("evidence", "Documented connection")))}
                                    </div>
                                </div>
                                """,
                                unsafe_allow_html=True,
                            )
                    else:
                        st.caption("No connected relationships currently recorded for this node.")
            else:
                st.caption("No nodes available.")

    with col_path:
        with st.container(border=True, key="graph-path-analysis-card"):
            st.subheader("Structural Path Analysis")
            st.caption(
                "Discover relationship paths connecting two distinct observables across the recorded graph topology."
            )

            st.markdown(
                """
                <div style="font-size: 0.78rem; color: #9BA3B8; background-color: #13161F; border-left: 3px solid #38BDF8; padding: 10px 14px; margin-bottom: 14px; border-radius: 0 6px 6px 0; border-top: 1px solid #252B3D; border-right: 1px solid #252B3D; border-bottom: 1px solid #252B3D; line-height: 1.45;">
                    <b>Analyst Guidance:</b> A structural path represents a sequence of recorded associations in the intelligence graph. It does not automatically prove an active adversary attack chain or operational attribution unless substantiated by chronological telemetry.
                </div>
                """,
                unsafe_allow_html=True,
            )

            if edge_count == 0:
                st.info("Path analysis requires at least one relationship edge in the graph topology.")
            elif nodes and len(nodes) >= 2:
                c_start, c_end = st.columns(2)
                with c_start:
                    start_val = st.selectbox("Origin Observable", nodes, index=0, key="graph_path_start")
                with c_end:
                    end_val = st.selectbox(
                        "Destination Observable", nodes, index=min(1, len(nodes) - 1), key="graph_path_end"
                    )

                if st.button("Trace Relational Path", type="primary", key="graph_trace_btn", use_container_width=True):
                    s_id = None
                    e_id = None
                    for n, d in intel_graph.graph.nodes(data=True):
                        if d.get("value") == start_val:
                            s_id = n
                        if d.get("value") == end_val:
                            e_id = n

                    if not s_id or not e_id:
                        st.warning("Selected indicator observables could not be resolved in the graph topology.")
                    elif s_id == e_id:
                        st.info(f"Origin and destination are the same observable ({start_val}). Path length is 0 hops.")
                    else:
                        try:
                            path = intel_graph.find_relationship_path(s_id, e_id)
                            if path and len(path) > 1:
                                path_details = intel_graph.get_path_details(path)
                                st.success(f"Discovered relational path across {len(path) - 1} association hops:")
                                for step in path_details:
                                    step_idx = step["step"]
                                    node_info = step["node"]
                                    edge_info = step["edge_to_next"]

                                    st.markdown(
                                        f"<div style='margin-left: {step_idx * 16}px; margin-bottom: 6px; font-size: 0.86rem;'>"
                                        f"<span style='color: #9BA3B8; font-weight: 600;'>Hop {step_idx}:</span> "
                                        f"<code class='ig-mono' style='color:#00E5A3; font-weight: 600;'>{html.escape(str(node_info.get('value', '')))}</code> "
                                        f"<span style='color: #656D84; font-size: 0.78rem;'>({html.escape(str(node_info.get('type', '')).upper())})</span>"
                                        f"</div>",
                                        unsafe_allow_html=True,
                                    )
                                    if edge_info:
                                        rel_arrow = "&darr;" if edge_info["direction"] == "forward" else "&uarr;"
                                        assoc_display = edge_info["association_class"].replace("_", " ")
                                        st.markdown(
                                            f"<div style='margin-left: {step_idx * 16 + 20}px; margin-bottom: 6px; font-size: 0.78rem;'>"
                                            f"<span style='color: #656D84;'>{rel_arrow}</span> "
                                            f"<code class='ig-mono' style='color: #38BDF8; background: rgba(56,189,248,0.1); padding: 2px 6px; border-radius: 3px;'>{html.escape(str(edge_info['relationship_type']))}</code> "
                                            f"<span style='color: #9BA3B8;'>[{html.escape(assoc_display)}]</span> "
                                            f"<span style='color: #656D84;'>({edge_info['confidence']:.0f}% confidence)</span>"
                                            f"</div>",
                                            unsafe_allow_html=True,
                                        )
                            else:
                                st.info(
                                    "No continuous relational path found between these two observables in the current intelligence repository."
                                )
                        except Exception as e:
                            logger.error(f"Error during path analysis: {e}")
                            st.info(
                                "No continuous relational path found between these two observables in the current intelligence repository."
                            )
            else:
                st.caption("Minimum two distinct indicators required for path analysis.")
