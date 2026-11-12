"""
Relationship Graph Page - IntelGraph Threat Intelligence & Infrastructure Explorer (M9.3 Public Product Edition).
Provides interactive PyVis network exploration, node detail inspection,
neighbor tracing, and structural path analysis within a dark graphite research workbench aesthetic.
"""

import html

import streamlit as st
import streamlit.components.v1 as components

from intelgraph.correlation.graph import IntelligenceGraph
from intelgraph.correlation.visualizer import PyVisVisualizer
from intelgraph.database.repository import get_active_db_manager
from intelgraph.logging_config import logger


def render_graph_page():
    st.markdown(
        """
    <div>
        <h2>Relationship Explorer</h2>
        <div class="ig-page-subtitle">
            Evidence-backed relationship graph mapping C2 infrastructure, resolved domains, and payload associations.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    db = get_active_db_manager()
    is_auth = st.session_state.get("is_authenticated", False)
    current_user = st.session_state.get("authenticated_user") if is_auth else None

    # Hydrate NetworkX graph from database with strict public/private isolation
    intel_graph = IntelligenceGraph()
    if is_auth and current_user:
        intel_graph.build_from_database(db, owner_id=current_user, public_only=False)
    else:
        intel_graph.build_from_database(db, public_only=True)

    node_count = intel_graph.graph.number_of_nodes()

    if node_count == 0:
        with st.container(border=True, key="graph-empty-card"):
            st.markdown(
                """
                <div style="text-align: center; padding: 40px 20px;">
                    <h3 style="margin-bottom: 8px; color: #F0F3FA;">No Verified Public Infrastructure Relationships</h3>
                    <p style="color: #9BA3B8; max-width: 540px; margin: 0 auto 16px auto; font-size: 0.90rem; line-height: 1.5;">
                        No public infrastructure indicators or relational connections are currently indexed in the active corpus.
                        IntelGraph constructs relational telemetry (such as payload URLs linked to C2 hosts) automatically as upstream threat feeds synchronize.
                    </p>
                    <div style="padding: 10px 14px; background: #13161F; border-radius: 4px; border: 1px solid #252B3D; max-width: 620px; margin: 0 auto 20px auto; font-size: 0.82rem; color: #9BA3B8; text-align: left;">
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

    # Graph Control Toolbar
    with st.container(border=True, key="graph-controls-card"):
        c1, c2, c3 = st.columns([1.3, 1.3, 1.4])

        with c1:
            type_filter = st.multiselect(
                "Filter Observable Classes",
                options=["domain", "ipv4", "ipv6", "md5", "sha1", "sha256"],
                default=["domain", "ipv4", "ipv6", "md5", "sha1", "sha256"],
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
        st.caption(
            f"Displaying {filtered_graph.graph.number_of_nodes()} nodes and {filtered_graph.graph.number_of_edges()} evidence edges. Pan, zoom, and hover nodes to inspect provenance."
        )

        # Relationship Semantics Legend
        st.markdown(
            """
            <div style="display: flex; flex-wrap: wrap; gap: 14px; align-items: center; background-color: #13161F; border: 1px solid #252B3D; border-radius: 4px; padding: 8px 14px; margin-bottom: 10px; font-size: 0.76rem;">
                <span style="font-weight: 600; color: #F0F3FA;">Relationship Semantics:</span>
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
                <span style="margin-left: auto; color: #9BA3B8;">
                    Hover nodes or edges for provenance & evidence tooltips.
                </span>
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

            # Default node selection index (support focus from Indicator Lookup)
            default_index = 0
            focus_id = st.session_state.pop("graph_focus_id", None)
            if focus_id:
                for idx, (n, d) in enumerate(intel_graph.graph.nodes(data=True)):
                    if n == focus_id:
                        val = d.get("value")
                        if val in nodes:
                            default_index = nodes.index(val)
                        break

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
                        <div style="background-color: #13161F; border: 1px solid #252B3D; padding: 12px 14px; border-radius: 4px; font-size: 0.85rem; margin-bottom: 14px;">
                            <div style="margin-bottom: 4px;">
                                <span style="color: #9BA3B8; font-size: 0.78rem;">Indicator:</span>
                                <code class="ig-mono" style="font-weight: 600; color: #00E5A3;">{node_data.get("value")}</code>
                                <span style="color: #9BA3B8; font-size: 0.78rem; margin-left: 6px;">({node_data.get("type").upper()})</span>
                            </div>
                            <div style="font-size: 0.80rem; color: #9BA3B8;">
                                Confidence: <b style="color: #F0F3FA;">{node_data.get("confidence_score", 0):.0f}/100</b> &nbsp;|&nbsp;
                                Observations: <b style="color: #F0F3FA;">{node_data.get("observation_count", 1)}</b>
                            </div>
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )

                    if neighbors:
                        st.markdown(
                            "<p style='font-size: 0.84rem; font-weight: 600; color: #F0F3FA; margin-bottom: 8px;'>Connected Relationships & Evidence</p>",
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
                                <div style="border-left: 3px solid {border_color}; padding: 8px 12px; margin-bottom: 8px; background-color: #13161F; border-top: 1px solid #252B3D; border-right: 1px solid #252B3D; border-bottom: 1px solid #252B3D; border-radius: 0 4px 4px 0; font-size: 0.84rem;">
                                    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
                                        <div>
                                            <span class="ig-badge {dir_badge_cls}">{dir_label}</span>
                                            {assoc_badge}
                                        </div>
                                        <code class="ig-mono" style="color: #00E5A3; font-weight: 600;">{nb["relationship_type"]}</code>
                                    </div>
                                    <div style="margin-bottom: 4px;">
                                        <span style="color: #9BA3B8; font-size: 0.78rem;">Target:</span>
                                        <code class="ig-mono" style="color: #F0F3FA;">{nb["neighbor_value"]}</code>
                                    </div>
                                    <div style="color: #9BA3B8; font-size: 0.78rem;">
                                        Evidence: {nb.get("evidence", "Documented connection")}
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
                "Discover relationship paths connecting two distinct indicators across the recorded graph infrastructure."
            )

            st.markdown(
                """
                <div style="font-size: 0.76rem; color: #9BA3B8; background-color: #13161F; border-left: 3px solid #38BDF8; padding: 8px 12px; margin-bottom: 14px; border-radius: 0 4px 4px 0; border-top: 1px solid #252B3D; border-right: 1px solid #252B3D; border-bottom: 1px solid #252B3D;">
                    <b>Analyst Note:</b> A path indicates a structural sequence of recorded associations in the intelligence graph. It does not constitute a proven adversary attack chain or automated attribution unless confirmed by chronological telemetry across each hop.
                </div>
                """,
                unsafe_allow_html=True,
            )

            if nodes and len(nodes) >= 2:
                c_start, c_end = st.columns(2)
                with c_start:
                    start_val = st.selectbox("Origin Observable", nodes, index=0, key="graph_path_start")
                with c_end:
                    end_val = st.selectbox(
                        "Destination Observable", nodes, index=min(1, len(nodes) - 1), key="graph_path_end"
                    )

                if st.button("Trace Relational Path", type="primary", key="graph_trace_btn"):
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
                                            f"<code class='ig-mono' style='color: #38BDF8; background: rgba(56,189,248,0.1); padding: 2px 6px; border-radius: 3px;'>{html.escape(edge_info['relationship_type'])}</code> "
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
