"""
Intelligence Correlation Graph Page for IntelGraph.
Provides interactive PyVis network exploration, node detail inspection,
neighbor tracing, and structural path analysis within a dark graphite research workbench aesthetic.
"""

import streamlit as st
import streamlit.components.v1 as components

from intelgraph.correlation.graph import IntelligenceGraph
from intelgraph.correlation.visualizer import PyVisVisualizer
from intelgraph.database.repository import get_active_db_manager


def render_graph_page():
    st.markdown(
        """
    <div>
        <h2>Intelligence Correlation Graph</h2>
        <div class="ig-page-subtitle">
            Evidence-backed relationship graph mapping C2 infrastructure, resolved domains, and payload associations.
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    db = get_active_db_manager()
    include_sample = st.session_state.get("include_sample_data", False)
    synthetic_count = db.count_indicators(include_synthetic=True) - db.count_indicators(include_synthetic=False)

    # Hydrate NetworkX graph from database
    intel_graph = IntelligenceGraph()
    intel_graph.build_from_database(db, include_synthetic=include_sample)

    node_count = intel_graph.graph.number_of_nodes()

    if include_sample and node_count > 0:
        st.markdown(
            """
            <div class="ig-callout ig-callout-info" style="margin-bottom: 16px;">
                <strong>Sample Data Mode Active:</strong> Displaying synthetic relationship graph (RFC 5737 / RFC 2606). Uncheck &ldquo;Include sample test data&rdquo; in the sidebar to view operational intelligence exclusively.
            </div>
            """,
            unsafe_allow_html=True,
        )

    if node_count == 0:
        with st.container(border=True, key="graph-empty-card"):
            empty_title = (
                "No operational relationship graph"
                if not include_sample and synthetic_count > 0
                else "Intelligence graph is empty"
            )
            empty_desc = (
                "IntelGraph is currently filtered to operational indicators. Import an authorized threat feed or enable sample test data in the sidebar."
                if not include_sample and synthetic_count > 0
                else "No indicators currently exist in the database. Import threat intelligence feeds to explore relationship topology."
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

    # Graph Control Toolbar
    with st.container(border=True, key="graph-controls-card"):
        c1, c2, c3 = st.columns([1.3, 1.3, 1.4])

        with c1:
            type_filter = st.multiselect(
                "Filter Node Classes",
                options=["domain", "ipv4", "ipv6", "md5", "sha1", "sha256"],
                default=["domain", "ipv4", "ipv6", "md5", "sha1", "sha256"],
                help="Show or hide specific indicator observable classes",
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
            )

        with c3:
            assoc_classes = ["DIRECT_EVIDENCE", "CORROBORATED", "ANALYTICAL_HYPOTHESIS", "LEGACY_UNVERIFIED"]
            selected_classes = st.multiselect(
                "Filter Association Classes",
                options=assoc_classes,
                default=assoc_classes,
                help="Direct Evidence (source-backed), Corroborated, Analytical Hypothesis, or Legacy Unverified",
            )

    # Apply subgraph filtering
    filtered_graph = intel_graph.filter_subgraph(
        node_types=type_filter if type_filter else None,
        relationship_types=selected_rels if selected_rels else None,
        association_classes=selected_classes if selected_classes else None,
    )

    # Render PyVis Interactive Network with dark graphite canvas
    viz = PyVisVisualizer(height="560px", bgcolor="#0D0F14", font_color="#F0F3FA")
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
                    Direct Observed / Source-Backed
                </span>
                <span style="display: inline-flex; align-items: center; gap: 6px; color: #F0F3FA;">
                    <span style="display: inline-block; width: 16px; height: 3px; background-color: #38BDF8; border-radius: 2px;"></span>
                    Corroborated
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

        components.html(html_content, height=580, scrolling=False)

    # Deep-dive inspection & Path Finder Row
    col_inspect, col_path = st.columns([1, 1])

    with col_inspect:
        with st.container(border=True, key="graph-node-inspector-card"):
            st.subheader("Node Evidence & Neighbor Inspector")

            nodes = sorted([d["value"] for n, d in intel_graph.graph.nodes(data=True)], key=lambda x: str(x))

            if nodes:
                selected_node_val = st.selectbox("Select Node to Inspect", nodes)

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
                    <b>Analyst Note:</b> A path indicates a structural sequence of recorded associations in the database schema. It does not constitute a proven adversary attack chain or automated attribution unless confirmed by chronological telemetry across each hop.
                </div>
                """,
                unsafe_allow_html=True,
            )

            if nodes and len(nodes) >= 2:
                c_start, c_end = st.columns(2)
                with c_start:
                    start_val = st.selectbox("Origin Observable", nodes, index=0)
                with c_end:
                    end_val = st.selectbox("Destination Observable", nodes, index=min(1, len(nodes) - 1))

                if st.button("Trace Relational Path", type="primary"):
                    s_id = None
                    e_id = None
                    for n, d in intel_graph.graph.nodes(data=True):
                        if d.get("value") == start_val:
                            s_id = n
                        if d.get("value") == end_val:
                            e_id = n

                    if s_id and e_id:
                        path = intel_graph.find_path(s_id, e_id)
                        if path:
                            st.success(f"Discovered relational path across {len(path) - 1} association hops:")
                            for idx, step_id in enumerate(path):
                                step_node = intel_graph.get_node_details(step_id)
                                st.markdown(
                                    f"<div style='margin-left: {idx * 16}px; margin-bottom: 4px; font-size: 0.84rem;'>"
                                    f"<span style='color: #9BA3B8;'>Hop {idx}:</span> "
                                    f"<code class='ig-mono' style='color:#00E5A3;'>{step_node.get('value')}</code> "
                                    f"<span style='color: #656D84;'>({step_node.get('type').upper()})</span>"
                                    f"</div>",
                                    unsafe_allow_html=True,
                                )
                        else:
                            st.info(
                                "No continuous relational path found between these two observables in the current intelligence repository."
                            )
            else:
                st.caption("Minimum two distinct indicators required for path analysis.")
