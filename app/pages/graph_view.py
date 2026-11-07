"""
Intelligence Correlation Graph Page for IntelGraph.
Provides interactive PyVis network exploration, node detail inspection,
neighbor tracing, and shortest path analysis within a research workbench aesthetic.
"""

import streamlit as st
import streamlit.components.v1 as components

from intelgraph.database.repository import db_manager
from intelgraph.correlation.graph import IntelligenceGraph
from intelgraph.correlation.visualizer import PyVisVisualizer
from intelgraph.correlation.seeder import seed_synthetic_relationships
from app.components.ui_cards import render_empty_state, get_type_badge


def render_graph_page():
    st.markdown("""
    <div style="margin-bottom: 20px;">
        <h2 style="margin: 0; color: #282C3D; font-weight: 700; font-size: 1.5rem;">Interactive Intelligence Graph</h2>
        <p style="color: #666B7C; margin: 4px 0 0 0; font-size: 0.92rem;">
            Evidence-backed relationship graph mapping C2 endpoints, resolved IP infrastructure, dropped binaries, and shared hosting.
        </p>
    </div>
    """, unsafe_allow_html=True)

    # Hydrate NetworkX graph from database
    intel_graph = IntelligenceGraph()
    intel_graph.build_from_database(db_manager)

    node_count = intel_graph.graph.number_of_nodes()
    edge_count = intel_graph.graph.number_of_edges()

    if node_count == 0:
        render_empty_state(
            title="Intelligence graph is empty",
            description="No indicators currently exist in the database. Load the synthetic dataset from the Import page to visualize relationships."
        )
        return

    # Graph Control Bar
    st.markdown('<div class="ig-card" style="padding: 16px 20px; margin-bottom: 16px;">', unsafe_allow_html=True)
    c1, c2, c3 = st.columns([1.5, 1.5, 1])

    with c1:
        type_filter = st.multiselect(
            "Filter Node Types",
            options=["domain", "ipv4", "ipv6", "md5", "sha1", "sha256"],
            default=["domain", "ipv4", "ipv6", "md5", "sha1", "sha256"],
            help="Show or hide specific indicator observable classes"
        )

    with c2:
        rel_types = sorted(list({
            d.get("relationship_type")
            for u, v, k, d in intel_graph.graph.edges(keys=True, data=True)
            if d.get("relationship_type")
        }))
        selected_rels = st.multiselect(
            "Filter Relationship Types",
            options=rel_types,
            default=rel_types,
            help="Show or hide specific evidence relationship classes"
        )

    with c3:
        st.markdown("<div style='height: 28px;'></div>", unsafe_allow_html=True)
        if st.button("Auto-Seed Relationships", help="Populate explicit evidence relationships for the synthetic dataset"):
            seed_count = seed_synthetic_relationships(db_manager)
            st.toast(f"Seeded {seed_count} relationships.")
            st.rerun()

    st.markdown('</div>', unsafe_allow_html=True)

    # Apply subgraph filtering
    filtered_graph = intel_graph.filter_subgraph(
        node_types=type_filter if type_filter else None,
        relationship_types=selected_rels if selected_rels else None,
    )

    # Render PyVis Interactive Network with light canvas
    viz = PyVisVisualizer(height="560px", bgcolor="#FFFFFF")
    html_content = viz.render_to_html(filtered_graph)

    st.markdown('<div class="ig-card" style="padding: 14px; overflow: hidden; margin-bottom: 16px;">', unsafe_allow_html=True)
    st.caption(f"Displaying {filtered_graph.graph.number_of_nodes()} nodes and {filtered_graph.graph.number_of_edges()} evidence edges. Pan, zoom, and select nodes to inspect details.")

    # Relationship Semantics Legend
    st.markdown("""
    <div style="display: flex; flex-wrap: wrap; gap: 16px; align-items: center; background-color: #F8F9FC; border: 1px solid #E9EAF2; border-radius: 4px; padding: 8px 12px; margin-bottom: 10px; font-size: 0.78rem;">
        <span style="font-weight: 600; color: #282C3D;">Relationship Semantics:</span>
        <span style="display: inline-flex; align-items: center; gap: 6px; color: #282C3D;">
            <span style="display: inline-block; width: 18px; height: 3px; background-color: #48775E; border-radius: 2px;"></span>
            Direct Observed / Source-Backed
        </span>
        <span style="display: inline-flex; align-items: center; gap: 6px; color: #282C3D;">
            <span style="display: inline-block; width: 18px; height: 3px; border-top: 2px dashed #898EA0;"></span>
            Analytical Association / Analyst-Assessed
        </span>
        <span style="margin-left: auto; color: #666B7C;">
            Hover nodes or edges for provenance & evidence tooltips.
        </span>
    </div>
    """, unsafe_allow_html=True)

    components.html(html_content, height=580, scrolling=False)
    st.markdown('</div>', unsafe_allow_html=True)

    # Deep-dive inspection & Path Finder Row
    col_inspect, col_path = st.columns([1, 1])

    with col_inspect:
        st.markdown('<div class="ig-card" style="height: 100%;">', unsafe_allow_html=True)
        st.subheader("Node Evidence & Neighbor Inspector")

        nodes = sorted(
            [d["value"] for n, d in intel_graph.graph.nodes(data=True)],
            key=lambda x: str(x)
        )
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

            st.markdown(f"""
            <div style="background-color: #F2F3F8; border: 1px solid #DCDDE7; padding: 12px 14px; border-radius: 4px; font-size: 0.85rem; margin-bottom: 14px;">
                <div style="margin-bottom: 4px;">
                    <span style="color: #666B7C; font-size: 0.78rem;">Indicator:</span>
                    <code class="ig-mono" style="font-weight: 600; color: #282C3D;">{node_data.get('value')}</code>
                    <span style="color: #666B7C; font-size: 0.78rem; margin-left: 6px;">({node_data.get('type').upper()})</span>
                </div>
                <div style="font-size: 0.80rem; color: #666B7C;">
                    Confidence: <b style="color: #282C3D;">{node_data.get('confidence_score', 0):.0f}/100</b> &nbsp;|&nbsp; 
                    Observations: <b style="color: #282C3D;">{node_data.get('observation_count', 1)}</b>
                </div>
            </div>
            """, unsafe_allow_html=True)

            if neighbors:
                st.markdown("<p style='font-size: 0.84rem; font-weight: 600; color: #282C3D; margin-bottom: 8px;'>Connected Relationships & Evidence</p>", unsafe_allow_html=True)
                for nb in neighbors:
                    dir_label = "Outgoing" if nb["direction"] == "outgoing" else "Incoming"
                    dir_badge_cls = "ig-badge-domain" if nb["direction"] == "outgoing" else "ig-badge-ipv4"
                    is_direct = nb.get("association_class") == "direct-evidence"
                    assoc_badge = '<span class="ig-badge ig-badge-active">Direct Evidence</span>' if is_direct else '<span class="ig-badge ig-badge-stale">Analytical</span>'
                    border_color = "#48775E" if is_direct else "#898EA0"
                    st.markdown(f"""
                    <div style="border-left: 3px solid {border_color}; padding: 8px 12px; margin-bottom: 8px; background-color: #F8F9FC; border-top: 1px solid #E9EAF2; border-right: 1px solid #E9EAF2; border-bottom: 1px solid #E9EAF2; border-radius: 0 4px 4px 0; font-size: 0.84rem;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
                            <div>
                                <span class="ig-badge {dir_badge_cls}">{dir_label}</span>
                                {assoc_badge}
                            </div>
                            <code class="ig-mono" style="color: #665F98; font-weight: 600;">{nb['relationship_type']}</code>
                        </div>
                        <div style="margin-bottom: 4px;">
                            <span style="color: #666B7C; font-size: 0.78rem;">Connected Target:</span>
                            <code class="ig-mono" style="color: #282C3D;">{nb['neighbor_value']}</code>
                        </div>
                        <div style="color: #666B7C; font-size: 0.78rem;">
                            Evidence: {nb.get('evidence', 'Documented connection')}
                        </div>
                    </div>
                    """, unsafe_allow_html=True)
            else:
                st.caption("No connected relationships currently recorded for this node.")

        st.markdown('</div>', unsafe_allow_html=True)

    with col_path:
        st.markdown('<div class="ig-card" style="height: 100%;">', unsafe_allow_html=True)
        st.subheader("Shortest Path Analysis")
        st.caption("Identify chain of association linking two distinct indicators across graph infrastructure.")

        p1, p2 = st.columns(2)
        with p1:
            src_choice = st.selectbox("Origin Indicator", nodes, key="path_src")
        with p2:
            tgt_choice = st.selectbox("Destination Indicator", nodes, key="path_tgt")

        if st.button("Trace Relationship Path", type="primary"):
            src_id = next((n for n, d in intel_graph.graph.nodes(data=True) if d.get("value") == src_choice), None)
            tgt_id = next((n for n, d in intel_graph.graph.nodes(data=True) if d.get("value") == tgt_choice), None)

            if src_id and tgt_id:
                path = intel_graph.find_relationship_path(src_id, tgt_id)
                if path:
                    st.success(f"Relationship path discovered across {len(path)-1} hop(s):")
                    for idx, node_id in enumerate(path):
                        nd = intel_graph.get_node_details(node_id)
                        st.markdown(f"""
                        <div style="background-color: #F2F3F8; border: 1px solid #DCDDE7; border-radius: 4px; padding: 8px 12px; margin-bottom: 6px;">
                            <span style="font-weight: 600; font-size: 0.78rem; color: #665F98; text-transform: uppercase;">Hop {idx + 1}</span>:
                            <code class="ig-mono" style="color: #282C3D; font-weight: 600; margin-left: 6px;">{nd.get('value')}</code>
                            <span style="color: #666B7C; font-size: 0.78rem; margin-left: 6px;">({nd.get('type').upper()})</span>
                        </div>
                        """, unsafe_allow_html=True)
                else:
                    st.info("No evidence-backed path connects these two indicators in the current intelligence graph.")

        st.markdown('</div>', unsafe_allow_html=True)
