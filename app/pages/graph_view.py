"""
Intelligence Correlation Graph Page for IntelGraph.
Provides interactive PyVis network exploration, node detail inspection,
neighbor tracing, and shortest path analysis.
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
        <h2 style="margin: 0; color: #f8fafc; font-weight: 700;">Interactive Intelligence Graph</h2>
        <p style="color: #94a3b8; margin: 4px 0 0 0; font-size: 0.95rem;">
            Evidence-backed relationship graph mapping C2 endpoints, resolved IPs, dropped binaries, and shared infrastructure.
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
            description="No indicators currently exist in the database. Load the synthetic dataset from the sidebar to visualize relationships."
        )
        return

    # Floating Graph Control Bar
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
        rel_types = list({
            d.get("relationship_type")
            for u, v, k, d in intel_graph.graph.edges(keys=True, data=True)
            if d.get("relationship_type")
        })
        selected_rels = st.multiselect(
            "Filter Relationship Types",
            options=rel_types,
            default=rel_types,
            help="Show or hide specific evidence relationship classes"
        )

    with c3:
        if st.button("🔄 Auto-Seed Relationships", help="Populate explicit evidence relationships for synthetic dataset"):
            seed_count = seed_synthetic_relationships(db_manager)
            st.toast(f"Seeded {seed_count} relationships!", icon="✅")
            st.rerun()

    st.markdown('</div>', unsafe_allow_html=True)

    # Apply subgraph filtering
    filtered_graph = intel_graph.filter_subgraph(
        node_types=type_filter if type_filter else None,
        relationship_types=selected_rels if selected_rels else None,
    )

    # Render PyVis Interactive Network
    viz = PyVisVisualizer(height="560px", bgcolor="#0b0f19")
    html_content = viz.render_to_html(filtered_graph)

    st.markdown('<div class="ig-card" style="padding: 12px; overflow: hidden;">', unsafe_allow_html=True)
    st.caption(f"Displaying {filtered_graph.graph.number_of_nodes()} nodes and {filtered_graph.graph.number_of_edges()} evidence edges. Pan, zoom, and drag nodes to explore.")
    components.html(html_content, height=580, scrolling=False)
    st.markdown('</div>', unsafe_allow_html=True)

    # Deep-dive inspection & Path Finder Row
    col_inspect, col_path = st.columns([1, 1])

    with col_inspect:
        st.markdown('<div class="ig-card">', unsafe_allow_html=True)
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
            <div style="background: rgba(15, 23, 42, 0.6); padding: 10px 14px; border-radius: 8px; font-size: 0.85rem; margin-bottom: 12px;">
                <b>Indicator:</b> <code>{node_data.get('value')}</code> ({node_data.get('type').upper()})<br>
                <b>Confidence:</b> {node_data.get('confidence_score', 0):.0f}/100 &nbsp;|&nbsp; 
                <b>Observations:</b> {node_data.get('observation_count', 1)}
            </div>
            """, unsafe_allow_html=True)

            if neighbors:
                st.markdown("<b>Direct Evidence Connections:</b>", unsafe_allow_html=True)
                for nb in neighbors:
                    badge_dir = "➡️ Outgoing" if nb["direction"] == "outgoing" else "⬅️ Incoming"
                    st.markdown(f"""
                    <div style="border-left: 3px solid #38bdf8; padding: 6px 10px; margin-bottom: 6px; background: rgba(30, 41, 59, 0.4); font-size: 0.82rem;">
                        <b>{badge_dir}</b>: <code style="color: #38bdf8;">{nb['relationship_type']}</code> ➔ <code>{nb['neighbor_value']}</code><br>
                        <span style="color: #94a3b8;">Evidence: {nb.get('evidence', 'Documented connection')}</span>
                    </div>
                    """, unsafe_allow_html=True)
            else:
                st.caption("No connected relationships currently recorded for this node.")

        st.markdown('</div>', unsafe_allow_html=True)

    with col_path:
        st.markdown('<div class="ig-card">', unsafe_allow_html=True)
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
                    st.success(f"Path discovered! Connection established across {len(path)-1} hops:")
                    for idx, node_id in enumerate(path):
                        nd = intel_graph.get_node_details(node_id)
                        st.markdown(f"**Step {idx+1}:** `{nd.get('value')}` ({nd.get('type').upper()})")
                else:
                    st.warning("No evidence-backed path connects these two indicators in current intelligence graph.")

        st.markdown('</div>', unsafe_allow_html=True)
