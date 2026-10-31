"""
Threat Intelligence Correlation Graph Engine.
Built on NetworkX to model multi-type IOC nodes and evidence-backed relationship edges.
Distinguishes direct evidence from analytical hypotheses.
"""

from typing import List, Dict, Any, Optional, Set, Tuple
import networkx as nx

from intelgraph.indicators.types import IOCType
from intelgraph.indicators.models import IndicatorRecord
from intelgraph.database.repository import DatabaseManager
from intelgraph.logging_config import logger

# Visual styling presets for threat intelligence IOC nodes
NODE_STYLE_MAP = {
    IOCType.DOMAIN: {"color": "#38bdf8", "shape": "dot", "label_prefix": "🌐 "},       # Sky Blue
    IOCType.IPV4: {"color": "#f59e0b", "shape": "diamond", "label_prefix": "📍 "},      # Amber
    IOCType.IPV6: {"color": "#ec4899", "shape": "triangle", "label_prefix": "📡 "},     # Pink
    IOCType.MD5: {"color": "#a855f7", "shape": "square", "label_prefix": "📦 "},        # Purple
    IOCType.SHA1: {"color": "#8b5cf6", "shape": "square", "label_prefix": "📦 "},       # Violet
    IOCType.SHA256: {"color": "#6366f1", "shape": "square", "label_prefix": "📦 "},     # Indigo
}

DEFAULT_NODE_STYLE = {"color": "#94a3b8", "shape": "dot", "label_prefix": "🔹 "}


class IntelligenceGraph:
    """NetworkX-powered threat intelligence relationship graph."""

    def __init__(self):
        # We use MultiDiGraph to allow multiple distinct evidence-backed relationships
        self.graph = nx.MultiDiGraph()

    def add_indicator_node(self, indicator: IndicatorRecord) -> None:
        """Add an indicator as a node with full forensic attributes."""
        style = NODE_STYLE_MAP.get(indicator.type, DEFAULT_NODE_STYLE)
        sources = list({obs.source_name for obs in indicator.observations}) if indicator.observations else []

        self.graph.add_node(
            indicator.id,
            id=indicator.id,
            value=indicator.normalized_value,
            raw_value=indicator.raw_value,
            type=indicator.type.value,
            first_seen=indicator.first_seen.isoformat(),
            last_seen=indicator.last_seen.isoformat(),
            confidence_score=indicator.confidence_score,
            observation_count=indicator.observation_count,
            tags=indicator.tags,
            sources=sources,
            color=style["color"],
            shape=style["shape"],
            label=f"{style['label_prefix']}{indicator.normalized_value}",
            title=(
                f"<b>{indicator.type.value.upper()}</b>: {indicator.normalized_value}<br>"
                f"<b>Confidence</b>: {indicator.confidence_score:.0f}/100<br>"
                f"<b>Observations</b>: {indicator.observation_count}<br>"
                f"<b>Sources</b>: {', '.join(sources) or 'Unknown'}"
            ),
        )

    def add_evidence_edge(
        self,
        source_id: str,
        target_id: str,
        relationship_type: str,
        evidence_description: str,
        association_class: str = "direct-evidence",
        confidence: float = 50.0,
        source_ref: Optional[str] = None,
        created_at: Optional[str] = None,
    ) -> None:
        """
        Add an explicit, evidence-backed edge between two nodes.
        Strict Evidence Rule: relationship is rejected if nodes do not exist.
        """
        if not self.graph.has_node(source_id) or not self.graph.has_node(target_id):
            logger.warning(
                f"Skipping edge: Nodes {source_id} or {target_id} do not exist in graph"
            )
            return

        is_direct = association_class == "direct-evidence"
        color = "#22c55e" if is_direct else "#94a3b8"  # Green for verified, gray for hypothesis
        dashes = not is_direct

        self.graph.add_edge(
            source_id,
            target_id,
            key=relationship_type,
            relationship_type=relationship_type,
            association_class=association_class,
            evidence_description=evidence_description,
            confidence=confidence,
            source_ref=source_ref or "Explicit Observation",
            created_at=created_at,
            color=color,
            dashes=dashes,
            title=(
                f"<b>Relationship</b>: {relationship_type}<br>"
                f"<b>Class</b>: {association_class}<br>"
                f"<b>Confidence</b>: {confidence:.0f}%<br>"
                f"<b>Evidence</b>: {evidence_description}"
            ),
        )

    def build_from_database(self, db: DatabaseManager) -> None:
        """Hydrate complete graph from database indicators and explicit relationships."""
        self.graph.clear()
        indicators = db.list_indicators(limit=1000)
        for ind in indicators:
            self.add_indicator_node(ind)

        relationships = db.get_relationships()
        for rel in relationships:
            self.add_evidence_edge(
                source_id=rel["source_indicator_id"],
                target_id=rel["target_indicator_id"],
                relationship_type=rel["relationship_type"],
                evidence_description=rel.get("description") or "Documented association",
                association_class="direct-evidence",
                confidence=rel.get("confidence", 50.0),
                created_at=rel.get("created_at"),
            )
        logger.info(
            f"Graph built with {self.graph.number_of_nodes()} nodes and {self.graph.number_of_edges()} edges"
        )

    def get_node_details(self, node_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve full attribute dictionary for a node."""
        if not self.graph.has_node(node_id):
            return None
        return dict(self.graph.nodes[node_id])

    def get_neighbors(self, node_id: str) -> List[Dict[str, Any]]:
        """Retrieve connected neighbor nodes and edge metadata."""
        if not self.graph.has_node(node_id):
            return []

        neighbors = []
        # Outgoing edges
        for tgt in self.graph.successors(node_id):
            edges = self.graph.get_edge_data(node_id, tgt)
            tgt_data = self.graph.nodes[tgt]
            for key, edge_attrs in edges.items():
                neighbors.append({
                    "neighbor_id": tgt,
                    "neighbor_value": tgt_data["value"],
                    "neighbor_type": tgt_data["type"],
                    "direction": "outgoing",
                    "relationship_type": edge_attrs.get("relationship_type"),
                    "association_class": edge_attrs.get("association_class"),
                    "evidence": edge_attrs.get("evidence_description"),
                    "confidence": edge_attrs.get("confidence"),
                })

        # Incoming edges
        for src in self.graph.predecessors(node_id):
            edges = self.graph.get_edge_data(src, node_id)
            src_data = self.graph.nodes[src]
            for key, edge_attrs in edges.items():
                neighbors.append({
                    "neighbor_id": src,
                    "neighbor_value": src_data["value"],
                    "neighbor_type": src_data["type"],
                    "direction": "incoming",
                    "relationship_type": edge_attrs.get("relationship_type"),
                    "association_class": edge_attrs.get("association_class"),
                    "evidence": edge_attrs.get("evidence_description"),
                    "confidence": edge_attrs.get("confidence"),
                })

        return neighbors

    def find_connected_components(self) -> List[List[Dict[str, Any]]]:
        """Find clusters of related threat infrastructure (undirected components)."""
        undirected = self.graph.to_undirected()
        components = []
        for comp in nx.connected_components(undirected):
            cluster = [dict(self.graph.nodes[n]) for n in comp]
            components.append(cluster)
        return components

    def find_relationship_path(self, source_id: str, target_id: str) -> Optional[List[str]]:
        """Find shortest connection path between two indicators."""
        undirected = self.graph.to_undirected()
        try:
            return nx.shortest_path(undirected, source=source_id, target=target_id)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return None

    def filter_subgraph(
        self,
        node_types: Optional[List[str]] = None,
        relationship_types: Optional[List[str]] = None,
        min_confidence: Optional[float] = None,
    ) -> "IntelligenceGraph":
        """Generate a filtered sub-graph based on analyst query criteria."""
        sub = IntelligenceGraph()

        # Filter nodes
        allowed_nodes: Set[str] = set()
        for node_id, data in self.graph.nodes(data=True):
            if node_types and data.get("type") not in node_types:
                continue
            if min_confidence is not None and data.get("confidence_score", 0.0) < min_confidence:
                continue
            allowed_nodes.add(node_id)
            sub.graph.add_node(node_id, **data)

        # Filter edges between allowed nodes
        for u, v, key, edge_data in self.graph.edges(keys=True, data=True):
            if u in allowed_nodes and v in allowed_nodes:
                if relationship_types and edge_data.get("relationship_type") not in relationship_types:
                    continue
                sub.graph.add_edge(u, v, key=key, **edge_data)

        return sub

    def export_graph_json(self) -> Dict[str, Any]:
        """Export graph in node-link JSON format."""
        return nx.node_link_data(self.graph)
