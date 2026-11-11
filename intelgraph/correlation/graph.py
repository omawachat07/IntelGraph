"""
Threat Intelligence Correlation Graph Engine.
Built on NetworkX to model multi-type IOC nodes and evidence-backed relationship edges.
Distinguishes direct evidence from analytical hypotheses.
"""

import html
from typing import Any

import networkx as nx

from intelgraph.database.repository import DatabaseManager
from intelgraph.indicators.models import IndicatorRecord
from intelgraph.indicators.types import IOCType
from intelgraph.logging_config import logger

# Visual styling presets for threat intelligence IOC nodes using IntelGraph Dark Graphite Design System
NODE_STYLE_MAP = {
    IOCType.DOMAIN: {"color": "#38BDF8", "shape": "dot", "label_prefix": ""},  # Cyan / Sky
    IOCType.IPV4: {"color": "#00E5A3", "shape": "diamond", "label_prefix": ""},  # Electric Mint
    IOCType.IPV6: {"color": "#818CF8", "shape": "triangle", "label_prefix": ""},  # Indigo-Violet
    IOCType.MD5: {"color": "#E5A83B", "shape": "square", "label_prefix": ""},  # Amber / Review
    IOCType.SHA1: {"color": "#E5A83B", "shape": "square", "label_prefix": ""},  # Amber / Review
    IOCType.SHA256: {"color": "#E5A83B", "shape": "square", "label_prefix": ""},  # Amber / Review
}

DEFAULT_NODE_STYLE = {"color": "#9BA3B8", "shape": "dot", "label_prefix": ""}

# Association class visual styling standards
ASSOCIATION_STYLE_MAP = {
    "DIRECT_EVIDENCE": {
        "color": "#00E5A3",
        "dashes": False,
        "width": 2.2,
        "label": "Direct Evidence",
    },
    "CORROBORATED": {
        "color": "#38BDF8",
        "dashes": False,
        "width": 2.0,
        "label": "Corroborated Relationship",
    },
    "ANALYTICAL_HYPOTHESIS": {
        "color": "#E5A83B",
        "dashes": [6, 4],
        "width": 1.6,
        "label": "Analytical Hypothesis",
    },
    "LEGACY_UNVERIFIED": {
        "color": "#656D84",
        "dashes": [2, 4],
        "width": 1.0,
        "label": "Legacy Unverified",
    },
}


def normalize_association_class(raw_class: str | None) -> str:
    """Normalize raw association class string to canonical identifier."""
    if not raw_class:
        return "LEGACY_UNVERIFIED"
    val = raw_class.strip().upper().replace("-", "_").replace(" ", "_")
    if val in ("DIRECT_EVIDENCE", "DIRECT"):
        return "DIRECT_EVIDENCE"
    if val in ("CORROBORATED", "CORROBORATES"):
        return "CORROBORATED"
    if val in ("ANALYTICAL_HYPOTHESIS", "ANALYTICAL_ASSOCIATION", "ANALYTICAL", "INFERRED"):
        return "ANALYTICAL_HYPOTHESIS"
    if val in ("LEGACY_UNVERIFIED", "UNVERIFIED", "UNKNOWN"):
        return "LEGACY_UNVERIFIED"
    return val


class IntelligenceGraph:
    """NetworkX-powered threat intelligence relationship graph."""

    def __init__(self):
        # We use MultiDiGraph to allow multiple distinct evidence-backed relationships
        self.graph = nx.MultiDiGraph()

    def add_indicator_node(self, indicator: IndicatorRecord) -> None:
        """Add an indicator as a node with full forensic attributes and XSS-safe tooltips."""
        style = NODE_STYLE_MAP.get(indicator.type, DEFAULT_NODE_STYLE)
        sources = list({obs.source_name for obs in indicator.observations}) if indicator.observations else []

        # Safe formatting for nullable timestamps
        first_seen_str = indicator.first_seen.isoformat() if indicator.first_seen else "Undated"
        last_seen_str = indicator.last_seen.isoformat() if indicator.last_seen else "Undated"

        # Sanitize HTML tooltips to prevent stored XSS
        safe_val = html.escape(indicator.normalized_value, quote=True)
        safe_type = html.escape(indicator.type.value.upper(), quote=True)
        safe_sources = html.escape(", ".join(sources) if sources else "None recorded", quote=True)

        tooltip_html = (
            f"<div style='font-family:IBM Plex Sans, sans-serif; font-size:12px; color:#F0F3FA; background:#161922; border:1px solid #252B3D; border-radius:5px; padding:10px 12px; line-height:1.4; box-shadow:0 4px 12px rgba(0,0,0,0.5);'>"
            f"<div style='font-size:11px; text-transform:uppercase; color:#9BA3B8; font-weight:600;'>{safe_type}</div>"
            f"<div style='font-family:IBM Plex Mono, monospace; font-size:12px; color:#00E5A3; font-weight:600; margin:3px 0 6px 0;'>{safe_val}</div>"
            f"<div style='color:#9BA3B8;'>Confidence: <span style='font-family:IBM Plex Mono, monospace; color:#F0F3FA;'>{indicator.confidence_score:.0f}/100</span></div>"
            f"<div style='color:#9BA3B8;'>Observations: <span style='font-family:IBM Plex Mono, monospace; color:#F0F3FA;'>{indicator.observation_count}</span></div>"
            f"<div style='color:#9BA3B8;'>First Seen: <span style='font-family:IBM Plex Mono, monospace; color:#F0F3FA;'>{first_seen_str}</span></div>"
            f"<div style='color:#9BA3B8;'>Last Seen: <span style='font-family:IBM Plex Mono, monospace; color:#F0F3FA;'>{last_seen_str}</span></div>"
            f"<div style='color:#9BA3B8;'>Sources: <span style='color:#F0F3FA;'>{safe_sources}</span></div>"
            f"</div>"
        )

        node_id = indicator.id or indicator.normalized_value
        self.graph.add_node(
            node_id,
            id=node_id,
            value=indicator.normalized_value,
            raw_value=indicator.raw_value,
            type=indicator.type.value,
            first_seen=first_seen_str,
            last_seen=last_seen_str,
            confidence_score=indicator.confidence_score,
            observation_count=indicator.observation_count,
            tags=indicator.tags,
            sources=sources,
            is_synthetic=indicator.is_synthetic,
            color=style["color"],
            shape=style["shape"],
            label=f"{style['label_prefix']}{indicator.normalized_value}",
            title=tooltip_html,
        )

    def add_evidence_edge(
        self,
        source_id: str,
        target_id: str,
        relationship_type: str,
        evidence_description: str,
        association_class: str = "DIRECT_EVIDENCE",
        confidence: float = 50.0,
        source_ref: str | None = None,
        created_at: str | None = None,
        is_synthetic: bool = False,
    ) -> None:
        """
        Add an explicit, evidence-backed edge between two nodes.
        Strict Evidence Rule: relationship is rejected if nodes do not exist.
        """
        if not self.graph.has_node(source_id) or not self.graph.has_node(target_id):
            logger.warning(f"Skipping edge: Nodes {source_id} or {target_id} do not exist in graph")
            return

        canonical_class = normalize_association_class(association_class)
        style = ASSOCIATION_STYLE_MAP.get(canonical_class, ASSOCIATION_STYLE_MAP["LEGACY_UNVERIFIED"])

        safe_class_label = html.escape(str(style["label"]), quote=True)
        safe_rel_type = html.escape(relationship_type, quote=True)
        safe_desc = html.escape(evidence_description or "Documented connection", quote=True)
        safe_source_ref = html.escape(source_ref or "Explicit Observation", quote=True)

        tooltip_html = (
            f"<div style='font-family:IBM Plex Sans, sans-serif; font-size:12px; color:#F0F3FA; background:#161922; border:1px solid #252B3D; border-radius:5px; padding:10px 12px; line-height:1.4; box-shadow:0 4px 12px rgba(0,0,0,0.5);'>"
            f"<div style='font-size:11px; text-transform:uppercase; color:#9BA3B8; font-weight:600;'>{safe_class_label}</div>"
            f"<div style='font-family:IBM Plex Mono, monospace; font-size:12px; color:#00E5A3; font-weight:600; margin:3px 0 4px 0;'>{safe_rel_type}</div>"
            f"<div style='color:#9BA3B8;'>Confidence: <span style='font-family:IBM Plex Mono, monospace; color:#F0F3FA;'>{confidence:.0f}%</span></div>"
            f"<div style='color:#9BA3B8;'>Source: <span style='color:#F0F3FA;'>{safe_source_ref}</span></div>"
            f"<div style='color:#9BA3B8; margin-top:4px;'>Evidence: <span style='color:#F0F3FA;'>{safe_desc}</span></div>"
            f"</div>"
        )

        self.graph.add_edge(
            source_id,
            target_id,
            key=relationship_type,
            relationship_type=relationship_type,
            association_class=canonical_class,
            evidence_description=evidence_description,
            confidence=confidence,
            source_ref=source_ref or "Explicit Observation",
            created_at=created_at,
            is_synthetic=is_synthetic,
            color=style["color"],
            dashes=style["dashes"],
            width=style["width"],
            title=tooltip_html,
        )

    def build_from_database(self, db: DatabaseManager, include_synthetic: bool = True) -> None:
        """Hydrate complete graph from database indicators and explicit relationships."""
        self.graph.clear()
        indicators = db.list_indicators(limit=1000, include_synthetic=include_synthetic)
        for ind in indicators:
            self.add_indicator_node(ind)

        relationships = db.get_relationships(include_synthetic=include_synthetic)
        for rel in relationships:
            rel_type = rel["relationship_type"]
            raw_class = rel.get("association_class")

            # If unannotated or default, infer based on semantic relationship type
            if not raw_class or raw_class == "LEGACY_UNVERIFIED":
                if rel_type in ("associated-with", "related-to", "co-located-with", "inferred", "attributed-to"):
                    assoc_class = "ANALYTICAL_HYPOTHESIS"
                elif rel_type in ("corroborates", "corroborated-by"):
                    assoc_class = "CORROBORATED"
                elif rel_type in ("resolves-to", "drops-file", "communicates-with"):
                    assoc_class = "DIRECT_EVIDENCE"
                else:
                    assoc_class = "LEGACY_UNVERIFIED"
            else:
                assoc_class = normalize_association_class(raw_class)

            self.add_evidence_edge(
                source_id=rel["source_indicator_id"],
                target_id=rel["target_indicator_id"],
                relationship_type=rel_type,
                evidence_description=rel.get("description") or "Documented association",
                association_class=assoc_class,
                confidence=rel.get("confidence", 50.0),
                source_ref=rel.get("source_ref"),
                created_at=rel.get("created_at"),
                is_synthetic=bool(rel.get("is_synthetic", False)),
            )
        logger.info(f"Graph built with {self.graph.number_of_nodes()} nodes and {self.graph.number_of_edges()} edges")

    def get_node_details(self, node_id: str) -> dict[str, Any] | None:
        """Retrieve full attribute dictionary for a node."""
        if not self.graph.has_node(node_id):
            return None
        return dict(self.graph.nodes[node_id])

    def get_neighbors(self, node_id: str) -> list[dict[str, Any]]:
        """Retrieve connected neighbor nodes and edge metadata."""
        if not self.graph.has_node(node_id):
            return []

        neighbors = []
        # Outgoing edges
        for tgt in self.graph.successors(node_id):
            edges = self.graph.get_edge_data(node_id, tgt)
            tgt_data = self.graph.nodes[tgt]
            for key, edge_attrs in edges.items():
                neighbors.append(
                    {
                        "neighbor_id": tgt,
                        "neighbor_value": tgt_data["value"],
                        "neighbor_type": tgt_data["type"],
                        "direction": "outgoing",
                        "relationship_type": edge_attrs.get("relationship_type"),
                        "association_class": edge_attrs.get("association_class"),
                        "evidence": edge_attrs.get("evidence_description"),
                        "confidence": edge_attrs.get("confidence"),
                    }
                )

        # Incoming edges
        for src in self.graph.predecessors(node_id):
            edges = self.graph.get_edge_data(src, node_id)
            src_data = self.graph.nodes[src]
            for key, edge_attrs in edges.items():
                neighbors.append(
                    {
                        "neighbor_id": src,
                        "neighbor_value": src_data["value"],
                        "neighbor_type": src_data["type"],
                        "direction": "incoming",
                        "relationship_type": edge_attrs.get("relationship_type"),
                        "association_class": edge_attrs.get("association_class"),
                        "evidence": edge_attrs.get("evidence_description"),
                        "confidence": edge_attrs.get("confidence"),
                    }
                )

        return neighbors

    def find_connected_components(self) -> list[list[dict[str, Any]]]:
        """Find clusters of related threat infrastructure (undirected components)."""
        undirected = self.graph.to_undirected()
        components = []
        for comp in nx.connected_components(undirected):
            cluster = [dict(self.graph.nodes[n]) for n in comp]
            components.append(cluster)
        return components

    def find_relationship_path(self, source_id: str, target_id: str) -> list[str] | None:
        """Find shortest connection path between two indicators."""
        undirected = self.graph.to_undirected()
        try:
            return nx.shortest_path(undirected, source=source_id, target=target_id)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return None

    def filter_subgraph(
        self,
        node_types: list[str] | None = None,
        relationship_types: list[str] | None = None,
        association_classes: list[str] | None = None,
        min_confidence: float | None = None,
    ) -> "IntelligenceGraph":
        """Generate a filtered sub-graph based on analyst query criteria."""
        sub = IntelligenceGraph()

        # Filter nodes
        allowed_nodes: set[str] = set()
        for node_id, data in self.graph.nodes(data=True):
            if node_types and data.get("type") not in node_types:
                continue
            if min_confidence is not None and data.get("confidence_score", 0.0) < min_confidence:
                continue
            allowed_nodes.add(node_id)
            sub.graph.add_node(node_id, **data)

        # Filter edges between allowed nodes
        canonical_classes = (
            {normalize_association_class(c) for c in association_classes} if association_classes else None
        )
        for u, v, key, edge_data in self.graph.edges(keys=True, data=True):
            if u in allowed_nodes and v in allowed_nodes:
                if relationship_types and edge_data.get("relationship_type") not in relationship_types:
                    continue
                if canonical_classes and edge_data.get("association_class") not in canonical_classes:
                    continue
                sub.graph.add_edge(u, v, key=key, **edge_data)

        return sub

    def export_graph_json(self) -> dict[str, Any]:
        """Export graph in node-link JSON format."""
        return nx.node_link_data(self.graph)
