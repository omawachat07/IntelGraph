"""
Interactive PyVis Visualizer for Threat Intelligence Graph.
Renders responsive, dark-mode force-directed network graphs with glassmorphic accents.
"""

from pathlib import Path

from pyvis.network import Network

from intelgraph.correlation.graph import IntelligenceGraph


class PyVisVisualizer:
    """Renders NetworkX IntelligenceGraph instances as interactive HTML networks."""

    def __init__(
        self,
        height: str = "680px",
        width: str = "100%",
        bgcolor: str = "#0D0F14",
        font_color: str = "#F0F3FA",
    ):
        self.height = height
        self.width = width
        self.bgcolor = bgcolor
        self.font_color = font_color

    def generate_network(self, intel_graph: IntelligenceGraph) -> Network:
        """Create and configure a PyVis Network from an IntelligenceGraph."""
        net = Network(
            height=self.height,
            width=self.width,
            bgcolor=self.bgcolor,
            font_color=self.font_color,
            directed=True,
            notebook=False,
        )

        # Physics and layout options for fluid interaction and auto-fit to canvas
        net.set_options("""
        {
          "physics": {
            "forceAtlas2Based": {
              "gravitationalConstant": -140,
              "centralGravity": 0.015,
              "springLength": 200,
              "springConstant": 0.08,
              "damping": 0.5
            },
            "solver": "forceAtlas2Based",
            "stabilization": { "enabled": true, "iterations": 200, "fit": true }
          },
          "interaction": {
            "hover": true,
            "tooltipDelay": 100,
            "navigationButtons": true,
            "keyboard": true,
            "zoomView": true,
            "dragView": true
          },
          "edges": {
            "smooth": { "type": "continuous", "roundness": 0.2 },
            "arrows": { "to": { "enabled": true, "scaleFactor": 0.7 } }
          }
        }
        """)

        # Add nodes with shortened labels for hashes / long values
        for node_id, data in intel_graph.graph.nodes(data=True):
            raw_label = str(data.get("label", node_id))
            val = str(data.get("value", ""))
            node_type = str(data.get("type", "")).lower()

            if (node_type in ("md5", "sha1", "sha256") or len(val) > 28) and len(raw_label) > 18:
                short_label = f"{val[:8]}...{val[-6:]}"
            else:
                short_label = raw_label

            net.add_node(
                n_id=node_id,
                label=short_label,
                title=data.get("title", ""),
                color=data.get("color", "#526D98"),
                shape=data.get("shape", "dot"),
                size=20,
                font={"size": 12, "color": "#F0F3FA", "face": "IBM Plex Mono, monospace"},
            )

        # Add edges
        for u, v, key, edge_data in intel_graph.graph.edges(keys=True, data=True):
            dashes = edge_data.get("dashes", False)
            net.add_edge(
                source=u,
                to=v,
                label=edge_data.get("relationship_type", ""),
                title=edge_data.get("title", ""),
                color=edge_data.get("color", "#00E5A3"),
                dashes=dashes,
                font={"size": 10, "color": "#9BA3B8", "align": "horizontal", "face": "IBM Plex Sans, sans-serif"},
                width=edge_data.get("width", 1.5),
            )

        return net

    def render_to_html(
        self,
        intel_graph: IntelligenceGraph,
        output_file: str | Path | None = None,
    ) -> str:
        """
        Generate standalone HTML.
        If output_file is provided, saves to disk. Returns HTML string.
        """
        net = self.generate_network(intel_graph)
        if output_file:
            path = Path(output_file)
            path.parent.mkdir(parents=True, exist_ok=True)
            net.write_html(str(path))
            return path.read_text(encoding="utf-8")
        else:
            return net.generate_html()
