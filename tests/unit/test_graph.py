"""
Unit tests for Milestone 4 - Intelligence Correlation Graph.
Tests NetworkX graph operations, evidence-backed edges, traversal, filtering, and PyVis rendering.
"""

from intelgraph.correlation.graph import IntelligenceGraph
from intelgraph.correlation.seeder import seed_synthetic_relationships
from intelgraph.correlation.visualizer import PyVisVisualizer
from intelgraph.database.repository import DatabaseManager
from intelgraph.indicators.models import IndicatorRecord, Observation, utc_now
from intelgraph.indicators.types import IOCType


def create_sample_indicator(val: str, ioc_type: IOCType, confidence: float = 80.0) -> IndicatorRecord:
    """Helper to instantiate test indicator records."""
    now = utc_now()
    obs = Observation(
        source_name="Test-Feed",
        source_ref="T-100",
        source_reliability=0.8,
        observed_time=now,
        evidence_description="Unit test fixture",
    )
    return IndicatorRecord(
        id=f"ind-{val.replace('.', '-')}",
        raw_value=val,
        normalized_value=val,
        type=ioc_type,
        first_seen=now,
        last_seen=now,
        confidence_score=confidence,
        observations=[obs],
    )


def test_graph_node_and_edge_creation():
    """Verify nodes and evidence edges are structured properly."""
    ig = IntelligenceGraph()
    dom = create_sample_indicator("c2.example.com", IOCType.DOMAIN, 85.0)
    ip = create_sample_indicator("192.0.2.1", IOCType.IPV4, 90.0)

    ig.add_indicator_node(dom)
    ig.add_indicator_node(ip)

    assert ig.graph.number_of_nodes() == 2

    # Add evidence edge
    ig.add_evidence_edge(
        source_id=dom.id,
        target_id=ip.id,
        relationship_type="resolves-to",
        evidence_description="Passive DNS resolution recorded",
        association_class="direct-evidence",
        confidence=95.0,
    )

    assert ig.graph.number_of_edges() == 1

    # Verify edge rejection if non-existent node
    ig.add_evidence_edge(
        source_id="non-existent-1",
        target_id=ip.id,
        relationship_type="connected-to",
        evidence_description="Should fail",
    )
    assert ig.graph.number_of_edges() == 1


def test_neighbor_retrieval_and_details():
    """Verify retrieving neighbors with relationship direction and metadata."""
    ig = IntelligenceGraph()
    dom = create_sample_indicator("phish.example.com", IOCType.DOMAIN)
    hash_ind = create_sample_indicator("44d88612fea8a8f36de82e1278abb02f", IOCType.MD5)

    ig.add_indicator_node(dom)
    ig.add_indicator_node(hash_ind)

    ig.add_evidence_edge(
        source_id=dom.id,
        target_id=hash_ind.id,
        relationship_type="drops-file",
        evidence_description="Dropper downloaded payload",
    )

    neighbors = ig.get_neighbors(dom.id)
    assert len(neighbors) == 1
    assert neighbors[0]["neighbor_value"] == "44d88612fea8a8f36de82e1278abb02f"
    assert neighbors[0]["direction"] == "outgoing"
    assert neighbors[0]["relationship_type"] == "drops-file"

    node_data = ig.get_node_details(dom.id)
    assert node_data is not None
    assert node_data["value"] == "phish.example.com"
    assert "Test-Feed" in node_data["sources"]


def test_connected_components_and_path_finding():
    """Verify graph clustering and shortest path calculation."""
    ig = IntelligenceGraph()
    n1 = create_sample_indicator("node1.example.org", IOCType.DOMAIN)
    n2 = create_sample_indicator("192.0.2.10", IOCType.IPV4)
    n3 = create_sample_indicator("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f", IOCType.SHA256)
    n4_isolated = create_sample_indicator("isolated.example.net", IOCType.DOMAIN)

    for n in (n1, n2, n3, n4_isolated):
        ig.add_indicator_node(n)

    ig.add_evidence_edge(n1.id, n2.id, "resolves-to", "DNS A record")
    ig.add_evidence_edge(n2.id, n3.id, "communicates-with", "Callback beacon")

    components = ig.find_connected_components()
    assert len(components) == 2  # One connected triad (n1, n2, n3) and one isolated (n4)

    path = ig.find_relationship_path(n1.id, n3.id)
    assert path == [n1.id, n2.id, n3.id]

    # Test alias find_path
    assert ig.find_path(n1.id, n3.id) == path

    # Disconnected node returns None
    no_path = ig.find_relationship_path(n1.id, n4_isolated.id)
    assert no_path is None

    # Self-referential path returns [node_id]
    same_node = ig.find_relationship_path(n1.id, n1.id)
    assert same_node == [n1.id]

    # Non-existent node IDs return None
    assert ig.find_relationship_path("non_existent_1", n1.id) is None
    assert ig.find_relationship_path(n1.id, "non_existent_2") is None
    assert ig.find_relationship_path("ghost_a", "ghost_b") is None

    # Path details inspection
    details = ig.get_path_details(path)
    assert len(details) == 3
    assert details[0]["node"]["value"] == "node1.example.org"
    assert details[0]["edge_to_next"]["relationship_type"] == "resolves-to"
    assert details[0]["edge_to_next"]["direction"] == "forward"
    assert details[1]["node"]["value"] == "192.0.2.10"
    assert details[1]["edge_to_next"]["relationship_type"] == "communicates-with"
    assert details[2]["node"]["value"] == "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    assert details[2]["edge_to_next"] is None


def test_subgraph_filtering():
    """Verify filtering by node type and relationship type."""
    ig = IntelligenceGraph()
    d1 = create_sample_indicator("d1.example.com", IOCType.DOMAIN, 90.0)
    d2 = create_sample_indicator("d2.example.com", IOCType.DOMAIN, 30.0)
    ip1 = create_sample_indicator("198.51.100.1", IOCType.IPV4, 85.0)

    for ind in (d1, d2, ip1):
        ig.add_indicator_node(ind)

    ig.add_evidence_edge(d1.id, ip1.id, "resolves-to", "DNS A")
    ig.add_evidence_edge(d2.id, ip1.id, "hosted-on", "Shared hosting")

    # Filter only domain nodes with min confidence 50
    filtered = ig.filter_subgraph(node_types=["domain"], min_confidence=50.0)
    assert filtered.graph.number_of_nodes() == 1
    assert filtered.graph.has_node(d1.id)
    assert not filtered.graph.has_node(d2.id)

    # Filter by relationship type
    rel_filtered = ig.filter_subgraph(relationship_types=["resolves-to"])
    assert rel_filtered.graph.number_of_edges() == 1


def test_pyvis_visualization_rendering(temp_dir):
    """Verify PyVis renders valid HTML with graph nodes and edges."""
    ig = IntelligenceGraph()
    d = create_sample_indicator("c2.example.com", IOCType.DOMAIN)
    ip = create_sample_indicator("192.0.2.1", IOCType.IPV4)
    ig.add_indicator_node(d)
    ig.add_indicator_node(ip)
    ig.add_evidence_edge(d.id, ip.id, "resolves-to", "DNS resolution")

    viz = PyVisVisualizer()
    html_out = temp_dir / "graph.html"
    rendered_html = viz.render_to_html(ig, output_file=html_out)

    assert html_out.exists()
    assert "vis-network" in rendered_html
    assert "c2.example.com" in rendered_html
    assert "192.0.2.1" in rendered_html


def test_database_build_and_synthetic_seeder(temp_dir):
    """Verify database graph hydration and relationship seeding."""
    db = DatabaseManager(temp_dir / "test_graph_seed.db")
    d = create_sample_indicator("c2-listener.example.org", IOCType.DOMAIN)
    ip = create_sample_indicator("192.0.2.45", IOCType.IPV4)
    db.save_indicator(d)
    db.save_indicator(ip)

    seeded = seed_synthetic_relationships(db)
    assert seeded >= 1

    ig = IntelligenceGraph()
    ig.build_from_database(db)

    assert ig.graph.number_of_nodes() == 2
    assert ig.graph.number_of_edges() >= 1
