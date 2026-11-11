"""
Evidence-Backed Relationship Seeder for Synthetic Threat Intelligence Datasets.
Establishes realistic, documentable associations without fabricating unverified connections.
"""

from intelgraph.database.repository import DatabaseManager
from intelgraph.logging_config import logger

# Explicit, documented relationships connecting synthetic indicators
SYNTHETIC_RELATIONSHIPS = [
    {
        "source_val": "c2-listener.example.org",
        "target_val": "192.0.2.45",
        "rel_type": "resolves-to",
        "association_class": "DIRECT_EVIDENCE",
        "description": "DNS A record resolution observed during sandbox network execution",
        "confidence": 95.0,
    },
    {
        "source_val": "malware-drop.example.com",
        "target_val": "44d88612fea8a8f36de82e1278abb02f",
        "rel_type": "drops-file",
        "association_class": "DIRECT_EVIDENCE",
        "description": "Dropper payload HTTP download captured by perimeter honeypot",
        "confidence": 95.0,
    },
    {
        "source_val": "malware-drop.example.com",
        "target_val": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
        "rel_type": "drops-file",
        "association_class": "DIRECT_EVIDENCE",
        "description": "SHA-256 cryptographic signature of malicious loader payload",
        "confidence": 98.0,
    },
    {
        "source_val": "44d88612fea8a8f36de82e1278abb02f",
        "target_val": "c2-listener.example.org",
        "rel_type": "communicates-with",
        "association_class": "DIRECT_EVIDENCE",
        "description": "Hardcoded beacon callback destination extracted from binary configuration",
        "confidence": 90.0,
    },
    {
        "source_val": "198.51.100.14",
        "target_val": "c2-listener.example.org",
        "rel_type": "associated-with",
        "association_class": "ANALYTICAL_HYPOTHESIS",
        "description": "Shared ASN routing block and identical TLS certificate subject observed by analyst",
        "confidence": 75.0,
    },
]


def seed_synthetic_relationships(db: DatabaseManager) -> int:
    """Create explicit relationships in the database for existing synthetic indicators."""
    created_count = 0
    for rel in SYNTHETIC_RELATIONSHIPS:
        source_val = str(rel["source_val"])
        target_val = str(rel["target_val"])
        src = db.get_indicator_by_value(source_val)
        tgt = db.get_indicator_by_value(target_val)

        if src and tgt and src.id and tgt.id:
            db.save_relationship(
                source_id=src.id,
                target_id=tgt.id,
                relationship_type=str(rel["rel_type"]),
                description=str(rel["description"]) if rel.get("description") else None,
                confidence=float(str(rel["confidence"])) if rel.get("confidence") is not None else 50.0,
                association_class=str(rel.get("association_class", "DIRECT_EVIDENCE")),
                is_synthetic=True,
            )
            created_count += 1
        else:
            logger.debug(
                f"Skipping synthetic relationship seed: {rel['source_val']} -> {rel['target_val']} (indicators not yet loaded)"
            )

    logger.info(f"Seeded {created_count} explicit synthetic relationships")
    return created_count
