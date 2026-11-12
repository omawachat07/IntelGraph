"""
IntelGraph Manual QA Dataset Seeder (M10.2).
Initializes and populates an ISOLATED, local-only QA database (intelgraph_qa.db)
with deterministic, harmless test fixtures conforming to RFC documentation standards.

SAFETY GUARANTEES:
- Strictly targets data/intelgraph_qa.db; never modifies production or default local database.
- Refuses execution if run with INTELGRAPH_APP_MODE=hosted.
- All fixtures are explicitly flagged as is_synthetic=1 with 'qa-fixture' tags.
"""

import hashlib
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

# Ensure repository root is on sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from intelgraph.config import config  # noqa: E402
from intelgraph.database.repository import DatabaseManager  # noqa: E402
from intelgraph.indicators.models import IndicatorRecord, Observation  # noqa: E402
from intelgraph.indicators.types import IOCType  # noqa: E402


def seed_manual_qa():
    print("=" * 70)
    print("IntelGraph Isolated Manual QA Database Seeder (M10.2)")
    print("=" * 70)

    # Safety Check 1: Refuse in hosted mode
    if config.app_mode == "hosted":
        print("[FATAL ERROR] Refusing to seed QA database: INTELGRAPH_APP_MODE is set to 'hosted'.")
        print("QA mode is strictly local-only and must never run in hosted deployments.")
        sys.exit(1)

    qa_db_path = config.qa_db_path.resolve()
    default_db_path = config.db_path.resolve()

    # Safety Check 2: Path verification
    if qa_db_path == default_db_path:
        print(f"[FATAL ERROR] QA database path collisions with default database: {qa_db_path}")
        sys.exit(1)

    if qa_db_path.name != "intelgraph_qa.db":
        print(f"[FATAL ERROR] Invalid QA database filename: {qa_db_path.name} (must be 'intelgraph_qa.db')")
        sys.exit(1)

    print(f"Target QA Database: {qa_db_path}")
    print(f"Preserved Production DB: {default_db_path} (TOUCH: 0 bytes)")

    # Clean previous QA database if exists
    if qa_db_path.exists():
        qa_db_path.unlink()
        print("✓ Previous QA database removed.")

    # Initialize isolated QA database
    db = DatabaseManager(db_path=qa_db_path, is_qa=True)
    print("✓ Schema initialized on isolated QA database.")

    # Seed Provider Feed Status in QA database
    db.update_feed_sync_status(
        provider_id="threatfox",
        provider_name="abuse.ch ThreatFox",
        status="success",
        indicators_added=10,
    )
    db.update_feed_sync_status(
        provider_id="urlhaus",
        provider_name="abuse.ch URLhaus",
        status="success",
        indicators_added=6,
    )
    print("✓ Seeded realistic feed synchronization checkpoints.")

    # Register Sources
    src_tf = "abuse.ch ThreatFox (QA Simulation)"
    src_uh = "abuse.ch URLhaus (QA Simulation)"
    src_otx = "AlienVault OTX (QA Simulation)"

    db.save_source(src_tf, reference="https://threatfox.abuse.ch", default_reliability=0.90)
    db.save_source(src_uh, reference="https://urlhaus.abuse.ch", default_reliability=0.85)
    db.save_source(src_otx, reference="https://otx.alienvault.com", default_reliability=0.75)
    print("✓ Registered simulated intelligence sources.")

    now = datetime.now(timezone.utc)

    # Deterministic Harmless Hashes
    hash_md5 = hashlib.md5(b"IntelGraph QA Harmless Payload Alpha").hexdigest()
    hash_sha1 = hashlib.sha1(b"IntelGraph QA Harmless Payload Beta").hexdigest()
    hash_sha256 = hashlib.sha256(b"IntelGraph QA Harmless Payload Gamma").hexdigest()

    # Define 16 deterministic indicators across all supported types
    # Timestamps are configured to cover: Active (<=14d), Aging (15-60d), Stale (>60d)
    fixture_definitions = [
        # --- Domains ---
        {
            "raw": "c2-node.example.org",
            "type": IOCType.DOMAIN,
            "observations": [
                {
                    "source": src_tf,
                    "rel": 0.90,
                    "age_days": 2,
                    "desc": "C2 command node observed in QA simulation telemetry",
                },
                {
                    "source": src_tf,
                    "rel": 0.90,
                    "age_days": 6,
                    "desc": "Corroborating second observation from ThreatFox QA ingest",
                },
                {"source": src_otx, "rel": 0.75, "age_days": 3, "desc": "Referenced in AlienVault OTX community pulse"},
            ],
            "tags": ["qa-fixture", "c2", "synthetic-test"],
        },
        {
            "raw": "payload-stage.example.net",
            "type": IOCType.DOMAIN,
            "observations": [
                {
                    "source": src_tf,
                    "rel": 0.90,
                    "age_days": 5,
                    "desc": "Staging server observed hosting simulated droppers",
                }
            ],
            "tags": ["qa-fixture", "staging", "synthetic-test"],
        },
        {
            "raw": "download-check.example.net",
            "type": IOCType.DOMAIN,
            "observations": [
                {
                    "source": src_uh,
                    "rel": 0.85,
                    "age_days": 20,
                    "desc": "Payload check domain (aging observation 20d)",
                }
            ],
            "tags": ["qa-fixture", "download-gate", "synthetic-test"],
        },
        {
            "raw": "telemetry.example.org",
            "type": IOCType.DOMAIN,
            "observations": [
                {
                    "source": src_otx,
                    "rel": 0.75,
                    "age_days": 22,
                    "desc": "Infrastructure telemetry node (aging observation 22d)",
                }
            ],
            "tags": ["qa-fixture", "infrastructure", "synthetic-test"],
        },
        # --- IPv4 Addresses ---
        {
            "raw": "192.0.2.41",
            "type": IOCType.IPV4,
            "observations": [
                {
                    "source": src_tf,
                    "rel": 0.90,
                    "age_days": 2,
                    "desc": "Fast-flux DNS resolution for c2-node.example.org",
                }
            ],
            "tags": ["qa-fixture", "fast-flux", "rfc5737"],
        },
        {
            "raw": "192.0.2.45",
            "type": IOCType.IPV4,
            "observations": [
                {
                    "source": src_tf,
                    "rel": 0.90,
                    "age_days": 5,
                    "desc": "Hosting node for payload-stage.example.net",
                }
            ],
            "tags": ["qa-fixture", "host", "rfc5737"],
        },
        {
            "raw": "198.51.100.27",
            "type": IOCType.IPV4,
            "observations": [
                {
                    "source": src_otx,
                    "rel": 0.75,
                    "age_days": 35,
                    "desc": "Resolved address for telemetry.example.org (aging 35d)",
                }
            ],
            "tags": ["qa-fixture", "dns-record", "rfc5737"],
        },
        {
            "raw": "203.0.113.88",
            "type": IOCType.IPV4,
            "observations": [
                {
                    "source": src_tf,
                    "rel": 0.90,
                    "age_days": 75,
                    "desc": "Dormant infrastructure node (stale observation 75d)",
                }
            ],
            "tags": ["qa-fixture", "dormant", "rfc5737", "disconnected-node"],
        },
        # --- IPv6 Addresses ---
        {
            "raw": "2001:db8::1",
            "type": IOCType.IPV6,
            "observations": [
                {
                    "source": src_tf,
                    "rel": 0.90,
                    "age_days": 90,
                    "desc": "Dual-stack IPv6 node (stale observation 90d)",
                }
            ],
            "tags": ["qa-fixture", "ipv6", "rfc3849"],
        },
        {
            "raw": "2001:db8::2",
            "type": IOCType.IPV6,
            "observations": [
                {
                    "source": src_otx,
                    "rel": 0.75,
                    "age_days": 10,
                    "desc": "Standalone IPv6 node (active 10d)",
                }
            ],
            "tags": ["qa-fixture", "ipv6", "rfc3849", "disconnected-node"],
        },
        # --- URLs ---
        {
            "raw": "http://c2-node.example.org/beacon",
            "type": IOCType.URL,
            "observations": [
                {
                    "source": src_uh,
                    "rel": 0.85,
                    "age_days": 7,
                    "desc": "Simulated C2 beacon endpoint on c2-node.example.org",
                }
            ],
            "tags": ["qa-fixture", "url", "beacon"],
        },
        {
            "raw": "https://payload-stage.example.net/drop/setup.bin",
            "type": IOCType.URL,
            "observations": [
                {
                    "source": src_uh,
                    "rel": 0.85,
                    "age_days": 5,
                    "desc": "Simulated dropper URL delivering setup.bin",
                }
            ],
            "tags": ["qa-fixture", "url", "dropper"],
        },
        {
            "raw": "http://download-check.example.net/check.php",
            "type": IOCType.URL,
            "observations": [
                {
                    "source": src_uh,
                    "rel": 0.85,
                    "age_days": 45,
                    "desc": "Payload gate checking script (aging 45d)",
                }
            ],
            "tags": ["qa-fixture", "url", "gate"],
        },
        # --- Hashes ---
        {
            "raw": hash_md5,
            "type": IOCType.MD5,
            "observations": [
                {
                    "source": src_tf,
                    "rel": 0.90,
                    "age_days": 120,
                    "desc": "Legacy test fixture payload digest (stale 120d)",
                }
            ],
            "tags": ["qa-fixture", "hash", "md5", "disconnected-node"],
        },
        {
            "raw": hash_sha1,
            "type": IOCType.SHA1,
            "observations": [
                {
                    "source": src_tf,
                    "rel": 0.90,
                    "age_days": 12,
                    "desc": "Harmless payload staging checksum (active 12d)",
                }
            ],
            "tags": ["qa-fixture", "hash", "sha1"],
        },
        {
            "raw": hash_sha256,
            "type": IOCType.SHA256,
            "observations": [
                {
                    "source": src_tf,
                    "rel": 0.90,
                    "age_days": 50,
                    "desc": "SHA-256 digest of simulated test payload (aging 50d)",
                }
            ],
            "tags": ["qa-fixture", "hash", "sha256"],
        },
    ]

    saved_indicator_ids = {}

    for item in fixture_definitions:
        raw_val = item["raw"]
        ioc_t = item["type"]
        obs_defs = item["observations"]
        tags = item["tags"]

        # Calculate timestamps from observations
        obs_times = [now - timedelta(days=o["age_days"]) for o in obs_defs]
        first_dt = min(obs_times)
        last_dt = max(obs_times)

        # Build observations
        observations = []
        for o_def in obs_defs:
            o_time = now - timedelta(days=o_def["age_days"])
            obs = Observation(
                indicator_id="",
                source_name=o_def["source"],
                source_reliability=o_def["rel"],
                observed_time=o_time,
                ingested_at=now,
                evidence_description=o_def["desc"],
                is_synthetic=True,
                is_public=True,
                data_classification="TLP:CLEAR",
            )
            observations.append(obs)

        record = IndicatorRecord(
            raw_value=raw_val,
            normalized_value=raw_val.lower(),
            type=ioc_t,
            first_seen=first_dt,
            last_seen=last_dt,
            created_at=first_dt,
            observation_count=len(observations),
            confidence_score=75.0,
            tags=tags,
            is_synthetic=True,
            is_public=True,
            revocation_status="active",
            observations=observations,
        )

        ind_id = db.save_indicator(record)
        saved_indicator_ids[raw_val.lower()] = ind_id

    print(f"✓ Saved {len(saved_indicator_ids)} unique QA indicators.")

    # Evidence-Backed Relationships
    relationships_to_create = [
        # Domain resolves to IPv4 (Direct Evidence)
        {
            "src": "c2-node.example.org",
            "tgt": "192.0.2.41",
            "type": "resolves-to",
            "assoc": "DIRECT_EVIDENCE",
            "conf": 92.0,
            "evidence": "Observed authoritative DNS A-record response",
        },
        # Domain resolves to IPv4 (Direct Evidence)
        {
            "src": "payload-stage.example.net",
            "tgt": "192.0.2.45",
            "type": "resolves-to",
            "assoc": "DIRECT_EVIDENCE",
            "conf": 88.0,
            "evidence": "Recorded DNS resolution in passive DNS ingest",
        },
        # Domain resolves to IPv4 (Corroborated)
        {
            "src": "telemetry.example.org",
            "tgt": "198.51.100.27",
            "type": "resolves-to",
            "assoc": "CORROBORATED",
            "conf": 78.0,
            "evidence": "Multi-source DNS observation in community pulse",
        },
        # Domain communicates with domain (Analytical Hypothesis)
        {
            "src": "payload-stage.example.net",
            "tgt": "c2-node.example.org",
            "type": "communicates-with",
            "assoc": "ANALYTICAL_HYPOTHESIS",
            "conf": 65.0,
            "evidence": "Analytical correlation of shared campaign staging infrastructure",
        },
        # URL hosted on Domain (Direct Evidence)
        {
            "src": "http://c2-node.example.org/beacon",
            "tgt": "c2-node.example.org",
            "type": "hosted-on",
            "assoc": "DIRECT_EVIDENCE",
            "conf": 95.0,
            "evidence": "URL host header exactly matches domain observable",
        },
        # URL hosted on Domain (Direct Evidence)
        {
            "src": "https://payload-stage.example.net/drop/setup.bin",
            "tgt": "payload-stage.example.net",
            "type": "hosted-on",
            "assoc": "DIRECT_EVIDENCE",
            "conf": 95.0,
            "evidence": "URL host header exactly matches domain observable",
        },
        # Domain delivers payload hash (Direct Evidence)
        {
            "src": "payload-stage.example.net",
            "tgt": hash_sha256,
            "type": "delivers-payload",
            "assoc": "DIRECT_EVIDENCE",
            "conf": 85.0,
            "evidence": "Payload download observation from stage dropper endpoint",
        },
    ]

    rel_count = 0
    for r_def in relationships_to_create:
        s_val = r_def["src"].lower()
        t_val = r_def["tgt"].lower()
        s_id = saved_indicator_ids.get(s_val)
        t_id = saved_indicator_ids.get(t_val)
        if s_id and t_id:
            db.save_relationship(
                source_id=s_id,
                target_id=t_id,
                relationship_type=r_def["type"],
                association_class=r_def["assoc"],
                confidence=r_def["conf"],
                description=r_def["evidence"],
                is_synthetic=True,
                is_public=True,
            )
            rel_count += 1

    print(f"✓ Created {rel_count} evidence-backed infrastructure relationships.")
    print("=" * 70)
    print("QA Seeding Completed Successfully!")
    print(f"Database File: {qa_db_path}")
    print("Run the application in QA mode with:")
    print('  $env:INTELGRAPH_ENV="qa"; python run.py dashboard')
    print("=" * 70)


if __name__ == "__main__":
    seed_manual_qa()
