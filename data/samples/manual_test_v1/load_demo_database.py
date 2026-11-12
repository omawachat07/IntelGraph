"""Create a separate IntelGraph manual-test DB; never touches data/intelgraph.db."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path


def main() -> int:
    repo_root = Path(__file__).resolve().parents[3]
    data_root = (repo_root / "data").resolve()
    parser = argparse.ArgumentParser(description="Load synthetic IntelGraph manual QA data.")
    parser.add_argument("--db-path", default="data/intelgraph_manual_test.db")
    parser.add_argument(
        "--reset", action="store_true", help="Replace only the named manual-test DB and SQLite sidecars."
    )
    args = parser.parse_args()
    db_path = Path(args.db_path)
    db_path = (repo_root / db_path).resolve() if not db_path.is_absolute() else db_path.resolve()
    if data_root not in db_path.parents or db_path.suffix.lower() not in {".db", ".sqlite", ".sqlite3"}:
        raise SystemExit(f"Refusing unsafe database path: {db_path}. It must be under {data_root}.")
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        if not args.reset:
            raise SystemExit(f"{db_path} exists. Inspect it or pass --reset to replace this manual-test database.")
        for p in (db_path, Path(str(db_path) + "-wal"), Path(str(db_path) + "-shm")):
            if p.exists():
                p.unlink()
    os.environ["INTELGRAPH_DB_PATH"] = str(db_path)
    sys.path.insert(0, str(repo_root))
    from intelgraph.database.repository import DatabaseManager
    from intelgraph.ingestion.parser import IngestionEngine

    fixture_dir = Path(__file__).resolve().parent
    db = DatabaseManager(db_path=db_path)
    engine = IngestionEngine(default_source="SAMPLE-Manual-QA", is_synthetic=True)
    indicators, summary = engine.ingest_json((fixture_dir / "baseline_indicators.json").read_bytes(), is_synthetic=True)
    if summary.rejected_records:
        raise SystemExit(f"Baseline fixture unexpectedly rejected {summary.rejected_records} rows.")
    db.save_indicators_batch(indicators)
    db.log_import(summary, filename="baseline_indicators.json")
    rels = json.loads((fixture_dir / "relationships.json").read_text(encoding="utf-8"))
    for rel in rels:
        src = db.get_indicator_by_value(rel["source_val"])
        tgt = db.get_indicator_by_value(rel["target_val"])
        if src is None or tgt is None:
            raise SystemExit(f"Missing relationship endpoint: {rel['source_val']} -> {rel['target_val']}")
        db.save_relationship(
            src.id,
            tgt.id,
            rel["relationship_type"],
            rel.get("description"),
            float(rel.get("confidence", 50)),
            rel.get("association_class", "LEGACY_UNVERIFIED"),
            rel.get("source_ref"),
            True,
        )
    loaded = db.list_indicators(limit=1000, include_synthetic=True)
    loaded_rels = db.get_relationships(include_synthetic=True)
    if (
        len(loaded) != summary.accepted_records
        or len(loaded_rels) != len(rels)
        or any(not x.is_synthetic for x in loaded)
    ):
        raise SystemExit("Demo database verification failed; inspect the reported counts before use.")
    print("IntelGraph manual-test database created and verified.")
    print(f"Database: {db_path}")
    print(
        f"Unique indicators: {len(loaded)} | Raw rows: {summary.total_records} | Duplicate rows: {summary.duplicate_records} | Rejected: {summary.rejected_records}"
    )
    print(f"Synthetic relationships: {len(loaded_rels)}")
    print("Production database modified: NO")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
