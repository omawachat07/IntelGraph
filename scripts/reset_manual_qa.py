"""
IntelGraph Manual QA Database Reset Utility (M10.2).
Safely deletes the isolated local QA database (data/intelgraph_qa.db).

SAFETY GUARANTEES:
- Strictly verifies that the file to be deleted is named 'intelgraph_qa.db'.
- Refuses to touch 'intelgraph.db' or any production/local database file.
"""

import sys
from pathlib import Path

# Ensure repository root is on sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from intelgraph.config import config  # noqa: E402


def reset_manual_qa():
    print("=" * 70)
    print("IntelGraph Manual QA Database Reset Utility (M10.2)")
    print("=" * 70)

    qa_db_path = config.qa_db_path.resolve()
    default_db_path = config.db_path.resolve()

    # Safety assertions
    if qa_db_path == default_db_path:
        print(f"[FATAL ERROR] Refusing reset: QA path matches production path ({qa_db_path})")
        sys.exit(1)

    if qa_db_path.name != "intelgraph_qa.db":
        print(f"[FATAL ERROR] Refusing reset: Target is not 'intelgraph_qa.db' ({qa_db_path.name})")
        sys.exit(1)

    print(f"Target QA Database: {qa_db_path}")

    removed = False
    if qa_db_path.exists():
        qa_db_path.unlink()
        print(f"✓ Deleted: {qa_db_path.name}")
        removed = True

    # Also clean any SQLite temporary journal files
    journal_path = qa_db_path.with_name("intelgraph_qa.db-journal")
    if journal_path.exists():
        journal_path.unlink()
        print(f"✓ Deleted: {journal_path.name}")
        removed = True

    wal_path = qa_db_path.with_name("intelgraph_qa.db-wal")
    if wal_path.exists():
        wal_path.unlink()
        print(f"✓ Deleted: {wal_path.name}")
        removed = True

    shm_path = qa_db_path.with_name("intelgraph_qa.db-shm")
    if shm_path.exists():
        shm_path.unlink()
        print(f"✓ Deleted: {shm_path.name}")
        removed = True

    if not removed:
        print("ℹ No QA database was present to reset.")

    print(f"✓ Production database untouched: {default_db_path}")
    print("=" * 70)
    print("QA Reset Complete.")
    print("=" * 70)


if __name__ == "__main__":
    reset_manual_qa()
