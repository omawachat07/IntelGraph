"""
IntelGraph M10.1 — Database Quarantine & Public Data Protection Migration.
Scans data/intelgraph.db to quarantine synthetic, documentation (RFC 5737, RFC 3849, RFC 2606),
analyst-upload, and test-pack records from the public intelligence corpus, while strictly
preserving historical records for automated testing.
"""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from intelgraph.indicators.eligibility import is_indicator_eligible_for_public_corpus  # noqa: E402


def run_quarantine_migration(db_path: Path | None = None) -> dict[str, int]:
    target_path = db_path or (ROOT_DIR / "data" / "intelgraph.db")
    if not target_path.exists():
        print(f"Database file not found at: {target_path}")
        return {"total": 0, "quarantined": 0, "eligible_public": 0}

    print("=" * 70)
    print("IntelGraph M10.1 — Database Quarantine & Public Corpus Sanitization")
    print(f"Target Database: {target_path}")
    print("=" * 70)

    conn = sqlite3.connect(str(target_path))
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    # 1. Inspect all indicators
    indicators = cursor.execute("SELECT * FROM indicators").fetchall()
    total_indicators = len(indicators)
    quarantined_count = 0
    eligible_count = 0

    print(f"\n[Step 1] Inspecting {total_indicators} total indicator records...")

    for row in indicators:
        r_dict = dict(row)
        ind_id = r_dict["id"]
        val = r_dict["normalized_value"]

        # Fetch observations for this indicator
        obs_rows = cursor.execute("SELECT * FROM observations WHERE indicator_id = ?", (ind_id,)).fetchall()
        r_dict["observations"] = [dict(o) for o in obs_rows]

        is_eligible, reason = is_indicator_eligible_for_public_corpus(r_dict)

        if not is_eligible:
            quarantined_count += 1
            print(f"  [QUARANTINE] {r_dict['type']:8} | {val:42} | Reason: {reason}")
            cursor.execute(
                """
                UPDATE indicators
                SET is_public = 0,
                    is_synthetic = 1,
                    revocation_status = 'quarantined:test_data'
                WHERE id = ?
                """,
                (ind_id,),
            )
            # Quarantine attached observations
            cursor.execute(
                """
                UPDATE observations
                SET is_public = 0,
                    is_synthetic = 1
                WHERE indicator_id = ?
                """,
                (ind_id,),
            )
        else:
            eligible_count += 1
            print(f"  [ELIGIBLE]   {r_dict['type']:8} | {val:42}")

    # 2. Inspect relationships
    rels = cursor.execute("SELECT * FROM relationships").fetchall()
    print(f"\n[Step 2] Inspecting {len(rels)} relationships...")
    quarantined_rels = 0
    eligible_rels = 0

    for r in rels:
        rel_dict = dict(r)
        r_id = rel_dict["id"]
        src_id = rel_dict["source_indicator_id"]
        tgt_id = rel_dict["target_indicator_id"]

        # Check source and target eligibility
        src = cursor.execute(
            "SELECT is_public, is_synthetic, revocation_status FROM indicators WHERE id = ?", (src_id,)
        ).fetchone()
        tgt = cursor.execute(
            "SELECT is_public, is_synthetic, revocation_status FROM indicators WHERE id = ?", (tgt_id,)
        ).fetchone()

        src_ok = (
            src
            and src["is_public"] == 1
            and src["is_synthetic"] == 0
            and src["revocation_status"] != "quarantined:test_data"
        )
        tgt_ok = (
            tgt
            and tgt["is_public"] == 1
            and tgt["is_synthetic"] == 0
            and tgt["revocation_status"] != "quarantined:test_data"
        )

        if not src_ok or not tgt_ok or rel_dict.get("is_synthetic"):
            quarantined_rels += 1
            cursor.execute(
                "UPDATE relationships SET is_public = 0, is_synthetic = 1 WHERE id = ?",
                (r_id,),
            )
        else:
            eligible_rels += 1

    print(f"  ✓ Relationships: {quarantined_rels} quarantined, {eligible_rels} eligible public.")

    conn.commit()
    conn.close()

    print("\n" + "=" * 70)
    print("QUARANTINE MIGRATION COMPLETE:")
    print(f"  Total Indicators Examined: {total_indicators}")
    print(f"  Quarantined Indicators:    {quarantined_count}")
    print(f"  Remaining Public Verified: {eligible_count}")
    print("=" * 70)

    return {
        "total": total_indicators,
        "quarantined": quarantined_count,
        "eligible_public": eligible_count,
        "quarantined_rels": quarantined_rels,
        "eligible_rels": eligible_rels,
    }


if __name__ == "__main__":
    run_quarantine_migration()
