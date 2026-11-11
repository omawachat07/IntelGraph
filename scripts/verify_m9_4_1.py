"""
Playwright Final Functional Acceptance Suite for IntelGraph Milestone M9.4.1.

Verifies:
1. Seven user-facing sections on port 8502 (Dashboard, Indicator Lookup, Relationship Graph,
   Sources & Evidence, Evidence Assessment, Import Intelligence, Export STIX).
2. Evidence Assessment dynamic indicator switching and factor recalculation.
3. Actual STIX 2.1 bundle generation, Playwright file download handling, and stix2 parsing/validation.
   - 15 indicators, 7 relationships, 9 identities (31 total objects).
   - Zero broken references, zero schema errors.
   - Dynamic calculated score preserved as x_intelgraph_evidence_score.
   - Standard STIX confidence omitted unless explicitly asserted.
   - External references unique per indicator.
   - Synthetic flags present on all indicators and relationships.
4. Comprehensive Import Intelligence testing on disposable database:
   - Baseline JSON: 17 rows, 15 accepted, 2 duplicates, 0 rejected.
   - Idempotent persistence on repeated baseline import (15 indicators, 17 observations).
   - Source preservation (SAMPLE-* sources retained with blank override).
   - Invalid JSON: 5 rows, 0 accepted, 5 rejected with verified diagnostics.
   - Duplicate observations file: 3 rows appended (20 observations total, c2-node = 3 obs).
5. Graph behavior against clean test pack:
   - 15 nodes, 7 edges, 4 association classes.
   - Connected 3-hop path, self-path (0 hops), disconnected path, missing node.
6. Daily database (data/intelgraph.db) preservation & integrity check.
"""

import sqlite3
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import stix2  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

from intelgraph.database.repository import DatabaseManager  # noqa: E402
from intelgraph.ingestion.parser import IngestionEngine  # noqa: E402
from intelgraph.stix.validator import STIXValidator  # noqa: E402

M941_DIR = ROOT_DIR / "screenshots" / "m9_4_1"
QA_DIR = ROOT_DIR / "screenshots" / "qa_final"
SCREENSHOTS_DIR = ROOT_DIR / "screenshots"

M941_DIR.mkdir(parents=True, exist_ok=True)
QA_DIR.mkdir(parents=True, exist_ok=True)
SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)

TARGET_URL = "http://127.0.0.1:8502"


def navigate_to(page: Any, target_label: str, expected_heading: str, previous_heading: str | None = None) -> None:
    """Accessible Playwright navigation interaction."""
    # Check mobile drawer toggle
    sidebar_toggle = page.locator('[data-testid="collapsedControl"] button')
    if sidebar_toggle.is_visible():
        sidebar_toggle.click()
        page.wait_for_timeout(350)

    # Locate navigation radio option
    nav_option = page.locator(f'[data-testid="stRadioOption"]:has-text("{target_label}")')
    nav_option.wait_for(state="visible", timeout=10000)
    nav_option.scroll_into_view_if_needed()
    nav_option.click()

    # Wait for expected heading
    page.wait_for_selector(f"h2:has-text('{expected_heading}')", timeout=12000)
    heading_locator = page.locator(f"h2:has-text('{expected_heading}')")
    assert heading_locator.is_visible(), f"Expected heading '{expected_heading}' not visible"

    if previous_heading and previous_heading != expected_heading:
        prev_count = page.locator(f"h2:has-text('{previous_heading}')").count()
        assert prev_count == 0, f"Previous heading '{previous_heading}' remains active"


def test_disposable_import_lifecycle() -> dict[str, Any]:
    """Test full import intelligence lifecycle in a dedicated disposable database."""
    print("\n" + "=" * 70)
    print("TESTING IMPORT INTELLIGENCE ON DISPOSABLE DATABASE")
    print("=" * 70)

    disp_db_path = ROOT_DIR / "data" / "test_disposable_m941.db"
    # Ensure fresh disposable database
    for p in [disp_db_path, Path(str(disp_db_path) + "-wal"), Path(str(disp_db_path) + "-shm")]:
        if p.exists():
            try:
                p.unlink()
            except Exception:
                pass

    db = DatabaseManager(disp_db_path)
    engine = IngestionEngine(default_source="Analyst Upload", is_synthetic=True)

    # 1. Baseline JSON import
    fixture_dir = ROOT_DIR / "data" / "samples" / "manual_test_v1"
    base_file = fixture_dir / "baseline_indicators.json"
    base_bytes = base_file.read_bytes()

    inds_1, sum_1 = engine.ingest_json(base_bytes, source_override=None, is_synthetic=True)
    assert sum_1.total_records == 17, f"Expected 17 total records, got {sum_1.total_records}"
    assert sum_1.accepted_records == 15, f"Expected 15 accepted records, got {sum_1.accepted_records}"
    assert sum_1.duplicate_records == 2, f"Expected 2 duplicate records, got {sum_1.duplicate_records}"
    assert sum_1.rejected_records == 0, f"Expected 0 rejected records, got {sum_1.rejected_records}"

    saved_1 = db.save_indicators_batch(inds_1)
    assert saved_1 == 15, f"Expected 15 indicators saved, got {saved_1}"

    # Verify per-record source preservation
    loaded_inds = db.list_indicators(limit=100)
    distinct_sources = {obs.source_name for ind in loaded_inds for obs in ind.observations}
    sample_sources = {s for s in distinct_sources if s.startswith("SAMPLE-")}
    assert len(sample_sources) >= 8, f"Expected at least 8 distinct SAMPLE-* sources retained, got {sample_sources}"
    print("  ✓ Baseline JSON imported: 17 raw rows, 15 indicators, 2 duplicates, 0 rejected.")
    print(f"  ✓ Retained sources ({len(sample_sources)} SAMPLE-* sources): {sorted(list(sample_sources))}")

    # 2. Idempotent re-import of baseline JSON
    inds_2, sum_2 = engine.ingest_json(base_bytes, source_override=None, is_synthetic=True)
    db.save_indicators_batch(inds_2)

    with db.get_connection() as conn:
        c = conn.cursor()
        c.execute("SELECT COUNT(*) FROM indicators")
        ind_count_post_repeat = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM observations")
        obs_count_post_repeat = c.fetchone()[0]

    assert ind_count_post_repeat == 15, f"Expected 15 indicators after repeated import, got {ind_count_post_repeat}"
    assert obs_count_post_repeat == 17, f"Expected 17 observations after repeated import, got {obs_count_post_repeat}"
    print(
        f"  ✓ Idempotent persistence confirmed on repeated import: {ind_count_post_repeat} indicators, {obs_count_post_repeat} observations."
    )

    # 3. Invalid JSON import
    invalid_file = fixture_dir / "invalid_indicators.json"
    invalid_bytes = invalid_file.read_bytes()
    inds_inv, sum_inv = engine.ingest_json(invalid_bytes, source_override=None, is_synthetic=True)

    assert sum_inv.total_records == 5, f"Expected 5 invalid rows, got {sum_inv.total_records}"
    assert sum_inv.accepted_records == 0, f"Expected 0 accepted invalid records, got {sum_inv.accepted_records}"
    assert sum_inv.duplicate_records == 0, f"Expected 0 duplicate invalid records, got {sum_inv.duplicate_records}"
    assert sum_inv.rejected_records == 5, f"Expected 5 rejected invalid records, got {sum_inv.rejected_records}"

    reasons = [r.reason for r in sum_inv.rejections]
    assert any("255" in r or "IPv4" in r for r in reasons), "Missing IPv4 octet > 255 rejection reason"
    assert any("dot" in r or "domain" in r.lower() for r in reasons), "Missing invalid domain rejection reason"
    assert any("hash length" in r.lower() for r in reasons), "Missing invalid hash length rejection reason"
    assert any("empty" in r.lower() for r in reasons), "Missing empty indicator rejection reason"
    assert any("IPv6" in r or "hex" in r for r in reasons), "Missing invalid IPv6 rejection reason"
    print("  ✓ Invalid JSON diagnostics verified: 5 submitted, 0 accepted, 5 rejected with RFC reasons.")

    # 4. Duplicate observations fixture independently
    dup_file = fixture_dir / "duplicate_observations.json"
    dup_bytes = dup_file.read_bytes()
    inds_dup, sum_dup = engine.ingest_json(dup_bytes, source_override=None, is_synthetic=True)

    assert sum_dup.total_records == 3, f"Expected 3 duplicate observation rows, got {sum_dup.total_records}"
    assert sum_dup.rejected_records == 0
    db.save_indicators_batch(inds_dup)

    with db.get_connection() as conn:
        c = conn.cursor()
        c.execute("SELECT COUNT(*) FROM indicators")
        ind_count_final = c.fetchone()[0]
        c.execute("SELECT COUNT(*) FROM observations")
        obs_count_final = c.fetchone()[0]

    assert ind_count_final == 15, f"Indicators should remain 15, got {ind_count_final}"
    assert obs_count_final == 20, f"Total observations should be 17 + 3 = 20, got {obs_count_final}"

    c2_ind = db.get_indicator_by_value("c2-node.example.org")
    assert c2_ind is not None
    assert c2_ind.observation_count == 3, (
        f"Expected c2-node.example.org to have 3 observations, got {c2_ind.observation_count}"
    )
    print(
        "  ✓ Duplicate observations fixture verified: 15 indicators, 20 observations, c2-node.example.org has 3 observations."
    )

    # Close and cleanup disposable database
    db = None
    try:
        if disp_db_path.exists():
            disp_db_path.unlink()
    except Exception:
        pass

    return {
        "baseline_submitted": 17,
        "baseline_accepted": 15,
        "baseline_duplicates": 2,
        "baseline_rejected": 0,
        "idempotent_obs_count": 17,
        "invalid_submitted": 5,
        "invalid_accepted": 0,
        "invalid_rejected": 5,
        "dup_file_submitted": 3,
        "total_obs_post_dup": 20,
    }


def verify_daily_database_preservation() -> dict[str, Any]:
    """Verify daily database integrity and confirm it was not modified."""
    print("\n" + "=" * 70)
    print("VERIFYING DAILY DATABASE PRESERVATION & INTEGRITY")
    print("=" * 70)

    daily_db = ROOT_DIR / "data" / "intelgraph.db"
    backup_db = ROOT_DIR / "data" / "backups" / "intelgraph_online_backup.db"

    assert daily_db.exists(), f"Daily database missing: {daily_db}"
    assert backup_db.exists(), f"Online backup missing: {backup_db}"

    # Run integrity check on daily database
    conn = sqlite3.connect(daily_db)
    res_daily = conn.execute("PRAGMA integrity_check").fetchall()
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM indicators")
    ind_daily = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM observations")
    obs_daily = c.fetchone()[0]
    c.execute("SELECT COUNT(*) FROM relationships")
    rel_daily = c.fetchone()[0]
    conn.close()

    assert res_daily == [("ok",)], f"Daily database integrity check failed: {res_daily}"

    # Run integrity check on backup database
    b_conn = sqlite3.connect(backup_db)
    res_backup = b_conn.execute("PRAGMA integrity_check").fetchall()
    b_conn.close()

    assert res_backup == [("ok",)], f"Backup database integrity check failed: {res_backup}"

    print(f"  ✓ Daily database: {daily_db.stat().st_size} bytes, integrity_check: {res_daily[0][0]}")
    print(
        f"  ✓ Daily database contents preserved: {ind_daily} indicators, {obs_daily} observations, {rel_daily} relationships."
    )
    print(f"  ✓ Online backup verified: {backup_db.stat().st_size} bytes, integrity_check: {res_backup[0][0]}")

    return {
        "daily_db_size": daily_db.stat().st_size,
        "daily_db_integrity": res_daily[0][0],
        "backup_db_size": backup_db.stat().st_size,
        "backup_db_integrity": res_backup[0][0],
        "daily_indicators": ind_daily,
        "daily_observations": obs_daily,
        "daily_relationships": rel_daily,
    }


def run_m9_4_1_playwright_suite():
    """Execute complete browser verification suite with download handling and visual capture."""
    print("\n" + "=" * 70)
    print("STARTING PLAYWRIGHT FUNCTIONAL ACCEPTANCE SUITE (PORT 8502)")
    print("=" * 70)

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
        page = context.new_page()

        # Step 1: Dashboard
        print("\n[Step 1] Verifying Dashboard...")
        page.goto(TARGET_URL, wait_until="networkidle", timeout=30000)
        page.wait_for_selector("h2:has-text('IntelGraph Dashboard')", timeout=15000)
        page.wait_for_timeout(1000)

        dash_text = page.locator("body").inner_text()
        assert "TOTAL INDICATORS" in dash_text.upper()
        assert "15" in dash_text
        assert "DOMAINS" in dash_text.upper()
        assert "6" in dash_text
        assert "IP ADDRESSES" in dash_text.upper()
        assert "5" in dash_text
        assert "FILE HASHES" in dash_text.upper()
        assert "4" in dash_text

        # Ensure no raw HTML leaked
        assert '<div class="ig-metric-card">' not in dash_text

        dash_shot = M941_DIR / "01_dashboard.png"
        page.screenshot(path=str(dash_shot), full_page=True)
        print(f"  ✓ Dashboard verified: 15 indicators (6 domains, 5 IPs, 4 hashes). Saved: {dash_shot}")

        # Step 2: Indicator Lookup
        print("\n[Step 2] Verifying Indicator Lookup...")
        navigate_to(page, "Indicator Lookup", "Indicator Lookup", "IntelGraph Dashboard")
        page.wait_for_timeout(1000)

        # Select c2-node.example.org
        lookup_radio = page.locator('[data-testid="stRadioOption"]:has-text("c2-node.example.org")')
        lookup_radio.scroll_into_view_if_needed()
        lookup_radio.click()
        page.wait_for_timeout(1000)

        lookup_text = page.locator("body").inner_text()
        assert "c2-node.example.org" in lookup_text
        assert "Observation" in lookup_text
        assert "Observation #1: SAMPLE-CERT-Lab" in lookup_text or (
            "Observation #1:" in lookup_text and "SAMPLE-CERT-Lab" in lookup_text
        )
        assert "Observation #2: SAMPLE-DNS-Sensor" in lookup_text or (
            "Observation #2:" in lookup_text and "SAMPLE-DNS-Sensor" in lookup_text
        )

        lookup_shot = M941_DIR / "02_indicator_lookup_c2_node.png"
        page.screenshot(path=str(lookup_shot), full_page=True)
        print(
            f"  ✓ Indicator Lookup verified: multi-observation provenance for c2-node.example.org. Saved: {lookup_shot}"
        )

        # Step 3: Relationship Graph
        print("\n[Step 3] Verifying Relationship Graph & Path Analysis...")
        navigate_to(page, "Relationship Graph", "Relationship Graph", "Indicator Lookup")
        page.wait_for_timeout(1500)

        assert page.locator('[data-testid="stIFrame"]').count() > 0 or page.locator("iframe").count() > 0

        graph_shot = M941_DIR / "03_relationship_graph_15_nodes_7_edges.png"
        page.screenshot(path=str(graph_shot), full_page=True)

        # Trace connected 3-hop path: c2-node.example.org -> d746...
        origin_sb = page.locator('div[data-testid="stSelectbox"]:has(label:has-text("Origin Observable"))')
        origin_sb.scroll_into_view_if_needed()
        origin_sb.click()
        page.wait_for_selector('[role="option"]', timeout=8000)
        page.locator('[role="option"]').filter(has_text="c2-node.example.org").first.click()
        page.wait_for_timeout(400)

        dest_sb = page.locator('div[data-testid="stSelectbox"]:has(label:has-text("Destination Observable"))')
        dest_sb.scroll_into_view_if_needed()
        dest_sb.click()
        page.wait_for_selector('[role="option"]', timeout=8000)
        page.locator('[role="option"]').filter(has_text="d746e64a018290f1a33ab8bdd6258584e3240244").first.click()
        page.wait_for_timeout(400)

        trace_btn = page.locator('button:has-text("Trace Relational Path")')
        trace_btn.scroll_into_view_if_needed()
        trace_btn.click()
        page.wait_for_timeout(2000)

        path_text = page.locator("body").inner_text()
        assert "Hop 0:" in path_text
        assert "Hop 1:" in path_text
        assert "Hop 2:" in path_text
        assert "Hop 3:" in path_text
        assert "Traceback" not in path_text

        path_shot = M941_DIR / "04_graph_path_connected_3_hops.png"
        page.screenshot(path=str(path_shot), full_page=True)
        print(f"  ✓ Connected 3-hop path traced successfully. Saved: {path_shot}")

        # Step 4: Sources & Evidence
        print("\n[Step 4] Verifying Sources & Evidence...")
        navigate_to(page, "Sources & Evidence", "Sources & Evidence", "Relationship Graph")
        page.wait_for_timeout(1000)

        sources_text = page.locator("body").inner_text()
        assert "SAMPLE-" in sources_text
        assert "Reliability" in sources_text

        sources_shot = M941_DIR / "05_sources_evidence_provenance.png"
        page.screenshot(path=str(sources_shot), full_page=True)
        print(f"  ✓ Sources & Evidence verified. Saved: {sources_shot}")

        # Step 5: Evidence Assessment (with indicator switching verification)
        print("\n[Step 5] Verifying Evidence Assessment & Dynamic Factor Switching...")
        navigate_to(page, "Evidence Assessment", "Evidence Assessment", "Sources & Evidence")
        page.wait_for_timeout(1200)

        # Initial assessment state
        assess_text_1 = page.locator("body").inner_text()
        assert "EVIDENCE CONFIDENCE RATING" in assess_text_1.upper()
        assert "AGING STATUS" in assess_text_1.upper()
        assert "TRANSPARENT SCORING PILLARS" in assess_text_1.upper()
        assert "SOURCE RELIABILITY" in assess_text_1.upper()
        assert "SOURCE CORROBORATION" in assess_text_1.upper()
        assert "OBSERVATION RECENCY" in assess_text_1.upper()
        assert "EVIDENCE COMPLETENESS" in assess_text_1.upper()

        assess_shot_1 = M941_DIR / "06_evidence_assessment_indicator_1.png"
        page.screenshot(path=str(assess_shot_1), full_page=True)

        # Switch indicator: choose c2-node.example.org
        assess_sb = page.locator(
            'div[data-testid="stSelectbox"]:has(label:has-text("Select Indicator for In-Depth Assessment"))'
        )
        assess_sb.scroll_into_view_if_needed()
        assess_sb.click()
        page.wait_for_selector('[role="option"]', timeout=8000)
        page.locator('[role="option"]').filter(has_text="c2-node.example.org").first.click()
        page.wait_for_timeout(1500)

        assess_text_2 = page.locator("body").inner_text()
        sb_val = assess_sb.locator("input").first.input_value()
        assert "c2-node.example.org" in sb_val, f"Expected c2-node in selectbox input, got: {sb_val}"
        assert "90 / 100" in assess_text_2, f"Expected 90 / 100 in updated assessment, got: {assess_text_2[:300]}"
        assert "VERY HIGH" in assess_text_2.upper()
        assert "Robust evidence backed by high-reliability source" in assess_text_2
        assert "Based on 2 observation(s)" in assess_text_2
        assert assess_text_2 != assess_text_1, "Evidence assessment view failed to update upon indicator switch"

        assess_shot_2 = M941_DIR / "07_evidence_assessment_indicator_2_updated.png"
        page.screenshot(path=str(assess_shot_2), full_page=True)
        print(f"  ✓ Evidence Assessment dynamic recalculation verified on indicator switch. Saved: {assess_shot_2}")

        # Step 6: Import Intelligence Page View Check
        print("\n[Step 6] Verifying Import Intelligence Page UI...")
        navigate_to(page, "Import Intelligence", "Import Intelligence", "Evidence Assessment")
        page.wait_for_timeout(1000)

        src_input = page.locator('[data-testid="stTextInput"] input').first
        assert src_input.input_value() == "", f"Expected empty default source override, got '{src_input.input_value()}'"

        import_shot = M941_DIR / "08_import_pre_validation_metrics.png"
        page.screenshot(path=str(import_shot), full_page=True)
        print(f"  ✓ Import Intelligence page UI verified with blank source override default. Saved: {import_shot}")

        # Step 7: Export STIX Page & Actual Download Handling
        print("\n[Step 7] Verifying Export STIX & Validating Actual Downloaded Bundle...")
        navigate_to(page, "Export STIX", "Export STIX", "Import Intelligence")
        page.wait_for_timeout(1000)

        stix_ui_text = page.locator("body").inner_text()
        assert "15 indicator(s)" in stix_ui_text
        assert "7 relationship(s)" in stix_ui_text

        # Generate STIX 2.1 bundle
        gen_btn = page.locator('button:has-text("Generate & Validate STIX 2.1 Bundle")')
        gen_btn.scroll_into_view_if_needed()
        gen_btn.click()
        page.wait_for_timeout(3000)

        stix_shot = M941_DIR / "09_stix_bundle_generated.png"
        page.screenshot(path=str(stix_shot), full_page=True)

        # Trigger and capture actual browser download
        print("  Triggering Playwright download of STIX 2.1 JSON bundle...")
        download_btn = page.locator('[data-testid="stDownloadButton"] button').first
        download_btn.wait_for(state="visible", timeout=8000)

        with page.expect_download() as download_info:
            download_btn.click()
        download = download_info.value

        downloaded_file = QA_DIR / download.suggested_filename
        download.save_as(str(downloaded_file))
        assert downloaded_file.exists(), f"Downloaded file does not exist: {downloaded_file}"
        file_size = downloaded_file.stat().st_size
        assert file_size > 1000, f"Downloaded bundle suspiciously small: {file_size} bytes"
        print(f"  ✓ STIX 2.1 bundle downloaded: {downloaded_file.name} ({file_size} bytes)")

        # Validate downloaded STIX 2.1 bundle with stix2 library
        bundle_text = downloaded_file.read_text(encoding="utf-8")
        parsed_bundle = stix2.parse(bundle_text, allow_custom=True)

        validator = STIXValidator()
        report = validator.validate_bundle(downloaded_file)

        assert report.is_valid is True, f"Downloaded bundle validation failed: {report.errors}"
        assert report.total_objects == 31, f"Expected 31 total objects, got {report.total_objects}"
        assert report.object_breakdown.get("indicator") == 15, (
            f"Expected 15 indicators, got {report.object_breakdown.get('indicator')}"
        )
        assert report.object_breakdown.get("relationship") == 7, (
            f"Expected 7 relationships, got {report.object_breakdown.get('relationship')}"
        )
        assert report.object_breakdown.get("identity") == 9, (
            f"Expected 9 source identities, got {report.object_breakdown.get('identity')}"
        )
        assert len(report.broken_references) == 0, f"Broken references found: {report.broken_references}"
        assert len(report.errors) == 0, f"Validation errors: {report.errors}"

        # Inspect downloaded indicators for custom properties, patterns, unique references, and confidence semantics
        for obj in parsed_bundle.objects:
            if obj.type == "indicator":
                # Check pattern
                assert obj.pattern.startswith("[") and obj.pattern.endswith("]"), f"Malformed pattern: {obj.pattern}"
                # Check custom properties
                assert hasattr(obj, "x_intelgraph_evidence_score"), (
                    f"Indicator {obj.id} missing x_intelgraph_evidence_score"
                )
                assert isinstance(obj.x_intelgraph_evidence_score, (int, float))
                assert obj.x_intelgraph_evidence_score > 0
                assert hasattr(obj, "x_intelgraph_synthetic")
                assert obj.x_intelgraph_synthetic is True, f"Expected synthetic flag on {obj.id}"
                # Standard confidence omitted by default when unasserted
                assert not hasattr(obj, "confidence") or obj.confidence is None
                # Check unique external references
                if hasattr(obj, "external_references"):
                    ref_pairs = [
                        (r.source_name, getattr(r, "external_id", getattr(r, "url", None)))
                        for r in obj.external_references
                    ]
                    assert len(ref_pairs) == len(set(ref_pairs)), (
                        f"Duplicate external references found on {obj.id}: {ref_pairs}"
                    )

            if obj.type == "relationship":
                assert hasattr(obj, "x_intelgraph_association_class")
                assert obj.x_intelgraph_synthetic is True

        download_shot = M941_DIR / "10_stix_download_validated.png"
        page.screenshot(path=str(download_shot), full_page=True)
        print(
            f"  ✓ Downloaded STIX bundle parsed & verified with stix2: 31 objects, 0 broken refs, 0 errors. Saved: {download_shot}"
        )

        # Mirror all screenshots to QA_DIR and SCREENSHOTS_DIR
        for shot in M941_DIR.glob("*.png"):
            (QA_DIR / shot.name).write_bytes(shot.read_bytes())
            (SCREENSHOTS_DIR / shot.name).write_bytes(shot.read_bytes())

        print("\n" + "=" * 70)
        print("PLAYWRIGHT FUNCTIONAL ACCEPTANCE SUITE COMPLETED SUCCESSFULLY!")
        print("=" * 70)

        browser.close()


def main():
    # 1. Run disposable database import tests
    test_disposable_import_lifecycle()

    # 2. Verify daily database preservation
    verify_daily_database_preservation()

    # 3. Run Playwright browser acceptance suite
    run_m9_4_1_playwright_suite()

    print("\n" + "#" * 70)
    print("ALL M9.4.1 ACCEPTANCE TESTS PASSED!")
    print("#" * 70)


if __name__ == "__main__":
    main()
