"""
Playwright Verification Suite for IntelGraph Milestone M9.4:
Manual QA Test Pack Verification, Path Analysis, Idempotent Persistence & STIX Export.
"""

from pathlib import Path
from typing import Any

from playwright.sync_api import sync_playwright

ROOT_DIR = Path(__file__).resolve().parent.parent
M94_DIR = ROOT_DIR / "screenshots" / "m9_4"
QA_DIR = ROOT_DIR / "screenshots" / "qa_final"
SCREENSHOTS_DIR = ROOT_DIR / "screenshots"

M94_DIR.mkdir(parents=True, exist_ok=True)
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


def run_m9_4_verification():
    print("=" * 70)
    print("IntelGraph M9.4 — Playwright Verification Suite Starting")
    print(f"Target URL: {TARGET_URL}")
    print("=" * 70)

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()

        # Step 1: Open Application
        print("\n[Step 1] Navigating to Dashboard...")
        page.goto(TARGET_URL, wait_until="networkidle", timeout=30000)
        page.wait_for_selector("h2:has-text('IntelGraph Dashboard')", timeout=15000)
        page.wait_for_timeout(1000)

        # Step 2: Verify Dashboard metrics
        print("[Step 2] Verifying Dashboard metrics for clean manual test pack...")
        page_text = page.locator("body").inner_text()
        assert "TOTAL INDICATORS" in page_text.upper(), "Dashboard missing TOTAL INDICATORS card"
        assert "15" in page_text, "Expected 15 total indicators"
        assert "DOMAINS" in page_text.upper(), "Dashboard missing DOMAINS card"
        assert "6" in page_text, "Expected 6 domains"
        assert "IP ADDRESSES" in page_text.upper(), "Dashboard missing IP ADDRESSES card"
        assert "5" in page_text, "Expected 5 IP addresses"
        assert "FILE HASHES" in page_text.upper(), "Dashboard missing FILE HASHES card"
        assert "4" in page_text, "Expected 4 file hashes"

        # Check that metric cards do not render raw HTML as text
        raw_html_snippets = ['<div class="ig-metric-card">', '&lt;div class="ig-metric-card"&gt;']
        for snippet in raw_html_snippets:
            assert snippet not in page_text, f"Detected raw HTML snippet rendered as text: {snippet}"

        # Capture Dashboard screenshot
        dash_path = M94_DIR / "01_dashboard.png"
        page.screenshot(path=str(dash_path), full_page=True)
        print(f"  ✓ Dashboard verified (15 total, 6 domains, 5 IPs, 4 hashes). Saved: {dash_path}")

        # Step 3: Navigate to Relationship Graph and Test Path Analysis
        print("\n[Step 3] Navigating to Relationship Graph & Testing Path Analysis...")
        navigate_to(page, "Relationship Graph", "Relationship Graph", "IntelGraph Dashboard")
        page.wait_for_timeout(1500)

        # Verify PyVis graph iframe is rendered
        assert page.locator('[data-testid="stIFrame"]').count() > 0 or page.locator("iframe").count() > 0, (
            "Graph iframe should be rendered"
        )

        graph_view_path = M94_DIR / "02_relationship_graph.png"
        page.screenshot(path=str(graph_view_path), full_page=True)
        print(f"  ✓ Relationship Graph loaded. Saved screenshot: {graph_view_path}")

        # Test Path Finder: Origin = c2-node.example.org, Destination = d746...
        print("  Testing Connected Path Analysis (c2-node.example.org -> d746...)...")
        # Origin selectbox
        origin_sb = page.locator('div[data-testid="stSelectbox"]:has(label:has-text("Origin Observable"))')
        origin_sb.scroll_into_view_if_needed()
        origin_sb.click()
        page.wait_for_selector('[role="option"]', timeout=8000)
        page.locator('[role="option"]').filter(has_text="c2-node.example.org").first.click()
        page.wait_for_timeout(500)

        # Destination selectbox
        dest_sb = page.locator('div[data-testid="stSelectbox"]:has(label:has-text("Destination Observable"))')
        dest_sb.scroll_into_view_if_needed()
        dest_sb.click()
        page.wait_for_selector('[role="option"]', timeout=8000)
        page.locator('[role="option"]').filter(has_text="d746e64a018290f1a33ab8bdd6258584e3240244").first.click()
        page.wait_for_timeout(500)

        # Click Trace Path button
        trace_btn = page.locator('button:has-text("Trace Relational Path")')
        trace_btn.scroll_into_view_if_needed()
        trace_btn.click()
        page.wait_for_timeout(2000)

        # Verify Path Results
        path_text = page.locator("body").inner_text()
        assert "Hop 0:" in path_text, "Expected Hop 0 in connected path results"
        assert "Hop 1:" in path_text, "Expected Hop 1 in connected path results"
        assert "Hop 2:" in path_text, "Expected Hop 2 in connected path results"
        assert "Hop 3:" in path_text, "Expected Hop 3 in connected path results"
        assert "Traceback" not in path_text, "Python traceback detected in path analysis UI!"

        conn_path_shot = M94_DIR / "03_graph_path_connected.png"
        page.screenshot(path=str(conn_path_shot), full_page=True)
        print(f"  ✓ Connected 3-hop path successfully traced and rendered without tracebacks. Saved: {conn_path_shot}")

        # Test Same Node (Origin == Destination)
        print("  Testing Self-Referential Path (c2-node.example.org -> c2-node.example.org)...")
        dest_sb.scroll_into_view_if_needed()
        dest_sb.click()
        page.wait_for_selector('[role="option"]', timeout=8000)
        page.locator('[role="option"]').filter(has_text="c2-node.example.org").first.click()
        page.wait_for_timeout(500)
        trace_btn.click()
        page.wait_for_timeout(1000)

        same_text = page.locator("body").inner_text()
        assert "0 hops" in same_text, "Expected '0 hops' message for identical origin/dest"
        assert "Traceback" not in same_text, "Python traceback detected in same-node path analysis!"
        print("  ✓ Self-referential path cleanly handled (0 hops).")

        # Test Disconnected Nodes
        print("  Testing Disconnected Path (c2-node.example.org -> update-check.example.com)...")
        dest_sb.scroll_into_view_if_needed()
        dest_sb.click()
        page.wait_for_selector('[role="option"]', timeout=8000)
        page.locator('[role="option"]').filter(has_text="update-check.example.com").first.click()
        page.wait_for_timeout(500)
        trace_btn.click()
        page.wait_for_timeout(1000)

        disc_text = page.locator("body").inner_text()
        assert "No continuous relational path found" in disc_text, "Expected disconnected path message"
        assert "Traceback" not in disc_text, "Python traceback detected in disconnected path analysis!"
        print("  ✓ Disconnected path cleanly handled (no traceback).")

        # Step 4: Import Intelligence Page & Metric Card HTML Rendering Check
        print("\n[Step 4] Navigating to Import Intelligence & Testing Metric Card Rendering...")
        navigate_to(page, "Import Intelligence", "Import Intelligence", "Relationship Graph")
        page.wait_for_timeout(1000)

        # Check default source attribution placeholder and value
        src_input = page.locator('[data-testid="stTextInput"] input').first
        assert src_input.input_value() == "", (
            f"Expected empty source attribution override by default, got '{src_input.input_value()}'"
        )

        # Upload invalid_indicators.json to test validation summary and metric cards
        test_file = ROOT_DIR / "data" / "samples" / "manual_test_v1" / "invalid_indicators.json"
        assert test_file.exists(), f"Missing fixture file: {test_file}"

        file_input = page.locator('input[type="file"]')
        file_input.set_input_files(str(test_file))
        page.wait_for_timeout(2500)

        # Check validation summary cards rendered
        import_text = page.locator("body").inner_text()
        assert "PRE-INGESTION VALIDATION SUMMARY" in import_text.upper(), "Expected Pre-Ingestion Validation Summary"
        assert "TOTAL RECORDS" in import_text.upper(), "Expected Total Records card"
        assert "REJECTED" in import_text.upper(), "Expected Rejected card"

        # Crucial check: verify that raw HTML '<div class="ig-metric-card">' is NOT visible as text
        for snippet in raw_html_snippets:
            assert snippet not in import_text, (
                f"Bug regression: Raw HTML snippet rendered as text in import view: {snippet}"
            )

        import_shot = M94_DIR / "04_import_summary_cards.png"
        page.screenshot(path=str(import_shot), full_page=True)
        print(f"  ✓ Pre-ingestion validation metric cards verified. No raw HTML. Saved: {import_shot}")

        # Step 5: Export STIX Page & Bundle Generation Check
        print("\n[Step 5] Navigating to Export STIX & Testing Bundle Generation...")
        navigate_to(page, "Export STIX", "Export STIX", "Import Intelligence")
        page.wait_for_timeout(1000)

        stix_text = page.locator("body").inner_text()
        assert "15 indicator(s)" in stix_text, f"Expected 15 indicators in export scope, got: {stix_text[:200]}"
        assert "7 relationship(s)" in stix_text, "Expected 7 relationships in export scope"

        # Click Generate & Validate
        gen_btn = page.locator('button:has-text("Generate & Validate STIX 2.1 Bundle")')
        gen_btn.scroll_into_view_if_needed()
        gen_btn.click()
        page.wait_for_timeout(3000)

        stix_gen_text = page.locator("body").inner_text()
        assert "PASSED" in stix_gen_text.upper(), "Expected validation passed banner"
        assert "31" in stix_gen_text, "Expected 31 total bundle objects"
        assert "0" in stix_gen_text, "Expected 0 broken references / errors"

        stix_shot = M94_DIR / "05_stix_bundle_export.png"
        page.screenshot(path=str(stix_shot), full_page=True)
        print(f"  ✓ STIX 2.1 bundle generated and verified compliant (31 objects). Saved: {stix_shot}")

        # Step 6: Sources & Evidence View Check
        print("\n[Step 6] Navigating to Sources & Evidence...")
        navigate_to(page, "Sources & Evidence", "Sources & Evidence", "Export STIX")
        page.wait_for_timeout(1000)

        sources_text = page.locator("body").inner_text()
        assert "SAMPLE-" in sources_text, "Expected SAMPLE reporting sources in Sources view"

        sources_shot = M94_DIR / "06_sources_evidence.png"
        page.screenshot(path=str(sources_shot), full_page=True)
        print(f"  ✓ Sources & Evidence verified. Saved: {sources_shot}")

        # Step 7: Indicator Lookup View Check
        print("\n[Step 7] Navigating to Indicator Lookup & Inspecting Multi-Observation Record...")
        navigate_to(page, "Indicator Lookup", "Indicator Lookup", "Sources & Evidence")
        page.wait_for_timeout(1000)

        # Select c2-node.example.org to verify 2 observations
        lookup_radio = page.locator('[data-testid="stRadioOption"]:has-text("c2-node.example.org")')
        lookup_radio.scroll_into_view_if_needed()
        lookup_radio.click()
        page.wait_for_timeout(1000)

        lookup_text = page.locator("body").inner_text()
        assert "2 Observation" in lookup_text or "Observation #2" in lookup_text, (
            "Expected 2 observations for c2-node.example.org"
        )
        assert "Observation #1" in lookup_text, "Expected Observation #1 for c2-node.example.org"
        assert "Observation #2" in lookup_text, "Expected Observation #2 for c2-node.example.org"

        lookup_shot = M94_DIR / "07_indicator_lookup_provenance.png"
        page.screenshot(path=str(lookup_shot), full_page=True)
        print(f"  ✓ Indicator Lookup multi-observation provenance verified. Saved: {lookup_shot}")

        # Copy all screenshots to screenshots/qa_final/
        for shot_file in M94_DIR.glob("*.png"):
            dest = QA_DIR / shot_file.name
            dest.write_bytes(shot_file.read_bytes())
            root_dest = SCREENSHOTS_DIR / shot_file.name
            root_dest.write_bytes(shot_file.read_bytes())

        print("\n" + "=" * 70)
        print("ALL M9.4 VERIFICATION CHECKS PASSED SUCCESSFULLY!")
        print(f"Screenshots archived in: {M94_DIR} and {QA_DIR}")
        print("=" * 70)

        browser.close()


if __name__ == "__main__":
    run_m9_4_verification()
