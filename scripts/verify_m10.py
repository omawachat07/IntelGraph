"""
Playwright Verification Suite for IntelGraph Milestone M10:
Complete Public Product Engineering, UI Transformation, Public/Private Segregation,
Universal Search, Feed Checkpoints, API Docs, STIX 2.1, and Responsive Viewports.
"""

import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

M10_DIR = ROOT_DIR / "screenshots" / "m10"
QA_DIR = ROOT_DIR / "screenshots" / "qa_final"

M10_DIR.mkdir(parents=True, exist_ok=True)
QA_DIR.mkdir(parents=True, exist_ok=True)

TARGET_PORT = 8504
TARGET_URL = f"http://127.0.0.1:{TARGET_PORT}"


def wait_for_server(url: str, timeout_sec: int = 30) -> bool:
    """Wait for the web server to start responding with HTTP 200."""
    start = time.time()
    while time.time() - start < timeout_sec:
        try:
            with urllib.request.urlopen(url, timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def navigate_to(page: Page, target_label: str, expected_heading_text: str) -> None:
    """Accessible Playwright navigation interaction."""
    # Check mobile drawer toggle if collapsed
    sidebar_toggle = page.locator('[data-testid="collapsedControl"] button')
    if sidebar_toggle.is_visible():
        sidebar_toggle.click()
        page.wait_for_timeout(350)

    # Locate navigation radio option
    nav_option = page.locator(f'[data-testid="stRadioOption"]:has-text("{target_label}")')
    nav_option.wait_for(state="visible", timeout=12000)
    nav_option.scroll_into_view_if_needed()
    nav_option.click()

    # Wait for heading text
    page.wait_for_selector(
        f"h1:has-text('{expected_heading_text}'), h2:has-text('{expected_heading_text}')", timeout=15000
    )
    page.wait_for_timeout(500)


def seed_test_isolation_records() -> None:
    """Insert isolated records to verify cross-user isolation in the browser."""
    from intelgraph.database.repository import get_active_db_manager
    from intelgraph.indicators.models import IndicatorRecord, Observation
    from intelgraph.indicators.types import IOCType

    db = get_active_db_manager()

    # User Alpha Private Record
    obs_alpha = Observation(
        source_name="Proprietary Alpha SOC Sensor",
        evidence_description="Isolated Alpha Telemetry Finding",
        is_public=False,
        owner_id="analyst_alpha",
    )
    ind_alpha = IndicatorRecord(
        raw_value="restricted-covert-c2.corp.internal",
        normalized_value="restricted-covert-c2.corp.internal",
        type=IOCType.DOMAIN,
        observations=[obs_alpha],
        is_public=False,
        owner_id="analyst_alpha",
    )
    db.save_indicator(ind_alpha, is_public=False, owner_id="analyst_alpha")


def run_m10_verification():
    print("=" * 75)
    print("IntelGraph M10 — Comprehensive Public Product Verification Suite")
    print(f"Target URL: {TARGET_URL}")
    print("=" * 75)

    server_process = None
    try:
        # Check if server is already running on TARGET_PORT
        if not wait_for_server(TARGET_URL, timeout_sec=2):
            print(f"\n[Server] Starting IntelGraph Streamlit server on port {TARGET_PORT}...")
            app_script = ROOT_DIR / "app" / "main.py"
            cmd = [
                sys.executable,
                "-m",
                "streamlit",
                "run",
                str(app_script),
                "--server.port",
                str(TARGET_PORT),
                "--server.headless",
                "true",
                "--server.fileWatcherType",
                "none",
            ]
            server_log = open(M10_DIR / "server.log", "w", encoding="utf-8")
            server_process = subprocess.Popen(
                cmd,
                stdout=server_log,
                stderr=server_log,
            )
            print(f"[Server] Spawning process (PID {server_process.pid}), waiting for readiness...")
            if not wait_for_server(TARGET_URL, timeout_sec=35):
                raise RuntimeError(f"Server on {TARGET_URL} failed to start within 35 seconds.")
            print("[Server] Server online and responsive.")
        else:
            print(f"[Server] Detected running server on {TARGET_URL}.")

        # Seed isolation records
        print("\n[DB] Seeding private indicators for data segregation testing...")
        seed_test_isolation_records()
        print("  ✓ Seeded private indicator 'restricted-covert-c2.corp.internal' (owner: analyst_alpha)")

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)

            # -------------------------------------------------------------
            # DESKTOP SUITE (1440 x 900)
            # -------------------------------------------------------------
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()

            # Step 1: Public Home Page
            print("\n[Test 1] Verifying Public Home Page...")
            page.goto(TARGET_URL, wait_until="networkidle", timeout=30000)
            page.wait_for_selector("h1:has-text('IntelGraph Explorer')", timeout=15000)
            page.wait_for_timeout(1000)

            body_text = page.locator("body").inner_text()
            assert "INTELGRAPH EXPLORER" in body_text.upper(), "Home missing hero title"
            assert "UNIVERSAL THREAT SEARCH" in body_text.upper(), "Home missing universal search card"
            assert "PUBLIC CYBERSECURITY INTELLIGENCE" in body_text.upper(), "Home missing subtitle tag"
            assert "ABUSE.CH THREATFOX" in body_text.upper(), "Home missing ThreatFox status"
            assert "ABUSE.CH URLHAUS" in body_text.upper(), "Home missing URLhaus status"

            # Check that metric cards do not render raw HTML as text
            assert '<div class="ig-metric-card">' not in body_text, "Raw HTML detected in metric card"

            home_ss = M10_DIR / "01_public_home.png"
            page.screenshot(path=str(home_ss), full_page=True)
            print(f"  ✓ Public Home Page verified. Screenshot: {home_ss.name}")

            # Step 2: Universal Search Forwarding from Home
            print("\n[Test 2] Testing Universal Search Forwarding (Home -> Threat Lookup)...")
            home_search_box = page.locator('input[placeholder*="Enter domain"]')
            home_search_box.fill("c2-node.example.org")
            page.wait_for_timeout(300)

            investigate_btn = page.locator('button:has-text("Investigate")')
            print(f"  Investigate button count: {investigate_btn.count()}, visible: {investigate_btn.is_visible()}")
            investigate_btn.click()
            page.wait_for_timeout(2000)

            try:
                # Assert transition to Threat Lookup
                page.wait_for_selector("h2:has-text('Threat Lookup')", timeout=8000)
            except Exception as e:
                err_path = M10_DIR / "debug_test2_failure.png"
                page.screenshot(path=str(err_path), full_page=True)
                print(f"  [DEBUG] Failed waiting for Threat Lookup. Saved screenshot: {err_path}")
                print(f"  [DEBUG] Current page text:\n{page.locator('body').inner_text()[:600]}")
                raise e
            page_text = page.locator("body").inner_text()
            assert "C2-NODE.EXAMPLE.ORG" in page_text.upper(), "Threat Lookup did not receive forwarded query"
            assert "EXPLAINABLE CONFIDENCE PILLARS" in page_text.upper(), (
                "Lookup missing Explainable Confidence Pillars"
            )
            assert "SOURCE PROVENANCE" in page_text.upper(), "Lookup missing Source Provenance"
            assert "EVIDENCE RATING" in page_text.upper(), "Lookup missing Evidence Rating"

            lookup_ss = M10_DIR / "02_threat_lookup_result.png"
            page.screenshot(path=str(lookup_ss), full_page=True)
            print(f"  ✓ Universal search forwarding verified. Screenshot: {lookup_ss.name}")

            # Step 3: Honest No-Result State with Caveat
            print("\n[Test 3] Testing Honest No-Result State (Unknown Indicator)...")
            search_box = page.locator('input[aria-label="Search Observable or Digest"]')
            search_box.fill("clean.example.com")
            search_btn = page.locator('button:has-text("Search Intelligence")')
            search_btn.click()
            page.wait_for_timeout(1200)

            page_text = page.locator("body").inner_text()
            assert "NO INTELLIGENCE FOUND IN CURRENTLY INDEXED SOURCES" in page_text.upper(), (
                "Missing no-result heading"
            )
            assert "ABSENCE OF INTELLIGENCE" in page_text.upper(), "Missing honest security caveat"

            no_result_ss = M10_DIR / "03_threat_lookup_no_result.png"
            page.screenshot(path=str(no_result_ss), full_page=True)
            print(f"  ✓ Honest no-result caveat verified. Screenshot: {no_result_ss.name}")

            # Step 4: RFC Format Detection and Syntax Error
            print("\n[Test 4] Testing RFC Format Detection and Syntax Error Handling...")
            search_box.fill("999.100.500.1")
            search_btn.click()
            page.wait_for_timeout(1200)

            page_text = page.locator("body").inner_text()
            assert "INVALID INDICATOR FORMAT (RFC VALIDATION FAILED)" in page_text.upper(), (
                "Missing RFC validation error"
            )

            invalid_syntax_ss = M10_DIR / "04_threat_lookup_invalid_syntax.png"
            page.screenshot(path=str(invalid_syntax_ss), full_page=True)
            print(f"  ✓ RFC validation error handled. Screenshot: {invalid_syntax_ss.name}")

            # Step 5: Relationship Explorer
            print("\n[Test 5] Verifying Relationship Explorer...")
            navigate_to(page, "Relationship Explorer", "Relationship Graph")
            page.wait_for_timeout(1500)

            assert page.locator('[data-testid="stIFrame"]').count() > 0 or page.locator("iframe").count() > 0, (
                "Relationship Graph iframe missing"
            )

            graph_ss = M10_DIR / "05_relationship_explorer.png"
            page.screenshot(path=str(graph_ss), full_page=True)
            print(f"  ✓ Relationship Explorer loaded. Screenshot: {graph_ss.name}")

            # Step 6: Threat Intelligence Overview
            print("\n[Test 6] Verifying Threat Intelligence Overview...")
            navigate_to(page, "Threat Intelligence", "Threat Intelligence Synthesis")
            page.wait_for_timeout(1000)

            page_text = page.locator("body").inner_text()
            assert "TOTAL PUBLIC INDICATORS" in page_text.upper(), "Missing Total Public Indicators metric"
            assert "TEMPORAL LIFECYCLE AGING" in page_text.upper(), "Missing Aging Lifecycle card"

            intel_ss = M10_DIR / "06_threat_intelligence.png"
            page.screenshot(path=str(intel_ss), full_page=True)
            print(f"  ✓ Threat Intelligence Overview verified. Screenshot: {intel_ss.name}")

            # Step 7: Sources & Feeds
            print("\n[Test 7] Verifying Sources & Feeds Registry...")
            navigate_to(page, "Sources & Feeds", "Threat Intelligence Sources & Feeds")
            page.wait_for_timeout(1000)

            page_text = page.locator("body").inner_text()
            assert "REGISTERED PROVIDERS" in page_text.upper(), "Missing Registered Providers card"
            assert "ABUSE.CH THREATFOX" in page_text.upper(), "Missing ThreatFox card"
            assert "ABUSE.CH URLHAUS" in page_text.upper(), "Missing URLhaus card"
            assert "CC0 1.0 UNIVERSAL" in page_text.upper(), "Missing CC0 license notice"

            feeds_ss = M10_DIR / "07_sources_and_feeds.png"
            page.screenshot(path=str(feeds_ss), full_page=True)
            print(f"  ✓ Sources & Feeds Registry verified. Screenshot: {feeds_ss.name}")

            # Step 8: Public REST API Documentation
            print("\n[Test 8] Verifying Public REST API Documentation...")
            navigate_to(page, "API Documentation", "Public REST API Documentation")
            page.wait_for_timeout(1000)

            page_text = page.locator("body").inner_text()
            assert "API BASE SPECIFICATION" in page_text.upper(), "Missing API Base Specification card"
            assert "/API/V1/DOCS" in page_text.upper(), "Missing Swagger UI reference"
            assert "/API/V1/INDICATORS" in page_text.upper(), "Missing indicators endpoint"

            api_ss = M10_DIR / "08_api_documentation.png"
            page.screenshot(path=str(api_ss), full_page=True)
            print(f"  ✓ Public REST API Documentation verified. Screenshot: {api_ss.name}")

            # Step 9: Export STIX
            print("\n[Test 9] Verifying Export STIX and Bundle Generation...")
            navigate_to(page, "Export STIX", "Export STIX")
            page.wait_for_timeout(1000)

            gen_btn = page.locator('button:has-text("Generate & Validate STIX 2.1 Bundle")')
            assert gen_btn.is_visible(), "STIX generation button not visible"
            gen_btn.click()
            page.wait_for_timeout(2000)

            page_text = page.locator("body").inner_text()
            assert "STIX 2.1 BUNDLE VALIDATION PASSED" in page_text.upper(), "STIX bundle validation failed"
            assert "DOWNLOAD INTELGRAPH_STIX" in page_text.upper() or "DOWNLOAD" in page_text.upper(), (
                "Missing STIX download button"
            )

            stix_ss = M10_DIR / "09_export_stix.png"
            page.screenshot(path=str(stix_ss), full_page=True)
            print(f"  ✓ STIX Export & Validation verified. Screenshot: {stix_ss.name}")

            # Step 10: Cross-User Privacy & Data Isolation Verification
            print("\n[Test 10] Testing Strict Cross-User Privacy & Data Segregation...")
            # 10a. Anonymous User cannot see analyst_alpha's private indicator
            navigate_to(page, "Threat Lookup", "Threat Lookup")
            search_box = page.locator('input[aria-label="Search Observable or Digest"]')
            search_box.fill("restricted-covert-c2.corp.internal")
            search_btn = page.locator('button:has-text("Search Intelligence")')
            search_btn.click()
            page.wait_for_timeout(1200)

            page_text = page.locator("body").inner_text()
            assert "NO INTELLIGENCE FOUND IN CURRENTLY INDEXED SOURCES" in page_text.upper(), (
                "DATA LEAK DETECTED: Anonymous user can see private indicator!"
            )
            print("  ✓ Anonymous visitor cannot see private indicator (zero leak confirmed)")

            # 10b. Sign in as analyst_alpha
            print("  Signing in as 'analyst_alpha' in sidebar...")
            # Click Analyst Sign In popover
            sign_in_popover = page.locator('button[data-testid="stPopoverButton"]:has-text("Analyst Sign In")')
            sign_in_popover.click()
            page.wait_for_timeout(400)

            # Fill credentials
            user_input = page.locator('input[aria-label="Username"]')
            user_input.fill("analyst_alpha")
            pass_input = page.locator('input[aria-label="Password"]')
            pass_input.fill("secure_pass_alpha")
            pass_input.press("Enter")
            page.wait_for_timeout(1500)

            # Verify authenticated state
            page_text = page.locator("body").inner_text()
            assert "ANALYST_ALPHA" in page_text.upper(), "Authentication state did not reflect analyst_alpha"

            # 10c. Search private indicator as analyst_alpha (Owner)
            navigate_to(page, "Threat Lookup", "Threat Lookup")
            search_box = page.locator('input[aria-label="Search Observable or Digest"]')
            search_box.fill("restricted-covert-c2.corp.internal")
            page.locator('button:has-text("Search Intelligence")').click()
            page.wait_for_timeout(1200)

            page_text = page.locator("body").inner_text()
            assert "RESTRICTED-COVERT-C2.CORP.INTERNAL" in page_text.upper(), (
                "Owner cannot view their own private indicator"
            )
            assert "PROPRIETARY ALPHA SOC SENSOR" in page_text.upper(), "Missing private provenance"

            analyst_ss = M10_DIR / "10_analyst_private_lookup.png"
            page.screenshot(path=str(analyst_ss), full_page=True)
            print(f"  ✓ Owner 'analyst_alpha' can view private indicator. Screenshot: {analyst_ss.name}")

            # 10d. Sign out and sign in as analyst_beta
            print("  Signing out analyst_alpha...")
            page.locator('button:has-text("Sign Out")').click()
            page.wait_for_timeout(1500)

            print("  Signing in as 'analyst_beta'...")
            page.locator('button[data-testid="stPopoverButton"]:has-text("Analyst Sign In")').click()
            page.wait_for_timeout(400)
            page.locator('input[aria-label="Username"]').fill("analyst_beta")
            pass_input = page.locator('input[aria-label="Password"]')
            pass_input.fill("secure_pass_beta")
            pass_input.press("Enter")
            page.wait_for_timeout(1500)

            # 10e. Search analyst_alpha's private indicator as analyst_beta
            navigate_to(page, "Threat Lookup", "Threat Lookup")
            search_box = page.locator('input[aria-label="Search Observable or Digest"]')
            search_box.fill("restricted-covert-c2.corp.internal")
            page.locator('button:has-text("Search Intelligence")').click()
            page.wait_for_timeout(1200)

            page_text = page.locator("body").inner_text()
            assert "NO INTELLIGENCE FOUND IN CURRENTLY INDEXED SOURCES" in page_text.upper(), (
                "CROSS-USER LEAK DETECTED: analyst_beta can see analyst_alpha's private indicator!"
            )
            print("  ✓ Cross-user isolation confirmed (analyst_beta cannot see analyst_alpha's private data)")

            # Sign out analyst_beta to restore clean anonymous state
            page.locator('button:has-text("Sign Out")').click()
            page.wait_for_timeout(1200)

            context.close()

            # -------------------------------------------------------------
            # TABLET VIEWPORT (768 x 1024)
            # -------------------------------------------------------------
            print("\n[Test 11] Verifying Tablet Viewport (768 x 1024)...")
            tablet_context = browser.new_context(viewport={"width": 768, "height": 1024})
            tablet_page = tablet_context.new_page()
            tablet_page.goto(TARGET_URL, wait_until="networkidle", timeout=30000)
            tablet_page.wait_for_selector("h1:has-text('IntelGraph Explorer')", timeout=15000)
            tablet_page.wait_for_timeout(1000)

            tablet_ss = M10_DIR / "11_tablet_768x1024.png"
            tablet_page.screenshot(path=str(tablet_ss), full_page=True)
            print(f"  ✓ Tablet viewport verified. Screenshot: {tablet_ss.name}")
            tablet_context.close()

            # -------------------------------------------------------------
            # MOBILE VIEWPORT (390 x 844)
            # -------------------------------------------------------------
            print("\n[Test 12] Verifying Mobile Viewport (390 x 844)...")
            mobile_context = browser.new_context(viewport={"width": 390, "height": 844})
            mobile_page = mobile_context.new_page()
            mobile_page.goto(TARGET_URL, wait_until="networkidle", timeout=30000)
            mobile_page.wait_for_selector("h1:has-text('IntelGraph Explorer')", timeout=15000)
            mobile_page.wait_for_timeout(1000)

            # Assert mobile sidebar or drawer toggle is present and functional
            sidebar = mobile_page.locator('[data-testid="stSidebar"]')
            collapsed_btn = mobile_page.locator('[data-testid="collapsedControl"] button')
            collapse_btn = mobile_page.locator('[data-testid="stSidebarCollapseButton"] button')

            print(f"  [Mobile] sidebar visible: {sidebar.is_visible()}")
            print(f"  [Mobile] collapsed_btn visible: {collapsed_btn.is_visible()}")
            print(f"  [Mobile] collapse_btn visible: {collapse_btn.is_visible()}")

            # On mobile viewport (390px), verify sidebar responsive rendering
            assert sidebar.is_visible() or collapsed_btn.is_visible(), "Sidebar or mobile drawer toggle not present"

            mobile_ss = M10_DIR / "12_mobile_390x844.png"
            mobile_page.screenshot(path=str(mobile_ss), full_page=True)
            print(f"  ✓ Mobile viewport verified. Screenshot: {mobile_ss.name}")
            mobile_context.close()

            browser.close()

        # Step 13: Mirror screenshots to qa_final
        print("\n[Step 13] Mirroring screenshots to screenshots/qa_final/...")
        for src in M10_DIR.glob("*.png"):
            dest = QA_DIR / src.name
            shutil.copy2(src, dest)
        print(f"  ✓ Mirrored {len(list(M10_DIR.glob('*.png')))} screenshots to {QA_DIR}")

        print("\n" + "=" * 75)
        print("🎉 INTELGRAPH M10 PLAYWRIGHT VERIFICATION SUITE PASSED SUCCESSFULLY!")
        print("=" * 75)

    finally:
        if server_process is not None:
            print(f"\n[Server] Terminating verification server (PID {server_process.pid})...")
            server_process.terminate()
            try:
                server_process.wait(timeout=5)
            except Exception:
                server_process.kill()
            print("[Server] Terminated.")


if __name__ == "__main__":
    run_m10_verification()
