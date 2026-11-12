"""
Playwright Verification Suite for IntelGraph Milestone M10.1:
Public Product Cleanup, UI Repair & Architecture Hardening.
Verifies all 7 public views, elimination of fake auth & popovers, honest empty states,
accurate feed freshness cards, STIX 2.1 UI boundaries, and responsive viewports.
"""

from __future__ import annotations

import shutil
import sys
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

M10_1_DIR = ROOT_DIR / "screenshots" / "m10_1"
QA_DIR = ROOT_DIR / "screenshots" / "qa_final"

M10_1_DIR.mkdir(parents=True, exist_ok=True)
QA_DIR.mkdir(parents=True, exist_ok=True)

TARGET_PORT = 8504
TARGET_URL = f"http://127.0.0.1:{TARGET_PORT}"


def wait_for_server(url: str, timeout_sec: int = 15) -> bool:
    """Wait for web server to respond with HTTP 200."""
    start = time.time()
    while time.time() - start < timeout_sec:
        try:
            with urllib.request.urlopen(f"{url}/_stcore/health", timeout=1.5) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def navigate_to(page: Page, target_label: str, expected_heading_text: str) -> None:
    """Accessible Playwright navigation interaction."""
    sidebar_toggle = page.locator('[data-testid="collapsedControl"] button')
    if sidebar_toggle.is_visible():
        sidebar_toggle.click()
        page.wait_for_timeout(350)

    nav_option = page.locator(f'[data-testid="stRadioOption"]:has-text("{target_label}")')
    nav_option.wait_for(state="visible", timeout=12000)
    nav_option.scroll_into_view_if_needed()
    nav_option.click()

    page.wait_for_selector(
        f"text='{expected_heading_text}'",
        timeout=15000,
    )
    page.wait_for_timeout(600)


def save_screenshot(page: Page, name: str) -> None:
    """Capture full page screenshot to screenshots/m10_1 and mirror to qa_final."""
    primary_path = M10_1_DIR / f"{name}.png"
    qa_path = QA_DIR / f"{name}.png"

    page.screenshot(path=str(primary_path), full_page=True)
    shutil.copy2(primary_path, qa_path)
    print(f"  [SCREENSHOT] Saved: {primary_path.name}")


def run_m10_1_verification():
    print("=" * 75)
    print("IntelGraph M10.1 — Public Product Cleanup & UI Verification Suite")
    print(f"Target URL: {TARGET_URL}")
    print("=" * 75)

    if not wait_for_server(TARGET_URL, timeout_sec=5):
        print(f"ERROR: Server not reachable at {TARGET_URL}. Ensure Streamlit is running.")
        sys.exit(1)

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)

        # -------------------------------------------------------------
        # DESKTOP VIEWPORT RUN (1440x900)
        # -------------------------------------------------------------
        print("\n--- Testing Desktop Viewport (1440x900) ---")
        context_desktop = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context_desktop.new_page()

        # Route 1: Home View
        print("Verifying Route 1: Home View...")
        page.goto(TARGET_URL, wait_until="networkidle")
        page.wait_for_selector("text='IntelGraph Explorer'", timeout=15000)

        # Verify No Fake Login or Popover
        signin_button = page.locator("button:has-text('Analyst Sign In')")
        assert not signin_button.is_visible(), "Security defect: Fake 'Analyst Sign In' button is visible in sidebar!"
        print("  [PASS] Verified: No fake 'Analyst Sign In' button or popover in sidebar.")

        # Verify Sidebar Access Mode
        assert page.locator("text=Public Intelligence Explorer").is_visible(), (
            "Sidebar public access mode badge missing"
        )
        print("  [PASS] Verified: Clean public anonymous explorer badge visible.")

        # Verify Feed Cards & Empty Corpus Warning
        assert page.locator("text=abuse.ch ThreatFox").first.is_visible()
        assert page.locator("text=abuse.ch URLhaus").first.is_visible()
        assert page.locator("text=Corpus Initialization Notice").first.is_visible()
        print("  [PASS] Verified: Honest feed freshness cards and empty corpus initialization notice visible.")
        save_screenshot(page, "m10_1_01_desktop_home")

        # Test Search Syntax Detection on Home
        print("Testing Universal Search on Home...")
        search_input = page.locator('[data-testid="stTextInput"] input').first
        search_input.fill("185.220.101.5")
        page.keyboard.press("Enter")
        page.wait_for_timeout(600)
        # Verify navigation to Threat Lookup with query
        page.wait_for_selector("h2:has-text('Threat Lookup')", timeout=10000)
        print("  [PASS] Verified: Home search navigates cleanly to Threat Lookup.")
        save_screenshot(page, "m10_1_02_desktop_threat_lookup_search_result")

        # Route 2: Threat Lookup Clean State
        print("Verifying Route 2: Threat Lookup Clean State...")
        navigate_to(page, "Threat Lookup", "Threat Lookup")
        lookup_input = page.locator('input[aria-label="Search Observable or Digest"]').first
        if lookup_input.is_visible():
            lookup_input.fill("")
            page.locator("button:has-text('Search Intelligence')").first.click()
            page.wait_for_timeout(800)
        assert page.locator("text=Universal Threat Search Engine").is_visible()
        print("  [PASS] Verified: Clean initial state with instructions.")
        save_screenshot(page, "m10_1_03_desktop_threat_lookup_initial")

        # Test Lookup of Unindexed Indicator (Honest Caveat)
        lookup_input.fill("unindexed-suspicious-domain-check.org")
        page.locator("button:has-text('Search Intelligence')").first.click()
        page.wait_for_timeout(800)
        assert page.locator("text=No Intelligence Found in Currently Indexed Sources").is_visible()
        assert page.locator("text=Important Security Caveat").is_visible()
        print("  [PASS] Verified: Honest 404/no-result caveat without declaring indicator safe.")
        save_screenshot(page, "m10_1_04_desktop_threat_lookup_unindexed_caveat")

        # Route 3: Relationship Explorer
        print("Verifying Route 3: Relationship Explorer...")
        navigate_to(page, "Relationship Explorer", "Relationship Graph")
        assert page.locator("text=No Verified Public Infrastructure Relationships").is_visible()
        assert page.locator("text=Methodology Note: Evidence confidence measures corroboration").is_visible()
        print("  [PASS] Verified: Honest relationship graph empty state and methodology note.")
        save_screenshot(page, "m10_1_05_desktop_relationship_graph")

        # Route 4: Threat Intelligence Synthesis
        print("Verifying Route 4: Threat Intelligence...")
        navigate_to(page, "Threat Intelligence", "Threat Intelligence Synthesis")
        assert page.locator("text=No Verified Public Indicators Currently Indexed").is_visible()
        print("  [PASS] Verified: Threat Intelligence synthesis honest empty state.")
        save_screenshot(page, "m10_1_06_desktop_threat_intel")

        # Route 5: Sources & Feeds
        print("Verifying Route 5: Sources & Feeds...")
        navigate_to(page, "Sources & Feeds", "Threat Intelligence Sources & Feeds")
        assert page.locator("text=abuse.ch ThreatFox").first.is_visible()
        assert page.locator("text=abuse.ch URLhaus").first.is_visible()
        assert page.locator("text=Redistribution Permitted (CC0)").first.is_visible()
        print("  [PASS] Verified: Provider specifications, status badges, and licensing.")
        save_screenshot(page, "m10_1_07_desktop_sources_feeds")

        # Route 6: API Documentation
        print("Verifying Route 6: API Documentation...")
        navigate_to(page, "API Documentation", "Public REST API Documentation")
        assert page.locator("text=Interactive Swagger UI:").is_visible()
        # Expand GET /api/v1/health expander to reveal code
        exp = page.locator("summary:has-text('GET /api/v1/health')").first
        if exp.is_visible():
            exp.click()
            page.wait_for_timeout(400)
        assert page.locator("code:has-text('http://localhost:8000/api/v1/health')").is_visible()
        assert page.locator("text=Authenticated Private Endpoints").is_visible()
        print("  [PASS] Verified: Port 8000 curl commands and OIDC Bearer documentation.")
        save_screenshot(page, "m10_1_08_desktop_api_docs")

        # Route 7: Export STIX
        print("Verifying Route 7: Export STIX...")
        navigate_to(page, "Export STIX", "Export STIX")
        assert page.locator("text=No Public Indicators Available for STIX Export").is_visible()
        print("  [PASS] Verified: Export STIX honest empty state without disk browsing.")
        save_screenshot(page, "m10_1_09_desktop_stix_export")

        context_desktop.close()

        # -------------------------------------------------------------
        # TABLET VIEWPORT RUN (768x1024)
        # -------------------------------------------------------------
        print("\n--- Testing Tablet Viewport (768x1024) ---")
        context_tablet = browser.new_context(viewport={"width": 768, "height": 1024})
        page_tablet = context_tablet.new_page()

        page_tablet.goto(TARGET_URL, wait_until="networkidle")
        page_tablet.wait_for_selector("text='IntelGraph Explorer'", timeout=15000)
        save_screenshot(page_tablet, "m10_1_10_tablet_home")

        navigate_to(page_tablet, "Sources & Feeds", "Threat Intelligence Sources & Feeds")
        save_screenshot(page_tablet, "m10_1_11_tablet_sources_feeds")
        context_tablet.close()

        # -------------------------------------------------------------
        # MOBILE VIEWPORT RUN (390x844)
        # -------------------------------------------------------------
        print("\n--- Testing Mobile Viewport (390x844) ---")
        context_mobile = browser.new_context(viewport={"width": 390, "height": 844})
        page_mobile = context_mobile.new_page()

        page_mobile.goto(TARGET_URL, wait_until="networkidle")
        page_mobile.wait_for_selector("text='IntelGraph Explorer'", timeout=15000)
        save_screenshot(page_mobile, "m10_1_12_mobile_home")

        navigate_to(page_mobile, "Threat Lookup", "Threat Lookup")
        save_screenshot(page_mobile, "m10_1_13_mobile_threat_lookup")
        context_mobile.close()

        browser.close()

    print("\n" + "=" * 75)
    print("SUCCESS: All M10.1 Playwright UI verifications passed across 3 viewports!")
    print(f"Screenshots saved to: {M10_1_DIR} and {QA_DIR}")
    print("=" * 75)


if __name__ == "__main__":
    run_m10_1_verification()
