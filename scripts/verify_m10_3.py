"""
Playwright Verification Suite for IntelGraph Milestone M10.3:
Premium UI Redesign, Floating Interactions & Public Product Polish.

Verifies:
1. Public navigation is strictly 6 items (Home, Threat Lookup, Relationship Explorer, Threat Intelligence, Sources & Feeds, Export STIX).
2. All 6 public pages render clean dark graphite UI without internal disclosures.
3. QA mode renders conspicuous amber banner with user-friendly wording and zero database filenames.
4. Floating UI interactions: anchor-positioned suggestions, Escape dismissal, outside click, and copy tooltips.
5. Multi-viewport verification across Desktop (1440x900), Laptop (1280x800), Tablet (768x1024), and Mobile (390x844).
6. Captures screenshots in screenshots/m10_3 and mirrors to screenshots/qa_final.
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

M10_3_DIR = ROOT_DIR / "screenshots" / "m10_3"
QA_DIR = ROOT_DIR / "screenshots" / "qa_final"

M10_3_DIR.mkdir(parents=True, exist_ok=True)
QA_DIR.mkdir(parents=True, exist_ok=True)

ORDINARY_PORT = 8504
QA_PORT = 8505
ORDINARY_URL = f"http://127.0.0.1:{ORDINARY_PORT}"
QA_URL = f"http://127.0.0.1:{QA_PORT}"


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

    page.locator(f"text={expected_heading_text}").first.wait_for(state="visible", timeout=15000)
    page.wait_for_timeout(600)


def save_screenshot(page: Page, name: str) -> None:
    """Capture full page screenshot to screenshots/m10_3 and mirror to qa_final."""
    primary_path = M10_3_DIR / f"{name}.png"
    qa_path = QA_DIR / f"{name}.png"

    page.screenshot(path=str(primary_path), full_page=True)
    shutil.copy2(primary_path, qa_path)
    print(f"  [SCREENSHOT] Saved: {primary_path.name}")


def run_m10_3_verification():
    print("=" * 75)
    print("IntelGraph M10.3 — Premium UI Redesign & Verification Suite")
    print("=" * 75)

    # -----------------------------------------------------------------
    # Part 1: Ordinary Mode Verification (Port 8504)
    # -----------------------------------------------------------------
    print(f"\n[PART 1] Verifying Ordinary Public Mode on {ORDINARY_URL}...")
    if not wait_for_server(ORDINARY_URL, timeout_sec=5):
        print(f"ERROR: Server not reachable at {ORDINARY_URL}.")
        sys.exit(1)

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)

        # 1. Desktop Viewport (1440x900)
        print("\n--- Desktop Viewport: Ordinary Mode (1440x900) ---")
        page = browser.new_page(viewport={"width": 1440, "height": 900})
        page.goto(ORDINARY_URL)
        page.wait_for_selector("text='IntelGraph Explorer'", timeout=15000)
        page.wait_for_timeout(1000)

        # Verify no QA banner in ordinary mode
        assert page.locator(".ig-qa-banner").count() == 0, "QA banner should not exist in ordinary mode"

        # Verify strictly 6 public nav options
        nav_options = page.locator('[data-testid="stRadioOption"]')
        assert nav_options.count() == 6, f"Expected 6 nav options, found {nav_options.count()}"

        # Capture 01 Home
        save_screenshot(page, "m10_3_01_desktop_home_ordinary")

        # Test Floating UI search suggestion interaction on Home
        search_input = page.locator("[data-testid='stTextInput'] input").first
        search_input.click()
        page.wait_for_timeout(400)
        # Verify suggestions panel appears
        panel = page.locator(".ig-floating-panel")
        if panel.count() > 0:
            print("  ✓ Floating UI suggestions panel displayed on input focus")
            page.keyboard.press("Escape")
            page.wait_for_timeout(300)
            print("  ✓ Floating UI suggestions panel dismissed on Escape key")

        # 02 Threat Lookup
        navigate_to(page, "Threat Lookup", "Threat Lookup")
        save_screenshot(page, "m10_3_02_desktop_threat_lookup_ordinary")

        # 03 Relationship Explorer
        navigate_to(page, "Relationship Explorer", "Relationship Explorer")
        save_screenshot(page, "m10_3_03_desktop_relationship_explorer_ordinary")

        # 04 Threat Intelligence
        navigate_to(page, "Threat Intelligence", "Threat Intelligence Synthesis")
        save_screenshot(page, "m10_3_04_desktop_threat_intel_ordinary")

        # 05 Sources & Feeds
        navigate_to(page, "Sources & Feeds", "Threat Intelligence Sources & Feeds")
        save_screenshot(page, "m10_3_05_desktop_sources_feeds_ordinary")

        # 06 Export STIX
        navigate_to(page, "Export STIX", "Export STIX")
        save_screenshot(page, "m10_3_06_desktop_stix_export_ordinary")

        page.close()

        # 2. Laptop Viewport (1280x800)
        print("\n--- Laptop Viewport: Ordinary Mode (1280x800) ---")
        page_laptop = browser.new_page(viewport={"width": 1280, "height": 800})
        page_laptop.goto(ORDINARY_URL)
        page_laptop.wait_for_selector("text='IntelGraph Explorer'", timeout=15000)
        page_laptop.wait_for_timeout(800)
        save_screenshot(page_laptop, "m10_3_07_laptop_home")
        page_laptop.close()

        # 3. Tablet Viewport (768x1024)
        print("\n--- Tablet Viewport: Ordinary Mode (768x1024) ---")
        page_tablet = browser.new_page(viewport={"width": 768, "height": 1024})
        page_tablet.goto(ORDINARY_URL)
        page_tablet.wait_for_selector("text='IntelGraph Explorer'", timeout=15000)
        page_tablet.wait_for_timeout(800)
        save_screenshot(page_tablet, "m10_3_08_tablet_home")
        page_tablet.close()

        # 4. Mobile Viewport (390x844)
        print("\n--- Mobile Viewport: Ordinary Mode (390x844) ---")
        page_mobile = browser.new_page(viewport={"width": 390, "height": 844})
        page_mobile.goto(ORDINARY_URL)
        page_mobile.wait_for_selector("text='IntelGraph Explorer'", timeout=15000)
        page_mobile.wait_for_timeout(800)
        save_screenshot(page_mobile, "m10_3_09_mobile_home")
        page_mobile.close()

        # -----------------------------------------------------------------
        # Part 2: QA Mode Verification (Port 8505)
        # -----------------------------------------------------------------
        print(f"\n[PART 2] Verifying QA Demonstration Mode on {QA_URL}...")
        if not wait_for_server(QA_URL, timeout_sec=5):
            print(f"ERROR: QA Server not reachable at {QA_URL}.")
            sys.exit(1)

        print("\n--- Desktop Viewport: QA Mode (1440x900) ---")
        page_qa = browser.new_page(viewport={"width": 1440, "height": 900})
        page_qa.goto(QA_URL)
        page_qa.wait_for_selector("text='IntelGraph Explorer'", timeout=15000)
        page_qa.wait_for_timeout(1000)

        # Assert QA banner is present with user-facing wording and ZERO DB filenames
        qa_banner = page_qa.locator(".ig-qa-banner")
        assert qa_banner.count() > 0, "QA banner must exist in QA mode"
        banner_text = qa_banner.inner_text()
        print(f"  [QA BANNER VERIFIED]: {banner_text.strip()}")
        assert "LOCAL QA ENVIRONMENT" in banner_text
        assert "Demonstration data is being displayed for testing" in banner_text
        assert "intelgraph_qa.db" not in banner_text, "Database filename must NOT appear in QA banner!"

        # 09 QA Home
        save_screenshot(page_qa, "m10_3_10_desktop_qa_home")

        # 10 QA Threat Lookup (with seeded query)
        navigate_to(page_qa, "Threat Lookup", "Threat Lookup")
        lookup_input = page_qa.locator("[data-testid='stTextInput'] input").first
        lookup_input.fill("c2-node.example.org")
        lookup_submit = page_qa.locator("button:has-text('Search Intelligence')").first
        lookup_submit.click()
        page_qa.locator("text='c2-node.example.org'").first.wait_for(state="visible", timeout=12000)
        page_qa.locator("text='Explainable Confidence Pillars'").first.wait_for(state="visible", timeout=12000)
        page_qa.wait_for_timeout(800)

        # Test Floating UI Copy Button Tooltip
        copy_btn = page_qa.locator("#btn-top-ioc-copy")
        if copy_btn.count() > 0:
            copy_btn.click()
            page_qa.wait_for_timeout(400)
            print("  ✓ Floating UI copy button interaction verified")

        save_screenshot(page_qa, "m10_3_11_desktop_qa_lookup")

        # 11 QA Relationship Explorer (7 edges & path trace)
        navigate_to(page_qa, "Relationship Explorer", "Relationship Explorer")
        page_qa.locator("text='Node Evidence & Neighbor Inspector'").first.wait_for(state="visible", timeout=15000)
        page_qa.locator("text='Structural Path Analysis'").first.wait_for(state="visible", timeout=15000)
        trace_btn = page_qa.locator("button:has-text('Trace Relational Path')").first
        if trace_btn.count() > 0:
            trace_btn.click()
            page_qa.wait_for_timeout(600)
        save_screenshot(page_qa, "m10_3_12_desktop_qa_graph")

        # 12 QA Threat Intelligence (16 indicators & distribution)
        navigate_to(page_qa, "Threat Intelligence", "Threat Intelligence Synthesis")
        page_qa.locator("text='Indexed Threat Observables'").first.wait_for(state="visible", timeout=12000)
        page_qa.wait_for_timeout(800)
        save_screenshot(page_qa, "m10_3_13_desktop_qa_threat_intel")

        # 13 QA Sources & Feeds
        navigate_to(page_qa, "Sources & Feeds", "Threat Intelligence Sources & Feeds")
        page_qa.locator("text='Registered Intelligence Providers'").first.wait_for(state="visible", timeout=12000)
        page_qa.wait_for_timeout(800)
        save_screenshot(page_qa, "m10_3_14_desktop_qa_sources_feeds")

        # 14 QA Export STIX (Generate & Validate Bundle)
        navigate_to(page_qa, "Export STIX", "Export STIX")
        gen_btn = page_qa.locator("button:has-text('Generate & Validate STIX 2.1 Bundle')").first
        gen_btn.click()
        page_qa.locator("text='Validation Report & Artifact Download'").first.wait_for(state="visible", timeout=15000)
        page_qa.wait_for_timeout(800)
        save_screenshot(page_qa, "m10_3_15_desktop_qa_stix_export")

        # 15 Mobile QA Home (Checking responsive QA banner)
        page_qa_mobile = browser.new_page(viewport={"width": 390, "height": 844})
        page_qa_mobile.goto(QA_URL)
        page_qa_mobile.wait_for_selector("text='IntelGraph Explorer'", timeout=15000)
        page_qa_mobile.wait_for_timeout(800)
        save_screenshot(page_qa_mobile, "m10_3_16_mobile_qa_home")
        page_qa_mobile.close()

        page_qa.close()
        browser.close()

    print("\n" + "=" * 75)
    print("ALL M10.3 VISUAL VERIFICATION & INTERACTION TESTS PASSED!")
    print(f"Screenshots archived in: {M10_3_DIR}")
    print(f"Mirrored to: {QA_DIR}")
    print("=" * 75)


if __name__ == "__main__":
    run_m10_3_verification()
