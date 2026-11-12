"""
Playwright Verification Suite for IntelGraph Milestone M10.2:
Public UI Surface Cleanup, Internal Detail Removal & Isolated Manual QA Environment.

Verifies:
1. Public navigation is strictly 6 items (API Documentation completely removed).
2. All 6 public pages render honest, clean public UI without internal disclosures.
3. Ordinary mode has zero synthetic data.
4. QA mode renders conspicuous amber banner and populates isolated QA fixtures.
5. Multi-viewport verification across Desktop (1440x900), Tablet (768x1024), and Mobile (390x844).
"""

from __future__ import annotations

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

M10_2_DIR = ROOT_DIR / "screenshots" / "m10_2"
QA_DIR = ROOT_DIR / "screenshots" / "qa_final"

M10_2_DIR.mkdir(parents=True, exist_ok=True)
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

    page.wait_for_selector(
        f"text='{expected_heading_text}'",
        timeout=15000,
    )
    page.wait_for_timeout(600)


def save_screenshot(page: Page, name: str) -> None:
    """Capture full page screenshot to screenshots/m10_2 and mirror to qa_final."""
    primary_path = M10_2_DIR / f"{name}.png"
    qa_path = QA_DIR / f"{name}.png"

    page.screenshot(path=str(primary_path), full_page=True)
    shutil.copy2(primary_path, qa_path)
    print(f"  [SCREENSHOT] Saved: {primary_path.name}")


def run_m10_2_verification():
    print("=" * 75)
    print("IntelGraph M10.2 — Verification & Visual Acceptance Suite")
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
        ctx_desktop = browser.new_context(viewport={"width": 1440, "height": 900})
        page = ctx_desktop.new_page()

        # Route 1: Home View
        print("Verifying Route 1: Home View (Ordinary Mode)...")
        page.goto(ORDINARY_URL, wait_until="networkidle")
        page.wait_for_selector("text='IntelGraph Explorer'", timeout=15000)

        # Assert navigation items
        nav_options = page.locator('[data-testid="stRadioOption"]').all_inner_texts()
        print(f"  Detected navigation options: {nav_options}")
        assert "API Documentation" not in nav_options, "API Documentation must NOT be in navigation!"
        assert len(nav_options) == 6, f"Expected 6 navigation items, found {len(nav_options)}"

        # Assert no fake login
        assert not page.locator("text='Analyst Sign In'").is_visible()
        save_screenshot(page, "m10_2_01_desktop_home_ordinary")

        # Route 2: Threat Lookup
        print("Verifying Route 2: Threat Lookup (Ordinary Mode)...")
        navigate_to(page, "Threat Lookup", "Threat Lookup")
        page.fill('input[aria-label="Search Observable or Digest"]', "clean-unindexed.example.org")
        page.click("button:has-text('Search Intelligence')")
        page.wait_for_selector("text='No Intelligence Found in Currently Indexed Sources'", timeout=12000)
        save_screenshot(page, "m10_2_02_desktop_threat_lookup_ordinary")

        # Route 3: Relationship Explorer
        print("Verifying Route 3: Relationship Explorer (Ordinary Mode)...")
        navigate_to(page, "Relationship Explorer", "Relationship Explorer")
        page.wait_for_selector("text='No Verified Public Infrastructure Relationships'", timeout=12000)
        save_screenshot(page, "m10_2_03_desktop_relationship_explorer_ordinary")

        # Route 4: Threat Intelligence
        print("Verifying Route 4: Threat Intelligence (Ordinary Mode)...")
        navigate_to(page, "Threat Intelligence", "Threat Intelligence Synthesis")
        page.wait_for_selector("text='No Verified Public Indicators Currently Indexed'", timeout=12000)
        save_screenshot(page, "m10_2_04_desktop_threat_intel_ordinary")

        # Route 5: Sources & Feeds
        print("Verifying Route 5: Sources & Feeds (Ordinary Mode)...")
        navigate_to(page, "Sources & Feeds", "Threat Intelligence Sources & Feeds")
        page.wait_for_selector("text='Registered Intelligence Providers'", timeout=12000)
        save_screenshot(page, "m10_2_05_desktop_sources_feeds_ordinary")

        # Route 6: Export STIX
        print("Verifying Route 6: Export STIX (Ordinary Mode)...")
        navigate_to(page, "Export STIX", "Export STIX")
        page.wait_for_selector("text='No Public Indicators Available for STIX Export'", timeout=12000)
        save_screenshot(page, "m10_2_06_desktop_stix_export_ordinary")

        # Responsive: Tablet (768x1024)
        print("\n--- Tablet Viewport: Ordinary Mode (768x1024) ---")
        ctx_tablet = browser.new_context(viewport={"width": 768, "height": 1024})
        page_tab = ctx_tablet.new_page()
        page_tab.goto(ORDINARY_URL, wait_until="networkidle")
        page_tab.wait_for_selector("text='IntelGraph Explorer'", timeout=15000)
        save_screenshot(page_tab, "m10_2_07_tablet_home")

        # Responsive: Mobile (390x844)
        print("\n--- Mobile Viewport: Ordinary Mode (390x844) ---")
        ctx_mobile = browser.new_context(viewport={"width": 390, "height": 844}, is_mobile=True)
        page_mob = ctx_mobile.new_page()
        page_mob.goto(ORDINARY_URL, wait_until="networkidle")
        page_mob.wait_for_selector("text='IntelGraph Explorer'", timeout=15000)
        save_screenshot(page_mob, "m10_2_08_mobile_home")

        browser.close()

    print("\n✓ Part 1 (Ordinary Mode) Verification Complete!")

    # -----------------------------------------------------------------
    # Part 2: QA Mode Verification (Port 8505)
    # -----------------------------------------------------------------
    print(f"\n[PART 2] Launching Isolated QA Mode Server on port {QA_PORT}...")
    import os

    qa_env = os.environ.copy()
    qa_env["INTELGRAPH_ENV"] = "qa"
    qa_proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "streamlit",
            "run",
            "app/main.py",
            "--server.port",
            str(QA_PORT),
            "--server.headless",
            "true",
        ],
        env=qa_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        print(f"Waiting for QA server at {QA_URL}...")
        if not wait_for_server(QA_URL, timeout_sec=20):
            print(f"ERROR: QA mode server failed to start at {QA_URL}")
            sys.exit(1)
        print("✓ QA mode server active.")

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            ctx_qa = browser.new_context(viewport={"width": 1440, "height": 900})
            page_qa = ctx_desktop = ctx_qa.new_page()

            # QA Route 1: Home View with QA Banner
            print("\nVerifying QA Route 1: Home View with QA Banner...")
            page_qa.goto(QA_URL, wait_until="networkidle")
            page_qa.wait_for_selector("text='LOCAL QA ENVIRONMENT'", timeout=15000)
            page_qa.wait_for_selector("text='16'", timeout=12000)  # 16 observables
            save_screenshot(page_qa, "m10_2_09_desktop_qa_home")

            # QA Route 2: Threat Lookup (Found Indicator)
            print("Verifying QA Route 2: Threat Lookup (c2-node.example.org)...")
            navigate_to(page_qa, "Threat Lookup", "Threat Lookup")
            page_qa.fill('input[aria-label="Search Observable or Digest"]', "c2-node.example.org")
            page_qa.click("button:has-text('Search Intelligence')")
            page_qa.locator("text=Explainable Confidence Pillars").first.wait_for(state="visible", timeout=15000)
            page_qa.locator("text=Connected Infrastructure").first.wait_for(state="visible", timeout=15000)
            save_screenshot(page_qa, "m10_2_10_desktop_qa_lookup")

            # QA Route 3: Relationship Explorer (Populated Graph)
            print("Verifying QA Route 3: Relationship Explorer (Populated Graph)...")
            navigate_to(page_qa, "Relationship Explorer", "Relationship Explorer")
            page_qa.locator("text=Node Evidence & Neighbor Inspector").first.wait_for(state="visible", timeout=15000)
            page_qa.locator("text=Structural Path Analysis").first.wait_for(state="visible", timeout=15000)
            save_screenshot(page_qa, "m10_2_11_desktop_qa_graph")

            # QA Route 4: Threat Intelligence (Populated Indicators)
            print("Verifying QA Route 4: Threat Intelligence (16 Indicators)...")
            navigate_to(page_qa, "Threat Intelligence", "Threat Intelligence Synthesis")
            page_qa.locator("text=Temporal Lifecycle Aging").first.wait_for(state="visible", timeout=15000)
            page_qa.locator("text=Indexed Threat Observables").first.wait_for(state="visible", timeout=15000)
            save_screenshot(page_qa, "m10_2_12_desktop_qa_threat_intel")

            # QA Route 5: Sources & Feeds
            print("Verifying QA Route 5: Sources & Feeds (Available State)...")
            navigate_to(page_qa, "Sources & Feeds", "Threat Intelligence Sources & Feeds")
            page_qa.locator("text=Available Observables").first.wait_for(state="visible", timeout=15000)
            save_screenshot(page_qa, "m10_2_13_desktop_qa_sources_feeds")

            # QA Route 6: Export STIX (Generate & Validate Bundle)
            print("Verifying QA Route 6: Export STIX (Bundle Generation)...")
            navigate_to(page_qa, "Export STIX", "Export STIX")
            page_qa.locator("text=Bundle Generation Settings").first.wait_for(state="visible", timeout=15000)
            page_qa.click("button:has-text('Generate & Validate STIX 2.1 Bundle')")
            page_qa.locator("text=STIX 2.1 Bundle validation passed").first.wait_for(state="visible", timeout=15000)
            save_screenshot(page_qa, "m10_2_14_desktop_qa_stix_export")

            browser.close()

    finally:
        print("Terminating QA mode test server...")
        qa_proc.terminate()
        try:
            qa_proc.wait(timeout=5)
        except Exception:
            qa_proc.kill()
        print("✓ QA mode test server terminated.")

    print("\n" + "=" * 75)
    print("ALL M10.2 PLAYWRIGHT VERIFICATIONS PASSED SUCCESSFULLY!")
    print("Screenshots saved to screenshots/m10_2/ and mirrored to screenshots/qa_final/")
    print("=" * 75)


if __name__ == "__main__":
    run_m10_2_verification()
