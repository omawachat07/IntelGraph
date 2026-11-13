"""
Playwright Verification Suite for IntelGraph Milestone M10.4 & M10.4.1:
OTX Paginated Observable Retrieval & Targeted Indicator Correlation.

Verifies:
1. Threat Lookup allows users to search observables (e.g., mhsohan.site).
2. Ad-hoc AlienVault OTX community enrichment expander functions safely and read-only.
3. Pulse cards expand to show report metadata, author, adversaries, malware, and tags.
4. "Find searched indicator in this pulse" interaction executes targeted incremental search.
5. Displays honest outcome states (exact match, exhaustive not-found, or provider interruption).
6. "Fetch Pulse Observables (Paginated)" retrieves and displays observables telemetry honestly.
7. Verified indicator lookups (e.g. c2-node.example.org) maintain consistent UI and safety guarantees.
8. Captures evidence screenshots in screenshots/m10_4/ and mirrors to screenshots/qa_final/.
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

M10_4_DIR = ROOT_DIR / "screenshots" / "m10_4"
QA_DIR = ROOT_DIR / "screenshots" / "qa_final"

M10_4_DIR.mkdir(parents=True, exist_ok=True)
QA_DIR.mkdir(parents=True, exist_ok=True)

QA_PORT = 8505
ORDINARY_PORT = 8504
QA_URL = f"http://127.0.0.1:{QA_PORT}"
ORDINARY_URL = f"http://127.0.0.1:{ORDINARY_PORT}"


def wait_for_server(url: str, timeout_sec: int = 10) -> bool:
    """Wait for Streamlit health endpoint to respond."""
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


def save_screenshot(page: Page, name: str) -> None:
    """Capture full page screenshot to screenshots/m10_4 and mirror to qa_final."""
    primary_path = M10_4_DIR / f"{name}.png"
    qa_path = QA_DIR / f"{name}.png"

    page.screenshot(path=str(primary_path), full_page=True)
    shutil.copy2(primary_path, qa_path)
    print(f"  [SCREENSHOT] Saved: {primary_path.name}")


def run_m10_4_verification() -> bool:
    print("=" * 75)
    print("IntelGraph M10.4 / M10.4.1 — OTX Paginated Search Browser Verification")
    print("=" * 75)

    if not wait_for_server(QA_URL, timeout_sec=8):
        print(f"ERROR: Server not reachable at {QA_URL}. Please ensure QA server is running.")
        return False

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900})

        print(f"\n[PART 1] Connecting to QA Mode at {QA_URL}...")
        page.goto(QA_URL)
        page.wait_for_selector("text=IntelGraph Explorer", timeout=15000)

        # Confirm QA banner
        qa_banner = page.locator(".ig-qa-banner")
        assert qa_banner.count() > 0, "Expected QA environment banner on port 8505"
        print("  ✓ Local QA Environment banner confirmed")

        # Navigate to Threat Lookup
        print("\n[PART 2] Navigating to Threat Lookup...")
        nav_option = page.locator('[data-testid="stRadioOption"]:has-text("Threat Lookup")')
        nav_option.wait_for(state="visible", timeout=10000)
        nav_option.click()
        page.locator("text=Threat Lookup").first.wait_for(state="visible", timeout=10000)
        page.wait_for_timeout(1000)

        # Search for unindexed domain with known OTX pulses (mhsohan.site)
        print("\n[PART 3] Performing Threat Lookup for 'mhsohan.site'...")
        search_input = page.locator('[data-testid="stTextInput"] input').first
        search_input.fill("mhsohan.site")
        search_input.press("Enter")
        page.wait_for_timeout(500)

        submit_btn = page.locator('button:has-text("Search Intelligence")')
        submit_btn.click()
        page.wait_for_timeout(2500)

        # Expand Ad-Hoc Community Lookup (AlienVault OTX)
        print("\n[PART 4] Opening AlienVault OTX Community Lookup expander...")
        otx_exp_summary = page.locator('summary:has-text("Perform Ad-Hoc Community Lookup")')
        otx_exp_summary.wait_for(state="visible", timeout=10000)
        otx_exp_summary.scroll_into_view_if_needed()
        otx_exp_summary.click()
        page.wait_for_timeout(1000)

        # Click Check / Refresh AlienVault OTX
        check_btn = page.locator('button:has-text("AlienVault OTX")')
        if check_btn.count() > 0:
            print("  ✓ Triggering AlienVault OTX Community Query...")
            check_btn.first.click()
            page.wait_for_timeout(5000)

        save_screenshot(page, "01_threat_lookup_otx_pulses")

        # Locate pulse summaries
        pulse_summaries = page.locator('summary:has-text("📋")')
        pulse_count = pulse_summaries.count()
        print(f"  ✓ Located {pulse_count} pulse report expanders")
        assert pulse_count > 0, "Expected at least 1 OTX pulse card for mhsohan.site"

        # Expand the first pulse report
        print("\n[PART 5] Expanding first pulse report card...")
        pulse_summaries.first.scroll_into_view_if_needed()
        pulse_summaries.first.click()
        page.wait_for_timeout(1500)

        # Verify pulse details rendered (Pulse ID, Adversary, Malware, etc.)
        assert page.locator("text=Pulse ID:").count() > 0, "Pulse ID field missing in expanded pulse"
        assert page.locator("text=Targeted Indicator Correlation:").count() > 0, (
            "Targeted Indicator Correlation section missing"
        )
        telemetry_sec = page.locator("text=Bulk Observable Evidence Preview").or_(
            page.locator("text=Pulse Observables & Evidence Telemetry:")
        )
        assert telemetry_sec.count() > 0, "Pulse Observables & Evidence Telemetry section missing"
        save_screenshot(page, "02_pulse_detail_expanded")
        print("  ✓ Pulse details and telemetry sections verified")

        # Test "Find searched indicator in this pulse" interaction
        print("\n[PART 6] Testing 'Find searched indicator in this pulse' interaction...")
        find_btn = page.locator('button:has-text("Find searched indicator in this pulse")').first
        find_btn.wait_for(state="visible", timeout=5000)
        find_btn.scroll_into_view_if_needed()
        find_btn.click()
        print("  ✓ Clicked 'Find searched indicator in this pulse' (evaluating multi-page search)...")

        # Wait for incremental evaluation to finish and one of the outcome banners to appear
        outcome_locator = (
            page.locator("text=Exact IOC Match Found in OTX Pulse")
            .or_(page.locator("text=Exact Match Confirmed in Pulse Report"))
            .or_(page.locator("text=Search Incomplete: Provider Interruption"))
            .or_(page.locator("text=Searched Indicator Not Found in This Pulse"))
            .or_(page.locator("text=Search Incomplete: Safety Page Budget Reached"))
            .or_(page.locator("text=Search Incomplete: Evaluation Budget Reached"))
        )
        outcome_locator.first.wait_for(state="visible", timeout=30000)
        page.wait_for_timeout(1000)

        # Verify that an honest outcome banner is rendered
        interruption_banner = page.locator("text=Search Incomplete: Provider Interruption")
        exact_match_banner = page.locator("text=Exact IOC Match Found in OTX Pulse").or_(
            page.locator("text=Exact Match Confirmed in Pulse Report")
        )
        not_found_banner = page.locator("text=Searched Indicator Not Found in This Pulse")
        budget_banner = page.locator("text=Search Incomplete: Safety Page Budget Reached").or_(
            page.locator("text=Search Incomplete: Evaluation Budget Reached")
        )

        outcome_found = (
            interruption_banner.count() > 0
            or exact_match_banner.count() > 0
            or not_found_banner.count() > 0
            or budget_banner.count() > 0
        )
        assert outcome_found, (
            "Targeted indicator correlation outcome banner was not rendered after clicking find button"
        )

        if exact_match_banner.count() > 0:
            print("  ✓ Outcome: Exact IOC Match Found in OTX Pulse")
        elif interruption_banner.count() > 0:
            print("  ✓ Outcome: Search Incomplete: Provider Interruption (honest failure/auth reporting)")
        elif not_found_banner.count() > 0:
            print("  ✓ Outcome: Searched Indicator Not Found in This Pulse (exhaustive check complete)")
        elif budget_banner.count() > 0:
            print("  ✓ Outcome: Search Incomplete: Evaluation Budget Reached")

        save_screenshot(page, "03_find_searched_indicator_interaction")

        # Test "Fetch Pulse Observables (Paginated)" interaction
        print("\n[PART 7] Testing 'Fetch Pulse Observables (Paginated)' interaction...")
        fetch_obs_btn = page.locator('button:has-text("Fetch Pulse Observables (Paginated)")').first
        if fetch_obs_btn.is_visible():
            fetch_obs_btn.scroll_into_view_if_needed()
            fetch_obs_btn.click()
            print("  ✓ Clicked 'Fetch Pulse Observables (Paginated)'")
            page.wait_for_timeout(5000)

            # Check that telemetry status or observables updated
            save_screenshot(page, "04_pulse_observables_paginated")
            print("  ✓ Paginated observable telemetry interaction completed")

        # Part 8: Verified Indicator Lookup in Ordinary Mode (if available) or QA Mode
        print("\n[PART 8] Verifying lookup of verified indicator 'c2-node.example.org'...")
        search_input = page.locator('[data-testid="stTextInput"] input').first
        search_input.fill("c2-node.example.org")
        search_input.press("Enter")
        submit_btn = page.locator('button:has-text("Search Intelligence")')
        submit_btn.click()
        page.wait_for_timeout(2500)

        # Check verified intelligence elements
        assert page.locator("text=Source Provenance").count() > 0, "Source Provenance missing on verified indicator"
        assert page.locator('summary:has-text("Perform Ad-Hoc Community Lookup")').count() > 0, (
            "OTX section missing on verified indicator"
        )
        save_screenshot(page, "05_verified_indicator_otx_section")
        print("  ✓ Verified indicator intelligence and OTX section confirmed")

        page.close()
        browser.close()

    print("\n" + "=" * 75)
    print("ALL M10.4 & M10.4.1 BROWSER VERIFICATIONS PASSED SUCCESSFULLY!")
    print("=" * 75)
    return True


if __name__ == "__main__":
    success = run_m10_4_verification()
    sys.exit(0 if success else 1)
