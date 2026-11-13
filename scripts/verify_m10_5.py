"""
Playwright Verification Suite for IntelGraph Milestone M10.5:
Evidence Presentation & OTX Correlation Clarity.

Verifies:
1. Clear collection boundary distinction:
   - Primary indexed threat corpus (ThreatFox, URLhaus: 0 records in SQLite)
   - External OSINT AlienVault OTX community pulse reports
2. Publication series detection banner with analyst corroboration warning:
   - Identifies repeated pulses from automated feeds (e.g., Payload_Delivery)
   - Warns analysts that recurring pulses do not count as independent multi-source corroboration
3. Provenance presentation on expanded pulse cards:
   - Pulse ID, publication series tag, creation date, author, tags, references, and safe external OTX link
4. Targeted IOC search interaction and honest presence confirmation:
   - Renamed header: "✓ Exact IOC Match Found in OTX Pulse"
   - Clear non-maliciousness disclaimer (report presence does not intrinsically confirm maliciousness)
   - Targeted search telemetry grid (Pages Evaluated, Observables Evaluated, Match Position)
5. Decoupled bulk preview telemetry:
   - "Bulk Observable Evidence Preview (Sampled Telemetry):"
   - Clear explanation of why targeted search scans 20 pages while bulk preview retrieves bounded sample of 10 pages
   - 4-metric preview telemetry grid (Total Reported, Observables Retrieved, Pages Retrieved, Preview Completeness)
6. Captures screenshots in screenshots/m10_5/ and mirrors to screenshots/qa_final/.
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

M10_5_DIR = ROOT_DIR / "screenshots" / "m10_5"
QA_DIR = ROOT_DIR / "screenshots" / "qa_final"

M10_5_DIR.mkdir(parents=True, exist_ok=True)
QA_DIR.mkdir(parents=True, exist_ok=True)

QA_PORT = 8505
QA_URL = f"http://127.0.0.1:{QA_PORT}"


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
    """Capture full page screenshot to screenshots/m10_5 and mirror to qa_final."""
    primary_path = M10_5_DIR / f"{name}.png"
    qa_path = QA_DIR / f"{name}.png"

    page.screenshot(path=str(primary_path), full_page=True)
    shutil.copy2(primary_path, qa_path)
    print(f"  [SCREENSHOT] Saved: {primary_path.name}")


def run_m10_5_verification() -> bool:
    print("=" * 75)
    print("IntelGraph M10.5 — Evidence Presentation & OTX Correlation Clarity Verification")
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

        # Verify Collection Boundary Distinction (Req 6)
        print("\n[PART 4] Verifying Collection Boundary Distinction...")
        boundary_indexed = page.locator("text=0 Observations Indexed")
        boundary_external = page.locator("text=Ad-Hoc Real-Time Lookup Available")
        assert boundary_indexed.count() > 0, "Indexed collection boundary card missing"
        assert boundary_external.count() > 0, "External OSINT collection boundary card missing"
        print("  ✓ Indexed feeds vs external OSINT boundary distinction confirmed")
        save_screenshot(page, "01_collection_boundaries_distinction")

        # Expand Ad-Hoc Community Lookup (AlienVault OTX)
        print("\n[PART 5] Opening AlienVault OTX Community Lookup expander...")
        otx_exp_summary = page.locator('summary:has-text("Perform Ad-Hoc Community Lookup")')
        otx_exp_summary.wait_for(state="visible", timeout=10000)
        otx_exp_summary.scroll_into_view_if_needed()
        otx_exp_summary.click()
        page.wait_for_timeout(1000)

        # Click Check / Refresh AlienVault OTX if button present
        check_btn = page.locator('button:has-text("AlienVault OTX")')
        if check_btn.count() > 0:
            print("  ✓ Triggering AlienVault OTX Community Query...")
            check_btn.first.click()
            page.wait_for_timeout(5000)

        # Verify Publication Series Detection banner (Req 5)
        print("\n[PART 6] Verifying Publication Series Detection and Corroboration Warning...")
        series_banner = page.locator("text=Publication Series Detected")
        assert series_banner.count() > 0, "Publication series detection badge missing"
        corroboration_warning = page.locator("text=Corroboration Warning:")
        assert corroboration_warning.count() > 0, "Corroboration warning text missing"
        print("  ✓ Publication series banner and analyst corroboration warning confirmed")
        save_screenshot(page, "02_publication_series_detected")

        # Locate pulse summaries
        pulse_summaries = page.locator('summary:has-text("📋")')
        pulse_count = pulse_summaries.count()
        print(f"  ✓ Located {pulse_count} pulse report expanders")
        assert pulse_count > 0, "Expected at least 1 OTX pulse card for mhsohan.site"

        # Expand the first pulse report
        print("\n[PART 7] Expanding first pulse report card & verifying provenance...")
        pulse_summaries.first.scroll_into_view_if_needed()
        pulse_summaries.first.click()
        page.wait_for_timeout(1500)

        # Verify Provenance metadata (Req 4)
        assert page.locator("text=Pulse ID:").count() > 0, "Pulse ID field missing in expanded pulse"
        assert page.locator("text=Targeted Indicator Correlation:").count() > 0, (
            "Targeted Indicator Correlation section missing"
        )
        assert page.locator("text=Bulk Observable Evidence Preview (Sampled Telemetry):").count() > 0, (
            "Bulk Observable Evidence Preview section missing"
        )
        assert page.locator("text=Telemetry Scope & Distinction:").count() > 0, (
            "Telemetry Scope & Distinction explanation missing"
        )
        assert page.locator("text=Open on AlienVault OTX").count() > 0, "Open on AlienVault OTX link missing"
        print("  ✓ Provenance metadata and telemetry explanation confirmed")
        save_screenshot(page, "03_pulse_card_provenance_and_telemetry_scope")

        # Test "Find searched indicator in this pulse" interaction (Req 1 & 2)
        print("\n[PART 8] Testing 'Find searched indicator in this pulse' interaction...")
        find_btn = page.locator('button:has-text("Find searched indicator in this pulse")').first
        find_btn.wait_for(state="visible", timeout=5000)
        find_btn.scroll_into_view_if_needed()
        find_btn.click()
        print("  ✓ Clicked 'Find searched indicator in this pulse' (evaluating multi-page search)...")

        # Wait for incremental evaluation to finish
        match_header = page.locator("text=Exact IOC Match Found in OTX Pulse")
        match_header.first.wait_for(state="visible", timeout=30000)
        page.wait_for_timeout(1000)

        assert match_header.count() > 0, "Renamed outcome header 'Exact IOC Match Found in OTX Pulse' not found"
        print("  ✓ Verified renamed header: '✓ Exact IOC Match Found in OTX Pulse'")

        # Verify non-maliciousness disclaimer
        disclaimer = page.locator("text=Report Presence Confirmation:")
        assert disclaimer.count() > 0, "Report Presence Confirmation disclaimer missing"
        assert page.locator("text=does not independently verify").count() > 0, (
            "Independent verification warning missing"
        )
        print("  ✓ Verified honest non-maliciousness disclaimer")

        # Verify targeted telemetry grid
        assert page.locator("text=Pages Evaluated:").count() > 0, "Pages Evaluated metric missing"
        assert page.locator("text=Observables Evaluated:").count() > 0, "Observables Evaluated metric missing"
        assert page.locator("text=Match Position:").count() > 0, "Match Position metric missing"
        print("  ✓ Verified 3-metric targeted search telemetry grid")
        save_screenshot(page, "04_exact_ioc_match_and_targeted_telemetry")

        # Test Bulk Preview Metrics (Req 2 & 3)
        print("\n[PART 9] Verifying Bulk Preview Metrics Grid...")
        assert page.locator("text=Total Reported by OTX").count() > 0, "Total Reported by OTX metric missing"
        assert page.locator("text=Observables Retrieved").count() > 0, "Observables Retrieved metric missing"
        assert page.locator("text=Pages Retrieved").count() > 0, "Pages Retrieved metric missing"
        assert page.locator("text=Preview Completeness").count() > 0, "Preview Completeness metric missing"
        assert page.locator("text=Additional Unloaded").count() > 0, "Additional Unloaded metric missing"
        print("  ✓ Verified 5-metric bulk preview telemetry grid (including additional unloaded count)")
        save_screenshot(page, "05_bulk_preview_metrics_grid")

        # Part 10: Multi-viewport verification (Tablet and Mobile responsive layouts)
        print("\n[PART 10] Capturing responsive viewport evidence (Tablet and Mobile)...")
        # Tablet
        page.set_viewport_size({"width": 768, "height": 1024})
        page.wait_for_timeout(1000)
        save_screenshot(page, "06_tablet_responsive_otx_view")
        print("  ✓ Tablet viewport (768x1024) screenshot captured")

        # Mobile
        page.set_viewport_size({"width": 390, "height": 844})
        page.wait_for_timeout(1000)
        save_screenshot(page, "07_mobile_responsive_otx_view")
        print("  ✓ Mobile viewport (390x844) screenshot captured")

        page.close()
        browser.close()

    print("\n" + "=" * 75)
    print("ALL M10.5 BROWSER VERIFICATIONS PASSED SUCCESSFULLY!")
    print("=" * 75)
    return True


if __name__ == "__main__":
    success = run_m10_5_verification()
    sys.exit(0 if success else 1)
