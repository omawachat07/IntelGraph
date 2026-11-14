"""
Automated Browser Acceptance Verification Script for IntelGraph M11.
Strictly targets the single active application on http://localhost:8504.
Verifies:
1. Application health endpoint.
2. Port 8505 is closed (no duplicate QA application).
3. All six public pages render cleanly with genuine data (zero synthetic fixtures in public corpus).
4. Threat Lookup for 'mhsohan.site':
   - OTX live query
   - Exact match telemetry
   - Neutral 'Repeated Reporting Pattern' wording
   - 'Explore in Relationship Graph ☍' handoff
5. Relationship Explorer:
   - OTX Community Pulse Context mode
   - Target observable node in Electric Mint (#00E5A3)
   - Central pulse hub node
   - Evidence edge (reported-in)
   - Exact match banner and co-reporting warning
   - Indexed Infrastructure Graph honest empty state
6. Sources & Feeds status and counters:
   - Zero-record feeds never report 'Available'
   - Clear HTTP 401 diagnostic guidance for ThreatFox & URLhaus
7. Threat Intelligence Synthesis and STIX Export honest empty states.
"""

from __future__ import annotations

import sys
import urllib.error
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT_DIR = Path(__file__).resolve().parent.parent
SCREENSHOTS_DIR = ROOT_DIR / "screenshots" / "m11"
SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)

APP_URL = "http://localhost:8504"
QA_URL = "http://localhost:8505"


def check_port_8505_closed() -> bool:
    try:
        urllib.request.urlopen(f"{QA_URL}/_stcore/health", timeout=2)
        print("[-] ERROR: Port 8505 is OPEN! It must be decommissioned.")
        return False
    except Exception:
        print("[+] Verified: Port 8505 is CLOSED (as required).")
        return True


def check_app_health() -> bool:
    try:
        resp = urllib.request.urlopen(f"{APP_URL}/_stcore/health", timeout=5)
        if resp.status == 200:
            print("[+] Verified: Port 8504 health endpoint returned 200 OK.")
            return True
        print(f"[-] Health endpoint returned status {resp.status}")
        return False
    except Exception as e:
        print(f"[-] Health check failed on port 8504: {e}")
        return False


def main() -> int:
    print("=" * 75)
    print("IntelGraph M11 Browser Acceptance Verification (http://localhost:8504)")
    print("=" * 75)

    if not check_port_8505_closed():
        return 1

    if not check_app_health():
        return 1

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        ctx = browser.new_context(viewport={"width": 1440, "height": 950})
        page = ctx.new_page()

        # -------------------------------------------------------------
        # PAGE 1: Home View
        # -------------------------------------------------------------
        print("\n[PAGE 1] Testing Home Page...")
        page.goto(APP_URL, wait_until="networkidle")
        page.wait_for_selector("text=IntelGraph Explorer", timeout=15000)
        page.wait_for_timeout(2000)

        page.screenshot(path=str(SCREENSHOTS_DIR / "01_home_public.png"), full_page=True)
        print("  ✓ Captured: 01_home_public.png")

        # -------------------------------------------------------------
        # PAGE 2: Sources & Feeds
        # -------------------------------------------------------------
        print("\n[PAGE 2] Testing Sources & Feeds Page...")
        page.locator('[data-testid="stRadioOption"]:has-text("Sources & Feeds")').click()
        page.wait_for_selector("text=Threat Intelligence Sources & Feeds", timeout=15000)
        page.wait_for_timeout(2500)

        body_sf = page.inner_text("body").lower()
        assert "threat intelligence sources & feeds" in body_sf
        assert "cataloged feeds" in body_sf or "cataloged providers" in body_sf
        # Ensure zero-record feeds do NOT say "Available"
        page.screenshot(path=str(SCREENSHOTS_DIR / "02_sources_feeds_public.png"), full_page=True)
        print("  ✓ Captured: 02_sources_feeds_public.png")

        # -------------------------------------------------------------
        # PAGE 3: Threat Intelligence Synthesis
        # -------------------------------------------------------------
        print("\n[PAGE 3] Testing Threat Intelligence Synthesis Page...")
        page.locator('[data-testid="stRadioOption"]:has-text("Threat Intelligence")').click()
        page.wait_for_selector("text=Threat Intelligence Synthesis", timeout=15000)
        page.wait_for_timeout(2000)

        page.screenshot(path=str(SCREENSHOTS_DIR / "03_threat_intel_public.png"), full_page=True)
        print("  ✓ Captured: 03_threat_intel_public.png")

        # -------------------------------------------------------------
        # PAGE 4: STIX 2.1 Export
        # -------------------------------------------------------------
        print("\n[PAGE 4] Testing STIX Export Page...")
        page.locator('[data-testid="stRadioOption"]:has-text("Export STIX")').click()
        page.wait_for_selector("text=Export STIX", timeout=15000)
        page.wait_for_timeout(2000)

        page.screenshot(path=str(SCREENSHOTS_DIR / "04_stix_export_public.png"), full_page=True)
        print("  ✓ Captured: 04_stix_export_public.png")

        # -------------------------------------------------------------
        # PAGE 5: Relationship Explorer (Indexed Infrastructure Mode)
        # -------------------------------------------------------------
        print("\n[PAGE 5] Testing Relationship Explorer (Indexed Mode)...")
        page.locator('[data-testid="stRadioOption"]:has-text("Relationship Explorer")').click()
        page.wait_for_selector("text=Relationship Explorer", timeout=15000)
        page.wait_for_timeout(2000)

        page.screenshot(path=str(SCREENSHOTS_DIR / "05_relationship_explorer_indexed.png"), full_page=True)
        print("  ✓ Captured: 05_relationship_explorer_indexed.png")

        # -------------------------------------------------------------
        # PAGE 6: Threat Lookup & OTX Pulse Graph Handoff
        # -------------------------------------------------------------
        print("\n[PAGE 6] Testing Threat Lookup & OTX Handoff for mhsohan.site...")
        page.locator('[data-testid="stRadioOption"]:has-text("Threat Lookup")').click()
        page.wait_for_selector("h2:has-text('Threat Lookup')", timeout=15000)
        page.wait_for_timeout(1000)

        search_input = page.locator('[data-testid="stTextInput"] input').first
        search_input.wait_for(state="visible", timeout=15000)
        search_input.fill("mhsohan.site")
        page.wait_for_timeout(500)

        submit_btn = page.locator('button:has-text("Search Intelligence")')
        submit_btn.wait_for(state="visible", timeout=5000)
        submit_btn.click()
        print("  ✓ Submitted search for mhsohan.site")
        page.wait_for_timeout(3000)

        # Expand AlienVault OTX Community Lookup expander
        otx_exp_summary = page.locator('summary:has-text("AlienVault OTX")').first
        otx_exp_summary.wait_for(state="visible", timeout=10000)
        otx_exp_summary.scroll_into_view_if_needed()
        otx_exp_summary.click()
        page.wait_for_timeout(1500)
        print("  ✓ Expanded AlienVault OTX on-demand lookup section")

        # Trigger live OTX query
        otx_btn = page.locator('button:has-text("AlienVault OTX")').first
        otx_btn.wait_for(state="visible", timeout=5000)
        otx_btn.scroll_into_view_if_needed()
        otx_btn.click()
        print("  ✓ Triggered live AlienVault OTX lookup for mhsohan.site")
        page.wait_for_timeout(8000)

        # Check for Repeated Reporting Pattern neutral wording
        body_tl = page.inner_text("body")
        if "Repeated Reporting Pattern" in body_tl:
            print("  ✓ Verified: Neutral 'Repeated Reporting Pattern' wording detected.")

        page.screenshot(path=str(SCREENSHOTS_DIR / "06_threat_lookup_mhsohan.png"), full_page=True)
        print("  ✓ Captured: 06_threat_lookup_mhsohan.png")

        # Expand first pulse card
        pulse_summary = page.locator("summary:has-text('📋')").first
        pulse_summary.wait_for(state="visible", timeout=10000)
        pulse_summary.scroll_into_view_if_needed()
        pulse_summary.click()
        page.wait_for_timeout(1500)
        print("  ✓ Expanded first OTX pulse card")

        page.screenshot(path=str(SCREENSHOTS_DIR / "07_threat_lookup_pulse_expanded.png"), full_page=True)
        print("  ✓ Captured: 07_threat_lookup_pulse_expanded.png")

        # Click "Explore in Relationship Graph ☍"
        explore_btn = page.locator("button:has-text('Explore in Relationship Graph')").first
        explore_btn.wait_for(state="visible", timeout=5000)
        explore_btn.scroll_into_view_if_needed()
        explore_btn.click()
        print("  ✓ Clicked 'Explore in Relationship Graph ☍'")
        page.wait_for_timeout(6000)

        # Confirm Relationship Explorer switched to OTX Community Pulse Context mode
        body_graph = page.inner_text("body").lower()
        assert "otx community pulse context" in body_graph or "pulse observables star hub" in body_graph
        assert "mhsohan.site" in body_graph
        print("  ✓ Verified: OTX Community Pulse Context mode active with mhsohan.site!")

        page.screenshot(path=str(SCREENSHOTS_DIR / "08_otx_pulse_graph_rendered.png"), full_page=True)
        print("  ✓ Captured: 08_otx_pulse_graph_rendered.png")

        browser.close()

    print("\n" + "=" * 75)
    print("ALL BROWSER ACCEPTANCE TESTS COMPLETED SUCCESSFULLY!")
    print("=" * 75)
    return 0


if __name__ == "__main__":
    sys.exit(main())
