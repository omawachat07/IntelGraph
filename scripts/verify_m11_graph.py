"""
Verification script for M11 Relationship Explorer Graph rendering:
1. QA Mode: Indexed Infrastructure Graph with real nodes and relationships.
2. OTX Pulse Context Mode: End-to-end transition from Threat Lookup to Relationship Explorer star-hub graph.
"""

import time
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT_DIR = Path(__file__).resolve().parent.parent
SCREENSHOTS_DIR = ROOT_DIR / "screenshots" / "m11"
SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)

QA_URL = "http://127.0.0.1:8505"

def main() -> None:
    print("=" * 75)
    print("M11 Relationship Explorer & OTX Hub Graph Verification")
    print("=" * 75)

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        ctx = browser.new_context(viewport={"width": 1440, "height": 900})
        page = ctx.new_page()

        # -------------------------------------------------------------
        # 1. QA Indexed Infrastructure Graph
        # -------------------------------------------------------------
        print("\n[STEP 1] Navigating to QA Relationship Explorer...")
        page.goto(QA_URL, wait_until="networkidle")
        page.wait_for_selector("text=IntelGraph Explorer", timeout=15000)
        page.locator('[data-testid="stRadioOption"]:has-text("Relationship Explorer")').click()
        page.wait_for_timeout(4000)

        page.screenshot(path=str(SCREENSHOTS_DIR / "10_qa_relationship_explorer_graph.png"), full_page=True)
        print("  ✓ Saved: 10_qa_relationship_explorer_graph.png")

        # -------------------------------------------------------------
        # 2. Threat Lookup -> OTX Community Pulse Context
        # -------------------------------------------------------------
        print("\n[STEP 2] Navigating to Threat Lookup and querying OTX...")
        page.locator('[data-testid="stRadioOption"]:has-text("Threat Lookup")').click()
        search_input = page.locator('[data-testid="stTextInput"] input').first
        search_input.wait_for(state="visible", timeout=15000)
        search_input.fill("mhsohan.site")
        search_input.press("Enter")
        page.wait_for_timeout(500)

        submit_btn = page.locator('button:has-text("Search Intelligence")')
        if submit_btn.count() > 0:
            submit_btn.click()
            page.wait_for_timeout(2500)

        # Open AlienVault OTX Community Lookup expander
        otx_exp_summary = page.locator('summary:has-text("Perform Ad-Hoc Community Lookup")')
        otx_exp_summary.wait_for(state="visible", timeout=10000)
        otx_exp_summary.scroll_into_view_if_needed()
        otx_exp_summary.click()
        page.wait_for_timeout(1000)

        # Click Check / Refresh AlienVault OTX
        otx_btn = page.locator('button:has-text("AlienVault OTX")')
        otx_btn.wait_for(state="visible", timeout=5000)
        otx_btn.click()
        print("  ✓ Clicked Check AlienVault OTX")
        page.wait_for_timeout(8000)

        # Open the first pulse details/expander
        pulse_summary = page.locator("summary:has-text('📋')").first
        pulse_summary.wait_for(state="visible", timeout=10000)
        pulse_summary.scroll_into_view_if_needed()
        pulse_summary.click()
        page.wait_for_timeout(1000)
        print("  ✓ Expanded first pulse card")

        page.screenshot(path=str(SCREENSHOTS_DIR / "11_threat_lookup_otx_explore_button.png"), full_page=True)
        print("  ✓ Saved: 11_threat_lookup_otx_explore_button.png")

        # Click "Explore in Relationship Graph" button
        explore_btn = page.locator("button:has-text('Explore in Relationship Graph')").first
        explore_btn.wait_for(state="visible", timeout=5000)
        explore_btn.click()
        print("  ✓ Clicked 'Explore in Relationship Graph ☍'")
        page.wait_for_timeout(5000)

        # Check for OTX Community Pulse Context mode
        body = page.inner_text("body")
        assert "OTX Community Pulse Context" in body or "Pulse Observables Star Hub" in body
        print("  ✓ Successfully navigated to OTX Community Pulse Context graph mode!")

        page.screenshot(path=str(SCREENSHOTS_DIR / "12_otx_pulse_context_graph_rendered.png"), full_page=True)
        print("  ✓ Saved: 12_otx_pulse_context_graph_rendered.png")

        browser.close()

    print("\nGraph verification finished successfully!")

if __name__ == "__main__":
    main()
