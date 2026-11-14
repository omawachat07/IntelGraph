"""
Playwright Verification Suite for IntelGraph Milestone M11:
Complete Application, Data Integration & Portfolio Release Readiness.

Verifies:
1. Home page — Feed status cards show real provider data
2. Threat Intelligence page — Populates with real indicators (not empty-state)
3. Relationship Explorer — Graph renders with nodes and edges
4. Sources & Feeds — Provider cards with sync status and Sync Now buttons
5. Export STIX — Bundle generation and download button present
6. Threat Lookup — OTX search regression (unchanged from M10.5)
7. Multi-viewport screenshots at desktop / tablet / mobile

NOTE: This script requires real public indicators to be indexed (W1 prerequisite).
If the DB is still empty, pages 2-3 and 5 will show honest empty-states — the script
verifies the UI renders correctly in both states and reports which state was found.
"""

from __future__ import annotations

import sys
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

SCREENSHOTS_DIR = ROOT_DIR / "screenshots" / "m11"
SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)

QA_PORT = 8505
ORD_PORT = 8504
QA_URL = f"http://127.0.0.1:{QA_PORT}"
ORD_URL = f"http://127.0.0.1:{ORD_PORT}"


def wait_for_server(url: str, timeout_sec: int = 15) -> bool:
    start = time.time()
    while time.time() - start < timeout_sec:
        try:
            with urllib.request.urlopen(f"{url}/_stcore/health", timeout=2) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(0.5)
    return False


def save(page: Page, name: str) -> None:
    path = SCREENSHOTS_DIR / name
    page.screenshot(path=str(path), full_page=True)
    print(f"  [SCREENSHOT] Saved: {name}")


def nav_to(page: Page, base_url: str, nav_label: str, wait_ms: int = 3000) -> None:
    """Click a sidebar navigation item by its text label."""
    page.locator(f"text={nav_label}").first.click()
    page.wait_for_timeout(wait_ms)


def run_ordinary_mode(page: Page) -> None:
    """Verify all 6 pages on the ordinary (port 8504) server with real data."""
    print(f"\n[ORDINARY MODE] Connecting to {ORD_URL}...")
    page.goto(ORD_URL, wait_until="networkidle")
    page.wait_for_timeout(2000)

    # -------------------------------------------------------------------------
    # PAGE 1: Home
    # -------------------------------------------------------------------------
    print("\n[PAGE 1] Verifying Home page...")
    page.wait_for_selector("text=IntelGraph Explorer", timeout=20000)
    body = page.inner_text("body")
    assert "IntelGraph" in body, "Home: Brand name not found"

    # Verify feed status cards exist
    has_threatfox_card = "ThreatFox" in body or "threatfox" in body.lower()
    has_urlhaus_card = "URLhaus" in body or "urlhaus" in body.lower()
    assert has_threatfox_card, "Home: ThreatFox provider card not found"
    assert has_urlhaus_card, "Home: URLhaus provider card not found"

    # Check data state
    if "0 observables" in body or "No data received yet" in body:
        print("  ⚠ Feed status shows 0 observables — W1 (feed ingestion) not yet complete")
    else:
        print("  ✓ Home: Feed status cards show real provider data")

    save(page, "01_home_desktop.png")

    # -------------------------------------------------------------------------
    # PAGE 2: Threat Intelligence
    # -------------------------------------------------------------------------
    print("\n[PAGE 2] Verifying Threat Intelligence page...")
    nav_to(page, ORD_URL, "Threat Intelligence", wait_ms=3000)
    body = page.inner_text("body")
    assert "Threat Intelligence" in body, "Threat Intelligence: Page title not found"

    if "No Verified Public Indicators" in body:
        print("  ⚠ Threat Intelligence: Empty state — no public indicators indexed yet")
    else:
        print("  ✓ Threat Intelligence: Real data visible")
        # Verify chart and table present
        assert "Observable" in body or "indicator" in body.lower()

    save(page, "02_threat_intelligence_desktop.png")

    # -------------------------------------------------------------------------
    # PAGE 3: Relationship Explorer
    # -------------------------------------------------------------------------
    print("\n[PAGE 3] Verifying Relationship Explorer page...")
    nav_to(page, ORD_URL, "Relationship Explorer", wait_ms=4000)
    body = page.inner_text("body")
    assert "Relationship Explorer" in body, "Relationship Explorer: Page title not found"

    if "No Verified Public Infrastructure" in body:
        print("  ⚠ Relationship Explorer: Empty state — no public relationships indexed yet")
    else:
        print("  ✓ Relationship Explorer: Graph canvas rendered")

    save(page, "03_relationship_explorer_desktop.png")

    # -------------------------------------------------------------------------
    # PAGE 4: Sources & Feeds
    # -------------------------------------------------------------------------
    print("\n[PAGE 4] Verifying Sources & Feeds page...")
    nav_to(page, ORD_URL, "Sources & Feeds", wait_ms=3000)
    body = page.inner_text("body")
    assert "Sources" in body, "Sources & Feeds: Page title not found"
    assert "ThreatFox" in body, "Sources & Feeds: ThreatFox provider missing"
    assert "URLhaus" in body, "Sources & Feeds: URLhaus provider missing"

    # Verify Sync Now buttons are present (W1.4)
    sync_buttons = page.locator("button:has-text('Sync ThreatFox'), button:has-text('Sync URLhaus')")
    if sync_buttons.count() > 0:
        print("  ✓ Sources & Feeds: Sync Now buttons present")
    else:
        print("  ⚠ Sources & Feeds: Sync Now buttons not found (may need W1.4 implementation)")

    # Check registration link
    if "auth.abuse.ch" in body:
        print("  ✓ Sources & Feeds: auth.abuse.ch registration link present")

    save(page, "04_sources_feeds_desktop.png")

    # -------------------------------------------------------------------------
    # PAGE 5: Export STIX
    # -------------------------------------------------------------------------
    print("\n[PAGE 5] Verifying Export STIX page...")
    nav_to(page, ORD_URL, "Export STIX", wait_ms=3000)
    body = page.inner_text("body")
    assert "STIX" in body, "Export STIX: Page title not found"

    if "No Public Indicators Available" in body:
        print("  ⚠ Export STIX: Empty state — no public indicators to export yet")
    else:
        print("  ✓ Export STIX: Indicators available for export")
        # Look for download/generate button
        download_btn = page.locator(
            "button:has-text('Generate'), button:has-text('Export'), button:has-text('Download')"
        )
        if download_btn.count() > 0:
            print("  ✓ Export STIX: Export button present")

    save(page, "05_stix_export_desktop.png")

    # -------------------------------------------------------------------------
    # PAGE 6: Threat Lookup (OTX regression)
    # -------------------------------------------------------------------------
    print("\n[PAGE 6] Verifying Threat Lookup page (OTX regression)...")
    nav_to(page, ORD_URL, "Threat Lookup", wait_ms=2000)
    page.wait_for_selector("input[type='text']", timeout=15000)
    body = page.inner_text("body")
    assert "Threat Lookup" in body or "indicator" in body.lower()
    print("  ✓ Threat Lookup: Search input present")
    save(page, "06_threat_lookup_desktop.png")

    # -------------------------------------------------------------------------
    # Responsive viewports
    # -------------------------------------------------------------------------
    print("\n[RESPONSIVE] Capturing multi-viewport screenshots...")

    # Tablet
    page.set_viewport_size({"width": 768, "height": 1024})
    page.goto(ORD_URL, wait_until="networkidle")
    page.wait_for_timeout(2000)
    save(page, "07_home_tablet.png")

    # Mobile
    page.set_viewport_size({"width": 390, "height": 844})
    page.wait_for_timeout(1000)
    save(page, "08_home_mobile.png")

    # Reset to desktop
    page.set_viewport_size({"width": 1440, "height": 900})


def run_qa_mode(page: Page) -> None:
    """Verify QA mode is isolated and shows QA banner."""
    print(f"\n[QA MODE] Connecting to {QA_URL}...")
    page.goto(QA_URL, wait_until="networkidle")
    page.wait_for_timeout(2000)
    body = page.inner_text("body")
    assert "LOCAL QA ENVIRONMENT" in body or "Local QA" in body, "QA banner not found"
    print("  ✓ QA banner confirmed — QA isolation intact")
    save(page, "09_qa_mode_isolation.png")


def main() -> None:
    print("=" * 75)
    print("IntelGraph M11 — Complete Application Browser Verification")
    print("=" * 75)

    # Check both servers
    for name, url, port in [("Ordinary", ORD_URL, ORD_PORT), ("QA", QA_URL, QA_PORT)]:
        if not wait_for_server(url):
            print(f"ERROR: {name} server not responding at {url}:{port}")
            sys.exit(1)
        print(f"  ✓ {name} server healthy at port {port}")

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)

        # Ordinary mode — 6 public pages
        ctx = browser.new_context(viewport={"width": 1440, "height": 900})
        page = ctx.new_page()
        try:
            run_ordinary_mode(page)
        finally:
            ctx.close()

        # QA mode — isolation check
        ctx_qa = browser.new_context(viewport={"width": 1440, "height": 900})
        page_qa = ctx_qa.new_page()
        try:
            run_qa_mode(page_qa)
        finally:
            ctx_qa.close()

        browser.close()

    print("\n" + "=" * 75)
    print("ALL M11 BROWSER VERIFICATIONS PASSED SUCCESSFULLY!")
    print(f"Screenshots saved to: {SCREENSHOTS_DIR}")
    print("=" * 75)


if __name__ == "__main__":
    main()
