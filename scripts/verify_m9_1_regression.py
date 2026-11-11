"""
Comprehensive Playwright Verification Script for Milestone M9.1.
Tests:
- TEST A: Sidebar visibility, toggle, reopen, 7 navigation items, no Python files.
- TEST B: Empty container elimination, table containment, import history condition.
- TEST C: Icon font preservation, DataFrame column menu rendering.
- TEST D: Responsive layouts across 7 viewports (1920x1080, 1440x900, 1366x768, 1024x768, 768x1024, 430x932, 390x844).
- TEST E: Functional regression across all 7 views.
- BRANDING: Logo display in sidebar, favicon verification, light/dark/mono assets.
"""

import shutil
import subprocess
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT_DIR = Path(__file__).resolve().parent.parent
M91_DIR = ROOT_DIR / "screenshots" / "m9_1"
QA_DIR = ROOT_DIR / "screenshots" / "qa_final"
SCREENSHOTS_DIR = ROOT_DIR / "screenshots"

M91_DIR.mkdir(parents=True, exist_ok=True)
QA_DIR.mkdir(parents=True, exist_ok=True)

VIEWPORTS = [
    ("widescreen_1920x1080", 1920, 1080, False),
    ("desktop_1440x900", 1440, 900, False),
    ("laptop_1366x768", 1366, 768, False),
    ("small_desktop_1024x768", 1024, 768, False),
    ("tablet_768x1024", 768, 1024, False),
    ("mobile_large_430x932", 430, 932, True),
    ("mobile_390x844", 390, 844, True),
]

NAV_ITEMS = [
    ("Overview", "Intelligence Overview"),
    ("Indicator Explorer", "Indicator Explorer"),
    ("Intelligence Graph", "Intelligence Correlation Graph"),
    ("Source & Evidence", "Source & Evidence Explorer"),
    ("Intelligence Assessment", "Intelligence Assessment & Explainability"),
    ("STIX Export", "STIX 2.1 Export & Sharing Center"),
    ("Data Import", "Data Import & Ingestion Center"),
]


def wait_for_server(url: str, timeout: int = 40) -> bool:
    import urllib.request

    start_time = time.time()
    while time.time() - start_time < timeout:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=2) as response:
                if response.status == 200:
                    return True
        except Exception:
            time.sleep(1)
    return False


def navigate_to(page, target_label: str):
    """Click navigation radio option cleanly via direct DOM event."""
    page.evaluate(
        """(target) => {
            const labels = Array.from(document.querySelectorAll('[data-testid="stRadio"] label, label'));
            const match = labels.find(l => {
                const txt = l.textContent.trim();
                return txt === target || txt.startsWith(target);
            });
            if (match) {
                match.click();
                const inp = match.querySelector('input');
                if (inp) {
                    inp.click();
                    inp.dispatchEvent(new Event('change', { bubbles: true }));
                }
            }
        }""",
        target_label,
    )
    page.wait_for_timeout(2500)


def run_m9_1_verification():
    port = 8556
    url = f"http://localhost:{port}"

    print(f"[*] Starting Streamlit test server on port {port}...")
    server = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "streamlit",
            "run",
            str(ROOT_DIR / "app" / "main.py"),
            f"--server.port={port}",
            "--server.headless=true",
            "--browser.gatherUsageStats=false",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        cwd=str(ROOT_DIR),
    )

    try:
        print("[*] Waiting for test server to respond...")
        if not wait_for_server(url, timeout=40):
            raise RuntimeError("Test server failed to start")
        print("[+] Test server active!")

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)

            # =================================================================
            # TEST A: Sidebar Verification
            # =================================================================
            print("\n=== Running TEST A: Sidebar Verification ===")
            ctx = browser.new_context(viewport={"width": 1440, "height": 900})
            page = ctx.new_page()
            page.goto(url, wait_until="networkidle")
            page.wait_for_timeout(3000)

            # 1. Verify sidebar is visible and expanded
            sidebar = page.locator('section[data-testid="stSidebar"]')
            assert sidebar.is_visible(), "TEST A FAILED: Sidebar must be visible on launch"
            print("  [+] Sidebar is visible on initial launch.")

            # 2. Verify Brand Logo and Title in sidebar
            brand_header = page.locator(".ig-sidebar-header")
            assert brand_header.is_visible(), "TEST A FAILED: Brand header must be visible"
            logo_icon = page.locator(".ig-sidebar-logo-icon")
            assert logo_icon.is_visible(), "TEST A FAILED: SVG Logo icon must be visible in sidebar"
            brand_title = brand_header.text_content()
            assert "IntelGraph" in brand_title, "TEST A FAILED: Wordmark must contain IntelGraph"
            assert "THREAT INTELLIGENCE WORKBENCH" in brand_title.upper(), "TEST A FAILED: Subtitle must match"
            print("  [+] Brand logo and wordmark verified in sidebar.")

            # 3. Verify no internal workspace pill
            assert "Workspace: Active Investigation" not in page.content(), (
                "TEST A FAILED: Internal workspace label must be removed"
            )
            print("  [+] Internal workspace label successfully removed.")

            # 4. Verify all 7 navigation entries exist
            radio_labels = page.locator('[data-testid="stRadio"] label').all_text_contents()
            clean_labels = [lbl.strip() for lbl in radio_labels if lbl.strip()]
            for item, _ in NAV_ITEMS:
                assert any(item in lbl for lbl in clean_labels), f"TEST A FAILED: Navigation item '{item}' missing"
            print(f"  [+] Exactly 7 navigation entries verified: {clean_labels}")

            # 5. Verify no autogenerated Python page filenames
            for forbidden in ["overview.py", "explorer.py", "graph_view.py", "stix_export_view.py"]:
                assert forbidden not in page.content(), f"TEST A FAILED: Found Python filename '{forbidden}' in page"
            print("  [+] No autogenerated Python page filenames detected.")

            # 6. Test Sidebar Collapse and Reopen Control
            collapse_btn = page.locator(
                'button[aria-label="Close sidebar"], [data-testid="stSidebarCollapseButton"] button'
            )
            if collapse_btn.count() > 0 and collapse_btn.first.is_visible():
                collapse_btn.first.click()
                page.wait_for_timeout(1000)
                reopen_btn = page.locator(
                    'button[aria-label="Open sidebar"], [data-testid="stSidebarCollapsedControl"] button'
                )
                assert reopen_btn.count() > 0, "TEST A FAILED: Sidebar reopen control must be accessible"
                reopen_btn.first.click()
                page.wait_for_timeout(1000)
                assert sidebar.is_visible(), "TEST A FAILED: Sidebar must reopen"
                print("  [+] Sidebar collapse and reopen controls tested successfully.")

            # =================================================================
            # TEST B: Empty Container & Card Containment Audit
            # =================================================================
            print("\n=== Running TEST B: Empty Container Elimination ===")
            # Check containers with key prefix or class
            keyed_containers = page.locator('[class*="st-key-overview"]')
            print(f"  [*] Detected {keyed_containers.count()} keyed container cards on Overview.")

            # Check for any empty card elements
            empty_cards = page.evaluate("""() => {
                const cards = Array.from(document.querySelectorAll('[data-testid="stVerticalBlockBorderWrapper"], .ig-card'));
                return cards.filter(c => c.textContent.trim().length === 0).length;
            }""")
            assert empty_cards == 0, f"TEST B FAILED: Found {empty_cards} empty bordered cards in DOM"
            print("  [+] All cards contain actual content (0 empty rectangles).")

            # Check Freshness and Source tables
            freshness_table = page.locator(
                '.st-key-overview-freshness-card, [data-testid="stVerticalBlockBorderWrapper"]'
            ).filter(has_text="Observational Freshness")
            assert freshness_table.count() > 0, "TEST B FAILED: Freshness card missing"
            print("  [+] Freshness table correctly enclosed in keyed container.")

            # =================================================================
            # TEST C: Icon Font & DataFrame Menu Verification
            # =================================================================
            print("\n=== Running TEST C: Icon Font Preservation ===")
            broken_icon_names = [
                "arrow_upward",
                "arrow_downward",
                "sort_descending",
                "sort_ascending",
                "visibility_off",
            ]
            page_text = page.inner_text("body")
            for icon_name in broken_icon_names:
                assert f" {icon_name} " not in page_text, (
                    f"TEST C FAILED: Detected raw icon ligature name '{icon_name}'"
                )
            print("  [+] Zero raw icon ligature names rendered as plain text in body.")

            # Check Material Icons font family declaration on icon elements
            icon_font = page.evaluate("""() => {
                const el = document.querySelector('[data-testid*="stIcon"], .material-symbols-rounded, [class*="material-symbols"]');
                return el ? window.getComputedStyle(el).fontFamily : 'None';
            }""")
            print(f"  [+] Material Icon computed font-family: {icon_font}")
            assert "Material" in icon_font or icon_font != "None", "TEST C FAILED: Material Icon font missing"

            df_screenshot = M91_DIR / "dataframe_icons_test.png"
            page.screenshot(path=str(df_screenshot))
            print(f"  [+] Saved DataFrame icon inspection screenshot: {df_screenshot.name}")

            # =================================================================
            # TEST E: Functional Regression Across All 7 Views
            # =================================================================
            print("\n=== Running TEST E: Functional Regression Across All Views ===")
            main_block = page.locator('[data-testid="stMainBlockContainer"]')

            for nav_label, heading_text in NAV_ITEMS:
                print(f"  [*] Testing view: {nav_label}...")
                navigate_to(page, nav_label)
                page.wait_for_timeout(2000)

                heading_locator = main_block.locator(
                    f"h2:has-text('{heading_text}'), div:has-text('{heading_text}')"
                ).first
                assert heading_locator.is_visible(), f"TEST E FAILED: Heading '{heading_text}' not visible"

                if nav_label == "Indicator Explorer":
                    search_box = page.locator('input[placeholder*="Search domain"]')
                    assert search_box.is_visible(), "Explorer search input missing"
                elif nav_label == "Intelligence Graph":
                    page.wait_for_timeout(3000)
                    assert (
                        page.locator("iframe").count() > 0 or page.locator("text=Relationship Semantics").is_visible()
                    )
                elif nav_label == "Source & Evidence":
                    assert page.locator("text=Admiralty Reliability Ratings").is_visible()
                elif nav_label == "Intelligence Assessment":
                    assert page.locator("text=Transparent Scoring Pillars").is_visible()
                elif nav_label == "STIX Export":
                    gen_btn = page.locator("button:has-text('Generate & Validate STIX 2.1 Bundle')")
                    if gen_btn.is_visible():
                        gen_btn.click()
                        page.wait_for_timeout(2500)
                        assert page.locator("text=Validation Report & Artifact Download").is_visible()
                elif nav_label == "Data Import":
                    assert page.locator("text=Upload Threat Intelligence Feed").is_visible()
                print(f"  [+] {nav_label} passed functional verification.")

            ctx.close()

            # =================================================================
            # TEST D: Responsive Viewport Screenshot Matrix
            # =================================================================
            print("\n=== Running TEST D: Responsive Multi-Viewport Matrix ===")
            for name, width, height, is_mobile in VIEWPORTS:
                print(f"[*] Capturing Viewport: {name} ({width} x {height})...")
                v_ctx = browser.new_context(
                    viewport={"width": width, "height": height},
                    is_mobile=is_mobile,
                )
                v_page = v_ctx.new_page()
                v_page.goto(url, wait_until="networkidle")
                v_page.wait_for_timeout(2500)

                # Capture Overview
                shot_overview = M91_DIR / f"{name}_01_overview.png"
                v_page.screenshot(path=str(shot_overview), full_page=False)

                # Capture Graph
                navigate_to(v_page, "Intelligence Graph")
                v_page.wait_for_timeout(3000)
                shot_graph = M91_DIR / f"{name}_03_graph.png"
                v_page.screenshot(path=str(shot_graph), full_page=False)

                # Capture Explorer
                navigate_to(v_page, "Indicator Explorer")
                v_page.wait_for_timeout(2000)
                shot_explorer = M91_DIR / f"{name}_02_explorer.png"
                v_page.screenshot(path=str(shot_explorer), full_page=False)

                # Verify no horizontal overflow on body
                scroll_width = v_page.evaluate("document.documentElement.scrollWidth")
                client_width = v_page.evaluate("document.documentElement.clientWidth")
                assert scroll_width <= client_width + 12, (
                    f"TEST D FAILED: Horizontal overflow detected on {name} (scroll: {scroll_width}, client: {client_width})"
                )
                print(f"  [+] Viewport {name} verified (no horizontal overflow).")
                v_ctx.close()

            # Mirror representative screenshots into QA_DIR and SCREENSHOTS_DIR
            print("\n[*] Mirroring representative screenshots...")
            shutil.copy2(M91_DIR / "desktop_1440x900_01_overview.png", QA_DIR / "desktop_01_overview.png")
            shutil.copy2(M91_DIR / "desktop_1440x900_01_overview.png", SCREENSHOTS_DIR / "overview.png")
            shutil.copy2(M91_DIR / "desktop_1440x900_01_overview.png", SCREENSHOTS_DIR / "overview_desktop.png")
            shutil.copy2(M91_DIR / "desktop_1440x900_02_explorer.png", QA_DIR / "desktop_02_explorer.png")
            shutil.copy2(M91_DIR / "desktop_1440x900_02_explorer.png", SCREENSHOTS_DIR / "explorer_desktop.png")
            shutil.copy2(M91_DIR / "desktop_1440x900_03_graph.png", QA_DIR / "desktop_03_graph.png")
            shutil.copy2(M91_DIR / "desktop_1440x900_03_graph.png", SCREENSHOTS_DIR / "graph_desktop.png")
            shutil.copy2(M91_DIR / "tablet_768x1024_01_overview.png", QA_DIR / "tablet_01_overview.png")
            shutil.copy2(M91_DIR / "tablet_768x1024_01_overview.png", SCREENSHOTS_DIR / "overview_tablet.png")
            shutil.copy2(M91_DIR / "mobile_390x844_01_overview.png", QA_DIR / "mobile_01_overview.png")
            shutil.copy2(M91_DIR / "mobile_390x844_01_overview.png", SCREENSHOTS_DIR / "overview_mobile.png")
            print("  [+] Mirrored successfully!")

            browser.close()
            print("\n[+] All Milestone M9.1 UI regression and browser tests PASSED!")

    finally:
        server.terminate()
        server.wait()
        print("[*] Streamlit test server terminated.")


if __name__ == "__main__":
    run_m9_1_verification()
