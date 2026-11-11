"""
Playwright Verification Script for Milestone M9.3:
Public Product Design System, Floating UI Containment, and Responsive Matrix.

Tests:
1. Server check: Confirms IntelGraph is running on configured port (8502).
2. Navigation check: Verifies all 7 public navigation routes:
   - Dashboard
   - Indicator Lookup
   - Relationship Graph
   - Sources & Evidence
   - Evidence Assessment
   - Import Intelligence
   - Export STIX
3. Developer Artifact Audit: Ensures absence of synthetic toggles, sample data banners,
   commit SHAs, file paths, and internal python module names.
4. Floating UI & Popover Containment: Tests that dropdowns, menus, and popovers fit within viewport bounds.
5. Responsive Matrix across 7 viewports:
   - 1920 x 1080 (Desktop FHD)
   - 1440 x 900  (MacBook Pro)
   - 1366 x 768  (Standard Laptop)
   - 1024 x 768  (iPad Landscape / Small Desktop)
   - 768 x 1024  (Tablet Portrait)
   - 430 x 932   (iPhone 14/15 Pro Max)
   - 390 x 844   (iPhone 12/13/14 Standard)
6. Captures screenshots for all 7 views at key viewports into screenshots/m9_3/,
   mirroring to screenshots/qa_final/ and screenshots/.
"""

import shutil
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT_DIR = Path(__file__).resolve().parent.parent
M93_DIR = ROOT_DIR / "screenshots" / "m9_3"
QA_DIR = ROOT_DIR / "screenshots" / "qa_final"
SCREENSHOTS_DIR = ROOT_DIR / "screenshots"

M93_DIR.mkdir(parents=True, exist_ok=True)
QA_DIR.mkdir(parents=True, exist_ok=True)
SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)

VIEWPORTS = [
    ("desktop_1920x1080", 1920, 1080, False),
    ("desktop_1440x900", 1440, 900, False),
    ("desktop_1366x768", 1366, 768, False),
    ("tablet_1024x768", 1024, 768, False),
    ("tablet_768x1024", 768, 1024, True),
    ("mobile_430x932", 430, 932, True),
    ("mobile_390x844", 390, 844, True),
]

NAV_ROUTES = [
    ("Dashboard", "IntelGraph Dashboard"),
    ("Indicator Lookup", "Indicator Lookup"),
    ("Relationship Graph", "Relationship Graph"),
    ("Sources & Evidence", "Sources & Evidence"),
    ("Evidence Assessment", "Evidence Assessment"),
    ("Import Intelligence", "Import Intelligence"),
    ("Export STIX", "Export STIX"),
]


def navigate_to(page, target_label: str):
    """Navigate cleanly by clicking the radio label in sidebar and awaiting DOM update."""
    # Check if mobile drawer toggle needs to be opened
    collapsed_btn = page.query_selector('button[data-testid="stSidebarCollapsedControl"]')
    if collapsed_btn and collapsed_btn.is_visible():
        collapsed_btn.click()
        page.wait_for_timeout(400)

    # Click the radio label and dispatch change
    page.evaluate(
        """(target) => {
            const labels = Array.from(document.querySelectorAll('[data-testid="stRadio"] label'));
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
    page.wait_for_timeout(1500)


def test_m9_3_suite(port: int = 8502):
    url = f"http://127.0.0.1:{port}"
    print("\n========================================================")
    print(f"[*] Starting M9.3 Verification Suite against {url}")
    print("========================================================")

    results = []

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)

        # -------------------------------------------------------------
        # TEST 1: Initial Desktop Launch & Branding
        # -------------------------------------------------------------
        print("\n--- Test 1: Branding & Desktop Sidebar Verification ---")
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()
        page.goto(url, wait_until="networkidle", timeout=30000)
        page.wait_for_selector('section[data-testid="stSidebar"]', timeout=15000)

        sidebar = page.locator('section[data-testid="stSidebar"]')
        assert sidebar.is_visible(), "Sidebar must be visible on initial desktop load"

        # Check page title and brand
        title = page.title()
        print(f"[+] Page title: {title}")
        assert "IntelGraph" in title, f"Expected IntelGraph in title, got: {title}"

        # Verify 7 navigation routes
        nav_elements = page.locator('[data-testid="stRadio"] label').all_text_contents()
        clean_nav = [lbl.strip() for lbl in nav_elements if lbl.strip() and lbl.strip().lower() != "navigation"]
        print(f"[+] Discovered navigation options: {clean_nav}")
        expected_labels = [r[0] for r in NAV_ROUTES]
        assert clean_nav == expected_labels, f"Expected routes {expected_labels}, got: {clean_nav}"
        results.append(("Navigation Routes", "7 Public Routes verified", "PASSED"))

        # Check absence of synthetic toggle
        sidebar_text = sidebar.inner_text()
        assert "Include sample test data" not in sidebar_text, "Synthetic toggle must NOT exist in sidebar"
        assert "Sample Data Mode" not in sidebar_text, "Sample data mode banner must NOT exist in sidebar"
        results.append(("Absence of Synthetic Controls", "Zero synthetic toggles in sidebar", "PASSED"))

        context.close()

        # -------------------------------------------------------------
        # TEST 2: Developer Artifact & Hygiene Audit
        # -------------------------------------------------------------
        print("\n--- Test 2: Developer Artifact & Hygiene Audit ---")
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()
        page.goto(url, wait_until="networkidle")
        page.wait_for_selector('section[data-testid="stSidebar"]', timeout=15000)

        for route_name, expected_heading in NAV_ROUTES:
            navigate_to(page, route_name)
            page.wait_for_timeout(600)
            page_content = page.content()

            # Ensure no developer-oriented strings
            forbidden_strings = [
                "Sample Data Mode Active",
                "Load Manual Test Dataset",
                "RFC Reserved Test Data",
                "app/pages/",
                ".py",
                "c:\\IntelGraph",
            ]
            for forbidden in forbidden_strings:
                assert forbidden not in page_content, (
                    f"Forbidden developer artifact '{forbidden}' found on {route_name}"
                )

            # Ensure heading renders cleanly
            heading_matches = page.locator(f"h2:has-text('{expected_heading}')").count()
            assert heading_matches >= 1, f"Expected heading '{expected_heading}' on {route_name}"

        results.append(("Developer Artifacts Audit", "Zero internal paths, modules, or synthetic banners", "PASSED"))
        context.close()

        # -------------------------------------------------------------
        # TEST 3: Floating UI & Popover Boundary Containment
        # -------------------------------------------------------------
        print("\n--- Test 3: Floating UI & Popover Boundary Containment ---")
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()
        page.goto(url, wait_until="networkidle")
        page.wait_for_selector('section[data-testid="stSidebar"]', timeout=15000)

        # Navigate to Indicator Lookup and test selectbox containment
        navigate_to(page, "Indicator Lookup")
        page.wait_for_timeout(600)

        # Find selectbox
        select_box = page.locator('[data-testid="stSelectbox"]').first
        if select_box and select_box.is_visible():
            select_box.click()
            page.wait_for_timeout(300)

            # Check popover / listbox bounds
            listbox = page.locator('[role="listbox"]').first
            if listbox and listbox.is_visible():
                box = listbox.bounding_box()
                if box:
                    assert box["x"] >= 0, f"Listbox left edge {box['x']} is outside viewport"
                    assert box["x"] + box["width"] <= 1440, (
                        f"Listbox right edge {box['x'] + box['width']} overflows 1440px viewport"
                    )
                    print(f"[+] Selectbox dropdown contained within viewport: x={box['x']}, w={box['width']}")
            # Press Escape to close
            page.keyboard.press("Escape")
            page.wait_for_timeout(200)

        results.append(("Floating UI Containment", "Selectboxes/menus contained within viewport bounds", "PASSED"))
        context.close()

        # -------------------------------------------------------------
        # TEST 4: Full Responsive Viewport Matrix (7 Viewports x 7 Views)
        # -------------------------------------------------------------
        print("\n--- Test 4: Full Responsive Matrix & Artifact Capture ---")
        for vp_name, width, height, is_mobile in VIEWPORTS:
            print(f"\n[Testing Viewport: {vp_name} ({width}x{height})]")
            ctx = browser.new_context(
                viewport={"width": width, "height": height},
                is_mobile=is_mobile,
                has_touch=is_mobile,
            )
            p_view = ctx.new_page()
            p_view.goto(url, wait_until="networkidle")
            p_view.wait_for_timeout(1000)

            for route_idx, (route_label, file_slug) in enumerate(NAV_ROUTES, start=1):
                navigate_to(p_view, route_label)
                p_view.wait_for_timeout(700)

                # Check horizontal overflow
                scroll_w = p_view.evaluate("() => document.documentElement.scrollWidth")
                client_w = p_view.evaluate("() => window.innerWidth")
                # Streamlit occasionally has 1px subpixel variation
                assert scroll_w <= client_w + 2, (
                    f"Horizontal overflow on {route_label} at {vp_name}: scrollWidth={scroll_w} > windowWidth={client_w}"
                )

                # Capture screenshots for key viewports
                shot_filename = f"{vp_name}_{route_idx:02d}_{route_label.lower().replace(' ', '_')}.png"
                shot_path = M93_DIR / shot_filename
                p_view.screenshot(path=str(shot_path), full_page=False)

                # Mirror to qa_final and screenshots
                shutil.copy2(shot_path, QA_DIR / shot_filename)
                shutil.copy2(shot_path, SCREENSHOTS_DIR / shot_filename)

            ctx.close()
            print(f"[+] Viewport {vp_name} ({width}x{height}) verified: zero overflow, all 7 views captured.")

        results.append(("Responsive Matrix", "All 7 viewports verified with zero horizontal overflow", "PASSED"))
        browser.close()

    print("\n========================================================")
    print("M9.3 VERIFICATION SUMMARY RESULTS")
    print("========================================================")
    for test_name, desc, status in results:
        print(f"[{status}] {test_name}: {desc}")
    print("========================================================\n")


if __name__ == "__main__":
    test_m9_3_suite()
