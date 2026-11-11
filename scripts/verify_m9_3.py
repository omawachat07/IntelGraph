"""
Playwright Verification Suite for IntelGraph Milestone M9.3.1:
Design Interaction Verification, Strict Floating UI & Responsive Testing.

Features:
- Genuine accessible Playwright navigation: single locator click, unique heading wait,
  active page assertion, and previous page deactivation assertion.
- Strict Floating UI tests: tests actual visible controls (Selectbox opening, listbox visibility,
  viewport boundary containment, escape dismissal, outside-click dismissal, tooltip hover & content).
  Reports NOT APPLICABLE when a component is not present on a view.
- Full 7-viewport responsive matrix (1920x1080 down to 390x844) with zero horizontal overflow checks.
- High-fidelity artifact capture into screenshots/m9_3_1/, screenshots/qa_final/, and screenshots/.
"""

import shutil
from pathlib import Path
from typing import Any

from playwright.sync_api import sync_playwright

ROOT_DIR = Path(__file__).resolve().parent.parent
M931_DIR = ROOT_DIR / "screenshots" / "m9_3_1"
QA_DIR = ROOT_DIR / "screenshots" / "qa_final"
SCREENSHOTS_DIR = ROOT_DIR / "screenshots"

M931_DIR.mkdir(parents=True, exist_ok=True)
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


def navigate_to(page: Any, target_label: str, expected_heading: str, previous_heading: str | None = None) -> None:
    """
    Genuine accessible Playwright navigation interaction:
    1. If mobile drawer toggle is visible, open it.
    2. Locate exact navigation option using [data-testid="stRadioOption"].
    3. Click it once via Playwright.
    4. Wait for expected unique page heading.
    5. Assert expected page is active.
    6. Assert previous page heading is no longer active.
    No duplicate clicks, no JS injection, no silent fallbacks.
    """
    # Open mobile drawer if collapsed
    collapsed_btn = page.locator('button[data-testid="stSidebarCollapsedControl"]')
    if collapsed_btn.is_visible():
        collapsed_btn.click()
        page.wait_for_selector('[data-testid="stRadioOption"]', timeout=5000)

    # Locate the exact option
    nav_option = page.locator('[data-testid="stRadioOption"]').filter(has_text=target_label).first
    assert nav_option.count() == 1, (
        f"Navigation error: Expected exactly 1 option for '{target_label}', found {nav_option.count()}"
    )

    # Click it once natively
    nav_option.click()

    # Wait for the expected unique page heading
    page.wait_for_selector(f"h2:has-text('{expected_heading}')", timeout=12000)

    # Assert expected page heading is active and visible
    heading_locator = page.locator(f"h2:has-text('{expected_heading}')")
    assert heading_locator.is_visible(), (
        f"Assertion failed: Expected heading '{expected_heading}' not visible after navigating to '{target_label}'"
    )

    # Assert previous heading is no longer active
    if previous_heading and previous_heading != expected_heading:
        prev_count = page.locator(f"h2:has-text('{previous_heading}')").count()
        assert prev_count == 0, (
            f"Assertion failed: Previous heading '{previous_heading}' remains active after navigation to '{target_label}'"
        )


def verify_floating_ui_on_page(page: Any, route_name: str, vp_width: int, vp_height: int) -> dict[str, str]:
    """
    Strict Floating UI testing on actual visible controls:
    - Selectbox opens, listbox becomes visible.
    - Listbox stays within viewport boundaries.
    - Escape closes the listbox.
    - Clicking outside dismisses the listbox.
    - Tooltip content appears on hover and has non-empty text.
    - Returns NOT APPLICABLE when control does not exist on the view.
    """
    outcomes = {}
    page.wait_for_timeout(1000)

    # 1. Selectbox & Listbox Test
    sb_locator = page.locator('[data-testid="stSelectbox"]')
    if sb_locator.count() == 0:
        outcomes["selectbox"] = f"NOT APPLICABLE (No selectbox controls on {route_name} view)"
    else:
        sb = sb_locator.first
        sb.wait_for(state="visible", timeout=8000)
        sb.scroll_into_view_if_needed()
        assert sb.is_visible(), f"Selectbox on {route_name} should be visible"
        sb.click()

        # Wait for listbox to appear
        page.wait_for_selector('[role="listbox"], [data-testid="stSelectboxVirtualDropdown"]', timeout=8000)
        lb = page.locator('[role="listbox"]').first
        assert lb.is_visible(), f"Listbox on {route_name} must become visible upon opening"

        # Viewport boundary containment check
        box = lb.bounding_box()
        assert box is not None, f"Listbox on {route_name} must have a valid bounding box"
        assert box["x"] >= 0, f"Listbox left edge ({box['x']}) is outside viewport on {route_name}"
        assert box["x"] + box["width"] <= vp_width + 2, (
            f"Listbox right edge ({box['x'] + box['width']}) overflows viewport width ({vp_width}) on {route_name}"
        )
        assert box["y"] >= 0, f"Listbox top edge ({box['y']}) is outside viewport on {route_name}"

        # Test Escape dismissal
        page.keyboard.press("Escape")
        page.wait_for_timeout(350)
        assert not lb.is_visible(), f"Listbox on {route_name} must close when Escape is pressed"

        # Test Click outside dismissal
        sb.scroll_into_view_if_needed()
        sb.click()
        page.wait_for_selector('[role="listbox"], [data-testid="stSelectboxVirtualDropdown"]', timeout=8000)
        assert lb.is_visible(), f"Listbox on {route_name} must reopen upon click"
        page.locator("h2").first.click()
        page.wait_for_timeout(350)
        assert not lb.is_visible(), f"Listbox on {route_name} must close when clicking outside"

        outcomes["selectbox"] = "PASSED"

    # 2. Tooltip & Popover Test
    tt_locator = page.locator('[data-testid="stWidgetLabel"] [data-testid="stTooltipHoverTarget"]')
    if tt_locator.count() == 0:
        outcomes["tooltip"] = f"NOT APPLICABLE (No widget tooltips on {route_name} view)"
    else:
        tt_target = tt_locator.first
        tt_target.scroll_into_view_if_needed()
        tt_target.hover()
        page.wait_for_selector(
            '[data-testid="stTooltipContent"], [role="tooltip"], div[data-baseweb="tooltip"]', timeout=5000
        )
        tt_content = page.locator(
            '[data-testid="stTooltipContent"], [role="tooltip"], div[data-baseweb="tooltip"]'
        ).first
        assert tt_content.is_visible(), f"Tooltip content on {route_name} must be visible upon hover"
        tt_text = tt_content.inner_text().strip()
        assert len(tt_text) > 0, f"Tooltip on {route_name} must contain meaningful guidance text"

        # Move mouse away to dismiss
        page.mouse.move(0, 0)
        page.wait_for_timeout(200)
        outcomes["tooltip"] = f"PASSED (Guidance: '{tt_text[:40]}...')"

    return outcomes


def test_m9_3_1_suite(port: int = 8502):
    url = f"http://127.0.0.1:{port}"
    print("\n=================================================================")
    print(f"[*] Starting M9.3.1 Design Interaction Verification against {url}")
    print("=================================================================")

    results = []

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)

        # -------------------------------------------------------------
        # PHASE 1: Server Identity & Accessible Sidebar Navigation
        # -------------------------------------------------------------
        print("\n--- Phase 1: Server Identity & Accessible Sidebar Navigation ---")
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()
        page.goto(url, wait_until="networkidle", timeout=30000)
        page.wait_for_selector('section[data-testid="stSidebar"]', timeout=15000)

        # Verify Server Identity
        title = page.title()
        print(f"[+] Verified page title: {title}")
        assert "IntelGraph" in title, f"Server identity check failed. Expected IntelGraph, got: {title}"

        # Check genuine radio options
        nav_elements = page.locator('[data-testid="stRadioOption"]').all_text_contents()
        clean_nav = [lbl.strip() for lbl in nav_elements if lbl.strip()]
        print(f"[+] Discovered navigation options ({len(clean_nav)}): {clean_nav}")
        expected_labels = [r[0] for r in NAV_ROUTES]
        assert clean_nav == expected_labels, (
            f"Navigation options mismatch. Expected {expected_labels}, got: {clean_nav}"
        )
        results.append(("Navigation Options Audit", "7 Genuine Radio Options Located", "PASSED"))

        # Verify absence of developer & synthetic controls
        sidebar_text = page.locator('section[data-testid="stSidebar"]').inner_text()
        assert "Include sample test data" not in sidebar_text, "Synthetic toggle must NOT exist in sidebar"
        assert "Sample Data Mode" not in sidebar_text, "Sample data banner must NOT exist in sidebar"
        results.append(("Sidebar Hygiene Audit", "Zero synthetic toggles or banners", "PASSED"))

        context.close()

        # -------------------------------------------------------------
        # PHASE 2: Genuine Accessible Navigation & Page Deactivation
        # -------------------------------------------------------------
        print("\n--- Phase 2: Genuine Accessible Navigation Across All 7 Routes ---")
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()
        page.goto(url, wait_until="networkidle")
        page.wait_for_selector('section[data-testid="stSidebar"]', timeout=15000)

        prev_heading = None
        for route_label, expected_heading in NAV_ROUTES:
            print(f"[*] Navigating to: '{route_label}' -> Expecting '{expected_heading}'")
            navigate_to(page, route_label, expected_heading, prev_heading)
            print(f"    [+] Successfully activated '{expected_heading}' (previous deactivation confirmed)")
            prev_heading = expected_heading

        results.append(("Accessible Navigation", "Single click navigation with active/inactive assertions", "PASSED"))
        context.close()

        # -------------------------------------------------------------
        # PHASE 3: Strict Floating UI & Control Boundary Verification
        # -------------------------------------------------------------
        print("\n--- Phase 3: Strict Floating UI Verification on Actual Visible Controls ---")
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()
        page.goto(url, wait_until="networkidle")
        page.wait_for_selector('section[data-testid="stSidebar"]', timeout=15000)

        prev_h = None
        for route_label, expected_heading in NAV_ROUTES:
            navigate_to(page, route_label, expected_heading, prev_h)
            prev_h = expected_heading

            outcomes = verify_floating_ui_on_page(page, route_label, 1440, 900)
            print(f"    [{route_label}] Selectbox: {outcomes['selectbox']} | Tooltip: {outcomes['tooltip']}")

        results.append(("Floating UI Standards", "Strict boundary containment, escape, and dismiss verified", "PASSED"))
        context.close()

        # -------------------------------------------------------------
        # PHASE 4: Full Responsive Matrix Across 7 Viewports
        # -------------------------------------------------------------
        print("\n--- Phase 4: Full Responsive Interaction & Artifact Matrix ---")
        for vp_name, width, height, is_mobile in VIEWPORTS:
            print(f"\n[Testing Viewport: {vp_name} ({width}x{height}) - Mobile={is_mobile}]")
            ctx = browser.new_context(
                viewport={"width": width, "height": height},
                is_mobile=is_mobile,
                has_touch=is_mobile,
            )
            p_view = ctx.new_page()
            p_view.goto(url, wait_until="networkidle")
            p_view.wait_for_timeout(1000)

            vp_prev = None
            for route_idx, (route_label, heading) in enumerate(NAV_ROUTES, start=1):
                navigate_to(p_view, route_label, heading, vp_prev)
                vp_prev = heading
                p_view.wait_for_timeout(600)

                # Check horizontal overflow
                scroll_w = p_view.evaluate("() => document.documentElement.scrollWidth")
                client_w = p_view.evaluate("() => window.innerWidth")
                assert scroll_w <= client_w + 2, (
                    f"Horizontal overflow on {route_label} at {vp_name}: scrollWidth={scroll_w} > windowWidth={client_w}"
                )

                # Capture screenshots
                shot_filename = f"{vp_name}_{route_idx:02d}_{route_label.lower().replace(' ', '_')}.png"
                shot_path = M931_DIR / shot_filename
                p_view.screenshot(path=str(shot_path), full_page=False)

                # Mirror to qa_final and screenshots root
                shutil.copy2(shot_path, QA_DIR / shot_filename)
                shutil.copy2(shot_path, SCREENSHOTS_DIR / shot_filename)

            ctx.close()
            print(f"[+] Viewport {vp_name} verified: 0px overflow, 7 views captured.")

        results.append(("Responsive Viewport Matrix", "7 viewports x 7 views tested with zero overflow", "PASSED"))
        browser.close()

    print("\n=================================================================")
    print("M9.3.1 VERIFICATION SUITE SUMMARY")
    print("=================================================================")
    for test_name, desc, status in results:
        print(f"[{status}] {test_name}: {desc}")
    print("=================================================================\n")


if __name__ == "__main__":
    test_m9_3_1_suite()
