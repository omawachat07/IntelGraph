"""
Automated genuine screenshot capture script for IntelGraph using Playwright.
Launches Streamlit in headless mode, tests responsive viewports:
- Desktop (1400 x 900)
- Tablet (820 x 1080)
- Mobile (390 x 844)
Saves genuine high-resolution PNG screenshots into screenshots/.
"""

import os
import sys
import time
import subprocess
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT_DIR = Path(__file__).resolve().parent.parent
SCREENSHOTS_DIR = ROOT_DIR / "screenshots"
SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)


def wait_for_server(url: str, timeout: int = 35) -> bool:
    """Poll URL until Streamlit responds with 200 OK."""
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


def capture_all_screenshots():
    port = 8524
    url = f"http://localhost:{port}"

    print(f"[*] Starting background Streamlit server on port {port}...")
    server_process = subprocess.Popen(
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
        print("[*] Waiting for Streamlit server to become ready...")
        if not wait_for_server(url, timeout=40):
            raise RuntimeError(f"Server did not respond at {url} within timeout")
        print("[+] Streamlit server is ready!")

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)

            # -------------------------------------------------------------
            # Tier 1: Desktop Viewport (1400 x 900)
            # -------------------------------------------------------------
            print("\n=== Capturing Desktop Viewport (1400 x 900) ===")
            d_context = browser.new_context(viewport={"width": 1400, "height": 900})
            page = d_context.new_page()

            # 1. Overview
            print("[*] Navigating to Overview (Desktop)...")
            page.goto(url, wait_until="networkidle")
            page.wait_for_selector("h2", timeout=15000)
            page.wait_for_timeout(3500)
            page.screenshot(path=str(SCREENSHOTS_DIR / "overview.png"))
            page.screenshot(path=str(SCREENSHOTS_DIR / "overview_desktop.png"))
            print("[+] Saved: overview_desktop.png & overview.png")

            # 2. Indicator Explorer
            print("[*] Navigating to Indicator Explorer (Desktop)...")
            page.locator("label:has-text('Indicator Explorer')").click()
            page.wait_for_timeout(3000)
            page.screenshot(path=str(SCREENSHOTS_DIR / "indicator_explorer.png"))
            page.screenshot(path=str(SCREENSHOTS_DIR / "explorer_desktop.png"))
            print("[+] Saved: explorer_desktop.png & indicator_explorer.png")

            # 3. Intelligence Graph
            print("[*] Navigating to Intelligence Graph (Desktop)...")
            page.locator("label:has-text('Intelligence Graph')").click()
            page.wait_for_timeout(4000)
            page.screenshot(path=str(SCREENSHOTS_DIR / "intelligence_graph.png"))
            page.screenshot(path=str(SCREENSHOTS_DIR / "graph_desktop.png"))
            print("[+] Saved: graph_desktop.png & intelligence_graph.png")

            # 4. Source & Evidence
            print("[*] Navigating to Source & Evidence (Desktop)...")
            page.locator("label:has-text('Source & Evidence')").click()
            page.wait_for_timeout(3000)
            page.screenshot(path=str(SCREENSHOTS_DIR / "source_and_evidence.png"))
            page.screenshot(path=str(SCREENSHOTS_DIR / "sources_desktop.png"))
            print("[+] Saved: sources_desktop.png & source_and_evidence.png")

            # 5. Intelligence Assessment
            print("[*] Navigating to Intelligence Assessment (Desktop)...")
            page.locator("label:has-text('Intelligence Assessment')").click()
            page.wait_for_timeout(3000)
            page.screenshot(path=str(SCREENSHOTS_DIR / "assessment_desktop.png"))
            print("[+] Saved: assessment_desktop.png")

            # 6. STIX Export Center
            print("[*] Navigating to STIX Export Center (Desktop)...")
            page.locator("label:has-text('STIX Export Center')").click()
            page.wait_for_timeout(3000)
            gen_btn = page.locator("button:has-text('Generate & Validate STIX 2.1 Bundle')")
            if gen_btn.count() > 0:
                gen_btn.click()
                page.wait_for_timeout(3000)
            page.screenshot(path=str(SCREENSHOTS_DIR / "stix_export.png"))
            page.screenshot(path=str(SCREENSHOTS_DIR / "stix_desktop.png"))
            print("[+] Saved: stix_desktop.png & stix_export.png")

            # 7. Data Import Center
            print("[*] Navigating to Data Import Center (Desktop)...")
            page.locator("label:has-text('Data Import Center')").click()
            page.wait_for_timeout(3000)
            page.screenshot(path=str(SCREENSHOTS_DIR / "import_desktop.png"))
            print("[+] Saved: import_desktop.png")

            d_context.close()

            # -------------------------------------------------------------
            # Tier 2: Tablet Viewport (820 x 1080)
            # -------------------------------------------------------------
            print("\n=== Capturing Tablet Viewport (820 x 1080) ===")
            t_context = browser.new_context(viewport={"width": 820, "height": 1080})
            t_page = t_context.new_page()

            print("[*] Navigating to Overview (Tablet)...")
            t_page.goto(url, wait_until="networkidle")
            t_page.wait_for_timeout(3500)
            t_page.screenshot(path=str(SCREENSHOTS_DIR / "overview_tablet.png"))
            print("[+] Saved: overview_tablet.png")

            print("[*] Navigating to Indicator Explorer (Tablet)...")
            t_page.locator("label:has-text('Indicator Explorer')").click()
            t_page.wait_for_timeout(3000)
            t_page.screenshot(path=str(SCREENSHOTS_DIR / "explorer_tablet.png"))
            print("[+] Saved: explorer_tablet.png")

            print("[*] Navigating to Intelligence Graph (Tablet)...")
            t_page.locator("label:has-text('Intelligence Graph')").click()
            t_page.wait_for_timeout(4000)
            t_page.screenshot(path=str(SCREENSHOTS_DIR / "graph_tablet.png"))
            print("[+] Saved: graph_tablet.png")

            t_context.close()

            # -------------------------------------------------------------
            # Tier 3: Mobile Viewport (390 x 844)
            # -------------------------------------------------------------
            print("\n=== Capturing Mobile Viewport (390 x 844) ===")
            m_context = browser.new_context(viewport={"width": 390, "height": 844}, is_mobile=True)
            m_page = m_context.new_page()

            print("[*] Navigating to Overview (Mobile)...")
            m_page.goto(url, wait_until="networkidle")
            m_page.wait_for_timeout(3500)
            m_page.screenshot(path=str(SCREENSHOTS_DIR / "overview_mobile.png"))
            print("[+] Saved: overview_mobile.png")

            print("[*] Navigating to Indicator Explorer (Mobile)...")
            # Open sidebar if collapsed
            m_page.locator("label:has-text('Indicator Explorer')").click()
            m_page.wait_for_timeout(3000)
            m_page.screenshot(path=str(SCREENSHOTS_DIR / "explorer_mobile.png"))
            print("[+] Saved: explorer_mobile.png")

            print("[*] Navigating to Intelligence Assessment (Mobile)...")
            m_page.locator("label:has-text('Intelligence Assessment')").click()
            m_page.wait_for_timeout(3000)
            m_page.screenshot(path=str(SCREENSHOTS_DIR / "assessment_mobile.png"))
            print("[+] Saved: assessment_mobile.png")

            m_context.close()
            browser.close()
            print("\n[+] All responsive screenshots captured successfully across Desktop, Tablet, and Mobile!")

    finally:
        server_process.terminate()
        server_process.wait()
        print("[*] Stopped Streamlit background server.")


if __name__ == "__main__":
    capture_all_screenshots()
