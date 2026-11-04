"""
Automated genuine screenshot capture script for IntelGraph using Playwright.
Launches Streamlit in headless background, navigates through analyst views,
and saves genuine high-resolution PNG screenshots into screenshots/.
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


def wait_for_server(url: str, timeout: int = 30) -> bool:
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
    port = 8522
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
        if not wait_for_server(url, timeout=35):
            raise RuntimeError(f"Server did not respond at {url} within timeout")
        print("[+] Streamlit server is ready!")

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()

            # 1. Capture Overview
            print("[*] Navigating to Overview...")
            page.goto(url, wait_until="networkidle")
            page.wait_for_selector("h2", timeout=15000)
            page.wait_for_timeout(4000)
            overview_path = SCREENSHOTS_DIR / "overview.png"
            page.screenshot(path=str(overview_path))
            print(f"[+] Saved: {overview_path}")

            # 2. Capture Indicator Explorer
            print("[*] Navigating to Indicator Explorer...")
            page.locator("label:has-text('Indicator Explorer')").click()
            page.wait_for_timeout(3000)
            explorer_path = SCREENSHOTS_DIR / "indicator_explorer.png"
            page.screenshot(path=str(explorer_path))
            print(f"[+] Saved: {explorer_path}")

            # 3. Capture Indicator Detail
            print("[*] Inspecting Indicator Detail...")
            # Click on an indicator radio option on the left
            first_indicator = page.locator("div[role='radiogroup'] label").first
            if first_indicator.count() > 0:
                first_indicator.click()
                page.wait_for_timeout(2000)
            detail_path = SCREENSHOTS_DIR / "indicator_detail.png"
            page.screenshot(path=str(detail_path))
            print(f"[+] Saved: {detail_path}")

            # 4. Capture Intelligence Graph
            print("[*] Navigating to Intelligence Graph...")
            page.locator("label:has-text('Intelligence Graph')").click()
            page.wait_for_timeout(4000)
            graph_path = SCREENSHOTS_DIR / "intelligence_graph.png"
            page.screenshot(path=str(graph_path))
            print(f"[+] Saved: {graph_path}")

            # 5. Capture Source & Evidence
            print("[*] Navigating to Source & Evidence...")
            page.locator("label:has-text('Source & Evidence')").click()
            page.wait_for_timeout(3000)
            source_path = SCREENSHOTS_DIR / "source_and_evidence.png"
            page.screenshot(path=str(source_path))
            print(f"[+] Saved: {source_path}")

            # 6. Capture STIX Export
            print("[*] Navigating to STIX Export Center...")
            page.locator("label:has-text('STIX Export Center')").click()
            page.wait_for_timeout(3000)
            # Click generate button
            gen_btn = page.locator("button:has-text('Generate & Validate STIX 2.1 Bundle')")
            if gen_btn.count() > 0:
                gen_btn.click()
                page.wait_for_timeout(3000)
            stix_path = SCREENSHOTS_DIR / "stix_export.png"
            page.screenshot(path=str(stix_path))
            print(f"[+] Saved: {stix_path}")

            browser.close()
            print("[+] All genuine screenshots captured successfully!")

    finally:
        server_process.terminate()
        server_process.wait()
        print("[*] Stopped Streamlit background server.")


if __name__ == "__main__":
    capture_all_screenshots()
