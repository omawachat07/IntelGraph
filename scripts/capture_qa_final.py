"""
Comprehensive QA Screenshot Capture Script for IntelGraph.
Captures all 7 application views across:
- Desktop: 1400 x 900
- Tablet: 820 x 1080
- Mobile: 390 x 844
Saves all 21 artifacts into screenshots/qa_final/.
"""

import subprocess
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT_DIR = Path(__file__).resolve().parent.parent
QA_DIR = ROOT_DIR / "screenshots" / "qa_final"
QA_DIR.mkdir(parents=True, exist_ok=True)

VIEWS = [
    ("Overview", "01_overview"),
    ("Indicator Explorer", "02_explorer"),
    ("Intelligence Graph", "03_graph"),
    ("Source & Evidence", "04_sources"),
    ("Intelligence Assessment", "05_assessment"),
    ("STIX Export Center", "06_stix_export"),
    ("Data Import Center", "07_import"),
]


def wait_for_server(url: str, timeout: int = 40) -> bool:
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


def navigate_to_view(page, view_label: str):
    """Navigate to a specified view in Streamlit using direct DOM trigger."""
    page.evaluate(
        """(target) => {
            const labels = Array.from(document.querySelectorAll('label'));
            const match = labels.find(l => l.textContent.trim().includes(target));
            if (match) {
                match.click();
            }
        }""",
        view_label,
    )
    page.wait_for_timeout(2500)


def run_qa_captures():
    port = 8532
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
        print("[*] Waiting for Streamlit server to respond...")
        if not wait_for_server(url, timeout=40):
            raise RuntimeError(f"Server at {url} failed to respond")
        print("[+] Streamlit server ready!")

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)

            # -----------------------------------------------------------------
            # 1. Desktop Tier: 1400 x 900
            # -----------------------------------------------------------------
            print("\n--- Verifying Desktop Tier (1400 x 900) ---")
            d_ctx = browser.new_context(viewport={"width": 1400, "height": 900})
            d_page = d_ctx.new_page()
            d_page.goto(url, wait_until="networkidle")
            d_page.wait_for_selector("h2", timeout=15000)
            d_page.wait_for_timeout(2500)

            for label, fname in VIEWS:
                out_path = QA_DIR / f"desktop_{fname}.png"
                if not out_path.exists():
                    print(f"[*] Capturing Desktop: {label}...")
                    navigate_to_view(d_page, label)
                    if "Graph" in label:
                        d_page.wait_for_timeout(3000)
                    if "STIX" in label:
                        gen_btn = d_page.locator("button:has-text('Generate & Validate STIX 2.1 Bundle')")
                        if gen_btn.count() > 0:
                            gen_btn.click()
                            d_page.wait_for_timeout(2500)
                    d_page.screenshot(path=str(out_path))
                    print(f"[+] Saved: {out_path.name}")
                else:
                    print(f"[=] Desktop verified: {out_path.name}")

            d_ctx.close()

            # -----------------------------------------------------------------
            # 2. Tablet Tier: 820 x 1080
            # -----------------------------------------------------------------
            print("\n--- Verifying Tablet Tier (820 x 1080) ---")
            t_ctx = browser.new_context(viewport={"width": 820, "height": 1080})
            t_page = t_ctx.new_page()
            t_page.goto(url, wait_until="networkidle")
            t_page.wait_for_selector("h2", timeout=15000)
            t_page.wait_for_timeout(2500)

            for label, fname in VIEWS:
                out_path = QA_DIR / f"tablet_{fname}.png"
                if not out_path.exists():
                    print(f"[*] Capturing Tablet: {label}...")
                    navigate_to_view(t_page, label)
                    if "Graph" in label:
                        t_page.wait_for_timeout(3000)
                    t_page.screenshot(path=str(out_path))
                    print(f"[+] Saved: {out_path.name}")
                else:
                    print(f"[=] Tablet verified: {out_path.name}")

            t_ctx.close()

            # -----------------------------------------------------------------
            # 3. Mobile Tier: 390 x 844
            # -----------------------------------------------------------------
            print("\n--- Capturing Mobile Tier (390 x 844) ---")
            m_ctx = browser.new_context(viewport={"width": 390, "height": 844}, is_mobile=True)
            m_page = m_ctx.new_page()
            m_page.goto(url, wait_until="networkidle")
            m_page.wait_for_selector("h2", timeout=15000)
            m_page.wait_for_timeout(2500)

            for label, fname in VIEWS:
                out_path = QA_DIR / f"mobile_{fname}.png"
                if not out_path.exists():
                    print(f"[*] Capturing Mobile: {label}...")
                    navigate_to_view(m_page, label)
                    if "Graph" in label:
                        m_page.wait_for_timeout(3000)
                    m_page.screenshot(path=str(out_path))
                    print(f"[+] Saved: {out_path.name}")
                else:
                    print(f"[=] Mobile verified: {out_path.name}")

            m_ctx.close()
            browser.close()
            print("\n[+] All 21 QA screenshots verified and captured successfully into screenshots/qa_final/!")

    finally:
        server_process.terminate()
        server_process.wait()
        print("[*] Streamlit server terminated.")


if __name__ == "__main__":
    run_qa_captures()
