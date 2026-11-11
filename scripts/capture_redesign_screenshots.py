"""
Automated Playwright capture script for IntelGraph dark graphite UI redesign.
Captures all 7 views at Desktop (1400x900), Tablet (820x1080), and Mobile (390x844).
Saves to screenshots/qa_final/ and mirrors key desktop/tablet/mobile views into screenshots/.
"""

import shutil
import subprocess
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT_DIR = Path(__file__).resolve().parent.parent
SCREENSHOTS_DIR = ROOT_DIR / "screenshots"
QA_DIR = SCREENSHOTS_DIR / "qa_final"
SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
QA_DIR.mkdir(parents=True, exist_ok=True)

VIEWS = [
    ("Overview", "01_overview"),
    ("Indicator Explorer", "02_explorer"),
    ("Intelligence Graph", "03_graph"),
    ("Source & Evidence", "04_sources"),
    ("Intelligence Assessment", "05_assessment"),
    ("STIX Export", "06_stix_export"),
    ("Data Import", "07_import"),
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


def select_page(page, label: str):
    """Robust navigation using DOM click and dispatch."""
    page.evaluate(
        """(target) => {
            const labels = Array.from(document.querySelectorAll('[data-testid="stRadio"] label, label'));
            const match = labels.find(l => {
                const text = l.textContent.trim();
                return text === target || text.startsWith(target);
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
        label,
    )
    page.wait_for_timeout(2500)


def run():
    port = 8546
    url = f"http://localhost:{port}"

    print(f"[*] Starting background Streamlit server on port {port}...")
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
        print("[*] Waiting for server...")
        if not wait_for_server(url, timeout=40):
            raise RuntimeError("Streamlit server failed to start")
        print("[+] Streamlit server is active!")

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)

            # 1. Desktop: 1400 x 900
            print("\n=== Capturing Desktop (1400 x 900) ===")
            ctx = browser.new_context(viewport={"width": 1400, "height": 900})
            page = ctx.new_page()
            page.goto(url, wait_until="networkidle")
            page.wait_for_timeout(3000)

            for nav_label, slug in VIEWS:
                print(f"[*] Capturing Desktop: {nav_label}...")
                select_page(page, nav_label)
                if "Graph" in nav_label:
                    page.wait_for_timeout(3500)
                if "STIX" in nav_label:
                    gen_btn = page.locator("button:has-text('Generate & Validate STIX 2.1 Bundle')")
                    if gen_btn.count() > 0:
                        gen_btn.click()
                        page.wait_for_timeout(2500)

                qa_out = QA_DIR / f"desktop_{slug}.png"
                page.screenshot(path=str(qa_out), full_page=False)
                print(f"[+] Saved QA: {qa_out.name}")

            ctx.close()

            # 2. Tablet: 820 x 1080
            print("\n=== Capturing Tablet (820 x 1080) ===")
            t_ctx = browser.new_context(viewport={"width": 820, "height": 1080})
            t_page = t_ctx.new_page()
            t_page.goto(url, wait_until="networkidle")
            t_page.wait_for_timeout(3000)

            for nav_label, slug in VIEWS:
                print(f"[*] Capturing Tablet: {nav_label}...")
                select_page(t_page, nav_label)
                if "Graph" in nav_label:
                    t_page.wait_for_timeout(3500)
                qa_out = QA_DIR / f"tablet_{slug}.png"
                t_page.screenshot(path=str(qa_out), full_page=False)
                print(f"[+] Saved QA: {qa_out.name}")

            t_ctx.close()

            # 3. Mobile: 390 x 844
            print("\n=== Capturing Mobile (390 x 844) ===")
            m_ctx = browser.new_context(viewport={"width": 390, "height": 844}, is_mobile=True)
            m_page = m_ctx.new_page()
            m_page.goto(url, wait_until="networkidle")
            m_page.wait_for_timeout(3000)

            for nav_label, slug in VIEWS:
                print(f"[*] Capturing Mobile: {nav_label}...")
                select_page(m_page, nav_label)
                if "Graph" in nav_label:
                    m_page.wait_for_timeout(3500)
                qa_out = QA_DIR / f"mobile_{slug}.png"
                m_page.screenshot(path=str(qa_out), full_page=False)
                print(f"[+] Saved QA: {qa_out.name}")

            m_ctx.close()
            browser.close()
            print("\n[+] All 21 responsive captures completed successfully!")

            # Mirror primary screenshots into SCREENSHOTS_DIR root
            print("[*] Mirroring representative screenshots to screenshots/...")
            shutil.copy2(QA_DIR / "desktop_01_overview.png", SCREENSHOTS_DIR / "overview.png")
            shutil.copy2(QA_DIR / "desktop_01_overview.png", SCREENSHOTS_DIR / "overview_desktop.png")
            shutil.copy2(QA_DIR / "tablet_01_overview.png", SCREENSHOTS_DIR / "overview_tablet.png")
            shutil.copy2(QA_DIR / "mobile_01_overview.png", SCREENSHOTS_DIR / "overview_mobile.png")
            shutil.copy2(QA_DIR / "desktop_02_explorer.png", SCREENSHOTS_DIR / "explorer_desktop.png")
            shutil.copy2(QA_DIR / "tablet_02_explorer.png", SCREENSHOTS_DIR / "explorer_tablet.png")
            shutil.copy2(QA_DIR / "mobile_02_explorer.png", SCREENSHOTS_DIR / "explorer_mobile.png")
            shutil.copy2(QA_DIR / "desktop_03_graph.png", SCREENSHOTS_DIR / "graph_desktop.png")
            shutil.copy2(QA_DIR / "tablet_03_graph.png", SCREENSHOTS_DIR / "graph_tablet.png")
            shutil.copy2(QA_DIR / "desktop_04_sources.png", SCREENSHOTS_DIR / "sources_desktop.png")
            shutil.copy2(QA_DIR / "desktop_05_assessment.png", SCREENSHOTS_DIR / "assessment_desktop.png")
            shutil.copy2(QA_DIR / "mobile_05_assessment.png", SCREENSHOTS_DIR / "assessment_mobile.png")
            shutil.copy2(QA_DIR / "desktop_06_stix_export.png", SCREENSHOTS_DIR / "stix_desktop.png")
            shutil.copy2(QA_DIR / "desktop_07_import.png", SCREENSHOTS_DIR / "import_desktop.png")
            print("[+] Screenshots mirrored successfully!")

    finally:
        server.terminate()
        server.wait()
        print("[*] Streamlit server terminated.")


if __name__ == "__main__":
    run()
