"""Start the dashboard, capture each page in headless Chrome and stop it. Needs: pip install playwright, and Chrome."""
from __future__ import annotations

import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT, PORT = Path(__file__).resolve().parents[1], 8599
OUT = ROOT / "evidence" / "screenshots"
PAGES = {"Overview": "01_overview", "Emails": "02_emails", "Incidents": "03_incidents", "Indicators": "04_indicators",
         "Detection quality": "05_detection_quality", "Analyse an email": "06_analyse_email"}


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    server = subprocess.Popen([sys.executable, "-B", "-m", "streamlit", "run", "app/dashboard/main.py", "--server.port", str(PORT),
                               "--server.headless", "true"], cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            try:
                urllib.request.urlopen(f"http://localhost:{PORT}/_stcore/health", timeout=1)
                break
            except OSError:
                time.sleep(0.5)
        with sync_playwright() as p:
            browser = p.chromium.launch(channel="chrome")
            page = browser.new_page(viewport={"width": 1440, "height": 1180})
            errors: list[str] = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(f"http://localhost:{PORT}")
            for name, file in PAGES.items():
                page.locator("[data-testid=stSidebar] label", has_text=name).click()
                page.get_by_role("heading", name=name, exact=True, level=1).wait_for(timeout=30000)
                if name == "Analyse an email":
                    page.locator("label", has_text="Use the simulated Microsoft 365 sample").click()
                    page.get_by_text("Why this verdict").wait_for(timeout=30000)
                page.wait_for_timeout(1200)
                assert page.locator("[data-testid=stException]").count() == 0, f"{name} shows an exception"
                page.screenshot(path=OUT / f"{file}.png")
                print(f"{file}.png")
                if name == "Incidents":
                    page.get_by_role("tab", name="Evidence").click()
                    page.get_by_text("SHA-256").first.wait_for(timeout=15000)
                    page.get_by_role("tab", name="Evidence").scroll_into_view_if_needed()
                    page.mouse.move(870, 800)
                    page.mouse.wheel(0, 700)
                    page.wait_for_timeout(700)
                    page.screenshot(path=OUT / "07_evidence_viewer.png")
                    print("07_evidence_viewer.png")
            browser.close()
            print(f"browser errors: {len(errors)} {errors[:3]}")
    finally:
        server.terminate()
        server.wait(10)


if __name__ == "__main__":
    main()
