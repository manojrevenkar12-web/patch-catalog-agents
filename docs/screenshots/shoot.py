"""Screenshots of the console for the README: `uv run streamlit run console/app.py --server.port 8599`, then run this."""

import sys

from playwright.sync_api import sync_playwright

URL = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8599/"
OUT = sys.argv[2] if len(sys.argv) > 2 else "docs/screenshots"

with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    page = b.new_page(viewport={"width": 1360, "height": 1000})
    page.goto(URL)
    page.wait_for_selector("text=Patch catalog intake", timeout=60000)
    page.wait_for_timeout(2500)
    radios = page.locator("[data-testid='stRadio'] label")
    if radios.count() > 1:
        radios.nth(1).click()
        page.wait_for_timeout(1500)
    page.screenshot(path=f"{OUT}/review.png", full_page=False)
    page.get_by_role("tab", name="Designs compared").click()
    page.wait_for_timeout(1500)
    page.screenshot(path=f"{OUT}/designs.png", full_page=False)
    b.close()
