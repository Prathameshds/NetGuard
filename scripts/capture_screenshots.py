#!/usr/bin/env python3
"""Capture screenshots of the RUNNING NetGuard UI by driving it like a user.

Every result shown in a screenshot is produced by a real scan run by the app.
Nothing is drawn, edited or mocked. Requires:  pip install playwright && python -m playwright install chromium

Usage (with NetGuard running and a target service on 127.0.0.1:8000):
    python scripts/capture_screenshots.py --base http://127.0.0.1:5000 --out screenshots
"""
import argparse
import os
import sys

from playwright.sync_api import sync_playwright, expect


def run(base: str, out: str) -> None:
    os.makedirs(out, exist_ok=True)
    shots = {}

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1366, "height": 900})

        # 2. Port scan of the local test service (range 7995-8005)
        page.goto(base + "/scanner")
        page.fill("#target", "127.0.0.1")
        page.check('input[name="profile"][value="range"]')
        page.fill("#start-port", "7995")
        page.fill("#end-port", "8005")
        page.fill("#timeout", "0.5")
        page.click("#scan-submit")
        expect(page.locator("#results-section")).to_be_visible(timeout=30000)
        page.wait_for_timeout(400)
        shots["02-scan-results.png"] = page.screenshot(path=os.path.join(out, "02-scan-results.png"), full_page=True)
        open_count = page.inner_text("#res-open")
        print(f"[scan 7995-8005] open={open_count} closed={page.inner_text('#res-closed')} "
              f"filtered={page.inner_text('#res-filtered')}")

        # 3. Validation: public address must be refused by the server
        page.goto(base + "/scanner")
        page.fill("#target", "8.8.8.8")
        page.fill("#start-port", "1")
        page.fill("#end-port", "10")
        page.click("#scan-submit")
        expect(page.locator("#scan-error")).to_be_visible(timeout=10000)
        page.wait_for_timeout(300)
        shots["03-validation-public-ip.png"] = page.screenshot(path=os.path.join(out, "03-validation-public-ip.png"), full_page=True)
        print("[validation public IP] message:", page.inner_text("#scan-error"))

        # 4. Validation: port range over the limit
        page.goto(base + "/scanner")
        page.fill("#target", "127.0.0.1")
        page.fill("#start-port", "1")
        page.fill("#end-port", "500")
        page.click("#scan-submit")
        expect(page.locator("#scan-error")).to_be_visible(timeout=10000)
        page.wait_for_timeout(300)
        shots["04-validation-port-limit.png"] = page.screenshot(path=os.path.join(out, "04-validation-port-limit.png"), full_page=True)
        print("[validation port limit] message:", page.inner_text("#scan-error"))

        # 5. Network discovery of the loopback address
        page.goto(base + "/discovery")
        page.fill("#network", "127.0.0.1/32")
        page.click("#discovery-submit")
        expect(page.locator("#results-section")).to_be_visible(timeout=30000)
        page.wait_for_timeout(400)
        shots["05-discovery.png"] = page.screenshot(path=os.path.join(out, "05-discovery.png"), full_page=True)
        print("[discovery 127.0.0.1/32] responding=", page.inner_text("#res-responding"))

        # 6. Assessment page for the most recent scan
        page.goto(base + "/assessment")
        page.wait_for_timeout(800)
        shots["06-assessment.png"] = page.screenshot(path=os.path.join(out, "06-assessment.png"), full_page=True)

        # 7. History list
        page.goto(base + "/history")
        page.wait_for_timeout(800)
        shots["07-history.png"] = page.screenshot(path=os.path.join(out, "07-history.png"), full_page=True)

        # 8. Scan detail page (first row of history)
        page.locator("#history-body tr.clickable").first.click()
        page.wait_for_url("**/history/*")
        page.wait_for_timeout(900)
        shots["08-scan-detail.png"] = page.screenshot(path=os.path.join(out, "08-scan-detail.png"), full_page=True)

        # 9. Reports page
        page.goto(base + "/reports")
        page.wait_for_timeout(800)
        page.wait_for_function("document.querySelector('#report-scan option:not([value=\"\"])') !== null")
        shots["09-reports.png"] = page.screenshot(path=os.path.join(out, "09-reports.png"), full_page=True)

        # 10. Settings page
        page.goto(base + "/settings")
        page.wait_for_timeout(800)
        shots["10-settings.png"] = page.screenshot(path=os.path.join(out, "10-settings.png"), full_page=True)

        # 0. Dashboard after the scans above (reads stored data)
        page.goto(base + "/")
        page.wait_for_selector("#stat-scans:not(:empty)")
        page.wait_for_timeout(500)
        shots["01-dashboard.png"] = page.screenshot(path=os.path.join(out, "01-dashboard.png"), full_page=True)

        # 11. Mobile layout of the dashboard
        mobile = browser.new_page(viewport={"width": 390, "height": 844}, device_scale_factor=2)
        mobile.goto(base + "/")
        mobile.wait_for_timeout(900)
        shots["11-dashboard-mobile.png"] = mobile.screenshot(path=os.path.join(out, "11-dashboard-mobile.png"), full_page=True)

        browser.close()

    for name in shots:
        print("saved", os.path.join(out, name))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--base", default="http://127.0.0.1:5000")
    parser.add_argument("--out", default="screenshots")
    args = parser.parse_args()
    try:
        run(args.base, args.out)
    except Exception as exc:  # report honestly, do not leave partial images looking complete
        print("Screenshot capture failed:", exc, file=sys.stderr)
        sys.exit(1)
