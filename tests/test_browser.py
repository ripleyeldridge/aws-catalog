"""Optional real-browser tests: RUN_BROWSER_TESTS=1 python -m unittest discover -s tests."""

import json
import os
import shutil
import socket
import threading
import time
import unittest

import uvicorn

from aws_catalog.demo import demo_snapshot
from aws_catalog.web import create_app


@unittest.skipUnless(os.environ.get("RUN_BROWSER_TESTS") == "1", "opt-in browser smoke test")
class BrowserTests(unittest.TestCase):
    def test_dashboard_interactions_and_safe_file_import(self):
        from playwright.sync_api import expect, sync_playwright

        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(create_app(demo=True), log_level="error"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(server.started)
            with sync_playwright() as playwright:
                chrome = os.environ.get("CHROME_PATH") or shutil.which("google-chrome")
                options = {"headless": True}
                if chrome:
                    options["executable_path"] = chrome
                with playwright.chromium.launch(**options) as browser:
                    page = browser.new_page(viewport={"width": 1440, "height": 1000})
                    errors = []
                    page.on("pageerror", lambda error: errors.append(str(error)))
                    page.goto(f"http://127.0.0.1:{port}")
                    page.wait_for_selector("#instances tr")
                    self.assertEqual(page.locator("#instances tr").count(), 4)
                    self.assertIn("DEMO MODE", page.locator("#source-notice").inner_text())
                    if os.environ.get("CATALOG_SCREENSHOT"):
                        page.screenshot(path=os.environ["CATALOG_SCREENSHOT"], full_page=True)
                    page.select_option("#region", "us-east-2")
                    self.assertEqual(page.locator("#instances tr").count(), 2)
                    page.fill("#search", "demo-web-02")
                    self.assertEqual(page.locator("#instances tr").count(), 1)
                    page.get_by_role("button", name="demo-web-02", exact=True).click()
                    self.assertTrue(page.locator("#details").is_visible())
                    self.assertIn(
                        "Mounts & disk usage", page.locator("#detail-content").inner_text()
                    )
                    page.get_by_role("button", name="Close", exact=True).click()
                    page.fill("#search", "www.demo-web-02.example.test")
                    self.assertEqual(page.locator("#instances tr").count(), 1)
                    page.fill("#search", "")
                    page.select_option("#region", "")
                    page.select_option("#view", "disk")
                    self.assertEqual(page.locator("#instances tr").count(), 1)
                    self.assertIn("demo-db-01", page.locator("#instances").inner_text())
                    self.assertNotIn("100.0%", page.locator("#instances").inner_text())
                    page.select_option("#view", "")
                    local = demo_snapshot()
                    local["regions"][0]["instances"][0]["name"] = "<img src=x onerror=alert(1)>"
                    page.locator("#snapshot-file").set_input_files(
                        {
                            "name": "local.json",
                            "mimeType": "application/json",
                            "buffer": json.dumps(local).encode(),
                        }
                    )
                    expect(page.locator("#source")).to_contain_text("local.json")
                    self.assertEqual(page.locator("#instances img").count(), 0)
                    self.assertIn("<img src=x", page.locator("#instances").inner_text())
                    page.locator("#snapshot-file").set_input_files(
                        {
                            "name": "bad.json",
                            "mimeType": "application/json",
                            "buffer": b"{}",
                        }
                    )
                    page.wait_for_selector("#error:not([hidden])")
                    self.assertEqual(page.locator("#instances tr").count(), 4)
                    page.get_by_role("button", name="Use server snapshot").click()
                    expect(page.locator("#source")).to_have_text("Source: demo")
                    page.set_viewport_size({"width": 390, "height": 844})
                    self.assertTrue(
                        page.evaluate(
                            "document.documentElement.scrollWidth <= window.innerWidth + 1"
                        )
                    )
                    self.assertEqual(errors, [])
        finally:
            server.should_exit = True
            thread.join(timeout=10)
            sock.close()


if __name__ == "__main__":
    unittest.main()
