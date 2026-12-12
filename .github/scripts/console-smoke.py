"""Browser acceptance test for a restricted, CPU-only container."""
# ruff: noqa: S101 -- CI acceptance tests

from __future__ import annotations

import json
import os
import sys

from playwright.sync_api import expect, sync_playwright


def main() -> None:
    token = os.environ["SIMBOX_AUTH_TOKEN"]
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"))
        page = browser.new_page()
        page.goto(sys.argv[1])
        expect(page.get_by_text("Cloud deployment is in early testing.")).to_be_visible()
        page.locator("#token-input").fill(token)
        page.get_by_role("button", name="Unlock Console").click()
        expect(page.locator("#sim-status")).to_contain_text("unavailable")
        expect(page.locator("#btn-fetch-runtime")).to_be_disabled()
        expect(page.locator("#btn-boot")).to_be_disabled()
        expect(page.locator("#cap-grid")).to_contain_text("512 MiB")
        page.get_by_text("Review deployment report").click()
        with page.expect_download() as download:
            page.get_by_role("button", name="Download report").click()
        report = download.value.path().read_text(encoding="utf-8")
        assert token not in report
        assert json.loads(report)["simulator"] == "unavailable"
        page.reload()
        expect(page.locator("#dashboard")).to_be_visible()
        page.get_by_role("button", name="Sign Out").click()
        expect(page.locator("#auth-card")).to_be_visible()
        page.reload()
        expect(page.locator("#auth-card")).to_be_visible()
        browser.close()


if __name__ == "__main__":
    main()
