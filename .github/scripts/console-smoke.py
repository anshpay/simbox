"""Browser acceptance test for a restricted, CPU-only container."""
# ruff: noqa: S101 -- CI acceptance tests

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from playwright.sync_api import Page, expect, sync_playwright


def check_restricted_console(page: Page, url: str, token: str) -> None:
    """Check the container itself, which can differ from the browser runner's architecture.

    deploy-smoke.sh reuses this token against a replacement container on the same volume.
    """
    health = page.request.get(f"{url}/healthz")
    assert health.status == 200
    assert health.json()["ok"] is True
    assert health.json()["mode"] == "dev-only"
    assert page.request.get(f"{url}/api/status").status == 401
    headers = {"Authorization": f"Bearer {token}"}
    response = page.request.get(f"{url}/api/status", headers=headers)
    assert response.status == 200
    state = response.json()
    assert state["ok"] is True
    assert state["simulator"] == "unavailable"
    caps = state["capabilities"]
    assert caps["arch"] in {"x86_64", "aarch64"}
    assert caps["mode"] == "dev-only"
    assert caps["gpu_vendor"] == "cpu"
    assert caps["kvm_available"] is False
    assert caps["userns_available"] is False
    assert caps["fuse_available"] is False
    if caps["arch"] == "aarch64":
        assert "x86sim requires Linux x86_64" in caps["mode_reason"]
    assert state["config"]["auto_bootstrap"] is False
    assert state["active_job"] is None
    assert state["last_job"] is None
    for key in ("engine_installed", "xcode_parts_ready", "runtimes_ready"):
        assert state["onboarding"][key] is False
    mesh = page.request.get(f"{url}/api/mesh/nodes", headers=headers)
    assert mesh.status == 200
    assert mesh.json()["enabled"] is True


def check_deployment_report(page: Page, token: str) -> None:
    page.get_by_text("Review deployment report").click()
    with page.expect_download() as download:
        page.get_by_role("button", name="Download report").click()
    report = download.value.path().read_text(encoding="utf-8")
    assert token not in report
    assert json.loads(report)["simulator"] == "unavailable"


def remote(page: Page, home: Path, token: str) -> None:
    # Hold one real response after the gateway commits, then change UI state.
    page.evaluate("""() => {
        const send = window.fetch.bind(window);
        window.fetch = async (path, opts) => {
            const response = await send(path, opts);
            if (path === window.holdPath &&
                (path.endsWith('/code') || JSON.parse(opts.body).op === 'home')) {
                window.holdPath = null;
                document.body.dataset.held = path;
                await new Promise(resolve => { window.releaseResponse = resolve; });
                delete document.body.dataset.held;
            }
            return response;
        };
    }""")
    page.locator("#worker-code").click()
    expect(page.locator("#worker-secret")).to_be_visible()
    page.evaluate("window.holdPath = '/api/worker/code'")
    page.locator("#worker-code").click()
    expect(page.locator("body")).to_have_attribute("data-held", "/api/worker/code")
    expect(page.locator("#worker-code")).to_be_disabled()
    page.locator("#worker-revoke").click()
    expect(page.locator("#worker-code")).to_be_enabled()
    page.evaluate("window.releaseResponse(); window.releaseResponse = null")
    expect(page.locator("#worker-secret")).to_be_empty()
    page.locator("#worker-code").click()
    expect(page.locator("#worker-secret")).to_be_visible()
    code = page.locator("#worker-secret").inner_text()
    env = {"SIMBOX_HOME": str(home), "HOME": str(home), "PYTHONPATH": "src", "PATH": os.defpath}
    argv = [sys.executable, ".github/scripts/fixture-worker.py", str(home)]
    with subprocess.Popen([*argv, "--pair", sys.argv[1]], env=env, stdin=subprocess.PIPE) as worker:
        try:
            assert worker.stdin
            worker.stdin.write((code + "\n").encode())
            worker.stdin.close()
            worker.stdin = None
            expect(page.locator("#worker-state")).to_have_text("Online", timeout=15000)
            expect(page.locator("#worker-secret")).to_be_empty()
            page.locator("#remote-device").select_option("second", timeout=15000)
            page.locator("#remote-boot").click()
            expect(page.locator("#remote-feedback")).to_contain_text("Boot requested")
            expect(page.locator("#remote-device")).to_contain_text(
                "second · Running", timeout=15000
            )
            expect(page.locator("#worker-help")).to_contain_text(
                "Last task: succeeded", timeout=15000
            )
            page.locator("#remote-view").click()
            screen = page.locator("#remote-screen")
            expect(screen).to_be_visible()
            expect(screen).to_have_js_property("naturalWidth", 120)
            first = screen.get_attribute("src")
            expect(screen).not_to_have_attribute("src", first)
            screen.click(position={"x": 25, "y": 50})
            expect(page.locator("#remote-feedback")).to_have_text("Sent")
            page.locator("#remote-home").click()
            expect(page.locator("#remote-feedback")).to_have_text("Sent")
            page.locator("#remote-view").click()
            page.evaluate("window.holdPath = '/api/worker/action'")
            page.locator("#remote-home").click()
            expect(page.locator("body")).to_have_attribute("data-held", "/api/worker/action")
            page.locator("#remote-device").select_option("first")
            page.evaluate("window.releaseResponse(); window.releaseResponse = null")
            expect(page.locator("#remote-feedback")).to_be_empty()
            log = (home / "events").read_text()
            assert "boot second" in log
            assert log.count("frame second") >= 2
            assert "--phone second tap 25 50" in log, log
            device_path = home / "devices" / "device-fixture-second"
            assert f"--phone {device_path} button home" in log, log
        finally:
            worker.kill()
            worker.wait(timeout=5)
    # Overlap the independent deployment-report check with the 15s offline transition.
    check_deployment_report(page, token)
    expect(page.locator("#worker-state")).to_have_text("Offline", timeout=22000)
    expect(screen).to_be_hidden()
    with subprocess.Popen(argv, env=env) as resumed:
        try:
            expect(page.locator("#worker-state")).to_have_text("Online", timeout=15000)
            page.locator("#worker-revoke").click()
            expect(page.locator("#worker-state")).to_have_text("Not paired")
            assert resumed.wait(timeout=10) != 0
            expect(page.locator("#btn-boot")).to_be_disabled()
        finally:
            resumed.kill()
            resumed.wait(timeout=5)


def main() -> None:
    token = os.environ["SIMBOX_AUTH_TOKEN"]
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=os.environ.get("CHROMIUM_PATH"))
        page = browser.new_page()
        check_restricted_console(page, sys.argv[1].rstrip("/"), token)
        page.goto(sys.argv[1])
        expect(page.get_by_text("Cloud deployment is in early testing.")).to_be_visible()
        page.locator("#token-input").fill(token)
        page.get_by_role("button", name="Unlock Console").click()
        expect(page.locator("#sim-status")).to_contain_text("unavailable")
        expect(page.locator("#btn-fetch-runtime")).to_be_disabled()
        expect(page.locator("#btn-boot")).to_be_disabled()
        expect(page.locator("#cap-grid")).to_contain_text("512 MiB")
        name = page.locator("#dev-name")
        preset = page.locator("#dev-preset")
        expect(name).to_have_value("iphone18max")
        expect(preset).to_have_value("iphone-18-pro-max")
        name.fill("edited")
        preset.select_option("iphone-duo")
        with page.expect_response("**/api/status"):
            page.locator("#btn-refresh").click()
        expect(name).to_have_value("edited")
        expect(preset).to_have_value("iphone-duo")
        with tempfile.TemporaryDirectory() as tmp:
            remote(page, Path(tmp), token)
        page.reload()
        expect(page.locator("#dashboard")).to_be_visible()
        page.get_by_role("button", name="Sign Out").click()
        expect(page.locator("#auth-card")).to_be_visible()
        page.reload()
        expect(page.locator("#auth-card")).to_be_visible()
        browser.close()


if __name__ == "__main__":
    main()
