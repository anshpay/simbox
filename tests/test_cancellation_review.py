"""Offline and real loopback checks for the installed cancellation reviewer."""

from __future__ import annotations

import os
import select
import signal
import stat
import subprocess
import sys
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from simbox.examples.cancellation.review import render


def test_render_only_selected_evidence() -> None:
    view = {"status": "<unsafe>", "refund_cents": 0, "op_id": None, "order": "example"}
    branch = {
        "revision": "example",
        "status": "uncertain",
        "first_difference": None,
        "clients": dict.fromkeys(("customer", "restaurant", "driver"), view),
        "backend": view,
        "ledger": [],
        "refund_posts": 0,
        "timeline": [],
        "session": "private",
    }
    page = render({"branches": [branch, branch]})
    assert "private" not in page and "<unsafe>" not in page
    assert "&lt;unsafe&gt;" in page and "unconfirmed" in page


def request(
    host: str, body: str | None = None, path: str = "/review", **headers: str
) -> tuple[int, str]:
    conn = HTTPConnection(host, timeout=5)
    try:
        conn.request("GET" if body is None else "POST", path, body, headers)
        response = conn.getresponse()
        assert response.getheader("Cache-Control") == "no-store"
        assert "frame-ancestors 'none'" in str(response.getheader("Content-Security-Policy"))
        return response.status, response.read().decode()
    finally:
        conn.close()


@pytest.mark.parametrize("outage", [False, True])
def test_private_review(tmp_path: Path, outage: bool) -> None:
    args = ["-m", "simbox.examples.cancellation.review", "--processes"]
    if outage:
        args = [
            "-c",
            "from simbox.examples.cancellation import review; "
            "review._LIFETIME = 2; raise SystemExit(review.main())",
            "--unavailable",
        ]
    home = tmp_path / "state"
    process = subprocess.Popen(
        [sys.executable, *args],
        env={
            **os.environ,
            "LC_ALL": "C",
            "SIMBOX_HOME": str(home),
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
        },
        cwd=tmp_path,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert process.stdout and process.stderr
        assert select.select([process.stdout], [], [], 20)[0]
        url = process.stdout.readline().strip()
        assert url.startswith("http://127.0.0.1:")
        host = urlsplit(url).netloc
        assert url == f"http://{host}/"
        path = Path(process.stderr.readline().strip().removeprefix("Private view key file: "))
        assert list(home.iterdir()) == [path.parent]
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        key = path.read_text().strip()
        body = f"key={key}"
        headers = {"Origin": url[:-1], "Content-Type": "application/x-www-form-urlencoded"}
        status, form = request(host, path="/")
        assert status == 200 and 'type="password"' in form
        assert key not in form and "refund-42" not in form
        for route, payload, extra in [
            ("/", None, {"Host": "foreign"}),
            ("/", None, {"Origin": "null"}),
            ("/admin", body, {}),
            ("//review", body, {}),
            ("/review?query", body, {}),
            ("/review", None, {}),
            ("/review", "key=" + "x" * 64, {}),
            ("/review", body, {"Host": "localhost"}),
            ("/review", body, {"Origin": "https://foreign.invalid"}),
            ("/review", body, {"Content-Type": "text/plain"}),
            ("/review", body + "&action=fork", {}),
        ]:
            status, denied = request(host, payload, route, **(headers | extra))
            assert status == 403 and key not in denied and "refund-42" not in denied
        assert request(host, body, **{"Content-Type": headers["Content-Type"]})[0] == 403
        status, page = request(host, body, **headers)
        assert status == 200 and key not in page and str(home) not in page
        assert request(host, body, **headers)[1].split("<main>")[1] == page.split("<main>")[1]
        assert page.count("Refund POSTs · 1") == page.count("Ledger entries · 1") == 2
        assert page.count("refund-42 · 1850 cents") == 2
        assert page.count("backend · commit-refund") == 1
        if outage:
            assert page.count("· uncertain</h2>") == page.count("Refund unconfirmed") == 2
            assert "lookup-unavailable" in page and "· pass" not in page
        else:
            assert "broken · fail" in page and "fixed · pass" in page
            assert "First difference · driver status" in page
            assert "expected cancelled, observed assigned" in page
            assert page.count("matches backend") == 5 and page.count("differs from backend") == 1
            assert page.count("New process · yes") == 2
            process.send_signal(signal.SIGINT)
        assert process.wait(timeout=6) == 0
        assert not process.stdout.read()
        assert process.stderr.read() == "Ctrl+C revokes access.\n"
        assert list(home.iterdir()) == []
        with pytest.raises(ConnectionRefusedError):
            request(host, body, **headers)
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
