"""Exercise the APK's actual Java transitions without an Android runtime."""

from __future__ import annotations

import json
import os
import selectors
import shutil
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

import pytest

JAVAC = shutil.which("javac")
JAVA = shutil.which("java")
ROOT = Path(__file__).resolve().parents[1] / "examples/offline-expenses"
ENV = {**os.environ, "LC_ALL": "C"}


@pytest.fixture(scope="module")
def classes(tmp_path_factory: pytest.TempPathFactory) -> Path:
    if not JAVAC or not JAVA:
        pytest.skip("JDK 17 required for Android expense state tests")
    tmp_path = tmp_path_factory.mktemp("classes")
    subprocess.run(
        [
            JAVAC,
            "--release",
            "8",
            "-d",
            str(tmp_path),
            "ExpenseState.java",
            "v2/ExpenseClient.java",
            "ExpenseStateTest.java",
        ],
        cwd=ROOT,
        env=ENV,
        check=True,
        timeout=30,
    )
    return tmp_path


def run_java(classes: Path, cwd: Path, *args: str) -> None:
    assert JAVA
    subprocess.run(
        [JAVA, "-ea", "-cp", str(classes), "org.simbox.offlineexpenses.ExpenseStateTest", *args],
        cwd=cwd,
        env=ENV,
        check=True,
        timeout=15,
    )


def test_android_expense_transitions(classes: Path, tmp_path: Path) -> None:
    run_java(classes, tmp_path)


@contextmanager
def service(home: Path) -> Iterator[int]:
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "service.py"), "--port", "0", "--data-dir", str(home)],
        stdout=subprocess.PIPE,
        env=ENV,
    )
    try:
        assert proc.stdout
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ)
            assert selector.select(10), "service startup timed out"
            port = int(os.read(proc.stdout.fileno(), 16))
        yield port
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        finally:
            if proc.stdout:
                proc.stdout.close()


ROWS: list[dict[str, object]] = [
    {"id": "e-coffee", "description": "coffee", "amount": 4.5, "currency": "EUR"},
    {"id": "e-lunch", "description": "lunch", "amount": 12.0, "currency": "EUR"},
]


@pytest.mark.parametrize(
    ("variant", "upgrade", "lose_response"),
    [
        ("stable", True, False),
        ("broken", True, False),
        ("fixed", True, False),
        ("broken", False, False),
        ("fixed", True, True),
    ],
)
def test_reconnect(
    classes: Path, tmp_path: Path, variant: str, upgrade: bool, lose_response: bool
) -> None:
    broken = upgrade and variant == "broken"
    expected = ROWS[:1] if broken else ROWS
    posts: list[tuple[object, int]] = []

    def request(body: bytes | None = None) -> tuple[int, bytes]:
        conn = HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            conn.request(
                "GET" if body is None else "POST",
                "/expenses",
                body,
                {"Content-Type": "application/json"},
            )
            response = conn.getresponse()
            return response.status, response.read(8192)
        finally:
            conn.close()

    class Wire(BaseHTTPRequestHandler):
        timeout = 3

        def do_POST(self) -> None:
            # Count even malformed or failed attempts on an already synced launch.
            posts.append((None, 0))
            assert self.path == "/expenses"
            size = int(self.headers["Content-Length"])
            assert 0 < size <= 4096
            body = self.rfile.read(size)
            code, _ = request(body)
            posts[-1] = (json.loads(body), code)
            if lose_response and len(posts) == 1:
                self.close_connection = True
                return
            self.send_response(code)
            self.end_headers()

    def check_server(rows: list[dict[str, object]]) -> None:
        code, body = request()
        assert code == 200 and json.loads(body) == rows
        path = tmp_path / "default/expenses.json"
        assert (json.loads(path.read_text()) if path.exists() else []) == rows

    def step(build: str, *, sync: bool = False, acked: bool = False) -> None:
        run_java(classes, tmp_path, build, str(wire.server_port if sync else 0))
        rows = expected if acked else ROWS
        status = "acked" if acked else "pending"
        assert (tmp_path / "client").read_text().splitlines() == [
            build,
            "true",
            str(broken and build == "broken" and not acked).lower(),
            *(f"{r['id']}|{r['description']}|{r['amount']:.2f}|EUR|{status}" for r in rows),
        ]

    with HTTPServer(("127.0.0.1", 0), Wire) as wire:
        thread = Thread(target=wire.serve_forever, args=(0.02,))
        thread.start()
        try:
            with service(tmp_path) as port:
                if upgrade:
                    step("old")
                step(variant)
                step(variant)
                assert not posts
                check_server([])
                step(variant, sync=True, acked=not lose_response)
                initial = ROWS[:1] if lose_response else expected
                check_server(initial)
                assert posts == [(row, 201) for row in initial]
            with service(tmp_path) as port:
                check_server(initial)
                step(variant, sync=True, acked=True)
                wanted = [(row, 201) for row in expected]
                if lose_response:
                    wanted.insert(1, (ROWS[0], 200))
                assert posts == wanted
                step(variant, sync=True, acked=True)
                assert posts == wanted
                check_server(expected)
        finally:
            wire.shutdown()
            thread.join(timeout=5)
            assert not thread.is_alive()
