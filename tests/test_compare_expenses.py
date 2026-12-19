from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/compare_expenses.py"
COFFEE = {"id": "e-coffee", "amount": 4.5, "currency": "EUR"}
LUNCH = {"id": "e-lunch", "amount": 12, "currency": "EUR"}
FULL = [COFFEE, LUNCH]


@contextmanager
def service(rows: object) -> Iterator[int]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            assert self.path == "/expenses"
            data = json.dumps(rows).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def compare(base: int, candidate: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            sys.executable,
            "-I",
            "-S",
            str(SCRIPT),
            "--baseline",
            str(base),
            "--candidate",
            str(candidate),
            "--step",
            "retry",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        env={**os.environ, "LC_ALL": "C"},
    )


@pytest.mark.parametrize(
    ("rows", "reason", "key"),
    [
        (FULL[::-1], None, None),
        ([COFFEE], "missing", "e-lunch"),
        ([COFFEE, COFFEE], "duplicated", "e-coffee"),
        ([*FULL, LUNCH], "duplicated", "e-lunch"),
        ([COFFEE, LUNCH | {"amount": 12.01}], "amount", "e-lunch"),
        ([*FULL, LUNCH | {"id": "extra"}], "unexpected", "extra"),
        ([*FULL, LUNCH | {"id": "expense:3"}], "unexpected", "expense:3"),
    ],
)
def test_history(rows: object, reason: str | None, key: str | None) -> None:
    with service(FULL) as base, service(rows) as candidate:
        result = compare(base, candidate)
    report = json.loads(result.stdout)
    assert report["baseline"] == "passed"
    assert report["step"] == "retry"
    diff = report["first_difference"]
    if reason:
        assert result.returncode == 1
        assert report["candidate"] == "failed"
        assert (diff["service"], diff["reason"], diff["id"]) == ("candidate", reason, key)
    else:
        assert result.returncode == 0
        assert report["ok"] and diff is None


def test_shared_loss_and_same_port() -> None:
    with service([]) as base, service([]) as candidate:
        assert compare(base, base).returncode == 2
        result = compare(base, candidate)
    report = json.loads(result.stdout)
    assert report["baseline"] == report["candidate"] == "failed"
    assert report["first_difference"]["service"] == "baseline"


@pytest.mark.parametrize(
    "rows",
    [
        None,
        [COFFEE | {"id": 3}],
        [COFFEE | {"amount": "1"}],
        [COFFEE | {"amount": True}],
        ["x" * 65536],
    ],
)
def test_invalid_history_is_not_a_regression(rows: object) -> None:
    with service(FULL) as base, service(rows) as candidate:
        result = compare(base, candidate)
    assert result.returncode == 2
    assert json.loads(result.stdout)["service"] == "candidate"


def test_unexpected_id_is_escaped_in_single_line_report() -> None:
    key = 'expense:3"\n\x1b[31m'
    rows = [*FULL, LUNCH | {"id": "z"}, LUNCH | {"id": key}]
    with service(FULL) as base, service(rows) as candidate:
        result = compare(base, candidate)
    assert result.returncode == 1
    assert result.stdout.splitlines() == [result.stdout.rstrip("\n")]
    assert "\x1b" not in result.stdout
    assert json.loads(result.stdout)["first_difference"] == {
        "service": "candidate",
        "reason": "unexpected",
        "id": key,
    }
