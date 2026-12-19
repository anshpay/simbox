"""Crash a Linux fixture client before it consumes the service's durable reply."""

from __future__ import annotations

import json
import os
import select
import signal
import socket
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from http.client import HTTPConnection
from pathlib import Path

from simbox.core.fs import atomic_write_text

ROOT = Path(__file__).resolve().parents[1]
SERVICE = ROOT / "examples/offline-expenses/service.py"
ROWS = [
    {"id": "e-coffee", "description": "coffee", "amount": 4.5, "currency": "EUR"},
    {"id": "e-lunch", "description": "lunch", "amount": 12.0, "currency": "EUR"},
]


def sync(port: int, queue: Path, pause: bool) -> None:
    # Like Expenses.java, retain the original IDs and payloads for every retry.
    statuses = []
    for row in json.loads(queue.read_bytes())["pending"]:
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("POST", "/expenses", json.dumps(row), {"Content-Type": "application/json"})
            if pause:
                assert conn.sock is not None
                if not conn.sock.recv(1, socket.MSG_PEEK):
                    raise EOFError("service closed without replying")
                print("unread", flush=True)  # noqa: T201
                signal.pause()
            with conn.getresponse() as response:
                statuses.append(response.status)
        finally:
            conn.close()
    print(json.dumps(statuses), flush=True)  # noqa: T201


@contextmanager
def child(script: Path, *args: str) -> Iterator[str]:
    with subprocess.Popen(
        [sys.executable, str(script), *args],
        env={**os.environ, "LC_ALL": "C", "PYTHONPATH": str(ROOT / "src")},
        stdout=subprocess.PIPE,
        text=True,
    ) as proc:
        try:
            assert proc.stdout is not None
            assert select.select([proc.stdout], [], [], 10)[0], f"{script} timed out"
            line = proc.stdout.readline().strip()
            assert line, f"{script} exited without output"
            yield line
        finally:
            proc.kill()
            proc.wait(timeout=5)


def history(port: str) -> list[dict[str, object]]:
    conn = HTTPConnection("127.0.0.1", int(port), timeout=5)
    try:
        conn.request("GET", "/expenses")
        with conn.getresponse() as response:
            assert response.status == 200
            return json.loads(response.read())
    finally:
        conn.close()


def test_retry_after_committed_but_unread_response(tmp_path: Path) -> None:
    queue = tmp_path / "pending.json"
    seed = json.dumps({"pending": ROWS})
    atomic_write_text(queue, seed)
    service = (SERVICE, "--port", "0", "--data-dir", str(tmp_path))
    ledger = tmp_path / "default/expenses.json"
    with child(*service) as port, child(Path(__file__), port, str(queue), "pause") as event:
        assert event == "unread"
        assert history(port) == ROWS[:1]
        assert json.loads(ledger.read_bytes()) == ROWS[:1]

    assert queue.read_text() == seed
    with child(*service) as port:
        assert history(port) == ROWS[:1]
        for expected in ([200, 201], [200, 200]):
            with child(Path(__file__), port, str(queue), "retry") as statuses:
                assert json.loads(statuses) == expected
            assert history(port) == ROWS
            assert json.loads(ledger.read_bytes()) == ROWS


if __name__ == "__main__":
    sync(int(sys.argv[1]), Path(sys.argv[2]), sys.argv[3] == "pause")
