"""Replay a synthetic offline queue against isolated Linux loopback services."""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

from simbox.core.fs import atomic_write_text

QUEUE = (
    b'[{"id":"e-coffee","amount":4.50,"currency":"EUR"},'
    b'{"id":"e-lunch","amount":12.00,"currency":"EUR"}]'
)


@contextmanager
def service() -> Iterator[int]:
    # Each listener owns its ledger. Only the two synthetic records are accepted.
    ledger: dict[str, dict[str, object]] = {}
    allowed = json.loads(QUEUE)

    class Handler(BaseHTTPRequestHandler):
        timeout = 2

        def log_message(self, *_: object) -> None:
            pass

        def do_GET(self) -> None:
            if self.path != "/expenses":
                self.send_error(404)
                return
            body = json.dumps(list(ledger.values())).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            try:
                size = int(self.headers.get("Content-Length", "-1"))
                if self.path != "/expenses" or not 0 < size <= 512:
                    raise ValueError
                item = json.loads(self.rfile.read(size))
                if item not in allowed:
                    raise ValueError
            except (ValueError, OSError):
                self.send_error(400)
                return
            ledger[item["id"]] = item
            self.send_response(204)
            self.end_headers()

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def sync(port: int, queue: Path) -> None:
    for item in json.loads(queue.read_bytes())["pending"]:
        connection = HTTPConnection("127.0.0.1", port, timeout=3)
        try:
            connection.request(
                "POST", "/expenses", json.dumps(item), {"Content-Type": "application/json"}
            )
            with connection.getresponse() as response:
                if response.status != 204:
                    raise ValueError("sync failed")
        finally:
            connection.close()


def upgrade(path: Path, revision: str) -> None:
    """Migrate the synthetic queue to an envelope, preserving order."""
    pending = json.loads(path.read_bytes())
    if revision == "broken":
        pending = pending[:1]
    elif revision not in ("stable", "fixed"):
        raise ValueError("unknown revision")
    atomic_write_text(path, json.dumps({"pending": pending}))
