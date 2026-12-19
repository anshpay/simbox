"""Disposable HTTP service for one fork of the synthetic order."""

from __future__ import annotations

import json
import secrets
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from typing import Any

from simbox.core.fs import atomic_write_json, read_bounded_regular_bytes

ROLES = ("customer", "restaurant", "driver")
ORDER = "order-42"
REFUND = {"order": ORDER, "op_id": "refund-42", "amount_cents": 1850}
INITIAL = {"order": ORDER, "status": "assigned", "refund_cents": 0, "op_id": None}
CANCELLED = {"order": ORDER, "status": "cancelled", "refund_cents": 1850, "op_id": "refund-42"}
OPERATION = "/orders/order-42/refunds/refund-42"


def read(path: Path) -> dict[str, Any]:
    value = json.loads(read_bounded_regular_bytes(path, 8192))
    if not isinstance(value, dict):
        raise ValueError("invalid scenario state")
    return value


def record(root: Path, actor: str, action: str) -> None:
    # The scenario is sequential. On disconnect the caller waits for server shutdown.
    path = root / "clock.json"
    clock = read(path)
    clock["tick"] += 1
    clock["events"].append({"tick": clock["tick"], "actor": actor, "action": action})
    atomic_write_json(path, clock, mode=0o600)


@dataclass(frozen=True)
class Session:
    port: int
    access: str = field(repr=False)

    def request(self, method: str, path: str) -> tuple[int, bytes]:
        connection = HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            connection.request(method, path, headers={"X-Fixture-Account": self.access})
            with connection.getresponse() as response:
                body = response.read(2049)
                if len(body) > 2048:
                    raise ValueError("oversized response")
                return response.status, body
        finally:
            connection.close()


@contextmanager
def service(root: Path, *, unavailable: bool = False) -> Iterator[dict[str, Session]]:
    """Bind fresh, role-specific sessions to this listener only."""
    accounts = {secrets.token_hex(24): role for role in ROLES}
    path = root / "backend.json"

    class Server(HTTPServer):
        failed = False

        def handle_error(self, request: object, client_address: object) -> None:
            # An unexpected handler exception can also close a socket without a reply.
            self.failed = True

    class Handler(BaseHTTPRequestHandler):
        timeout = 2

        def log_message(self, *_: object) -> None:
            pass

        def reply(self, code: int, data: object = None) -> None:
            body = json.dumps(data).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            role = accounts.get(self.headers.get("X-Fixture-Account", ""))
            if role != "customer" or self.path != OPERATION:
                self.reply(403)
                return
            state = read(path)
            state["refund_posts"] += 1
            if state["ledger"]:
                atomic_write_json(path, state, mode=0o600)
                self.reply(409)
                return
            record(root, role, "cancel")
            state["ledger"].append(REFUND)
            state["order"] = CANCELLED
            for queue in state["outbox"].values():
                queue.append({"sequence": 1, "view": CANCELLED})
            atomic_write_json(path, state, mode=0o600)
            record(root, "backend", "commit-refund")
            # Lose the acknowledgement after the effect is durable.
            self.close_connection = True

        def do_GET(self) -> None:
            role = accounts.get(self.headers.get("X-Fixture-Account", ""))
            if role is None:
                self.reply(403)
                return
            state = read(path)
            if self.path == OPERATION and role == "customer":
                if unavailable:
                    self.reply(503)
                    return
                matches = [r for r in state["ledger"] if r["op_id"] == REFUND["op_id"]]
                self.reply(200, matches)
            elif self.path == "/messages":
                self.reply(200, state["outbox"][role])
            else:
                self.reply(403)

    with Server(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, args=(0.01,))
        thread.start()
        try:
            yield {role: Session(server.server_port, key) for key, role in accounts.items()}
        finally:
            server.shutdown()
            thread.join()
        if server.failed:
            raise ValueError("fixture service failed")
