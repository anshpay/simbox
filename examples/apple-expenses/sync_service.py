"""An ephemeral idempotent expense endpoint per upgrade branch."""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from uuid import uuid4


@dataclass
class Service:
    endpoint: str
    records: dict[str, str] = field(default_factory=dict)
    requests: list[list[dict[str, str]]] = field(default_factory=list)


@contextmanager
def isolated_service() -> Iterator[Service]:
    route = "/" + uuid4().hex

    class Handler(BaseHTTPRequestHandler):
        def setup(self) -> None:
            self.request.settimeout(5)
            super().setup()

        def log_message(self, format: str, *args: object) -> None:
            pass

        def do_POST(self) -> None:
            self.connection.settimeout(5)
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if self.path != route or not 0 < size <= 1024:
                    raise ValueError
                data = json.loads(self.rfile.read(size))
                if not isinstance(data, list) or not data:
                    raise ValueError
                updated = service.records.copy()
                for item in data:
                    if (
                        not isinstance(item, dict)
                        or set(item) != {"id", "amount"}
                        or not all(isinstance(value, str) for value in item.values())
                    ):
                        raise ValueError
                    if updated.setdefault(item["id"], item["amount"]) != item["amount"]:
                        raise ValueError
            except (ValueError, OSError, RecursionError):
                self.send_error(400)
                return
            service.requests.append(data)
            service.records = updated
            body = json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        service = Service(f"http://127.0.0.1:{server.server_port}{route}")
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield service
        finally:
            server.shutdown()
            thread.join()
