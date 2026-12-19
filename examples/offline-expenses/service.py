#!/usr/bin/env python3
"""Bounded, duplicate-safe loopback sync service for the Android fixture."""

from __future__ import annotations

import argparse
import contextlib
import json
import math
import os
import re
import stat
import tempfile
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

MAX_BODY = 4096


def valid_amount(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        return False
    try:
        return math.isfinite(float(value))
    except (OverflowError, ValueError):
        return False


ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate expense field")
    return fields


def validate_item(item: object) -> None:
    if not isinstance(item, dict):
        raise ValueError("schema")
    legacy = set(item) == {"id", "amount"}
    expected = {"id", "amount"} if legacy else {"id", "description", "amount", "currency"}
    if set(item) != expected or not isinstance(item["id"], str) or not ID_RE.fullmatch(item["id"]):
        raise ValueError("schema")
    amount = item["amount"]
    if not valid_amount(amount):
        raise ValueError("amount")
    if not legacy and (
        not isinstance(item["description"], str) or not 1 <= len(item["description"]) <= 120
    ):
        raise ValueError("description")
    if not legacy and (
        not isinstance(item["currency"], str) or not re.fullmatch(r"[A-Z]{3}", item["currency"])
    ):
        raise ValueError("currency")


class ConflictError(ValueError):
    """An existing ID was submitted with a different payload."""


class Store:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.path = root / "expenses.json"
        self.lock = threading.Lock()
        self.items = self.load()
        self.pending: list[dict[str, object]] | None = None
        if self.items:
            # A previous process may have exited between replace and directory sync.
            self.sync_directory()

    def load(self) -> list[dict[str, object]]:
        try:
            mode = self.path.lstat().st_mode
        except FileNotFoundError:
            return []
        if not stat.S_ISREG(mode):
            raise ValueError("expected a regular expenses.json file")
        raw = json.loads(self.path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
        if not isinstance(raw, list):
            raise ValueError("expected an expense list")
        seen: set[str] = set()
        for item in raw:
            validate_item(item)
            if item["id"] in seen:
                raise ValueError("duplicate expense id")
            seen.add(item["id"])
        return raw

    def sync_directory(self) -> None:
        dir_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)

    def finish_pending(self) -> None:
        if self.pending is None:
            return
        self.sync_directory()
        if self.load() != self.pending:
            raise ValueError("history changed on disk, restart the service")
        self.items = self.pending
        self.pending = None

    def save(self, items: list[dict[str, object]]) -> None:
        fd, name = tempfile.mkstemp(prefix=".expenses-", dir=self.root)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as output:
                fd = -1
                json.dump(items, output, sort_keys=True, separators=(",", ":"))
                output.flush()
                os.fsync(output.fileno())
            os.replace(name, self.path)
            self.pending = items
            self.finish_pending()
        finally:
            if fd >= 0:
                os.close(fd)
            with contextlib.suppress(FileNotFoundError):
                os.unlink(name)

    def add(self, item: dict[str, object]) -> bool:
        validate_item(item)
        with self.lock:
            if self.pending is not None:
                self.finish_pending()
            elif self.load() != self.items:
                raise ValueError("history changed on disk, restart the service")
            for old in self.items:
                if old.get("id") == item["id"]:
                    if old != item:
                        raise ConflictError("expense id payload mismatch")
                    return False
            self.save([*self.items, item])
            return True


class Handler(BaseHTTPRequestHandler):
    retry_status = 200
    store: Store

    def log_message(self, *_: object) -> None:
        pass

    def do_GET(self) -> None:
        if self.path != "/expenses":
            self.send_error(404)
            return
        with self.store.lock:
            body = json.dumps(self.store.items, sort_keys=True).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        if self.path != "/expenses":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "-1"))
            if length < 0 or length > MAX_BODY:
                raise ValueError("body too large")
            item = json.loads(self.rfile.read(length), object_pairs_hook=unique_fields)
            created = self.store.add(item)
        except ConflictError:
            self.send_error(409)
            return
        except (ValueError, TypeError, RecursionError, OSError):
            self.send_error(400)
            return
        self.send_response(201 if created else self.retry_status)
        self.end_headers()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--instance", default="default")
    parser.add_argument("--data-dir", type=Path, default=None)
    args = parser.parse_args()
    if not ID_RE.fullmatch(args.instance):
        parser.error("invalid instance")
    home = os.environ.get("SIMBOX_HOME", str(Path.home() / ".local/share/simbox"))
    base = args.data_dir or Path(home) / "offline-expenses"
    if args.instance == "default" and args.data_dir is None:
        args.instance = f"run-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    root = base / args.instance
    try:
        Handler.store = Store(root)
    except (OSError, ValueError, RecursionError) as exc:
        parser.error(f"cannot load expense history: {exc}")
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(server.server_address[1], flush=True)  # noqa: T201
    server.serve_forever()


if __name__ == "__main__":
    main()
