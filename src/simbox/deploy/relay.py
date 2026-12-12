"""Single-worker rendezvous. Only the credential digest survives gateway restarts."""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeGuard

from simbox._png import parse_and_validate_png_bytes
from simbox.core.fs import atomic_write_bytes, fsync_dir, read_bounded_regular_bytes
from simbox.deploy.models import validate_preset_slug
from simbox.errors import HostCheckError
from simbox.native import validate_device_name

MAX_FRAME = 6 * 1024 * 1024
POLL_SECONDS = 4
OFFLINE_SECONDS = 15


def targetable(name: object) -> TypeGuard[str]:
    return (
        isinstance(name, str)
        and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", name) is not None
        and ".." not in name
    )


def command(data: dict[str, Any]) -> dict[str, Any]:
    """Validate at both ends. Never forward arbitrary arguments or paths."""
    op = data.get("op")
    name = data.get("name")
    if op not in ("boot", "frame", "tap", "home", "freeze", "thaw") or not targetable(name):
        raise HostCheckError("Invalid worker operation or device name")
    clean: dict[str, Any] = {"op": op, "name": validate_device_name(name)}
    if op == "boot":
        clean["preset"] = validate_preset_slug(data.get("preset", ""))
    if op == "tap":
        for axis in ("x", "y"):
            value = data.get(axis)
            if type(value) is not int or not 0 <= value <= 16384:
                raise HostCheckError("Invalid tap coordinate")
            clean[axis] = value
    if data.keys() != clean.keys():
        raise HostCheckError("Unexpected worker arguments")
    return clean


@dataclass
class Pending:
    request: dict[str, Any]
    deadline: float
    sent: bool = False
    result: dict[str, Any] | None = None


def worker_report(data: dict[str, Any]) -> dict[str, Any]:
    """Expose only the device summary, never paths or job output."""
    devices = data.get("devices", [])
    if not isinstance(devices, list) or len(devices) > 64:
        raise HostCheckError("Invalid worker device list")
    clean = []
    for device in devices:
        if (
            not isinstance(device, dict)
            or not isinstance(device.get("name"), str)
            or not isinstance(device.get("state"), str)
        ):
            raise HostCheckError("Invalid worker device")
        if targetable(device["name"]):
            clean.append({"name": device["name"], "state": device["state"][:32]})
    report: dict[str, Any] = {"devices": clean}
    for field in ("simulator", "job"):
        value = data.get(field, "")
        if not isinstance(value, str):
            raise HostCheckError("Invalid worker status")
        report[field] = value[:32]
    return report


def worker_result(op: str, data: dict[str, Any]) -> dict[str, Any]:
    if data.get("ok") is not True:
        error = data.get("error")
        return {
            "ok": False,
            "error": error[:256] if isinstance(error, str) else "Worker operation failed",
        }
    if op == "frame":
        png = data.get("png")
        try:
            if not isinstance(png, str) or len(png) > MAX_FRAME * 4 // 3:
                raise ValueError
            raw = base64.b64decode(png, validate=True)
            if parse_and_validate_png_bytes(raw)[0] is None:
                raise ValueError
        except ValueError:
            return {"ok": False, "error": "Invalid worker frame"}
        return {"ok": True, "png": png}
    return {"ok": True}


class Relay:
    def __init__(self, home: Path) -> None:
        self.path = home / "worker.sha256"
        self.lock = threading.Condition()
        self.code = ""
        self.expires = 0.0
        self.seen = float("-inf")
        self.pending: dict[str, Pending] = {}
        self.report: dict[str, Any] = {}
        self.closed = False
        try:
            self.digest = read_bounded_regular_bytes(self.path, 64)
        except FileNotFoundError:
            self.digest = b""
        except OSError as exc:
            raise HostCheckError("Cannot read worker registration") from exc

    def status(self) -> dict[str, Any]:
        with self.lock:
            online = time.monotonic() - self.seen < OFFLINE_SECONDS
            return {
                "paired": bool(self.digest),
                "online": online,
                "report": self.report if online else {},
            }

    def issue(self) -> str:
        with self.lock:
            if self.digest:
                raise HostCheckError("Revoke the current worker before pairing another")
            self.code = secrets.token_urlsafe(18)
            self.expires = time.monotonic() + 300
            return self.code

    def pair(self, code: str) -> str | None:
        with self.lock:
            if (
                self.closed
                or not self.code
                or time.monotonic() >= self.expires
                or not secrets.compare_digest(self.code, code)
            ):
                return None
            key = secrets.token_urlsafe(32)
            digest = hashlib.sha256(key.encode()).hexdigest().encode()
            atomic_write_bytes(self.path, digest, mode=0o600)
            self.digest = digest
            self.code = ""
            return key

    def authorized(self, key: str) -> bool:
        with self.lock:
            return bool(self.digest) and secrets.compare_digest(
                self.digest, hashlib.sha256(key.encode()).hexdigest().encode()
            )

    def revoke(self) -> None:
        with self.lock:
            self.path.unlink(missing_ok=True)
            fsync_dir(self.path.parent)
            self.digest = b""
            self.code = ""
            self.seen = float("-inf")
            self.report = {}
            self.pending.clear()
            self.lock.notify_all()

    def close(self) -> None:
        with self.lock:
            self.closed = True
            self.lock.notify_all()

    def submit(self, data: dict[str, Any]) -> dict[str, Any]:
        item = Pending(command(data), time.monotonic() + 12)
        with self.lock:
            if not self.status()["online"]:
                raise HostCheckError(
                    "Worker offline. Restart simbox serve worker on the paired host."
                )
            if len(self.pending) >= 4:
                raise HostCheckError("Worker busy. Try again shortly.")
            ident = secrets.token_hex(16)
            self.pending[ident] = item
            self.lock.notify_all()
            try:
                self.lock.wait_for(
                    lambda: item.result is not None or ident not in self.pending or self.closed,
                    timeout=max(0.0, item.deadline - time.monotonic()),
                )
                if item.result is None or ident not in self.pending:
                    raise HostCheckError(
                        "Worker disconnected or timed out. Check device state before retrying."
                    )
                return item.result
            finally:
                self.pending.pop(ident, None)

    def poll(self, key: str, data: dict[str, Any]) -> dict[str, Any] | None:
        with self.lock:
            if not self.authorized(key):
                return None
            report = data.get("report")
            if isinstance(report, dict):
                self.report = worker_report(report)
            self.seen = time.monotonic()
            ident = data.get("id")
            result = data.get("result")
            item = self.pending.get(ident) if isinstance(ident, str) else None
            if item and item.sent and isinstance(result, dict):
                item.result = worker_result(item.request["op"], result)
                self.lock.notify_all()
            self.lock.wait_for(
                lambda: (
                    self.closed
                    or not self.authorized(key)
                    or any(not p.sent for p in self.pending.values())
                ),
                timeout=POLL_SECONDS,
            )
            if self.closed or not self.authorized(key):
                return None
            for ident, item in self.pending.items():
                if not item.sent and time.monotonic() < item.deadline:
                    item.sent = True
                    return {"id": ident, "command": item.request}
            return {}
