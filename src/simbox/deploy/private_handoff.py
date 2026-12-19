"""One local operator-approved request over a private Linux Unix socket."""

from __future__ import annotations

import json
import math
import os
import re
import socket
import socketserver
import stat
import struct
import threading
import time
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.core.handoff import HANDOFF_ROLES
from simbox.core.validate import strict_json_loads
from simbox.deploy.handoff import EVENT_WINDOW, TERMINAL
from simbox.errors import FabricError
from simbox.fabric.handoff import validate_request
from simbox.fabric.mesh_protocol import MeshOperationError

if TYPE_CHECKING:
    from simbox.deploy.mesh import MeshBroker

_MAX = 16384
_CODES = frozenset(
    {
        "permission_denied",
        "grant_revoked",
        "unknown_run",
        "invalid_cursor",
        "still_active",
        "unavailable_seed",
        "broker_restarting",
        "request_mismatch",
        "project_mismatch",
        "target_mismatch",
        "digest_mismatch",
        "invalid_request",
        "unavailable",
        "invalid_response",
    }
)


def failure(code: str) -> dict[str, Any]:
    safe = code if code in _CODES else "invalid_request"
    return {
        "ok": False,
        "type": "MeshOperationError",
        "error": "Handoff request failed",
        "code": safe,
    }


def _check(path: Path, *, directory: bool = False) -> os.stat_result:
    info = path.lstat()
    kind = stat.S_ISDIR if directory else stat.S_ISSOCK
    if (
        not kind(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
        or (not directory and info.st_nlink != 1)
    ):
        raise FabricError("Unsafe handoff endpoint")
    return info


def _peer(conn: socket.socket) -> None:
    if not hasattr(socket, "SO_PEERCRED"):
        raise FabricError("Linux peer credentials unavailable")
    _, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    if uid != os.geteuid():
        raise FabricError("Unsafe handoff peer")


def _encode(payload: dict[str, Any]) -> bytes:
    data = json.dumps(payload, separators=(",", ":")).encode() + b"\n"
    if len(data) > _MAX:
        raise ValueError
    return data


def _receive(conn: socket.socket, deadline: float) -> dict[str, Any]:
    data = bytearray()
    while len(data) <= _MAX:
        conn.settimeout(max(0, deadline - time.monotonic()))
        chunk = conn.recv(_MAX + 1 - len(data))
        if not chunk:
            break
        data.extend(chunk)
        if b"\n" in chunk:
            if len(data) <= _MAX and data.endswith(b"\n"):
                value = strict_json_loads(data.decode())
                if isinstance(value, dict):
                    return value
            break
    raise ValueError


class _Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server = self.server
        if not isinstance(server, PrivateHandoff):
            return
        deadline = time.monotonic() + server.io_timeout
        conn = self.request
        try:
            _peer(conn)
            data = _encode(server.dispatch(_receive(conn, deadline)))
        except (TimeoutError, BlockingIOError):
            return
        except Exception:
            data = _encode(failure("invalid_request"))
        with suppress(OSError):
            conn.settimeout(max(0, deadline - time.monotonic()))
            conn.sendall(data)


class PrivateHandoff(socketserver.UnixStreamServer):
    """Serve serially so stalled clients cannot create unbounded handler threads."""

    def __init__(
        self, endpoint: Path, broker: MeshBroker, request: dict[str, Any], *, timeout: float = 5.0
    ) -> None:
        if not math.isfinite(timeout) or not 0 < timeout <= 60:
            raise ValueError("Invalid socket timeout")
        self.endpoint = endpoint.absolute()
        _check(self.endpoint.parent, directory=True)
        self.broker = broker
        self._request = validate_request(request)
        self.io_timeout = timeout
        self.thread: threading.Thread | None = None
        self._bound: os.stat_result | None = None
        super().__init__(str(self.endpoint), _Handler, bind_and_activate=False)
        try:
            self.server_bind()
            self._bound = self.endpoint.lstat()
            os.chmod(self.endpoint, 0o600, follow_symlinks=False)
            _check(self.endpoint)
            self.server_activate()
        except BaseException:
            self.server_close()
            raise

    def dispatch(self, payload: dict[str, Any]) -> dict[str, Any]:
        action = payload.get("action")
        if not isinstance(action, str) or action not in HANDOFF_ROLES:
            return failure("invalid_request")
        fields = {"action", "op_id", "credential"}
        if action == "events" and "after" in payload:
            fields.add("after")
        if payload.keys() != fields:
            return failure("invalid_request")
        if payload["op_id"] != self._request["op_id"]:
            return failure("unknown_run")
        try:
            result = self.broker.handoff(
                self._request, payload["credential"], action, after=payload.get("after", 0)
            )
            return {"ok": True, "result": result}
        except MeshOperationError as exc:
            return failure(exc.code)
        except Exception:
            return failure("unavailable")

    def server_close(self) -> None:
        if self.thread is not None and self.thread.is_alive():
            self.shutdown()
            self.thread.join()
        super().server_close()
        if self._bound is not None:
            with suppress(FileNotFoundError):
                if os.path.samestat(self.endpoint.lstat(), self._bound):
                    self.endpoint.unlink()
            self._bound = None

    def close(self) -> None:
        self.server_close()


def serve_private_handoff(
    endpoint: Path, broker: MeshBroker, request: dict[str, Any], *, timeout: float = 5.0
) -> PrivateHandoff:
    server = PrivateHandoff(endpoint, broker, request, timeout=timeout)
    server.thread = threading.Thread(
        target=server.serve_forever, args=(0.05,), name="simbox-private-handoff", daemon=True
    )
    try:
        server.thread.start()
    except BaseException:
        server.close()
        raise
    return server


def _valid_snapshot(result: object, op_id: str, after: int) -> bool:
    """Only forward the fields and contiguous event window issued by the broker."""
    if not isinstance(result, dict) or result.keys() != {
        "request",
        "cursor",
        "events",
        "state",
        "cleanup",
        "gap",
        "revoked",
    }:
        return False
    cursor, events = result["cursor"], result["events"]
    active = ("queued", "dispatched", *TERMINAL)
    if (
        type(cursor) is not int
        or not after <= cursor <= 6
        or type(result["revoked"]) is not bool
        or type(result["gap"]) is not bool
        or result["state"] not in ("approved", *active)
        or result["cleanup"] not in ("idle", *active)
        or not isinstance(events, list)
        or validate_request(result["request"])["op_id"] != op_id
    ):
        return False
    # A compacted page contains the snapshot only.
    if result["gap"]:
        return not events and cursor - after > EVENT_WINDOW
    if len(events) != cursor - after or len(events) > EVENT_WINDOW:
        return False
    return all(
        isinstance(event, dict)
        and event.keys() == {"request", "cursor", "phase", "state"}
        and event["request"] == result["request"]
        and type(event["cursor"]) is int
        and event["cursor"] == index
        and event["phase"] in ("fork", "cleanup")
        and event["state"] in active
        for index, event in enumerate(events, start=after + 1)
    )


def exchange(
    endpoint: Path, action: str, op_id: str, credential: str, after: int = 0
) -> dict[str, Any]:
    if action not in HANDOFF_ROLES or not re.fullmatch(r"op-[0-9a-f]{32}", op_id):
        return failure("invalid_request")
    if type(after) is not int or after < 0 or (action != "events" and after != 0):
        return failure("invalid_cursor")
    if not re.fullmatch(r"[0-9a-f]{64}", credential):
        return failure("permission_denied")
    payload: dict[str, Any] = dict(action=action, op_id=op_id, credential=credential)
    if action == "events":
        payload["after"] = after
    try:
        _check(endpoint.parent, directory=True)
        before = _check(endpoint)
        deadline = time.monotonic() + 5
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(5)
            conn.connect(str(endpoint))
            _peer(conn)
            _check(endpoint.parent, directory=True)
            if not os.path.samestat(before, _check(endpoint)):
                return failure("unavailable")
            conn.settimeout(max(0, deadline - time.monotonic()))
            conn.sendall(_encode(payload))
            reply = _receive(conn, deadline)
        if reply.get("ok") is False:
            return failure(reply["code"])
        result = reply["result"]
        if (
            reply.get("ok") is True
            and _valid_snapshot(result, op_id, after)
            and credential not in json.dumps(result)
        ):
            return {"ok": True, "result": result}
    except MeshOperationError:
        return failure("invalid_response")
    except (OSError, FabricError):
        return failure("unavailable")
    except (KeyError, TypeError, ValueError, RecursionError):
        pass
    return failure("invalid_response")
