"""Poll one approved synthetic handoff from a private worker directory."""

from __future__ import annotations

import json
import os
import re
import stat
import sys
import time
from pathlib import Path
from typing import Any

from simbox.deploy.mesh_worker import run_handoff_once
from simbox.fabric.handoff import digest, validate_request
from simbox.fabric.mesh_protocol import (
    MESH_PROTOCOL_VERSION,
    normalize_console_origin,
    validate_session_id,
    validate_worker_token,
)


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def _private_directory(path: Path) -> None:
    info = path.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError


def _load(origin: str, op: str, binding: str, checksum: str) -> dict[str, Any]:
    if normalize_console_origin(origin) != origin:
        raise ValueError
    _private_directory(Path("."))
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY
    with os.fdopen(os.open("worker.json", flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
            or info.st_size > 8192
        ):
            raise ValueError
        data = stream.read(8193)
    if len(data) != info.st_size or digest(data) != checksum:
        raise ValueError
    bundle = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    if (
        not isinstance(bundle, dict)
        or bundle.keys() != {"origin", "key", "worker", "session", "request"}
        or bundle["origin"] != origin
    ):
        raise ValueError
    validate_worker_token(bundle["key"])
    if not re.fullmatch("[0-9a-f]{64}", bundle["worker"]):
        raise ValueError
    request = validate_request(bundle["request"])
    session = bundle["session"]
    if (
        request["op_id"] != op
        or request["request_digest"] != binding
        or request["expires_at"] <= time.time()
        or not isinstance(session, dict)
        or session.keys() != {"protocol_version", "session_id", "lease_generation"}
        or type(session["protocol_version"]) is not int
        or session["protocol_version"] != MESH_PROTOCOL_VERSION
        or type(session["lease_generation"]) is not int
        or session["lease_generation"] != request["lease_generation"]
    ):
        raise ValueError
    validate_session_id(session["session_id"])
    workspace = Path(".")
    for part in ("mesh", "handoffs", request["project_id"], request["target_id"], op):
        workspace /= part
        try:
            _private_directory(workspace)
        except FileNotFoundError:
            break
    return bundle


def _failure(code: str, status: int) -> int:
    sys.stdout.write(json.dumps(dict(ok=False, type="HandoffWorkerError", error=code)) + "\n")
    return status


def main() -> int:
    """Never propagate argument, broker or filesystem diagnostics containing private data."""
    if sys.argv[1:] in (["--help"], ["-h"]):
        sys.stdout.write(
            "Usage: python -I -m simbox.examples.handoff_worker ORIGIN OP_ID REQUEST_SHA256 "
            "FILE_SHA256\nPoll once from the private directory containing worker.json. "
            "Use the operator's trusted values. Never pass credentials as arguments.\n"
        )
        return 0
    try:
        origin, op, binding, checksum = sys.argv[1:]
        bundle = _load(origin, op, binding, checksum)
    except Exception:
        return _failure("invalid_input", 2)
    try:
        reply = run_handoff_once(
            Path("."), origin, bundle["key"], bundle["session"], bundle["request"], bundle["worker"]
        )
        if reply.get("ok") is not True or reply.get("request") != bundle["request"]:
            raise ValueError
        fields = {"ok", "request", "phase"}
        if reply["phase"] is None:
            if reply.keys() == fields:
                sys.stdout.write(json.dumps(dict(ok=True, result="idle")) + "\n")
                return 0
            outcome = reply["receipt"]
            if reply.keys() != fields | {"receipt"} or outcome.keys() != {"phase", "result"}:
                raise ValueError
        else:
            if reply.keys() != fields | {"result"}:
                raise ValueError
            outcome = reply
        phase, result = outcome["phase"], outcome["result"]
        if phase not in ("fork", "cleanup") or result not in ("completed", "uncertain", "failed"):
            raise ValueError
    except (Exception, KeyboardInterrupt):
        return _failure("poll_unconfirmed", 1)
    if result != "completed":
        return _failure(result, 1)
    sys.stdout.write(json.dumps(dict(ok=True, phase=phase, result=result)) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
