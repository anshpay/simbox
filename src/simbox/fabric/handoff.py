"""Version one transfers only the deterministic, invented counter fixture."""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NoReturn

from simbox.core.fs import read_bounded_regular_bytes
from simbox.fabric.mesh_protocol import MeshOperationError
from simbox.fabric.simstate import create_handoff_counter_v1, load_simstate


@dataclass(frozen=True)
class HandoffGrant:
    request: dict[str, Any]
    view: str = field(repr=False)
    fork: str = field(repr=False)
    control: str = field(repr=False)
    worker: str = field(repr=False)


def reject(code: str) -> NoReturn:
    raise MeshOperationError(code, code=code, http_status=403)


def synthetic_seed(home: Path) -> bytes:
    with tempfile.TemporaryDirectory(dir=home) as directory:
        path = Path(directory) / "counter.simstate"
        create_handoff_counter_v1(path)
        load_simstate(path)
        return read_bounded_regular_bytes(path, 16384)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def request_digest(body: Mapping[str, Any]) -> str:
    return digest(json.dumps(body, sort_keys=True, separators=(",", ":")).encode())


def validate_request(raw: object) -> dict[str, Any]:
    if not isinstance(raw, dict) or raw.keys() != {
        "version",
        "project_id",
        "target_id",
        "node_id",
        "enrollment_id",
        "lease_generation",
        "op_id",
        "source_rev",
        "artifact_id",
        "expires_at",
        "request_digest",
    }:
        reject("invalid_request")
    body = raw.copy()
    for key, value in body.items():
        if key in ("version", "lease_generation", "expires_at"):
            if type(value) is not int or not 0 < value < 2**63:
                reject("invalid_request")
        elif not isinstance(value, str) or not re.fullmatch(
            "[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}", value
        ):
            reject("invalid_request")
    if (
        body["version"] != 1
        or not re.fullmatch("op-[0-9a-f]{32}", body["op_id"])
        or not re.fullmatch("[0-9a-f]{40}", body["source_rev"])
        or not re.fullmatch("[0-9a-f]{64}", body["artifact_id"])
        or not re.fullmatch("[0-9a-f]{32}", body["enrollment_id"])
    ):
        reject("invalid_request")
    expected = body.pop("request_digest")
    if request_digest(body) != expected:
        reject("digest_mismatch")
    return dict(body, request_digest=expected)
