"""One atomic snapshot per approved operation. Caller holds the mesh broker lock."""

from __future__ import annotations

import base64
import json
import secrets
import time
from pathlib import Path
from typing import Any

from simbox.core.fs import atomic_write_json, fsync_dir_strict, read_bounded_regular_bytes
from simbox.fabric.handoff import (
    HandoffGrant,
    digest,
    reject,
    request_digest,
    synthetic_seed,
    validate_request,
)
from simbox.fabric.mesh_protocol import generate_op_id

TERMINAL = ("completed", "failed", "uncertain", "cancelled")
EVENT_WINDOW = 3


class Handoff:
    def __init__(self, root: Path, op_id: str) -> None:
        self.path = root / (op_id + ".json")
        self.data: dict[str, Any] = {}

    def save(self) -> None:
        atomic_write_json(self.path, self.data, mode=0o600)
        fsync_dir_strict(self.path.parent)

    @classmethod
    def approve(
        cls,
        root: Path,
        node_id: str,
        enrollment_id: str,
        generation: int,
        project_id: str,
        target_id: str,
        source_rev: str,
        seed: bytes,
        ttl: int,
    ) -> HandoffGrant:
        if type(ttl) is not int or not 1 <= ttl <= 3600:
            reject("invalid_ttl")
        if not isinstance(seed, bytes) or seed != synthetic_seed(root):
            reject("invalid_seed")
        op_id = generate_op_id()
        body = dict(
            version=1,
            op_id=op_id,
            node_id=node_id,
            enrollment_id=enrollment_id,
            lease_generation=generation,
            project_id=project_id,
            target_id=target_id,
            source_rev=source_rev,
            artifact_id=digest(seed),
            expires_at=int(time.time()) + ttl,
        )
        request = validate_request(dict(body, request_digest=request_digest(body)))
        grant = HandoffGrant(request, *(secrets.token_hex(32) for _ in range(4)))
        run = cls(root, op_id)
        run.data = dict(
            request=request,
            keys={
                k: digest(getattr(grant, k).encode()) for k in ("view", "fork", "control", "worker")
            },
            seed=base64.b64encode(seed).decode(),
            state="approved",
            cleanup="idle",
            cursor=0,
            events=[],
            revoked=False,
        )
        run.save()
        return grant

    @classmethod
    def load(cls, root: Path, request: object) -> Handoff:
        if not isinstance(request, dict):
            reject("invalid_request")
        op = request.get("op_id")
        if (
            not isinstance(op, str)
            or len(op) != 35
            or not op.startswith("op-")
            or any(c not in "0123456789abcdef" for c in op[3:])
        ):
            reject("invalid_request")
        run = cls(root, op)
        try:
            run.data = json.loads(read_bounded_regular_bytes(run.path, 65536))
        except FileNotFoundError:
            reject("unknown_run")
        approved = validate_request(run.data["request"])
        for field in ("project_id", "target_id"):
            if request.get(field) != approved[field]:
                reject(field.removesuffix("_id") + "_mismatch")
        if validate_request(request) != approved:
            reject("request_mismatch")
        return run

    def check_seed(self) -> None:
        encoded = self.data.get("seed")
        if not isinstance(encoded, str) or len(encoded) > 22000:
            reject("unavailable_seed")
        try:
            seed = base64.b64decode(encoded, validate=True)
        except ValueError:
            reject("unavailable_seed")
        if digest(seed) != self.data["request"]["artifact_id"]:
            reject("unavailable_seed")

    def authorize(self, role: str, credential: object) -> None:
        if (
            not isinstance(credential, str)
            or len(credential) != 64
            or not credential.isascii()
            or not secrets.compare_digest(self.data["keys"][role], digest(credential.encode()))
        ):
            reject("permission_denied")

    def transition(self, phase: str, state: str) -> None:
        d = self.data
        d["state" if phase == "fork" else "cleanup"] = state
        if phase == "fork" and state in TERMINAL:
            d["seed"] = ""
        d["cursor"] += 1
        d["events"] = (d["events"] + [dict(cursor=d["cursor"], phase=phase, state=state)])[
            -EVENT_WINDOW:
        ]
        self.save()

    def fence(self, active: bool) -> None:
        d = self.data
        if d["revoked"]:
            return
        if not active or time.time() >= d["request"]["expires_at"]:
            d["revoked"] = True
            for phase, field in (("fork", "state"), ("cleanup", "cleanup")):
                if d[field] in ("approved", "queued", "dispatched"):
                    self.transition(phase, "uncertain" if d[field] == "dispatched" else "cancelled")
            self.save()

    def snapshot(self, after: int) -> dict[str, Any]:
        d = self.data
        if type(after) is not int or not 0 <= after <= d["cursor"]:
            reject("invalid_cursor")
        gap = after < d["cursor"] - len(d["events"])
        snapshot = {k: d[k] for k in ("request", "state", "cleanup", "cursor", "revoked")}
        return dict(
            snapshot,
            gap=gap,
            events=[]
            if gap
            else [dict(e, request=d["request"]) for e in d["events"] if e["cursor"] > after],
        )

    def exchange(self, payload: dict[str, Any]) -> dict[str, Any]:
        d = self.data
        fields = {
            "protocol_version",
            "action",
            "session_id",
            "lease_generation",
            "request",
            "credential",
        }
        reply = dict(ok=True, request=d["request"])
        if payload.keys() == fields | {"phase", "result"}:
            phase, result = payload["phase"], payload["result"]
            if phase not in ("fork", "cleanup") or result not in (
                "completed",
                "failed",
                "uncertain",
            ):
                reject("invalid_result")
            state = d["state" if phase == "fork" else "cleanup"]
            if state == "dispatched":
                self.transition(phase, result)
            elif state != result:
                reject("stale_result")
            else:
                # A prior save may have replaced the file but failed its directory sync.
                fsync_dir_strict(self.path.parent)
            return dict(reply, phase=phase, result=result)
        preflight = payload.keys() == fields | {"preflight"} and payload["preflight"] is True
        if not preflight and payload.keys() != fields:
            reject("invalid_poll")
        for phase, field in (("fork", "state"), ("cleanup", "cleanup")):
            if d[field] in ("queued", "dispatched"):
                if phase == "fork":
                    self.check_seed()
                if preflight:
                    return dict(reply, ready=True)
                retry = d[field] == "dispatched"
                if not retry:
                    self.transition(phase, "dispatched")
                return dict(reply, phase=phase, seed=d["seed"], retry=retry)
        # A visible terminal state is not proof that the rename was durable.
        for phase, field in (("cleanup", "cleanup"), ("fork", "state")):
            if d[field] in ("completed", "failed", "uncertain"):
                fsync_dir_strict(self.path.parent)
                return dict(reply, phase=None, receipt={"phase": phase, "result": d[field]})
        return dict(reply, phase=None)
