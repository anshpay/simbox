"""Thread-safe outbound multi-node mesh broker with durable delivery and lease fencing."""

from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import heapq
import json
import math
import os
import re
import secrets
import stat
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from simbox.core.fs import atomic_write_bytes, atomic_write_json, read_bounded_regular_bytes
from simbox.core.handoff import HANDOFF_ROLES
from simbox.core.validate import has_control_chars, has_surrogates, strict_json_loads
from simbox.deploy.handoff import TERMINAL, Handoff
from simbox.errors import FabricError
from simbox.fabric.cas_transfer import validate_cas_artifact_id
from simbox.fabric.handoff import HandoffGrant, reject
from simbox.fabric.mesh_protocol import (
    DEFAULT_JOIN_CODE_TTL_SECONDS,
    MAX_BROKER_OPS,
    MAX_CONCURRENT_MESH_WAITERS,
    MAX_MESH_FRAME_BYTES,
    MAX_MESH_NODES,
    MAX_MESH_TIMEOUT_SECONDS,
    MAX_OP_TOMBSTONES,
    MAX_OPS_JOURNAL_BYTES,
    MAX_PENDING_JOBS_PER_NODE,
    MAX_RETAINED_FRAMES,
    MAX_TIMING_MS,
    MESH_OFFLINE_SECONDS,
    MESH_POLL_SECONDS,
    VALID_MESH_OPS,
    VALID_MESH_POLL_ACTIONS,
    MeshJobResult,
    MeshNodeRecord,
    MeshOperationError,
    check_mandatory_step_provenance,
    decode_and_validate_mesh_png,
    generate_op_id,
    normalize_remote_manifest,
    validate_enrollment_id,
    validate_job_id,
    validate_join_code,
    validate_join_ttl,
    validate_lease_generation,
    validate_mesh_features,
    validate_mesh_job_request,
    validate_mesh_labels,
    validate_mesh_outcome,
    validate_mesh_protocol_version,
    validate_mesh_timings,
    validate_op_id,
    validate_request_digest,
    validate_session_id,
    validate_source_rev,
    validate_worker_completion_payload,
    validate_worker_token,
)
from simbox.fabric.models import (
    VALID_ARTIFACT_KINDS,
    BackendKind,
    HardwareProvenance,
    NodeCapabilityManifest,
    StepKind,
    validate_fabric_slug,
)
from simbox.fabric.protocol import merge_labels, sanitize_detail, sanitize_json_data, utc_now_iso

MESH_REGISTRY_SCHEMA_VERSION = 2
MESH_OPS_SCHEMA_VERSION = 1
MAX_REGISTRY_BYTES = 256 * 1024
MAX_ACTIVE_JOIN_CODES = 32
MAX_RETIRED_SESSIONS_PER_NODE = 32
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_PAIR_ATTEMPT_ID_RE = re.compile(r"^[0-9a-f]{32}\Z", re.ASCII)
_TERMINAL_OP_STATES: frozenset[str] = frozenset({"completed", "failed", "uncertain"})
_ALL_OP_STATES: frozenset[str] = frozenset({"queued", "dispatched", *_TERMINAL_OP_STATES})


@dataclass(frozen=True)
class _JoinCodeEntry:
    code: str
    node_id: str | None
    labels: tuple[str, ...]
    expires_at: float


@dataclass
class _PendingPairRecovery:
    """In-memory-only recovery entry for a pairing reply lost in transit or after dir fsync.

    Cleared immediately once the worker establishes a session, is revoked, expires, or the
    broker closes. Raw worker keys are never persisted to disk.
    """

    code: str
    pair_attempt_id: str | None
    node_id: str
    enrollment_id: str
    initial_session: str | None
    response: dict[str, Any]
    needs_dir_fsync: bool
    expires_at: float


@dataclass
class _EnrolledNode:
    node_id: str
    digest: str
    enrollment_id: str
    lease_generation: int
    session_id: str | None
    backend: BackendKind
    provenance: HardwareProvenance
    forced_labels: tuple[str, ...]
    labels: tuple[str, ...]
    enrolled_at: str
    mesh_features: tuple[str, ...] = ()
    prev_lease_generation: int | None = None
    retired_sessions: list[str] = field(default_factory=list)
    last_seen: float = float("-inf")
    manifest: NodeCapabilityManifest | None = None
    active_poll: object | None = None


@dataclass
class _OpRecord:
    op_id: str
    node_id: str
    enrollment_id: str
    op: str
    request_digest: str
    request_dict: dict[str, Any]
    state: str
    created_seq: int
    job_id: str | None = None
    session_id: str | None = None
    lease_generation: int | None = None
    result_ok: bool | None = None
    outcome: str | None = None
    detail: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    error_type: str | None = None
    frame_stored: bool = False
    frame_seq: int = 0
    uploaded_artifact_id: str | None = None
    timings_ms: dict[str, float | None] = field(default_factory=dict)
    # Process-local monotonic timestamps (never serialized across broker restarts).
    accepted_mono: float | None = None
    queue_deadline_mono: float | None = None
    dispatched_mono: float | None = None

    @property
    def is_terminal(self) -> bool:
        return self.state in _TERMINAL_OP_STATES

    def to_persisted_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "op_id": self.op_id,
            "node_id": self.node_id,
            "enrollment_id": self.enrollment_id,
            "op": self.op,
            "request_digest": self.request_digest,
            "request": self.request_dict,
            "state": self.state,
            "created_seq": self.created_seq,
            "job_id": self.job_id,
            "session_id": self.session_id,
            "lease_generation": self.lease_generation,
            "result_ok": self.result_ok,
            "outcome": self.outcome,
            "detail": self.detail,
            "data": sanitize_json_data(self.data),
            "error": self.error,
            "error_type": self.error_type,
            "frame_stored": self.frame_stored,
            "frame_seq": self.frame_seq,
            "timings_ms": dict(self.timings_ms),
        }
        if self.uploaded_artifact_id is not None:
            payload["uploaded_artifact_id"] = self.uploaded_artifact_id
        return payload


@dataclass(frozen=True)
class _OpTombstone:
    op_id: str
    node_id: str
    enrollment_id: str
    op: str
    request_digest: str
    outcome: str
    result_ok: bool
    detail: str
    error: str | None
    error_type: str | None
    lease_generation: int | None
    job_id: str | None
    timings_ms: dict[str, float | None]
    created_seq: int
    artifact_id: str | None = None
    artifact_kind: str | None = None
    exit_code: int | None = None
    source_rev: str | None = None
    step_kind: str | None = None

    def to_persisted_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "op_id": self.op_id,
            "node_id": self.node_id,
            "enrollment_id": self.enrollment_id,
            "op": self.op,
            "request_digest": self.request_digest,
            "outcome": self.outcome,
            "result_ok": self.result_ok,
            "detail": self.detail,
            "error": self.error,
            "error_type": self.error_type,
            "lease_generation": self.lease_generation,
            "job_id": self.job_id,
            "timings_ms": dict(self.timings_ms),
            "created_seq": self.created_seq,
        }
        if self.artifact_id is not None:
            payload["artifact_id"] = self.artifact_id
        if self.artifact_kind is not None:
            payload["artifact_kind"] = self.artifact_kind
        if self.exit_code is not None:
            payload["exit_code"] = self.exit_code
        if self.source_rev is not None:
            payload["source_rev"] = self.source_rev
        if self.step_kind is not None:
            payload["step_kind"] = self.step_kind
        return payload


@dataclass(frozen=True)
class _SessionReceipt:
    """Durable per-node completion receipt retained outside op/tombstone eviction."""

    node_id: str
    op_id: str
    job_id: str
    op: str
    request_digest: str
    enrollment_id: str
    session_id: str
    lease_generation: int
    outcome: str
    artifact_id: str | None = None
    artifact_kind: str | None = None
    exit_code: int | None = None
    source_rev: str | None = None
    step_kind: str | None = None

    def to_persisted_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "node_id": self.node_id,
            "op_id": self.op_id,
            "job_id": self.job_id,
            "op": self.op,
            "request_digest": self.request_digest,
            "enrollment_id": self.enrollment_id,
            "session_id": self.session_id,
            "lease_generation": self.lease_generation,
            "outcome": self.outcome,
        }
        if self.artifact_id is not None:
            payload["artifact_id"] = self.artifact_id
        if self.artifact_kind is not None:
            payload["artifact_kind"] = self.artifact_kind
        if self.exit_code is not None:
            payload["exit_code"] = self.exit_code
        if self.source_rev is not None:
            payload["source_rev"] = self.source_rev
        if self.step_kind is not None:
            payload["step_kind"] = self.step_kind
        return payload


def _strip_local_labels(labels: Sequence[object]) -> tuple[str, ...]:
    return tuple(lbl for lbl in validate_mesh_labels(labels) if lbl.strip().lower() != "local")


def _fsync_dir_strict(directory: Path) -> None:
    """Strictly fsync a directory, surfacing OS errors instead of suppressing them."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    fd = os.open(directory, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class _PostReplaceFsyncError(MeshOperationError):
    """Raised when ``os.replace`` succeeded on disk but directory fsync failed afterwards."""


def _persist_json_strict(
    path: Path, payload: Mapping[str, Any], *, max_bytes: int, label: str
) -> None:
    """Atomically write and fsync a bounded ``0o600`` JSON state file."""
    try:
        encoded = json.dumps(dict(payload), indent=None, sort_keys=True, allow_nan=False).encode(
            "utf-8"
        )
    except (TypeError, ValueError) as exc:
        raise MeshOperationError(
            f"Failed to serialize {label}: {exc}",
            code="journal_unavailable",
            http_status=507,
        ) from exc
    if len(encoded) + 1 > max_bytes:
        raise MeshOperationError(
            f"{label} size ({len(encoded)} bytes) exceeds {max_bytes} byte journal cap",
            code="journal_unavailable",
            http_status=507,
            hint="Wait for active mesh operations to complete before submitting more work.",
        )
    try:
        if os.path.lexists(path) and not stat.S_ISREG(os.lstat(path).st_mode):
            raise MeshOperationError(
                f"Refusing non-regular mesh state path {path}",
                code="journal_unavailable",
                http_status=507,
            )
        atomic_write_json(path, dict(payload), indent=None, mode=0o600)
    except MeshOperationError:
        raise
    except OSError as exc:
        raise MeshOperationError(
            f"Failed to persist {label} at {path}: {exc}",
            code="journal_unavailable",
            http_status=507,
            hint="Check disk space and permissions for SIMBOX_HOME/mesh.",
        ) from exc
    try:
        _fsync_dir_strict(path.parent)
    except OSError as exc:
        raise _PostReplaceFsyncError(
            f"Failed to fsync parent directory for {label} at {path}: {exc}",
            code="journal_unavailable",
            http_status=507,
            hint="Check disk space and filesystem health for SIMBOX_HOME/mesh.",
        ) from exc


def _parse_persisted_node(
    raw_node_id: object, raw_entry: object, seen_digests: set[str], seen_enrollments: set[str]
) -> _EnrolledNode:
    clean_id = validate_fabric_slug(raw_node_id, "node_id")
    if not isinstance(raw_entry, Mapping):
        raise FabricError(f"Corrupt mesh registry entry for node {clean_id!r}")
    digest = raw_entry.get("digest")
    if not isinstance(digest, str) or not _SHA256_HEX_RE.match(digest):
        raise FabricError(f"Invalid credential digest for mesh node {clean_id!r}")
    if digest in seen_digests:
        raise FabricError(f"Duplicate credential digest for mesh node {clean_id!r}")
    seen_digests.add(digest)

    enrollment_id = validate_enrollment_id(raw_entry.get("enrollment_id"))
    if enrollment_id in seen_enrollments:
        raise FabricError(f"Duplicate enrollment_id for mesh node {clean_id!r}")
    seen_enrollments.add(enrollment_id)

    lease_gen = validate_lease_generation(raw_entry.get("lease_generation"))
    raw_session = raw_entry.get("session_id")
    session_id = validate_session_id(raw_session) if raw_session is not None else None

    raw_backend, raw_prov = raw_entry.get("backend"), raw_entry.get("provenance")
    if not isinstance(raw_backend, str) or not isinstance(raw_prov, str):
        raise FabricError(f"Invalid backend/provenance for mesh node {clean_id!r}")
    try:
        backend, provenance = BackendKind(raw_backend), HardwareProvenance(raw_prov)
    except ValueError as exc:
        raise FabricError(f"Invalid backend/provenance for mesh node {clean_id!r}: {exc}") from exc

    non_local = _strip_local_labels(raw_entry.get("labels", ()))
    merged = validate_mesh_labels(merge_labels(("remote",), non_local))
    enrolled_at = raw_entry.get("enrolled_at", "")
    if (
        not isinstance(enrolled_at, str)
        or len(enrolled_at) > 64
        or has_control_chars(enrolled_at)
        or has_surrogates(enrolled_at)
    ):
        raise FabricError(f"Invalid enrolled_at timestamp for mesh node {clean_id!r}")
    raw_prev_gen = raw_entry.get("prev_lease_generation")
    prev_lease_gen = (
        validate_lease_generation(raw_prev_gen, field_name="prev_lease_generation")
        if raw_prev_gen is not None
        else None
    )
    raw_retired = raw_entry.get("retired_sessions", ())
    if not isinstance(raw_retired, list) or len(raw_retired) > MAX_RETIRED_SESSIONS_PER_NODE:
        raise FabricError(f"Invalid retired_sessions for mesh node {clean_id!r}")
    retired_sessions = [validate_session_id(s) for s in raw_retired]
    mesh_features = validate_mesh_features(raw_entry.get("mesh_features", ()))
    return _EnrolledNode(
        node_id=clean_id,
        digest=digest,
        enrollment_id=enrollment_id,
        lease_generation=lease_gen,
        session_id=session_id,
        backend=backend,
        provenance=provenance,
        # Legacy registries persisted the merged manifest as the only label list.
        forced_labels=_strip_local_labels(
            raw_entry.get(
                "forced_labels",
                [label for label in non_local if label.lower() not in {"gpu", "cpu-only"}],
            )
        ),
        labels=merged,
        enrolled_at=enrolled_at,
        mesh_features=mesh_features,
        prev_lease_generation=prev_lease_gen,
        retired_sessions=retired_sessions,
    )


def _parse_persisted_op(raw_op_id: object, raw_entry: object) -> _OpRecord:
    op_id = validate_op_id(raw_op_id)
    if not isinstance(raw_entry, Mapping):
        raise FabricError(f"Corrupt mesh op journal entry for {op_id!r}")
    if raw_entry.get("op_id") != op_id:
        raise FabricError(f"Mismatched op_id in mesh op journal entry {op_id!r}")
    node_id = validate_fabric_slug(raw_entry.get("node_id"), "node_id")
    enrollment_id = validate_enrollment_id(raw_entry.get("enrollment_id"))
    op = raw_entry.get("op")
    if not isinstance(op, str) or op not in VALID_MESH_OPS:
        raise FabricError(f"Invalid op {op!r} in mesh op journal entry {op_id!r}")
    request_digest = validate_request_digest(raw_entry.get("request_digest"))
    raw_req = raw_entry.get("request")
    if not isinstance(raw_req, Mapping):
        raise FabricError(f"Missing request snapshot in mesh op journal entry {op_id!r}")
    validated_req = validate_mesh_job_request(raw_req)
    if validated_req.request_digest != request_digest:
        raise FabricError(f"Digest mismatch in mesh op journal entry {op_id!r}")
    state = raw_entry.get("state")
    if not isinstance(state, str) or state not in _ALL_OP_STATES:
        raise FabricError(f"Invalid state {state!r} in mesh op journal entry {op_id!r}")
    created_seq = raw_entry.get("created_seq")
    if isinstance(created_seq, bool) or not isinstance(created_seq, int) or created_seq < 0:
        raise FabricError(f"Invalid created_seq in mesh op journal entry {op_id!r}")
    raw_job = raw_entry.get("job_id")
    job_id = validate_job_id(raw_job) if raw_job is not None else None
    raw_sess = raw_entry.get("session_id")
    session_id = validate_session_id(raw_sess) if raw_sess is not None else None
    raw_gen = raw_entry.get("lease_generation")
    lease_gen = validate_lease_generation(raw_gen) if raw_gen is not None else None
    raw_ok = raw_entry.get("result_ok")
    if raw_ok is not None and not isinstance(raw_ok, bool):
        raise FabricError(f"Invalid result_ok in mesh op journal entry {op_id!r}")
    raw_outcome = raw_entry.get("outcome")
    outcome = validate_mesh_outcome(raw_outcome) if raw_outcome is not None else None
    if state in _TERMINAL_OP_STATES:
        if outcome != state:
            raise FabricError(f"Inconsistent terminal state/outcome in op {op_id!r}")
        if raw_ok is None or (raw_ok is True and outcome != "completed"):
            raise FabricError(f"Inconsistent result_ok/outcome in op {op_id!r}")
        if raw_ok is False and outcome == "completed":
            raise FabricError(f"Inconsistent result_ok/outcome in op {op_id!r}")
    elif state == "dispatched" and (job_id is None or lease_gen is None or session_id is None):
        raise FabricError(f"Dispatched op {op_id!r} missing job_id/session_id/lease_generation")

    detail = raw_entry.get("detail", "")
    if not isinstance(detail, str):
        raise FabricError(f"Invalid detail in op {op_id!r}")
    raw_data = raw_entry.get("data", {})
    if not isinstance(raw_data, Mapping):
        raise FabricError(f"Invalid data in op {op_id!r}")
    raw_err = raw_entry.get("error")
    if raw_err is not None and not isinstance(raw_err, str):
        raise FabricError(f"Invalid error in op {op_id!r}")
    raw_err_type = raw_entry.get("error_type")
    if raw_err_type is not None and not isinstance(raw_err_type, str):
        raise FabricError(f"Invalid error_type in op {op_id!r}")
    frame_stored = raw_entry.get("frame_stored", False)
    if not isinstance(frame_stored, bool):
        raise FabricError(f"Invalid frame_stored in op {op_id!r}")
    frame_seq = raw_entry.get("frame_seq", 0)
    if isinstance(frame_seq, bool) or not isinstance(frame_seq, int) or frame_seq < 0:
        raise FabricError(f"Invalid frame_seq in op {op_id!r}")
    raw_uploaded = raw_entry.get("uploaded_artifact_id")
    uploaded_artifact_id = (
        validate_cas_artifact_id(raw_uploaded) if raw_uploaded is not None else None
    )
    timings = validate_mesh_timings(raw_entry.get("timings_ms", {}))
    return _OpRecord(
        op_id=op_id,
        node_id=node_id,
        enrollment_id=enrollment_id,
        op=op,
        request_digest=request_digest,
        request_dict=validated_req.to_dict(),
        state=state,
        created_seq=created_seq,
        job_id=job_id,
        session_id=session_id,
        lease_generation=lease_gen,
        result_ok=raw_ok,
        outcome=outcome,
        detail=detail,
        data=sanitize_json_data(dict(raw_data)),
        error=raw_err,
        error_type=raw_err_type,
        frame_stored=frame_stored,
        frame_seq=frame_seq,
        uploaded_artifact_id=uploaded_artifact_id,
        timings_ms=timings,
    )


def _parse_persisted_tombstone(raw_op_id: object, raw_entry: object) -> _OpTombstone:
    op_id = validate_op_id(raw_op_id)
    if not isinstance(raw_entry, Mapping):
        raise FabricError(f"Corrupt mesh op tombstone {op_id!r}")
    if raw_entry.get("op_id") != op_id:
        raise FabricError(f"Mismatched op_id in tombstone {op_id!r}")
    node_id = validate_fabric_slug(raw_entry.get("node_id"), "node_id")
    enrollment_id = validate_enrollment_id(raw_entry.get("enrollment_id"))
    op = raw_entry.get("op")
    if not isinstance(op, str) or op not in VALID_MESH_OPS:
        raise FabricError(f"Invalid op {op!r} in tombstone {op_id!r}")
    digest = validate_request_digest(raw_entry.get("request_digest"))
    outcome = validate_mesh_outcome(raw_entry.get("outcome"))
    result_ok = raw_entry.get("result_ok")
    if not isinstance(result_ok, bool):
        raise FabricError(f"Invalid result_ok in tombstone {op_id!r}")
    if (result_ok and outcome != "completed") or (not result_ok and outcome == "completed"):
        raise FabricError(f"Inconsistent result_ok/outcome in tombstone {op_id!r}")
    detail = raw_entry.get("detail", "")
    if not isinstance(detail, str):
        raise FabricError(f"Invalid detail in tombstone {op_id!r}")
    raw_err = raw_entry.get("error")
    raw_err_type = raw_entry.get("error_type")
    if raw_err is not None and not isinstance(raw_err, str):
        raise FabricError(f"Invalid error in tombstone {op_id!r}")
    if raw_err_type is not None and not isinstance(raw_err_type, str):
        raise FabricError(f"Invalid error_type in tombstone {op_id!r}")
    raw_gen = raw_entry.get("lease_generation")
    lease_gen = validate_lease_generation(raw_gen) if raw_gen is not None else None
    raw_job = raw_entry.get("job_id")
    job_id = validate_job_id(raw_job) if raw_job is not None else None
    timings = validate_mesh_timings(raw_entry.get("timings_ms", {}))
    created_seq = raw_entry.get("created_seq")
    if isinstance(created_seq, bool) or not isinstance(created_seq, int) or created_seq < 0:
        raise FabricError(f"Invalid created_seq in tombstone {op_id!r}")
    raw_aid = raw_entry.get("artifact_id")
    artifact_id = validate_cas_artifact_id(raw_aid) if raw_aid is not None else None
    raw_kind = raw_entry.get("artifact_kind")
    if raw_kind is not None and (
        not isinstance(raw_kind, str) or raw_kind not in VALID_ARTIFACT_KINDS
    ):
        raise FabricError(f"Invalid artifact_kind in tombstone {op_id!r}")
    raw_exit = raw_entry.get("exit_code")
    if raw_exit is not None and (isinstance(raw_exit, bool) or not isinstance(raw_exit, int)):
        raise FabricError(f"Invalid exit_code in tombstone {op_id!r}")
    raw_rev = raw_entry.get("source_rev")
    source_rev = validate_source_rev(raw_rev) if raw_rev is not None else None
    raw_step = raw_entry.get("step_kind")
    step_kind: str | None = None
    if raw_step is not None:
        if not isinstance(raw_step, str):
            raise FabricError(f"Invalid step_kind in tombstone {op_id!r}")
        try:
            step_kind = StepKind(raw_step).value
        except ValueError as exc:
            raise FabricError(f"Invalid step_kind in tombstone {op_id!r}") from exc
    return _OpTombstone(
        op_id=op_id,
        node_id=node_id,
        enrollment_id=enrollment_id,
        op=op,
        request_digest=digest,
        outcome=outcome,
        result_ok=result_ok,
        detail=detail,
        error=raw_err,
        error_type=raw_err_type,
        lease_generation=lease_gen,
        job_id=job_id,
        timings_ms=timings,
        created_seq=created_seq,
        artifact_id=artifact_id,
        artifact_kind=raw_kind,
        exit_code=raw_exit,
        source_rev=source_rev,
        step_kind=step_kind,
    )


def _parse_persisted_receipt(raw_node_id: object, raw_entry: object) -> _SessionReceipt:
    node_id = validate_fabric_slug(raw_node_id, "node_id")
    if not isinstance(raw_entry, Mapping):
        raise FabricError(f"Corrupt mesh session receipt for node {node_id!r}")
    if raw_entry.get("node_id") != node_id:
        raise FabricError(f"Mismatched node_id in mesh session receipt {node_id!r}")
    op = raw_entry.get("op")
    if not isinstance(op, str) or op not in VALID_MESH_OPS:
        raise FabricError(f"Invalid op {op!r} in mesh session receipt {node_id!r}")
    raw_aid = raw_entry.get("artifact_id")
    artifact_id = validate_cas_artifact_id(raw_aid) if raw_aid is not None else None
    raw_kind = raw_entry.get("artifact_kind")
    if raw_kind is not None and (
        not isinstance(raw_kind, str) or raw_kind not in VALID_ARTIFACT_KINDS
    ):
        raise FabricError(f"Invalid artifact_kind in mesh session receipt {node_id!r}")
    raw_exit = raw_entry.get("exit_code")
    if raw_exit is not None and (isinstance(raw_exit, bool) or not isinstance(raw_exit, int)):
        raise FabricError(f"Invalid exit_code in mesh session receipt {node_id!r}")
    raw_rev = raw_entry.get("source_rev")
    source_rev = validate_source_rev(raw_rev) if raw_rev is not None else None
    raw_step = raw_entry.get("step_kind")
    step_kind: str | None = None
    if raw_step is not None:
        if not isinstance(raw_step, str):
            raise FabricError(f"Invalid step_kind in mesh session receipt {node_id!r}")
        try:
            step_kind = StepKind(raw_step).value
        except ValueError as exc:
            raise FabricError(f"Invalid step_kind in mesh session receipt {node_id!r}") from exc
    return _SessionReceipt(
        node_id=node_id,
        op_id=validate_op_id(raw_entry.get("op_id")),
        job_id=validate_job_id(raw_entry.get("job_id")),
        op=op,
        request_digest=validate_request_digest(raw_entry.get("request_digest")),
        enrollment_id=validate_enrollment_id(raw_entry.get("enrollment_id")),
        session_id=validate_session_id(raw_entry.get("session_id")),
        lease_generation=validate_lease_generation(raw_entry.get("lease_generation")),
        outcome=validate_mesh_outcome(raw_entry.get("outcome")),
        artifact_id=artifact_id,
        artifact_kind=raw_kind,
        exit_code=raw_exit,
        source_rev=source_rev,
        step_kind=step_kind,
    )


class MeshBroker:
    """Thread-safe multi-node outbound worker broker with durable op/lease state."""

    def __init__(self, home: Path) -> None:
        self.home = Path(home)
        self.mesh_dir = self.home / "mesh"
        self.registry_path = self.mesh_dir / "nodes.json"
        self.ops_path = self.mesh_dir / "ops.json"
        self.frames_dir = self.mesh_dir / "op-frames"
        self.lock_path = self.mesh_dir / ".broker.lock"
        self._lock_fd: int | None = None
        self._cond = threading.Condition()
        self._codes: dict[str, _JoinCodeEntry] = {}
        self._pending_pair_recoveries: dict[str, _PendingPairRecovery] = {}
        self._pending_revocations: set[str] = set()
        self._in_flight_artifact_uploads: set[str] = set()
        self._nodes_dir_fsync_needed = False
        self._ops_dir_fsync_needed = False
        self._pending_frame_cleanup: set[str] = set()
        self._reconcile_needed = False
        self._ops: dict[str, _OpRecord] = {}
        self._tombstones: dict[str, _OpTombstone] = {}
        self._session_receipts: dict[str, _SessionReceipt] = {}
        self._op_seq = 0
        self._frame_seq = 0
        self._next_lease_generation = 1
        self._active_waiters = 0
        self._closed = False
        self._nodes: dict[str, _EnrolledNode] = {}

        try:
            self._acquire_broker_lock()
            self._nodes, self._next_lease_generation = self._load_nodes()
            (
                self._ops,
                self._tombstones,
                self._session_receipts,
                self._op_seq,
                self._frame_seq,
            ) = self._load_ops()
            # A previous process may have exited after rename but before the
            # directory sync. Re-establish durability before replaying receipts.
            if os.path.lexists(self.ops_path):
                self._sync_ops_dir_unlocked()
            self._reconcile_ops_against_nodes_unlocked(startup=True)
            self._reclaim_orphan_frames_unlocked()
        except BaseException:
            self._release_broker_lock()
            raise

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self._release_broker_lock()

    def _verify_mesh_dir(self, *, create: bool) -> None:
        if create:
            self.home.mkdir(parents=True, exist_ok=True)
        if self.mesh_dir.is_symlink():
            raise FabricError(f"Refusing symlinked mesh directory {self.mesh_dir}")
        if os.path.lexists(self.mesh_dir):
            if not self.mesh_dir.is_dir():
                raise FabricError(f"Mesh state path {self.mesh_dir} is not a directory")
        elif create:
            self.mesh_dir.mkdir(mode=0o700, exist_ok=True)
        else:
            return
        if create:
            os.chmod(self.mesh_dir, 0o700)
        resolved_home = self.home.resolve(strict=create)
        resolved_mesh = self.mesh_dir.resolve(strict=True)
        if not resolved_mesh.is_relative_to(resolved_home):
            raise FabricError(f"Mesh state directory {self.mesh_dir} escapes {self.home}")

    def _acquire_broker_lock(self) -> None:
        # Always create mesh_dir and lock on startup so two fresh-home brokers cannot race.
        self._verify_mesh_dir(create=True)
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = -1
        try:
            fd = os.open(self.lock_path, flags, 0o600)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise FabricError(f"Refusing non-regular mesh lock file {self.lock_path}")
            os.chmod(self.lock_path, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._lock_fd = fd
            fd = -1
        except BlockingIOError as exc:
            raise MeshOperationError(
                f"Another Simbox mesh broker already holds {self.lock_path}",
                code="broker_locked",
                http_status=503,
                hint="Stop the other console process or close the previous broker instance first.",
            ) from exc
        except OSError as exc:
            raise FabricError(
                f"Failed to acquire mesh broker lock {self.lock_path}: {exc}"
            ) from exc
        finally:
            if fd != -1:
                with contextlib.suppress(OSError):
                    os.close(fd)

    def _ensure_broker_lock_unlocked(self) -> None:
        if self._closed or self._lock_fd is None:
            raise MeshOperationError(
                "Mesh broker is closed and no longer holds its exclusive state lock",
                code="broker_restarting",
                http_status=503,
            )

    def _release_broker_lock(self) -> None:
        fd = self._lock_fd
        self._lock_fd = None
        if fd is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(fd)

    def _load_nodes(self) -> tuple[dict[str, _EnrolledNode], int]:
        self._verify_mesh_dir(create=False)
        try:
            raw_bytes = read_bounded_regular_bytes(self.registry_path, MAX_REGISTRY_BYTES)
        except FileNotFoundError:
            return {}, 1
        except OSError as exc:
            raise FabricError(
                f"Failed to read mesh node registry {self.registry_path}: {exc}",
                hint="Ensure nodes.json is a readable regular file (not a symlink or directory).",
            ) from exc

        try:
            parsed = strict_json_loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise FabricError(
                f"Corrupt mesh node registry {self.registry_path}: {exc}",
                hint="Repair or remove the corrupted nodes.json file before restarting.",
            ) from exc

        if not isinstance(parsed, Mapping):
            raise FabricError(f"Corrupt mesh node registry {self.registry_path}: expected object")
        version = parsed.get("schema_version")
        if isinstance(version, bool) or version != MESH_REGISTRY_SCHEMA_VERSION:
            raise FabricError(
                f"Unsupported mesh registry schema_version {version!r} "
                f"(expected {MESH_REGISTRY_SCHEMA_VERSION})"
            )
        next_gen = validate_lease_generation(
            parsed.get("next_lease_generation"), field_name="next_lease_generation"
        )
        raw_nodes = parsed.get("nodes")
        if not isinstance(raw_nodes, Mapping):
            raise FabricError(f"Corrupt mesh node registry {self.registry_path}: invalid 'nodes'")
        if len(raw_nodes) > MAX_MESH_NODES:
            raise FabricError(
                f"Mesh node registry exceeds maximum node count ({len(raw_nodes)} > "
                f"{MAX_MESH_NODES})"
            )

        seen_digests: set[str] = set()
        seen_enrollments: set[str] = set()
        loaded: dict[str, _EnrolledNode] = {}
        max_seen_gen = 0
        for raw_node_id, raw_entry in raw_nodes.items():
            node = _parse_persisted_node(raw_node_id, raw_entry, seen_digests, seen_enrollments)
            loaded[node.node_id] = node
            max_seen_gen = max(max_seen_gen, node.lease_generation)
        if next_gen <= max_seen_gen:
            raise FabricError(
                f"Corrupt mesh node registry {self.registry_path}: "
                f"next_lease_generation ({next_gen}) <= max node lease_generation ({max_seen_gen})"
            )
        return loaded, next_gen

    def _load_ops(
        self,
    ) -> tuple[dict[str, _OpRecord], dict[str, _OpTombstone], dict[str, _SessionReceipt], int, int]:
        self._verify_mesh_dir(create=False)
        try:
            raw_bytes = read_bounded_regular_bytes(self.ops_path, MAX_OPS_JOURNAL_BYTES)
        except FileNotFoundError:
            return {}, {}, {}, 0, 0
        except OSError as exc:
            raise FabricError(
                f"Failed to read mesh op journal {self.ops_path}: {exc}",
                hint="Ensure ops.json is a readable regular file (not a symlink or directory).",
            ) from exc

        try:
            parsed = strict_json_loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise FabricError(
                f"Corrupt mesh op journal {self.ops_path}: {exc}",
                hint="Repair or remove the corrupted ops.json file before restarting.",
            ) from exc

        if not isinstance(parsed, Mapping):
            raise FabricError(f"Corrupt mesh op journal {self.ops_path}: expected object")
        version = parsed.get("schema_version")
        if isinstance(version, bool) or version != MESH_OPS_SCHEMA_VERSION:
            raise FabricError(
                f"Unsupported mesh op journal schema_version {version!r} "
                f"(expected {MESH_OPS_SCHEMA_VERSION})"
            )
        raw_ops = parsed.get("ops")
        raw_tombs = parsed.get("tombstones", {})
        raw_receipts = parsed.get("session_receipts", {})
        if (
            not isinstance(raw_ops, Mapping)
            or not isinstance(raw_tombs, Mapping)
            or not isinstance(raw_receipts, Mapping)
        ):
            raise FabricError(
                f"Corrupt mesh op journal {self.ops_path}: invalid ops/tombstones/session_receipts"
            )
        if len(raw_ops) > MAX_BROKER_OPS:
            raise FabricError(f"Mesh op journal exceeds cap ({len(raw_ops)} > {MAX_BROKER_OPS})")
        if len(raw_tombs) > MAX_OP_TOMBSTONES:
            raise FabricError(
                f"Mesh op tombstones exceed cap ({len(raw_tombs)} > {MAX_OP_TOMBSTONES})"
            )
        if len(raw_receipts) > MAX_MESH_NODES:
            raise FabricError(
                f"Mesh session receipts exceed cap ({len(raw_receipts)} > {MAX_MESH_NODES})"
            )

        ops: dict[str, _OpRecord] = {}
        tombstones: dict[str, _OpTombstone] = {}
        receipts: dict[str, _SessionReceipt] = {}
        max_seq = 0
        max_frame_seq = 0
        for raw_id, entry in raw_ops.items():
            rec = _parse_persisted_op(raw_id, entry)
            ops[rec.op_id] = rec
            max_seq = max(max_seq, rec.created_seq)
            max_frame_seq = max(max_frame_seq, rec.frame_seq)
        for raw_id, entry in raw_tombs.items():
            tomb = _parse_persisted_tombstone(raw_id, entry)
            if tomb.op_id in ops:
                raise FabricError(f"Duplicate op_id {tomb.op_id!r} in ops and tombstones")
            tombstones[tomb.op_id] = tomb
            max_seq = max(max_seq, tomb.created_seq)
        for raw_node_id, entry in raw_receipts.items():
            receipt = _parse_persisted_receipt(raw_node_id, entry)
            receipts[receipt.node_id] = receipt
        return ops, tombstones, receipts, max_seq, max_frame_seq

    def _save_nodes_unlocked(
        self, nodes: Mapping[str, _EnrolledNode], next_lease_generation: int
    ) -> None:
        self._verify_mesh_dir(create=True)
        self._ensure_broker_lock_unlocked()
        payload = {
            "schema_version": MESH_REGISTRY_SCHEMA_VERSION,
            "next_lease_generation": next_lease_generation,
            "nodes": {
                node_id: {
                    "digest": node.digest,
                    "enrollment_id": node.enrollment_id,
                    "lease_generation": node.lease_generation,
                    "prev_lease_generation": node.prev_lease_generation,
                    "session_id": node.session_id,
                    "backend": node.backend.value,
                    "provenance": node.provenance.value,
                    "labels": list(node.labels),
                    "forced_labels": list(node.forced_labels),
                    "mesh_features": list(node.mesh_features),
                    "enrolled_at": node.enrolled_at,
                    "retired_sessions": list(
                        node.retired_sessions[-MAX_RETIRED_SESSIONS_PER_NODE:]
                    ),
                }
                for node_id, node in sorted(nodes.items())
            },
        }
        try:
            _persist_json_strict(
                self.registry_path,
                payload,
                max_bytes=MAX_REGISTRY_BYTES,
                label="mesh node registry",
            )
        except _PostReplaceFsyncError:
            self._nodes_dir_fsync_needed = True
            raise
        self._nodes_dir_fsync_needed = False
        self._pending_revocations.clear()

    def _sync_nodes_dir_unlocked(self) -> None:
        """Retry directory fsync after an earlier post-replace nodes.json fsync failure."""
        self._ensure_broker_lock_unlocked()
        try:
            _fsync_dir_strict(self.mesh_dir)
        except OSError as exc:
            raise MeshOperationError(
                f"Failed to fsync mesh state directory {self.mesh_dir}: {exc}",
                code="journal_unavailable",
                http_status=507,
                hint="Check disk space and filesystem health for SIMBOX_HOME/mesh.",
            ) from exc
        self._nodes_dir_fsync_needed = False
        self._pending_revocations.clear()

    def _build_ops_payload(
        self,
        ops: Mapping[str, _OpRecord],
        tombstones: Mapping[str, _OpTombstone],
        session_receipts: Mapping[str, _SessionReceipt],
    ) -> dict[str, Any]:
        return {
            "schema_version": MESH_OPS_SCHEMA_VERSION,
            "ops": {op_id: rec.to_persisted_dict() for op_id, rec in sorted(ops.items())},
            "tombstones": {
                op_id: tomb.to_persisted_dict() for op_id, tomb in sorted(tombstones.items())
            },
            "session_receipts": {
                node_id: receipt.to_persisted_dict()
                for node_id, receipt in sorted(session_receipts.items())
            },
        }

    @staticmethod
    def _extract_receipt_fields(
        data: Mapping[str, Any],
    ) -> tuple[str | None, str | None, int | None, str | None, str | None]:
        aid: str | None = None
        raw_aid = data.get("artifact_id")
        if isinstance(raw_aid, str):
            with contextlib.suppress(FabricError):
                aid = validate_cas_artifact_id(raw_aid)
        raw_kind = data.get("artifact_kind")
        art_kind = (
            raw_kind if isinstance(raw_kind, str) and raw_kind in VALID_ARTIFACT_KINDS else None
        )
        raw_exit = data.get("exit_code")
        exit_code = (
            raw_exit if isinstance(raw_exit, int) and not isinstance(raw_exit, bool) else None
        )
        source_rev: str | None = None
        raw_rev = data.get("source_rev")
        if isinstance(raw_rev, str):
            with contextlib.suppress(FabricError):
                source_rev = validate_source_rev(raw_rev)
        step_kind: str | None = None
        raw_step = data.get("step_kind")
        if isinstance(raw_step, str):
            with contextlib.suppress(ValueError):
                step_kind = StepKind(raw_step).value
        return aid, art_kind, exit_code, source_rev, step_kind

    def _to_tombstone(self, rec: _OpRecord) -> _OpTombstone:
        outcome = rec.outcome or ("completed" if rec.result_ok else "failed")
        aid, art_kind, exit_code, source_rev, step_kind = self._extract_receipt_fields(rec.data)
        return _OpTombstone(
            op_id=rec.op_id,
            node_id=rec.node_id,
            enrollment_id=rec.enrollment_id,
            op=rec.op,
            request_digest=rec.request_digest,
            outcome=outcome,
            result_ok=bool(rec.result_ok),
            detail=sanitize_detail(rec.detail, max_len=160),
            error=sanitize_detail(rec.error, max_len=160) if rec.error else None,
            error_type=rec.error_type,
            lease_generation=rec.lease_generation,
            job_id=rec.job_id,
            timings_ms=dict(rec.timings_ms),
            created_seq=rec.created_seq,
            artifact_id=aid,
            artifact_kind=art_kind,
            exit_code=exit_code,
            source_rev=source_rev,
            step_kind=step_kind,
        )

    def _frame_path(self, op_id: str) -> Path:
        return self.frames_dir / f"{validate_op_id(op_id)}.png"

    def _reclaim_orphan_frames_unlocked(self) -> None:
        """Recover interrupted cleanup only after the journal directory is durable."""
        if self.frames_dir.is_symlink():
            return
        with contextlib.suppress(OSError):
            for path in self.frames_dir.glob("*.png"):
                with contextlib.suppress(FabricError):
                    self._pending_frame_cleanup.add(validate_op_id(path.stem))
        self._cleanup_frames_unlocked()

    def _cleanup_frames_unlocked(self) -> None:
        if not self._pending_frame_cleanup or self.frames_dir.is_symlink():
            return
        for op_id in tuple(self._pending_frame_cleanup):
            rec = self._ops.get(op_id)
            with contextlib.suppress(OSError):
                if rec is None or not rec.frame_stored:
                    self._frame_path(op_id).unlink(missing_ok=True)
                self._pending_frame_cleanup.discard(op_id)

    def _store_frame_unlocked(self, op_id: str, png_bytes: bytes) -> None:
        self._verify_mesh_dir(create=True)
        if self.frames_dir.is_symlink():
            raise MeshOperationError(
                f"Refusing symlinked mesh frames directory {self.frames_dir}",
                code="journal_unavailable",
                http_status=507,
            )
        self.frames_dir.mkdir(mode=0o700, exist_ok=True)
        os.chmod(self.frames_dir, 0o700)
        target = self._frame_path(op_id)
        try:
            atomic_write_bytes(target, png_bytes, mode=0o600)
            _fsync_dir_strict(self.frames_dir)
        except OSError as exc:
            raise MeshOperationError(
                f"Failed to persist screenshot frame for {op_id!r}: {exc}",
                code="journal_unavailable",
                http_status=507,
            ) from exc

    def _plan_frame_pruning_unlocked(self, *, protect_op_id: str | None = None) -> list[_OpRecord]:
        """Stage frame metadata pruning in completion order without unlinking until commit."""
        stored = sorted(
            (rec for rec in self._ops.values() if rec.frame_stored),
            key=lambda r: (r.frame_seq, r.created_seq),
        )
        excess = max(0, len(stored) - MAX_RETAINED_FRAMES)
        return [rec for rec in stored if rec.op_id != protect_op_id][:excess]

    def _save_ops_unlocked(self, *, protect_op_id: str | None = None) -> None:
        """Evict oldest terminal records/tombstones to stay within caps, then persist strictly."""
        self._verify_mesh_dir(create=True)
        self._ensure_broker_lock_unlocked()

        ops_copy = dict(self._ops)
        tombs_copy = dict(self._tombstones)
        receipts_copy = dict(self._session_receipts)
        evicted_frames: set[str] = set()
        payload = self._build_ops_payload(ops_copy, tombs_copy, receipts_copy)
        # JSON with indent=None uses ", " between entries. Count each changed
        # entry once instead of rebuilding the entire journal for every eviction.
        size = len(json.dumps(payload, allow_nan=False)) + 1
        terminal = iter(
            sorted(
                (r for r in ops_copy.values() if r.is_terminal and r.op_id != protect_op_id),
                key=lambda r: r.created_seq,
            )
        )
        tomb_order = [(t.created_seq, t.op_id) for t in tombs_copy.values()]
        heapq.heapify(tomb_order)

        def remove_entry(section: str, key: str) -> None:
            nonlocal size
            items = payload[section]
            size -= len(json.dumps({key: items.pop(key)}, allow_nan=False))
            if not items:
                size += 2  # Empty object still includes both braces.

        def evict_tombstone() -> None:
            _, op_id = heapq.heappop(tomb_order)
            del tombs_copy[op_id]
            remove_entry("tombstones", op_id)

        while len(ops_copy) > MAX_BROKER_OPS or size > MAX_OPS_JOURNAL_BYTES:
            victim = next(terminal, None)
            if victim is None:
                if tomb_order and len(ops_copy) <= MAX_BROKER_OPS:
                    evict_tombstone()
                    continue
                victim = ops_copy.get(protect_op_id) if protect_op_id else None
                if victim is None or not victim.is_terminal:
                    raise MeshOperationError(
                        "Mesh broker active operation journal is full",
                        code="journal_unavailable",
                        http_status=507,
                        hint="Wait for in-flight operations to finish before submitting new work.",
                    )
            key = victim.op_id
            del ops_copy[key]
            remove_entry("ops", key)
            tomb = self._to_tombstone(victim)
            tombs_copy[key] = tomb
            heapq.heappush(tomb_order, (tomb.created_seq, key))
            item = tomb.to_persisted_dict()
            payload["tombstones"][key] = item
            size += len(json.dumps({key: item}, allow_nan=False))
            if len(tombs_copy) == 1:
                size -= 2
            if victim.frame_stored:
                evicted_frames.add(key)
            while len(tombs_copy) > MAX_OP_TOMBSTONES:
                evict_tombstone()

        try:
            _persist_json_strict(
                self.ops_path,
                payload,
                max_bytes=MAX_OPS_JOURNAL_BYTES,
                label="mesh op journal",
            )
        except _PostReplaceFsyncError:
            # ops.json was already replaced on disk; keep in-memory state synchronized
            # with the committed file while still surfacing 507 to the caller.
            self._ops_dir_fsync_needed = True
            self._pending_frame_cleanup.update(evicted_frames)
            self._ops = ops_copy
            self._tombstones = tombs_copy
            self._session_receipts = receipts_copy
            raise
        self._ops_dir_fsync_needed = False
        self._ops = ops_copy
        self._tombstones = tombs_copy
        self._session_receipts = receipts_copy
        self._pending_frame_cleanup.update(evicted_frames)
        self._cleanup_frames_unlocked()

    def _sync_ops_dir_unlocked(self) -> None:
        """Retry directory fsync after an earlier post-replace ops.json fsync failure."""
        self._ensure_broker_lock_unlocked()
        try:
            _fsync_dir_strict(self.mesh_dir)
        except OSError as exc:
            raise MeshOperationError(
                f"Failed to fsync mesh state directory {self.mesh_dir}: {exc}",
                code="journal_unavailable",
                http_status=507,
                hint="Check disk space and filesystem health for SIMBOX_HOME/mesh.",
            ) from exc
        self._ops_dir_fsync_needed = False
        self._cleanup_frames_unlocked()

    @contextlib.contextmanager
    def _edit_ops_unlocked(
        self, *, protect_op_id: str | None = None
    ) -> Iterator[Callable[[_OpRecord], None]]:
        """Commit an in-place batch, preserving references held by attached waiters.

        Edits replace fields (including maps) wholesale. Snapshot only touched
        records. Receipts are immutable and can share their original values.
        """
        before: list[tuple[_OpRecord, dict[str, Any]]] = []
        receipts = self._session_receipts.copy()
        frame_seq = self._frame_seq

        def track(rec: _OpRecord) -> None:
            before.append((rec, vars(rec).copy()))

        try:
            yield track
            if before or receipts != self._session_receipts:
                self._save_ops_unlocked(protect_op_id=protect_op_id)
        except _PostReplaceFsyncError:
            # The replacement is visible. All replay paths must retry the sync.
            self._cond.notify_all()
            raise
        except BaseException:
            for rec, fields in reversed(before):
                vars(rec).update(fields)
            self._session_receipts = receipts
            self._frame_seq = frame_seq
            raise
        if any(rec.is_terminal for rec, _ in before):
            self._cond.notify_all()

    def _reconcile_ops_against_nodes_unlocked(self, *, startup: bool = False) -> bool:
        """Reconcile non-terminal op records against authoritative ``nodes.json``."""
        self._reconcile_needed = True
        changed = False
        with self._edit_ops_unlocked() as track:
            for rec in self._ops.values():
                if rec.is_terminal:
                    continue
                node = self._nodes.get(rec.node_id)
                revoked = node is None or node.enrollment_id != rec.enrollment_id
                if rec.state == "queued" and (startup or revoked):
                    track(rec)
                    rec.state = rec.outcome = "failed"
                    rec.result_ok = False
                    rec.detail = rec.error = (
                        f"Mesh node {rec.node_id!r} was revoked before dispatch"
                        if revoked
                        else "Broker restarted before dispatching operation to worker"
                    )
                    rec.error_type = "FabricError"
                    changed = True
                elif rec.state == "dispatched" and (
                    node is None
                    or revoked
                    or node.lease_generation != rec.lease_generation
                    or node.session_id != rec.session_id
                ):
                    track(rec)
                    rec.state = rec.outcome = "uncertain"
                    rec.result_ok = False
                    rec.detail = rec.error = (
                        "Operation outcome is uncertain after the node was revoked or the lease "
                        "generation changed. Inspect device state before retrying."
                    )
                    rec.error_type = "MeshOperationError"
                    changed = True
            for nid, receipt in list(self._session_receipts.items()):
                node = self._nodes.get(nid)
                if (
                    node is None
                    or node.enrollment_id != receipt.enrollment_id
                    or node.lease_generation != receipt.lease_generation
                    or node.session_id != receipt.session_id
                ):
                    del self._session_receipts[nid]
                    changed = True
        self._reconcile_needed = False
        return changed

    def _recover_ops_unlocked(self) -> None:
        if self._ops_dir_fsync_needed:
            self._sync_ops_dir_unlocked()
        if self._reconcile_needed:
            self._reconcile_ops_against_nodes_unlocked()

    def _prune_expired_codes_unlocked(self, now: float) -> None:
        for code in [c for c, entry in self._codes.items() if entry.expires_at <= now]:
            del self._codes[code]
        for nid in [n for n, rec in self._pending_pair_recoveries.items() if rec.expires_at <= now]:
            del self._pending_pair_recoveries[nid]

    def _expire_queued_ops_unlocked(self, node_id: str | None, now: float) -> bool:
        changed = False
        with self._edit_ops_unlocked() as track:
            for rec in self._ops.values():
                if rec.state != "queued":
                    continue
                if node_id is not None and rec.node_id != node_id:
                    continue
                if rec.queue_deadline_mono is not None and now >= rec.queue_deadline_mono:
                    track(rec)
                    rec.state = "failed"
                    rec.outcome = "failed"
                    rec.result_ok = False
                    rec.detail = (
                        f"Timed out in queue before worker leased {rec.op!r} on {rec.node_id!r}"
                    )
                    rec.error = rec.detail
                    rec.error_type = "MeshOperationError"
                    if rec.accepted_mono is not None:
                        raw_elapsed = round(max(0.0, (now - rec.accepted_mono) * 1000.0), 3)
                        elapsed: float | None = (
                            raw_elapsed if raw_elapsed <= MAX_TIMING_MS else None
                        )
                        rec.timings_ms = validate_mesh_timings(
                            {
                                "queue_ms": elapsed,
                                "exec_ms": None,
                                "ack_ms": None,
                                "total_ms": elapsed,
                            }
                        )
                    changed = True
        return changed

    def _authenticate_unlocked(self, token: object) -> str | None:
        try:
            clean_token = validate_worker_token(token)
        except FabricError:
            return None
        digest = hashlib.sha256(clean_token.encode("ascii")).hexdigest()
        matched: str | None = None
        for node_id, entry in self._nodes.items():
            if secrets.compare_digest(entry.digest, digest):
                matched = node_id
        return matched

    @staticmethod
    def _is_online(entry: _EnrolledNode, now: float) -> bool:
        return math.isfinite(entry.last_seen) and (now - entry.last_seen) < MESH_OFFLINE_SECONDS

    def _active_jobs_for(self, node_id: str) -> int:
        return sum(
            1 for rec in self._ops.values() if rec.node_id == node_id and not rec.is_terminal
        )

    def _build_terminal_result_dict(self, rec: _OpRecord) -> dict[str, Any]:
        png_b64: str | None = None
        if rec.op == "screenshot" and rec.result_ok is True:
            if rec.frame_stored:
                try:
                    raw_png = read_bounded_regular_bytes(
                        self._frame_path(rec.op_id), MAX_MESH_FRAME_BYTES
                    )
                    png_b64 = base64.b64encode(raw_png).decode("ascii")
                except OSError:
                    png_b64 = None
            if png_b64 is None:
                return MeshJobResult(
                    ok=False,
                    op=rec.op,
                    outcome="failed",
                    detail=(
                        f"Retained screenshot frame for op_id {rec.op_id!r} expired from broker "
                        "cache; submit a fresh operation."
                    ),
                    data=rec.data,
                    error=(
                        f"Retained screenshot frame for op_id {rec.op_id!r} expired from broker "
                        "cache."
                    ),
                    error_type="FabricError",
                    op_id=rec.op_id,
                    lease_generation=rec.lease_generation,
                    timings_ms=rec.timings_ms or None,
                ).to_dict()

        return MeshJobResult(
            ok=bool(rec.result_ok),
            op=rec.op,
            outcome=rec.outcome or ("completed" if rec.result_ok else "failed"),
            detail=rec.detail,
            data=rec.data,
            error=rec.error,
            error_type=rec.error_type,
            png_b64=png_b64,
            op_id=rec.op_id,
            lease_generation=rec.lease_generation,
            timings_ms=rec.timings_ms or None,
        ).to_dict()

    def _build_tombstone_result_dict(self, tomb: _OpTombstone) -> dict[str, Any]:
        if tomb.op in {"screenshot", "probe", "list_devices"} and tomb.result_ok:
            return MeshJobResult(
                ok=False,
                op=tomb.op,
                outcome="failed",
                detail=(
                    f"Retained {tomb.op} payload for op_id {tomb.op_id!r} was evicted from "
                    "broker history; submit a fresh operation."
                ),
                error=f"Retained {tomb.op} payload expired from broker history.",
                error_type="FabricError",
                op_id=tomb.op_id,
                lease_generation=tomb.lease_generation,
                timings_ms=tomb.timings_ms or None,
            ).to_dict()
        tomb_data: dict[str, Any] = {"evicted_from_active_journal": True}
        if tomb.artifact_id is not None:
            tomb_data["artifact_id"] = tomb.artifact_id
        if tomb.artifact_kind is not None:
            tomb_data["artifact_kind"] = tomb.artifact_kind
        if tomb.exit_code is not None:
            tomb_data["exit_code"] = tomb.exit_code
        if tomb.source_rev is not None:
            tomb_data["source_rev"] = tomb.source_rev
        if tomb.step_kind is not None:
            tomb_data["step_kind"] = tomb.step_kind
        return MeshJobResult(
            ok=tomb.result_ok,
            op=tomb.op,
            outcome=tomb.outcome,
            detail=tomb.detail,
            data=tomb_data,
            error=tomb.error,
            error_type=tomb.error_type,
            op_id=tomb.op_id,
            lease_generation=tomb.lease_generation,
            timings_ms=tomb.timings_ms or None,
        ).to_dict()

    def issue_join_code(
        self,
        *,
        node_id: str | None = None,
        labels: Sequence[str] = (),
        ttl_seconds: int = DEFAULT_JOIN_CODE_TTL_SECONDS,
    ) -> dict[str, Any]:
        """Generate a bounded, one-time join code for enrolling a remote mesh worker."""
        clean_node_id = validate_fabric_slug(node_id, "node_id") if node_id is not None else None
        clean_labels = _strip_local_labels(labels)
        clean_ttl = validate_join_ttl(ttl_seconds)

        with self._cond:
            if self._closed:
                raise MeshOperationError(
                    "Mesh broker is closed", code="broker_restarting", http_status=503
                )
            now = time.monotonic()
            self._prune_expired_codes_unlocked(now)
            if len(self._nodes) >= MAX_MESH_NODES:
                raise MeshOperationError(
                    f"Maximum enrolled mesh nodes reached ({MAX_MESH_NODES})",
                    code="node_limit_reached",
                    http_status=409,
                    hint="Revoke an unused mesh node before enrolling another.",
                )
            if clean_node_id is not None and clean_node_id in self._nodes:
                raise MeshOperationError(
                    f"Mesh node {clean_node_id!r} is already enrolled",
                    code="node_already_enrolled",
                    http_status=409,
                    hint="Revoke it first before re-enrolling.",
                )
            if len(self._codes) >= MAX_ACTIVE_JOIN_CODES:
                raise MeshOperationError(
                    f"Too many active mesh join codes ({MAX_ACTIVE_JOIN_CODES})",
                    code="join_code_limit_reached",
                    http_status=429,
                    hint="Wait for existing join codes to expire or be consumed.",
                )
            code = secrets.token_urlsafe(24)
            self._codes[code] = _JoinCodeEntry(
                code=code, node_id=clean_node_id, labels=clean_labels, expires_at=now + clean_ttl
            )
            return {
                "code": code,
                "node_id": clean_node_id,
                "labels": list(clean_labels),
                "expires_in": clean_ttl,
            }

    def pair(self, code: str, payload: Mapping[str, Any]) -> dict[str, Any] | None:
        """Consume a valid one-time join code and enroll a remote mesh worker."""
        try:
            clean_code = validate_join_code(code)
        except FabricError:
            return None

        with self._cond:
            if self._closed:
                return None
            self._prune_expired_codes_unlocked(time.monotonic())

            raw_attempt = payload.get("pair_attempt_id") if isinstance(payload, Mapping) else None
            pair_attempt_id: str | None = None
            if raw_attempt is not None:
                if not isinstance(raw_attempt, str) or not _PAIR_ATTEMPT_ID_RE.match(raw_attempt):
                    raise FabricError("Invalid mesh pair_attempt_id format")
                pair_attempt_id = raw_attempt

            # Allow idempotent credential recovery ONLY for the exact same pairing attempt
            # (matching join code + pair_attempt_id, or an undelivered post-replace fsync failure)
            # before the worker has established any session or expired.
            recovered: _PendingPairRecovery | None = None
            for rec in self._pending_pair_recoveries.values():
                if not secrets.compare_digest(rec.code, clean_code):
                    continue
                if rec.pair_attempt_id is not None:
                    if pair_attempt_id is not None and secrets.compare_digest(
                        rec.pair_attempt_id, pair_attempt_id
                    ):
                        recovered = rec
                        break
                elif rec.needs_dir_fsync and pair_attempt_id is None:
                    recovered = rec
                    break
            if recovered is not None:
                enrolled = self._nodes.get(recovered.node_id)
                if (
                    enrolled is not None
                    and enrolled.enrollment_id == recovered.enrollment_id
                    and enrolled.session_id == recovered.initial_session
                ):
                    if isinstance(payload, Mapping) and payload.get("node_id") is not None:
                        requested = validate_fabric_slug(payload["node_id"], "node_id")
                        if requested != recovered.node_id:
                            raise MeshOperationError(
                                f"Join attempt is already paired to mesh node "
                                f"{recovered.node_id!r}, not {requested!r}",
                                code="pair_attempt_conflict",
                                http_status=409,
                                hint="Retry with the original node_id.",
                            )
                    validate_mesh_protocol_version(
                        payload.get("protocol_version") if isinstance(payload, Mapping) else None
                    )
                    if recovered.needs_dir_fsync:
                        self._sync_nodes_dir_unlocked()
                        recovered.needs_dir_fsync = False
                    reply = dict(recovered.response)
                    if recovered.pair_attempt_id is None:
                        # Un-nonced post-replace recovery is single-delivery once handed back.
                        self._pending_pair_recoveries.pop(recovered.node_id, None)
                    return reply
                self._pending_pair_recoveries.pop(recovered.node_id, None)

            matched: _JoinCodeEntry | None = None
            for entry in self._codes.values():
                if secrets.compare_digest(entry.code, clean_code):
                    matched = entry
            if matched is None:
                return None

            if not isinstance(payload, Mapping) or not isinstance(payload.get("manifest"), Mapping):
                raise FabricError("Mesh pair payload requires a JSON object with 'manifest'")
            validate_mesh_protocol_version(payload.get("protocol_version"))
            raw_manifest = payload["manifest"]
            raw_payload_id = payload.get("node_id")
            if matched.node_id is not None:
                if raw_payload_id is not None:
                    provided = validate_fabric_slug(raw_payload_id, "node_id")
                    if provided != matched.node_id:
                        raise FabricError(
                            f"Join code is pinned to mesh node {matched.node_id!r}, "
                            f"not {provided!r}"
                        )
                target_id = matched.node_id
            elif raw_payload_id is not None:
                target_id = validate_fabric_slug(raw_payload_id, "node_id")
            else:
                target_id = validate_fabric_slug(raw_manifest.get("node_id"), "node_id")

            if target_id in self._nodes:
                raise MeshOperationError(
                    f"Mesh node {target_id!r} is already enrolled",
                    code="node_already_enrolled",
                    http_status=409,
                    hint="Revoke it first before re-enrolling.",
                )
            if len(self._nodes) >= MAX_MESH_NODES:
                raise MeshOperationError(
                    f"Maximum enrolled mesh nodes reached ({MAX_MESH_NODES})",
                    code="node_limit_reached",
                    http_status=409,
                    hint="Revoke an unused mesh node before enrolling another.",
                )

            normalized = normalize_remote_manifest(
                raw_manifest, node_id=target_id, forced_labels=matched.labels
            )
            validate_mesh_labels(normalized.labels)

            raw_session = payload.get("session_id")
            initial_session = validate_session_id(raw_session) if raw_session is not None else None
            mesh_features = validate_mesh_features(payload.get("mesh_features", ()))

            token = secrets.token_urlsafe(32)
            enrollment_id = secrets.token_hex(16)
            assigned_gen = self._next_lease_generation
            next_gen = assigned_gen + 1

            new_node = _EnrolledNode(
                node_id=target_id,
                digest=hashlib.sha256(token.encode("ascii")).hexdigest(),
                enrollment_id=enrollment_id,
                lease_generation=assigned_gen,
                session_id=initial_session,
                backend=normalized.backend,
                provenance=normalized.provenance,
                forced_labels=matched.labels,
                labels=normalized.labels,
                enrolled_at=utc_now_iso(),
                mesh_features=mesh_features,
                last_seen=time.monotonic(),
                manifest=normalized,
            )
            response_payload: dict[str, Any] = {
                "key": token,
                "node_id": target_id,
                "enrollment_id": enrollment_id,
                "lease_generation": assigned_gen,
                "labels": list(normalized.labels),
                "forced_labels": list(matched.labels),
                "backend": normalized.backend.value,
                "provenance": normalized.provenance.value,
            }
            post_replace_err: _PostReplaceFsyncError | None = None
            try:
                self._save_nodes_unlocked({**self._nodes, target_id: new_node}, next_gen)
            except _PostReplaceFsyncError as exc:
                post_replace_err = exc
            self._codes.pop(matched.code, None)
            self._nodes[target_id] = new_node
            self._next_lease_generation = next_gen
            if pair_attempt_id is not None or post_replace_err is not None:
                self._pending_pair_recoveries[target_id] = _PendingPairRecovery(
                    code=matched.code,
                    pair_attempt_id=pair_attempt_id,
                    node_id=target_id,
                    enrollment_id=enrollment_id,
                    initial_session=initial_session,
                    response=dict(response_payload),
                    needs_dir_fsync=post_replace_err is not None,
                    expires_at=matched.expires_at,
                )
            self._cond.notify_all()
            if post_replace_err is not None:
                raise post_replace_err
            return response_payload

    def authenticate_worker(self, token: str) -> str | None:
        """Return the enrolled ``node_id`` matching ``token``, or ``None``."""
        with self._cond:
            return self._authenticate_unlocked(token)

    def revoke_node(self, node_id: str) -> bool:
        """Revoke an enrolled mesh node and reconcile its active operations."""
        clean_id = validate_fabric_slug(node_id, "node_id")
        with self._cond:
            if self._closed:
                raise MeshOperationError(
                    "Mesh broker is closed",
                    code="broker_restarting",
                    http_status=503,
                )
            if clean_id not in self._nodes:
                if clean_id in self._pending_revocations:
                    self._sync_nodes_dir_unlocked()
                    return True
                return False
            remaining = {nid: entry for nid, entry in self._nodes.items() if nid != clean_id}
            # Persist registry deletion FIRST so restart reconciliation stays authoritative.
            # If registry replacement succeeded and only dir fsync failed, STILL fence the
            # revoked key in memory and mark revocation pending until directory fsync succeeds.
            post_replace_err: _PostReplaceFsyncError | None = None
            try:
                self._save_nodes_unlocked(remaining, self._next_lease_generation)
            except _PostReplaceFsyncError as exc:
                post_replace_err = exc
                self._pending_revocations.add(clean_id)
            del self._nodes[clean_id]
            self._pending_pair_recoveries.pop(clean_id, None)

            try:
                if post_replace_err is not None:
                    with contextlib.suppress(MeshOperationError):
                        self._reconcile_ops_against_nodes_unlocked()
                        if self._ops_dir_fsync_needed:
                            self._sync_ops_dir_unlocked()
                else:
                    self._reconcile_ops_against_nodes_unlocked()
                    if self._ops_dir_fsync_needed:
                        self._sync_ops_dir_unlocked()
            finally:
                self._cond.notify_all()
            if post_replace_err is not None:
                raise post_replace_err
            return True

    def list_nodes(self) -> list[dict[str, Any]]:
        """Return sorted live snapshots of all enrolled mesh nodes."""
        with self._cond:
            now = time.monotonic()
            records: list[dict[str, Any]] = []
            for node_id in sorted(self._nodes):
                entry = self._nodes[node_id]
                online = self._is_online(entry, now)
                age = (
                    round(max(0.0, now - entry.last_seen), 3)
                    if math.isfinite(entry.last_seen)
                    else None
                )
                live_manifest = entry.manifest if online else None
                records.append(
                    MeshNodeRecord(
                        node_id=entry.node_id,
                        backend=entry.backend,
                        provenance=entry.provenance,
                        online=online,
                        labels=live_manifest.labels if live_manifest is not None else entry.labels,
                        last_seen_age_seconds=age,
                        active_jobs=self._active_jobs_for(node_id),
                        manifest=live_manifest,
                        enrollment_id=entry.enrollment_id,
                        lease_generation=entry.lease_generation,
                        mesh_features=entry.mesh_features,
                    ).to_dict()
                )
            return records

    def approve_handoff(
        self,
        node_id: str,
        project_id: str,
        target_id: str,
        source_rev: str,
        seed: bytes,
        *,
        ttl: int,
    ) -> HandoffGrant:
        """Local operator only. Never expose approval as a caller-controlled request."""
        with self._cond:
            entry = self._nodes.get(node_id)
            if self._closed or not entry or not entry.session_id:
                reject("inactive_worker")
            self._verify_mesh_dir(create=False)
            return Handoff.approve(
                self.mesh_dir,
                node_id,
                entry.enrollment_id,
                entry.lease_generation,
                project_id,
                target_id,
                source_rev,
                seed,
                ttl,
            )

    def _load_handoff(
        self, request: object, *, inspect: bool = False, dry_run: bool = False
    ) -> Handoff:
        if self._closed:
            reject("broker_restarting")
        self._verify_mesh_dir(create=False)
        run = Handoff.load(self.mesh_dir, request)
        body = run.data["request"]
        node = self._nodes.get(body["node_id"])
        active = (
            node is not None
            and node.enrollment_id == body["enrollment_id"]
            and node.lease_generation == body["lease_generation"]
        )
        if dry_run:
            if not active or time.time() >= body["expires_at"]:
                reject("grant_revoked")
        else:
            run.fence(active)
        if run.data["revoked"] and not inspect:
            reject("grant_revoked")
        return run

    def inspect_handoff(self, request: dict[str, Any]) -> dict[str, Any]:
        """Local operator reconciliation, including fenced operations."""
        with self._cond:
            return self._load_handoff(request, inspect=True).snapshot(0)

    def handoff(
        self, request: dict[str, Any], credential: str, action: str, *, after: int = 0
    ) -> dict[str, Any]:
        with self._cond:
            if not isinstance(action, str):
                reject("invalid_action")
            run = self._load_handoff(request, dry_run=action == "dry_run")
            role = "control" if action == "revoke" else HANDOFF_ROLES.get(action)
            if role is None:
                reject("invalid_action")
            run.authorize(role, credential)
            d = run.data
            if action != "events" and (type(after) is not int or after != 0):
                reject("invalid_cursor")
            if action == "revoke":
                run.fence(False)
            elif action == "cancel" and d["state"] in ("approved", "queued"):
                run.transition("fork", "cancelled")
            elif action == "cancel" and d["state"] == "dispatched":
                run.transition("fork", "uncertain")
            elif action == "cleanup" and d["cleanup"] == "idle":
                if d["state"] not in TERMINAL:
                    reject("still_active")
                run.transition("cleanup", "queued")
            elif action in ("dry_run", "fork") and d["state"] == "approved":
                run.check_seed()
                if action == "dry_run":
                    return run.snapshot(after)
                run.transition("fork", "queued")
            return run.snapshot(after)

    def submit_job(self, raw_request: Mapping[str, Any]) -> dict[str, Any]:
        """Submit or recover an idempotent mesh operation by logical ``op_id``."""
        request = validate_mesh_job_request(raw_request)
        op_id = request.op_id if request.op_id is not None else generate_op_id()
        bound_request = request if request.op_id == op_id else request.with_op_id(op_id)
        digest = bound_request.request_digest

        with self._cond:
            if self._closed:
                raise MeshOperationError(
                    "Mesh broker is closed",
                    code="broker_restarting",
                    http_status=503,
                    op_id=op_id,
                )
            self._recover_ops_unlocked()
            now = time.monotonic()
            self._expire_queued_ops_unlocked(None, now)

            # Step 1: Identity lookup FIRST (before online/enrolled/capacity checks).
            existing = self._ops.get(op_id)
            if existing is not None:
                if existing.request_digest != digest:
                    raise MeshOperationError(
                        f"Mesh op_id {op_id!r} was already used with different target, "
                        "operation, or parameters",
                        code="op_id_conflict",
                        http_status=409,
                        op_id=op_id,
                        hint=(
                            "Do not reuse an op_id with changed parameters; generate a fresh op_id."
                        ),
                    )
                if existing.is_terminal:
                    return self._build_terminal_result_dict(existing)
                rec = existing
            elif op_id in self._tombstones:
                tomb = self._tombstones[op_id]
                if tomb.request_digest != digest:
                    raise MeshOperationError(
                        f"Mesh op_id {op_id!r} was previously used with different target, "
                        "operation, or parameters",
                        code="op_id_conflict",
                        http_status=409,
                        op_id=op_id,
                        hint=(
                            "Do not reuse an op_id with changed parameters; generate a fresh op_id."
                        ),
                    )
                return self._build_tombstone_result_dict(tomb)
            elif (
                matching_receipt := next(
                    (r for r in self._session_receipts.values() if r.op_id == op_id),
                    None,
                )
            ) is not None:
                if matching_receipt.request_digest != digest:
                    raise MeshOperationError(
                        f"Mesh op_id {op_id!r} was previously used with different target, "
                        "operation, or parameters",
                        code="op_id_conflict",
                        http_status=409,
                        op_id=op_id,
                        hint=(
                            "Do not reuse an op_id with changed parameters; generate a fresh op_id."
                        ),
                    )
                if (
                    matching_receipt.op in {"screenshot", "probe", "list_devices"}
                    and matching_receipt.outcome == "completed"
                ):
                    return MeshJobResult(
                        ok=False,
                        op=matching_receipt.op,
                        outcome="failed",
                        detail=(
                            f"Retained {matching_receipt.op} payload for op_id {op_id!r} "
                            "was evicted from broker history. Submit a fresh operation."
                        ),
                        error=f"Retained {matching_receipt.op} payload expired.",
                        error_type="FabricError",
                        op_id=op_id,
                        lease_generation=matching_receipt.lease_generation,
                    ).to_dict()
                receipt_data: dict[str, Any] = {"evicted_from_active_journal": True}
                if matching_receipt.artifact_id is not None:
                    receipt_data["artifact_id"] = matching_receipt.artifact_id
                if matching_receipt.artifact_kind is not None:
                    receipt_data["artifact_kind"] = matching_receipt.artifact_kind
                if matching_receipt.exit_code is not None:
                    receipt_data["exit_code"] = matching_receipt.exit_code
                if matching_receipt.source_rev is not None:
                    receipt_data["source_rev"] = matching_receipt.source_rev
                if matching_receipt.step_kind is not None:
                    receipt_data["step_kind"] = matching_receipt.step_kind
                return MeshJobResult(
                    ok=matching_receipt.outcome == "completed",
                    op=matching_receipt.op,
                    outcome=matching_receipt.outcome,
                    detail=f"Recovered {matching_receipt.outcome} receipt for {op_id!r}",
                    data=receipt_data,
                    error=(
                        None
                        if matching_receipt.outcome == "completed"
                        else f"Operation ended with outcome {matching_receipt.outcome!r}"
                    ),
                    error_type=(None if matching_receipt.outcome == "completed" else "FabricError"),
                    op_id=op_id,
                    lease_generation=matching_receipt.lease_generation,
                ).to_dict()
            else:
                if bound_request.reattach_only:
                    raise MeshOperationError(
                        f"Operation {op_id!r} was not found on node {bound_request.node_id!r} "
                        "for reattachment",
                        code="op_not_found",
                        http_status=404,
                        op_id=op_id,
                        hint=(
                            "Refusing to dispatch a new operation during reattachment; "
                            "omit --op-id to start a fresh execution."
                        ),
                    )
                # Step 2: Admit brand-new logical operation.
                entry = self._nodes.get(bound_request.node_id)
                if entry is None:
                    raise MeshOperationError(
                        f"Mesh node {bound_request.node_id!r} is not enrolled",
                        code="node_not_enrolled",
                        http_status=404,
                        op_id=op_id,
                        hint="Enroll the worker with 'simbox mesh code' and 'simbox join'.",
                    )
                if (
                    bound_request.enrollment_id is not None
                    and entry.enrollment_id != bound_request.enrollment_id
                ):
                    raise MeshOperationError(
                        f"Mesh node {bound_request.node_id!r} enrollment changed "
                        f"(expected {bound_request.enrollment_id!r}, got {entry.enrollment_id!r})",
                        code="enrollment_mismatch",
                        http_status=409,
                        op_id=op_id,
                        hint="Refresh node inventory with 'simbox mesh nodes' before dispatching.",
                    )
                if not self._is_online(entry, now):
                    raise MeshOperationError(
                        f"Mesh node {bound_request.node_id!r} is offline",
                        code="node_offline",
                        http_status=503,
                        op_id=op_id,
                        hint="Ensure the paired mesh worker is running and polling this console.",
                    )
                if bound_request.op == "install_app" and "cas-install" not in entry.mesh_features:
                    raise MeshOperationError(
                        f"Mesh node {bound_request.node_id!r} does not advertise 'cas-install' "
                        "capability",
                        code="unsupported_operation",
                        http_status=400,
                        op_id=op_id,
                        hint="Upgrade the remote mesh worker to a CAS-capable Simbox release.",
                    )
                if bound_request.op == "run_step":
                    if "run-step" not in entry.mesh_features:
                        raise MeshOperationError(
                            f"Mesh node {bound_request.node_id!r} does not advertise 'run-step' "
                            "capability",
                            code="unsupported_operation",
                            http_status=400,
                            op_id=op_id,
                            hint=(
                                "Start the remote worker with explicit --allow-remote-exec "
                                "--exec-root <dir> opt-in."
                            ),
                        )
                    try:
                        check_mandatory_step_provenance(
                            bound_request.params["step_kind"], entry.provenance
                        )
                    except MeshOperationError as exc:
                        raise MeshOperationError(
                            exc.message,
                            code=exc.code,
                            http_status=exc.http_status,
                            op_id=op_id,
                            hint=exc.hint,
                        ) from exc
                    supported_steps = (
                        entry.manifest.supported_steps if entry.manifest is not None else ()
                    )
                    requested_step = StepKind(bound_request.params["step_kind"])
                    if requested_step not in supported_steps:
                        supported = ", ".join(s.value for s in supported_steps)
                        raise MeshOperationError(
                            f"Mesh node {bound_request.node_id!r} does not advertise support "
                            f"for step {requested_step.value!r} "
                            f"(supported steps: {supported or 'none'})",
                            code="unsupported_step",
                            http_status=400,
                            op_id=op_id,
                            hint=("Route this step to a node advertising the required step kind."),
                        )
                if self._active_jobs_for(bound_request.node_id) >= MAX_PENDING_JOBS_PER_NODE:
                    raise MeshOperationError(
                        f"Mesh node {bound_request.node_id!r} is busy "
                        f"({MAX_PENDING_JOBS_PER_NODE} pending jobs)",
                        code="node_busy",
                        http_status=429,
                        op_id=op_id,
                        hint="Wait for in-flight jobs to finish and retry.",
                    )
                if self._active_waiters >= MAX_CONCURRENT_MESH_WAITERS:
                    raise MeshOperationError(
                        "Mesh broker waiter capacity reached",
                        code="node_busy",
                        http_status=429,
                        op_id=op_id,
                        hint="Retry shortly once existing requests finish waiting.",
                    )

                self._op_seq += 1
                rec = _OpRecord(
                    op_id=op_id,
                    node_id=bound_request.node_id,
                    enrollment_id=entry.enrollment_id,
                    op=bound_request.op,
                    request_digest=digest,
                    request_dict=bound_request.to_dict(),
                    state="queued",
                    created_seq=self._op_seq,
                    accepted_mono=now,
                    queue_deadline_mono=now + bound_request.timeout_seconds,
                )
                self._ops[op_id] = rec
                try:
                    self._save_ops_unlocked()
                except _PostReplaceFsyncError:
                    self._cond.notify_all()
                    raise
                except BaseException:
                    self._ops.pop(op_id, None)
                    self._op_seq -= 1
                    raise
                self._cond.notify_all()

            # Step 3: Attach independent waiter (separate from logical operation lifetime).
            if self._active_waiters >= MAX_CONCURRENT_MESH_WAITERS:
                raise MeshOperationError(
                    "Mesh broker waiter capacity reached",
                    code="node_busy",
                    http_status=429,
                    op_id=op_id,
                    hint="Retry shortly with the same op_id.",
                )
            # Only AFTER waiter admission succeeds, extend queue expiration for longer-lived
            # attached waiters (without altering the op's execution timeout_seconds).
            if (
                existing is not None
                and rec.state == "queued"
                and rec.queue_deadline_mono is not None
            ):
                max_queue_deadline = (
                    rec.accepted_mono + MAX_MESH_TIMEOUT_SECONDS
                    if rec.accepted_mono is not None
                    else now + MAX_MESH_TIMEOUT_SECONDS
                )
                extended = min(max_queue_deadline, now + bound_request.timeout_seconds)
                if extended > rec.queue_deadline_mono:
                    rec.queue_deadline_mono = extended

            waiter_deadline = time.monotonic() + bound_request.timeout_seconds
            self._active_waiters += 1
            try:
                while not rec.is_terminal and not self._closed:
                    now_loop = time.monotonic()
                    if (
                        rec.state == "queued"
                        and rec.queue_deadline_mono is not None
                        and now_loop >= rec.queue_deadline_mono
                    ):
                        self._expire_queued_ops_unlocked(rec.node_id, now_loop)
                        break
                    remaining = waiter_deadline - now_loop
                    if remaining <= 0.0:
                        break
                    wait_slice = remaining
                    if rec.state == "queued" and rec.queue_deadline_mono is not None:
                        wait_slice = min(wait_slice, max(0.0, rec.queue_deadline_mono - now_loop))
                    self._cond.wait(timeout=wait_slice)

                if rec.is_terminal:
                    # The condition wait released the lock during publication.
                    if self._ops_dir_fsync_needed:
                        self._sync_ops_dir_unlocked()
                    if (
                        rec.state == "failed"
                        and rec.error
                        and rec.error.startswith("Timed out in queue")
                    ):
                        raise MeshOperationError(
                            rec.error,
                            code="wait_timeout",
                            http_status=504,
                            op_id=op_id,
                            outcome="failed",
                            hint=(
                                "Worker did not lease the job before timeout; safe to retry "
                                "with a new op_id."
                            ),
                        )
                    return self._build_terminal_result_dict(rec)

                if self._closed:
                    raise MeshOperationError(
                        f"Mesh broker closed while waiting for {bound_request.op!r} "
                        f"on {bound_request.node_id!r}",
                        code="broker_restarting",
                        http_status=503,
                        op_id=op_id,
                        hint="Retry with the same op_id once the console finishes restarting.",
                    )

                # Waiter timed out while operation remains active (queued or dispatched).
                # Detach ONLY this waiter; never delete an active operation record!
                raise MeshOperationError(
                    f"Timed out after {bound_request.timeout_seconds:g}s waiting for "
                    f"{bound_request.op!r} on mesh node {bound_request.node_id!r} (op_id={op_id})",
                    code="wait_timeout",
                    http_status=504,
                    op_id=op_id,
                    hint=(
                        "Retry with the same op_id to recover the in-flight or completed outcome "
                        "without duplicating execution."
                    ),
                )
            finally:
                self._active_waiters -= 1

    def _validate_manifest_for_node(
        self, entry: _EnrolledNode, raw_manifest: object, node_id: str
    ) -> NodeCapabilityManifest | None:
        if raw_manifest is None:
            return None
        if not isinstance(raw_manifest, Mapping):
            raise FabricError("Mesh poll 'manifest' must be a JSON object")
        normalized = normalize_remote_manifest(
            raw_manifest, node_id=node_id, forced_labels=entry.forced_labels
        )
        validate_mesh_labels(normalized.labels)
        if normalized.backend != entry.backend:
            raise FabricError(
                f"Mesh node {node_id!r} cannot switch backend from "
                f"{entry.backend.value!r} to {normalized.backend.value!r}",
                hint="Revoke and re-enroll the node to change its backend.",
            )
        if normalized.provenance != entry.provenance:
            raise FabricError(
                f"Mesh node {node_id!r} cannot switch provenance from "
                f"{entry.provenance.value!r} to {normalized.provenance.value!r}",
                hint="Revoke and re-enroll the node if its provenance changed.",
            )
        return normalized

    def _update_manifest_unlocked(
        self, entry: _EnrolledNode, raw_manifest: object, node_id: str
    ) -> None:
        normalized = self._validate_manifest_for_node(entry, raw_manifest, node_id)
        if normalized is not None:
            entry.manifest = normalized
            entry.labels = normalized.labels

    def _handle_establish_unlocked(
        self, entry: _EnrolledNode, node_id: str, payload: Mapping[str, Any]
    ) -> dict[str, Any]:
        session_id = validate_session_id(payload.get("session_id"))
        raw_expected = payload.get("expected_generation")
        expected_gen = (
            validate_lease_generation(raw_expected, field_name="expected_generation")
            if raw_expected is not None
            else None
        )
        # Validate manifest and mesh_features without mutating live entry until fencing passes!
        candidate_manifest = self._validate_manifest_for_node(
            entry, payload.get("manifest"), node_id
        )
        candidate_features = (
            validate_mesh_features(payload["mesh_features"])
            if "mesh_features" in payload and payload["mesh_features"] is not None
            else ()
        )

        # Reject any delayed establish retry for an already-superseded session_id!
        if session_id in entry.retired_sessions and session_id != entry.session_id:
            raise MeshOperationError(
                f"Session {session_id!r} for {node_id!r} was already superseded",
                code="stale_lease",
                http_status=409,
                hint="Start a fresh worker session rather than retrying a superseded session_id.",
            )

        if entry.session_id == session_id:
            valid_retry_gens = {entry.lease_generation}
            if entry.prev_lease_generation is not None:
                valid_retry_gens.add(entry.prev_lease_generation)
            if expected_gen is not None and expected_gen not in valid_retry_gens:
                raise MeshOperationError(
                    f"Session establish generation mismatch for {node_id!r}",
                    code="stale_lease",
                    http_status=409,
                )
            # If an earlier takeover replaced nodes.json before failing directory fsync,
            # ensure the registry directory is durable BEFORE marking the node online or
            # acknowledging the recovered lease.
            if candidate_features != entry.mesh_features:
                prev_features = entry.mesh_features
                entry.mesh_features = candidate_features
                try:
                    self._save_nodes_unlocked(self._nodes, self._next_lease_generation)
                except _PostReplaceFsyncError:
                    raise
                except BaseException:
                    entry.mesh_features = prev_features
                    raise
            elif self._nodes_dir_fsync_needed:
                self._sync_nodes_dir_unlocked()
            if candidate_manifest is not None:
                entry.manifest = candidate_manifest
                entry.labels = candidate_manifest.labels
            entry.last_seen = time.monotonic()
            self._pending_pair_recoveries.pop(node_id, None)
            # Reconcile any stale dispatches left over if a prior takeover replaced nodes.json
            # before failing on directory fsync; valid current-session dispatches stay intact.
            self._reconcile_ops_against_nodes_unlocked(startup=False)
            self._cond.notify_all()
            return {
                "ok": True,
                "action": "establish",
                "node_id": node_id,
                "enrollment_id": entry.enrollment_id,
                "session_id": session_id,
                "lease_generation": entry.lease_generation,
            }

        if entry.session_id is not None:
            # Taking over an already-established session REQUIRES matching expected_generation
            # so delayed establish retries from long-superseded sessions can never reclaim it.
            if expected_gen is None or expected_gen != entry.lease_generation:
                raise MeshOperationError(
                    f"Lease generation mismatch for {node_id!r}: expected {expected_gen}, "
                    f"current is {entry.lease_generation}",
                    code="stale_lease",
                    http_status=409,
                    hint="Supply the current expected_generation to take over an active session.",
                )
            # Fence in-flight mutations: refuse takeover while the current online worker still
            # holds an active dispatched op (until it finishes or its lease expires offline).
            now_takeover = time.monotonic()
            has_live_dispatched = any(
                rec.state == "dispatched"
                and rec.node_id == node_id
                and rec.enrollment_id == entry.enrollment_id
                and rec.session_id == entry.session_id
                and rec.lease_generation == entry.lease_generation
                for rec in self._ops.values()
            )
            if has_live_dispatched and self._is_online(entry, now_takeover):
                raise MeshOperationError(
                    f"Cannot take over active lease for {node_id!r} while an operation is "
                    "still in flight on the current online worker",
                    code="lease_active",
                    http_status=409,
                    hint=(
                        "Wait for the in-flight operation to finish or for the prior worker "
                        "lease to expire before taking over."
                    ),
                )
        elif expected_gen is not None and expected_gen != entry.lease_generation:
            raise MeshOperationError(
                f"Lease generation mismatch for {node_id!r}: expected {expected_gen}, "
                f"current is {entry.lease_generation}",
                code="stale_lease",
                http_status=409,
            )

        prev_session = entry.session_id
        prev_gen = entry.lease_generation
        prev_prev_gen = entry.prev_lease_generation
        prev_next = self._next_lease_generation
        prev_retired = list(entry.retired_sessions)
        prev_features = entry.mesh_features
        # First-ever establish after pairing with session_id=None binds session to initial gen
        # without skipping; any takeover retires prev_session and bumps generation.
        if prev_session is None:
            new_gen = prev_gen
            new_prev_gen = None
            new_next = prev_next
            new_retired = prev_retired
        else:
            new_gen = prev_next
            new_prev_gen = prev_gen
            new_next = prev_next + 1
            new_retired = [s for s in prev_retired if s != prev_session]
            new_retired.append(prev_session)
            if len(new_retired) > MAX_RETIRED_SESSIONS_PER_NODE:
                new_retired = new_retired[-MAX_RETIRED_SESSIONS_PER_NODE:]

        entry.session_id = session_id
        entry.lease_generation = new_gen
        entry.prev_lease_generation = new_prev_gen
        entry.retired_sessions = new_retired
        entry.mesh_features = candidate_features
        try:
            self._save_nodes_unlocked(self._nodes, new_next)
        except _PostReplaceFsyncError:
            self._next_lease_generation = new_next
            self._pending_pair_recoveries.pop(node_id, None)
            with contextlib.suppress(MeshOperationError):
                self._reconcile_ops_against_nodes_unlocked(startup=False)
            self._cond.notify_all()
            raise
        except BaseException:
            entry.session_id = prev_session
            entry.lease_generation = prev_gen
            entry.prev_lease_generation = prev_prev_gen
            entry.retired_sessions = prev_retired
            entry.mesh_features = prev_features
            raise

        self._next_lease_generation = new_next
        self._pending_pair_recoveries.pop(node_id, None)
        if candidate_manifest is not None:
            entry.manifest = candidate_manifest
            entry.labels = candidate_manifest.labels
        entry.last_seen = time.monotonic()
        self._reconcile_ops_against_nodes_unlocked(startup=False)
        self._cond.notify_all()
        return {
            "ok": True,
            "action": "establish",
            "node_id": node_id,
            "enrollment_id": entry.enrollment_id,
            "session_id": session_id,
            "lease_generation": new_gen,
        }

    def _require_active_lease_unlocked(
        self, entry: _EnrolledNode, node_id: str, payload: Mapping[str, Any]
    ) -> tuple[str, int]:
        session_id = validate_session_id(payload.get("session_id"))
        lease_gen = validate_lease_generation(payload.get("lease_generation"))
        if entry.session_id != session_id or entry.lease_generation != lease_gen:
            raise MeshOperationError(
                f"Stale worker lease for {node_id!r} (submitted generation={lease_gen})",
                code="stale_lease",
                http_status=409,
                hint="Stop using the superseded lease; re-establish a session if taking over.",
            )
        return session_id, lease_gen

    def _handle_complete_unlocked(
        self,
        entry: _EnrolledNode,
        node_id: str,
        session_id: str,
        lease_gen: int,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        comp = validate_worker_completion_payload(payload)
        self._update_manifest_unlocked(entry, payload.get("manifest"), node_id)
        entry.last_seen = time.monotonic()

        # Check durable per-session receipt FIRST so even if the op/tombstone were evicted
        # and the op_id was subsequently shadowed, the worker's lost completion ack retry
        # still receives an idempotent duplicate ack instead of stalling forever.
        receipt = self._session_receipts.get(node_id)
        if (
            receipt is not None
            and receipt.op_id == comp.op_id
            and receipt.job_id == comp.job_id
            and receipt.op == comp.op
            and receipt.request_digest == comp.request_digest
            and receipt.enrollment_id == entry.enrollment_id
            and receipt.session_id == session_id
            and receipt.lease_generation == lease_gen
        ):
            if self._ops_dir_fsync_needed:
                self._sync_ops_dir_unlocked()
            return {
                "ok": True,
                "action": "complete",
                "ack": {
                    "accepted": True,
                    "duplicate": True,
                    "op_id": receipt.op_id,
                    "job_id": receipt.job_id,
                    "outcome": receipt.outcome,
                },
            }

        rec = self._ops.get(comp.op_id)
        if rec is None:
            tomb = self._tombstones.get(comp.op_id)
            if (
                tomb is not None
                and tomb.node_id == node_id
                and tomb.enrollment_id == entry.enrollment_id
                and tomb.job_id == comp.job_id
                and tomb.op == comp.op
                and tomb.request_digest == comp.request_digest
                and tomb.lease_generation == lease_gen
            ):
                if self._ops_dir_fsync_needed:
                    self._sync_ops_dir_unlocked()
                return {
                    "ok": True,
                    "action": "complete",
                    "ack": {
                        "accepted": True,
                        "duplicate": True,
                        "op_id": tomb.op_id,
                        "job_id": tomb.job_id,
                        "outcome": tomb.outcome,
                    },
                }
            raise MeshOperationError(
                f"Unknown or mismatched completion for op_id {comp.op_id!r}",
                code="invalid_completion",
                http_status=400,
                op_id=comp.op_id,
            )

        if (
            rec.node_id != node_id
            or rec.enrollment_id != entry.enrollment_id
            or rec.job_id != comp.job_id
            or rec.op != comp.op
            or rec.request_digest != comp.request_digest
        ):
            raise MeshOperationError(
                f"Completion metadata mismatch for op_id {comp.op_id!r}",
                code="invalid_completion",
                http_status=400,
                op_id=comp.op_id,
            )
        if rec.lease_generation != lease_gen or rec.session_id != session_id:
            raise MeshOperationError(
                f"Stale lease completion for op_id {comp.op_id!r}",
                code="stale_lease",
                http_status=409,
                op_id=comp.op_id,
            )

        if rec.is_terminal:
            # Terminal results are immutable: acknowledge duplicate identically without overwriting.
            if self._ops_dir_fsync_needed:
                self._sync_ops_dir_unlocked()
            return {
                "ok": True,
                "action": "complete",
                "ack": {
                    "accepted": True,
                    "duplicate": True,
                    "op_id": rec.op_id,
                    "job_id": rec.job_id,
                    "outcome": rec.outcome,
                },
            }

        # Validate run_step completion against committed CAS uploads and exit_code invariants.
        if rec.op == "run_step":
            raw_exit_val = comp.result.data.get("exit_code")
            if comp.result.ok and (
                raw_exit_val is not None and (isinstance(raw_exit_val, bool) or raw_exit_val != 0)
            ):
                raise MeshOperationError(
                    f"Successful run_step completion for op_id {comp.op_id!r} cannot report "
                    f"non-zero exit_code {raw_exit_val!r}",
                    code="invalid_completion",
                    http_status=400,
                    op_id=comp.op_id,
                )
            requested_output = rec.request_dict.get("params", {}).get("output_artifact")
            reported_aid = comp.result.data.get("artifact_id")
            if comp.result.ok:
                if requested_output is not None:
                    if rec.uploaded_artifact_id is None:
                        raise MeshOperationError(
                            f"Successful run_step op_id {comp.op_id!r} requested output_artifact "
                            f"{requested_output!r} but no CAS upload was committed",
                            code="invalid_completion",
                            http_status=400,
                            op_id=comp.op_id,
                        )
                    if reported_aid != rec.uploaded_artifact_id:
                        raise MeshOperationError(
                            f"Completion artifact_id {reported_aid!r} for op_id {comp.op_id!r} "
                            f"does not match committed CAS upload {rec.uploaded_artifact_id!r}",
                            code="invalid_completion",
                            http_status=400,
                            op_id=comp.op_id,
                        )
                elif reported_aid is not None or rec.uploaded_artifact_id is not None:
                    raise MeshOperationError(
                        f"Unexpected artifact_id {reported_aid!r} on run_step op_id "
                        f"{comp.op_id!r} without requested output_artifact",
                        code="invalid_completion",
                        http_status=400,
                        op_id=comp.op_id,
                    )

        now = time.monotonic()
        queue_ms = rec.timings_ms.get("queue_ms")
        exec_ms = comp.exec_ms
        total_ms: float | None = None
        ack_ms: float | None = None
        if rec.accepted_mono is not None and rec.dispatched_mono is not None:
            raw_total = round(max(0.0, (now - rec.accepted_mono) * 1000.0), 3)
            total_ms = raw_total if raw_total <= MAX_TIMING_MS else None
            if exec_ms is not None:
                # Residual delivery + worker scheduling + ack overhead on broker's monotonic clock.
                raw_ack = round(max(0.0, (now - rec.dispatched_mono) * 1000.0 - exec_ms), 3)
                ack_ms = raw_ack if raw_ack <= MAX_TIMING_MS else None

        validated_timings = validate_mesh_timings(
            {
                "queue_ms": queue_ms,
                "exec_ms": exec_ms,
                "ack_ms": ack_ms,
                "total_ms": total_ms,
            }
        )

        png_bytes = (
            decode_and_validate_mesh_png(comp.result.png_b64)
            if comp.result.png_b64 is not None
            else None
        )
        pruned: list[_OpRecord] = []
        try:
            with self._edit_ops_unlocked(protect_op_id=rec.op_id) as track:
                track(rec)
                if png_bytes is not None:
                    self._store_frame_unlocked(rec.op_id, png_bytes)
                    self._frame_seq += 1
                    rec.frame_seq = self._frame_seq
                    rec.frame_stored = True
                    pruned = self._plan_frame_pruning_unlocked(protect_op_id=rec.op_id)
                    for victim in pruned:
                        track(victim)
                        victim.frame_stored = False
                rec.state = comp.result.outcome
                rec.outcome = comp.result.outcome
                rec.result_ok = comp.result.ok
                rec.detail = sanitize_detail(comp.result.detail)
                rec.data = sanitize_json_data(dict(comp.result.data))
                rec.error = comp.result.error
                rec.error_type = comp.result.error_type
                rec.timings_ms = validated_timings
                receipt_aid, receipt_kind, receipt_exit, receipt_rev, receipt_step = (
                    self._extract_receipt_fields(rec.data)
                )
                self._session_receipts[node_id] = _SessionReceipt(
                    node_id=node_id,
                    op_id=rec.op_id,
                    job_id=comp.job_id,
                    op=rec.op,
                    request_digest=rec.request_digest,
                    enrollment_id=rec.enrollment_id,
                    session_id=session_id,
                    lease_generation=lease_gen,
                    outcome=comp.result.outcome,
                    artifact_id=receipt_aid,
                    artifact_kind=receipt_kind,
                    exit_code=receipt_exit,
                    source_rev=receipt_rev,
                    step_kind=receipt_step,
                )
        except _PostReplaceFsyncError:
            # The replaced journal might survive a crash. Keep both generations
            # of frames until a subsequent directory sync confirms the new one.
            self._pending_frame_cleanup.update(v.op_id for v in pruned)
            raise
        except BaseException:
            if png_bytes is not None and not self.frames_dir.is_symlink():
                with contextlib.suppress(OSError):
                    self._frame_path(rec.op_id).unlink(missing_ok=True)
            raise

        self._pending_frame_cleanup.update(v.op_id for v in pruned)
        self._cleanup_frames_unlocked()
        return {
            "ok": True,
            "action": "complete",
            "ack": {
                "accepted": True,
                "duplicate": False,
                "op_id": rec.op_id,
                "job_id": rec.job_id,
                "outcome": rec.outcome,
            },
        }

    def poll(self, token: str, payload: Mapping[str, Any]) -> dict[str, Any] | None:
        """Authenticate a worker poll (``establish``, ``heartbeat``, ``complete``, ``lease``)."""
        with self._cond:
            if self._closed:
                return None
            node_id = self._authenticate_unlocked(token)
            if node_id is None:
                return None
            if not isinstance(payload, Mapping):
                raise FabricError("Mesh poll payload must be a JSON object")
            validate_mesh_protocol_version(payload.get("protocol_version"))

            action = payload.get("action")
            if not isinstance(action, str) or action not in VALID_MESH_POLL_ACTIONS:
                raise MeshOperationError(
                    f"Invalid mesh poll action {action!r}",
                    code="invalid_action",
                    http_status=400,
                )

            self._recover_ops_unlocked()
            entry = self._nodes[node_id]
            enrolled_digest = entry.digest
            enrolled_id = entry.enrollment_id

            if action == "establish":
                return self._handle_establish_unlocked(entry, node_id, payload)

            session_id, lease_gen = self._require_active_lease_unlocked(entry, node_id, payload)
            # Worker authenticated with its issued key & active lease -> wipe any pair recovery.
            self._pending_pair_recoveries.pop(node_id, None)

            if action == "handoff":
                run = self._load_handoff(payload.get("request"))
                if run.data["request"]["node_id"] != node_id:
                    reject("node_mismatch")
                run.authorize("worker", payload.get("credential"))
                entry.last_seen = time.monotonic()
                return run.exchange(dict(payload))

            if action == "heartbeat":
                self._update_manifest_unlocked(entry, payload.get("manifest"), node_id)
                entry.last_seen = time.monotonic()
                return {
                    "ok": True,
                    "action": "heartbeat",
                    "node_id": node_id,
                    "lease_generation": lease_gen,
                }

            if action == "complete":
                return self._handle_complete_unlocked(
                    entry, node_id, session_id, lease_gen, payload
                )

            # action == "lease"
            self._update_manifest_unlocked(entry, payload.get("manifest"), node_id)
            now = time.monotonic()
            entry.last_seen = now

            # A synchronous worker can retry after a transport timeout while the
            # previous request is still waiting. Only the newest poll may dispatch.
            poll_id = object()
            if entry.active_poll is not None:
                self._cond.notify_all()
            entry.active_poll = poll_id
            with self._edit_ops_unlocked() as track:
                self._session_receipts.pop(node_id, None)
                for rec in self._ops.values():
                    if (
                        rec.state != "dispatched"
                        or rec.node_id != node_id
                        or rec.enrollment_id != enrolled_id
                        or rec.session_id != session_id
                        or rec.lease_generation != lease_gen
                    ):
                        continue
                    # A subsequent idle poll after dispatch means the lease was lost.
                    track(rec)
                    rec.state = rec.outcome = "uncertain"
                    rec.result_ok = False
                    rec.detail = rec.error = (
                        "Worker polled idle for a new lease without acknowledging previously "
                        "dispatched operation; outcome is uncertain."
                    )
                    rec.error_type = "MeshOperationError"

            self._expire_queued_ops_unlocked(node_id, now)

            def _should_wake() -> bool:
                if self._closed or entry.active_poll is not poll_id:
                    return True
                cur = self._nodes.get(node_id)
                if (
                    cur is None
                    or not secrets.compare_digest(cur.digest, enrolled_digest)
                    or cur.enrollment_id != enrolled_id
                    or cur.session_id != session_id
                    or cur.lease_generation != lease_gen
                ):
                    return True
                now_inner = time.monotonic()
                return any(
                    rec.node_id == node_id
                    and rec.state == "queued"
                    and (rec.queue_deadline_mono is None or now_inner < rec.queue_deadline_mono)
                    for rec in self._ops.values()
                )

            self._cond.wait_for(_should_wake, timeout=MESH_POLL_SECONDS)
            if self._closed:
                return None
            current = self._nodes.get(node_id)
            if (
                current is None
                or not secrets.compare_digest(current.digest, enrolled_digest)
                or current.enrollment_id != enrolled_id
            ):
                return None
            if current.session_id != session_id or current.lease_generation != lease_gen:
                raise MeshOperationError(
                    f"Worker lease for {node_id!r} was superseded while polling",
                    code="stale_lease",
                    http_status=409,
                )

            if current.active_poll is not poll_id:
                return {"ok": True, "action": "lease"}
            current.active_poll = None
            self._recover_ops_unlocked()
            now_after = time.monotonic()
            current.last_seen = now_after
            self._expire_queued_ops_unlocked(node_id, now_after)

            queued_candidates = sorted(
                (
                    rec
                    for rec in self._ops.values()
                    if rec.node_id == node_id
                    and rec.state == "queued"
                    and (rec.queue_deadline_mono is None or now_after < rec.queue_deadline_mono)
                ),
                key=lambda r: r.created_seq,
            )
            if not queued_candidates:
                return {"ok": True, "action": "lease"}

            chosen: _OpRecord | None = None
            with self._edit_ops_unlocked() as track:
                for cand in queued_candidates:
                    incompat_reason: str | None = None
                    if cand.op == "install_app" and "cas-install" not in current.mesh_features:
                        incompat_reason = (
                            f"Mesh node {node_id!r} session no longer advertises 'cas-install'"
                        )
                    elif cand.op == "run_step":
                        if "run-step" not in current.mesh_features:
                            incompat_reason = (
                                f"Mesh node {node_id!r} session no longer advertises 'run-step'"
                            )
                        else:
                            raw_step_kind = cand.request_dict.get("params", {}).get("step_kind", "")
                            try:
                                check_mandatory_step_provenance(
                                    raw_step_kind,
                                    current.provenance,
                                )
                                requested_step = StepKind(raw_step_kind)
                            except (MeshOperationError, ValueError) as exc:
                                incompat_reason = str(exc)
                            else:
                                supported_steps = (
                                    current.manifest.supported_steps
                                    if current.manifest is not None
                                    else ()
                                )
                                if requested_step not in supported_steps:
                                    supported = ", ".join(s.value for s in supported_steps)
                                    incompat_reason = (
                                        f"Mesh node {node_id!r} session does not advertise support "
                                        f"for step {requested_step.value!r} "
                                        f"(supported steps: {supported or 'none'})"
                                    )
                    if incompat_reason is not None:
                        track(cand)
                        cand.state = "failed"
                        cand.outcome = "failed"
                        cand.result_ok = False
                        cand.detail = incompat_reason
                        cand.error = incompat_reason
                        cand.error_type = "MeshOperationError"
                        continue
                    chosen = cand
                    break

            if chosen is None:
                return {"ok": True, "action": "lease"}
            job_id = secrets.token_hex(16)
            raw_queue_ms = (
                round(max(0.0, (now_after - chosen.accepted_mono) * 1000.0), 3)
                if chosen.accepted_mono is not None
                else None
            )
            queue_ms = (
                raw_queue_ms if raw_queue_ms is not None and raw_queue_ms <= MAX_TIMING_MS else None
            )
            with self._edit_ops_unlocked() as track:
                track(chosen)
                chosen.state = "dispatched"
                chosen.job_id = job_id
                chosen.session_id = session_id
                chosen.lease_generation = lease_gen
                chosen.dispatched_mono = now_after
                chosen.timings_ms = validate_mesh_timings(
                    {
                        "queue_ms": queue_ms,
                        "exec_ms": None,
                        "ack_ms": None,
                        "total_ms": None,
                    }
                )
            return {
                "ok": True,
                "action": "lease",
                "job_id": job_id,
                "op_id": chosen.op_id,
                "enrollment_id": enrolled_id,
                "lease_generation": lease_gen,
                "request_digest": chosen.request_digest,
                "job": dict(chosen.request_dict),
            }

    def authorize_worker_artifact_download(
        self,
        token: str,
        *,
        session_id: str,
        lease_generation: int,
        op_id: str,
        artifact_id: str,
    ) -> str:
        """Authorize a worker to download ``artifact_id`` strictly for its active dispatched op."""
        clean_session = validate_session_id(session_id)
        clean_gen = validate_lease_generation(lease_generation)
        clean_op_id = validate_op_id(op_id)
        clean_aid = validate_cas_artifact_id(artifact_id)
        with self._cond:
            if self._closed:
                raise MeshOperationError(
                    "Mesh broker is closed",
                    code="broker_restarting",
                    http_status=503,
                    op_id=clean_op_id,
                )
            node_id = self._authenticate_unlocked(token)
            if node_id is None:
                raise MeshOperationError(
                    "Invalid or revoked mesh worker credential",
                    code="worker_rejected",
                    http_status=401,
                    op_id=clean_op_id,
                )
            entry = self._nodes[node_id]
            if entry.session_id != clean_session or entry.lease_generation != clean_gen:
                raise MeshOperationError(
                    f"Stale worker lease for {node_id!r}",
                    code="stale_lease",
                    http_status=409,
                    op_id=clean_op_id,
                )
            rec = self._ops.get(clean_op_id)
            if (
                rec is None
                or rec.state != "dispatched"
                or rec.node_id != node_id
                or rec.enrollment_id != entry.enrollment_id
                or rec.session_id != clean_session
                or rec.lease_generation != clean_gen
                or rec.op != "install_app"
                or rec.request_dict.get("params", {}).get("artifact_id") != clean_aid
            ):
                raise MeshOperationError(
                    f"Worker {node_id!r} is not authorized to download artifact {clean_aid!r} "
                    f"for op {clean_op_id!r}",
                    code="artifact_forbidden",
                    http_status=403,
                    op_id=clean_op_id,
                )
            entry.last_seen = time.monotonic()
            return node_id

    def begin_worker_artifact_upload(
        self,
        token: str,
        *,
        session_id: str,
        lease_generation: int,
        op_id: str,
        artifact_id: str,
    ) -> str:
        """Reserve a single-artifact CAS upload slot for an active dispatched ``run_step`` op."""
        clean_session = validate_session_id(session_id)
        clean_gen = validate_lease_generation(lease_generation)
        clean_op_id = validate_op_id(op_id)
        clean_aid = validate_cas_artifact_id(artifact_id)
        with self._cond:
            if self._closed:
                raise MeshOperationError(
                    "Mesh broker is closed",
                    code="broker_restarting",
                    http_status=503,
                    op_id=clean_op_id,
                )
            node_id = self._authenticate_unlocked(token)
            if node_id is None:
                raise MeshOperationError(
                    "Invalid or revoked mesh worker credential",
                    code="worker_rejected",
                    http_status=401,
                    op_id=clean_op_id,
                )
            entry = self._nodes[node_id]
            if entry.session_id != clean_session or entry.lease_generation != clean_gen:
                raise MeshOperationError(
                    f"Stale worker lease for {node_id!r}",
                    code="stale_lease",
                    http_status=409,
                    op_id=clean_op_id,
                )
            rec = self._ops.get(clean_op_id)
            if (
                rec is None
                or rec.state != "dispatched"
                or rec.node_id != node_id
                or rec.enrollment_id != entry.enrollment_id
                or rec.session_id != clean_session
                or rec.lease_generation != clean_gen
                or rec.op != "run_step"
                or rec.request_dict.get("params", {}).get("output_artifact") is None
            ):
                raise MeshOperationError(
                    f"Worker {node_id!r} is not authorized to upload artifact {clean_aid!r} "
                    f"for op {clean_op_id!r}",
                    code="artifact_forbidden",
                    http_status=403,
                    op_id=clean_op_id,
                )
            if clean_op_id in self._in_flight_artifact_uploads:
                raise MeshOperationError(
                    f"Artifact upload already in progress for op {clean_op_id!r}",
                    code="artifact_upload_in_progress",
                    http_status=409,
                    op_id=clean_op_id,
                )
            if rec.uploaded_artifact_id is not None and rec.uploaded_artifact_id != clean_aid:
                raise MeshOperationError(
                    f"Operation {clean_op_id!r} already uploaded artifact "
                    f"{rec.uploaded_artifact_id!r}; at most one output artifact per op is allowed",
                    code="artifact_upload_limit",
                    http_status=409,
                    op_id=clean_op_id,
                )
            self._in_flight_artifact_uploads.add(clean_op_id)
            entry.last_seen = time.monotonic()
            return node_id

    def finish_worker_artifact_upload(
        self,
        *,
        op_id: str,
        committed_artifact_id: str | None,
        token: str | None = None,
        session_id: str | None = None,
        lease_generation: int | None = None,
    ) -> None:
        """Release the upload slot and durably commit ``uploaded_artifact_id`` if still active.

        When ``committed_artifact_id`` is provided, fails closed with a structured
        :class:`MeshOperationError` if the broker is closed, the worker credential was
        revoked, the lease was superseded, or the operation is no longer dispatched.
        Idempotent retries of the same committed artifact under the active lease succeed.
        """
        clean_op_id = validate_op_id(op_id)
        clean_aid = (
            validate_cas_artifact_id(committed_artifact_id)
            if committed_artifact_id is not None
            else None
        )
        clean_session = validate_session_id(session_id) if session_id is not None else None
        clean_gen = (
            validate_lease_generation(lease_generation) if lease_generation is not None else None
        )
        with self._cond:
            self._in_flight_artifact_uploads.discard(clean_op_id)
            if clean_aid is None:
                return
            if self._closed:
                raise MeshOperationError(
                    "Mesh broker is closed; artifact upload was not committed",
                    code="broker_restarting",
                    http_status=503,
                    op_id=clean_op_id,
                )
            auth_node_id: str | None = None
            if token is not None:
                auth_node_id = self._authenticate_unlocked(token)
                if auth_node_id is None:
                    raise MeshOperationError(
                        "Worker credential revoked during artifact upload",
                        code="worker_rejected",
                        http_status=401,
                        op_id=clean_op_id,
                    )
            rec = self._ops.get(clean_op_id)
            if rec is None:
                raise MeshOperationError(
                    f"Operation {clean_op_id!r} is no longer active; artifact upload was not "
                    "committed",
                    code="op_not_active",
                    http_status=409,
                    op_id=clean_op_id,
                )
            if auth_node_id is not None and auth_node_id != rec.node_id:
                raise MeshOperationError(
                    "Worker credential does not match operation owner during artifact upload",
                    code="worker_rejected",
                    http_status=401,
                    op_id=clean_op_id,
                )
            entry = self._nodes.get(rec.node_id)
            if entry is None or entry.enrollment_id != rec.enrollment_id:
                raise MeshOperationError(
                    f"Mesh node {rec.node_id!r} was revoked or re-enrolled during artifact upload",
                    code="worker_rejected",
                    http_status=401,
                    op_id=clean_op_id,
                )
            if (clean_session is not None and entry.session_id != clean_session) or (
                clean_gen is not None and entry.lease_generation != clean_gen
            ):
                raise MeshOperationError(
                    f"Worker lease for {rec.node_id!r} was superseded during artifact upload",
                    code="stale_lease",
                    http_status=409,
                    op_id=clean_op_id,
                )
            if rec.is_terminal or rec.state != "dispatched":
                raise MeshOperationError(
                    f"Operation {clean_op_id!r} is no longer active (state={rec.state!r}); "
                    "artifact upload was not committed",
                    code="op_not_active",
                    http_status=409,
                    op_id=clean_op_id,
                )
            if (clean_session is not None and rec.session_id != clean_session) or (
                clean_gen is not None and rec.lease_generation != clean_gen
            ):
                raise MeshOperationError(
                    f"Operation {clean_op_id!r} lease was superseded during artifact upload",
                    code="stale_lease",
                    http_status=409,
                    op_id=clean_op_id,
                )
            if rec.uploaded_artifact_id is not None and rec.uploaded_artifact_id != clean_aid:
                raise MeshOperationError(
                    f"Operation {clean_op_id!r} already committed artifact "
                    f"{rec.uploaded_artifact_id!r}; refusing conflicting upload {clean_aid!r}",
                    code="artifact_upload_limit",
                    http_status=409,
                    op_id=clean_op_id,
                )
            if rec.uploaded_artifact_id != clean_aid:
                with self._edit_ops_unlocked() as track:
                    track(rec)
                    rec.uploaded_artifact_id = clean_aid
            elif self._ops_dir_fsync_needed:
                self._sync_ops_dir_unlocked()
            entry.last_seen = time.monotonic()

    def close(self) -> None:
        """Close the broker, unblocking all waiters and releasing its lock."""
        with self._cond:
            self._closed = True
            self._codes.clear()
            self._pending_pair_recoveries.clear()
            self._in_flight_artifact_uploads.clear()
            self._cond.notify_all()
            self._release_broker_lock()


__all__ = [
    "MAX_ACTIVE_JOIN_CODES",
    "MAX_REGISTRY_BYTES",
    "MESH_OPS_SCHEMA_VERSION",
    "MESH_REGISTRY_SCHEMA_VERSION",
    "MeshBroker",
]
