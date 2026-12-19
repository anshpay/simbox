"""Outbound heterogeneous mesh worker daemon powering ``simbox join``."""

from __future__ import annotations

import base64
import contextlib
import errno
import fcntl
import hashlib
import http.client
import io
import json
import logging
import os
import secrets
import select
import shutil
import socket
import ssl
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from simbox._png import parse_and_validate_png_bytes
from simbox.core.fs import atomic_write_bytes, atomic_write_json, read_bounded_regular_bytes
from simbox.core.net import read_bounded_stream
from simbox.core.subproc import run_process_group_bounded
from simbox.core.validate import has_control_chars, has_surrogates, strict_json_loads
from simbox.errors import FabricError, SimboxError, SubprocessError
from simbox.fabric.artifacts import ArtifactStore
from simbox.fabric.cas_transfer import (
    MAX_CAS_WIRE_BYTES,
    ArtifactTransferLimit,
    ArtifactUnavailable,
    materialize_artifact_for_install,
    pack_artifact_archive,
    unpack_and_import_artifact_archive,
    validate_cas_artifact_id,
)
from simbox.fabric.drivers import build_default_registry
from simbox.fabric.handoff import digest, reject, synthetic_seed, validate_request
from simbox.fabric.mesh_protocol import (
    DEFAULT_EXEC_TIMEOUT_SECONDS,
    DEFAULT_INSTALL_EXEC_TIMEOUT_SECONDS,
    MAX_MESH_BODY_BYTES,
    MAX_MESH_FRAME_BYTES,
    MAX_MESH_TIMEOUT_SECONDS,
    MAX_OPS_JOURNAL_BYTES,
    MAX_STEP_LOG_BYTES,
    MAX_WORKER_OPS,
    MESH_OFFLINE_SECONDS,
    MESH_PROTOCOL_VERSION,
    VALID_MESH_OPS,
    MeshJobRequest,
    MeshJobResult,
    MeshOperationError,
    check_mandatory_step_provenance,
    decode_and_validate_mesh_png,
    normalize_console_origin,
    normalize_remote_manifest,
    sanitize_optional_timing_ms,
    validate_console_origin,
    validate_enrollment_id,
    validate_exec_timeout,
    validate_job_id,
    validate_join_code,
    validate_lease_generation,
    validate_mesh_features,
    validate_mesh_labels,
    validate_mesh_outcome,
    validate_mesh_timeout,
    validate_op_id,
    validate_relative_exec_path,
    validate_request_digest,
    validate_session_id,
    validate_step_command,
    validate_step_env,
    validate_worker_token,
    verify_git_source_rev,
)
from simbox.fabric.models import (
    ArtifactManifest,
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    NodeCapabilityManifest,
    NodeStatus,
    StepKind,
    validate_fabric_slug,
)
from simbox.fabric.protocol import (
    BootPinUnsupported,
    DriverRegistry,
    SimboxDriver,
    call_driver_boot_device,
    call_driver_stop_device,
    host_cpu_cores,
    host_memory_gb,
    merge_labels,
    normalize_host_arch,
    normalize_host_os,
    sanitize_json_data,
    sanitize_single_line,
    sanitize_warning,
    utc_now_iso,
)
from simbox.paths import SimboxPaths

logger = logging.getLogger(__name__)

WORKER_JOURNAL_SCHEMA_VERSION = 1
_DEFAULT_EXCHANGE_TIMEOUT = 15.0
_MAX_RESPONSE_BYTES = 256 * 1024
_MAX_CREDENTIAL_BYTES = 64 * 1024
_MAX_BACKOFF_SECONDS = 30.0
_DEFAULT_HEARTBEAT_INTERVAL = max(1.0, min(5.0, MESH_OFFLINE_SECONDS / 3.0))
_VALID_MESH_ROUTES: frozenset[str] = frozenset({"pair", "poll"})
_BACKEND_PREFERENCE: tuple[BackendKind, ...] = (
    BackendKind.MAC_NATIVE,
    BackendKind.LINUX_X86SIM,
    BackendKind.LINUX_KVM_VM,
    BackendKind.ANDROID,
    BackendKind.MAC_TART_VM,
    BackendKind.PHYSICAL_IOS,
)
_BACKEND_RANK: dict[BackendKind, int] = {b: i for i, b in enumerate(_BACKEND_PREFERENCE)}
_JOURNAL_STATES: frozenset[str] = frozenset({"running", "completed", "failed", "uncertain"})
_CAS_STREAM_CHUNK_BYTES = 64 * 1024
_ALLOWED_REMOTE_TOOLS: frozenset[str] = frozenset(
    {"swift", "xcodebuild", "xcrun", "xtool", "simbox", "gradle"}
)
_SAFE_PASSTHROUGH_ENV_EXACT: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "TMPDIR",
        "TEMP",
        "TMP",
        "TERM",
        "DEVELOPER_DIR",
        "ANDROID_HOME",
        "ANDROID_SDK_ROOT",
        "JAVA_HOME",
    }
)
_SAFE_PASSTHROUGH_ENV_PREFIXES: tuple[str, ...] = ("XDG_", "SWIFT_")
_SENSITIVE_ENV_SUBSTRINGS: tuple[str, ...] = ("TOKEN", "SECRET", "PASSWORD", "PASSWD", "API_KEY")


_NON_INSTALLABLE_BACKENDS: frozenset[BackendKind] = frozenset({BackendKind.MAC_TART_VM})


def compute_worker_mesh_features(
    *,
    allow_remote_exec: bool = False,
    exec_root: Path | None = None,
    backend: BackendKind | None = None,
) -> tuple[str, ...]:
    """Return canonical mesh feature flags advertised by this worker.

    Omits ``cas-install`` for backends whose ``install_app()`` is unsupported
    (such as ``mac-tart-vm``).
    """
    features: list[str] = []
    if backend is None or backend not in _NON_INSTALLABLE_BACKENDS:
        features.append("cas-install")
    if allow_remote_exec and exec_root is not None:
        features.append("run-step")
    return validate_mesh_features(features)


class MeshWorkerRejected(MeshOperationError):
    """Console rejected the join code or worker credential (HTTP 401); stop retrying."""

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message, code="worker_rejected", http_status=401, hint=hint)


class MeshUploadRejected(MeshOperationError):
    """Console or proxy rejected payload size (HTTP 413); degrade result and resume polling."""

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message, code="upload_too_large", http_status=413, hint=hint)


class MeshLeaseSuperseded(MeshOperationError):
    """Console rejected a superseded worker session or lease generation (HTTP 409 stale_lease)."""

    def __init__(self, message: str, *, hint: str | None = None) -> None:
        super().__init__(message, code="stale_lease", http_status=409, hint=hint)


def _fsync_dir_strict(directory: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    fd = os.open(directory, flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _sanitize_worker_labels(labels: Sequence[object]) -> tuple[str, ...]:
    """Validate mesh labels and strip ``local`` so remote nodes never suppress ``remote``."""
    return tuple(lbl for lbl in validate_mesh_labels(labels) if lbl.strip().lower() != "local")


def worker_journal_dir(paths: SimboxPaths) -> Path:
    """Return the dedicated directory for worker operation journals (separate from credentials)."""
    return paths.home / "mesh" / "worker-ops"


def worker_journal_path(paths: SimboxPaths, node_id: str) -> Path:
    """Return the persisted ``0o600`` operation journal path for ``node_id``."""
    return worker_journal_dir(paths) / f"{validate_fabric_slug(node_id, 'node_id')}.json"


class _WorkerPostReplaceFsyncError(MeshOperationError):
    """Raised when worker journal replacement succeeded on disk before dir fsync failed."""


@dataclass
class _WorkerOpEntry:
    op_id: str
    job_id: str
    op: str
    request_digest: str
    session_id: str
    lease_generation: int
    state: str
    acked: bool
    seq: int
    exec_ms: float | None = None
    result_ok: bool | None = None
    outcome: str | None = None
    detail: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    error_type: str | None = None
    frame_stored: bool = False
    compacted: bool = False
    delivery_abandoned: bool = False
    artifact_upload_pending: bool = False

    def to_persisted_dict(self) -> dict[str, Any]:
        return {
            "op_id": self.op_id,
            "job_id": self.job_id,
            "op": self.op,
            "request_digest": self.request_digest,
            "session_id": self.session_id,
            "lease_generation": self.lease_generation,
            "state": self.state,
            "acked": self.acked,
            "seq": self.seq,
            "exec_ms": self.exec_ms,
            "result_ok": self.result_ok,
            "outcome": self.outcome,
            "detail": self.detail,
            "data": sanitize_json_data(self.data),
            "error": self.error,
            "error_type": self.error_type,
            "frame_stored": self.frame_stored,
            "compacted": self.compacted,
            "delivery_abandoned": self.delivery_abandoned,
            "artifact_upload_pending": self.artifact_upload_pending,
        }


class WorkerOpJournal:
    """Exclusive, crash-safe local operation journal for one enrolled mesh worker.

    Stored under ``<SIMBOX_HOME>/mesh/worker-ops/<node_id>.json`` (never under
    ``mesh/worker-*.json`` so it cannot collide with saved worker credentials).
    Bound to ``(origin, node_id, enrollment_id)`` so re-pairing never replays another
    enrollment's outcomes.
    """

    def __init__(
        self,
        paths: SimboxPaths,
        *,
        origin: str,
        node_id: str,
        enrollment_id: str | None = None,
    ) -> None:
        self.paths = paths
        self.origin = normalize_console_origin(origin)
        self.node_id = validate_fabric_slug(node_id, "node_id")
        self.enrollment_id = (
            validate_enrollment_id(enrollment_id) if enrollment_id is not None else None
        )
        self.dir_path = worker_journal_dir(paths)
        self.journal_path = worker_journal_path(paths, self.node_id)
        self.frames_dir = self.dir_path / "frames"
        self.lock_path = self.dir_path / f"{self.node_id}.lock"
        self._lock_fd: int | None = None
        self._entries: dict[str, _WorkerOpEntry] = {}
        self._seq = 0
        self.last_lease_generation: int | None = None
        self.pending_session_id: str | None = None

        try:
            self._acquire_lock()
            self._load()
        except BaseException:
            self.close()
            raise

    def __del__(self) -> None:
        with contextlib.suppress(Exception):
            self.close()

    def _ensure_dir(self) -> None:
        mesh_dir = self.paths.home / "mesh"
        mesh_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(mesh_dir, 0o700)
        if self.dir_path.is_symlink():
            raise FabricError(f"Refusing symlinked worker journal directory {self.dir_path}")
        self.dir_path.mkdir(mode=0o700, exist_ok=True)
        os.chmod(self.dir_path, 0o700)

    def _acquire_lock(self) -> None:
        self._ensure_dir()
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        fd = -1
        try:
            fd = os.open(self.lock_path, flags, 0o600)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise FabricError(f"Refusing non-regular worker lock file {self.lock_path}")
            os.chmod(self.lock_path, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self._lock_fd = fd
            fd = -1
        except BlockingIOError as exc:
            raise MeshOperationError(
                f"Another Simbox mesh worker already owns local journal {self.journal_path}",
                code="worker_locked",
                http_status=409,
                hint="Stop the other 'simbox join' process for this node before starting another.",
            ) from exc
        except OSError as exc:
            raise FabricError(f"Failed to acquire worker journal lock: {exc}") from exc
        finally:
            if fd != -1:
                with contextlib.suppress(OSError):
                    os.close(fd)

    def close(self) -> None:
        fd = self._lock_fd
        self._lock_fd = None
        if fd is not None:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(fd)

    def _frame_path(self, op_id: str) -> Path:
        return self.frames_dir / self.node_id / f"{validate_op_id(op_id)}.png"

    def _load(self) -> None:
        try:
            raw = read_bounded_regular_bytes(self.journal_path, MAX_OPS_JOURNAL_BYTES)
        except FileNotFoundError:
            return
        except OSError as exc:
            raise MeshOperationError(
                f"Failed to read worker journal {self.journal_path}: {exc}",
                code="journal_unavailable",
                http_status=507,
            ) from exc

        try:
            parsed = strict_json_loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise MeshOperationError(
                f"Corrupt worker journal {self.journal_path}: {exc}",
                code="journal_unavailable",
                http_status=507,
            ) from exc

        if not isinstance(parsed, Mapping):
            raise MeshOperationError(
                f"Corrupt worker journal {self.journal_path}: expected object",
                code="journal_unavailable",
                http_status=507,
            )
        if parsed.get("schema_version") != WORKER_JOURNAL_SCHEMA_VERSION:
            raise MeshOperationError(
                f"Unsupported worker journal schema_version {parsed.get('schema_version')!r}",
                code="journal_unavailable",
                http_status=507,
            )

        saved_origin = parsed.get("origin")
        saved_node = parsed.get("node_id")
        saved_enrollment = parsed.get("enrollment_id")
        if saved_node != self.node_id:
            raise MeshOperationError(
                f"Worker journal node_id mismatch ({saved_node!r} != {self.node_id!r})",
                code="journal_unavailable",
                http_status=507,
            )
        # If worker was re-paired to a different console origin or enrollment_id,
        # isolate cleanly so prior enrollment results can never be replayed.
        if saved_origin != self.origin or (
            self.enrollment_id is not None
            and saved_enrollment is not None
            and saved_enrollment != self.enrollment_id
        ):
            self._entries.clear()
            self._seq = 0
            self.last_lease_generation = None
            self.pending_session_id = None
            return
        if self.enrollment_id is None and isinstance(saved_enrollment, str):
            self.enrollment_id = validate_enrollment_id(saved_enrollment)
        saved_gen = parsed.get("last_lease_generation")
        if saved_gen is not None:
            self.last_lease_generation = validate_lease_generation(
                saved_gen, field_name="last_lease_generation"
            )
        saved_pending_sess = parsed.get("pending_session_id")
        if saved_pending_sess is not None:
            self.pending_session_id = validate_session_id(saved_pending_sess)

        raw_entries = parsed.get("entries", {})
        if not isinstance(raw_entries, Mapping) or len(raw_entries) > MAX_WORKER_OPS:
            raise MeshOperationError(
                f"Invalid worker journal entries in {self.journal_path}",
                code="journal_unavailable",
                http_status=507,
            )

        loaded: dict[str, _WorkerOpEntry] = {}
        max_seq = 0
        max_entry_gen: int | None = None
        for raw_id, item in raw_entries.items():
            if not isinstance(item, Mapping):
                raise MeshOperationError(
                    f"Corrupt worker journal entry {raw_id!r}",
                    code="journal_unavailable",
                    http_status=507,
                )
            op_id = validate_op_id(raw_id)
            state = item.get("state")
            if not isinstance(state, str) or state not in _JOURNAL_STATES:
                raise MeshOperationError(
                    f"Invalid worker journal state {state!r} for {op_id!r}",
                    code="journal_unavailable",
                    http_status=507,
                )
            op = item.get("op")
            if not isinstance(op, str) or op not in VALID_MESH_OPS:
                raise MeshOperationError(
                    f"Invalid worker journal op {op!r} for {op_id!r}",
                    code="journal_unavailable",
                    http_status=507,
                )
            seq = item.get("seq", 0)
            if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
                raise MeshOperationError(
                    f"Invalid worker journal seq for {op_id!r}",
                    code="journal_unavailable",
                    http_status=507,
                )
            acked = item.get("acked", False)
            if not isinstance(acked, bool):
                raise MeshOperationError(
                    f"Invalid worker journal acked flag for {op_id!r}",
                    code="journal_unavailable",
                    http_status=507,
                )
            exec_ms_raw = item.get("exec_ms")
            if exec_ms_raw is not None and (
                isinstance(exec_ms_raw, bool) or not isinstance(exec_ms_raw, (int, float))
            ):
                raise MeshOperationError(
                    f"Invalid worker journal exec_ms for {op_id!r}",
                    code="journal_unavailable",
                    http_status=507,
                )
            clean_exec_ms = sanitize_optional_timing_ms(exec_ms_raw)
            entry_gen = validate_lease_generation(item.get("lease_generation"))
            raw_outcome = item.get("outcome")
            loaded[op_id] = _WorkerOpEntry(
                op_id=op_id,
                job_id=validate_job_id(item.get("job_id")),
                op=op,
                request_digest=validate_request_digest(item.get("request_digest")),
                session_id=validate_session_id(item.get("session_id")),
                lease_generation=entry_gen,
                state=state,
                acked=acked,
                seq=seq,
                exec_ms=clean_exec_ms,
                result_ok=(
                    item.get("result_ok") if isinstance(item.get("result_ok"), bool) else None
                ),
                outcome=validate_mesh_outcome(raw_outcome) if raw_outcome is not None else None,
                detail=item.get("detail", "") if isinstance(item.get("detail"), str) else "",
                data=(
                    sanitize_json_data(dict(item["data"]))
                    if isinstance(item.get("data"), Mapping)
                    else {}
                ),
                error=item.get("error") if isinstance(item.get("error"), str) else None,
                error_type=(
                    item.get("error_type") if isinstance(item.get("error_type"), str) else None
                ),
                frame_stored=bool(item.get("frame_stored", False)),
                compacted=bool(item.get("compacted", False)),
                delivery_abandoned=bool(item.get("delivery_abandoned", False)),
                artifact_upload_pending=bool(item.get("artifact_upload_pending", False)),
            )
            max_seq = max(max_seq, seq)
            max_entry_gen = entry_gen if max_entry_gen is None else max(max_entry_gen, entry_gen)
        self._entries = loaded
        self._seq = max_seq
        if self.last_lease_generation is None and max_entry_gen is not None:
            self.last_lease_generation = max_entry_gen
        elif max_entry_gen is not None and self.last_lease_generation is not None:
            self.last_lease_generation = max(self.last_lease_generation, max_entry_gen)

    def bind_enrollment(self, enrollment_id: str) -> None:
        clean_id = validate_enrollment_id(enrollment_id)
        if self.enrollment_id is not None and self.enrollment_id != clean_id:
            # Re-enrolled under a brand-new enrollment_id: discard prior enrollment history.
            for entry in self._entries.values():
                if entry.frame_stored:
                    with contextlib.suppress(OSError):
                        self._frame_path(entry.op_id).unlink(missing_ok=True)
            self._entries.clear()
            self._seq = 0
            self.last_lease_generation = None
            self.pending_session_id = None
            self.enrollment_id = clean_id
            self._save()
            return
        self.enrollment_id = clean_id

    def record_pending_session(self, session_id: str) -> None:
        """Persist establish session intent BEFORE contacting the broker for crash-safe retry."""
        clean_sess = validate_session_id(session_id)
        if self.pending_session_id == clean_sess and self.journal_path.exists():
            return
        self.pending_session_id = clean_sess
        self._save()

    def record_established(self, lease_generation: int) -> None:
        """Persist the latest established ``lease_generation`` and clear pending session intent."""
        clean_gen = validate_lease_generation(lease_generation)
        if (
            self.last_lease_generation == clean_gen
            and self.pending_session_id is None
            and self.journal_path.exists()
        ):
            return
        self.last_lease_generation = clean_gen
        self.pending_session_id = None
        self._save()

    def _save(self) -> None:
        self._ensure_dir()
        entries_copy = dict(self._entries)
        evicted_frames: list[str] = []

        def _evict_one_acked() -> bool:
            evictable = [
                e
                for e in entries_copy.values()
                if (e.acked or e.delivery_abandoned) and e.state != "running"
            ]
            if not evictable:
                return False
            oldest = min(evictable, key=lambda e: e.seq)
            del entries_copy[oldest.op_id]
            if oldest.frame_stored:
                evicted_frames.append(oldest.op_id)
            return True

        while len(entries_copy) > MAX_WORKER_OPS:
            if not _evict_one_acked():
                raise MeshOperationError(
                    f"Worker operation journal is full ({MAX_WORKER_OPS} active/unacked entries)",
                    code="journal_unavailable",
                    http_status=507,
                )

        while True:
            payload = {
                "schema_version": WORKER_JOURNAL_SCHEMA_VERSION,
                "origin": self.origin,
                "node_id": self.node_id,
                "enrollment_id": self.enrollment_id,
                "last_lease_generation": self.last_lease_generation,
                "pending_session_id": self.pending_session_id,
                "entries": {
                    op_id: entry.to_persisted_dict()
                    for op_id, entry in sorted(entries_copy.items())
                },
            }
            encoded_len = (
                len(json.dumps(payload, sort_keys=True, allow_nan=False).encode("utf-8")) + 1
            )
            if encoded_len <= MAX_OPS_JOURNAL_BYTES:
                break
            if not _evict_one_acked():
                raise MeshOperationError(
                    f"Worker operation journal exceeds {MAX_OPS_JOURNAL_BYTES} byte cap",
                    code="journal_unavailable",
                    http_status=507,
                )

        try:
            if os.path.lexists(self.journal_path) and not stat.S_ISREG(
                os.lstat(self.journal_path).st_mode
            ):
                raise MeshOperationError(
                    f"Refusing non-regular worker journal path {self.journal_path}",
                    code="journal_unavailable",
                    http_status=507,
                )
            atomic_write_json(self.journal_path, payload, indent=None, mode=0o600)
        except MeshOperationError:
            raise
        except OSError as exc:
            raise MeshOperationError(
                f"Failed to persist worker journal {self.journal_path}: {exc}",
                code="journal_unavailable",
                http_status=507,
            ) from exc

        # Journal file replacement already succeeded on disk; keep memory synchronized.
        self._entries = entries_copy
        try:
            _fsync_dir_strict(self.dir_path)
        except OSError as exc:
            raise _WorkerPostReplaceFsyncError(
                f"Failed to fsync worker journal directory {self.dir_path}: {exc}",
                code="journal_unavailable",
                http_status=507,
            ) from exc

        for op_id in evicted_frames:
            with contextlib.suppress(OSError):
                self._frame_path(op_id).unlink(missing_ok=True)

    def reconcile_startup(self) -> list[_WorkerOpEntry]:
        """Mark interrupted ``running`` entries ``uncertain`` and return unacked entries."""
        changed = False
        for entry in self._entries.values():
            if entry.state == "running":
                entry.state = "uncertain"
                entry.outcome = "uncertain"
                entry.result_ok = False
                entry.acked = False
                entry.detail = (
                    "Worker process restarted while operation was executing; inspect device "
                    "state before retrying."
                )
                entry.error = entry.detail
                entry.error_type = "MeshOperationError"
                changed = True
        if changed:
            self._save()
        # Only reclaim orphaned frames once the journal directory is verified durable.
        try:
            _fsync_dir_strict(self.dir_path)
        except OSError:
            return self.unacked_entries()
        self._reclaim_orphan_frames()
        return self.unacked_entries()

    def _reclaim_orphan_frames(self) -> None:
        if self.frames_dir.is_symlink():
            return
        node_frames_dir = self.frames_dir / self.node_id
        if node_frames_dir.is_symlink() or not node_frames_dir.is_dir():
            return
        referenced = {
            f"{entry.op_id}.png" for entry in self._entries.values() if entry.frame_stored
        }
        try:
            children = list(node_frames_dir.iterdir())
        except OSError:
            return
        for child in children:
            if child.is_symlink() or not child.name.endswith(".png"):
                continue
            if child.name not in referenced:
                with contextlib.suppress(OSError):
                    child.unlink(missing_ok=True)

    def unacked_entries(self) -> list[_WorkerOpEntry]:
        return sorted(
            (
                e
                for e in self._entries.values()
                if not e.acked and not e.delivery_abandoned and e.state != "running"
            ),
            key=lambda e: e.seq,
        )

    def get(self, op_id: str) -> _WorkerOpEntry | None:
        return self._entries.get(op_id)

    def record_running(
        self,
        *,
        op_id: str,
        job_id: str,
        op: str,
        request_digest: str,
        session_id: str,
        lease_generation: int,
    ) -> _WorkerOpEntry:
        self._seq += 1
        entry = _WorkerOpEntry(
            op_id=op_id,
            job_id=job_id,
            op=op,
            request_digest=request_digest,
            session_id=session_id,
            lease_generation=lease_generation,
            state="running",
            acked=False,
            seq=self._seq,
        )
        self._entries[op_id] = entry
        try:
            self._save()
        except _WorkerPostReplaceFsyncError:
            raise
        except BaseException:
            self._entries.pop(op_id, None)
            raise
        return entry

    def record_finished(
        self,
        op_id: str,
        *,
        result: MeshJobResult,
        exec_ms: float | None,
        compacted: bool = False,
        artifact_upload_pending: bool = False,
    ) -> _WorkerOpEntry:
        entry = self._entries[op_id]
        frame_stored = False
        had_prior_frame = entry.frame_stored
        if result.png_b64 is not None:
            raw_png = decode_and_validate_mesh_png(result.png_b64)
            self._ensure_dir()
            if self.frames_dir.is_symlink():
                raise MeshOperationError(
                    f"Refusing symlinked worker frames dir {self.frames_dir}",
                    code="journal_unavailable",
                    http_status=507,
                )
            self.frames_dir.mkdir(mode=0o700, exist_ok=True)
            os.chmod(self.frames_dir, 0o700)
            node_frames_dir = self.frames_dir / self.node_id
            if node_frames_dir.is_symlink():
                raise MeshOperationError(
                    f"Refusing symlinked worker node frames dir {node_frames_dir}",
                    code="journal_unavailable",
                    http_status=507,
                )
            node_frames_dir.mkdir(mode=0o700, exist_ok=True)
            os.chmod(node_frames_dir, 0o700)
            try:
                atomic_write_bytes(self._frame_path(op_id), raw_png, mode=0o600)
                _fsync_dir_strict(node_frames_dir)
            except OSError as exc:
                raise MeshOperationError(
                    f"Failed to persist worker frame for {op_id!r}: {exc}",
                    code="journal_unavailable",
                    http_status=507,
                ) from exc
            frame_stored = True

        prev = (
            entry.state,
            entry.outcome,
            entry.result_ok,
            entry.detail,
            dict(entry.data),
            entry.error,
            entry.error_type,
            entry.exec_ms,
            entry.frame_stored,
            entry.compacted,
            entry.delivery_abandoned,
            entry.artifact_upload_pending,
        )
        entry.state = result.outcome
        entry.outcome = result.outcome
        entry.result_ok = result.ok
        entry.detail = result.detail
        entry.data = sanitize_json_data(dict(result.data))
        entry.error = result.error
        entry.error_type = result.error_type
        entry.exec_ms = sanitize_optional_timing_ms(exec_ms)
        entry.frame_stored = frame_stored
        entry.compacted = compacted
        entry.acked = False
        entry.delivery_abandoned = False
        entry.artifact_upload_pending = bool(artifact_upload_pending)
        try:
            self._save()
        except _WorkerPostReplaceFsyncError:
            # Journal file already points to the updated entry/frame; do NOT delete the new frame!
            raise
        except BaseException:
            (
                entry.state,
                entry.outcome,
                entry.result_ok,
                entry.detail,
                entry.data,
                entry.error,
                entry.error_type,
                entry.exec_ms,
                entry.frame_stored,
                entry.compacted,
                entry.delivery_abandoned,
                entry.artifact_upload_pending,
            ) = prev
            if frame_stored and not had_prior_frame:
                with contextlib.suppress(OSError):
                    self._frame_path(op_id).unlink(missing_ok=True)
            raise
        if had_prior_frame and not frame_stored:
            with contextlib.suppress(OSError):
                self._frame_path(op_id).unlink(missing_ok=True)
        return entry

    def mark_artifact_uploaded(self, op_id: str) -> None:
        """Clear ``artifact_upload_pending`` once the console commits the CAS upload."""
        entry = self._entries.get(op_id)
        if entry is None or not entry.artifact_upload_pending:
            return
        entry.artifact_upload_pending = False
        self._save()

    def mark_artifact_upload_pending(self, op_id: str) -> None:
        """Mark a completed build entry as requiring CAS artifact upload before completion."""
        entry = self._entries.get(op_id)
        if entry is None or entry.artifact_upload_pending:
            return
        entry.artifact_upload_pending = True
        self._save()

    def mark_delivery_abandoned(self, op_id: str) -> None:
        """Stop blocking startup/polling on a permanently 413-rejected completion while keeping it
        recoverable in the durable worker journal for deduplication."""
        entry = self._entries.get(op_id)
        if entry is None:
            return
        entry.delivery_abandoned = True
        entry.artifact_upload_pending = False
        had_frame = entry.frame_stored
        entry.frame_stored = False
        self._save()
        if had_frame:
            with contextlib.suppress(OSError):
                self._frame_path(op_id).unlink(missing_ok=True)

    def mark_acked(self, op_id: str) -> None:
        entry = self._entries.get(op_id)
        if entry is None:
            return
        entry.acked = True
        entry.artifact_upload_pending = False
        had_frame = entry.frame_stored
        entry.frame_stored = False
        self._save()
        if had_frame:
            with contextlib.suppress(OSError):
                self._frame_path(op_id).unlink(missing_ok=True)

    def build_completion_result(self, entry: _WorkerOpEntry) -> MeshJobResult:
        png_b64: str | None = None
        if entry.op == "screenshot" and entry.result_ok is True:
            if entry.frame_stored:
                try:
                    raw_png = read_bounded_regular_bytes(
                        self._frame_path(entry.op_id), MAX_MESH_FRAME_BYTES
                    )
                    png_b64 = base64.b64encode(raw_png).decode("ascii")
                except OSError:
                    png_b64 = None
            if png_b64 is None:
                return MeshJobResult(
                    ok=False,
                    op=entry.op,
                    outcome="failed",
                    detail="Stored screenshot frame missing from worker cache.",
                    error="Stored screenshot frame missing from worker cache.",
                    error_type="FabricError",
                )
        return MeshJobResult(
            ok=bool(entry.result_ok),
            op=entry.op,
            outcome=entry.outcome or ("completed" if entry.result_ok else "failed"),
            detail=entry.detail,
            data=entry.data,
            error=entry.error,
            error_type=entry.error_type,
            png_b64=png_b64,
        )


@dataclass(frozen=True)
class MeshWorkerConfig:
    """Configuration for pairing, resuming, and running an outbound mesh worker."""

    origin: str | None = None
    node_id: str | None = None
    backend: BackendKind | None = None
    labels: tuple[str, ...] = ()
    resume: bool = False
    once: bool = False
    heartbeat_refresh_seconds: float = 15.0
    allow_remote_exec: bool = False
    exec_root: Path | None = None

    def __post_init__(self) -> None:
        clean_origin = normalize_console_origin(self.origin) if self.origin is not None else None
        clean_id = (
            validate_fabric_slug(self.node_id, "node_id") if self.node_id is not None else None
        )
        if self.backend is not None and not isinstance(self.backend, BackendKind):
            raise FabricError(f"backend must be a BackendKind, got {type(self.backend).__name__}")
        clean_labels = _sanitize_worker_labels(self.labels)
        if (
            not isinstance(self.resume, bool)
            or not isinstance(self.once, bool)
            or not isinstance(self.allow_remote_exec, bool)
        ):
            raise FabricError("resume, once, and allow_remote_exec must be booleans")
        clean_root: Path | None = None
        if self.exec_root is not None:
            raw_root = Path(self.exec_root) if isinstance(self.exec_root, (str, Path)) else None
            if raw_root is None:
                raise FabricError(
                    f"exec_root must be a Path or str, got {type(self.exec_root).__name__}"
                )
            root_str = str(raw_root)
            if not root_str or has_control_chars(root_str) or has_surrogates(root_str):
                raise FabricError("exec_root contains invalid characters")
            if not raw_root.exists() or not raw_root.is_dir():
                raise FabricError(
                    f"exec_root does not exist or is not a directory: {raw_root}",
                    hint="Pass an existing workspace directory via --exec-root <dir>.",
                )
            clean_root = raw_root.resolve(strict=True)
        if self.allow_remote_exec and clean_root is None:
            raise FabricError(
                "allow_remote_exec=True requires an explicit exec_root workspace directory",
                hint="Pass both --allow-remote-exec and --exec-root <dir> to enable remote builds.",
            )
        clean_refresh = validate_mesh_timeout(
            self.heartbeat_refresh_seconds,
            field_name="heartbeat_refresh_seconds",
            minimum=0.05,
            maximum=MAX_MESH_TIMEOUT_SECONDS,
        )
        object.__setattr__(self, "origin", clean_origin)
        object.__setattr__(self, "node_id", clean_id)
        object.__setattr__(self, "labels", clean_labels)
        object.__setattr__(self, "exec_root", clean_root)
        object.__setattr__(self, "heartbeat_refresh_seconds", clean_refresh)


def _probe_with_node_id(
    driver: SimboxDriver, *, node_id: str, labels: tuple[str, ...], backend: BackendKind
) -> NodeCapabilityManifest:
    try:
        return driver.probe_capabilities(node_id=node_id, labels=labels)
    except (SimboxError, OSError, subprocess.TimeoutExpired, ValueError, RuntimeError) as exc:
        enotsup = getattr(errno, "ENOTSUP", None)
        unsupported = {errno.ENOSYS, *([enotsup] if isinstance(enotsup, int) else [])}
        status = (
            NodeStatus.UNSUPPORTED
            if isinstance(exc, OSError) and exc.errno in unsupported
            else NodeStatus.OFFLINE
        )
        return NodeCapabilityManifest(
            node_id=node_id,
            backend=backend,
            provenance=driver.provenance,
            status=status,
            host_os=normalize_host_os(),
            host_arch=normalize_host_arch(),
            cpu_cores=host_cpu_cores(),
            memory_gb=host_memory_gb(),
            labels=merge_labels(("remote",), labels),
            warnings=(sanitize_warning(f"Capability probe failed for {backend.value}: {exc}"),),
            probed_at=utc_now_iso(),
        )


def select_local_worker_driver(
    paths: SimboxPaths,
    backend: BackendKind | None = None,
    *,
    registry: DriverRegistry | None = None,
    node_id: str | None = None,
    labels: tuple[str, ...] = (),
) -> tuple[SimboxDriver, NodeCapabilityManifest]:
    """Select an operational local ``SimboxDriver`` and return its genuine capability manifest."""
    clean_labels = _sanitize_worker_labels(labels)
    clean_id = validate_fabric_slug(node_id, "node_id") if node_id is not None else None
    active = registry if registry is not None else build_default_registry(paths)

    if backend is not None:
        if not isinstance(backend, BackendKind):
            raise FabricError(f"backend must be a BackendKind, got {type(backend).__name__}")
        driver = active.get(backend)
        manifest = (
            _probe_with_node_id(driver, node_id=clean_id, labels=clean_labels, backend=backend)
            if clean_id is not None
            else active.probe_driver(driver, labels=clean_labels, backend=backend)
        )
        if manifest.status not in (NodeStatus.READY, NodeStatus.DEGRADED):
            detail = f": {manifest.warnings[0]}" if manifest.warnings else ""
            raise FabricError(
                f"Backend {backend.value!r} is {manifest.status.value} on this host{detail}",
                hint="Run 'simbox doctor' to inspect prerequisites or choose another --backend.",
            )
        return driver, manifest

    manifests = active.probe_all(labels=clean_labels)
    operational = [m for m in manifests if m.status in (NodeStatus.READY, NodeStatus.DEGRADED)]
    if not operational:
        probed = ", ".join(
            f"{m.backend.value}={m.status.value}" + (f" ({m.warnings[0]})" if m.warnings else "")
            for m in manifests
        )
        raise FabricError(
            f"No operational local backend driver available (probed: {probed or 'none'})",
            hint="Enable macOS Xcode/simctl, Linux x86sim, or KVM/reims-vgpu; run 'simbox doctor'.",
        )
    operational.sort(
        key=lambda m: (
            0 if m.status == NodeStatus.READY else 1,
            _BACKEND_RANK.get(m.backend, len(_BACKEND_PREFERENCE)),
        )
    )
    chosen = operational[0]
    driver = active.get(chosen.backend)
    if clean_id is not None and chosen.node_id != clean_id:
        chosen = replace(chosen, node_id=clean_id)
    return driver, chosen


def _from_action(op: str, res: DriverActionResult) -> MeshJobResult:
    if res.ok:
        return MeshJobResult(ok=True, op=op, outcome="completed", detail=res.detail, data=res.data)
    return MeshJobResult(
        ok=False,
        op=op,
        outcome="failed",
        detail=res.detail,
        data=res.data,
        error=res.detail or f"Driver action {op!r} failed",
        error_type="FabricError",
    )


def _resolve_contained_path(exec_root: Path, rel_posix: str, *, must_exist: bool) -> Path:
    resolved_root = exec_root.resolve(strict=True)
    candidate = resolved_root if rel_posix == "." else (resolved_root / rel_posix)
    if must_exist:
        if not os.path.lexists(candidate):
            raise FabricError(f"Path {rel_posix!r} does not exist under exec_root")
        resolved = candidate.resolve(strict=True)
    else:
        resolved = candidate.resolve(strict=False)
    if not resolved.is_relative_to(resolved_root):
        raise FabricError(f"Path {rel_posix!r} escapes worker exec_root")
    return resolved


def _resolve_allowlisted_tool(command: Sequence[str], *, exec_root: Path) -> list[str]:
    clean_cmd = validate_step_command(command)
    tool = clean_cmd[0]
    if tool == "./gradlew":
        resolved_root = exec_root.resolve(strict=True)
        gradlew = (resolved_root / "gradlew").resolve(strict=False)
        if not gradlew.is_relative_to(resolved_root) or not gradlew.is_file():
            raise FabricError(
                "Requested './gradlew' does not exist inside worker exec_root",
                hint="Ensure gradlew is present and executable in exec_root.",
            )
        if not os.access(gradlew, os.X_OK):
            raise FabricError(f"'{gradlew}' is not executable")
        return [str(gradlew), *clean_cmd[1:]]
    if "/" in tool or "\\" in tool or tool not in _ALLOWED_REMOTE_TOOLS:
        allowed = ", ".join((*sorted(_ALLOWED_REMOTE_TOOLS), "./gradlew"))
        raise FabricError(
            f"Disallowed remote step tool {tool!r}; allowed tools: {allowed}",
            hint=(
                "Use an allowlisted build/test tool "
                "(swift, xcodebuild, xcrun, xtool, simbox, gradle, ./gradlew)."
            ),
        )
    # xcrun can launch arbitrary executables and Swift accepts inline programs,
    # scripts and plugins. Restrict both dispatchers before resolving the binary.
    inner = clean_cmd
    if tool == "xcrun":
        inner = clean_cmd[1:]
        if not inner or inner[0] not in {"codesign", "xcodebuild", "swift"}:
            raise FabricError("Disallowed remote xcrun tool")
    if inner[0] == "swift" and not (
        inner[1:] == ("--version",) or (len(inner) > 1 and inner[1] in {"build", "test"})
    ):
        raise FabricError("Disallowed remote Swift command. Use swift build or swift test.")
    located = shutil.which(tool)
    if not located:
        raise FabricError(
            f"Allowlisted tool {tool!r} is not installed on this mesh worker",
            hint=f"Install {tool!r} on the worker host or route this step to a node that has it.",
        )
    return [located, *clean_cmd[1:]]


def _build_scrubbed_step_env(overrides: Mapping[str, str]) -> dict[str, str]:
    clean_overrides = validate_step_env(overrides)
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        if any(s in k.upper() for s in _SENSITIVE_ENV_SUBSTRINGS):
            continue
        if k in _SAFE_PASSTHROUGH_ENV_EXACT or any(
            k.startswith(p) for p in _SAFE_PASSTHROUGH_ENV_PREFIXES
        ):
            env[k] = v
    env["LC_ALL"] = "C"
    env.update(clean_overrides)
    return env


def _verify_exec_root_git_rev(
    exec_root: Path, *, expected_rev: str | None, allow_dirty: bool
) -> str | None:
    return verify_git_source_rev(
        exec_root,
        expected_rev=expected_rev,
        allow_dirty=allow_dirty,
    )


def _run_bounded_subprocess_group(
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_seconds: float,
    max_stream_bytes: int = MAX_STEP_LOG_BYTES,
) -> tuple[int, str, str, bool, bool]:
    """Execute ``argv`` in its own process group with bounded output and guaranteed tree-kill."""
    try:
        return run_process_group_bounded(
            argv,
            cwd=cwd,
            env=env,
            timeout_seconds=timeout_seconds,
            max_stream_bytes=max_stream_bytes,
        )
    except SubprocessError as exc:
        raise FabricError(
            f"Remote step command failed: {exc.message}",
            hint="Increase exec_timeout_seconds or inspect the remote build step.",
        ) from exc


def download_worker_artifact(
    origin: str,
    key: str,
    *,
    session_id: str,
    lease_generation: int,
    op_id: str,
    artifact_id: str,
    store: ArtifactStore,
    timeout: float = 300.0,
) -> ArtifactManifest:
    """Stream-download a job-scoped CAS archive from ``GET /mesh/artifacts/<aid>``."""
    canonical = normalize_console_origin(origin)
    aid = validate_cas_artifact_id(artifact_id)
    clean_session = validate_session_id(session_id)
    clean_gen = validate_lease_generation(lease_generation)
    clean_op_id = validate_op_id(op_id)
    clean_timeout = validate_mesh_timeout(
        timeout, field_name="timeout", minimum=1.0, maximum=MAX_MESH_TIMEOUT_SECONDS
    )
    store.root.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp_path = store.root / f".worker-cas-dl-{secrets.token_hex(8)}.tar.gz"
    conn = _open_console_connection(canonical, timeout=clean_timeout)
    deadline = time.monotonic() + clean_timeout
    try:
        conn.request(
            "GET",
            f"/mesh/artifacts/{aid}",
            headers={
                "Authorization": f"Mesh {key}",
                "X-Simbox-Session-Id": clean_session,
                "X-Simbox-Lease-Generation": str(clean_gen),
                "X-Simbox-Op-Id": clean_op_id,
                "Accept": "application/gzip",
                "Connection": "close",
            },
        )
        with conn.getresponse() as resp:
            if resp.status == 401:
                raise MeshWorkerRejected("Worker credential rejected during CAS download")
            if resp.status != 200:
                err_raw = read_bounded_stream(
                    resp, max_bytes=_MAX_RESPONSE_BYTES, deadline=deadline, url=canonical
                )
                err_msg, err_code, err_hint = _parse_exchange_error(err_raw)
                if resp.status == 409 and err_code == "stale_lease":
                    raise MeshLeaseSuperseded(err_msg or "Worker lease superseded", hint=err_hint)
                raise MeshOperationError(
                    f"CAS download for {aid} failed with HTTP {resp.status}"
                    + (f": {err_msg}" if err_msg else ""),
                    code=err_code or f"http_{resp.status}",
                    http_status=resp.status,
                    op_id=clean_op_id,
                    hint=err_hint,
                )
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(tmp_path, flags, 0o600)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fd = -1
                    rem_time = deadline - time.monotonic()
                    if rem_time <= 0.0:
                        raise FabricError(f"Timed out downloading CAS artifact {aid}")
                    if conn.sock is not None:
                        with contextlib.suppress(OSError):
                            conn.sock.settimeout(max(0.05, rem_time))
                    read_bounded_stream(
                        resp,
                        max_bytes=MAX_CAS_WIRE_BYTES,
                        deadline=deadline,
                        url=f"{canonical}/mesh/artifacts/{aid}",
                        sink=fh,
                        sock=conn.sock,
                    )
                    fh.flush()
                    os.fsync(fh.fileno())
            finally:
                if fd != -1:
                    with contextlib.suppress(OSError):
                        os.close(fd)
        return unpack_and_import_artifact_archive(tmp_path, expected_artifact_id=aid, store=store)
    except (MeshWorkerRejected, MeshLeaseSuperseded, MeshOperationError, FabricError):
        raise
    except (SimboxError, OSError, http.client.HTTPException, TimeoutError, ValueError) as exc:
        raise FabricError(f"Worker CAS download for {aid} failed: {exc}") from exc
    finally:
        conn.close()
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)


class _PrefixedRawIO(io.RawIOBase):
    """Read-only raw stream yielding a single probed prefix before delegating to ``raw_fp``."""

    def __init__(self, raw_fp: Any, prefix: bytes) -> None:
        self._raw_fp = raw_fp
        self._sock = getattr(raw_fp, "_sock", None)
        self._buf = prefix

    def readable(self) -> bool:
        return True

    def flush(self) -> None:
        return None

    def readinto(self, b: Any) -> int:
        mv = memoryview(b)
        if self._buf:
            n = min(len(mv), len(self._buf))
            mv[:n] = self._buf[:n]
            self._buf = self._buf[n:]
            return n
        read_n = self._raw_fp.readinto(mv)
        return 0 if read_n is None else int(read_n)

    def close(self) -> None:
        if not self.closed:
            with contextlib.suppress(OSError):
                self._raw_fp.close()
            super().close()


class _PrefixedResponseSocket:
    """Minimal socket adapter prepending a non-blockingly probed TLS byte for ``getresponse``."""

    def __init__(self, sock: Any, prefix: bytes) -> None:
        self._sock = sock
        self._prefix = prefix

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)

    def makefile(
        self, mode: str = "r", buffering: int | None = None, *args: Any, **kwargs: Any
    ) -> Any:
        if "b" not in mode or "w" in mode:
            return self._sock.makefile(mode, buffering, *args, **kwargs)
        raw_fp = self._sock.makefile(mode, buffering=0)
        prefix = self._prefix
        self._prefix = b""
        return io.BufferedReader(_PrefixedRawIO(raw_fp, prefix))

    def close(self) -> None:
        self._sock.close()


def _probe_early_response(sock: Any) -> tuple[bool, bytes]:
    """Probe non-blockingly whether the peer sent early HTTP response bytes on ``sock``.

    Returns ``(has_early_response, consumed_prefix)``. On TLS sockets (``ssl.SSLSocket``),
    socket readability alone may be TLS 1.3 control traffic (e.g. ``NewSessionTicket``);
    this helper performs a non-blocking 1-byte TLS read so control records are processed
    without aborting the upload, and returns any actual application byte in
    ``consumed_prefix`` so the caller can prepend it before ``conn.getresponse()``.
    """
    if sock is None:
        return False, b""
    is_ssl = isinstance(sock, ssl.SSLSocket)
    has_pending = False
    if is_ssl:
        with contextlib.suppress(OSError):
            has_pending = sock.pending() > 0
    if not has_pending:
        try:
            readable, _, _ = select.select([sock], [], [], 0.0)
        except (OSError, ValueError, TypeError):
            return False, b""
        if not readable:
            return False, b""
    try:
        orig_timeout = sock.gettimeout()
    except (OSError, AttributeError):
        return False, b""
    try:
        sock.settimeout(0.0)
        if is_ssl:
            try:
                peek = sock.recv(1)
            except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
                return False, b""
            except OSError:
                return False, b""
            return True, peek
        try:
            peek = sock.recv(1, socket.MSG_PEEK)
        except BlockingIOError:
            return False, b""
        except OSError:
            return False, b""
        # MSG_PEEK did not consume bytes from the plain TCP socket.
        return True, b""
    finally:
        with contextlib.suppress(OSError):
            sock.settimeout(orig_timeout)


def upload_worker_artifact(
    origin: str,
    key: str,
    *,
    session_id: str,
    lease_generation: int,
    op_id: str,
    artifact_id: str,
    store: ArtifactStore,
    timeout: float = 300.0,
) -> ArtifactManifest:
    """Pack and stream-upload a build output artifact via ``PUT /mesh/artifacts/<aid>``."""
    canonical = normalize_console_origin(origin)
    aid = validate_cas_artifact_id(artifact_id)
    clean_session = validate_session_id(session_id)
    clean_gen = validate_lease_generation(lease_generation)
    clean_op_id = validate_op_id(op_id)
    clean_timeout = validate_mesh_timeout(
        timeout, field_name="timeout", minimum=1.0, maximum=MAX_MESH_TIMEOUT_SECONDS
    )
    store.root.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp_path = store.root / f".worker-cas-ul-{secrets.token_hex(8)}.tar.gz"
    conn: http.client.HTTPConnection | None = None
    deadline = time.monotonic() + clean_timeout
    try:
        pack_artifact_archive(store, aid, tmp_path)
        size = tmp_path.stat().st_size
        conn = _open_console_connection(canonical, timeout=clean_timeout)
        conn.putrequest("PUT", f"/mesh/artifacts/{aid}")
        conn.putheader("Authorization", f"Mesh {key}")
        conn.putheader("X-Simbox-Session-Id", clean_session)
        conn.putheader("X-Simbox-Lease-Generation", str(clean_gen))
        conn.putheader("X-Simbox-Op-Id", clean_op_id)
        conn.putheader("Content-Type", "application/gzip")
        conn.putheader("Content-Length", str(size))
        conn.putheader("Accept", "application/json")
        conn.putheader("Connection", "close")
        conn.endheaders()
        early_send_exc: OSError | None = None
        early_prefix = b""
        sent_bytes = 0
        with tmp_path.open("rb") as fh:
            while sent_bytes < size:
                has_early, prefix = _probe_early_response(conn.sock)
                if has_early:
                    early_prefix = prefix
                    break
                rem_time = deadline - time.monotonic()
                if rem_time <= 0.0:
                    raise FabricError(f"Timed out uploading CAS artifact {aid}")
                chunk = fh.read(min(_CAS_STREAM_CHUNK_BYTES, size - sent_bytes))
                if not chunk:
                    break
                if conn.sock is not None:
                    with contextlib.suppress(OSError):
                        conn.sock.settimeout(max(0.05, rem_time))
                try:
                    conn.send(chunk)
                except TimeoutError:
                    has_early, prefix = _probe_early_response(conn.sock)
                    if not has_early:
                        raise
                    early_prefix = prefix
                    break
                except OSError as exc:
                    early_send_exc = exc
                    break
                sent_bytes += len(chunk)
        body_sent_complete = sent_bytes == size
        rem_resp = deadline - time.monotonic()
        if rem_resp <= 0.0:
            raise FabricError(f"Timed out waiting for CAS upload acknowledgement for {aid}")
        underlying_sock = conn.sock
        if early_prefix and conn.sock is not None:
            conn.sock = _PrefixedResponseSocket(conn.sock, early_prefix)
        if underlying_sock is not None:
            with contextlib.suppress(OSError):
                underlying_sock.settimeout(max(0.05, rem_resp))
        try:
            resp = conn.getresponse()
        except (OSError, http.client.HTTPException) as resp_exc:
            if early_send_exc is not None:
                raise early_send_exc from resp_exc
            raise
        with resp:
            raw = read_bounded_stream(
                resp,
                max_bytes=_MAX_RESPONSE_BYTES,
                deadline=deadline,
                url=canonical,
                sock=underlying_sock,
            )
            if resp.status == 401:
                raise MeshWorkerRejected("Worker credential rejected during CAS upload")
            if resp.status == 413:
                raise MeshUploadRejected(f"Console rejected CAS artifact {aid} (HTTP 413)")
            if resp.status != 200:
                err_msg, err_code, err_hint = _parse_exchange_error(raw)
                if resp.status == 409 and err_code == "stale_lease":
                    raise MeshLeaseSuperseded(err_msg or "Worker lease superseded", hint=err_hint)
                raise MeshOperationError(
                    f"CAS upload for {aid} failed with HTTP {resp.status}"
                    + (f": {err_msg}" if err_msg else ""),
                    code=err_code or f"http_{resp.status}",
                    http_status=resp.status,
                    op_id=clean_op_id,
                    hint=err_hint,
                )
            if not body_sent_complete:
                if early_send_exc is not None:
                    raise early_send_exc
                raise FabricError(
                    f"Console returned HTTP 200 for CAS artifact {aid} before upload completed"
                )
            parsed = strict_json_loads(raw.decode("utf-8"))
            if not isinstance(parsed, Mapping) or parsed.get("ok") is not True:
                raise FabricError("Console returned malformed CAS upload response")
            ack_aid = parsed.get("artifact_id")
            if ack_aid is not None and ack_aid != aid:
                raise FabricError(
                    f"Console CAS upload response artifact_id mismatch ({ack_aid!r} != {aid!r})"
                )
            raw_manifest = parsed.get("manifest")
            if isinstance(raw_manifest, Mapping):
                confirmed = ArtifactManifest.from_dict(dict(raw_manifest))
                if confirmed.artifact_id != aid:
                    raise FabricError(
                        f"Console CAS upload manifest mismatch "
                        f"({confirmed.artifact_id!r} != {aid!r})"
                    )
                return confirmed
            if ack_aid != aid:
                raise FabricError("Console CAS upload response missing verified 'artifact_id'")
            return store.get_manifest(aid)
    except (
        MeshWorkerRejected,
        MeshUploadRejected,
        MeshLeaseSuperseded,
        MeshOperationError,
        FabricError,
    ):
        raise
    except (
        SimboxError,
        OSError,
        http.client.HTTPException,
        TimeoutError,
        UnicodeDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise FabricError(f"Worker CAS upload for {aid} failed: {exc}") from exc
    finally:
        if conn is not None:
            conn.close()
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)


def execute_mesh_job(
    driver: SimboxDriver,
    request: MeshJobRequest,
    *,
    work_dir: Path,
    node_id: str,
    labels: tuple[str, ...] = (),
    paths: SimboxPaths | None = None,
    origin: str | None = None,
    key: str | None = None,
    session_id: str | None = None,
    lease_generation: int | None = None,
    allow_remote_exec: bool = False,
    exec_root: Path | None = None,
    defer_artifact_upload: bool = False,
    supported_steps: Sequence[StepKind] | None = None,
) -> MeshJobResult:
    """Execute one allowlisted ``MeshJobRequest`` against ``driver`` and return a result."""
    if not isinstance(request, MeshJobRequest) or request.op not in VALID_MESH_OPS:
        raise FabricError(f"Unsupported mesh job request: {getattr(request, 'op', request)!r}")
    clean_id = validate_fabric_slug(node_id, "node_id")
    clean_labels = _sanitize_worker_labels(labels)
    op = request.op
    params = request.params_snapshot()

    try:
        if op == "probe":
            probed = driver.probe_capabilities(node_id=clean_id, labels=clean_labels)
            manifest = normalize_remote_manifest(
                probed.to_dict(), node_id=clean_id, forced_labels=clean_labels
            )
            return MeshJobResult(
                ok=True,
                op=op,
                outcome="completed",
                detail="Probed node capabilities",
                data={"manifest": manifest.to_dict()},
            )
        if op == "list_devices":
            devices = driver.list_devices()
            return MeshJobResult(
                ok=True,
                op=op,
                outcome="completed",
                detail=f"Listed {len(devices)} device(s)",
                data={"devices": devices},
            )
        if op == "ensure_device":
            spec = DeviceSpec.from_dict(params["spec"])
            return _from_action(op, driver.ensure_device(spec, dry_run=params["dry_run"]))
        if op == "boot_device":
            return _from_action(
                op,
                call_driver_boot_device(
                    driver,
                    params["device_name"],
                    preset=params.get("preset"),
                    dry_run=params["dry_run"],
                    expected_uuid=params.get("expected_uuid"),
                    expected_device_path=params.get("expected_device_path"),
                ),
            )
        if op == "stop_device":
            return _from_action(
                op,
                call_driver_stop_device(
                    driver,
                    params["device_name"],
                    dry_run=params["dry_run"],
                    by_uuid=params.get("by_uuid"),
                    allow_ambiguous_cli=params.get("allow_ambiguous_cli"),
                    expected_serials=params.get("expected_serials"),
                    expected_tart_identity=params.get("expected_tart_identity"),
                ),
            )
        if op == "launch_app":
            return _from_action(
                op,
                driver.launch_app(
                    params["device_name"],
                    params["bundle_id"],
                    args=tuple(params.get("args", ())),
                    timeout=request.timeout_seconds,
                ),
            )
        if op == "screenshot":
            work_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=".mesh-shot-", dir=work_dir) as tmp:
                frame_path = Path(tmp) / "frame.png"
                res = driver.screenshot(
                    params["device_name"], frame_path, timeout=request.timeout_seconds
                )
                if not res.ok:
                    return _from_action(op, res)
                raw = read_bounded_regular_bytes(frame_path, MAX_MESH_FRAME_BYTES)
                parsed, err = parse_and_validate_png_bytes(raw)
                if parsed is None:
                    reason = err.get("reason", "malformed PNG") if isinstance(err, Mapping) else err
                    raise FabricError(f"Driver produced invalid PNG screenshot: {reason}")
                return MeshJobResult(
                    ok=True,
                    op=op,
                    outcome="completed",
                    detail=res.detail or f"Captured screenshot for {params['device_name']}",
                    data={
                        **res.data,
                        "width": parsed.width,
                        "height": parsed.height,
                        "size_bytes": len(raw),
                    },
                    png_b64=base64.b64encode(raw).decode("ascii"),
                )
        if op == "install_app":
            aid = validate_cas_artifact_id(params["artifact_id"])
            exec_timeout = validate_exec_timeout(
                params.get("exec_timeout_seconds", DEFAULT_INSTALL_EXEC_TIMEOUT_SECONDS)
            )
            store = (
                ArtifactStore(paths)
                if paths is not None
                else ArtifactStore(SimboxPaths(home=work_dir / "cas-home"))
            )
            cache_hit = store.verify(aid)
            if not cache_hit:
                if (
                    origin is None
                    or key is None
                    or session_id is None
                    or lease_generation is None
                    or request.op_id is None
                ):
                    msg = (
                        f"CAS artifact {aid} is not cached locally and no console transport "
                        "context was supplied for download"
                    )
                    return MeshJobResult(
                        ok=False,
                        op=op,
                        outcome="failed",
                        detail=msg,
                        data={"error_domain": "artifact_transfer", "artifact_id": aid},
                        error=msg,
                        error_type="FabricError",
                    )
                try:
                    download_worker_artifact(
                        origin,
                        key,
                        session_id=session_id,
                        lease_generation=lease_generation,
                        op_id=request.op_id,
                        artifact_id=aid,
                        store=store,
                    )
                except (MeshWorkerRejected, MeshLeaseSuperseded):
                    raise
                except (SimboxError, OSError, ValueError) as exc:
                    msg = (
                        exc.message
                        if isinstance(exc, SimboxError)
                        else (str(exc) or type(exc).__name__)
                    )
                    return MeshJobResult(
                        ok=False,
                        op=op,
                        outcome="failed",
                        detail=msg,
                        data={"error_domain": "artifact_transfer", "artifact_id": aid},
                        error=msg,
                        error_type=type(exc).__name__,
                    )
            art_manifest = store.get_manifest(aid)
            work_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(prefix=".mesh-install-", dir=work_dir) as tmp:
                try:
                    materialized = materialize_artifact_for_install(
                        store,
                        aid,
                        Path(tmp),
                        artifact_name=params.get("artifact_name"),
                    )
                except (SimboxError, OSError, ValueError) as exc:
                    msg = (
                        exc.message
                        if isinstance(exc, SimboxError)
                        else (str(exc) or type(exc).__name__)
                    )
                    return MeshJobResult(
                        ok=False,
                        op=op,
                        outcome="failed",
                        detail=msg,
                        data={"error_domain": "artifact_transfer", "artifact_id": aid},
                        error=msg,
                        error_type=type(exc).__name__,
                    )
                res = driver.install_app(params["device_name"], materialized, timeout=exec_timeout)
            extra = {
                **res.data,
                "artifact_id": aid,
                "artifact_kind": art_manifest.kind,
                "cache_hit": cache_hit,
            }
            if res.ok:
                return MeshJobResult(
                    ok=True,
                    op=op,
                    outcome="completed",
                    detail=res.detail
                    or f"Installed artifact {aid[:12]} on {params['device_name']}",
                    data=extra,
                )
            return MeshJobResult(
                ok=False,
                op=op,
                outcome="failed",
                detail=res.detail,
                data=extra,
                error=res.detail or f"Driver install_app failed on {params['device_name']}",
                error_type="FabricError",
            )
        if op == "run_step":
            if not allow_remote_exec or exec_root is None:
                raise FabricError(
                    "Remote step execution is disabled on this mesh worker",
                    hint="Start 'simbox join' with explicit --allow-remote-exec --exec-root <dir>.",
                )
            check_mandatory_step_provenance(params["step_kind"], driver.provenance)
            requested_step = StepKind(params["step_kind"])
            if supported_steps is not None:
                allowed_steps = tuple(supported_steps)
            else:
                allowed_steps = driver.probe_capabilities(
                    node_id=clean_id, labels=clean_labels
                ).supported_steps
            if requested_step not in allowed_steps:
                supported = ", ".join(s.value for s in allowed_steps)
                raise FabricError(
                    f"Mesh worker {clean_id!r} ({driver.backend.value}) does not support "
                    f"step {requested_step.value!r} (supported steps: {supported or 'none'})",
                    hint="Route this step to a worker advertising the required step kind.",
                )
            resolved_root = exec_root.resolve(strict=True)
            rel_cwd = validate_relative_exec_path(
                params.get("cwd", "."), field_name="cwd", allow_dot=True
            )
            resolved_cwd = _resolve_contained_path(resolved_root, rel_cwd, must_exist=True)
            if not resolved_cwd.is_dir():
                raise FabricError(f"Step cwd {rel_cwd!r} is not a directory")
            raw_out_art = params.get("output_artifact")
            rel_out_art = (
                validate_relative_exec_path(
                    raw_out_art, field_name="output_artifact", allow_dot=False
                )
                if raw_out_art is not None
                else None
            )
            if rel_out_art is not None:
                _resolve_contained_path(resolved_root, rel_out_art, must_exist=False)

            actual_rev = _verify_exec_root_git_rev(
                resolved_root,
                expected_rev=params.get("expected_source_rev"),
                allow_dirty=bool(params.get("allow_dirty", False)),
            )
            resolved_argv = _resolve_allowlisted_tool(params["command"], exec_root=resolved_root)
            step_env = _build_scrubbed_step_env(params.get("env", {}))
            exec_timeout = validate_exec_timeout(
                params.get("exec_timeout_seconds", DEFAULT_EXEC_TIMEOUT_SECONDS)
            )
            rc, stdout_text, stderr_text, out_trunc, err_trunc = _run_bounded_subprocess_group(
                resolved_argv,
                cwd=resolved_cwd,
                env=step_env,
                timeout_seconds=exec_timeout,
            )
            step_data: dict[str, Any] = {
                "step_kind": params["step_kind"],
                "exit_code": rc,
                "stdout": stdout_text,
                "stderr": stderr_text,
                "stdout_truncated": out_trunc,
                "stderr_truncated": err_trunc,
            }
            if actual_rev is not None:
                step_data["source_rev"] = actual_rev
            if rc != 0:
                msg = f"Remote {params['step_kind']} step exited with code {rc}"
                return MeshJobResult(
                    ok=False,
                    op=op,
                    outcome="failed",
                    detail=msg,
                    data=step_data,
                    error=msg,
                    error_type="FabricError",
                )
            if rel_out_art is not None:
                if params.get("expected_source_rev") is not None:
                    # Pin the full pre-build HEAD even for abbreviated requests.
                    # Generated outputs may themselves be untracked.
                    try:
                        _verify_exec_root_git_rev(
                            resolved_root, expected_rev=actual_rev, allow_dirty=True
                        )
                    except FabricError as exc:
                        return MeshJobResult(
                            ok=False,
                            op=op,
                            outcome="failed",
                            detail=exc.message,
                            data=step_data,
                            error=exc.message,
                            error_type=type(exc).__name__,
                        )
                resolved_out = _resolve_contained_path(resolved_root, rel_out_art, must_exist=True)
                store = (
                    ArtifactStore(paths)
                    if paths is not None
                    else ArtifactStore(SimboxPaths(home=work_dir / "cas-home"))
                )
                stored = store.put(resolved_out, kind=params.get("output_kind"))
                if (
                    not defer_artifact_upload
                    and origin is not None
                    and key is not None
                    and session_id is not None
                    and lease_generation is not None
                    and request.op_id is not None
                ):
                    upload_worker_artifact(
                        origin,
                        key,
                        session_id=session_id,
                        lease_generation=lease_generation,
                        op_id=request.op_id,
                        artifact_id=stored.artifact_id,
                        store=store,
                    )
                step_data["artifact_id"] = stored.artifact_id
                step_data["artifact_kind"] = stored.kind
                step_data["artifact_name"] = stored.name
            return MeshJobResult(
                ok=True,
                op=op,
                outcome="completed",
                detail=f"Completed remote {params['step_kind']} step (exit 0)",
                data=step_data,
            )
    except (MeshWorkerRejected, MeshLeaseSuperseded):
        raise
    except (SimboxError, OSError, ValueError) as exc:
        msg = exc.message if isinstance(exc, SimboxError) else (str(exc) or type(exc).__name__)
        return MeshJobResult(
            ok=False,
            op=op,
            outcome="failed",
            detail=msg,
            error=msg,
            error_type=type(exc).__name__,
            data={"did_transition": False, "rollback_unauthorized": True}
            if op == "boot_device" and isinstance(exc, BootPinUnsupported)
            else {},
        )
    raise FabricError(f"Unsupported mesh operation {op!r}")


def _open_console_connection(
    origin: str, *, timeout: float = _DEFAULT_EXCHANGE_TIMEOUT
) -> http.client.HTTPConnection:
    scheme, hostname, port = validate_console_origin(origin)
    clean_timeout = validate_mesh_timeout(
        timeout, field_name="timeout", minimum=0.1, maximum=MAX_MESH_TIMEOUT_SECONDS
    )
    cls = http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection
    return cls(hostname, port, timeout=clean_timeout)


def _parse_exchange_error(raw: bytes) -> tuple[str | None, str | None, str | None]:
    if not raw:
        return None, None, None
    try:
        parsed = strict_json_loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None, None, None
    if not isinstance(parsed, Mapping):
        return None, None, None
    err = parsed.get("error")
    code = parsed.get("code")
    hint = parsed.get("hint")
    return (
        sanitize_single_line(err, max_len=512) if isinstance(err, str) and err else None,
        sanitize_single_line(code, max_len=64) if isinstance(code, str) and code else None,
        sanitize_single_line(hint, max_len=512) if isinstance(hint, str) and hint else None,
    )


def mesh_exchange(
    origin: str,
    route: str,
    token: str,
    payload: Mapping[str, Any],
    *,
    timeout: float = _DEFAULT_EXCHANGE_TIMEOUT,
) -> dict[str, Any]:
    """Send an authenticated ``POST /mesh/<route>`` JSON exchange to the console."""
    canonical = normalize_console_origin(origin)
    if route not in _VALID_MESH_ROUTES:
        raise FabricError(f"Invalid mesh route {route!r}")
    if (
        not isinstance(token, str)
        or not token
        or has_control_chars(token)
        or has_surrogates(token)
        or any(ch.isspace() for ch in token)
    ):
        raise FabricError("Invalid mesh authorization token")
    clean_timeout = validate_mesh_timeout(
        timeout, field_name="timeout", minimum=0.1, maximum=MAX_MESH_TIMEOUT_SECONDS
    )
    try:
        body = json.dumps(dict(payload), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise FabricError(f"Failed to serialize mesh {route} payload: {exc}") from exc
    if len(body) > MAX_MESH_BODY_BYTES:
        raise MeshUploadRejected(
            f"Mesh {route} payload ({len(body)} bytes) exceeds {MAX_MESH_BODY_BYTES} byte limit"
        )

    conn = _open_console_connection(canonical, timeout=clean_timeout)
    deadline = time.monotonic() + clean_timeout
    try:
        conn.request(
            "POST",
            f"/mesh/{route}",
            body,
            {
                "Authorization": f"Mesh {token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        with conn.getresponse() as resp:
            raw = read_bounded_stream(
                resp,
                max_bytes=_MAX_RESPONSE_BYTES,
                deadline=deadline,
                url=f"{canonical}/mesh/{route}",
            )
            if resp.status == 401:
                raise MeshWorkerRejected(
                    "Mesh join code expired or worker credential revoked.",
                    hint="Generate a fresh code with 'simbox mesh code' and pair again.",
                )
            if resp.status == 413:
                raise MeshUploadRejected("Console or reverse proxy rejected upload size (HTTP 413)")
            if resp.status != 200:
                err_msg, err_code, err_hint = _parse_exchange_error(raw)
                if resp.status == 409 and err_code == "stale_lease":
                    raise MeshLeaseSuperseded(
                        err_msg or "Worker lease superseded by a newer session.",
                        hint=err_hint,
                    )
                detail = f": {err_msg}" if err_msg else ""
                raise MeshOperationError(
                    f"Console returned HTTP {resp.status} for /mesh/{route}{detail}",
                    code=err_code or "mesh_http_error",
                    http_status=resp.status,
                    hint=err_hint,
                )
            parsed = strict_json_loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise FabricError(f"Console returned non-object JSON for /mesh/{route}")
            return parsed
    except (
        MeshWorkerRejected,
        MeshUploadRejected,
        MeshLeaseSuperseded,
        MeshOperationError,
        FabricError,
    ):
        raise
    except (
        SimboxError,
        OSError,
        http.client.HTTPException,
        TimeoutError,
        UnicodeDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise FabricError(f"Mesh {route} request to {canonical} failed: {exc}") from exc
    finally:
        conn.close()


def worker_credential_path(paths: SimboxPaths, node_id: str) -> Path:
    """Return the persisted ``0o600`` credential path for ``node_id``."""
    return paths.home / "mesh" / f"worker-{validate_fabric_slug(node_id, 'node_id')}.json"


def _validate_credential_record(raw: object) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise FabricError("Saved mesh worker credentials must be a JSON object")
    raw_backend = raw.get("backend")
    if not isinstance(raw_backend, str):
        raise FabricError("Saved mesh worker credentials missing string 'backend'")
    try:
        backend = BackendKind(raw_backend)
    except ValueError as exc:
        raise FabricError(f"Invalid saved mesh worker backend {raw_backend!r}") from exc
    raw_labels = raw.get("labels", [])
    if not isinstance(raw_labels, list):
        raise FabricError("Saved mesh worker 'labels' must be a JSON list")
    labels = _sanitize_worker_labels(raw_labels)
    legacy_forced = [label for label in labels if label.lower() not in {"gpu", "cpu-only"}]
    record: dict[str, Any] = {
        "origin": normalize_console_origin(raw.get("origin")),
        "node_id": validate_fabric_slug(raw.get("node_id"), "node_id"),
        "key": validate_worker_token(raw.get("key")),
        "backend": backend.value,
        "labels": list(labels),
        "forced_labels": list(_sanitize_worker_labels(raw.get("forced_labels", legacy_forced))),
    }
    raw_enrollment = raw.get("enrollment_id")
    if raw_enrollment is not None:
        record["enrollment_id"] = validate_enrollment_id(raw_enrollment)
    raw_gen = raw.get("lease_generation")
    if raw_gen is not None:
        record["lease_generation"] = validate_lease_generation(raw_gen)
    return record


def load_mesh_worker_credentials(
    paths: SimboxPaths,
    *,
    node_id: str | None = None,
    origin: str | None = None,
    backend: BackendKind | None = None,
) -> dict[str, Any]:
    """Load and validate persisted mesh worker credentials from ``SIMBOX_HOME/mesh``."""
    mesh_dir = paths.home / "mesh"
    candidates = (
        [worker_credential_path(paths, node_id)]
        if node_id is not None
        else (sorted(mesh_dir.glob("worker-*.json")) if mesh_dir.is_dir() else [])
    )
    records: list[dict[str, Any]] = []
    for path in candidates:
        try:
            parsed = strict_json_loads(
                read_bounded_regular_bytes(path, _MAX_CREDENTIAL_BYTES).decode("utf-8")
            )
        except FileNotFoundError as exc:
            if node_id is not None:
                raise FabricError(
                    f"No saved mesh worker credentials found for node {node_id!r}",
                    hint="Pair this host first with 'simbox join <origin>'.",
                ) from exc
            continue
        except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise FabricError(f"Failed to read mesh worker credentials {path}: {exc}") from exc
        record = _validate_credential_record(parsed)
        if node_id is not None and record["node_id"] != node_id:
            raise FabricError(f"Credential file {path} node_id mismatch")
        records.append(record)

    if origin is not None:
        canonical = normalize_console_origin(origin)
        records = [r for r in records if r["origin"] == canonical]
    if backend is not None:
        records = [r for r in records if r["backend"] == backend.value]
    if not records:
        raise FabricError(
            "No matching saved mesh worker credentials found",
            hint="Pair this host first with 'simbox join <origin>'.",
        )
    if len(records) > 1:
        ids = ", ".join(r["node_id"] for r in records)
        raise FabricError(
            f"Multiple saved mesh worker credentials found ({ids})",
            hint="Specify --node-id to choose which paired worker to resume.",
        )
    return records[0]


def _pair_attempt_state_path(paths: SimboxPaths, origin: str, code: str) -> Path:
    digest = hashlib.sha256(f"{origin}\n{code}".encode()).hexdigest()[:16]
    return paths.home / "mesh" / f".pair-attempt-{digest}.json"


def _read_pair_attempt_marker(state_path: Path, *, origin: str, code_sha256: str) -> str:
    try:
        raw = read_bounded_regular_bytes(state_path, 4096)
        parsed = strict_json_loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise FabricError(
            f"Failed to read existing mesh pairing attempt marker {state_path}: {exc}",
            hint="Inspect or remove the unreadable marker before retrying 'simbox join'.",
        ) from exc
    if (
        not isinstance(parsed, Mapping)
        or parsed.get("origin") != origin
        or parsed.get("code_sha256") != code_sha256
    ):
        raise FabricError(
            f"Corrupt or mismatched mesh pairing attempt marker {state_path}",
            hint="Inspect or remove the corrupt marker before retrying 'simbox join'.",
        )
    return validate_job_id(parsed.get("pair_attempt_id"))


def _load_or_create_pair_attempt_id(
    paths: SimboxPaths, *, origin: str, code: str, explicit_attempt_id: str | None
) -> tuple[str, Path | None]:
    if explicit_attempt_id is not None:
        return validate_job_id(explicit_attempt_id), None
    state_path = _pair_attempt_state_path(paths, origin, code)
    code_sha256 = hashlib.sha256(code.encode("ascii")).hexdigest()
    if os.path.lexists(state_path):
        return _read_pair_attempt_marker(state_path, origin=origin, code_sha256=code_sha256), (
            state_path
        )

    attempt_id = secrets.token_hex(16)
    payload_bytes = (
        json.dumps(
            {
                "origin": origin,
                "code_sha256": code_sha256,
                "pair_attempt_id": attempt_id,
            },
            indent=2,
            sort_keys=True,
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")
    tmp_path = state_path.parent / f".pair-attempt-tmp-{secrets.token_hex(8)}.json"
    try:
        state_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(state_path.parent, 0o700)
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp_path, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                fd = -1
                handle.write(payload_bytes)
                handle.flush()
                os.fsync(handle.fileno())
        finally:
            if fd != -1:
                with contextlib.suppress(OSError):
                    os.close(fd)
        try:
            # Atomic exclusive link guarantees concurrent joins converge on one marker ID.
            os.link(tmp_path, state_path)
        except FileExistsError:
            return (
                _read_pair_attempt_marker(state_path, origin=origin, code_sha256=code_sha256),
                state_path,
            )
        _fsync_dir_strict(state_path.parent)
    except FabricError:
        raise
    except OSError as exc:
        raise FabricError(
            f"Failed to persist mesh pairing attempt marker {state_path}: {exc}",
            hint="Ensure SIMBOX_HOME/mesh is writable before retrying 'simbox join'.",
        ) from exc
    finally:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
    return attempt_id, state_path


def pair_mesh_worker(
    paths: SimboxPaths,
    *,
    origin: str,
    code: str,
    driver: SimboxDriver,
    manifest: NodeCapabilityManifest,
    node_id: str | None = None,
    labels: tuple[str, ...] = (),
    pair_attempt_id: str | None = None,
    mesh_features: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Exchange a one-time join code for a persistent worker key and save ``0o600`` credentials."""
    canonical = normalize_console_origin(origin)
    clean_code = validate_join_code(code)
    clean_labels = _sanitize_worker_labels(labels)
    clean_features = (
        validate_mesh_features(mesh_features)
        if mesh_features is not None
        else compute_worker_mesh_features(backend=manifest.backend)
    )
    explicit_id = validate_fabric_slug(node_id, "node_id") if node_id is not None else None
    req_id = (
        explicit_id
        if explicit_id is not None
        else validate_fabric_slug(manifest.node_id, "node_id")
    )
    remote_manifest = normalize_remote_manifest(
        manifest.to_dict(), node_id=req_id, forced_labels=clean_labels
    )
    attempt_id, attempt_state_path = _load_or_create_pair_attempt_id(
        paths, origin=canonical, code=clean_code, explicit_attempt_id=pair_attempt_id
    )
    pair_payload: dict[str, Any] = {
        "protocol_version": MESH_PROTOCOL_VERSION,
        "pair_attempt_id": attempt_id,
        "manifest": remote_manifest.to_dict(),
        "mesh_features": list(clean_features),
    }
    if explicit_id is not None:
        pair_payload["node_id"] = explicit_id
    resp: dict[str, Any] | None = None
    last_exc: FabricError | None = None
    for attempt in range(3):
        try:
            resp = mesh_exchange(canonical, "pair", clean_code, pair_payload)
            break
        except MeshWorkerRejected:
            if attempt_state_path is not None:
                with contextlib.suppress(OSError):
                    attempt_state_path.unlink(missing_ok=True)
            raise
        except (MeshUploadRejected, MeshLeaseSuperseded):
            raise
        except MeshOperationError as exc:
            if exc.http_status < 500:
                raise
            last_exc = exc
        except FabricError as exc:
            last_exc = exc
        if attempt == 2 and last_exc is not None:
            raise last_exc
    if resp is None:
        raise FabricError("Mesh pairing failed without a response")
    assigned_id = validate_fabric_slug(resp.get("node_id", req_id), "node_id")
    # The public labels include transient driver capabilities. Only explicit
    # worker and join-code labels should constrain probes in future sessions.
    stored_labels = _sanitize_worker_labels(
        tuple(dict.fromkeys((*clean_labels, *validate_mesh_labels(resp.get("forced_labels", ())))))
    )
    record: dict[str, Any] = {
        "origin": canonical,
        "node_id": assigned_id,
        "key": validate_worker_token(resp.get("key")),
        "backend": driver.backend.value,
        "labels": list(_sanitize_worker_labels(resp.get("labels", clean_labels))),
        "forced_labels": list(stored_labels),
    }
    raw_enrollment = resp.get("enrollment_id")
    if raw_enrollment is not None:
        record["enrollment_id"] = validate_enrollment_id(raw_enrollment)
    raw_gen = resp.get("lease_generation")
    if raw_gen is not None:
        record["lease_generation"] = validate_lease_generation(raw_gen)
    cred_path = worker_credential_path(paths, assigned_id)
    try:
        cred_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(cred_path.parent, 0o700)
        atomic_write_json(cred_path, record, mode=0o600)
    except OSError as exc:
        raise FabricError(f"Failed to persist mesh worker credentials: {exc}") from exc
    if attempt_state_path is not None:
        with contextlib.suppress(OSError):
            attempt_state_path.unlink(missing_ok=True)
    return record


def _build_complete_payload(entry: _WorkerOpEntry, result: MeshJobResult) -> dict[str, Any]:
    res_dict = result.to_dict()
    # Broker authoritatively owns timings_ms/lease_generation/op_id on the result envelope.
    res_dict.pop("timings_ms", None)
    res_dict.pop("lease_generation", None)
    res_dict.pop("op_id", None)
    return {
        "protocol_version": MESH_PROTOCOL_VERSION,
        "action": "complete",
        "session_id": entry.session_id,
        "lease_generation": entry.lease_generation,
        "op_id": entry.op_id,
        "job_id": entry.job_id,
        "op": entry.op,
        "request_digest": entry.request_digest,
        "exec_ms": entry.exec_ms,
        "result": res_dict,
    }


_COMPACT_LIFECYCLE_KEYS: tuple[str, ...] = (
    "prior_state",
    "already_booted",
    "partial_boot",
    "lifecycle_transition",
    "created",
    "artifact_id",
    "artifact_kind",
    "exit_code",
    "step_kind",
    "source_rev",
    "error_domain",
    "stdout_truncated",
    "stderr_truncated",
)
_PERMANENT_COMPLETION_ERROR_CODES: frozenset[str] = frozenset(
    {"invalid_completion", "op_conflict", "request_digest_mismatch", "invalid_request"}
)
_PERMANENT_UPLOAD_ERROR_CODES: frozenset[str] = frozenset(
    {"artifact_forbidden", "op_not_active", "artifact_upload_limit", "invalid_request"}
)
_READ_ONLY_MESH_OPS: frozenset[str] = frozenset({"probe", "list_devices", "screenshot"})


def _is_permanent_upload_error(exc: MeshOperationError) -> bool:
    if exc.code in _PERMANENT_UPLOAD_ERROR_CODES:
        return True
    return exc.http_status in (400, 403, 404)


def _compact_413_result(entry: _WorkerOpEntry) -> MeshJobResult:
    """Build a bounded completion after HTTP 413 without failing successful mutations.

    Read operations whose essential payload (``png_b64``, ``devices``, ``manifest``) was
    discarded return an explicit ``MeshUploadRejected`` failure instead of fabricating
    empty successes; mutation operations retain ``ok=True`` so completed side effects
    are never misrepresented as failed.
    """
    preserved = {k: entry.data[k] for k in _COMPACT_LIFECYCLE_KEYS if k in entry.data}
    if isinstance(entry.data.get("stdout"), str) and entry.data["stdout"]:
        preserved["stdout_truncated"] = True
    if isinstance(entry.data.get("stderr"), str) and entry.data["stderr"]:
        preserved["stderr_truncated"] = True
    if entry.op in _READ_ONLY_MESH_OPS and entry.result_ok is True:
        msg = (
            "Frame transfer rejected (HTTP 413). Check proxy upload limits."
            if entry.op == "screenshot"
            else (
                f"Result transfer for {entry.op!r} rejected (HTTP 413). Check proxy upload limits."
            )
        )
        return MeshJobResult(
            ok=False,
            op=entry.op,
            outcome="failed",
            detail=msg,
            data=preserved,
            error=msg,
            error_type="MeshUploadRejected",
        )
    preserved["result_data_truncated"] = True
    if entry.result_ok is True:
        return MeshJobResult(
            ok=True,
            op=entry.op,
            outcome="completed",
            detail=(
                sanitize_single_line(entry.detail, max_len=256)
                or f"Completed {entry.op} (result payload compacted after HTTP 413)."
            ),
            data=preserved,
        )
    outcome = entry.outcome if entry.outcome in ("failed", "uncertain") else "failed"
    err_msg = (
        sanitize_single_line(entry.error or entry.detail, max_len=256)
        or f"Operation {entry.op} ended with outcome {outcome!r} (compacted after HTTP 413)."
    )
    return MeshJobResult(
        ok=False,
        op=entry.op,
        outcome=outcome,
        detail=err_msg,
        data=preserved,
        error=err_msg,
        error_type=entry.error_type or "FabricError",
    )


def _validate_completion_ack(resp: Mapping[str, Any], entry: _WorkerOpEntry) -> None:
    ack = resp.get("ack")
    if (
        resp.get("ok") is not True
        or not isinstance(ack, Mapping)
        or ack.get("accepted") is not True
        or ack.get("op_id") != entry.op_id
        or ack.get("job_id") != entry.job_id
    ):
        raise FabricError(
            f"Console returned invalid completion acknowledgement for op_id={entry.op_id!r}"
        )


def _build_artifact_transfer_failed_result(
    entry: _WorkerOpEntry, *, message: str, error_type: str
) -> MeshJobResult:
    """Build a compact failed completion reporting permanent CAS transfer failure."""
    preserved = {k: entry.data[k] for k in _COMPACT_LIFECYCLE_KEYS if k in entry.data}
    if isinstance(entry.data.get("stdout"), str) and entry.data["stdout"]:
        preserved["stdout_truncated"] = True
    if isinstance(entry.data.get("stderr"), str) and entry.data["stderr"]:
        preserved["stderr_truncated"] = True
    preserved["error_domain"] = "artifact_transfer"
    return MeshJobResult(
        ok=False,
        op=entry.op,
        outcome="failed",
        detail=message,
        data=preserved,
        error=message,
        error_type=error_type,
    )


def _deliver_completion(
    journal: WorkerOpJournal,
    entry: _WorkerOpEntry,
    *,
    origin: str,
    key: str,
    stop_event: threading.Event,
    once: bool,
    heartbeat_interval: float = _DEFAULT_HEARTBEAT_INTERVAL,
    raise_on_superseded: bool = False,
) -> bool:
    """Deliver one durable completion via ``action='complete'`` until acked or superseded.

    Keeps a lease heartbeat active across CAS artifact upload, retry backoff, and completion
    acknowledgement so large uploads or transient retries never expire the worker lease.
    For completed ``run_step`` entries with ``artifact_upload_pending=True``, uploads the
    locally cached CAS output artifact first with backoff on transient errors before sending
    ``action='complete'``. If the console rejects the archive with HTTP 413, keeps the
    completed build and ``artifact_id`` in the local journal and sends a compact failed
    ``artifact_transfer`` completion so the operator receives an immediate explanation.

    Returns ``True`` if the entry was acknowledged (or superseded when
    ``raise_on_superseded=False``), or ``False`` if ``stop_event`` interrupted delivery or
    delivery was permanently abandoned.
    """
    hb_abort = threading.Event()

    def _deliver_loop() -> bool:
        nonlocal entry
        delay = 1.0
        reupload_confirmed = False
        pending_is_repair = False
        transfer_failure_result: MeshJobResult | None = None
        while not stop_event.is_set() and not hb_abort.is_set():
            raw_aid = entry.data.get("artifact_id")
            if (
                transfer_failure_result is None
                and entry.artifact_upload_pending
                and entry.op == "run_step"
                and entry.result_ok is True
                and isinstance(raw_aid, str)
            ):
                store = ArtifactStore(journal.paths)
                try:
                    upload_worker_artifact(
                        origin,
                        key,
                        session_id=entry.session_id,
                        lease_generation=entry.lease_generation,
                        op_id=entry.op_id,
                        artifact_id=raw_aid,
                        store=store,
                    )
                except MeshWorkerRejected:
                    raise
                except MeshLeaseSuperseded:
                    journal.mark_acked(entry.op_id)
                    if raise_on_superseded:
                        raise
                    return True
                except ArtifactUnavailable:
                    if once:
                        raise
                    logger.exception("Cached artifact for %s is unavailable", entry.op_id)
                    journal.mark_delivery_abandoned(entry.op_id)
                    return False
                except ArtifactTransferLimit as exc:
                    # A local format limit cannot be repaired
                    # by retrying the same upload. Deliver a terminal receipt instead.
                    transfer_failure_result = _build_artifact_transfer_failed_result(
                        entry, message=exc.message, error_type=type(exc).__name__
                    )
                except MeshUploadRejected as exc:
                    logger.error(
                        "CAS artifact upload for %s rejected with HTTP 413; keeping completed "
                        "build %s in local journal and reporting artifact_transfer failure.",
                        entry.op_id,
                        raw_aid[:12],
                    )
                    transfer_failure_result = _build_artifact_transfer_failed_result(
                        entry,
                        message=(
                            f"Build succeeded locally (artifact {raw_aid[:12]} cached on worker) "
                            f"but CAS artifact upload was rejected (HTTP 413): {exc}. "
                            "Check proxy upload limits."
                        ),
                        error_type="MeshUploadRejected",
                    )
                except MeshOperationError as exc:
                    if _is_permanent_upload_error(exc):
                        if once:
                            raise
                        logger.error(
                            "CAS artifact upload for %s permanently rejected (%s: %s); marking "
                            "delivery abandoned in local journal and resuming lease polling.",
                            entry.op_id,
                            exc.code,
                            exc,
                        )
                        journal.mark_delivery_abandoned(entry.op_id)
                        return False
                    if once:
                        raise
                    logger.warning(
                        "CAS artifact upload failed transiently for %s (%s). Retrying in %.0fs.",
                        entry.op_id,
                        exc,
                        delay,
                    )
                    if hb_abort.is_set():
                        break
                    stop_event.wait(delay)
                    delay = min(delay * 2.0, _MAX_BACKOFF_SECONDS)
                    continue
                except (FabricError, OSError) as exc:
                    if once:
                        raise
                    logger.warning(
                        "CAS artifact upload failed transiently for %s (%s). Retrying in %.0fs.",
                        entry.op_id,
                        exc,
                        delay,
                    )
                    if hb_abort.is_set():
                        break
                    stop_event.wait(delay)
                    delay = min(delay * 2.0, _MAX_BACKOFF_SECONDS)
                    continue
                else:
                    journal.mark_artifact_uploaded(entry.op_id)
                    if pending_is_repair:
                        reupload_confirmed = True
                        pending_is_repair = False
                    delay = 1.0

            if hb_abort.is_set() or stop_event.is_set():
                break

            result = (
                transfer_failure_result
                if transfer_failure_result is not None
                else journal.build_completion_result(entry)
            )
            payload = _build_complete_payload(entry, result)
            try:
                resp = mesh_exchange(origin, "poll", key, payload)
                _validate_completion_ack(resp, entry)
            except MeshWorkerRejected:
                raise
            except MeshLeaseSuperseded:
                # Superseded by a newer lease generation; stop retrying this old lease.
                journal.mark_acked(entry.op_id)
                if raise_on_superseded:
                    raise
                return True
            except MeshUploadRejected:
                if transfer_failure_result is None and not entry.compacted:
                    compact = _compact_413_result(entry)
                    entry = journal.record_finished(
                        entry.op_id,
                        result=compact,
                        exec_ms=entry.exec_ms,
                        compacted=True,
                        artifact_upload_pending=entry.artifact_upload_pending,
                    )
                    continue
                if once:
                    raise
                # Proxy persistently rejects even the compacted completion with HTTP 413:
                # record a terminal delivery-abandoned state while preserving the result in the
                # local journal for deduplication/recovery so startup and lease polling can resume.
                logger.error(
                    "Mesh completion for %s persistently rejected with HTTP 413 even after "
                    "compaction; preserving outcome in local journal and resuming lease polling.",
                    entry.op_id,
                )
                journal.mark_delivery_abandoned(entry.op_id)
                return False
            except MeshOperationError as exc:
                # If the broker evicted the prior op record and created a fresh one with no
                # committed uploaded_artifact_id, schedule a CAS artifact upload through the
                # same transient-retry upload path above before retrying completion.
                if (
                    transfer_failure_result is None
                    and not reupload_confirmed
                    and exc.http_status == 400
                    and exc.code == "invalid_completion"
                    and entry.op == "run_step"
                    and entry.result_ok is True
                    and isinstance(raw_aid, str)
                ):
                    pending_is_repair = True
                    journal.mark_artifact_upload_pending(entry.op_id)
                    continue
                if exc.http_status == 400 and exc.code in _PERMANENT_COMPLETION_ERROR_CODES:
                    if once:
                        raise
                    logger.error(
                        "Mesh completion for %s permanently rejected (%s: %s); marking delivery "
                        "abandoned in local journal and resuming lease polling.",
                        entry.op_id,
                        exc.code,
                        exc,
                    )
                    journal.mark_delivery_abandoned(entry.op_id)
                    return False
                if once:
                    raise
                logger.warning(
                    "Mesh completion ack failed for %s (%s). Retrying in %.0fs.",
                    entry.op_id,
                    exc,
                    delay,
                )
                if hb_abort.is_set():
                    break
                stop_event.wait(delay)
                delay = min(delay * 2.0, _MAX_BACKOFF_SECONDS)
                continue
            except FabricError as exc:
                if once:
                    raise
                logger.warning(
                    "Mesh completion ack failed for %s (%s). Retrying in %.0fs.",
                    entry.op_id,
                    exc,
                    delay,
                )
                if hb_abort.is_set():
                    break
                stop_event.wait(delay)
                delay = min(delay * 2.0, _MAX_BACKOFF_SECONDS)
                continue

            journal.mark_acked(entry.op_id)
            return True
        return False

    delivered, hb_exc = _run_with_heartbeat(
        origin=origin,
        key=key,
        session_id=entry.session_id,
        lease_generation=entry.lease_generation,
        stop_event=stop_event,
        interval=heartbeat_interval,
        on_fatal=lambda _exc: hb_abort.set(),
        fn=_deliver_loop,
    )
    if isinstance(hb_exc, MeshWorkerRejected):
        raise hb_exc
    if isinstance(hb_exc, MeshLeaseSuperseded):
        journal.mark_acked(entry.op_id)
        if raise_on_superseded:
            raise hb_exc
        return True
    return bool(delivered)


def _run_with_heartbeat(
    *,
    origin: str,
    key: str,
    session_id: str,
    lease_generation: int,
    stop_event: threading.Event,
    interval: float,
    fn: Any,
    on_fatal: Any = None,
) -> tuple[Any, Exception | None]:
    """Run ``fn()`` while emitting periodic ``action='heartbeat'`` keepalives."""
    done = threading.Event()
    fatal_exc: list[Exception] = []

    def _beat() -> None:
        while not done.wait(interval) and not stop_event.is_set():
            try:
                mesh_exchange(
                    origin,
                    "poll",
                    key,
                    {
                        "protocol_version": MESH_PROTOCOL_VERSION,
                        "action": "heartbeat",
                        "session_id": session_id,
                        "lease_generation": lease_generation,
                    },
                )
            except (MeshWorkerRejected, MeshLeaseSuperseded) as exc:
                fatal_exc.append(exc)
                if on_fatal is not None:
                    with contextlib.suppress(Exception):
                        on_fatal(exc)
                return
            except FabricError:
                # Transient network blip during execution: keep waiting for completion ack.
                continue

    hb_thread = threading.Thread(target=_beat, name="simbox-mesh-heartbeat", daemon=True)
    hb_thread.start()
    try:
        res = fn()
    finally:
        done.set()
        hb_thread.join(timeout=2.0)
    return res, (fatal_exc[0] if fatal_exc else None)


def _execute_leased_with_journal(
    journal: WorkerOpJournal,
    driver: SimboxDriver,
    *,
    origin: str,
    key: str,
    session_id: str,
    lease_generation: int,
    op_id: str,
    job_id: str,
    request_digest: str,
    raw_job: object,
    work_dir: Path,
    node_id: str,
    labels: tuple[str, ...],
    stop_event: threading.Event,
    heartbeat_interval: float,
    paths: SimboxPaths | None = None,
    allow_remote_exec: bool = False,
    exec_root: Path | None = None,
    supported_steps: Sequence[StepKind] | None = None,
) -> tuple[_WorkerOpEntry | None, Exception | None]:
    if not isinstance(raw_job, Mapping):
        logger.warning("Ignoring malformed non-object leased mesh job")
        return None, None
    try:
        job_request = MeshJobRequest.from_dict(raw_job)
    except FabricError as exc:
        logger.warning("Ignoring malformed leased mesh job: %s", exc)
        return None, None

    if job_request.node_id != node_id:
        entry = journal.record_running(
            op_id=op_id,
            job_id=job_id,
            op=job_request.op,
            request_digest=request_digest,
            session_id=session_id,
            lease_generation=lease_generation,
        )
        mismatch = MeshJobResult(
            ok=False,
            op=job_request.op,
            outcome="failed",
            error=f"Leased job node_id {job_request.node_id!r} != worker {node_id!r}",
            error_type="FabricError",
        )
        return journal.record_finished(entry.op_id, result=mismatch, exec_ms=0.0), None

    if job_request.request_digest != request_digest:
        entry = journal.record_running(
            op_id=op_id,
            job_id=job_id,
            op=job_request.op,
            request_digest=request_digest,
            session_id=session_id,
            lease_generation=lease_generation,
        )
        bad_digest = MeshJobResult(
            ok=False,
            op=job_request.op,
            outcome="failed",
            error="Leased job request_digest does not match canonical request payload",
            error_type="FabricError",
        )
        return journal.record_finished(entry.op_id, result=bad_digest, exec_ms=0.0), None

    # Deduplication against durable worker op journal: NEVER re-run a known op_id.
    prior = journal.get(op_id)
    if prior is not None:
        if prior.request_digest != request_digest:
            conflict_res = MeshJobResult(
                ok=False,
                op=job_request.op,
                outcome="failed",
                error=f"Worker journal op_id {op_id!r} digest mismatch; refusing re-execution",
                error_type="MeshOperationError",
            )
            return (
                _WorkerOpEntry(
                    op_id=op_id,
                    job_id=job_id,
                    op=job_request.op,
                    request_digest=request_digest,
                    session_id=session_id,
                    lease_generation=lease_generation,
                    state="failed",
                    acked=False,
                    seq=prior.seq,
                    exec_ms=0.0,
                    result_ok=False,
                    outcome="failed",
                    detail=conflict_res.detail,
                    error=conflict_res.error,
                    error_type=conflict_res.error_type,
                ),
                None,
            )
        if prior.state in ("completed", "failed"):
            # Replay exact stored result under the current job_id/session without calling driver!
            # For completed builds with an output artifact, require CAS upload confirmation in
            # _deliver_completion before sending action='complete' so broker eviction or transient
            # upload errors never lose the completed build.
            prior_aid = prior.data.get("artifact_id")
            needs_upload = (
                prior.op == "run_step" and prior.result_ok is True and isinstance(prior_aid, str)
            )
            prior.job_id = job_id
            prior.session_id = session_id
            prior.lease_generation = lease_generation
            prior.acked = False
            prior.delivery_abandoned = False
            if needs_upload:
                prior.artifact_upload_pending = True
            journal._save()
            return prior, None
        # Prior state is "running" or "uncertain": never re-execute or stop device!
        uncertain = MeshJobResult(
            ok=False,
            op=job_request.op,
            outcome="uncertain",
            detail=(
                "Operation was previously interrupted on this worker; outcome is uncertain. "
                "Inspect device state before retrying."
            ),
            error="Operation outcome is uncertain after prior worker interruption.",
            error_type="MeshOperationError",
        )
        prior.job_id = job_id
        prior.session_id = session_id
        prior.lease_generation = lease_generation
        return journal.record_finished(op_id, result=uncertain, exec_ms=prior.exec_ms), None

    # Persist "running" intent BEFORE invoking driver.
    journal.record_running(
        op_id=op_id,
        job_id=job_id,
        op=job_request.op,
        request_digest=request_digest,
        session_id=session_id,
        lease_generation=lease_generation,
    )

    effective_paths = paths if paths is not None else journal.paths
    started = time.monotonic()
    result, hb_exc = _run_with_heartbeat(
        origin=origin,
        key=key,
        session_id=session_id,
        lease_generation=lease_generation,
        stop_event=stop_event,
        interval=heartbeat_interval,
        fn=lambda: execute_mesh_job(
            driver,
            job_request,
            work_dir=work_dir,
            node_id=node_id,
            labels=labels,
            paths=effective_paths,
            origin=origin,
            key=key,
            session_id=session_id,
            lease_generation=lease_generation,
            allow_remote_exec=allow_remote_exec,
            exec_root=exec_root,
            defer_artifact_upload=True,
            supported_steps=supported_steps,
        ),
    )
    exec_ms = sanitize_optional_timing_ms((time.monotonic() - started) * 1000.0)
    raw_aid = result.data.get("artifact_id")
    needs_upload = job_request.op == "run_step" and result.ok is True and isinstance(raw_aid, str)
    finished_entry = journal.record_finished(
        op_id,
        result=result,
        exec_ms=exec_ms,
        artifact_upload_pending=needs_upload,
    )
    return finished_entry, hb_exc


def _read_saved_credential_generation(
    paths: SimboxPaths, *, origin: str, node_id: str, key: str
) -> int | None:
    """Best-effort lookup of initial ``lease_generation`` from saved credentials."""
    try:
        cred = load_mesh_worker_credentials(paths, node_id=node_id, origin=origin)
    except FabricError:
        return None
    if not secrets.compare_digest(cred["key"], key):
        return None
    gen = cred.get("lease_generation")
    return gen if isinstance(gen, int) and not isinstance(gen, bool) else None


def _recover_completions(
    journal: WorkerOpJournal,
    *,
    origin: str,
    key: str,
    stop_event: threading.Event,
    once: bool,
    heartbeat_interval: float = _DEFAULT_HEARTBEAT_INTERVAL,
) -> None:
    """Flush the recorded lease before a new session, independent of backend health."""
    for entry in journal.reconcile_startup():
        if stop_event.is_set():
            return
        _deliver_completion(
            journal,
            entry,
            origin=origin,
            key=key,
            stop_event=stop_event,
            once=once,
            heartbeat_interval=heartbeat_interval,
            raise_on_superseded=False,
        )


def serve_mesh_worker(
    paths: SimboxPaths,
    *,
    origin: str,
    key: str,
    node_id: str,
    driver: SimboxDriver,
    initial_manifest: NodeCapabilityManifest,
    labels: tuple[str, ...] = (),
    enrollment_id: str | None = None,
    session_id: str | None = None,
    expected_generation: int | None = None,
    stop_event: threading.Event | None = None,
    once: bool = False,
    heartbeat_refresh_seconds: float = 15.0,
    execution_heartbeat_seconds: float = _DEFAULT_HEARTBEAT_INTERVAL,
    allow_remote_exec: bool = False,
    exec_root: Path | None = None,
) -> None:
    """Run the outbound mesh worker with durable journal recovery and lease fencing."""
    canonical = normalize_console_origin(origin)
    clean_key = validate_worker_token(key)
    clean_id = validate_fabric_slug(node_id, "node_id")
    clean_labels = _sanitize_worker_labels(labels)
    if not isinstance(allow_remote_exec, bool):
        raise FabricError(
            f"allow_remote_exec must be a bool, got {type(allow_remote_exec).__name__}"
        )
    resolved_exec_root: Path | None = None
    if exec_root is not None:
        raw_root = Path(exec_root)
        if not raw_root.exists() or not raw_root.is_dir():
            raise FabricError(f"exec_root does not exist or is not a directory: {raw_root}")
        resolved_exec_root = raw_root.resolve(strict=True)
    if allow_remote_exec and resolved_exec_root is None:
        raise FabricError("allow_remote_exec=True requires an explicit exec_root directory")
    advertised_features = compute_worker_mesh_features(
        allow_remote_exec=allow_remote_exec,
        exec_root=resolved_exec_root,
        backend=driver.backend,
    )
    explicit_session = validate_session_id(session_id) if session_id is not None else None
    refresh_interval = validate_mesh_timeout(
        heartbeat_refresh_seconds,
        field_name="heartbeat_refresh_seconds",
        minimum=0.05,
        maximum=MAX_MESH_TIMEOUT_SECONDS,
    )
    exec_hb_interval = validate_mesh_timeout(
        execution_heartbeat_seconds,
        field_name="execution_heartbeat_seconds",
        minimum=0.05,
        maximum=MAX_MESH_TIMEOUT_SECONDS,
    )
    if not isinstance(once, bool):
        raise FabricError(f"once must be a bool, got {type(once).__name__}")

    active_stop = stop_event if stop_event is not None else threading.Event()
    work_dir = paths.home / "mesh" / "work"
    manifest = normalize_remote_manifest(
        initial_manifest.to_dict(), node_id=clean_id, forced_labels=clean_labels
    )

    journal = WorkerOpJournal(
        paths, origin=canonical, node_id=clean_id, enrollment_id=enrollment_id
    )
    try:
        # Step 1: Startup recovery — mark interrupted running ops uncertain, flush unacked
        # completions under their recorded previous session/generation BEFORE taking over!
        _recover_completions(
            journal,
            origin=canonical,
            key=clean_key,
            stop_event=active_stop,
            once=once,
            heartbeat_interval=exec_hb_interval,
        )

        # Step 2: Explicitly establish this worker session and fetch lease_generation.
        # Persist session intent BEFORE sending establish so if this worker crashes after the
        # broker commits a takeover but before saving the new generation, restart reuses the
        # exact same session_id and recovers idempotently instead of getting stuck on stale_lease!
        clean_session = (
            explicit_session
            if explicit_session is not None
            else (journal.pending_session_id or f"s-{secrets.token_hex(12)}")
        )
        journal.record_pending_session(clean_session)
        target_expected_gen: int | None = (
            validate_lease_generation(expected_generation, field_name="expected_generation")
            if expected_generation is not None
            else journal.last_lease_generation
        )
        if target_expected_gen is None:
            target_expected_gen = _read_saved_credential_generation(
                paths, origin=canonical, node_id=clean_id, key=clean_key
            )
        delay = 1.0
        lease_generation: int | None = None
        while not active_stop.is_set() and lease_generation is None:
            est_payload: dict[str, Any] = {
                "protocol_version": MESH_PROTOCOL_VERSION,
                "action": "establish",
                "session_id": clean_session,
                "manifest": manifest.to_dict(),
                "mesh_features": list(advertised_features),
            }
            if target_expected_gen is not None:
                est_payload["expected_generation"] = target_expected_gen
            try:
                est_resp = mesh_exchange(
                    canonical,
                    "poll",
                    clean_key,
                    est_payload,
                )
            except (MeshWorkerRejected, MeshLeaseSuperseded):
                raise
            except FabricError as exc:
                if once:
                    raise
                logger.warning("Mesh session establish failed (%s). Retrying in %.0fs.", exc, delay)
                active_stop.wait(delay)
                delay = min(delay * 2.0, _MAX_BACKOFF_SECONDS)
                continue

            lease_generation = validate_lease_generation(est_resp.get("lease_generation"))
            est_enrollment = est_resp.get("enrollment_id")
            if isinstance(est_enrollment, str):
                journal.bind_enrollment(est_enrollment)
            journal.record_established(lease_generation)

        if lease_generation is None or active_stop.is_set():
            return

        last_probe = time.monotonic()
        delay = 1.0

        # Step 3: Main lease -> execute -> separate completion ack loop.
        while not active_stop.is_set():
            if time.monotonic() - last_probe >= refresh_interval:
                try:
                    probed = driver.probe_capabilities(node_id=clean_id, labels=clean_labels)
                    manifest = normalize_remote_manifest(
                        probed.to_dict(), node_id=clean_id, forced_labels=clean_labels
                    )
                except (SimboxError, OSError, ValueError, RuntimeError) as exc:
                    logger.warning("Mesh worker capability refresh failed: %s", exc)
                last_probe = time.monotonic()

            try:
                message = mesh_exchange(
                    canonical,
                    "poll",
                    clean_key,
                    {
                        "protocol_version": MESH_PROTOCOL_VERSION,
                        "action": "lease",
                        "session_id": clean_session,
                        "lease_generation": lease_generation,
                        "manifest": manifest.to_dict(),
                    },
                )
            except (MeshWorkerRejected, MeshLeaseSuperseded):
                raise
            except FabricError as exc:
                if once:
                    raise
                logger.warning("Mesh console unavailable (%s). Retrying in %.0fs.", exc, delay)
                active_stop.wait(delay)
                delay = min(delay * 2.0, _MAX_BACKOFF_SECONDS)
                continue

            delay = 1.0
            raw_job_id = message.get("job_id")
            raw_job = message.get("job")
            if raw_job_id is None or raw_job is None:
                if once:
                    return
                continue

            try:
                job_id = validate_job_id(raw_job_id)
                op_id = validate_op_id(message.get("op_id"))
                leased_gen = validate_lease_generation(message.get("lease_generation"))
                req_digest = validate_request_digest(message.get("request_digest"))
            except FabricError as exc:
                logger.warning("Ignoring malformed leased mesh job envelope: %s", exc)
                if once:
                    return
                continue

            if leased_gen != lease_generation:
                logger.warning(
                    "Ignoring leased job with mismatched lease_generation %s != %s",
                    leased_gen,
                    lease_generation,
                )
                if once:
                    return
                continue

            finished_entry, hb_exc = _execute_leased_with_journal(
                journal,
                driver,
                origin=canonical,
                key=clean_key,
                session_id=clean_session,
                lease_generation=lease_generation,
                op_id=op_id,
                job_id=job_id,
                request_digest=req_digest,
                raw_job=raw_job,
                work_dir=work_dir,
                node_id=clean_id,
                labels=clean_labels,
                stop_event=active_stop,
                heartbeat_interval=exec_hb_interval,
                paths=paths,
                allow_remote_exec=allow_remote_exec,
                exec_root=resolved_exec_root,
                supported_steps=manifest.supported_steps,
            )
            if finished_entry is None:
                if once:
                    return
                continue

            if isinstance(hb_exc, MeshWorkerRejected):
                raise hb_exc
            if isinstance(hb_exc, MeshLeaseSuperseded):
                journal.mark_acked(finished_entry.op_id)
                raise hb_exc

            _deliver_completion(
                journal,
                finished_entry,
                origin=canonical,
                key=clean_key,
                stop_event=active_stop,
                once=once,
                heartbeat_interval=exec_hb_interval,
                raise_on_superseded=True,
            )
            if once:
                # Never poll for a second lease in --once mode after completing one job.
                return
    finally:
        journal.close()


def run_mesh_worker(
    paths: SimboxPaths,
    config: MeshWorkerConfig,
    *,
    join_code: str | None = None,
    registry: DriverRegistry | None = None,
    stop_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Pair (or resume) a local driver with a remote console and run the worker loop."""
    if not isinstance(config, MeshWorkerConfig):
        raise FabricError(f"config must be a MeshWorkerConfig, got {type(config).__name__}")

    if config.resume:
        record = load_mesh_worker_credentials(
            paths, node_id=config.node_id, origin=config.origin, backend=config.backend
        )
        effective_labels = _sanitize_worker_labels(
            tuple(
                dict.fromkeys(
                    (
                        *validate_mesh_labels(record["forced_labels"]),
                        *validate_mesh_labels(config.labels),
                    )
                )
            )
        )
        try:
            driver, manifest = select_local_worker_driver(
                paths,
                backend=BackendKind(record["backend"]),
                registry=registry,
                node_id=record["node_id"],
                labels=effective_labels,
            )
        except FabricError:
            # A local outage must not strand previously completed mutations.
            # Never establish a replacement session with an unavailable backend.
            with contextlib.closing(
                WorkerOpJournal(
                    paths,
                    origin=record["origin"],
                    node_id=record["node_id"],
                    enrollment_id=record.get("enrollment_id"),
                )
            ) as journal:
                _recover_completions(
                    journal,
                    origin=record["origin"],
                    key=record["key"],
                    stop_event=stop_event or threading.Event(),
                    once=config.once,
                )
            raise
    else:
        if config.origin is None or join_code is None:
            raise FabricError(
                "Both console origin and one-time join code are required to pair a new mesh worker",
                hint="Pass an https:// origin + join code from 'simbox mesh code', or --resume.",
            )
        driver, manifest = select_local_worker_driver(
            paths,
            backend=config.backend,
            registry=registry,
            node_id=config.node_id,
            labels=config.labels,
        )
        advertised_features = compute_worker_mesh_features(
            allow_remote_exec=config.allow_remote_exec,
            exec_root=config.exec_root,
            backend=driver.backend,
        )
        record = pair_mesh_worker(
            paths,
            origin=config.origin,
            code=join_code,
            driver=driver,
            manifest=manifest,
            node_id=config.node_id,
            labels=config.labels,
            mesh_features=advertised_features,
        )
        effective_labels = _sanitize_worker_labels(record["forced_labels"])

    node_id = record["node_id"]
    normalized = normalize_remote_manifest(
        manifest.to_dict(), node_id=node_id, forced_labels=effective_labels
    )
    serve_mesh_worker(
        paths,
        origin=record["origin"],
        key=record["key"],
        node_id=node_id,
        driver=driver,
        initial_manifest=normalized,
        labels=effective_labels,
        enrollment_id=record.get("enrollment_id"),
        expected_generation=None if config.resume else record.get("lease_generation"),
        stop_event=stop_event,
        once=config.once,
        heartbeat_refresh_seconds=config.heartbeat_refresh_seconds,
        allow_remote_exec=config.allow_remote_exec,
        exec_root=config.exec_root,
    )
    return {
        "ok": True,
        "origin": record["origin"],
        "node_id": node_id,
        "backend": driver.backend.value,
        "provenance": normalized.provenance.value,
        "labels": list(normalized.labels),
        "mesh_features": list(
            compute_worker_mesh_features(
                allow_remote_exec=config.allow_remote_exec,
                exec_root=config.exec_root,
                backend=driver.backend,
            )
        ),
        "resumed": config.resume,
        "once": config.once,
        "credential_path": str(worker_credential_path(paths, node_id)),
    }


def _execute_handoff(workspace: Path, phase: str, seed: bytes) -> None:
    """The only supported effects are a private copy and its removal."""
    target = workspace / "fork.simstate"
    if phase == "cleanup":
        target.unlink(missing_ok=True)
    elif phase == "fork":
        atomic_write_bytes(target, seed, mode=0o600)
    else:
        reject("invalid_phase")
    _fsync_dir_strict(workspace)


def run_handoff_once(
    home: Path,
    origin: str,
    key: str,
    session: Mapping[str, Any],
    request: dict[str, Any],
    credential: str,
) -> dict[str, Any]:
    """Poll one explicitly approved run using an established outbound mesh session."""
    body = validate_request(request)
    if (
        session.keys() != {"protocol_version", "session_id", "lease_generation"}
        or session["lease_generation"] != body["lease_generation"]
    ):
        reject("invalid_session")
    poll = dict(session, action="handoff", request=body, credential=credential)
    # Authorize the exact scope without dispatching. A retry must not be
    # able to overtake the first dispatch before its journal exists.
    check = mesh_exchange(origin, "poll", key, dict(poll, preflight=True))
    if validate_request(check.get("request")) != body:
        reject("invalid_dispatch")
    if check.get("ready") is not True:
        if "phase" in check and check["phase"] is None:
            return check
        reject("invalid_dispatch")
    workspace = home
    for part in ("mesh", "handoffs", body["project_id"], body["target_id"], body["op_id"]):
        workspace = workspace / part
        workspace.mkdir(mode=0o700, exist_ok=True)
        if workspace.is_symlink() or not workspace.is_dir():
            reject("unsafe_workspace")
        _fsync_dir_strict(workspace.parent)
    fd = os.open(workspace, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        job = mesh_exchange(origin, "poll", key, poll)
        if validate_request(job.get("request")) != body or "phase" not in job:
            reject("invalid_dispatch")
        phase = job["phase"]
        if phase is None:
            return job
        if phase not in ("fork", "cleanup") or time.time() >= body["expires_at"]:
            reject("invalid_dispatch")
        journal = workspace / (phase + ".json")
        try:
            saved = json.loads(read_bounded_regular_bytes(journal, 8192))
        except FileNotFoundError:
            # After a lost dispatch we cannot prove a missing journal means
            # no effect. A new host must never repeat the original copy.
            saved = dict(request=body, phase=phase, result="uncertain")
            if job.get("retry") is False:
                seed = b""
                if phase == "fork":
                    encoded = job.get("seed")
                    if not isinstance(encoded, str) or len(encoded) > 22000:
                        reject("invalid_seed")
                    try:
                        seed = base64.b64decode(encoded, validate=True)
                    except ValueError:
                        reject("invalid_seed")
                    if digest(seed) != body["artifact_id"] or seed != synthetic_seed(home):
                        reject("invalid_seed")
                atomic_write_json(journal, dict(saved, result="started"), mode=0o600)
                _fsync_dir_strict(workspace)
                try:
                    _execute_handoff(workspace, phase, seed)
                except OSError:
                    pass  # The rename or unlink may already have committed.
                else:
                    saved["result"] = "completed"
        if validate_request(saved.get("request")) != body or saved.get("phase") != phase:
            reject("journal_mismatch")
        if saved["result"] == "started":
            saved["result"] = "uncertain"
        if saved["result"] not in ("uncertain", "completed"):
            reject("invalid_journal")
        atomic_write_json(journal, saved, mode=0o600)
        _fsync_dir_strict(workspace)
        ack = mesh_exchange(origin, "poll", key, dict(poll, phase=phase, result=saved["result"]))
        if (
            validate_request(ack.get("request")) != body
            or ack.get("phase") != phase
            or ack.get("result") != saved["result"]
        ):
            reject("invalid_ack")
        return ack
    finally:
        os.close(fd)


__all__ = [
    "WORKER_JOURNAL_SCHEMA_VERSION",
    "MeshLeaseSuperseded",
    "MeshUploadRejected",
    "MeshWorkerConfig",
    "MeshWorkerRejected",
    "WorkerOpJournal",
    "compute_worker_mesh_features",
    "download_worker_artifact",
    "execute_mesh_job",
    "load_mesh_worker_credentials",
    "mesh_exchange",
    "pair_mesh_worker",
    "run_handoff_once",
    "run_mesh_worker",
    "select_local_worker_driver",
    "serve_mesh_worker",
    "upload_worker_artifact",
    "worker_credential_path",
    "worker_journal_dir",
    "worker_journal_path",
]
