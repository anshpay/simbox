"""Thread-safe outbound multi-node mesh broker with digest-only persistence."""

from __future__ import annotations

import hashlib
import math
import os
import re
import secrets
import stat
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from simbox.core.fs import atomic_write_json, fsync_dir, read_bounded_regular_bytes
from simbox.core.validate import has_control_chars, has_surrogates, strict_json_loads
from simbox.errors import FabricError
from simbox.fabric.mesh_protocol import (
    DEFAULT_JOIN_CODE_TTL_SECONDS,
    MAX_MESH_NODES,
    MAX_PENDING_JOBS_PER_NODE,
    MESH_OFFLINE_SECONDS,
    MESH_POLL_SECONDS,
    MeshJobRequest,
    MeshJobResult,
    MeshNodeRecord,
    normalize_remote_manifest,
    validate_job_id,
    validate_join_code,
    validate_join_ttl,
    validate_mesh_job_request,
    validate_mesh_job_result,
    validate_mesh_labels,
    validate_worker_token,
)
from simbox.fabric.models import (
    BackendKind,
    HardwareProvenance,
    NodeCapabilityManifest,
    validate_fabric_slug,
)
from simbox.fabric.protocol import merge_labels, utc_now_iso

MESH_REGISTRY_SCHEMA_VERSION = 1
MAX_REGISTRY_BYTES = 256 * 1024
MAX_ACTIVE_JOIN_CODES = 32
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)


@dataclass(frozen=True)
class _JoinCodeEntry:
    code: str
    node_id: str | None
    labels: tuple[str, ...]
    expires_at: float


@dataclass
class _EnrolledNode:
    node_id: str
    digest: str
    backend: BackendKind
    provenance: HardwareProvenance
    forced_labels: tuple[str, ...]
    labels: tuple[str, ...]
    enrolled_at: str
    last_seen: float = float("-inf")
    manifest: NodeCapabilityManifest | None = None


@dataclass
class _PendingJob:
    job_id: str
    node_id: str
    request: MeshJobRequest
    deadline: float
    sent: bool = False
    result: MeshJobResult | None = None


def _strip_local_labels(labels: Sequence[object]) -> tuple[str, ...]:
    return tuple(lbl for lbl in validate_mesh_labels(labels) if lbl.strip().lower() != "local")


def _parse_persisted_node(
    raw_node_id: object, raw_entry: object, seen_digests: set[str]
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
    return _EnrolledNode(
        node_id=clean_id,
        digest=digest,
        backend=backend,
        provenance=provenance,
        forced_labels=non_local,
        labels=merged,
        enrolled_at=enrolled_at,
    )


class MeshBroker:
    """Thread-safe multi-node outbound worker broker persisting only SHA-256 digests."""

    def __init__(self, home: Path) -> None:
        self.home = Path(home)
        self.mesh_dir = self.home / "mesh"
        self.registry_path = self.mesh_dir / "nodes.json"
        self._cond = threading.Condition()
        self._codes: dict[str, _JoinCodeEntry] = {}
        self._pending: dict[str, _PendingJob] = {}
        self._closed = False
        self._nodes: dict[str, _EnrolledNode] = self._load_nodes()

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

    def _load_nodes(self) -> dict[str, _EnrolledNode]:
        self._verify_mesh_dir(create=False)
        try:
            raw_bytes = read_bounded_regular_bytes(self.registry_path, MAX_REGISTRY_BYTES)
        except FileNotFoundError:
            return {}
        except OSError as exc:
            raise FabricError(
                f"Failed to read mesh node registry {self.registry_path}: {exc}",
                hint="Ensure nodes.json is a readable regular file (not a symlink or directory).",
            ) from exc

        try:
            parsed = strict_json_loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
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
        raw_nodes = parsed.get("nodes")
        if not isinstance(raw_nodes, Mapping):
            raise FabricError(f"Corrupt mesh node registry {self.registry_path}: invalid 'nodes'")
        if len(raw_nodes) > MAX_MESH_NODES:
            raise FabricError(
                f"Mesh node registry exceeds maximum node count ({len(raw_nodes)} > "
                f"{MAX_MESH_NODES})"
            )

        seen_digests: set[str] = set()
        loaded: dict[str, _EnrolledNode] = {}
        for raw_node_id, raw_entry in raw_nodes.items():
            node = _parse_persisted_node(raw_node_id, raw_entry, seen_digests)
            loaded[node.node_id] = node
        return loaded

    def _save_nodes_unlocked(self, nodes: Mapping[str, _EnrolledNode]) -> None:
        try:
            self._verify_mesh_dir(create=True)
            if os.path.lexists(self.registry_path) and not stat.S_ISREG(
                os.lstat(self.registry_path).st_mode
            ):
                raise FabricError(f"Refusing non-regular mesh registry path {self.registry_path}")
            payload = {
                "schema_version": MESH_REGISTRY_SCHEMA_VERSION,
                "nodes": {
                    node_id: {
                        "digest": node.digest,
                        "backend": node.backend.value,
                        "provenance": node.provenance.value,
                        "labels": list(node.labels),
                        "enrolled_at": node.enrolled_at,
                    }
                    for node_id, node in sorted(nodes.items())
                },
            }
            atomic_write_json(self.registry_path, payload, mode=0o600)
            fsync_dir(self.mesh_dir)
        except FabricError:
            raise
        except OSError as exc:
            raise FabricError(
                f"Failed to persist mesh node registry {self.registry_path}: {exc}",
                hint="Check disk space and permissions for SIMBOX_HOME/mesh.",
            ) from exc

    def _prune_expired_codes_unlocked(self, now: float) -> None:
        for code in [c for c, entry in self._codes.items() if entry.expires_at <= now]:
            del self._codes[code]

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
        return sum(1 for j in self._pending.values() if j.node_id == node_id and j.result is None)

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
                raise FabricError("Mesh broker is closed")
            now = time.monotonic()
            self._prune_expired_codes_unlocked(now)
            if len(self._nodes) >= MAX_MESH_NODES:
                raise FabricError(
                    f"Maximum enrolled mesh nodes reached ({MAX_MESH_NODES})",
                    hint="Revoke an unused mesh node before enrolling another.",
                )
            if clean_node_id is not None and clean_node_id in self._nodes:
                raise FabricError(
                    f"Mesh node {clean_node_id!r} is already enrolled",
                    hint="Revoke it first before re-enrolling.",
                )
            if len(self._codes) >= MAX_ACTIVE_JOIN_CODES:
                raise FabricError(
                    f"Too many active mesh join codes ({MAX_ACTIVE_JOIN_CODES})",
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
            matched: _JoinCodeEntry | None = None
            for entry in self._codes.values():
                if secrets.compare_digest(entry.code, clean_code):
                    matched = entry
            if matched is None:
                return None

            if not isinstance(payload, Mapping) or not isinstance(payload.get("manifest"), Mapping):
                raise FabricError("Mesh pair payload requires a JSON object with 'manifest'")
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
                raise FabricError(
                    f"Mesh node {target_id!r} is already enrolled",
                    hint="Revoke it first before re-enrolling.",
                )
            if len(self._nodes) >= MAX_MESH_NODES:
                raise FabricError(
                    f"Maximum enrolled mesh nodes reached ({MAX_MESH_NODES})",
                    hint="Revoke an unused mesh node before enrolling another.",
                )

            normalized = normalize_remote_manifest(
                raw_manifest, node_id=target_id, forced_labels=matched.labels
            )
            validate_mesh_labels(normalized.labels)

            token = secrets.token_urlsafe(32)
            new_node = _EnrolledNode(
                node_id=target_id,
                digest=hashlib.sha256(token.encode("ascii")).hexdigest(),
                backend=normalized.backend,
                provenance=normalized.provenance,
                forced_labels=matched.labels,
                labels=normalized.labels,
                enrolled_at=utc_now_iso(),
                last_seen=time.monotonic(),
                manifest=normalized,
            )
            self._save_nodes_unlocked({**self._nodes, target_id: new_node})
            self._codes.pop(matched.code, None)
            self._nodes[target_id] = new_node
            self._cond.notify_all()
            return {
                "key": token,
                "node_id": target_id,
                "labels": list(normalized.labels),
                "backend": normalized.backend.value,
                "provenance": normalized.provenance.value,
            }

    def authenticate_worker(self, token: str) -> str | None:
        """Return the enrolled ``node_id`` matching ``token``, or ``None``."""
        with self._cond:
            return self._authenticate_unlocked(token)

    def revoke_node(self, node_id: str) -> bool:
        """Revoke an enrolled mesh node and fail any of its pending jobs."""
        clean_id = validate_fabric_slug(node_id, "node_id")
        with self._cond:
            if clean_id not in self._nodes:
                return False
            self._save_nodes_unlocked(
                {nid: entry for nid, entry in self._nodes.items() if nid != clean_id}
            )
            del self._nodes[clean_id]
            for jid in [jid for jid, job in self._pending.items() if job.node_id == clean_id]:
                job = self._pending.pop(jid)
                if job.result is None:
                    job.result = MeshJobResult(
                        ok=False, op=job.request.op, error="Node revoked", error_type="FabricError"
                    )
            self._cond.notify_all()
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
                    ).to_dict()
                )
            return records

    def submit_job(self, raw_request: Mapping[str, Any]) -> dict[str, Any]:
        """Enqueue a validated job on an online mesh node and wait for its result."""
        request = validate_mesh_job_request(raw_request)
        with self._cond:
            if self._closed:
                raise FabricError("Mesh broker is closed")
            entry = self._nodes.get(request.node_id)
            if entry is None:
                raise FabricError(
                    f"Mesh node {request.node_id!r} is not enrolled",
                    hint="Enroll the worker with 'simbox mesh code' and 'simbox mesh join'.",
                )
            now = time.monotonic()
            if not self._is_online(entry, now):
                raise FabricError(
                    f"Mesh node {request.node_id!r} is offline",
                    hint="Ensure the paired mesh worker is running and polling this console.",
                )
            if self._active_jobs_for(request.node_id) >= MAX_PENDING_JOBS_PER_NODE:
                raise FabricError(
                    f"Mesh node {request.node_id!r} is busy "
                    f"({MAX_PENDING_JOBS_PER_NODE} pending jobs)",
                    hint="Wait for in-flight jobs to finish and retry.",
                )

            job_id = secrets.token_hex(16)
            deadline = now + request.timeout_seconds
            pending = _PendingJob(
                job_id=job_id, node_id=request.node_id, request=request, deadline=deadline
            )
            self._pending[job_id] = pending
            self._cond.notify_all()
            try:
                self._cond.wait_for(
                    lambda: (
                        pending.result is not None or job_id not in self._pending or self._closed
                    ),
                    timeout=max(0.0, deadline - time.monotonic()),
                )
                if pending.result is None:
                    if self._closed:
                        raise FabricError(
                            f"Mesh broker closed while waiting for {request.op!r} "
                            f"on {request.node_id!r}"
                        )
                    if request.node_id not in self._nodes:
                        raise FabricError(
                            f"Mesh node {request.node_id!r} disconnected while executing "
                            f"{request.op!r}"
                        )
                    raise FabricError(
                        f"Timed out after {request.timeout_seconds:g}s waiting for "
                        f"{request.op!r} on mesh node {request.node_id!r}",
                        hint="Check worker connectivity and device state before retrying.",
                    )
                return pending.result.to_dict()
            finally:
                self._pending.pop(job_id, None)

    def poll(self, token: str, payload: Mapping[str, Any]) -> dict[str, Any] | None:
        """Authenticate a worker poll, ingest heartbeat/result, and lease the next job."""
        with self._cond:
            if self._closed:
                return None
            node_id = self._authenticate_unlocked(token)
            if node_id is None:
                return None
            if not isinstance(payload, Mapping):
                raise FabricError("Mesh poll payload must be a JSON object")

            entry = self._nodes[node_id]
            enrolled_digest = entry.digest
            raw_manifest = payload.get("manifest")
            if raw_manifest is not None:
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
                entry.manifest = normalized
                entry.labels = normalized.labels

            entry.last_seen = time.monotonic()

            raw_job_id, raw_result = payload.get("job_id"), payload.get("result")
            if raw_job_id is not None and raw_result is not None:
                job = self._pending.get(validate_job_id(raw_job_id))
                if job is not None and job.sent and job.node_id == node_id and job.result is None:
                    job.result = validate_mesh_job_result(job.request.op, raw_result)
                    self._cond.notify_all()

            def _should_wake() -> bool:
                if self._closed:
                    return True
                cur = self._nodes.get(node_id)
                if cur is None or not secrets.compare_digest(cur.digest, enrolled_digest):
                    return True
                now_inner = time.monotonic()
                return any(
                    j.node_id == node_id and not j.sent and now_inner < j.deadline
                    for j in self._pending.values()
                )

            self._cond.wait_for(_should_wake, timeout=MESH_POLL_SECONDS)
            if self._closed:
                return None
            current = self._nodes.get(node_id)
            if current is None or not secrets.compare_digest(current.digest, enrolled_digest):
                return None

            now_after = time.monotonic()
            current.last_seen = now_after
            for jid, pending in self._pending.items():
                if pending.node_id == node_id and not pending.sent and now_after < pending.deadline:
                    pending.sent = True
                    return {"job_id": jid, "job": pending.request.to_dict()}
            return {}

    def close(self) -> None:
        """Close the broker, clearing pending jobs and unblocking all waiters."""
        with self._cond:
            self._closed = True
            self._codes.clear()
            self._pending.clear()
            self._cond.notify_all()


__all__ = [
    "MAX_ACTIVE_JOIN_CODES",
    "MAX_REGISTRY_BYTES",
    "MESH_REGISTRY_SCHEMA_VERSION",
    "MeshBroker",
]
