"""Outbound heterogeneous mesh worker daemon powering ``simbox join``."""

from __future__ import annotations

import base64
import errno
import http.client
import json
import logging
import os
import subprocess
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from simbox._png import parse_and_validate_png_bytes
from simbox.core.fs import atomic_write_json, read_bounded_regular_bytes
from simbox.core.net import read_bounded_stream
from simbox.core.validate import has_control_chars, has_surrogates, strict_json_loads
from simbox.errors import FabricError, SimboxError
from simbox.fabric.drivers import build_default_registry
from simbox.fabric.mesh_protocol import (
    MAX_MESH_BODY_BYTES,
    MAX_MESH_FRAME_BYTES,
    MAX_MESH_TIMEOUT_SECONDS,
    MESH_PROTOCOL_VERSION,
    VALID_MESH_OPS,
    MeshJobRequest,
    MeshJobResult,
    normalize_console_origin,
    normalize_remote_manifest,
    validate_console_origin,
    validate_job_id,
    validate_join_code,
    validate_mesh_labels,
    validate_mesh_timeout,
    validate_worker_token,
)
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    NodeCapabilityManifest,
    NodeStatus,
    validate_fabric_slug,
)
from simbox.fabric.protocol import (
    DriverRegistry,
    SimboxDriver,
    host_cpu_cores,
    host_memory_gb,
    merge_labels,
    normalize_host_arch,
    normalize_host_os,
    sanitize_warning,
    utc_now_iso,
)
from simbox.paths import SimboxPaths

logger = logging.getLogger(__name__)

_DEFAULT_EXCHANGE_TIMEOUT = 15.0
_MAX_RESPONSE_BYTES = 256 * 1024
_MAX_CREDENTIAL_BYTES = 64 * 1024
_MAX_BACKOFF_SECONDS = 30.0
_VALID_MESH_ROUTES: frozenset[str] = frozenset({"pair", "poll"})
_BACKEND_PREFERENCE: tuple[BackendKind, ...] = (
    BackendKind.MAC_NATIVE,
    BackendKind.LINUX_X86SIM,
    BackendKind.LINUX_KVM_VM,
)
_BACKEND_RANK: dict[BackendKind, int] = {b: i for i, b in enumerate(_BACKEND_PREFERENCE)}


class MeshWorkerRejected(FabricError):
    """Console rejected the join code or worker credential (HTTP 401); stop retrying."""


class MeshUploadRejected(FabricError):
    """Console or proxy rejected payload size (HTTP 413); degrade result and resume polling."""


def _sanitize_worker_labels(labels: Sequence[object]) -> tuple[str, ...]:
    """Validate mesh labels and strip ``local`` so remote nodes never suppress ``remote``."""
    return tuple(lbl for lbl in validate_mesh_labels(labels) if lbl.strip().lower() != "local")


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

    def __post_init__(self) -> None:
        clean_origin = normalize_console_origin(self.origin) if self.origin is not None else None
        clean_id = (
            validate_fabric_slug(self.node_id, "node_id") if self.node_id is not None else None
        )
        if self.backend is not None and not isinstance(self.backend, BackendKind):
            raise FabricError(f"backend must be a BackendKind, got {type(self.backend).__name__}")
        clean_labels = _sanitize_worker_labels(self.labels)
        if not isinstance(self.resume, bool) or not isinstance(self.once, bool):
            raise FabricError("resume and once must be booleans")
        clean_refresh = validate_mesh_timeout(
            self.heartbeat_refresh_seconds,
            field_name="heartbeat_refresh_seconds",
            minimum=0.05,
            maximum=MAX_MESH_TIMEOUT_SECONDS,
        )
        object.__setattr__(self, "origin", clean_origin)
        object.__setattr__(self, "node_id", clean_id)
        object.__setattr__(self, "labels", clean_labels)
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
        return MeshJobResult(ok=True, op=op, detail=res.detail, data=res.data)
    return MeshJobResult(
        ok=False,
        op=op,
        detail=res.detail,
        data=res.data,
        error=res.detail or f"Driver action {op!r} failed",
        error_type="FabricError",
    )


def execute_mesh_job(
    driver: SimboxDriver,
    request: MeshJobRequest,
    *,
    work_dir: Path,
    node_id: str,
    labels: tuple[str, ...] = (),
) -> MeshJobResult:
    """Execute one allowlisted ``MeshJobRequest`` against ``driver`` and return a result."""
    if not isinstance(request, MeshJobRequest) or request.op not in VALID_MESH_OPS:
        raise FabricError(f"Unsupported mesh job request: {getattr(request, 'op', request)!r}")
    clean_id = validate_fabric_slug(node_id, "node_id")
    clean_labels = _sanitize_worker_labels(labels)
    op, params = request.op, request.params

    try:
        if op == "probe":
            probed = driver.probe_capabilities(node_id=clean_id, labels=clean_labels)
            manifest = normalize_remote_manifest(
                probed.to_dict(), node_id=clean_id, forced_labels=clean_labels
            )
            return MeshJobResult(
                ok=True,
                op=op,
                detail="Probed node capabilities",
                data={"manifest": manifest.to_dict()},
            )
        if op == "list_devices":
            devices = driver.list_devices()
            return MeshJobResult(
                ok=True, op=op, detail=f"Listed {len(devices)} device(s)", data={"devices": devices}
            )
        if op == "ensure_device":
            spec = DeviceSpec.from_dict(params["spec"])
            return _from_action(op, driver.ensure_device(spec, dry_run=params["dry_run"]))
        if op == "boot_device":
            return _from_action(
                op,
                driver.boot_device(
                    params["device_name"], preset=params.get("preset"), dry_run=params["dry_run"]
                ),
            )
        if op == "stop_device":
            return _from_action(
                op, driver.stop_device(params["device_name"], dry_run=params["dry_run"])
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
                    detail=res.detail or f"Captured screenshot for {params['device_name']}",
                    data={
                        **res.data,
                        "width": parsed.width,
                        "height": parsed.height,
                        "size_bytes": len(raw),
                    },
                    png_b64=base64.b64encode(raw).decode("ascii"),
                )
    except (SimboxError, OSError, ValueError) as exc:
        msg = exc.message if isinstance(exc, SimboxError) else (str(exc) or type(exc).__name__)
        return MeshJobResult(ok=False, op=op, detail=msg, error=msg, error_type=type(exc).__name__)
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
            if resp.status == 401:
                raise MeshWorkerRejected(
                    "Mesh join code expired or worker credential revoked.",
                    hint="Generate a fresh code with 'simbox mesh code' and pair again.",
                )
            if resp.status == 413:
                raise MeshUploadRejected("Console or reverse proxy rejected upload size (HTTP 413)")
            if resp.status != 200:
                raise FabricError(f"Console returned HTTP {resp.status} for /mesh/{route}")
            raw = read_bounded_stream(
                resp,
                max_bytes=_MAX_RESPONSE_BYTES,
                deadline=deadline,
                url=f"{canonical}/mesh/{route}",
            )
            parsed = strict_json_loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise FabricError(f"Console returned non-object JSON for /mesh/{route}")
            return parsed
    except (MeshWorkerRejected, MeshUploadRejected, FabricError):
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
    return {
        "origin": normalize_console_origin(raw.get("origin")),
        "node_id": validate_fabric_slug(raw.get("node_id"), "node_id"),
        "key": validate_worker_token(raw.get("key")),
        "backend": backend.value,
        "labels": list(_sanitize_worker_labels(raw_labels)),
    }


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
                    hint="Pair this host first with 'simbox join <origin> --code <code>'.",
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
            hint="Pair this host first with 'simbox join <origin> --code <code>'.",
        )
    if len(records) > 1:
        ids = ", ".join(r["node_id"] for r in records)
        raise FabricError(
            f"Multiple saved mesh worker credentials found ({ids})",
            hint="Specify --node-id to choose which paired worker to resume.",
        )
    return records[0]


def pair_mesh_worker(
    paths: SimboxPaths,
    *,
    origin: str,
    code: str,
    driver: SimboxDriver,
    manifest: NodeCapabilityManifest,
    node_id: str | None = None,
    labels: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Exchange a one-time join code for a persistent worker key and save ``0o600`` credentials."""
    canonical = normalize_console_origin(origin)
    clean_code = validate_join_code(code)
    clean_labels = _sanitize_worker_labels(labels)
    explicit_id = validate_fabric_slug(node_id, "node_id") if node_id is not None else None
    req_id = (
        explicit_id
        if explicit_id is not None
        else validate_fabric_slug(manifest.node_id, "node_id")
    )
    remote_manifest = normalize_remote_manifest(
        manifest.to_dict(), node_id=req_id, forced_labels=clean_labels
    )
    pair_payload: dict[str, Any] = {
        "protocol_version": MESH_PROTOCOL_VERSION,
        "manifest": remote_manifest.to_dict(),
    }
    if explicit_id is not None:
        pair_payload["node_id"] = explicit_id
    resp = mesh_exchange(canonical, "pair", clean_code, pair_payload)
    assigned_id = validate_fabric_slug(resp.get("node_id", req_id), "node_id")
    raw_labels = resp.get("labels")
    stored_labels = (
        _sanitize_worker_labels(raw_labels) if isinstance(raw_labels, list) else clean_labels
    )
    record: dict[str, Any] = {
        "origin": canonical,
        "node_id": assigned_id,
        "key": validate_worker_token(resp.get("key")),
        "backend": driver.backend.value,
        "labels": list(stored_labels),
    }
    cred_path = worker_credential_path(paths, assigned_id)
    try:
        cred_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(cred_path.parent, 0o700)
        atomic_write_json(cred_path, record, mode=0o600)
    except OSError as exc:
        raise FabricError(f"Failed to persist mesh worker credentials: {exc}") from exc
    return record


def _dispatch_leased_job(
    driver: SimboxDriver,
    raw_job: object,
    *,
    work_dir: Path,
    node_id: str,
    labels: tuple[str, ...],
) -> MeshJobResult | None:
    if not isinstance(raw_job, Mapping):
        logger.warning("Ignoring malformed non-object leased mesh job")
        return None
    try:
        job_request = MeshJobRequest.from_dict(raw_job)
        if job_request.node_id != node_id:
            return MeshJobResult(
                ok=False,
                op=job_request.op,
                error=f"Leased job node_id {job_request.node_id!r} != worker {node_id!r}",
                error_type="FabricError",
            )
        return execute_mesh_job(
            driver, job_request, work_dir=work_dir, node_id=node_id, labels=labels
        )
    except FabricError as exc:
        raw_op = raw_job.get("op")
        if isinstance(raw_op, str) and raw_op in VALID_MESH_OPS:
            return MeshJobResult(ok=False, op=raw_op, error=exc.message, error_type="FabricError")
        logger.warning("Ignoring malformed leased mesh job: %s", exc)
        return None


def serve_mesh_worker(
    paths: SimboxPaths,
    *,
    origin: str,
    key: str,
    node_id: str,
    driver: SimboxDriver,
    initial_manifest: NodeCapabilityManifest,
    labels: tuple[str, ...] = (),
    stop_event: threading.Event | None = None,
    once: bool = False,
    heartbeat_refresh_seconds: float = 15.0,
) -> None:
    """Run the outbound long-poll loop executing leased mesh jobs until stopped."""
    canonical = normalize_console_origin(origin)
    clean_key = validate_worker_token(key)
    clean_id = validate_fabric_slug(node_id, "node_id")
    clean_labels = _sanitize_worker_labels(labels)
    refresh_interval = validate_mesh_timeout(
        heartbeat_refresh_seconds,
        field_name="heartbeat_refresh_seconds",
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
    last_probe, delay = time.monotonic(), 1.0
    pending: dict[str, Any] | None = None
    pending_op: str | None = None
    compacted = False
    once_executed = False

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

        payload: dict[str, Any] = {
            "protocol_version": MESH_PROTOCOL_VERSION,
            "manifest": manifest.to_dict(),
        }
        if pending is not None:
            payload["job_id"], payload["result"] = pending["job_id"], pending["result"]

        try:
            message = mesh_exchange(canonical, "poll", clean_key, payload)
        except MeshWorkerRejected:
            raise
        except MeshUploadRejected:
            if pending is not None and not compacted:
                compact = MeshJobResult(
                    ok=False,
                    op=pending_op if pending_op in VALID_MESH_OPS else "screenshot",
                    detail="Frame transfer rejected (HTTP 413). Check proxy upload limits.",
                    error="Frame transfer rejected (HTTP 413). Check proxy upload limits.",
                    error_type="MeshUploadRejected",
                )
                pending, compacted = (
                    {"job_id": pending["job_id"], "result": compact.to_dict()},
                    True,
                )
                continue
            pending, pending_op, compacted = None, None, False
            if once:
                raise
            active_stop.wait(delay)
            delay = min(delay * 2.0, _MAX_BACKOFF_SECONDS)
            continue
        except FabricError as exc:
            if once:
                raise
            logger.warning("Mesh console unavailable (%s). Retrying in %.0fs.", exc, delay)
            active_stop.wait(delay)
            delay = min(delay * 2.0, _MAX_BACKOFF_SECONDS)
            continue

        delay, pending, pending_op, compacted = 1.0, None, None, False
        if once and once_executed:
            return
        raw_job_id, raw_job = message.get("job_id"), message.get("job")
        if raw_job_id is None or raw_job is None:
            if once:
                return
            continue
        try:
            job_id = validate_job_id(raw_job_id)
        except FabricError as exc:
            logger.warning("Ignoring leased mesh job with invalid job_id: %s", exc)
            if once:
                return
            continue
        result = _dispatch_leased_job(
            driver, raw_job, work_dir=work_dir, node_id=clean_id, labels=clean_labels
        )
        if result is None:
            if once:
                return
            continue
        pending, pending_op, compacted = (
            {"job_id": job_id, "result": result.to_dict()},
            result.op,
            False,
        )
        if once:
            once_executed = True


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
        effective_labels = _sanitize_worker_labels((*record["labels"], *config.labels))
        driver, manifest = select_local_worker_driver(
            paths,
            backend=BackendKind(record["backend"]),
            registry=registry,
            node_id=record["node_id"],
            labels=effective_labels,
        )
    else:
        if config.origin is None or join_code is None:
            raise FabricError(
                "Both console origin and one-time join code are required to pair a new mesh worker",
                hint="Pass an https:// origin + --code from 'simbox mesh code', or --resume.",
            )
        driver, manifest = select_local_worker_driver(
            paths,
            backend=config.backend,
            registry=registry,
            node_id=config.node_id,
            labels=config.labels,
        )
        record = pair_mesh_worker(
            paths,
            origin=config.origin,
            code=join_code,
            driver=driver,
            manifest=manifest,
            node_id=config.node_id,
            labels=config.labels,
        )
        effective_labels = _sanitize_worker_labels(record["labels"])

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
        stop_event=stop_event,
        once=config.once,
        heartbeat_refresh_seconds=config.heartbeat_refresh_seconds,
    )
    return {
        "ok": True,
        "origin": record["origin"],
        "node_id": node_id,
        "backend": driver.backend.value,
        "provenance": normalized.provenance.value,
        "labels": list(normalized.labels),
        "resumed": config.resume,
        "once": config.once,
        "credential_path": str(worker_credential_path(paths, node_id)),
    }


__all__ = [
    "MeshUploadRejected",
    "MeshWorkerConfig",
    "MeshWorkerRejected",
    "execute_mesh_job",
    "load_mesh_worker_credentials",
    "mesh_exchange",
    "pair_mesh_worker",
    "run_mesh_worker",
    "select_local_worker_driver",
    "serve_mesh_worker",
    "worker_credential_path",
]
