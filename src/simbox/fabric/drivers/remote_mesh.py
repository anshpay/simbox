"""HTTP client and SimboxDriver adapter for remote outbound-mesh worker nodes."""

from __future__ import annotations

import contextlib
import json
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.core.fs import atomic_write_bytes
from simbox.core.net import read_bounded_stream
from simbox.core.validate import has_control_chars, has_surrogates, strict_json_loads
from simbox.errors import EngineInstallError, FabricError, SimboxError
from simbox.fabric.mesh_protocol import (
    DEFAULT_JOIN_CODE_TTL_SECONDS,
    DEFAULT_MESH_JOB_TIMEOUT_SECONDS,
    MAX_MESH_BODY_BYTES,
    MAX_MESH_NODES,
    MAX_MESH_REQUEST_BYTES,
    MAX_MESH_TIMEOUT_SECONDS,
    MeshJobRequest,
    MeshJobResult,
    MeshNodeRecord,
    MeshOperationError,
    decode_and_validate_mesh_png,
    generate_op_id,
    normalize_console_origin,
    normalize_remote_manifest,
    validate_console_origin,
    validate_enrollment_id,
    validate_join_ttl,
    validate_mesh_job_result,
    validate_mesh_labels,
    validate_mesh_timeout,
    validate_op_id,
)
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    validate_fabric_slug,
)
from simbox.fabric.protocol import (
    merge_labels,
    sanitize_detail,
    sanitize_json_data,
    sanitize_single_line,
    sanitize_warning,
    utc_now_iso,
    validate_driver_bundle_id,
    validate_driver_device_name,
    validate_driver_launch_args,
    validate_driver_path,
    validate_driver_preset,
)

if TYPE_CHECKING:
    import http.client

_CODE_HINTS: dict[str, str] = {
    "op_id_conflict": (
        "Do not retry with changed target, operation, or parameters; generate a fresh op_id."
    ),
    "enrollment_mismatch": "Refresh mesh node inventory with 'simbox mesh nodes' before retrying.",
    "node_busy": "The target mesh node is busy; back off and retry with the same op_id.",
    "node_not_enrolled": "Verify the target mesh node_id is enrolled with 'simbox mesh nodes'.",
    "node_offline": (
        "The target mesh worker is offline; retry with the same op_id once it reconnects."
    ),
    "broker_restarting": (
        "The Simbox console is restarting; retry with the same op_id once it returns."
    ),
    "wait_timeout": (
        "Retry with the same op_id to recover the in-flight or completed outcome without "
        "duplicating execution."
    ),
    "journal_unavailable": (
        "Check console disk space and mesh journal permissions before retrying."
    ),
    "stale_lease": "Worker lease was superseded by a newer session.",
}

_STATUS_HINTS: dict[int, str] = {
    401: "Check the console bearer token (SIMBOX_AUTH_TOKEN) and ensure it matches.",
    403: "Check the console bearer token (SIMBOX_AUTH_TOKEN) and ensure it matches.",
    404: "Verify the target mesh node_id is enrolled and /api/mesh/* endpoints are enabled.",
    408: "The remote mesh job timed out; retry with the same op_id or increase timeout_seconds.",
    409: "The target mesh operation conflicted with existing state; inspect the error code.",
    429: "The target mesh node is busy; back off and retry shortly.",
    503: "The console or target mesh worker is restarting or offline; check node status.",
    504: "The remote mesh job timed out; retry with the same op_id to recover the outcome.",
    507: "Console mesh journal storage is unavailable or full; inspect disk space.",
}


def _validate_auth_token(token: object) -> str:
    if not isinstance(token, str) or not token:
        raise FabricError(
            "Mesh auth_token must be a non-empty ASCII string",
            hint="Provide the console bearer token via SIMBOX_AUTH_TOKEN or --token-env.",
        )
    if has_control_chars(token) or has_surrogates(token):
        raise FabricError(
            "Mesh auth_token must not contain control or surrogate characters",
            hint="Strip newlines and control characters from the console bearer token.",
        )
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in token):
        raise FabricError(
            "Mesh auth_token must contain only printable non-whitespace ASCII characters",
            hint="Remove spaces or non-ASCII characters from the console bearer token.",
        )
    return token


def _extract_error_fields(
    raw_bytes: bytes,
) -> tuple[str | None, str | None, str | None, str | None, str | None]:
    if not raw_bytes:
        return None, None, None, None, None
    try:
        parsed = strict_json_loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None, None, None, None, None
    if not isinstance(parsed, Mapping):
        return None, None, None, None, None
    raw_err = parsed.get("error")
    raw_hint = parsed.get("hint")
    raw_code = parsed.get("code")
    raw_op_id = parsed.get("op_id")
    raw_outcome = parsed.get("outcome")
    err = sanitize_single_line(raw_err, max_len=512) if isinstance(raw_err, str) else ""
    hint = sanitize_single_line(raw_hint, max_len=512) if isinstance(raw_hint, str) else ""
    code = sanitize_single_line(raw_code, max_len=64) if isinstance(raw_code, str) else ""
    op_id: str | None = None
    if isinstance(raw_op_id, str):
        with contextlib.suppress(FabricError):
            op_id = validate_op_id(raw_op_id)
    outcome = sanitize_single_line(raw_outcome, max_len=32) if isinstance(raw_outcome, str) else ""
    return (err or None), (hint or None), (code or None), op_id, (outcome or None)


def _strip_local_labels(labels: Sequence[object]) -> tuple[str, ...]:
    return tuple(lbl for lbl in validate_mesh_labels(labels) if lbl.strip().lower() != "local")


def _offline_remote_manifest(
    *,
    node_id: str,
    backend: BackendKind,
    provenance: HardwareProvenance,
    labels: Sequence[str],
    warning: str,
) -> NodeCapabilityManifest:
    return NodeCapabilityManifest(
        node_id=node_id,
        backend=backend,
        provenance=provenance,
        status=NodeStatus.OFFLINE,
        host_os="unknown",
        host_arch="unknown",
        cpu_cores=0,
        memory_gb=0.0,
        labels=merge_labels(("remote",), _strip_local_labels(labels)),
        warnings=(sanitize_warning(warning),),
        probed_at=utc_now_iso(),
    )


def _duration_ms(started: float) -> float:
    return max(0.0, round((time.monotonic() - started) * 1000.0, 2))


def _check_ok_envelope(body: Mapping[str, Any], default_error: str, hint: str) -> None:
    if "ok" in body and body["ok"] is not True:
        err = body.get("error")
        msg = sanitize_single_line(err, max_len=512) if isinstance(err, str) and err else ""
        raise FabricError(msg or default_error, hint=hint)


class RemoteMeshClient:
    """Authenticated HTTP/HTTPS client for the Simbox console ``/api/mesh/*`` broker API."""

    def __init__(self, origin: str, auth_token: str, *, timeout: float = 30.0) -> None:
        self._scheme, self._host, self._port = validate_console_origin(origin)
        self._origin = normalize_console_origin(origin)
        self._auth_token = _validate_auth_token(auth_token)
        self._timeout = validate_mesh_timeout(timeout, field_name="timeout")

    @property
    def origin(self) -> str:
        return self._origin

    @property
    def timeout(self) -> float:
        return self._timeout

    def __repr__(self) -> str:
        return f"RemoteMeshClient(origin={self._origin!r}, timeout={self._timeout!r})"

    def _open_connection(self, timeout: float) -> http.client.HTTPConnection:
        import http.client

        conn_cls = (
            http.client.HTTPSConnection if self._scheme == "https" else http.client.HTTPConnection
        )
        return conn_cls(self._host, port=self._port, timeout=timeout)

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        payload: Mapping[str, Any] | None = None,
        timeout: float | None = None,
        op_id: str | None = None,
    ) -> dict[str, Any]:
        import http.client

        req_timeout = (
            self._timeout
            if timeout is None
            else validate_mesh_timeout(
                timeout, field_name="timeout", maximum=MAX_MESH_TIMEOUT_SECONDS + 10.0
            )
        )
        headers: dict[str, str] = {
            "Authorization": f"Bearer {self._auth_token}",
            "Accept": "application/json",
            "Connection": "close",
        }
        body_bytes: bytes | None = None
        if method == "POST":
            headers["Content-Type"] = "application/json"
            headers["X-Simbox-Request"] = "1"
            headers["Origin"] = self._origin
            try:
                body_bytes = json.dumps(
                    dict(payload or {}), separators=(",", ":"), allow_nan=False
                ).encode("utf-8")
            except (TypeError, ValueError) as exc:
                raise MeshOperationError(
                    f"Failed to serialize mesh request body: {exc}",
                    code="invalid_request",
                    http_status=400,
                    op_id=op_id,
                ) from exc
            if len(body_bytes) > MAX_MESH_REQUEST_BYTES:
                raise MeshOperationError(
                    f"Mesh request body ({len(body_bytes)} bytes) exceeds "
                    f"{MAX_MESH_REQUEST_BYTES} byte limit",
                    code="payload_too_large",
                    http_status=413,
                    op_id=op_id,
                    hint="Reduce payload size before dispatching to the remote mesh console.",
                )

        url = f"{self._origin}{path}"
        deadline = time.monotonic() + req_timeout
        conn: http.client.HTTPConnection | None = None
        try:
            conn = self._open_connection(req_timeout)
            conn.request(method, path, body=body_bytes, headers=headers)
            resp = conn.getresponse()
            raw_bytes = read_bounded_stream(
                resp, max_bytes=MAX_MESH_BODY_BYTES, deadline=deadline, url=url
            )
            status = resp.status
        except MeshOperationError:
            raise
        except FabricError as exc:
            if op_id is not None:
                raise MeshOperationError(
                    exc.message,
                    code="transport_error",
                    http_status=503,
                    op_id=op_id,
                    hint=exc.hint,
                ) from exc
            raise
        except (
            EngineInstallError,
            OSError,
            http.client.HTTPException,
            TimeoutError,
            UnicodeDecodeError,
            ValueError,
            RecursionError,
        ) as exc:
            raise MeshOperationError(
                f"Mesh console request {method} {url} failed: {exc}",
                code="transport_error",
                http_status=503,
                op_id=op_id,
                hint=(
                    f"Verify connectivity, TLS, and console availability at {self._origin}"
                    + (
                        f"; retry with op_id={op_id!r} to recover safely."
                        if op_id is not None
                        else "."
                    )
                ),
            ) from exc
        finally:
            if conn is not None:
                with contextlib.suppress(Exception):
                    conn.close()

        if not (200 <= status < 300):
            err_msg, err_hint, err_code, err_op_id, err_outcome = _extract_error_fields(raw_bytes)
            detail = f": {err_msg}" if err_msg else ""
            resolved_code = err_code or f"http_{status}"
            default_hint = _CODE_HINTS.get(
                resolved_code,
                _STATUS_HINTS.get(
                    status,
                    f"Verify the Simbox console at {self._origin} is healthy and reachable.",
                ),
            )
            op_id_mismatched = op_id is not None and err_op_id is not None and err_op_id != op_id
            raise MeshOperationError(
                f"Mesh console {method} {path} returned HTTP {status}{detail}",
                code=resolved_code,
                http_status=status,
                op_id=op_id if op_id is not None else err_op_id,
                outcome=None if op_id_mismatched else err_outcome,
                hint=err_hint or default_hint,
            )

        try:
            parsed = strict_json_loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise MeshOperationError(
                f"Mesh console {method} {path} returned invalid JSON: {exc}",
                code="invalid_response",
                http_status=502,
                op_id=op_id,
                hint=f"Verify {self._origin} is running a compatible Simbox console.",
            ) from exc
        if not isinstance(parsed, dict):
            raise MeshOperationError(
                f"Mesh console {method} {path} returned unexpected JSON payload type",
                code="invalid_response",
                http_status=502,
                op_id=op_id,
                hint="Expected a JSON object from the Simbox mesh console.",
            )
        return parsed

    def list_nodes(self) -> list[MeshNodeRecord]:
        """Fetch enrolled remote mesh nodes from ``GET /api/mesh/nodes``."""
        body = self._request_json("GET", "/api/mesh/nodes")
        _check_ok_envelope(
            body,
            "Mesh console rejected node listing",
            "Check console authentication and mesh broker status.",
        )
        raw_nodes = body.get("nodes")
        if not isinstance(raw_nodes, list):
            raise FabricError(
                "Mesh console /api/mesh/nodes response missing 'nodes' list",
                hint=f"Verify {self._origin} is running a compatible Simbox mesh broker.",
            )
        if len(raw_nodes) > MAX_MESH_NODES:
            raise FabricError(
                f"Mesh console returned too many nodes ({len(raw_nodes)} > {MAX_MESH_NODES})"
            )
        return [MeshNodeRecord.from_dict(entry) for entry in raw_nodes]

    def issue_join_code(
        self,
        *,
        node_id: str | None = None,
        labels: Sequence[str] = (),
        ttl_seconds: int = DEFAULT_JOIN_CODE_TTL_SECONDS,
    ) -> dict[str, Any]:
        """Request a one-time worker enrollment code via ``POST /api/mesh/join-code``."""
        clean_node_id = validate_fabric_slug(node_id, "node_id") if node_id is not None else None
        payload: dict[str, Any] = {
            "labels": list(validate_mesh_labels(labels)),
            "ttl_seconds": validate_join_ttl(ttl_seconds),
        }
        if clean_node_id is not None:
            payload["node_id"] = clean_node_id
        body = self._request_json("POST", "/api/mesh/join-code", payload=payload)
        _check_ok_envelope(
            body,
            "Mesh console failed to issue join code",
            "Check console bearer token and node_id/label arguments.",
        )
        return dict(sanitize_json_data(body))

    def revoke_node(self, node_id: str) -> bool:
        """Revoke an enrolled worker node via ``POST /api/mesh/revoke``."""
        clean_id = validate_fabric_slug(node_id, "node_id")
        body = self._request_json("POST", "/api/mesh/revoke", payload={"node_id": clean_id})
        _check_ok_envelope(
            body,
            f"Mesh console failed to revoke node {clean_id!r}",
            "Verify the node_id exists with 'simbox fabric nodes'.",
        )
        if "revoked" in body:
            revoked = body["revoked"]
            if not isinstance(revoked, bool):
                raise FabricError("Mesh console revoke response 'revoked' must be a boolean")
            return revoked
        return True

    def submit_job(self, request: MeshJobRequest) -> MeshJobResult:
        """Dispatch a validated :class:`MeshJobRequest` to ``POST /api/mesh/jobs``.

        Always ensures an ``op_id`` is bound before transmission so every transport error,
        HTTP error, or timeout preserves ``exc.op_id`` for safe caller recovery.
        """
        if not isinstance(request, MeshJobRequest):
            raise FabricError(f"request must be a MeshJobRequest, got {type(request).__name__}")
        effective_op_id = request.op_id if request.op_id is not None else generate_op_id()
        bound_request = (
            request if request.op_id == effective_op_id else request.with_op_id(effective_op_id)
        )
        http_timeout = min(MAX_MESH_TIMEOUT_SECONDS + 10.0, bound_request.timeout_seconds + 10.0)
        try:
            body = self._request_json(
                "POST",
                "/api/mesh/jobs",
                payload=bound_request.to_dict(),
                timeout=http_timeout,
                op_id=effective_op_id,
            )
        except MeshOperationError as exc:
            if exc.op_id is None:
                exc.op_id = effective_op_id
            raise
        except FabricError as exc:
            raise MeshOperationError(
                exc.message,
                code="mesh_error",
                http_status=503,
                op_id=effective_op_id,
                hint=exc.hint,
            ) from exc

        raw_result: Mapping[str, Any] = (
            body["result"]
            if body.get("ok") is True
            and isinstance(body.get("result"), Mapping)
            and not any(k in body for k in ("detail", "data", "png_b64", "error"))
            else body
        )
        if not isinstance(raw_result, Mapping):
            raise MeshOperationError(
                "Mesh console returned malformed non-object job result",
                code="invalid_response",
                http_status=502,
                op_id=effective_op_id,
            )
        raw_result_op_id = raw_result.get("op_id")
        if raw_result_op_id != effective_op_id:
            raise MeshOperationError(
                f"Mesh result op_id mismatch: expected {effective_op_id!r}, "
                f"got {raw_result_op_id!r}",
                code="invalid_response",
                http_status=502,
                op_id=effective_op_id,
                hint=(
                    f"Retry with op_id={effective_op_id!r} to verify the intended operation's "
                    "outcome."
                ),
            )
        if not isinstance(raw_result.get("ok"), bool):
            raise MeshOperationError(
                "Mesh console returned malformed non-boolean 'ok' field in job result",
                code="invalid_response",
                http_status=502,
                op_id=effective_op_id,
            )
        try:
            parsed_res = validate_mesh_job_result(bound_request.op, raw_result)
        except FabricError as exc:
            raise MeshOperationError(
                exc.message,
                code="invalid_response",
                http_status=502,
                op_id=effective_op_id,
                hint=exc.hint,
            ) from exc
        if parsed_res.op_id != effective_op_id:
            raise MeshOperationError(
                f"Mesh result op_id mismatch: expected {effective_op_id!r}, "
                f"got {parsed_res.op_id!r}",
                code="invalid_response",
                http_status=502,
                op_id=effective_op_id,
                hint=(
                    f"Retry with op_id={effective_op_id!r} to verify the intended operation's "
                    "outcome."
                ),
            )
        return parsed_res


class RemoteMeshDriver:
    """``SimboxDriver`` implementation proxying operations to a remote mesh worker node."""

    def __init__(
        self,
        client: RemoteMeshClient,
        *,
        node_id: str,
        backend: BackendKind,
        provenance: HardwareProvenance,
        labels: tuple[str, ...] = (),
        enrollment_id: str | None = None,
    ) -> None:
        if not isinstance(client, RemoteMeshClient):
            raise FabricError(f"client must be a RemoteMeshClient, got {type(client).__name__}")
        if not isinstance(backend, BackendKind):
            raise FabricError(f"backend must be a BackendKind, got {type(backend).__name__}")
        if not isinstance(provenance, HardwareProvenance):
            raise FabricError(
                f"provenance must be a HardwareProvenance, got {type(provenance).__name__}"
            )
        self._client = client
        self._node_id = validate_fabric_slug(node_id, "node_id")
        self._backend = backend
        self._provenance = provenance
        self._labels = merge_labels(("remote",), _strip_local_labels(labels))
        self._enrollment_id = (
            validate_enrollment_id(enrollment_id) if enrollment_id is not None else None
        )

    @property
    def node_id(self) -> str:
        return self._node_id

    @property
    def backend(self) -> BackendKind:
        return self._backend

    @property
    def provenance(self) -> HardwareProvenance:
        return self._provenance

    @property
    def enrollment_id(self) -> str | None:
        return self._enrollment_id

    def _resolve_op_id(self, op_id: str | None) -> str:
        return validate_op_id(op_id) if op_id is not None else generate_op_id()

    def _to_action_result(
        self,
        res: MeshJobResult,
        *,
        action: str,
        device: str | None,
        started: float,
        op_id: str,
        artifacts: tuple[str, ...] = (),
        default_detail: str = "",
        extra_data: Mapping[str, Any] | None = None,
    ) -> DriverActionResult:
        merged_data: dict[str, Any] = dict(res.data)
        if extra_data:
            merged_data.update(extra_data)
        merged_data["outcome"] = res.outcome
        merged_data["op_id"] = res.op_id or op_id
        if res.lease_generation is not None:
            merged_data["lease_generation"] = res.lease_generation
        if res.timings_ms is not None:
            merged_data["timings_ms"] = dict(res.timings_ms)
        if not res.ok and res.error_type:
            merged_data.setdefault("error_type", res.error_type)
        detail = (
            res.detail or default_detail
            if res.ok
            else (res.error or res.detail or f"Remote {action} failed on {self._node_id!r}")
        )
        return DriverActionResult(
            ok=res.ok,
            backend=self._backend,
            node_id=self._node_id,
            action=action,
            device=device,
            detail=sanitize_detail(detail),
            duration_ms=_duration_ms(started),
            artifacts=artifacts,
            data=sanitize_json_data(merged_data),
        )

    def probe_capabilities(
        self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
    ) -> NodeCapabilityManifest:
        if node_id is not None:
            validate_fabric_slug(node_id, "node_id")
        if not isinstance(labels, tuple):
            raise FabricError(f"labels must be a tuple of strings, got {type(labels).__name__}")
        forced = merge_labels(self._labels, _strip_local_labels(labels))
        try:
            record = next(
                (item for item in self._client.list_nodes() if item.node_id == self._node_id),
                None,
            )
            if record is None:
                return _offline_remote_manifest(
                    node_id=self._node_id,
                    backend=self._backend,
                    provenance=self._provenance,
                    labels=forced,
                    warning=(
                        f"Remote mesh node {self._node_id!r} is not enrolled on "
                        f"{self._client.origin}"
                    ),
                )
            if (
                self._enrollment_id is not None
                and record.enrollment_id is not None
                and record.enrollment_id != self._enrollment_id
            ):
                return _offline_remote_manifest(
                    node_id=self._node_id,
                    backend=self._backend,
                    provenance=self._provenance,
                    labels=forced,
                    warning=(
                        f"Remote mesh node {self._node_id!r} was re-enrolled under a different "
                        "enrollment_id"
                    ),
                )
            combined = merge_labels(forced, _strip_local_labels(record.labels))
            if not record.online:
                age = (
                    f" (last seen {record.last_seen_age_seconds:g}s ago)"
                    if record.last_seen_age_seconds is not None
                    else ""
                )
                return _offline_remote_manifest(
                    node_id=self._node_id,
                    backend=self._backend,
                    provenance=self._provenance,
                    labels=combined,
                    warning=f"Remote mesh node {self._node_id!r} is offline{age}",
                )
            if record.manifest is not None:
                return normalize_remote_manifest(
                    record.manifest.to_dict(), node_id=self._node_id, forced_labels=combined
                )
            probe_res = self._client.submit_job(
                MeshJobRequest(
                    node_id=self._node_id,
                    enrollment_id=self._enrollment_id,
                    op="probe",
                    op_id=generate_op_id(),
                    timeout_seconds=min(DEFAULT_MESH_JOB_TIMEOUT_SECONDS, self._client.timeout),
                )
            )
            if probe_res.ok:
                raw_manifest = (
                    probe_res.data["manifest"]
                    if isinstance(probe_res.data.get("manifest"), Mapping)
                    else probe_res.data
                )
                if (
                    isinstance(raw_manifest, Mapping)
                    and "status" in raw_manifest
                    and "host_os" in raw_manifest
                ):
                    return normalize_remote_manifest(
                        raw_manifest, node_id=self._node_id, forced_labels=combined
                    )
            return _offline_remote_manifest(
                node_id=self._node_id,
                backend=self._backend,
                provenance=self._provenance,
                labels=combined,
                warning=(
                    f"Remote mesh node {self._node_id!r} did not report a valid capability manifest"
                ),
            )
        except (SimboxError, OSError, ValueError, RuntimeError) as exc:
            return _offline_remote_manifest(
                node_id=self._node_id,
                backend=self._backend,
                provenance=self._provenance,
                labels=forced,
                warning=f"Remote mesh probe failed for {self._node_id!r}: {exc}",
            )

    def list_devices(self, *, op_id: str | None = None) -> list[dict[str, Any]]:
        effective_op_id = self._resolve_op_id(op_id)
        res = self._client.submit_job(
            MeshJobRequest(
                node_id=self._node_id,
                enrollment_id=self._enrollment_id,
                op="list_devices",
                op_id=effective_op_id,
            )
        )
        if not res.ok:
            raise MeshOperationError(
                res.error or f"Remote list_devices failed on {self._node_id!r}",
                code="remote_op_failed",
                http_status=500,
                op_id=res.op_id or effective_op_id,
                outcome=res.outcome,
                hint="Verify the remote mesh worker is online and healthy.",
            )
        devices = res.data.get("devices")
        if not isinstance(devices, list) or not all(isinstance(item, dict) for item in devices):
            raise FabricError(
                f"Remote mesh node {self._node_id!r} returned invalid 'devices' payload",
                hint="Expected res.data['devices'] to be a list of JSON objects.",
            )
        return [dict(item) for item in devices]

    def ensure_device(
        self, spec: DeviceSpec, *, dry_run: bool = False, op_id: str | None = None
    ) -> DriverActionResult:
        if not isinstance(spec, DeviceSpec):
            raise FabricError(f"spec must be a DeviceSpec, got {type(spec).__name__}")
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
        effective_op_id = self._resolve_op_id(op_id)
        started = time.monotonic()
        res = self._client.submit_job(
            MeshJobRequest(
                node_id=self._node_id,
                enrollment_id=self._enrollment_id,
                op="ensure_device",
                op_id=effective_op_id,
                params={"spec": spec.to_dict(), "dry_run": dry_run},
            )
        )
        return self._to_action_result(
            res,
            action="ensure-device",
            device=spec.name,
            started=started,
            op_id=effective_op_id,
        )

    def boot_device(
        self,
        device_name: str,
        *,
        preset: str | None = None,
        dry_run: bool = False,
        op_id: str | None = None,
        timeout: float = DEFAULT_MESH_JOB_TIMEOUT_SECONDS,
    ) -> DriverActionResult:
        clean_name = validate_driver_device_name(device_name)
        clean_preset = validate_driver_preset(preset) if preset is not None else None
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
        clean_timeout = validate_mesh_timeout(timeout, field_name="timeout")
        effective_op_id = self._resolve_op_id(op_id)
        started = time.monotonic()
        res = self._client.submit_job(
            MeshJobRequest(
                node_id=self._node_id,
                enrollment_id=self._enrollment_id,
                op="boot_device",
                op_id=effective_op_id,
                params={"device_name": clean_name, "preset": clean_preset, "dry_run": dry_run},
                timeout_seconds=clean_timeout,
            )
        )
        return self._to_action_result(
            res,
            action="boot-device",
            device=clean_name,
            started=started,
            op_id=effective_op_id,
        )

    def stop_device(
        self, device_name: str, *, dry_run: bool = False, op_id: str | None = None
    ) -> DriverActionResult:
        clean_name = validate_driver_device_name(device_name)
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
        effective_op_id = self._resolve_op_id(op_id)
        started = time.monotonic()
        res = self._client.submit_job(
            MeshJobRequest(
                node_id=self._node_id,
                enrollment_id=self._enrollment_id,
                op="stop_device",
                op_id=effective_op_id,
                params={"device_name": clean_name, "dry_run": dry_run},
            )
        )
        return self._to_action_result(
            res,
            action="stop-device",
            device=clean_name,
            started=started,
            op_id=effective_op_id,
        )

    def launch_app(
        self,
        device_name: str,
        bundle_id: str,
        *,
        args: tuple[str, ...] = (),
        timeout: float = 60.0,
        op_id: str | None = None,
    ) -> DriverActionResult:
        clean_name = validate_driver_device_name(device_name)
        clean_bundle = validate_driver_bundle_id(bundle_id)
        clean_args = validate_driver_launch_args(args)
        clean_timeout = validate_mesh_timeout(timeout, field_name="timeout")
        effective_op_id = self._resolve_op_id(op_id)
        started = time.monotonic()
        res = self._client.submit_job(
            MeshJobRequest(
                node_id=self._node_id,
                enrollment_id=self._enrollment_id,
                op="launch_app",
                op_id=effective_op_id,
                params={"device_name": clean_name, "bundle_id": clean_bundle, "args": clean_args},
                timeout_seconds=clean_timeout,
            )
        )
        return self._to_action_result(
            res,
            action="launch-app",
            device=clean_name,
            started=started,
            op_id=effective_op_id,
        )

    def screenshot(
        self,
        device_name: str,
        output_path: Path,
        *,
        timeout: float = 30.0,
        op_id: str | None = None,
    ) -> DriverActionResult:
        clean_name = validate_driver_device_name(device_name)
        clean_out = validate_driver_path(output_path, "output_path")
        clean_timeout = validate_mesh_timeout(timeout, field_name="timeout")
        effective_op_id = self._resolve_op_id(op_id)
        started = time.monotonic()
        res = self._client.submit_job(
            MeshJobRequest(
                node_id=self._node_id,
                enrollment_id=self._enrollment_id,
                op="screenshot",
                op_id=effective_op_id,
                params={"device_name": clean_name},
                timeout_seconds=clean_timeout,
            )
        )
        if not res.ok:
            return self._to_action_result(
                res,
                action="screenshot",
                device=clean_name,
                started=started,
                op_id=effective_op_id,
                extra_data={"output_path": str(clean_out)},
            )
        png_bytes = decode_and_validate_mesh_png(res.png_b64)
        try:
            atomic_write_bytes(clean_out, png_bytes)
        except OSError as exc:
            raise MeshOperationError(
                f"Failed to write remote screenshot to {clean_out}: {exc}",
                code="local_write_failed",
                http_status=500,
                op_id=effective_op_id,
                outcome="completed",
                hint=(
                    f"Fix destination directory permissions/disk space and retry with "
                    f"op_id={effective_op_id!r} to recover the retained screenshot."
                ),
            ) from exc
        return self._to_action_result(
            res,
            action="screenshot",
            device=clean_name,
            started=started,
            op_id=effective_op_id,
            artifacts=(str(clean_out),),
            default_detail=f"Captured remote screenshot to {clean_out}",
            extra_data={"output_path": str(clean_out), "bytes": len(png_bytes)},
        )

    def install_app(
        self, device_name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult:
        validate_driver_device_name(device_name)
        validate_driver_path(app_path, "app_path")
        validate_mesh_timeout(timeout, field_name="timeout")
        raise FabricError(
            f"Remote app installation on mesh node {self._node_id!r} is not supported yet",
            hint=(
                "Remote app bundle upload over content-addressed storage (CAS) arrives in Slice 2B."
            ),
        )


def collect_remote_mesh_manifests(client: RemoteMeshClient) -> list[NodeCapabilityManifest]:
    """Return normalized :class:`NodeCapabilityManifest` objects for all enrolled mesh nodes."""
    if not isinstance(client, RemoteMeshClient):
        raise FabricError(f"client must be a RemoteMeshClient, got {type(client).__name__}")
    manifests: list[NodeCapabilityManifest] = []
    for record in client.list_nodes():
        forced = _strip_local_labels(record.labels)
        if record.online and record.manifest is not None:
            manifests.append(
                normalize_remote_manifest(
                    record.manifest.to_dict(), node_id=record.node_id, forced_labels=forced
                )
            )
            continue
        if record.online:
            warning = (
                f"Remote mesh node {record.node_id!r} is online but has not reported "
                "a capability manifest yet"
            )
        else:
            age = (
                f" (last seen {record.last_seen_age_seconds:g}s ago)"
                if record.last_seen_age_seconds is not None
                else ""
            )
            warning = f"Remote mesh node {record.node_id!r} is offline{age}"
        manifests.append(
            _offline_remote_manifest(
                node_id=record.node_id,
                backend=record.backend,
                provenance=record.provenance,
                labels=forced,
                warning=warning,
            )
        )
    return manifests


__all__ = [
    "RemoteMeshClient",
    "RemoteMeshDriver",
    "collect_remote_mesh_manifests",
]
