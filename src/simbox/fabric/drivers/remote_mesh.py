"""HTTP client and SimboxDriver adapter for remote outbound-mesh worker nodes."""

from __future__ import annotations

import contextlib
import copy
import json
import os
import secrets
import tempfile
import time
from collections.abc import Collection, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.core.fs import atomic_write_bytes
from simbox.core.net import read_bounded_stream
from simbox.core.validate import has_control_chars, has_surrogates, strict_json_loads
from simbox.errors import EngineInstallError, FabricError, SimboxError
from simbox.fabric.artifacts import ArtifactStore
from simbox.fabric.cas_transfer import (
    MAX_CAS_WIRE_BYTES,
    pack_artifact_archive,
    unpack_and_import_artifact_archive,
    validate_cas_artifact_id,
    validate_safe_artifact_filename,
)
from simbox.fabric.mesh_protocol import (
    DEFAULT_EXEC_TIMEOUT_SECONDS,
    DEFAULT_INSTALL_EXEC_TIMEOUT_SECONDS,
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
    validate_exec_timeout,
    validate_join_ttl,
    validate_mesh_device_path,
    validate_mesh_features,
    validate_mesh_job_result,
    validate_mesh_labels,
    validate_mesh_timeout,
    validate_op_id,
    validate_relative_exec_path,
    validate_source_rev,
    validate_step_command,
    validate_step_env,
)
from simbox.fabric.models import (
    ArtifactManifest,
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    StepKind,
    validate_fabric_slug,
)
from simbox.fabric.protocol import (
    is_uuid_identifier,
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
from simbox.fabric.topology_operations import TopologyOperations
from simbox.paths import SimboxPaths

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
    "unsupported_operation": (
        "The target remote mesh worker does not advertise support for this operation."
    ),
    "artifact_forbidden": "Artifact access denied for this operation or worker lease.",
}
_CAS_STREAM_CHUNK_BYTES = 64 * 1024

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

    def artifact_exists(self, artifact_id: str) -> ArtifactManifest | None:
        """Check whether ``artifact_id`` is already verified in console CAS."""
        aid = validate_cas_artifact_id(artifact_id)
        body = self._request_json("GET", f"/api/mesh/artifacts/{aid}/exists")
        _check_ok_envelope(
            body,
            f"Mesh console failed to inspect CAS artifact {aid!r}",
            "Check console authentication and mesh broker status.",
        )
        exists = body.get("exists")
        if not isinstance(exists, bool):
            raise FabricError("Mesh console /api/mesh/artifacts/.../exists returned non-bool")
        if not exists:
            return None
        raw_manifest = body.get("manifest")
        if not isinstance(raw_manifest, Mapping):
            raise FabricError("Mesh console CAS exists response missing manifest")
        return ArtifactManifest.from_dict(dict(raw_manifest))

    def upload_artifact(
        self,
        store: ArtifactStore,
        artifact_id: str,
        *,
        timeout: float = 300.0,
    ) -> ArtifactManifest:
        """Pack and stream-upload a verified local CAS entry via ``PUT /api/mesh/artifacts``."""
        import http.client

        aid = validate_cas_artifact_id(artifact_id)
        req_timeout = validate_mesh_timeout(timeout, field_name="timeout")
        store.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp_path = store.root / f".client-cas-ul-{secrets.token_hex(8)}.tar.gz"
        url = f"{self._origin}/api/mesh/artifacts/{aid}"
        deadline = time.monotonic() + req_timeout
        conn: http.client.HTTPConnection | None = None
        try:
            pack_artifact_archive(store, aid, tmp_path)
            size = tmp_path.stat().st_size
            conn = self._open_connection(req_timeout)
            conn.putrequest("PUT", f"/api/mesh/artifacts/{aid}")
            conn.putheader("Authorization", f"Bearer {self._auth_token}")
            conn.putheader("X-Simbox-Request", "1")
            conn.putheader("Origin", self._origin)
            conn.putheader("Content-Type", "application/gzip")
            conn.putheader("Content-Length", str(size))
            conn.putheader("Accept", "application/json")
            conn.putheader("Connection", "close")
            conn.endheaders()
            with tmp_path.open("rb") as fh:
                while True:
                    rem_time = deadline - time.monotonic()
                    if rem_time <= 0.0:
                        raise MeshOperationError(
                            f"Timed out uploading CAS artifact {aid} to {self._origin}",
                            code="upload_timeout",
                            http_status=408,
                        )
                    chunk = fh.read(_CAS_STREAM_CHUNK_BYTES)
                    if not chunk:
                        break
                    if conn.sock is not None:
                        with contextlib.suppress(OSError):
                            conn.sock.settimeout(max(0.05, rem_time))
                    conn.send(chunk)
            rem_resp = deadline - time.monotonic()
            if rem_resp <= 0.0:
                raise MeshOperationError(
                    f"Timed out waiting for CAS upload acknowledgement for {aid} from "
                    f"{self._origin}",
                    code="upload_timeout",
                    http_status=408,
                )
            if conn.sock is not None:
                with contextlib.suppress(OSError):
                    conn.sock.settimeout(max(0.05, rem_resp))
            resp = conn.getresponse()
            raw_bytes = read_bounded_stream(
                resp, max_bytes=MAX_MESH_BODY_BYTES, deadline=deadline, url=url
            )
            status = resp.status
        except MeshOperationError:
            raise
        except FabricError:
            raise
        except (
            EngineInstallError,
            OSError,
            http.client.HTTPException,
            TimeoutError,
            ValueError,
        ) as exc:
            raise MeshOperationError(
                f"Mesh CAS upload PUT {url} failed: {exc}",
                code="transport_error",
                http_status=503,
            ) from exc
        finally:
            if conn is not None:
                with contextlib.suppress(Exception):
                    conn.close()
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)

        if not (200 <= status < 300):
            err_msg, err_hint, err_code, err_op_id, err_outcome = _extract_error_fields(raw_bytes)
            detail = f": {err_msg}" if err_msg else ""
            raise MeshOperationError(
                f"Mesh CAS upload PUT /api/mesh/artifacts/{aid} returned HTTP {status}{detail}",
                code=err_code or f"http_{status}",
                http_status=status,
                op_id=err_op_id,
                outcome=err_outcome,
                hint=err_hint or _STATUS_HINTS.get(status),
            )
        try:
            parsed = strict_json_loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise FabricError(f"Mesh CAS upload returned invalid JSON: {exc}") from exc
        if not isinstance(parsed, Mapping) or parsed.get("ok") is not True:
            raise FabricError("Mesh CAS upload response missing 'ok': true")
        ack_aid = parsed.get("artifact_id")
        if ack_aid is not None and ack_aid != aid:
            raise FabricError(
                f"Mesh CAS upload response artifact_id mismatch ({ack_aid!r} != {aid!r})"
            )
        raw_manifest = parsed.get("manifest")
        if isinstance(raw_manifest, Mapping):
            confirmed = ArtifactManifest.from_dict(dict(raw_manifest))
            if confirmed.artifact_id != aid:
                raise FabricError(
                    f"Mesh CAS upload manifest mismatch ({confirmed.artifact_id!r} != {aid!r})"
                )
            return confirmed
        if ack_aid != aid:
            raise FabricError("Mesh CAS upload response missing verified 'artifact_id'")
        return store.get_manifest(aid)

    def ensure_artifact_uploaded(
        self,
        store: ArtifactStore,
        artifact_id: str,
        *,
        timeout: float = 300.0,
    ) -> tuple[ArtifactManifest, bool]:
        """Ensure ``artifact_id`` is present on the console CAS, skipping upload on cache hit."""
        aid = validate_cas_artifact_id(artifact_id)
        existing = self.artifact_exists(aid)
        if existing is not None:
            return existing, False
        uploaded = self.upload_artifact(store, aid, timeout=timeout)
        return uploaded, True

    def download_artifact(
        self,
        artifact_id: str,
        store: ArtifactStore,
        *,
        timeout: float = 300.0,
    ) -> ArtifactManifest:
        """Ensure ``artifact_id`` is present in local ``store``, downloading only on cache miss."""
        import http.client

        aid = validate_cas_artifact_id(artifact_id)
        if store.verify(aid):
            return store.get_manifest(aid)
        req_timeout = validate_mesh_timeout(timeout, field_name="timeout")
        store.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        tmp_path = store.root / f".client-cas-dl-{secrets.token_hex(8)}.tar.gz"
        url = f"{self._origin}/api/mesh/artifacts/{aid}"
        deadline = time.monotonic() + req_timeout
        conn: http.client.HTTPConnection | None = None
        try:
            conn = self._open_connection(req_timeout)
            conn.request(
                "GET",
                f"/api/mesh/artifacts/{aid}",
                headers={
                    "Authorization": f"Bearer {self._auth_token}",
                    "Accept": "application/gzip",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            if resp.status != 200:
                err_raw = read_bounded_stream(
                    resp, max_bytes=MAX_MESH_BODY_BYTES, deadline=deadline, url=url
                )
                err_msg, err_hint, err_code, err_op_id, err_outcome = _extract_error_fields(err_raw)
                detail = f": {err_msg}" if err_msg else ""
                raise MeshOperationError(
                    f"Mesh CAS download GET /api/mesh/artifacts/{aid} returned HTTP "
                    f"{resp.status}{detail}",
                    code=err_code or f"http_{resp.status}",
                    http_status=resp.status,
                    op_id=err_op_id,
                    outcome=err_outcome,
                    hint=err_hint or _STATUS_HINTS.get(resp.status),
                )
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(tmp_path, flags, 0o600)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fd = -1
                    rem_time = deadline - time.monotonic()
                    if rem_time <= 0.0:
                        raise MeshOperationError(
                            f"Timed out downloading CAS artifact {aid} from {self._origin}",
                            code="download_timeout",
                            http_status=504,
                        )
                    if conn.sock is not None:
                        with contextlib.suppress(OSError):
                            conn.sock.settimeout(max(0.05, rem_time))
                    read_bounded_stream(
                        resp,
                        max_bytes=MAX_CAS_WIRE_BYTES,
                        deadline=deadline,
                        url=url,
                        sink=fh,
                        sock=conn.sock,
                    )
                    fh.flush()
                    os.fsync(fh.fileno())
            finally:
                if fd != -1:
                    with contextlib.suppress(OSError):
                        os.close(fd)
            return unpack_and_import_artifact_archive(
                tmp_path, expected_artifact_id=aid, store=store
            )
        except MeshOperationError:
            raise
        except FabricError:
            raise
        except EngineInstallError as exc:
            if "wall-clock deadline" in exc.message.lower():
                raise MeshOperationError(
                    f"Timed out downloading CAS artifact {aid} from {self._origin}: {exc.message}",
                    code="download_timeout",
                    http_status=504,
                ) from exc
            raise MeshOperationError(
                f"Mesh CAS download GET {url} failed: {exc.message}",
                code="transport_error",
                http_status=503,
            ) from exc
        except (
            OSError,
            http.client.HTTPException,
            TimeoutError,
            ValueError,
        ) as exc:
            raise MeshOperationError(
                f"Mesh CAS download GET {url} failed: {exc}",
                code="transport_error",
                http_status=503,
            ) from exc
        finally:
            if conn is not None:
                with contextlib.suppress(Exception):
                    conn.close()
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)


class RemoteMeshDriver:
    """``SimboxDriver`` implementation proxying operations to a remote mesh worker node."""

    is_remote_mesh_driver: bool = True

    def __init__(
        self,
        client: RemoteMeshClient,
        *,
        node_id: str,
        backend: BackendKind,
        provenance: HardwareProvenance,
        labels: tuple[str, ...] = (),
        enrollment_id: str | None = None,
        paths: SimboxPaths | None = None,
        mesh_features: tuple[str, ...] = (),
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
        self._paths = paths
        self._mesh_features = validate_mesh_features(mesh_features)
        self._operations: TopologyOperations | None = None

    def for_topology(self, paths: SimboxPaths, project: str, device: str) -> RemoteMeshDriver:
        """Scope recovery to one logical device without mutating the shared executor."""
        driver = copy.copy(self)
        driver._operations = TopologyOperations(
            paths.home / "fabric", project, device, self._client.origin
        )
        return driver

    def _submit_lifecycle(self, request: MeshJobRequest) -> MeshJobResult:
        if self._operations is None:
            return self._client.submit_job(request)
        return self._operations.submit(request, self._client.submit_job)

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

    @property
    def mesh_features(self) -> tuple[str, ...]:
        return self._mesh_features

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
        transport_op_id = res.op_id or op_id
        merged_data.pop("mesh_op_id", None)
        if action == "boot-device":
            worker_op_id = merged_data.get("op_id")
            raw_boot_op = merged_data.get("boot_op_id")
            observed_ops: set[str] = set()
            has_empty_op = False
            has_conflict = merged_data.get("boot_op_id_conflict") is True

            def _check_op(raw_val: object) -> None:
                nonlocal has_conflict, has_empty_op
                if raw_val is None:
                    return
                if not isinstance(raw_val, str):
                    has_conflict = True
                    return
                if not raw_val:
                    has_empty_op = True
                    return
                observed_ops.add(raw_val)

            _check_op(raw_boot_op)
            _check_op(worker_op_id)
            for nested_key in ("boot_transition", "boot"):
                nested_val = merged_data.get(nested_key)
                if isinstance(nested_val, Mapping):
                    _check_op(nested_val.get("op_id"))
            if len(observed_ops) > 1 or has_empty_op:
                has_conflict = True
            if has_conflict:
                merged_data["boot_op_id_conflict"] = True
            else:
                merged_data.pop("boot_op_id_conflict", None)
            merged_data["mesh_op_id"] = transport_op_id
        merged_data["outcome"] = res.outcome
        merged_data["op_id"] = transport_op_id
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

    @staticmethod
    def probe_snapshot(drivers: Sequence[RemoteMeshDriver]) -> list[NodeCapabilityManifest]:
        """Share one live inventory per console client across explicit bindings."""
        inventories: dict[RemoteMeshClient, dict[str, MeshNodeRecord]] = {}
        manifests = []
        for driver in drivers:
            client = driver._client
            if client not in inventories:
                try:
                    records = client.list_nodes()
                except (SimboxError, OSError, ValueError, RuntimeError):
                    records = []
                inventory = {record.node_id: record for record in records}
                if len(inventory) != len(records):
                    raise FabricError("Duplicate remote node_id in console inventory")
                inventories[client] = inventory
            record = inventories[client].get(driver.node_id)
            if record is not None and record.enrollment_id != driver.enrollment_id:
                raise FabricError(f"Remote enrollment_id mismatch for {driver.node_id!r}")
            manifests.append(driver._probe_capabilities(snapshot=inventories[client]))
        return manifests

    def probe_capabilities(
        self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
    ) -> NodeCapabilityManifest:
        return self._probe_capabilities(node_id=node_id, labels=labels)

    def _probe_capabilities(
        self,
        *,
        node_id: str | None = None,
        labels: tuple[str, ...] = (),
        snapshot: Mapping[str, MeshNodeRecord] | None = None,
    ) -> NodeCapabilityManifest:
        if node_id is not None:
            validate_fabric_slug(node_id, "node_id")
        if not isinstance(labels, tuple):
            raise FabricError(f"labels must be a tuple of strings, got {type(labels).__name__}")
        forced = merge_labels(self._labels, _strip_local_labels(labels))
        try:
            record = (
                snapshot.get(self._node_id)
                if snapshot is not None
                else next(
                    (item for item in self._client.list_nodes() if item.node_id == self._node_id),
                    None,
                )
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
                (self._enrollment_id is not None and record.enrollment_id != self._enrollment_id)
                or record.backend is not self._backend
                or record.provenance is not self._provenance
            ):
                return _offline_remote_manifest(
                    node_id=self._node_id,
                    backend=self._backend,
                    provenance=self._provenance,
                    labels=forced,
                    warning=(
                        f"Remote mesh node {self._node_id!r} no longer matches the pinned "
                        "enrollment_id, backend or provenance"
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

            def pinned_manifest(raw: Mapping[str, Any]) -> NodeCapabilityManifest:
                manifest = normalize_remote_manifest(
                    raw, node_id=self._node_id, forced_labels=combined
                )
                if (
                    manifest.backend is not self._backend
                    or manifest.provenance is not self._provenance
                ):
                    raise FabricError("Manifest does not match pinned backend or provenance")
                return manifest

            if record.manifest is not None:
                return pinned_manifest(record.manifest.to_dict())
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
                    return pinned_manifest(raw_manifest)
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
        res = self._submit_lifecycle(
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
        expected_uuid: str | None = None,
        expected_device_path: Path | str | None = None,
    ) -> DriverActionResult:
        clean_name = validate_driver_device_name(device_name)
        clean_preset = (
            validate_driver_preset(
                preset,
                allow_oci_ref=(self._backend is BackendKind.MAC_TART_VM),
            )
            if preset is not None
            else None
        )
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
        clean_timeout = validate_mesh_timeout(timeout, field_name="timeout")
        params: dict[str, Any] = {
            "device_name": clean_name,
            "preset": clean_preset,
            "dry_run": dry_run,
        }
        if expected_uuid is not None:
            if not isinstance(expected_uuid, str) or not is_uuid_identifier(expected_uuid.strip()):
                raise FabricError(
                    f"Invalid expected_uuid for remote boot_device: {expected_uuid!r}"
                )
            params["expected_uuid"] = expected_uuid.strip().lower()
        if expected_device_path is not None:
            params["expected_device_path"] = validate_mesh_device_path(
                expected_device_path, "expected_device_path"
            )
        effective_op_id = self._resolve_op_id(op_id)
        started = time.monotonic()
        res = self._submit_lifecycle(
            MeshJobRequest(
                node_id=self._node_id,
                enrollment_id=self._enrollment_id,
                op="boot_device",
                op_id=effective_op_id,
                params=params,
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
        self,
        device_name: str,
        *,
        dry_run: bool = False,
        by_uuid: bool | None = None,
        allow_ambiguous_cli: bool | None = None,
        expected_serials: Collection[str] | None = None,
        expected_tart_identity: str | None = None,
        op_id: str | None = None,
    ) -> DriverActionResult:
        clean_name = validate_driver_device_name(device_name)
        if not isinstance(dry_run, bool):
            raise FabricError(f"dry_run must be a bool, got {type(dry_run).__name__}")
        if by_uuid is not None and not isinstance(by_uuid, bool):
            raise FabricError(f"by_uuid must be a bool or None, got {type(by_uuid).__name__}")
        if allow_ambiguous_cli is not None and not isinstance(allow_ambiguous_cli, bool):
            raise FabricError(
                "allow_ambiguous_cli must be a bool or None, "
                f"got {type(allow_ambiguous_cli).__name__}"
            )
        params: dict[str, Any] = {"device_name": clean_name, "dry_run": dry_run}
        if expected_serials is not None:
            params["expected_serials"] = expected_serials
        if expected_tart_identity is not None:
            params["expected_tart_identity"] = expected_tart_identity
        if by_uuid is not None:
            params["by_uuid"] = by_uuid
        if allow_ambiguous_cli is not None:
            params["allow_ambiguous_cli"] = allow_ambiguous_cli
        effective_op_id = self._resolve_op_id(op_id)
        started = time.monotonic()
        res = self._submit_lifecycle(
            MeshJobRequest(
                node_id=self._node_id,
                enrollment_id=self._enrollment_id,
                op="stop_device",
                op_id=effective_op_id,
                params=params,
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

    def install_artifact(
        self,
        device_name: str,
        artifact_id: str,
        *,
        store: ArtifactStore,
        artifact_name: str | None = None,
        timeout: float = 120.0,
        exec_timeout: float | None = None,
        op_id: str | None = None,
    ) -> DriverActionResult:
        """Ensure ``artifact_id`` is synced to console CAS and install it on the remote device."""
        clean_name = validate_driver_device_name(device_name)
        aid = validate_cas_artifact_id(artifact_id)
        clean_timeout = validate_mesh_timeout(timeout, field_name="timeout")
        eff_exec_timeout = validate_exec_timeout(
            exec_timeout if exec_timeout is not None else DEFAULT_INSTALL_EXEC_TIMEOUT_SECONDS
        )
        effective_op_id = self._resolve_op_id(op_id)
        started = time.monotonic()

        manifest = store.get_manifest(aid)
        _, uploaded = self._client.ensure_artifact_uploaded(store, aid)
        clean_art_name = (
            validate_safe_artifact_filename(artifact_name, field_name="artifact_name")
            if artifact_name is not None
            else manifest.name
        )
        params: dict[str, Any] = {
            "device_name": clean_name,
            "artifact_id": aid,
            "artifact_name": clean_art_name,
            "kind": manifest.kind,
            "exec_timeout_seconds": eff_exec_timeout,
        }
        res = self._client.submit_job(
            MeshJobRequest(
                node_id=self._node_id,
                enrollment_id=self._enrollment_id,
                op="install_app",
                op_id=effective_op_id,
                params=params,
                timeout_seconds=clean_timeout,
            )
        )
        return self._to_action_result(
            res,
            action="install-app",
            device=clean_name,
            started=started,
            op_id=effective_op_id,
            artifacts=(aid,) if res.ok else (),
            default_detail=f"Installed CAS artifact {aid[:12]} on {clean_name}",
            extra_data={"artifact_id": aid, "uploaded": uploaded},
        )

    def install_app(
        self,
        device_name: str,
        app_path: Path,
        *,
        timeout: float = 120.0,
        exec_timeout: float | None = None,
        op_id: str | None = None,
    ) -> DriverActionResult:
        """Fingerprint ``app_path`` into CAS, sync missing blobs, and install on the remote node."""
        clean_name = validate_driver_device_name(device_name)
        clean_path = validate_driver_path(app_path, "app_path")
        clean_timeout = validate_mesh_timeout(timeout, field_name="timeout")
        if not clean_path.exists():
            raise FabricError(
                f"App artifact path does not exist: {clean_path}",
                hint="Build the app bundle before calling install_app.",
            )
        if self._paths is not None:
            store = ArtifactStore(self._paths)
            manifest = store.put(clean_path)
            return self.install_artifact(
                clean_name,
                manifest.artifact_id,
                store=store,
                artifact_name=manifest.name,
                timeout=clean_timeout,
                exec_timeout=exec_timeout,
                op_id=op_id,
            )
        with tempfile.TemporaryDirectory(prefix="simbox-remote-cas-") as tmp:
            store = ArtifactStore(SimboxPaths(home=Path(tmp)))
            manifest = store.put(clean_path)
            return self.install_artifact(
                clean_name,
                manifest.artifact_id,
                store=store,
                artifact_name=manifest.name,
                timeout=clean_timeout,
                exec_timeout=exec_timeout,
                op_id=op_id,
            )

    def run_step(
        self,
        step_kind: StepKind | str,
        command: Sequence[str],
        *,
        cwd: str = ".",
        output_artifact: str | None = None,
        output_kind: str | None = None,
        expected_source_rev: str | None = None,
        allow_dirty: bool = False,
        env: Mapping[str, str] | None = None,
        timeout: float = DEFAULT_MESH_JOB_TIMEOUT_SECONDS,
        exec_timeout: float = DEFAULT_EXEC_TIMEOUT_SECONDS,
        download_store: ArtifactStore | None = None,
        op_id: str | None = None,
        reattach_only: bool = False,
    ) -> DriverActionResult:
        """Execute an allowlisted build/test/sign step on a remote opt-in mesh worker."""
        kind_val = step_kind.value if isinstance(step_kind, StepKind) else StepKind(step_kind).value
        clean_cmd = list(validate_step_command(command))
        clean_cwd = validate_relative_exec_path(cwd, field_name="cwd", allow_dot=True)
        clean_out = (
            validate_relative_exec_path(output_artifact, field_name="output_artifact")
            if output_artifact is not None
            else None
        )
        clean_rev = (
            validate_source_rev(expected_source_rev) if expected_source_rev is not None else None
        )
        if not isinstance(allow_dirty, bool):
            raise FabricError(f"allow_dirty must be a bool, got {type(allow_dirty).__name__}")
        clean_env = validate_step_env(env or {})
        clean_timeout = validate_mesh_timeout(timeout, field_name="timeout")
        clean_exec_timeout = validate_exec_timeout(exec_timeout)
        effective_op_id = self._resolve_op_id(op_id)
        started = time.monotonic()

        params: dict[str, Any] = {
            "step_kind": kind_val,
            "command": clean_cmd,
            "cwd": clean_cwd,
            "allow_dirty": allow_dirty,
            "exec_timeout_seconds": clean_exec_timeout,
            "env": clean_env,
        }
        if clean_out is not None:
            params["output_artifact"] = clean_out
        if output_kind is not None:
            params["output_kind"] = output_kind
        if clean_rev is not None:
            params["expected_source_rev"] = clean_rev

        res = self._client.submit_job(
            MeshJobRequest(
                node_id=self._node_id,
                enrollment_id=self._enrollment_id,
                op="run_step",
                op_id=effective_op_id,
                params=params,
                timeout_seconds=clean_timeout,
                reattach_only=reattach_only,
            )
        )
        artifacts: tuple[str, ...] = ()
        extra_data: dict[str, Any] = {}
        raw_aid = res.data.get("artifact_id")
        if res.ok:
            raw_exit = res.data.get("exit_code")
            if raw_exit is not None and (
                isinstance(raw_exit, bool) or not isinstance(raw_exit, int) or raw_exit != 0
            ):
                raise MeshOperationError(
                    f"Remote {kind_val} step on {self._node_id!r} returned inconsistent "
                    f"ok=True with exit_code={raw_exit!r}",
                    code="invalid_completion",
                    http_status=502,
                    op_id=effective_op_id,
                    outcome="failed",
                )
            if clean_out is not None and not isinstance(raw_aid, str):
                raise MeshOperationError(
                    f"Remote {kind_val} step on {self._node_id!r} completed without required "
                    f"output artifact {clean_out!r}",
                    code="missing_output_artifact",
                    http_status=502,
                    op_id=effective_op_id,
                    outcome="failed",
                )
            if clean_out is None and raw_aid is not None:
                raise MeshOperationError(
                    f"Remote {kind_val} step on {self._node_id!r} returned unsolicited "
                    f"artifact_id {raw_aid!r} without requested output_artifact",
                    code="invalid_completion",
                    http_status=502,
                    op_id=effective_op_id,
                    outcome="failed",
                )
        if res.ok and isinstance(raw_aid, str):
            aid = validate_cas_artifact_id(raw_aid)
            artifacts = (aid,)
            if download_store is not None:
                try:
                    downloaded = self._client.download_artifact(aid, download_store)
                except (MeshOperationError, FabricError, SimboxError, OSError) as dl_exc:
                    enr_flag = (
                        f" --enrollment-id {self._enrollment_id}"
                        if self._enrollment_id is not None
                        else ""
                    )
                    raise MeshOperationError(
                        f"Remote {kind_val} step completed on {self._node_id!r} "
                        f"(artifact_id={aid}) but output download failed: {dl_exc}",
                        code="artifact_download_failed",
                        http_status=503,
                        op_id=effective_op_id,
                        outcome="completed",
                        hint=(
                            f"Execution completed on {self._node_id!r} (artifact_id={aid}). "
                            f"Retry with --node {self._node_id} --op-id {effective_op_id}"
                            f"{enr_flag} to recover the output artifact without re-running."
                        ),
                    ) from dl_exc
                extra_data["local_artifact_path"] = str(download_store.payload_path(aid))
                extra_data["artifact_kind"] = downloaded.kind
                extra_data["artifact_name"] = downloaded.name
        return self._to_action_result(
            res,
            action=f"run-step-{kind_val}",
            device=None,
            started=started,
            op_id=effective_op_id,
            artifacts=artifacts,
            default_detail=f"Completed remote {kind_val} step on {self._node_id}",
            extra_data=extra_data or None,
        )


def build_remote_mesh_executors(
    client: RemoteMeshClient, *, paths: SimboxPaths | None = None
) -> tuple[dict[str, RemoteMeshDriver], list[NodeCapabilityManifest]]:
    """Return node-keyed ``RemoteMeshDriver`` instances and manifests from a single query."""
    if not isinstance(client, RemoteMeshClient):
        raise FabricError(f"client must be a RemoteMeshClient, got {type(client).__name__}")
    drivers: dict[str, RemoteMeshDriver] = {}
    manifests: list[NodeCapabilityManifest] = []
    for record in client.list_nodes():
        forced = _strip_local_labels(record.labels)
        drivers[record.node_id] = RemoteMeshDriver(
            client,
            node_id=record.node_id,
            backend=record.backend,
            provenance=record.provenance,
            labels=forced,
            enrollment_id=record.enrollment_id,
            paths=paths,
            mesh_features=record.mesh_features,
        )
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
    return drivers, manifests


def collect_remote_mesh_manifests(client: RemoteMeshClient) -> list[NodeCapabilityManifest]:
    """Return normalized :class:`NodeCapabilityManifest` objects for all enrolled mesh nodes."""
    _, manifests = build_remote_mesh_executors(client)
    return manifests


__all__ = [
    "RemoteMeshClient",
    "RemoteMeshDriver",
    "build_remote_mesh_executors",
    "collect_remote_mesh_manifests",
]
