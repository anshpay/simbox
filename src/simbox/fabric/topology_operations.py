"""Durable IDs for topology mutations, serialized by the topology state lock."""

from __future__ import annotations

import contextlib
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

from simbox.core.fs import atomic_write_json, fsync_dir, read_bounded_regular_bytes
from simbox.core.validate import strict_json_loads
from simbox.errors import FabricError
from simbox.fabric.mesh_protocol import (
    MeshJobRequest,
    MeshJobResult,
    MeshOperationError,
    validate_op_id,
)


@dataclass(frozen=True)
class TopologyOperations:
    """Retain only IDs and digests, never credentials, environment or command payloads."""

    directory: Path
    project: str
    device: str
    origin: str

    def _path(self, operation: str) -> Path:
        key = json.dumps([self.project, self.device, operation]).encode()
        return self.directory / f"topology-op-{hashlib.sha256(key).hexdigest()}.json"

    def submit(
        self, request: MeshJobRequest, send: Callable[[MeshJobRequest], MeshJobResult]
    ) -> MeshJobResult:
        if request.params.get("dry_run"):
            return send(request)
        path = self._path(request.op)
        if request.op != "stop_device" and self._path("stop_device").exists():
            raise FabricError("Recover pending remote stop with 'simbox down' before reapplying")
        if request.op == "stop_device" and self._path("boot_device").exists():
            raise FabricError("Cannot stop a device with an unresolved remote boot")
        binding = hashlib.sha256(f"{self.origin}\n{request.request_digest}".encode()).hexdigest()
        try:
            try:
                raw = read_bounded_regular_bytes(path, 1024, follow_symlinks=False)
            except FileNotFoundError:
                atomic_write_json(path, {"op_id": request.op_id, "binding": binding}, mode=0o600)
            else:
                pending = strict_json_loads(raw.decode("utf-8"))
                if not isinstance(pending, dict) or pending.get("binding") != binding:
                    raise FabricError(
                        f"Pending remote {request.op} has a different target or payload"
                    )
                request = replace(
                    request, op_id=validate_op_id(pending.get("op_id")), reattach_only=True
                )
        except (OSError, ValueError, RecursionError) as exc:
            raise FabricError(f"Cannot bind pending topology operation at {path}: {exc}") from exc

        def forget() -> None:
            path.unlink(missing_ok=True)
            fsync_dir(path.parent)

        try:
            result = send(request)
            if result.op_id is not None and result.op_id != request.op_id:
                raise MeshOperationError(
                    "Unexpected remote operation ID", code="invalid_response", http_status=400
                )
        except MeshOperationError as exc:
            # Only definite pre-admission refusals permit a new operation.
            if not request.reattach_only and exc.code in {
                "node_busy",
                "node_offline",
                "node_not_enrolled",
                "enrollment_mismatch",
                "unsupported_operation",
            }:
                with contextlib.suppress(OSError):
                    forget()
            elif request.reattach_only and exc.code == "op_not_found":
                # Broker has no receipt (never arrived or receipt lost): clear the stale
                # journal so recovery is not permanently wedged, while still failing with
                # outcome="uncertain" and never auto-dispatching a duplicate operation.
                with contextlib.suppress(OSError):
                    forget()
                if exc.outcome is None:
                    exc.outcome = "uncertain"
            exc.op_id = request.op_id
            raise
        except (FabricError, OSError) as exc:
            raise MeshOperationError(
                f"Remote {request.op} acknowledgement unavailable: {exc}",
                code="transport_error",
                http_status=400,
                outcome="uncertain",
                op_id=request.op_id,
            ) from exc

        if result.outcome != "uncertain":
            try:
                forget()
            except OSError as exc:
                raise FabricError(
                    f"Remote {request.op} completed, but failed to clear pending topology "
                    f"operation at {path}: {exc}"
                ) from exc
        return replace(result, op_id=request.op_id)
