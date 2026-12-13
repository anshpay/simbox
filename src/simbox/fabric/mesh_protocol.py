"""Wire schemas, validators, and delivery contracts for the outbound multi-node mesh."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import re
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any
from urllib.parse import urlsplit

from simbox._png import parse_and_validate_png_bytes
from simbox.core.validate import has_control_chars, has_surrogates
from simbox.errors import FabricError
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    HardwareProvenance,
    NodeCapabilityManifest,
    validate_fabric_slug,
)
from simbox.fabric.protocol import (
    merge_labels,
    sanitize_detail,
    sanitize_json_data,
    validate_driver_bundle_id,
    validate_driver_device_name,
    validate_driver_label,
    validate_driver_launch_args,
    validate_driver_preset,
)

MESH_PROTOCOL_VERSION = 2
MAX_MESH_NODES = 64
MAX_PENDING_JOBS_PER_NODE = 8
MAX_CONCURRENT_MESH_WAITERS = 32
MAX_BROKER_OPS = 256
MAX_OP_TOMBSTONES = 1024
MAX_OPS_JOURNAL_BYTES = 512 * 1024  # 512 KiB compact metadata cap (frames stored separately)
MAX_MESH_REQUEST_BYTES = 128 * 1024  # 128 KiB single-request cap (fits journal + 256 KiB lease)
MAX_RETAINED_FRAMES = 8
MAX_WORKER_OPS = 256
MAX_MESH_LABELS = 16
MAX_MESH_FRAME_BYTES = 6 * 1024 * 1024  # 6 MiB raw PNG cap
MAX_MESH_BODY_BYTES = 9 * 1024 * 1024  # Base64 PNG + JSON envelope cap
MAX_MESH_TIMEOUT_SECONDS = 300.0
DEFAULT_MESH_JOB_TIMEOUT_SECONDS = 60.0
MESH_POLL_SECONDS = 4.0
MESH_OFFLINE_SECONDS = 20.0
MIN_JOIN_CODE_TTL_SECONDS = 30
MAX_JOIN_CODE_TTL_SECONDS = 900
DEFAULT_JOIN_CODE_TTL_SECONDS = 300
MAX_TIMING_MS = 86_400_000.0  # 24 hours in ms
_MAX_TIMING_MS = MAX_TIMING_MS
_MAX_LEASE_GENERATION = (1 << 63) - 1

VALID_MESH_OPS: frozenset[str] = frozenset(
    {
        "probe",
        "list_devices",
        "ensure_device",
        "boot_device",
        "stop_device",
        "launch_app",
        "screenshot",
    }
)
VALID_MESH_OUTCOMES: frozenset[str] = frozenset({"completed", "failed", "uncertain"})
VALID_MESH_POLL_ACTIONS: frozenset[str] = frozenset({"establish", "heartbeat", "complete", "lease"})
VALID_TIMING_KEYS: frozenset[str] = frozenset({"queue_ms", "exec_ms", "ack_ms", "total_ms"})

_JOIN_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{24,64}\Z", re.ASCII)
_WORKER_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}\Z", re.ASCII)
_JOB_ID_RE = re.compile(r"^[0-9a-f]{16,64}\Z", re.ASCII)
_OP_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{7,63}\Z", re.ASCII)
_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{7,63}\Z", re.ASCII)
_ENROLLMENT_ID_RE = re.compile(r"^[0-9a-f]{16,64}\Z", re.ASCII)
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_ORIGIN_RE = re.compile(r"^https?://[A-Za-z0-9.\[\]:-]+/?\Z", re.ASCII)
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1"})


class MeshOperationError(FabricError):
    """Structured mesh error carrying machine-readable error code, HTTP status, and ``op_id``."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "mesh_error",
        http_status: int = 400,
        op_id: str | None = None,
        outcome: str | None = None,
        hint: str | None = None,
    ) -> None:
        super().__init__(message, hint=hint)
        self.code = code
        self.http_status = http_status
        self.op_id = op_id
        self.outcome = outcome


def generate_op_id() -> str:
    """Generate a unique logical operation identifier for one remote mesh request."""
    return f"op-{secrets.token_hex(16)}"


def validate_op_id(op_id: object) -> str:
    """Validate a logical mesh operation identifier."""
    if not isinstance(op_id, str) or not _OP_ID_RE.match(op_id):
        raise FabricError(
            f"Invalid mesh op_id {op_id!r}",
            hint="Use an 8-64 character ASCII slug or generate one via generate_op_id().",
        )
    return op_id


def validate_session_id(session_id: object) -> str:
    """Validate a worker session identifier."""
    if not isinstance(session_id, str) or not _SESSION_ID_RE.match(session_id):
        raise FabricError("Invalid mesh session_id format")
    return session_id


def validate_enrollment_id(enrollment_id: object) -> str:
    """Validate an immutable broker-assigned worker enrollment identifier."""
    if not isinstance(enrollment_id, str) or not _ENROLLMENT_ID_RE.match(enrollment_id):
        raise FabricError("Invalid mesh enrollment_id format")
    return enrollment_id


def validate_request_digest(digest: object) -> str:
    """Validate a 64-character lowercase SHA-256 request digest."""
    if not isinstance(digest, str) or not _DIGEST_RE.match(digest):
        raise FabricError("Invalid mesh request_digest format")
    return digest


def validate_lease_generation(gen: object, *, field_name: str = "lease_generation") -> int:
    """Validate a monotonic positive integer worker lease generation."""
    if isinstance(gen, bool) or not isinstance(gen, int):
        raise FabricError(f"{field_name} must be a positive int, got {type(gen).__name__}")
    if gen < 1 or gen > _MAX_LEASE_GENERATION:
        raise FabricError(f"{field_name} must be between 1 and {_MAX_LEASE_GENERATION}")
    return gen


def validate_mesh_protocol_version(version: object) -> int:
    """Validate the wire protocol version strictly."""
    if isinstance(version, bool) or version != MESH_PROTOCOL_VERSION:
        raise MeshOperationError(
            f"Unsupported mesh protocol_version {version!r} (expected {MESH_PROTOCOL_VERSION})",
            code="unsupported_protocol_version",
            http_status=400,
            hint="Upgrade both the Simbox console and mesh worker to matching versions.",
        )
    return MESH_PROTOCOL_VERSION


def validate_mesh_outcome(outcome: object) -> str:
    """Validate a mesh operation outcome token."""
    if not isinstance(outcome, str) or outcome not in VALID_MESH_OUTCOMES:
        raise FabricError(
            f"Invalid mesh outcome {outcome!r}; expected one of: "
            f"{', '.join(sorted(VALID_MESH_OUTCOMES))}"
        )
    return outcome


def _validate_non_negative_ms(value: object, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FabricError(f"{field_name} must be a non-negative number, got {type(value).__name__}")
    try:
        num = float(value)
    except OverflowError as exc:
        raise FabricError(f"{field_name} is out of numeric range") from exc
    if not math.isfinite(num) or num < 0.0 or num > _MAX_TIMING_MS:
        raise FabricError(f"{field_name} must be finite and between 0 and {_MAX_TIMING_MS:g} ms")
    return round(num, 3)


def sanitize_optional_timing_ms(value: object) -> float | None:
    """Return a bounded non-negative millisecond value, or ``None`` if unavailable/out-of-range."""
    if value is None or isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        num = float(value)
    except OverflowError:
        return None
    if not math.isfinite(num) or num < 0.0 or num > _MAX_TIMING_MS:
        return None
    return round(num, 3)


def validate_mesh_timings(raw: object) -> dict[str, float | None]:
    """Validate phase timing telemetry (``queue_ms``, ``exec_ms``, ``ack_ms``, ``total_ms``)."""
    if not isinstance(raw, Mapping):
        raise FabricError("timings_ms must be a JSON object")
    extra = set(raw.keys()) - VALID_TIMING_KEYS
    if extra:
        raise FabricError(f"Unexpected keys in timings_ms: {sorted(extra)}")
    out: dict[str, float | None] = {}
    for key in sorted(raw.keys()):
        val = raw[key]
        if val is None:
            out[key] = None
        else:
            out[key] = _validate_non_negative_ms(val, f"timings_ms.{key}")
    return out


def validate_console_origin(origin: object) -> tuple[str, str, int | None]:
    """Validate a console origin URL, returning ``(scheme, hostname, port)``.

    Enforces ``https://`` for all non-loopback hosts and allows ``http://`` strictly
    for literal ``127.0.0.1`` or ``[::1]``. Rejects userinfo, paths, queries,
    fragments, control characters, and out-of-range ports.
    """
    if not isinstance(origin, str) or not origin:
        raise FabricError(
            "Console origin must be a non-empty URL string",
            hint="Use an HTTPS console origin (e.g. https://simbox.example.com) or "
            "http://127.0.0.1:8080 for local development.",
        )
    if has_control_chars(origin) or has_surrogates(origin):
        raise FabricError("Console origin must not contain control or surrogate characters")
    trimmed = origin.strip()
    if trimmed != origin or not _ORIGIN_RE.match(trimmed):
        raise FabricError(
            f"Invalid console origin {origin!r}",
            hint="Provide only scheme://host[:port] with no path, query, or credentials.",
        )
    try:
        parsed = urlsplit(trimmed)
        port = parsed.port
    except ValueError as exc:
        raise FabricError(f"Invalid console origin {origin!r}: {exc}") from exc

    scheme = parsed.scheme.lower()
    hostname = parsed.hostname
    if not hostname or parsed.username is not None or parsed.password is not None:
        raise FabricError(f"Invalid console origin {origin!r}")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise FabricError(f"Console origin must not include path, query, or fragment: {origin!r}")
    if port is not None and not (1 <= port <= 65535):
        raise FabricError(f"Console origin port out of range: {port}")
    if scheme == "https":
        return scheme, hostname, port
    if scheme == "http" and hostname in _LOOPBACK_HOSTS:
        return scheme, hostname, port
    raise FabricError(
        f"Refusing non-TLS console origin {origin!r}",
        hint="Use https:// for remote consoles; http:// is permitted only on 127.0.0.1 or [::1].",
    )


def normalize_console_origin(origin: object) -> str:
    """Validate and return a canonical origin string without trailing slash."""
    scheme, hostname, port = validate_console_origin(origin)
    host_part = f"[{hostname}]" if ":" in hostname else hostname
    port_part = f":{port}" if port is not None else ""
    return f"{scheme}://{host_part}{port_part}"


def validate_join_code(code: object) -> str:
    """Validate a one-time mesh join code."""
    if not isinstance(code, str) or not _JOIN_CODE_RE.match(code):
        raise FabricError(
            "Invalid mesh join code format",
            hint="Generate a fresh one-time join code with 'simbox mesh code'.",
        )
    return code


def validate_worker_token(token: object) -> str:
    """Validate a paired worker bearer credential."""
    if not isinstance(token, str) or not _WORKER_TOKEN_RE.match(token):
        raise FabricError("Invalid mesh worker credential format")
    return token


def validate_job_id(job_id: object) -> str:
    """Validate a broker-assigned hex job identifier."""
    if not isinstance(job_id, str) or not _JOB_ID_RE.match(job_id):
        raise FabricError("Invalid mesh job_id format")
    return job_id


def validate_mesh_labels(labels: Sequence[object]) -> tuple[str, ...]:
    """Validate and deduplicate a bounded sequence of mesh node labels."""
    if isinstance(labels, (str, bytes)) or not isinstance(labels, Sequence):
        raise FabricError("labels must be a list/tuple of label strings")
    if len(labels) > MAX_MESH_LABELS:
        raise FabricError(f"Too many labels ({len(labels)} > {MAX_MESH_LABELS})")
    validated = [validate_driver_label(item, "labels") for item in labels]
    return merge_labels(validated)


def validate_mesh_timeout(
    timeout: object,
    *,
    field_name: str = "timeout_seconds",
    minimum: float = 1.0,
    maximum: float = MAX_MESH_TIMEOUT_SECONDS,
) -> float:
    """Validate a finite numeric timeout, rejecting booleans and huge integers."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise FabricError(f"{field_name} must be a number, got {type(timeout).__name__}")
    try:
        value = float(timeout)
    except OverflowError as exc:
        raise FabricError(f"{field_name} is out of numeric range") from exc
    if not math.isfinite(value) or value < minimum or value > maximum:
        raise FabricError(f"{field_name} must be finite and between {minimum:g} and {maximum:g}s")
    return value


def validate_join_ttl(ttl: object) -> int:
    """Validate a join-code TTL in seconds (rejecting booleans)."""
    if isinstance(ttl, bool) or not isinstance(ttl, int):
        raise FabricError(f"ttl_seconds must be an int, got {type(ttl).__name__}")
    if not (MIN_JOIN_CODE_TTL_SECONDS <= ttl <= MAX_JOIN_CODE_TTL_SECONDS):
        raise FabricError(
            f"ttl_seconds must be between {MIN_JOIN_CODE_TTL_SECONDS} and "
            f"{MAX_JOIN_CODE_TTL_SECONDS}"
        )
    return ttl


def normalize_remote_manifest(
    raw: Mapping[str, Any],
    *,
    node_id: str,
    forced_labels: tuple[str, ...] = (),
) -> NodeCapabilityManifest:
    """Parse a worker-reported manifest and enforce remote node identity and labels.

    Always pins ``node_id``, ensures ``"remote"`` is present in ``labels``, strips any
    ``"local"`` label (case-insensitive), merges operator-assigned ``forced_labels``,
    and preserves the worker's genuinely probed ``provenance``.
    """
    clean_node_id = validate_fabric_slug(node_id, "node_id")
    if not isinstance(raw, Mapping):
        raise FabricError("manifest must be a JSON object")
    manifest = NodeCapabilityManifest.from_dict(dict(raw))
    if manifest.node_id != clean_node_id:
        manifest = replace(manifest, node_id=clean_node_id)

    filtered_existing = tuple(lbl for lbl in manifest.labels if lbl.strip().lower() != "local")
    filtered_forced = tuple(
        validate_driver_label(lbl, "labels")
        for lbl in forced_labels
        if lbl.strip().lower() != "local"
    )
    normalized_labels = merge_labels(("remote",), filtered_forced, filtered_existing)
    return replace(manifest, labels=normalized_labels)


def _assert_lossless_json_value(value: object, *, path: str = "params") -> None:
    """Reject any control characters, surrogates, or non-JSON values before canonical hashing."""
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise FabricError(f"{path} contains non-finite float")
        return
    if isinstance(value, str):
        if has_control_chars(value) or has_surrogates(value):
            raise FabricError(f"{path} must not contain control or surrogate characters")
        return
    if isinstance(value, list):
        for idx, item in enumerate(value):
            _assert_lossless_json_value(item, path=f"{path}[{idx}]")
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str) or has_control_chars(k) or has_surrogates(k):
                raise FabricError(f"{path} contains invalid object key")
            _assert_lossless_json_value(v, path=f"{path}.{k}")
        return
    raise FabricError(f"{path} contains unsupported value type {type(value).__name__}")


def compute_request_digest(
    *,
    node_id: str,
    op: str,
    params: Mapping[str, Any],
    enrollment_id: str | None = None,
) -> str:
    """Compute a deterministic SHA-256 digest over lossless canonical request fields.

    Excludes ``timeout_seconds`` and ``op_id`` so callers may retry the same logical
    operation with a different waiter budget while catching any change to target node,
    pinned enrollment, operation, or parameters.
    """
    canonical_doc = json.dumps(
        {
            "node_id": node_id,
            "enrollment_id": enrollment_id,
            "op": op,
            "params": params,
        },
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )
    return hashlib.sha256(canonical_doc.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class MeshJobRequest:
    """Validated remote driver job dispatched through the outbound mesh broker."""

    node_id: str
    op: str
    params: dict[str, Any] = field(default_factory=dict)
    timeout_seconds: float = DEFAULT_MESH_JOB_TIMEOUT_SECONDS
    op_id: str | None = None
    enrollment_id: str | None = None
    request_digest: str = field(init=False)
    _canonical_params_json: str = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        clean_node_id = validate_fabric_slug(self.node_id, "node_id")
        if not isinstance(self.op, str) or self.op not in VALID_MESH_OPS:
            raise FabricError(
                f"Unsupported mesh operation {self.op!r}",
                hint=f"Allowed mesh operations: {', '.join(sorted(VALID_MESH_OPS))}.",
            )
        clean_timeout = validate_mesh_timeout(self.timeout_seconds)
        clean_op_id = validate_op_id(self.op_id) if self.op_id is not None else None
        clean_enrollment = (
            validate_enrollment_id(self.enrollment_id) if self.enrollment_id is not None else None
        )
        clean_params = _validate_mesh_op_params(self.op, self.params)
        _assert_lossless_json_value(clean_params)
        canonical_params_json = json.dumps(
            clean_params, sort_keys=True, separators=(",", ":"), allow_nan=False
        )
        # Snapshot an isolated deep copy from canonical JSON so callers cannot mutate
        # nested dicts/lists after digest computation.
        frozen_copy: dict[str, Any] = json.loads(canonical_params_json)
        # Enforce MAX_MESH_REQUEST_BYTES against the complete serialized job request envelope
        # (reserving space for a generated op_id when op_id is not yet bound).
        budget_envelope: dict[str, Any] = {
            "protocol_version": MESH_PROTOCOL_VERSION,
            "node_id": clean_node_id,
            "op": self.op,
            "params": frozen_copy,
            "timeout_seconds": clean_timeout,
            "op_id": clean_op_id if clean_op_id is not None else f"op-{'0' * 32}",
        }
        if clean_enrollment is not None:
            budget_envelope["enrollment_id"] = clean_enrollment
        serialized_envelope = json.dumps(
            budget_envelope, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
        if len(serialized_envelope) > MAX_MESH_REQUEST_BYTES:
            raise MeshOperationError(
                f"Mesh job request ({len(serialized_envelope)} bytes) exceeds "
                f"{MAX_MESH_REQUEST_BYTES} byte limit",
                code="payload_too_large",
                http_status=413,
                op_id=clean_op_id,
                hint="Reduce launch argument or parameter sizes before dispatching.",
            )
        digest = compute_request_digest(
            node_id=clean_node_id,
            op=self.op,
            params=frozen_copy,
            enrollment_id=clean_enrollment,
        )
        object.__setattr__(self, "node_id", clean_node_id)
        object.__setattr__(self, "timeout_seconds", clean_timeout)
        object.__setattr__(self, "op_id", clean_op_id)
        object.__setattr__(self, "enrollment_id", clean_enrollment)
        object.__setattr__(self, "params", frozen_copy)
        object.__setattr__(self, "_canonical_params_json", canonical_params_json)
        object.__setattr__(self, "request_digest", digest)

    def params_snapshot(self) -> dict[str, Any]:
        """Return a fresh, immutable-source deep copy of canonical validated params."""
        loaded: dict[str, Any] = json.loads(self._canonical_params_json)
        return loaded

    def with_op_id(self, op_id: str) -> MeshJobRequest:
        """Return a copy of this request bound to ``op_id``."""
        return MeshJobRequest(
            node_id=self.node_id,
            op=self.op,
            params=self.params_snapshot(),
            timeout_seconds=self.timeout_seconds,
            op_id=op_id,
            enrollment_id=self.enrollment_id,
        )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "protocol_version": MESH_PROTOCOL_VERSION,
            "node_id": self.node_id,
            "op": self.op,
            "params": self.params_snapshot(),
            "timeout_seconds": self.timeout_seconds,
        }
        if self.op_id is not None:
            payload["op_id"] = self.op_id
        if self.enrollment_id is not None:
            payload["enrollment_id"] = self.enrollment_id
        return payload

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> MeshJobRequest:
        return validate_mesh_job_request(raw)


def _validate_bool_param(value: object, name: str) -> bool:
    if not isinstance(value, bool):
        raise FabricError(f"{name} must be a boolean, got {type(value).__name__}")
    return value


def _validate_mesh_op_params(op: str, raw_params: object) -> dict[str, Any]:
    if not isinstance(raw_params, Mapping):
        raise FabricError("Mesh job params must be a JSON object")
    keys = set(raw_params.keys())

    if op in ("probe", "list_devices"):
        if keys:
            raise FabricError(f"Unexpected params for {op!r}: {sorted(keys)}")
        return {}

    if op == "ensure_device":
        allowed = {"spec", "dry_run"}
        extra = keys - allowed
        if extra or "spec" not in raw_params:
            raise FabricError(f"Invalid params for 'ensure_device': {sorted(keys)}")
        spec_raw = raw_params["spec"]
        if not isinstance(spec_raw, Mapping):
            raise FabricError("'spec' must be a JSON object")
        spec = DeviceSpec.from_dict(dict(spec_raw))
        dry_run = _validate_bool_param(raw_params.get("dry_run", False), "dry_run")
        return {"spec": spec.to_dict(), "dry_run": dry_run}

    if op == "boot_device":
        allowed = {"device_name", "preset", "dry_run"}
        extra = keys - allowed
        if extra or "device_name" not in raw_params:
            raise FabricError(f"Invalid params for 'boot_device': {sorted(keys)}")
        dev = validate_driver_device_name(raw_params["device_name"])
        preset_raw = raw_params.get("preset")
        preset = validate_driver_preset(preset_raw) if preset_raw is not None else None
        dry_run = _validate_bool_param(raw_params.get("dry_run", False), "dry_run")
        return {"device_name": dev, "preset": preset, "dry_run": dry_run}

    if op == "stop_device":
        allowed = {"device_name", "dry_run"}
        extra = keys - allowed
        if extra or "device_name" not in raw_params:
            raise FabricError(f"Invalid params for 'stop_device': {sorted(keys)}")
        dev = validate_driver_device_name(raw_params["device_name"])
        dry_run = _validate_bool_param(raw_params.get("dry_run", False), "dry_run")
        return {"device_name": dev, "dry_run": dry_run}

    if op == "launch_app":
        allowed = {"device_name", "bundle_id", "args"}
        extra = keys - allowed
        if extra or "device_name" not in raw_params or "bundle_id" not in raw_params:
            raise FabricError(f"Invalid params for 'launch_app': {sorted(keys)}")
        dev = validate_driver_device_name(raw_params["device_name"])
        bundle_id = validate_driver_bundle_id(raw_params["bundle_id"])
        raw_args = raw_params.get("args", ())
        if isinstance(raw_args, list):
            raw_args = tuple(raw_args)
        launch_args = validate_driver_launch_args(raw_args)
        for idx, item in enumerate(launch_args):
            if has_control_chars(item) or has_surrogates(item):
                raise FabricError(f"args[{idx}] must not contain control or surrogate characters")
        return {"device_name": dev, "bundle_id": bundle_id, "args": list(launch_args)}

    if op == "screenshot":
        if keys != {"device_name"}:
            raise FabricError(f"Invalid params for 'screenshot': {sorted(keys)}")
        dev = validate_driver_device_name(raw_params["device_name"])
        return {"device_name": dev}

    raise FabricError(f"Unsupported mesh operation {op!r}")


def validate_mesh_job_request(raw: Mapping[str, Any]) -> MeshJobRequest:
    """Strictly validate an incoming mesh job request payload."""
    if not isinstance(raw, Mapping):
        raise FabricError("Mesh job request must be a JSON object")
    allowed_keys = {
        "protocol_version",
        "node_id",
        "enrollment_id",
        "op",
        "params",
        "timeout_seconds",
        "op_id",
    }
    extra = set(raw.keys()) - allowed_keys
    if extra:
        raise FabricError(f"Unexpected fields in mesh job request: {sorted(extra)}")
    validate_mesh_protocol_version(raw.get("protocol_version", MESH_PROTOCOL_VERSION))
    node_id = raw.get("node_id")
    op = raw.get("op")
    if not isinstance(node_id, str) or not isinstance(op, str):
        raise FabricError("Mesh job request requires string 'node_id' and 'op'")
    params = raw.get("params", {})
    if not isinstance(params, Mapping):
        raise FabricError("Mesh job 'params' must be a JSON object")
    timeout = raw.get("timeout_seconds", DEFAULT_MESH_JOB_TIMEOUT_SECONDS)
    raw_op_id = raw.get("op_id")
    raw_enrollment = raw.get("enrollment_id")
    return MeshJobRequest(
        node_id=node_id,
        op=op,
        params=dict(params),
        timeout_seconds=validate_mesh_timeout(timeout),
        op_id=validate_op_id(raw_op_id) if raw_op_id is not None else None,
        enrollment_id=(
            validate_enrollment_id(raw_enrollment) if raw_enrollment is not None else None
        ),
    )


def decode_and_validate_mesh_png(png_b64: object) -> bytes:
    """Base64-decode and strictly RFC 2083 validate a screenshot PNG from a mesh worker."""
    if not isinstance(png_b64, str) or not png_b64:
        raise FabricError("Screenshot result missing base64 PNG data")
    max_b64_len = ((MAX_MESH_FRAME_BYTES + 2) // 3) * 4
    if len(png_b64) > max_b64_len:
        raise FabricError(f"Screenshot payload exceeds {MAX_MESH_FRAME_BYTES} byte limit")
    try:
        raw = base64.b64decode(png_b64.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise FabricError(f"Invalid base64 screenshot payload: {exc}") from exc
    if len(raw) > MAX_MESH_FRAME_BYTES:
        raise FabricError(f"Decoded screenshot exceeds {MAX_MESH_FRAME_BYTES} byte limit")
    header, err = parse_and_validate_png_bytes(raw)
    if header is None:
        raise FabricError(f"Worker returned invalid PNG screenshot: {err or 'malformed PNG'}")
    return raw


@dataclass(frozen=True)
class MeshJobResult:
    """Validated broker-finalized or worker-produced result for a mesh operation."""

    ok: bool
    op: str
    detail: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    error_type: str | None = None
    png_b64: str | None = None
    outcome: str = ""
    op_id: str | None = None
    lease_generation: int | None = None
    timings_ms: dict[str, float | None] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.ok, bool):
            raise FabricError(f"MeshJobResult.ok must be a bool, got {type(self.ok).__name__}")
        if not isinstance(self.op, str) or self.op not in VALID_MESH_OPS:
            raise FabricError(f"Unsupported mesh result op {self.op!r}")

        raw_outcome = self.outcome
        if raw_outcome == "":
            clean_outcome = "completed" if self.ok else "failed"
        else:
            clean_outcome = validate_mesh_outcome(raw_outcome)

        if self.ok and clean_outcome != "completed":
            raise FabricError(
                f"Inconsistent MeshJobResult: ok=True requires outcome='completed', "
                f"got {clean_outcome!r}"
            )
        if not self.ok and clean_outcome == "completed":
            raise FabricError(
                "Inconsistent MeshJobResult: ok=False cannot have outcome='completed'"
            )

        clean_detail = sanitize_detail(self.detail) if isinstance(self.detail, str) else ""
        if not isinstance(self.data, Mapping):
            raise FabricError("MeshJobResult.data must be a JSON object")
        clean_data = sanitize_json_data(dict(self.data))
        clean_err = (
            sanitize_detail(self.error, max_len=512)
            if isinstance(self.error, str) and self.error.strip()
            else None
        )
        clean_err_type = (
            sanitize_detail(self.error_type, max_len=64)
            if isinstance(self.error_type, str) and self.error_type.strip()
            else None
        )
        clean_png: str | None = None
        if self.png_b64 is not None:
            if self.op != "screenshot":
                raise FabricError("png_b64 is only valid for 'screenshot' mesh results")
            decode_and_validate_mesh_png(self.png_b64)
            clean_png = self.png_b64
        elif self.ok and self.op == "screenshot":
            raise FabricError("Successful 'screenshot' mesh result must include valid png_b64")
        if not self.ok and clean_err is None:
            clean_err = clean_detail or f"Remote mesh operation {self.op!r} failed"
        if not self.ok and clean_err_type is None:
            clean_err_type = "FabricError"

        clean_op_id = validate_op_id(self.op_id) if self.op_id is not None else None
        clean_gen = (
            validate_lease_generation(self.lease_generation)
            if self.lease_generation is not None
            else None
        )
        clean_timings = (
            validate_mesh_timings(self.timings_ms) if self.timings_ms is not None else None
        )

        object.__setattr__(self, "outcome", clean_outcome)
        object.__setattr__(self, "detail", clean_detail)
        object.__setattr__(self, "data", clean_data)
        object.__setattr__(self, "error", clean_err)
        object.__setattr__(self, "error_type", clean_err_type)
        object.__setattr__(self, "png_b64", clean_png)
        object.__setattr__(self, "op_id", clean_op_id)
        object.__setattr__(self, "lease_generation", clean_gen)
        object.__setattr__(self, "timings_ms", clean_timings)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": self.ok,
            "op": self.op,
            "outcome": self.outcome,
            "detail": self.detail,
            "data": sanitize_json_data(self.data),
        }
        if self.error is not None:
            payload["error"] = self.error
        if self.error_type is not None:
            payload["error_type"] = self.error_type
        if self.png_b64 is not None:
            payload["png_b64"] = self.png_b64
        if self.op_id is not None:
            payload["op_id"] = self.op_id
        if self.lease_generation is not None:
            payload["lease_generation"] = self.lease_generation
        if self.timings_ms is not None:
            payload["timings_ms"] = dict(self.timings_ms)
        return payload

    @classmethod
    def from_dict(cls, op: str, raw: Mapping[str, Any]) -> MeshJobResult:
        return validate_mesh_job_result(op, raw)


def validate_mesh_job_result(op: str, raw: Mapping[str, Any]) -> MeshJobResult:
    """Strictly validate a broker-finalized or remote job result payload."""
    if not isinstance(op, str) or op not in VALID_MESH_OPS:
        raise FabricError(f"Unsupported mesh op {op!r}")
    if not isinstance(raw, Mapping):
        return MeshJobResult(
            ok=False,
            op=op,
            outcome="failed",
            error="Remote returned malformed non-object result",
            error_type="FabricError",
        )
    reported_op = raw.get("op")
    if reported_op is not None and reported_op != op:
        raise FabricError(f"Mesh result op mismatch: expected {op!r}, got {reported_op!r}")

    ok_val = raw.get("ok")
    if not isinstance(ok_val, bool):
        return MeshJobResult(
            ok=False,
            op=op,
            outcome="failed",
            error="Remote returned malformed non-boolean 'ok' field",
            error_type="FabricError",
        )

    raw_outcome = raw.get("outcome")
    if raw_outcome is not None:
        clean_outcome = validate_mesh_outcome(raw_outcome)
        if ok_val and clean_outcome != "completed":
            raise FabricError(
                f"Inconsistent mesh result: ok=True cannot carry outcome={clean_outcome!r}"
            )
        if not ok_val and clean_outcome == "completed":
            raise FabricError("Inconsistent mesh result: ok=False cannot carry outcome='completed'")
    else:
        clean_outcome = "completed" if ok_val else "failed"

    raw_op_id = raw.get("op_id")
    clean_op_id = validate_op_id(raw_op_id) if raw_op_id is not None else None
    raw_gen = raw.get("lease_generation")
    clean_gen = validate_lease_generation(raw_gen) if raw_gen is not None else None
    raw_timings = raw.get("timings_ms")
    clean_timings = validate_mesh_timings(raw_timings) if raw_timings is not None else None

    if not ok_val:
        err = raw.get("error")
        err_msg = (
            sanitize_detail(err, max_len=512)
            if isinstance(err, str) and err.strip()
            else f"Remote worker operation {op!r} failed"
        )
        err_type = raw.get("error_type")
        clean_type = (
            sanitize_detail(err_type, max_len=64)
            if isinstance(err_type, str) and err_type.strip()
            else "FabricError"
        )
        detail = raw.get("detail")
        clean_detail = sanitize_detail(detail) if isinstance(detail, str) else err_msg
        data = raw.get("data")
        clean_data = sanitize_json_data(dict(data)) if isinstance(data, Mapping) else {}
        return MeshJobResult(
            ok=False,
            op=op,
            outcome=clean_outcome,
            detail=clean_detail,
            data=clean_data,
            error=err_msg,
            error_type=clean_type,
            op_id=clean_op_id,
            lease_generation=clean_gen,
            timings_ms=clean_timings,
        )

    detail_val = raw.get("detail", "")
    if not isinstance(detail_val, str):
        return MeshJobResult(
            ok=False,
            op=op,
            outcome="failed",
            error="Worker returned invalid result detail",
            error_type="FabricError",
            op_id=clean_op_id,
            lease_generation=clean_gen,
            timings_ms=clean_timings,
        )
    data_val = raw.get("data", {})
    if not isinstance(data_val, Mapping):
        return MeshJobResult(
            ok=False,
            op=op,
            outcome="failed",
            error="Worker returned invalid result data",
            error_type="FabricError",
            op_id=clean_op_id,
            lease_generation=clean_gen,
            timings_ms=clean_timings,
        )
    png_b64 = raw.get("png_b64")
    if png_b64 is not None and not isinstance(png_b64, str):
        return MeshJobResult(
            ok=False,
            op=op,
            outcome="failed",
            error="Worker returned non-string png_b64",
            error_type="FabricError",
            op_id=clean_op_id,
            lease_generation=clean_gen,
            timings_ms=clean_timings,
        )
    try:
        return MeshJobResult(
            ok=True,
            op=op,
            outcome="completed",
            detail=detail_val,
            data=dict(data_val),
            png_b64=png_b64,
            op_id=clean_op_id,
            lease_generation=clean_gen,
            timings_ms=clean_timings,
        )
    except FabricError as exc:
        return MeshJobResult(
            ok=False,
            op=op,
            outcome="failed",
            error=exc.message,
            error_type="FabricError",
            op_id=clean_op_id,
            lease_generation=clean_gen,
            timings_ms=clean_timings,
        )


@dataclass(frozen=True)
class WorkerCompletionPayload:
    """Strictly validated worker completion report submitted via ``action='complete'``."""

    op_id: str
    job_id: str
    op: str
    request_digest: str
    exec_ms: float | None
    result: MeshJobResult


_ALLOWED_WORKER_RESULT_KEYS: frozenset[str] = frozenset(
    {"ok", "op", "outcome", "detail", "data", "error", "error_type", "png_b64"}
)


def validate_worker_completion_payload(raw: Mapping[str, Any]) -> WorkerCompletionPayload:
    """Strictly validate a worker completion submission without fabricating driver failures.

    Workers cannot authoritatively supply broker ``timings_ms`` or override ``lease_generation``
    inside ``result``; any malformed completion raises :class:`MeshOperationError` (HTTP 400).
    """
    if not isinstance(raw, Mapping):
        raise MeshOperationError(
            "Worker completion payload must be a JSON object",
            code="invalid_completion",
            http_status=400,
        )
    try:
        op_id = validate_op_id(raw.get("op_id"))
        job_id = validate_job_id(raw.get("job_id"))
        op = raw.get("op")
        if not isinstance(op, str) or op not in VALID_MESH_OPS:
            raise FabricError(f"Invalid completion op {op!r}")
        request_digest = validate_request_digest(raw.get("request_digest"))
        raw_exec_ms = raw.get("exec_ms")
        if raw_exec_ms is None:
            exec_ms: float | None = None
        else:
            if isinstance(raw_exec_ms, bool) or not isinstance(raw_exec_ms, (int, float)):
                raise FabricError(
                    "exec_ms must be a non-negative number or null, "
                    f"got {type(raw_exec_ms).__name__}"
                )
            try:
                exec_num = float(raw_exec_ms)
            except OverflowError as exc:
                raise FabricError("exec_ms is out of numeric range") from exc
            if not math.isfinite(exec_num) or exec_num < 0.0:
                raise FabricError("exec_ms must be finite and non-negative")
            exec_ms = round(exec_num, 3) if exec_num <= _MAX_TIMING_MS else None
        raw_res = raw.get("result")
        if not isinstance(raw_res, Mapping):
            raise FabricError("Worker completion 'result' must be a JSON object")
        extra = set(raw_res.keys()) - _ALLOWED_WORKER_RESULT_KEYS
        if extra:
            raise FabricError(f"Unexpected keys in worker completion result: {sorted(extra)}")
        if raw_res.get("op") != op:
            raise FabricError(
                f"Worker completion result.op {raw_res.get('op')!r} != completion op {op!r}"
            )
        if not isinstance(raw_res.get("ok"), bool):
            raise FabricError("Worker completion result.ok must be a boolean")
        raw_outcome = raw_res.get("outcome")
        if raw_outcome is None:
            raise FabricError("Worker completion result.outcome is required")
        clean_outcome = validate_mesh_outcome(raw_outcome)
        if not isinstance(raw_res.get("detail", ""), str):
            raise FabricError("Worker completion result.detail must be a string")
        raw_data = raw_res.get("data", {})
        if not isinstance(raw_data, Mapping):
            raise FabricError("Worker completion result.data must be a JSON object")
        raw_png = raw_res.get("png_b64")
        if raw_png is not None and not isinstance(raw_png, str):
            raise FabricError("Worker completion result.png_b64 must be a string")
        parsed_result = MeshJobResult(
            ok=raw_res["ok"],
            op=op,
            outcome=clean_outcome,
            detail=raw_res.get("detail", ""),
            data=dict(raw_data),
            error=raw_res.get("error") if isinstance(raw_res.get("error"), str) else None,
            error_type=(
                raw_res.get("error_type") if isinstance(raw_res.get("error_type"), str) else None
            ),
            png_b64=raw_png,
        )
    except MeshOperationError:
        raise
    except FabricError as exc:
        raise MeshOperationError(
            f"Malformed worker completion payload: {exc.message}",
            code="invalid_completion",
            http_status=400,
        ) from exc

    return WorkerCompletionPayload(
        op_id=op_id,
        job_id=job_id,
        op=op,
        request_digest=request_digest,
        exec_ms=exec_ms,
        result=parsed_result,
    )


@dataclass(frozen=True)
class MeshNodeRecord:
    """Public summary of an enrolled mesh node returned by ``GET /api/mesh/nodes``."""

    node_id: str
    backend: BackendKind
    provenance: HardwareProvenance
    online: bool
    labels: tuple[str, ...] = ()
    last_seen_age_seconds: float | None = None
    active_jobs: int = 0
    manifest: NodeCapabilityManifest | None = None
    enrollment_id: str | None = None
    lease_generation: int | None = None

    def __post_init__(self) -> None:
        clean_id = validate_fabric_slug(self.node_id, "node_id")
        if not isinstance(self.backend, BackendKind):
            raise FabricError(f"backend must be a BackendKind, got {type(self.backend).__name__}")
        if not isinstance(self.provenance, HardwareProvenance):
            raise FabricError(
                f"provenance must be a HardwareProvenance, got {type(self.provenance).__name__}"
            )
        if not isinstance(self.online, bool):
            raise FabricError(f"online must be a bool, got {type(self.online).__name__}")
        if isinstance(self.active_jobs, bool) or not isinstance(self.active_jobs, int):
            raise FabricError("active_jobs must be a non-negative int")
        if self.active_jobs < 0:
            raise FabricError("active_jobs must be non-negative")
        clean_labels = validate_mesh_labels(self.labels)
        age = self.last_seen_age_seconds
        if age is not None:
            if isinstance(age, bool) or not isinstance(age, (int, float)):
                raise FabricError("last_seen_age_seconds must be a finite non-negative number")
            try:
                age_f = float(age)
            except OverflowError as exc:
                raise FabricError("last_seen_age_seconds overflow") from exc
            if not math.isfinite(age_f) or age_f < 0.0:
                raise FabricError("last_seen_age_seconds must be finite and >= 0")
            age = round(age_f, 3)
        if self.manifest is not None and not isinstance(self.manifest, NodeCapabilityManifest):
            raise FabricError("manifest must be a NodeCapabilityManifest or None")
        clean_enrollment = (
            validate_enrollment_id(self.enrollment_id) if self.enrollment_id is not None else None
        )
        clean_gen = (
            validate_lease_generation(self.lease_generation)
            if self.lease_generation is not None
            else None
        )
        object.__setattr__(self, "node_id", clean_id)
        object.__setattr__(self, "labels", clean_labels)
        object.__setattr__(self, "last_seen_age_seconds", age)
        object.__setattr__(self, "enrollment_id", clean_enrollment)
        object.__setattr__(self, "lease_generation", clean_gen)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "node_id": self.node_id,
            "backend": self.backend.value,
            "provenance": self.provenance.value,
            "online": self.online,
            "labels": list(self.labels),
            "last_seen_age_seconds": self.last_seen_age_seconds,
            "active_jobs": self.active_jobs,
            "manifest": self.manifest.to_dict() if self.manifest is not None else None,
        }
        if self.enrollment_id is not None:
            payload["enrollment_id"] = self.enrollment_id
        if self.lease_generation is not None:
            payload["lease_generation"] = self.lease_generation
        return payload

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> MeshNodeRecord:
        if not isinstance(raw, Mapping):
            raise FabricError("Mesh node record must be a JSON object")
        raw_node_id = raw.get("node_id")
        if not isinstance(raw_node_id, str):
            raise FabricError("Mesh node record 'node_id' must be a string")
        raw_backend = raw.get("backend")
        raw_prov = raw.get("provenance")
        if not isinstance(raw_backend, str) or not isinstance(raw_prov, str):
            raise FabricError("Mesh node record 'backend' and 'provenance' must be strings")
        try:
            backend = BackendKind(raw_backend)
            provenance = HardwareProvenance(raw_prov)
        except ValueError as exc:
            raise FabricError(f"Invalid backend/provenance in mesh node record: {exc}") from exc
        raw_online = raw.get("online")
        if not isinstance(raw_online, bool):
            raise FabricError("Mesh node record 'online' must be a boolean")
        raw_manifest = raw.get("manifest")
        manifest: NodeCapabilityManifest | None = None
        if raw_manifest is not None:
            if not isinstance(raw_manifest, Mapping):
                raise FabricError("Mesh node record 'manifest' must be an object or null")
            manifest = normalize_remote_manifest(
                raw_manifest,
                node_id=raw_node_id,
            )
        raw_labels = raw.get("labels", ())
        labels = validate_mesh_labels(raw_labels)
        return cls(
            node_id=raw_node_id,
            backend=backend,
            provenance=provenance,
            online=raw_online,
            labels=labels,
            last_seen_age_seconds=raw.get("last_seen_age_seconds"),
            active_jobs=raw.get("active_jobs", 0),
            manifest=manifest,
            enrollment_id=raw.get("enrollment_id"),
            lease_generation=raw.get("lease_generation"),
        )


__all__ = [
    "DEFAULT_JOIN_CODE_TTL_SECONDS",
    "DEFAULT_MESH_JOB_TIMEOUT_SECONDS",
    "MAX_BROKER_OPS",
    "MAX_CONCURRENT_MESH_WAITERS",
    "MAX_JOIN_CODE_TTL_SECONDS",
    "MAX_MESH_BODY_BYTES",
    "MAX_MESH_FRAME_BYTES",
    "MAX_MESH_LABELS",
    "MAX_MESH_NODES",
    "MAX_MESH_REQUEST_BYTES",
    "MAX_MESH_TIMEOUT_SECONDS",
    "MAX_OPS_JOURNAL_BYTES",
    "MAX_OP_TOMBSTONES",
    "MAX_PENDING_JOBS_PER_NODE",
    "MAX_RETAINED_FRAMES",
    "MAX_TIMING_MS",
    "MAX_WORKER_OPS",
    "MESH_OFFLINE_SECONDS",
    "MESH_POLL_SECONDS",
    "MESH_PROTOCOL_VERSION",
    "MIN_JOIN_CODE_TTL_SECONDS",
    "VALID_MESH_OPS",
    "VALID_MESH_OUTCOMES",
    "VALID_MESH_POLL_ACTIONS",
    "VALID_TIMING_KEYS",
    "MeshJobRequest",
    "MeshJobResult",
    "MeshNodeRecord",
    "MeshOperationError",
    "WorkerCompletionPayload",
    "compute_request_digest",
    "decode_and_validate_mesh_png",
    "generate_op_id",
    "normalize_console_origin",
    "normalize_remote_manifest",
    "sanitize_optional_timing_ms",
    "validate_console_origin",
    "validate_enrollment_id",
    "validate_job_id",
    "validate_join_code",
    "validate_join_ttl",
    "validate_lease_generation",
    "validate_mesh_job_request",
    "validate_mesh_job_result",
    "validate_mesh_labels",
    "validate_mesh_outcome",
    "validate_mesh_protocol_version",
    "validate_mesh_timeout",
    "validate_mesh_timings",
    "validate_op_id",
    "validate_request_digest",
    "validate_session_id",
    "validate_worker_completion_payload",
    "validate_worker_token",
]
