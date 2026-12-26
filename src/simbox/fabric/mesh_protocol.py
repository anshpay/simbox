"""Wire schemas, validators, and delivery contracts for the outbound multi-node mesh."""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import math
import os
import re
import secrets
import shutil
import subprocess
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from simbox._png import parse_and_validate_png_bytes
from simbox.core.validate import has_control_chars, has_surrogates
from simbox.errors import FabricError
from simbox.fabric.cas_transfer import (
    validate_cas_artifact_id,
    validate_safe_artifact_filename,
)
from simbox.fabric.models import (
    DEFAULT_APPLE_HARDWARE_STEPS,
    VALID_ARTIFACT_KINDS,
    BackendKind,
    DeviceSpec,
    HardwareProvenance,
    NodeCapabilityManifest,
    StepKind,
    is_apple_hardware_provenance,
    validate_android_serials,
    validate_fabric_slug,
)
from simbox.fabric.protocol import (
    is_uuid_identifier,
    merge_labels,
    sanitize_detail,
    sanitize_json_data,
    validate_driver_bundle_id,
    validate_driver_device_name,
    validate_driver_label,
    validate_driver_launch_args,
    validate_driver_preset,
    validate_worker_device_path,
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
MAX_EXEC_TIMEOUT_SECONDS = 1800.0
DEFAULT_MESH_JOB_TIMEOUT_SECONDS = 60.0
DEFAULT_EXEC_TIMEOUT_SECONDS = 600.0
DEFAULT_INSTALL_EXEC_TIMEOUT_SECONDS = 120.0
MAX_STEP_COMMAND_ARGS = 64
MAX_STEP_ARG_LENGTH = 2048
MAX_STEP_ENV_VARS = 32
MAX_STEP_ENV_VALUE_LENGTH = 1024
MAX_TEST_SHARDS = 64
_SHARD_ENV = frozenset({"SIMBOX_SHARD_INDEX", "SIMBOX_SHARD_COUNT", "SIMBOX_SHARD_TOTAL"})
MAX_STEP_LOG_BYTES = 16 * 1024  # Matches MAX_DETAIL_LENGTH so truncation flags stay exact
MESH_POLL_SECONDS = 4.0
MESH_OFFLINE_SECONDS = 20.0
MIN_JOIN_CODE_TTL_SECONDS = 30
MAX_JOIN_CODE_TTL_SECONDS = 900
DEFAULT_JOIN_CODE_TTL_SECONDS = 300
MAX_TIMING_MS = 86_400_000.0  # 24 hours in ms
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
        "install_app",
        "run_step",
    }
)
VALID_MESH_FEATURES: frozenset[str] = frozenset({"cas-install", "run-step"})
VALID_MESH_OUTCOMES: frozenset[str] = frozenset({"completed", "failed", "uncertain"})
VALID_MESH_POLL_ACTIONS: frozenset[str] = frozenset({"establish", "heartbeat", "complete", "lease"})
VALID_TIMING_KEYS: frozenset[str] = frozenset({"queue_ms", "exec_ms", "ack_ms", "total_ms"})

_JOIN_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{24,64}\Z", re.ASCII)
_WORKER_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}\Z", re.ASCII)
_JOB_ID_RE = re.compile(r"^[0-9a-f]{16,64}\Z", re.ASCII)
_OP_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{7,63}\Z", re.ASCII)
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_GIT_REV_RE = re.compile(r"^[0-9a-f]{7,40}\Z", re.ASCII)
_ENV_NAME_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}\Z", re.ASCII)
_ORIGIN_RE = re.compile(r"^https?://[A-Za-z0-9.\[\]:-]+/?\Z", re.ASCII)
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "::1"})
_INHERITED_STEP_ENV: frozenset[str] = frozenset(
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
_SENSITIVE_ENV_SUBSTRINGS: tuple[str, ...] = ("TOKEN", "SECRET", "PASSWORD", "PASSWD", "API_KEY")
_BLOCKED_STEP_ENV_EXACT: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TERM",
        "TMPDIR",
        "TEMP",
        "TMP",
        "IFS",
        "ENV",
        "BASH_ENV",
        "CDPATH",
        "MAIL",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "NODE_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "JDK_JAVAC_OPTIONS",
        "JAVA_TOOL_OPTIONS",
        "JAVA_OPTIONS",
        "JAVA_OPTS",
        "JVM_OPTS",
        "JVM_OPTIONS",
        "JAVA_HOME",
        "GRADLE_OPTS",
        "GRADLE_USER_HOME",
        "GRADLE_HOME",
        "RUSTFLAGS",
        "CC",
        "CXX",
        "CFLAGS",
        "LDFLAGS",
        "SWIFTC",
        "SWIFT_EXEC",
        "DEVELOPER_DIR",
        "XCODE_DEVELOPER_DIR_PATH",
    }
)
_BLOCKED_STEP_ENV_PREFIXES: tuple[str, ...] = (
    "LD_",
    "DYLD_",
    "PYTHON",
    "GIT_",
    "SSH_",
    "SIMBOX_",
    "SSL_",
    "CURL_",
    "REQUESTS_",
    "ORG_GRADLE_PROJECT_",
    "CARGO_",
)


# Error codes that do not answer with the default HTTP 400.
_HTTP_STATUS_BY_CODE = {
    "worker_rejected": 401,
    "artifact_forbidden": 403,
    "policy_violation": 403,
    "node_not_enrolled": 404,
    "op_not_found": 404,
    "upload_timeout": 408,
    "artifact_upload_in_progress": 409,
    "artifact_upload_limit": 409,
    "enrollment_mismatch": 409,
    "lease_active": 409,
    "node_already_enrolled": 409,
    "node_limit_reached": 409,
    "op_id_conflict": 409,
    "op_not_active": 409,
    "pair_attempt_conflict": 409,
    "stale_lease": 409,
    "worker_locked": 409,
    "payload_too_large": 413,
    "join_code_limit_reached": 429,
    "node_busy": 429,
    "local_write_failed": 500,
    "remote_op_failed": 500,
    "invalid_response": 502,
    "missing_output_artifact": 502,
    "artifact_download_failed": 503,
    "broker_locked": 503,
    "broker_restarting": 503,
    "mesh_unavailable": 503,
    "node_offline": 503,
    "transport_error": 503,
    "download_timeout": 504,
    "wait_timeout": 504,
    "journal_unavailable": 507,
}


class MeshOperationError(FabricError):
    """Structured mesh error carrying machine-readable error code, HTTP status, and ``op_id``."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "mesh_error",
        http_status: int | None = None,
        op_id: str | None = None,
        outcome: str | None = None,
        hint: str | None = None,
    ) -> None:
        super().__init__(message, hint=hint)
        self.code = code
        self.http_status = (
            _HTTP_STATUS_BY_CODE.get(code, 400) if http_status is None else http_status
        )
        self.op_id = op_id
        self.outcome = outcome


def generate_op_id() -> str:
    """Generate a unique logical operation identifier for one remote mesh request."""
    return f"op-{secrets.token_hex(16)}"


def _matching(
    pattern: re.Pattern[str], value: object, problem: str, hint: str | None = None
) -> str:
    if not isinstance(value, str) or not pattern.match(value):
        raise FabricError(problem, hint=hint)
    return value


def _if_given[T](validate: Callable[[Any], T], value: object) -> T | None:
    return None if value is None else validate(value)


def _unprintable(text: str) -> bool:
    return has_control_chars(text) or has_surrogates(text)


def _number(
    value: object, low: float, high: float, *, not_a_number: str, too_big: str, out_of_range: str
) -> float:
    """Return ``value`` as a finite float from ``low`` to ``high``, rejecting booleans."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FabricError(not_a_number)
    try:
        number = float(value)
    except OverflowError as exc:
        raise FabricError(too_big) from exc
    if not math.isfinite(number) or not low <= number <= high:
        raise FabricError(out_of_range)
    return number


def validate_op_id(op_id: object) -> str:
    """Validate a logical mesh operation identifier."""
    return _matching(
        _OP_ID_RE,
        op_id,
        f"Invalid mesh op_id {op_id!r}",
        "Use an 8-64 character ASCII slug or generate one via generate_op_id().",
    )


def validate_session_id(session_id: object) -> str:
    """Validate a worker session identifier."""
    return _matching(_OP_ID_RE, session_id, "Invalid mesh session_id format")


def validate_enrollment_id(enrollment_id: object) -> str:
    """Validate an immutable broker-assigned worker enrollment identifier."""
    return _matching(_JOB_ID_RE, enrollment_id, "Invalid mesh enrollment_id format")


def validate_request_digest(digest: object) -> str:
    """Validate a 64-character lowercase SHA-256 request digest."""
    return _matching(_DIGEST_RE, digest, "Invalid mesh request_digest format")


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
    number = _number(
        value,
        0.0,
        MAX_TIMING_MS,
        not_a_number=f"{field_name} must be a non-negative number, got {type(value).__name__}",
        too_big=f"{field_name} is out of numeric range",
        out_of_range=f"{field_name} must be finite and between 0 and {MAX_TIMING_MS:g} ms",
    )
    return round(number, 3)


def sanitize_optional_timing_ms(value: object) -> float | None:
    """Return a bounded non-negative millisecond value, or ``None`` if unavailable/out-of-range."""
    try:
        return _validate_non_negative_ms(value, "timing")
    except FabricError:
        return None


def validate_mesh_timings(raw: object) -> dict[str, float | None]:
    """Validate phase timing telemetry (``queue_ms``, ``exec_ms``, ``ack_ms``, ``total_ms``)."""
    if not isinstance(raw, Mapping):
        raise FabricError("timings_ms must be a JSON object")
    extra = set(raw.keys()) - VALID_TIMING_KEYS
    if extra:
        raise FabricError(f"Unexpected keys in timings_ms: {sorted(extra)}")
    return {
        key: None if raw[key] is None else _validate_non_negative_ms(raw[key], f"timings_ms.{key}")
        for key in sorted(raw)
    }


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
    if _unprintable(origin):
        raise FabricError("Console origin must not contain control or surrogate characters")
    if not _ORIGIN_RE.match(origin):
        raise FabricError(
            f"Invalid console origin {origin!r}",
            hint="Provide only scheme://host[:port] with no path, query, or credentials.",
        )
    try:
        parsed = urlsplit(origin)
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
    if scheme == "https" or (scheme == "http" and hostname in _LOOPBACK_HOSTS):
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
    return _matching(
        _JOIN_CODE_RE,
        code,
        "Invalid mesh join code format",
        "Generate a fresh one-time join code with 'simbox mesh code'.",
    )


def validate_worker_token(token: object) -> str:
    """Validate a paired worker bearer credential."""
    return _matching(_WORKER_TOKEN_RE, token, "Invalid mesh worker credential format")


def validate_job_id(job_id: object) -> str:
    """Validate a broker-assigned hex job identifier."""
    return _matching(_JOB_ID_RE, job_id, "Invalid mesh job_id format")


def validate_mesh_labels(labels: Sequence[object]) -> tuple[str, ...]:
    """Validate and deduplicate a bounded sequence of mesh node labels."""
    if isinstance(labels, (str, bytes)) or not isinstance(labels, Sequence):
        raise FabricError("labels must be a list/tuple of label strings")
    if len(labels) > MAX_MESH_LABELS:
        raise FabricError(f"Too many labels ({len(labels)} > {MAX_MESH_LABELS})")
    validated = [validate_driver_label(item, "labels") for item in labels]
    return merge_labels(validated)


def check_mandatory_step_provenance(step: StepKind | str, provenance: HardwareProvenance) -> None:
    """Enforce mandatory genuine Apple-hardware provenance for protected Apple steps.

    Shared across planner, mesh broker, and mesh worker so signing/archiving/releasing/
    KMP-linking/Xcode-asset steps can never run on non-Apple hardware regardless of
    policy overrides or direct broker submission.
    """
    step_enum = step if isinstance(step, StepKind) else StepKind(step)
    if step_enum in DEFAULT_APPLE_HARDWARE_STEPS and not is_apple_hardware_provenance(provenance):
        raise MeshOperationError(
            f"Policy violation: step {step_enum.value!r} requires genuine Apple hardware "
            f"(apple-hardware-only), but target node provenance is {provenance.value!r}",
            code="policy_violation",
            hint="Route this step to an Apple hardware node that supports it.",
        )


def verify_git_source_rev(
    workspace_root: Path,
    *,
    expected_rev: str | None,
    allow_dirty: bool,
    git_bin: str | None = None,
) -> str | None:
    """Verify git HEAD commit SHA (and cleanliness) using a GIT_*-scrubbed environment."""
    clean_expected = _if_given(validate_source_rev, expected_rev)

    def unverified(problem: str, hint: str | None = None, cause: Exception | None = None) -> None:
        """Refuse if a commit was asked for; otherwise the revision is simply unknown."""
        if clean_expected is not None:
            raise FabricError(problem, hint=hint) from cause

    resolved_git = git_bin if git_bin is not None else shutil.which("git")
    if resolved_git is None:
        unverified(
            "git is required to verify expected_source_rev",
            "Install git on the execution host or omit expected_source_rev.",
        )
        return None
    if not (workspace_root / ".git").exists():
        unverified(
            f"Workspace {workspace_root} is not a git repository; cannot verify "
            f"expected_source_rev {clean_expected!r}",
            "Point workspace / --exec-root at the synchronized git checkout.",
        )
        return None

    # Scrub all GIT_* variables (GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE, etc.) so git -C
    # strictly inspects workspace_root and never an inherited parent checkout.
    kept = {key: os.environ.get(key) for key in ("PATH", "HOME", "USER", "TMPDIR")}
    git_env = {"LC_ALL": "C"} | {key: value for key, value in kept.items() if value is not None}

    def git(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [resolved_git, "-C", str(workspace_root), *args],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
            env=git_env,
        )

    try:
        head = git("rev-parse", "HEAD")
    except (OSError, subprocess.TimeoutExpired) as exc:
        unverified(f"Failed verifying git HEAD in {workspace_root}: {exc}", cause=exc)
        return None
    if head.returncode != 0:
        unverified(f"Failed resolving git HEAD in {workspace_root}: {head.stderr.strip()}")
        return None
    actual_rev = head.stdout.strip().lower()
    if clean_expected is None:
        return actual_rev or None
    if not actual_rev.startswith(clean_expected):
        raise FabricError(
            f"Workspace git HEAD {actual_rev!r} does not match expected_source_rev "
            f"{clean_expected!r}",
            hint="Sync the workspace to the requested commit before running builds.",
        )
    if not allow_dirty:
        try:
            status = git("status", "--porcelain", "--untracked-files=all")
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise FabricError(
                f"Failed checking git cleanliness in {workspace_root}: {exc}"
            ) from exc
        if status.returncode != 0 or status.stdout.strip():
            raise FabricError(
                "Workspace has uncommitted git changes (refusing dirty build)",
                hint="Clean the workspace or pass allow_dirty=True / --allow-dirty explicitly.",
            )
    return actual_rev


def validate_mesh_features(features: Sequence[object]) -> tuple[str, ...]:
    """Validate and canonically sort advertised worker mesh capability flags."""
    if isinstance(features, (str, bytes)) or not isinstance(features, Sequence):
        raise FabricError("mesh_features must be a list/tuple of feature flag strings")
    if len(features) > len(VALID_MESH_FEATURES) * 2:
        raise FabricError(f"Too many mesh_features entries ({len(features)})")
    for item in features:
        if not isinstance(item, str) or item not in VALID_MESH_FEATURES:
            allowed = ", ".join(sorted(VALID_MESH_FEATURES))
            raise FabricError(f"Invalid mesh feature {item!r}; allowed: {allowed}")
    return tuple(sorted(name for name in VALID_MESH_FEATURES if name in features))


def validate_exec_timeout(timeout: object, *, field_name: str = "exec_timeout_seconds") -> float:
    """Validate a finite execution timeout (1..1800s), decoupled from HTTP waiter timeout."""
    return validate_mesh_timeout(
        timeout,
        field_name=field_name,
        minimum=1.0,
        maximum=MAX_EXEC_TIMEOUT_SECONDS,
    )


def validate_relative_exec_path(raw: object, *, field_name: str, allow_dot: bool = False) -> str:
    """Validate a safe relative POSIX path under a worker ``exec_root``."""
    if not isinstance(raw, str) or not raw:
        raise FabricError(f"{field_name} must be a non-empty relative path string")
    if len(raw) > 512 or _unprintable(raw):
        raise FabricError(f"Invalid {field_name} {raw!r}")
    if raw != raw.strip() or "\\" in raw or raw.startswith("/"):
        raise FabricError(f"{field_name} must be a clean relative POSIX path: {raw!r}")
    if raw == ".":
        if allow_dot:
            return "."
        raise FabricError(f"{field_name} must point to a concrete relative path, not '.'")
    cleaned = raw.rstrip("/")
    if not cleaned:
        raise FabricError(f"Invalid {field_name} {raw!r}")
    parts = cleaned.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise FabricError(f"Path traversal rejected in {field_name}: {raw!r}")
    return cleaned


def validate_source_rev(raw: object) -> str:
    """Validate a lowercase hexadecimal git commit SHA (7-40 hex chars)."""
    return _matching(
        _GIT_REV_RE,
        raw,
        f"Invalid expected_source_rev {raw!r}: expected 7-40 lowercase hex characters",
    )


def validate_step_command(command: object) -> tuple[str, ...]:
    """Validate a remote/local step argv command list."""
    if isinstance(command, (str, bytes)) or not isinstance(command, Sequence):
        raise FabricError("command must be a non-empty list of argument strings")
    if not command or len(command) > MAX_STEP_COMMAND_ARGS:
        raise FabricError(f"command must contain between 1 and {MAX_STEP_COMMAND_ARGS} arguments")
    for idx, item in enumerate(command):
        if not isinstance(item, str) or not item:
            raise FabricError(f"command[{idx}] must be a non-empty string")
        if len(item) > MAX_STEP_ARG_LENGTH or _unprintable(item):
            raise FabricError(f"command[{idx}] contains disallowed characters or exceeds max len")
    return tuple(command)


def validate_step_env(raw_env: object) -> dict[str, str]:
    """Validate bounded, injection-safe build environment overrides for ``run_step``."""
    if not isinstance(raw_env, Mapping):
        raise FabricError("env must be a JSON object mapping env variable names to strings")
    caller_count = len(raw_env) - sum(key in raw_env for key in _SHARD_ENV)
    if caller_count > MAX_STEP_ENV_VARS:
        raise FabricError(f"Too many env overrides ({caller_count} > {MAX_STEP_ENV_VARS})")
    out: dict[str, str] = {}
    for k, v in sorted(raw_env.items()):
        if not isinstance(k, str) or not _ENV_NAME_RE.match(k):
            raise FabricError(f"Invalid env variable name {k!r}")
        if k in _SHARD_ENV:
            if not isinstance(v, str) or not re.fullmatch(r"0|[1-9][0-9]?", v):
                raise FabricError(f"Invalid numeric shard metadata {k!r}")
            lower = 0 if k == "SIMBOX_SHARD_INDEX" else 1
            if not lower <= int(v) < MAX_TEST_SHARDS + lower:
                raise FabricError(f"Shard metadata {k!r} out of range")
        elif k in _BLOCKED_STEP_ENV_EXACT or k.startswith(_BLOCKED_STEP_ENV_PREFIXES):
            raise FabricError(
                f"Env variable {k!r} is disallowed in remote/fabric step overrides",
                hint="Remove loader, proxy, credential, or toolchain-hijacking variables.",
            )
        if not isinstance(v, str):
            raise FabricError(f"env[{k!r}] must be a string")
        if len(v) > MAX_STEP_ENV_VALUE_LENGTH or _unprintable(v):
            raise FabricError(f"env[{k!r}] contains invalid characters or exceeds max length")
        out[k] = v
    return out


def build_step_env(overrides: Mapping[str, str], *, local: bool) -> dict[str, str]:
    clean = validate_step_env(overrides)
    env: dict[str, str] = {}
    for name, value in os.environ.items():
        if not (
            name in _INHERITED_STEP_ENV
            or name.startswith(("XDG_", "SWIFT_"))
            or (local and name == "SIMBOX_HOME")
        ):
            continue
        upper = name.upper()
        if not any(part in upper for part in _SENSITIVE_ENV_SUBSTRINGS):
            env[name] = value
    env["LC_ALL"] = "C"
    env.update(clean)
    return env


def validate_mesh_timeout(
    timeout: object,
    *,
    field_name: str = "timeout_seconds",
    minimum: float = 1.0,
    maximum: float = MAX_MESH_TIMEOUT_SECONDS,
) -> float:
    """Validate a finite numeric timeout, rejecting booleans and huge integers."""
    return _number(
        timeout,
        minimum,
        maximum,
        not_a_number=f"{field_name} must be a number, got {type(timeout).__name__}",
        too_big=f"{field_name} is out of numeric range",
        out_of_range=f"{field_name} must be finite and between {minimum:g} and {maximum:g}s",
    )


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
    if isinstance(value, float):
        if not math.isfinite(value):
            raise FabricError(f"{path} contains non-finite float")
    elif isinstance(value, str):
        if _unprintable(value):
            raise FabricError(f"{path} must not contain control or surrogate characters")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _assert_lossless_json_value(item, path=f"{path}[{idx}]")
    elif isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str) or _unprintable(k):
                raise FabricError(f"{path} contains invalid object key")
            _assert_lossless_json_value(v, path=f"{path}.{k}")
    elif value is not None and not isinstance(value, int):
        raise FabricError(f"{path} contains unsupported value type {type(value).__name__}")


def _canonical_json(document: Mapping[str, Any]) -> str:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _set_fields(record: object, **values: object) -> None:
    """Store cleaned values on a frozen dataclass while it is being built."""
    for name, value in values.items():
        object.__setattr__(record, name, value)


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
    canonical_doc = _canonical_json(
        {"node_id": node_id, "enrollment_id": enrollment_id, "op": op, "params": params}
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
    reattach_only: bool = False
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
        clean_op_id = _if_given(validate_op_id, self.op_id)
        clean_enrollment = _if_given(validate_enrollment_id, self.enrollment_id)
        if not isinstance(self.reattach_only, bool):
            raise FabricError(
                f"reattach_only must be a bool, got {type(self.reattach_only).__name__}"
            )
        if self.reattach_only and clean_op_id is None:
            raise FabricError("reattach_only=True requires an explicit op_id")
        clean_params = _validate_mesh_op_params(self.op, self.params)
        _assert_lossless_json_value(clean_params)
        canonical_params_json = _canonical_json(clean_params)
        # Snapshot an isolated deep copy from canonical JSON so callers cannot mutate
        # nested dicts/lists after digest computation.
        frozen_copy: dict[str, Any] = json.loads(canonical_params_json)
        _set_fields(
            self,
            node_id=clean_node_id,
            timeout_seconds=clean_timeout,
            op_id=clean_op_id,
            enrollment_id=clean_enrollment,
            params=frozen_copy,
            _canonical_params_json=canonical_params_json,
            request_digest=compute_request_digest(
                node_id=clean_node_id,
                op=self.op,
                params=frozen_copy,
                enrollment_id=clean_enrollment,
            ),
        )
        # The limit covers the whole request, with room for an op_id that is not yet bound.
        size = len(_canonical_json({"op_id": f"op-{'0' * 32}"} | self.to_dict()).encode("utf-8"))
        if size > MAX_MESH_REQUEST_BYTES:
            raise MeshOperationError(
                f"Mesh job request ({size} bytes) exceeds {MAX_MESH_REQUEST_BYTES} byte limit",
                code="payload_too_large",
                op_id=clean_op_id,
                hint="Reduce launch argument or parameter sizes before dispatching.",
            )

    def params_snapshot(self) -> dict[str, Any]:
        """Return a fresh, immutable-source deep copy of canonical validated params."""
        loaded: dict[str, Any] = json.loads(self._canonical_params_json)
        return loaded

    def with_op_id(self, op_id: str) -> MeshJobRequest:
        """Return a copy of this request bound to ``op_id``."""
        return replace(self, op_id=op_id, params=self.params_snapshot())

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "protocol_version": MESH_PROTOCOL_VERSION,
            "node_id": self.node_id,
            "op": self.op,
            "params": self.params_snapshot(),
            "timeout_seconds": self.timeout_seconds,
        }
        payload |= _optional_fields(op_id=self.op_id, enrollment_id=self.enrollment_id)
        if self.reattach_only:
            payload["reattach_only"] = True
        return payload

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> MeshJobRequest:
        return validate_mesh_job_request(raw)


def _optional_fields(**values: object) -> dict[str, object]:
    return {name: value for name, value in values.items() if value is not None}


def validate_mesh_device_path(raw: object, field_name: str = "expected_device_path") -> str:
    """Validate an absolute worker-side device path without trimming or sender ``~`` expansion."""
    return validate_worker_device_path(raw, field_name=field_name)


def _device_spec(raw: object) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise FabricError("'spec' must be a JSON object")
    return DeviceSpec.from_dict(dict(raw)).to_dict()


def _expected_uuid(raw: object) -> str:
    if not isinstance(raw, str) or not is_uuid_identifier(raw.strip()):
        raise FabricError(f"Invalid 'expected_uuid' for 'boot_device': {raw!r}")
    return raw.strip().lower()


def _expected_serials(raw: object) -> list[str]:
    serials = validate_android_serials(raw)
    if serials is None or len(serials) > 64:
        raise FabricError("expected_serials must contain at most 64 ADB serials")
    return sorted(serials)


def _launch_args(raw: object) -> list[str]:
    args = validate_driver_launch_args(tuple(raw) if isinstance(raw, list) else raw)
    for idx, item in enumerate(args):
        if _unprintable(item):
            raise FabricError(f"args[{idx}] must not contain control or surrogate characters")
    return list(args)


def _artifact_kind(raw: object, label: str) -> str:
    if not isinstance(raw, str) or raw not in VALID_ARTIFACT_KINDS:
        raise FabricError(f"Invalid {label} {raw!r}")
    return raw


def _step_kind(raw: object) -> str:
    if not isinstance(raw, str):
        raise FabricError("step_kind must be a string")
    try:
        kind = StepKind(raw)
    except ValueError as exc:
        raise FabricError(f"Invalid step_kind {raw!r}") from exc
    if kind is StepKind.PREFLIGHT:
        raise FabricError("Preflight cannot execute commands on a worker")
    return kind.value


_LEFT_OUT = object()


@dataclass(frozen=True)
class _Param:
    """One parameter of a mesh operation, and what applies when the caller leaves it out."""

    name: str
    validate: Callable[[Any], Any]
    required: bool = False
    default: object = _LEFT_OUT
    null_is_left_out: bool = False


def _flag(name: str, *, optional: bool = False) -> _Param:
    def validate(value: object) -> bool:
        if not isinstance(value, bool):
            raise FabricError(f"{name} must be a boolean, got {type(value).__name__}")
        return value

    if optional:
        return _Param(name, validate, null_is_left_out=True)
    return _Param(name, validate, default=False)


_DEVICE = _Param("device_name", validate_driver_device_name, required=True)
# Checked in this order, which decides the message when several parameters are wrong.
_OP_PARAMS: dict[str, tuple[_Param, ...]] = {
    "probe": (),
    "list_devices": (),
    "ensure_device": (_Param("spec", _device_spec, required=True), _flag("dry_run")),
    "boot_device": (
        _DEVICE,
        _Param("preset", lambda raw: _if_given(validate_driver_preset, raw), default=None),
        _flag("dry_run"),
        _Param("expected_uuid", _expected_uuid),
        _Param("expected_device_path", validate_mesh_device_path),
    ),
    "stop_device": (
        _DEVICE,
        _flag("dry_run"),
        _flag("by_uuid", optional=True),
        _flag("allow_ambiguous_cli", optional=True),
        _Param("expected_serials", _expected_serials),
    ),
    "launch_app": (
        _DEVICE,
        _Param("bundle_id", validate_driver_bundle_id, required=True),
        _Param("args", _launch_args, default=()),
    ),
    "screenshot": (_DEVICE,),
    "install_app": (
        _DEVICE,
        _Param("artifact_id", validate_cas_artifact_id, required=True),
        _Param(
            "artifact_name",
            lambda raw: validate_safe_artifact_filename(raw, field_name="artifact_name"),
            null_is_left_out=True,
        ),
        _Param("kind", lambda raw: _artifact_kind(raw, "artifact kind"), null_is_left_out=True),
        _Param(
            "exec_timeout_seconds",
            validate_exec_timeout,
            default=DEFAULT_INSTALL_EXEC_TIMEOUT_SECONDS,
        ),
    ),
    "run_step": (
        _Param("step_kind", _step_kind, required=True),
        _Param("command", lambda raw: list(validate_step_command(raw)), required=True),
        _Param(
            "cwd",
            lambda raw: validate_relative_exec_path(raw, field_name="cwd", allow_dot=True),
            default=".",
        ),
        _Param(
            "output_artifact",
            lambda raw: validate_relative_exec_path(raw, field_name="output_artifact"),
            null_is_left_out=True,
        ),
        _Param(
            "output_kind", lambda raw: _artifact_kind(raw, "output_kind"), null_is_left_out=True
        ),
        _Param("expected_source_rev", validate_source_rev, null_is_left_out=True),
        _flag("allow_dirty"),
        _Param("exec_timeout_seconds", validate_exec_timeout, default=DEFAULT_EXEC_TIMEOUT_SECONDS),
        _Param("env", validate_step_env, default={}),
    ),
}


def _validate_mesh_op_params(op: str, raw_params: object) -> dict[str, Any]:
    if not isinstance(raw_params, Mapping):
        raise FabricError("Mesh job params must be a JSON object")
    params = _OP_PARAMS[op]
    keys = set(raw_params)
    required = {param.name for param in params if param.required}
    if keys - {param.name for param in params} or required - keys:
        problem = f"Invalid params for {op!r}" if params else f"Unexpected params for {op!r}"
        raise FabricError(f"{problem}: {sorted(keys)}")
    out: dict[str, Any] = {}
    for param in params:
        value = raw_params.get(param.name, param.default)
        if value is _LEFT_OUT or (value is None and param.null_is_left_out):
            continue
        out[param.name] = param.validate(value)
    return out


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
        "reattach_only",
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
    raw_reattach = raw.get("reattach_only", False)
    if not isinstance(raw_reattach, bool):
        raise FabricError("Mesh job request 'reattach_only' must be a boolean")
    return MeshJobRequest(
        node_id=node_id,
        op=op,
        params=dict(params),
        timeout_seconds=validate_mesh_timeout(timeout),
        op_id=_if_given(validate_op_id, raw.get("op_id")),
        enrollment_id=_if_given(validate_enrollment_id, raw.get("enrollment_id")),
        reattach_only=raw_reattach,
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


def _clean_text(value: object, max_len: int) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    return sanitize_detail(value, max_len=max_len)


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

        if self.outcome == "":
            clean_outcome = "completed" if self.ok else "failed"
        else:
            clean_outcome = validate_mesh_outcome(self.outcome)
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
        raw_data_dict = dict(self.data)
        clean_data = sanitize_json_data(raw_data_dict)
        # Keep stdout_truncated/stderr_truncated accurate if sanitization shortened either field.
        for stream in ("stdout", "stderr"):
            before, after = raw_data_dict.get(stream), clean_data.get(stream)
            if isinstance(before, str) and isinstance(after, str) and len(after) < len(before):
                clean_data[f"{stream}_truncated"] = True
        if self.op == "run_step" and self.ok:
            raw_exit = clean_data.get("exit_code")
            if raw_exit is not None and (
                isinstance(raw_exit, bool) or not isinstance(raw_exit, int) or raw_exit != 0
            ):
                raise FabricError(
                    f"Inconsistent run_step result: ok=True cannot carry exit_code={raw_exit!r}"
                )
        clean_err = _clean_text(self.error, 512)
        clean_err_type = _clean_text(self.error_type, 64)
        if self.png_b64 is not None:
            if self.op != "screenshot":
                raise FabricError("png_b64 is only valid for 'screenshot' mesh results")
            decode_and_validate_mesh_png(self.png_b64)
        elif self.ok and self.op == "screenshot":
            raise FabricError("Successful 'screenshot' mesh result must include valid png_b64")
        if not self.ok and clean_err is None:
            clean_err = clean_detail or f"Remote mesh operation {self.op!r} failed"
        if not self.ok and clean_err_type is None:
            clean_err_type = "FabricError"

        _set_fields(
            self,
            outcome=clean_outcome,
            detail=clean_detail,
            data=clean_data,
            error=clean_err,
            error_type=clean_err_type,
            op_id=_if_given(validate_op_id, self.op_id),
            lease_generation=_if_given(validate_lease_generation, self.lease_generation),
            timings_ms=_if_given(validate_mesh_timings, self.timings_ms),
        )

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ok": self.ok,
            "op": self.op,
            "outcome": self.outcome,
            "detail": self.detail,
            "data": sanitize_json_data(self.data),
        }
        payload |= _optional_fields(
            error=self.error,
            error_type=self.error_type,
            png_b64=self.png_b64,
            op_id=self.op_id,
            lease_generation=self.lease_generation,
            timings_ms=_if_given(dict, self.timings_ms),
        )
        return payload

    @classmethod
    def from_dict(cls, op: str, raw: Mapping[str, Any]) -> MeshJobResult:
        return validate_mesh_job_result(op, raw)


def validate_mesh_job_result(op: str, raw: Mapping[str, Any]) -> MeshJobResult:
    """Strictly validate a broker-finalized or remote job result payload."""
    if not isinstance(op, str) or op not in VALID_MESH_OPS:
        raise FabricError(f"Unsupported mesh op {op!r}")
    known: dict[str, Any] = {}

    def malformed(problem: str) -> MeshJobResult:
        return MeshJobResult(
            ok=False, op=op, outcome="failed", error=problem, error_type="FabricError", **known
        )

    if not isinstance(raw, Mapping):
        return malformed("Remote returned malformed non-object result")
    reported_op = raw.get("op")
    if reported_op is not None and reported_op != op:
        raise FabricError(f"Mesh result op mismatch: expected {op!r}, got {reported_op!r}")
    ok = raw.get("ok")
    if not isinstance(ok, bool):
        return malformed("Remote returned malformed non-boolean 'ok' field")

    outcome = _if_given(validate_mesh_outcome, raw.get("outcome"))
    if ok and outcome not in (None, "completed"):
        raise FabricError(f"Inconsistent mesh result: ok=True cannot carry outcome={outcome!r}")
    if not ok and outcome == "completed":
        raise FabricError("Inconsistent mesh result: ok=False cannot carry outcome='completed'")
    known["op_id"] = _if_given(validate_op_id, raw.get("op_id"))
    known["lease_generation"] = _if_given(validate_lease_generation, raw.get("lease_generation"))
    known["timings_ms"] = _if_given(validate_mesh_timings, raw.get("timings_ms"))

    if not ok:
        error = _clean_text(raw.get("error"), 512)
        if error is None:
            error = f"Remote worker operation {op!r} failed"
        detail, data = raw.get("detail"), raw.get("data")
        return MeshJobResult(
            ok=False,
            op=op,
            outcome=outcome or "failed",
            detail=sanitize_detail(detail) if isinstance(detail, str) else error,
            data=dict(data) if isinstance(data, Mapping) else {},
            error=error,
            error_type=_clean_text(raw.get("error_type"), 64),
            **known,
        )

    detail, data, png_b64 = raw.get("detail", ""), raw.get("data", {}), raw.get("png_b64")
    if not isinstance(detail, str):
        return malformed("Worker returned invalid result detail")
    if not isinstance(data, Mapping):
        return malformed("Worker returned invalid result data")
    if png_b64 is not None and not isinstance(png_b64, str):
        return malformed("Worker returned non-string png_b64")
    try:
        return MeshJobResult(
            ok=True, op=op, detail=detail, data=dict(data), png_b64=png_b64, **known
        )
    except FabricError as exc:
        return malformed(exc.message)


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
        )
    try:
        op_id = validate_op_id(raw.get("op_id"))
        job_id = validate_job_id(raw.get("job_id"))
        op = raw.get("op")
        if not isinstance(op, str) or op not in VALID_MESH_OPS:
            raise FabricError(f"Invalid completion op {op!r}")
        request_digest = validate_request_digest(raw.get("request_digest"))
        exec_ms: float | None = None
        if (raw_exec_ms := raw.get("exec_ms")) is not None:
            number = _number(
                raw_exec_ms,
                0.0,
                math.inf,
                not_a_number="exec_ms must be a non-negative number or null, "
                f"got {type(raw_exec_ms).__name__}",
                too_big="exec_ms is out of numeric range",
                out_of_range="exec_ms must be finite and non-negative",
            )
            exec_ms = round(number, 3) if number <= MAX_TIMING_MS else None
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
            error=raw_res.get("error"),
            error_type=raw_res.get("error_type"),
            png_b64=raw_png,
        )
    except FabricError as exc:
        raise MeshOperationError(
            f"Malformed worker completion payload: {exc.message}",
            code="invalid_completion",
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
    mesh_features: tuple[str, ...] = ()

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
        clean_features = validate_mesh_features(self.mesh_features)
        age = self.last_seen_age_seconds
        if age is not None:
            age = _number(
                age,
                0.0,
                math.inf,
                not_a_number="last_seen_age_seconds must be a finite non-negative number",
                too_big="last_seen_age_seconds overflow",
                out_of_range="last_seen_age_seconds must be finite and >= 0",
            )
            age = round(age, 3)
        if self.manifest is not None and not isinstance(self.manifest, NodeCapabilityManifest):
            raise FabricError("manifest must be a NodeCapabilityManifest or None")
        _set_fields(
            self,
            node_id=clean_id,
            labels=clean_labels,
            mesh_features=clean_features,
            last_seen_age_seconds=age,
            enrollment_id=_if_given(validate_enrollment_id, self.enrollment_id),
            lease_generation=_if_given(validate_lease_generation, self.lease_generation),
        )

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
        payload |= _optional_fields(
            enrollment_id=self.enrollment_id,
            lease_generation=self.lease_generation,
            mesh_features=list(self.mesh_features) or None,
        )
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
            manifest = normalize_remote_manifest(raw_manifest, node_id=raw_node_id)
        return cls(
            node_id=raw_node_id,
            backend=backend,
            provenance=provenance,
            online=raw_online,
            labels=raw.get("labels", ()),
            last_seen_age_seconds=raw.get("last_seen_age_seconds"),
            active_jobs=raw.get("active_jobs", 0),
            manifest=manifest,
            enrollment_id=raw.get("enrollment_id"),
            lease_generation=raw.get("lease_generation"),
            mesh_features=raw.get("mesh_features", ()),
        )


__all__ = [
    "DEFAULT_EXEC_TIMEOUT_SECONDS",
    "DEFAULT_INSTALL_EXEC_TIMEOUT_SECONDS",
    "DEFAULT_JOIN_CODE_TTL_SECONDS",
    "DEFAULT_MESH_JOB_TIMEOUT_SECONDS",
    "MAX_BROKER_OPS",
    "MAX_CONCURRENT_MESH_WAITERS",
    "MAX_EXEC_TIMEOUT_SECONDS",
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
    "MAX_STEP_ARG_LENGTH",
    "MAX_STEP_COMMAND_ARGS",
    "MAX_STEP_ENV_VALUE_LENGTH",
    "MAX_STEP_ENV_VARS",
    "MAX_STEP_LOG_BYTES",
    "MAX_TEST_SHARDS",
    "MAX_TIMING_MS",
    "MAX_WORKER_OPS",
    "MESH_OFFLINE_SECONDS",
    "MESH_POLL_SECONDS",
    "MESH_PROTOCOL_VERSION",
    "MIN_JOIN_CODE_TTL_SECONDS",
    "VALID_MESH_FEATURES",
    "VALID_MESH_OPS",
    "VALID_MESH_OUTCOMES",
    "VALID_MESH_POLL_ACTIONS",
    "VALID_TIMING_KEYS",
    "MeshJobRequest",
    "MeshJobResult",
    "MeshNodeRecord",
    "MeshOperationError",
    "WorkerCompletionPayload",
    "build_step_env",
    "check_mandatory_step_provenance",
    "compute_request_digest",
    "decode_and_validate_mesh_png",
    "generate_op_id",
    "normalize_console_origin",
    "normalize_remote_manifest",
    "sanitize_optional_timing_ms",
    "validate_console_origin",
    "validate_enrollment_id",
    "validate_exec_timeout",
    "validate_job_id",
    "validate_join_code",
    "validate_join_ttl",
    "validate_lease_generation",
    "validate_mesh_device_path",
    "validate_mesh_features",
    "validate_mesh_job_request",
    "validate_mesh_job_result",
    "validate_mesh_labels",
    "validate_mesh_outcome",
    "validate_mesh_protocol_version",
    "validate_mesh_timeout",
    "validate_mesh_timings",
    "validate_op_id",
    "validate_relative_exec_path",
    "validate_request_digest",
    "validate_session_id",
    "validate_source_rev",
    "validate_step_command",
    "validate_step_env",
    "validate_worker_completion_payload",
    "validate_worker_token",
    "verify_git_source_rev",
]
