"""Ecosystem interop adapters for ``simlock``, ``agent-device``, ``Maestro``, and ``xtool 2.0``."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import json
import logging
import math
import os
import re
import secrets
import shutil
import socket
import stat
import tempfile
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from simbox.core.fs import (
    atomic_write_json,
    fsync_dir,
    read_bounded_regular_bytes,
    remove_path_force,
)
from simbox.core.subproc import run_argv
from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
    strict_json_loads,
    validate_int_range,
)
from simbox.errors import FabricError, SimboxError, SubprocessError
from simbox.fabric.drivers.remote_mesh import RemoteMeshClient
from simbox.fabric.mesh_protocol import validate_mesh_timeout
from simbox.fabric.models import (
    BackendKind,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    PolicyConfig,
    PolicyRule,
    RouteRequirements,
    SimboxProjectSpec,
    StepKind,
    canonical_simlock_resource_key,
    is_android_transient_serial,
    is_case_insensitive_simlock_key,
    is_uuid_identifier,
    validate_fabric_slug,
)
from simbox.fabric.protocol import (
    AppTerminateCapableDriver,
    DriverRegistry,
    SimboxDriver,
    SweepCapableDriver,
    sanitize_detail,
    sanitize_json_data,
    sanitize_warning,
    validate_driver_bundle_id,
    validate_driver_device_name,
    validate_driver_path,
)
from simbox.fabric.router import PolicyRouter
from simbox.fabric.runner import (
    apply_spec_policies_to_manifests,
    discover_fabric_executors,
    validate_executor_binding,
)
from simbox.native import (
    NATIVE_DEVICE_PRESETS,
    resolve_native_device_preset,
    resolve_swift_binary,
)
from simbox.paths import SimboxPaths
from simbox.turbo.dev import probe_xctest_platform

MAX_MAESTRO_FLOW_BYTES = 512 * 1024  # 512 KiB
MAX_MAESTRO_STEPS = 256
MAX_MAESTRO_RUNFLOW_DEPTH = 8
MAX_MAESTRO_RUNFLOW_FILES = 32
MAX_MAESTRO_RUNFLOW_VISITS = 512
DEFAULT_WAIT_ANIMATION_MS = 15_000
MAX_WAIT_ANIMATION_SECONDS = 60.0
MAX_XTOOL_CONFIG_BYTES = 256 * 1024  # 256 KiB
MAX_SIMLOCK_LEASE_BYTES = 64 * 1024  # 64 KiB
MIN_SIMLOCK_TTL_SECONDS = 5
MAX_SIMLOCK_TTL_SECONDS = 86_400
DEFAULT_SIMLOCK_TTL_SECONDS = 300
_MAX_PID_T = (1 << 31) - 1  # signed 32-bit C pid_t max for os.kill()
_EXTERNAL_SIMLOCK_SUBPROCESS_GRACE_SECONDS = 15.0
MAX_EXTRA_ARGS = 32
_MAX_A11Y_TREE_NODES = 10_000
_MAX_A11Y_TREE_VISITS = _MAX_A11Y_TREE_NODES * 4

logger = logging.getLogger(__name__)

VALID_AGENT_DEVICE_ACTIONS: frozenset[str] = frozenset(
    {
        "open",
        "snapshot",
        "screenshot",
        "tap",
        "type",
        "press",
        "launch",
        "terminate",
        "url",
        "alert",
        "status",
    }
)

VALID_MAESTRO_COMMANDS: frozenset[str] = frozenset(
    {
        "launchApp",
        "stopApp",
        "tapOn",
        "inputText",
        "assertVisible",
        "assertNotVisible",
        "scroll",
        "swipe",
        "back",
        "hideKeyboard",
        "waitForAnimationToEnd",
        "extendedWaitUntil",
        "takeScreenshot",
        "openLink",
        "clearState",
        "pressKey",
        "runFlow",
        "runScript",
        "evalScript",
    }
)

_MAESTRO_SCRIPT_COMMANDS: frozenset[str] = frozenset({"runScript", "evalScript"})
_EXTERNAL_MAESTRO_UNSUPPORTED_BACKENDS: frozenset[BackendKind] = frozenset(
    {BackendKind.LINUX_X86SIM, BackendKind.LINUX_KVM_VM}
)
_SUPPORTED_A11Y_SELECTOR_KEYS: frozenset[str] = frozenset({"text", "id", "label", "title"})
_A11Y_ID_FIELDS: tuple[str, ...] = (
    "id",
    "identifier",
    "accessibilityIdentifier",
    "axIdentifier",
    "resource-id",
)
_A11Y_TEXT_FIELDS: tuple[str, ...] = (
    "text",
    "label",
    "accessibilityLabel",
    "title",
    "value",
    "name",
)
_A11Y_ALL_FIELDS: tuple[str, ...] = (*_A11Y_TEXT_FIELDS, *_A11Y_ID_FIELDS)
_CALLSTACK_APPLE_PLATFORMS: frozenset[str] = frozenset(
    {"ios", "ipados", "watchos", "tvos", "visionos", "xros"}
)

VALID_XTOOL_SUBCOMMANDS: frozenset[str] = frozenset(
    {"dev", "build", "test", "setup", "sdk", "version", "release", "sign", "deploy"}
)

_XTOOL_SUBCOMMAND_STEPS: dict[str, StepKind] = {
    "dev": StepKind.BUILD,
    "build": StepKind.BUILD,
    "test": StepKind.XCTEST,
    "setup": StepKind.BUILD,
    "sdk": StepKind.BUILD,
    "version": StepKind.BUILD,
    "sign": StepKind.SIGN,
    "release": StepKind.RELEASE,
    "deploy": StepKind.RELEASE,
}

_SEMVER_RE = re.compile(
    r"(?<![\w.])v?([0-9]{1,9})\.([0-9]{1,9})(?:\.([0-9]{1,9}))?(?![\w.]|\.[0-9])"
)
_YAML_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.-]*)\s*:\s*(.*)$")
_SWIFT_PKG_NAME_STRICT_RE = re.compile(r'name\s*:\s*"([^"\r\n]{1,128})"')
_LEASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{3,63}\Z", re.ASCII)
_SIMLOCK_SUBCMD_LEASE_RE = re.compile(r"(?m)^[ \t]*(?:simlock[ \t]+)?lease(?=[ \t]|$)")
_SIMLOCK_SUBCMD_RELEASE_RE = re.compile(r"(?m)^[ \t]*(?:simlock[ \t]+)?release(?=[ \t]|$)")
_SIMLOCK_TEXT_LEASE_ID_RE = re.compile(
    r"(?i)\blease[ _-]?id[ \t]*[:=][ \t]*([A-Za-z0-9][A-Za-z0-9._-]{3,63})\b"
)
_SIMLOCK_TEXT_TTL_DEADLINE_RE = re.compile(r"(?i)\bttl[ _-]?deadline[ \t]*[:=][ \t]*([^\s,;]+)")
_SIMLOCK_TEXT_EXPIRES_RE = re.compile(
    r"(?i)\b(?:expires[ _-]?at|deadline|expiration)[ \t]*[:=][ \t]*([^\s,;]+)"
)
_SIMLOCK_TEXT_TTL_MS_RE = re.compile(
    r"(?i)\b(?:ttl|duration)[ _-]?ms[ \t]*[:=][ \t]*([0-9]+(?:\.[0-9]+)?)\b"
)
_SIMLOCK_TEXT_TTL_RE = re.compile(
    r"(?i)\b(?:ttl(?:[ _-]?seconds)?|duration(?:[ _-]?seconds)?)[ \t]*[:=][ \t]*"
    r"([0-9]+(?:\.[0-9]+)?(?:ms|[smh])?)\b"
)
_DURATION_TOKEN_RE = re.compile(r"^([0-9]+(?:\.[0-9]+)?)[ \t]*(ms|s|m|h)?\Z", re.IGNORECASE)


def _probe_tool_version(binary_path: str, *, args: Sequence[str] = ("--version",)) -> str | None:
    try:
        proc = run_argv(
            [binary_path, *args],
            timeout=5.0,
            c_locale=True,
            error_cls=FabricError,
        )
    except (SimboxError, OSError):
        return None
    if proc.returncode != 0:
        return None
    text = (proc.stdout or proc.stderr or "").strip()
    if not text:
        return None
    first_line = text.splitlines()[0].strip()
    return sanitize_detail(first_line)[:160]


def _parse_semver(text: str | None) -> tuple[int, int, int] | None:
    if not text:
        return None
    first_bare = None
    for match in _SEMVER_RE.finditer(text):
        version = int(match[1]), int(match[2]), int(match[3] or "0")
        if match[0].startswith("v"):
            return version
        major, minor, patch = version
        if 1900 <= major <= 2999 and 1 <= minor <= 12 and 1 <= patch <= 31:
            continue
        if first_bare is None:
            first_bare = version
    return first_bare


def _validate_safe_arg(value: object, label: str, *, max_len: int = 512) -> str:
    if not isinstance(value, str) or not value:
        raise FabricError(f"{label} must be a non-empty string")
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        raise FabricError(f"{label} contains disallowed control or surrogate characters")
    if len(value) > max_len:
        raise FabricError(f"{label} exceeds maximum length of {max_len} characters")
    return value


def _discover_nodes_for_interop(
    paths: SimboxPaths,
    *,
    spec: SimboxProjectSpec | None = None,
    remote_client: RemoteMeshClient | None = None,
    registry: DriverRegistry | None = None,
    executors: Mapping[str, tuple[NodeCapabilityManifest, SimboxDriver]] | None = None,
    nodes: Sequence[NodeCapabilityManifest] | None = None,
) -> tuple[dict[str, SimboxDriver], list[NodeCapabilityManifest]]:
    if executors is not None:
        executor_map: dict[str, SimboxDriver] = {nid: drv for nid, (_, drv) in executors.items()}
        raw_manifests = list(nodes) if nodes is not None else [m for m, _ in executors.values()]
        return executor_map, apply_spec_policies_to_manifests(spec, raw_manifests)
    executor_map, discovered = discover_fabric_executors(
        paths,
        registry=registry,
        remote_client=remote_client,
        spec=spec,
    )
    if nodes is not None:
        return executor_map, apply_spec_policies_to_manifests(spec, nodes)
    return executor_map, discovered


# ---------------------------------------------------------------------------
# Unified Interop Probing
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class InteropToolStatus:
    """Host availability and fallback status for one ecosystem interop tool."""

    tool: str
    available: bool
    binary_path: str | None
    version: str | None
    fallback_available: bool
    detail: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "available": self.available,
            "binary_path": self.binary_path,
            "version": self.version,
            "fallback_available": self.fallback_available,
            "detail": self.detail,
            "metadata": sanitize_json_data(self.metadata),
        }


@dataclass(frozen=True)
class InteropStatusReport:
    """Aggregated readiness report across all Simbox ecosystem interop adapters."""

    tools: dict[str, InteropToolStatus]
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "tools": {k: v.to_dict() for k, v in sorted(self.tools.items())},
            "summary": self.summary,
        }


def probe_interop_status(
    paths: SimboxPaths,
    *,
    env_overrides: Mapping[str, str] | None = None,
) -> InteropStatusReport:
    """Probe availability of ``simlock``, ``agent-device``, ``maestro``, and ``xtool``."""
    tools: dict[str, InteropToolStatus] = {}

    simlock_bin = shutil.which("simlock")
    simlock_probe = (
        _probe_external_simlock_cli(simlock_bin, include_version=True) if simlock_bin else None
    )
    simlock_supported = simlock_probe is not None and simlock_probe.supported
    simlock_meta: dict[str, Any] = {"leases_dir": str(paths.home / "interop" / "leases")}
    if simlock_probe is not None:
        simlock_meta["adapter"] = simlock_probe.adapter
        simlock_meta["supported_cli"] = simlock_probe.supported
        if simlock_probe.warning:
            simlock_meta["warning"] = simlock_probe.warning
    tools["simlock"] = InteropToolStatus(
        tool="simlock",
        available=simlock_supported,
        binary_path=simlock_bin,
        version=simlock_probe.version if simlock_probe is not None else None,
        fallback_available=True,
        detail=(
            f"External simlock available at {simlock_bin} (adapter={simlock_probe.adapter})"
            if simlock_supported and simlock_probe is not None
            else (
                simlock_probe.warning
                if simlock_probe is not None and simlock_probe.warning
                else "External simlock not installed; built-in flock lease manager is active."
            )
        ),
        metadata=simlock_meta,
    )

    ad_bin = shutil.which("agent-device")
    ad_ver = _probe_tool_version(ad_bin) if ad_bin else None
    tools["agent-device"] = InteropToolStatus(
        tool="agent-device",
        available=ad_bin is not None,
        binary_path=ad_bin,
        version=ad_ver,
        fallback_available=True,
        detail=(
            f"agent-device CLI available at {ad_bin}"
            if ad_bin
            else "agent-device CLI not installed; session binding and dry-run argv builders work."
        ),
    )

    maestro_bin = shutil.which("maestro")
    maestro_ver = _probe_tool_version(maestro_bin) if maestro_bin else None
    tools["maestro"] = InteropToolStatus(
        tool="maestro",
        available=maestro_bin is not None,
        binary_path=maestro_bin,
        version=maestro_ver,
        fallback_available=True,
        detail=(
            f"Maestro CLI available at {maestro_bin}"
            if maestro_bin
            else "Maestro CLI not installed; stdlib flow validator & native subset runner active."
        ),
    )

    xt = probe_xtool_status(paths, env_overrides=env_overrides)
    tools["xtool"] = InteropToolStatus(
        tool="xtool",
        available=xt.available,
        binary_path=xt.binary_path,
        version=xt.raw_version,
        fallback_available=False,
        detail=xt.detail,
        metadata={
            "semver": list(xt.semver) if xt.semver is not None else None,
            "is_v2_or_newer": xt.is_v2_or_newer,
            "swift_available": xt.swift_available,
            "xctest_platform_available": xt.xctest_platform_available,
        },
    )

    ready_native = [name for name, st in tools.items() if st.available]
    fallback_ready = [
        name for name, st in tools.items() if not st.available and st.fallback_available
    ]
    summary = (
        f"Interop tools detected: {', '.join(sorted(ready_native)) or 'none'}; "
        f"built-in fallbacks ready: {', '.join(sorted(fallback_ready)) or 'none'}."
    )
    return InteropStatusReport(tools=tools, summary=summary)


# ---------------------------------------------------------------------------
# simlock Lease Adapter & Built-in Pure-Stdlib Lease Manager
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SimlockLease:
    """Exclusive simulator/device lease record."""

    lease_id: str
    resource: str
    owner: str
    acquired_at: str
    expires_at: str
    ttl_seconds: int
    backend_mode: str
    pid: int | None = None
    hostname: str | None = None
    process_scoped: bool = False
    active: bool = True
    expired: bool = False
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "lease_id": self.lease_id,
            "resource": self.resource,
            "owner": self.owner,
            "acquired_at": self.acquired_at,
            "expires_at": self.expires_at,
            "ttl_seconds": self.ttl_seconds,
            "backend_mode": self.backend_mode,
            "pid": self.pid,
            "hostname": self.hostname,
            "process_scoped": self.process_scoped,
            "active": self.active,
            "expired": self.expired,
            "detail": self.detail,
        }


def _simlock_leases_dir(paths: SimboxPaths) -> Path:
    leases_dir = paths.home / "interop" / "leases"
    leases_dir.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(leases_dir, 0o700)
    return leases_dir


@contextlib.contextmanager
def _simlock_dir_lock(leases_dir: Path, *, timeout_seconds: float = 10.0) -> Iterator[None]:
    lock_path = leases_dir / ".simlock.lock"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(lock_path, flags | os.O_NONBLOCK, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FabricError(f"Refusing symlink simlock registry lock: {lock_path}") from exc
        raise FabricError(f"Cannot open simlock registry lock: {exc}") from exc
    locked = False
    try:
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise FabricError(f"Simlock registry lock is not a regular file: {lock_path}")
            os.fchmod(fd, 0o600)
        except OSError as exc:
            raise FabricError(f"Cannot secure simlock registry lock: {exc}") from exc
        deadline = time.monotonic() + max(0.1, timeout_seconds)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise FabricError(
                        f"Timed out acquiring simlock registry lock after {timeout_seconds:.1f}s"
                    ) from None
                time.sleep(0.02)
        yield
    finally:
        if locked:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            os.close(fd)


def _is_local_pid_dead(pid: int | None, hostname: str | None) -> bool:
    if pid is None or pid <= 0 or pid > _MAX_PID_T or hostname != socket.gethostname():
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except (PermissionError, OverflowError):
        return False
    except OSError as exc:
        return exc.errno == errno.ESRCH
    return False


def _parse_iso_utc(raw: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    try:
        return dt.astimezone(UTC)
    except (OverflowError, ValueError):
        return None


def _lstat_file_identity(path: Path) -> tuple[int, int] | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


def _same_lstat_file(path_a: Path, path_b: Path) -> bool:
    id_a = _lstat_file_identity(path_a)
    id_b = _lstat_file_identity(path_b)
    return id_a is not None and id_b is not None and id_a == id_b


def _is_distinct_lstat_file(path_a: Path, path_b: Path) -> bool:
    id_a = _lstat_file_identity(path_a)
    id_b = _lstat_file_identity(path_b)
    return id_a is not None and id_b is not None and id_a != id_b


def _is_same_directory_entry_spelling(path_a: Path, path_b: Path) -> bool:
    """Return True iff ``path_a`` and ``path_b`` are alternate spellings of one directory entry.

    Distinguishes a single directory entry on a case-insensitive filesystem (e.g. macOS APFS)
    from two distinct hard-linked directory entries sharing an inode on a case-sensitive
    filesystem. Fails closed (``False``) on any metadata or directory enumeration error.
    """
    if (
        path_a.parent != path_b.parent
        or path_a.name == path_b.name
        or path_a.name.lower() != path_b.name.lower()
    ):
        return False
    id_a = _lstat_file_identity(path_a)
    id_b = _lstat_file_identity(path_b)
    if id_a is None or id_b is None or id_a != id_b:
        return False
    target_lower = path_b.name.lower()
    try:
        entries = list(path_a.parent.iterdir())
    except OSError:
        return False
    matching_count = 0
    for entry in entries:
        if entry.name.lower() != target_lower:
            continue
        entry_id = _lstat_file_identity(entry)
        if entry_id is None:
            return False
        if entry_id == id_a:
            matching_count += 1
    return matching_count == 1


def _find_matching_simlock_lease_files_locked(
    leases_dir: Path,
    resource: str,
    now: datetime,
) -> tuple[Path, list[tuple[Path, SimlockLease | None]]]:
    """Find the canonical lease file and ALL matching directory entries under ``_simlock_dir_lock``.

    Uses an O(1) direct check for ordinary case-sensitive slugs and enumerates
    ``leases_dir.iterdir()`` once for case-insensitive keys (UUIDs / Android serials):
    - On case-insensitive volumes (macOS APFS), ``iterdir()`` yields the single directory entry
      once.
    - On case-sensitive volumes (Linux), ``iterdir()`` yields every distinct directory entry
      (including hard-linked alternate-case entries) so renewal and release clean up all of them.
    - Distinguishes confirmed corrupt content (eligible for stem cleanup) from I/O errors (fails
      closed with a retryable ``FabricError`` without deleting the unreadable file).
    """
    canonical_key = canonical_simlock_resource_key(resource)
    canonical_file = leases_dir / f"{canonical_key}.json"
    if not is_case_insensitive_simlock_key(resource):
        status, lease, io_err = _read_lease_file_status(canonical_file, now)
        if status == "io_error":
            raise FabricError(
                f"Failed to read simlock lease file {canonical_file.name!r}: {io_err}",
                hint="Verify storage health/permissions and retry.",
            )
        if status == "corrupt":
            return canonical_file, [(canonical_file, None)]
        if (
            status == "ok"
            and lease is not None
            and canonical_simlock_resource_key(lease.resource) == canonical_key
        ):
            return canonical_file, [(canonical_file, lease)]
        return canonical_file, []

    matches: list[tuple[Path, SimlockLease | None]] = []
    for entry in sorted(leases_dir.iterdir(), key=lambda p: p.name):
        if not entry.name.endswith(".json"):
            continue
        stem = entry.name[:-5]
        stem_matches = canonical_simlock_resource_key(stem) == canonical_key
        status, lease, io_err = _read_lease_file_status(entry, now)
        if status == "io_error":
            raise FabricError(
                f"Failed to read simlock lease file {entry.name!r}: {io_err}",
                hint="Verify storage health/permissions and retry.",
            )
        if status == "ok" and lease is not None:
            # Select parsed records strictly by stored resource so a file whose stem differs from
            # its stored resource never collides with or gets unlinked by another resource.
            if canonical_simlock_resource_key(lease.resource) == canonical_key:
                matches.append((entry, lease))
        elif status == "corrupt" and stem_matches:
            matches.append((entry, None))
    matches.sort(key=lambda item: (item[0].name != canonical_file.name, item[0].name))
    # CodeRabbit R34 #2: When the canonical record exists and parsed cleanly, its state is
    # authoritative over any surviving non-canonical legacy duplicate carrying the exact same
    # `(lease_id, backend_mode)` so a shorter renewal can never be extended by an un-unlinked
    # older copy. Distinct lease IDs stay untouched and still block conflicting grants/renewals.
    canon_lease = next(
        (ml for mp, ml in matches if mp == canonical_file and ml is not None),
        None,
    )
    if canon_lease is not None:
        matches = [
            (
                mp,
                canon_lease
                if (
                    mp != canonical_file
                    and ml is not None
                    and ml.lease_id == canon_lease.lease_id
                    and ml.backend_mode == canon_lease.backend_mode
                )
                else ml,
            )
            for mp, ml in matches
        ]
    return canonical_file, matches


def _assert_canonical_lease_file_not_foreign_locked(
    canonical_file: Path,
    resource: str,
    now: datetime,
) -> str | None:
    """Refuse to overwrite ``canonical_file`` if it is unreadable or occupied by another resource.

    Allows reclaiming an expired ordinary-slug record only when its stored resource's canonical
    path resolves to the exact same directory entry as ``canonical_file`` (e.g., expired
    ``Pixel9`` when acquiring ``pixel9`` on a case-insensitive volume such as APFS). Returns
    the reclaimed alternate-spelling slug when one was detected, else ``None``.
    """
    status, dest_lease, io_err = _read_lease_file_status(canonical_file, now)
    if status == "io_error":
        raise FabricError(
            f"Failed to read existing simlock lease file {canonical_file.name!r}: {io_err}",
            hint="Verify storage health/permissions and retry.",
        )
    if status != "ok" or dest_lease is None:
        return None
    canonical_key = canonical_simlock_resource_key(resource)
    dest_key = canonical_simlock_resource_key(dest_lease.resource)
    if dest_key == canonical_key:
        return None
    if (
        not dest_lease.active
        and not is_case_insensitive_simlock_key(resource)
        and not is_case_insensitive_simlock_key(dest_lease.resource)
    ):
        try:
            safe_dest_slug = validate_fabric_slug(dest_key, "resource")
        except SimboxError:
            safe_dest_slug = None
        if safe_dest_slug is not None and _is_same_directory_entry_spelling(
            canonical_file.parent / f"{safe_dest_slug}.json",
            canonical_file,
        ):
            return safe_dest_slug
    raise FabricError(
        f"Refusing to overwrite simlock lease file {canonical_file.name!r}: "
        f"occupied by a lease record for resource {dest_lease.resource!r} "
        f"(lease_id={dest_lease.lease_id})",
        hint=(
            f"Release or move the conflicting lease record for {dest_lease.resource!r} "
            "before acquiring this resource."
        ),
    )


@dataclass(frozen=True)
class _HeldCoolingBarrierInfo:
    """Observed metadata for an actively held in-flight cooling barrier."""

    op_id: str
    lease_id: str | None
    barrier_token: str | None = None
    ino_key: tuple[int, int] | None = None
    created_ns: int | None = None


@dataclass(frozen=True)
class _PendingBarrierOverride:
    """Disk-authoritative retryable forced barrier override bound to one exact barrier."""

    canon_key: str
    lease_id: str
    op_id: str
    barrier_token: str | None
    ino_key: tuple[int, int] | None
    recorded_at_ns: int


_COOLING_BARRIER_METADATA_MAX_BYTES = 4096
_PENDING_BARRIER_OVERRIDE_MAX_BYTES = 8192
_ACTIVE_COOL_BARRIERS_LOCK = threading.Lock()
_ACTIVE_COOL_BARRIERS: dict[tuple[int, int], tuple[str, str, str, int]] = {}


def _cooling_barrier_path(leases_dir: Path, canonical_key: str) -> Path:
    """Return the per-resource lockfile path preserving slug case for volume semantics.

    ``canonical_key`` is already a validated fabric slug (ASCII alphanumeric/dot/underscore/hyphen,
    max 64 chars, no path separators or ``..``). Keeping ``canonical_key`` unhashed ensures
    case-variant spellings such as ``Pixel9`` and ``pixel9`` share the exact same lockfile inode on
    case-insensitive volumes (matching ``Pixel9.json`` / ``pixel9.json``) while staying independent
    on case-sensitive volumes.
    """
    safe_key = validate_fabric_slug(canonical_key, "resource")
    return leases_dir / f".inflight-cool-{safe_key}.lock"


def _cooling_barrier_broken_path(leases_dir: Path, lease_id: str) -> Path:
    digest = hashlib.sha256(lease_id.encode("utf-8")).hexdigest()[:24]
    return leases_dir / f".cool-barrier-broken-{digest}"


def _pending_barrier_override_path(leases_dir: Path, lease_id: str) -> Path:
    """Return the non-``.json`` retry-intent path bound to one retired ``lease_id``."""
    digest = hashlib.sha256(lease_id.encode("utf-8")).hexdigest()[:24]
    return leases_dir / f".cool-barrier-retry-{digest}"


def _pending_barrier_override_payload(pending: _PendingBarrierOverride) -> dict[str, Any]:
    return {
        "canon_key": pending.canon_key,
        "lease_id": pending.lease_id,
        "op_id": pending.op_id,
        "barrier_token": pending.barrier_token,
        "ino_key": list(pending.ino_key) if pending.ino_key is not None else None,
        "recorded_at_ns": pending.recorded_at_ns,
    }


def _persist_pending_barrier_override_strict_locked(
    leases_dir: Path,
    pending: _PendingBarrierOverride,
) -> None:
    """Durably persist a forced barrier override intent before retiring its guard lease."""
    retry_path = _pending_barrier_override_path(leases_dir, pending.lease_id)
    atomic_write_json(retry_path, _pending_barrier_override_payload(pending), mode=0o600)
    _fsync_dir_strict(leases_dir)


def _prepare_forced_barrier_override_intents_locked(
    leases_dir: Path,
    clean_resource: str,
    resources: Sequence[str],
    candidate_lease_ids: set[str],
) -> list[_PendingBarrierOverride]:
    """Persist retry intents for verified matching cooling barriers BEFORE removing guard leases.

    Fails closed before guard removal (leaving active guard leases untouched on disk) if a held
    barrier cannot be probed, its identity metadata is unreadable/missing, or persisting the
    intent fails. Allows release when the barrier is unlocked or carries a readable nonmatching ID.
    """
    if not candidate_lease_ids:
        return []
    checked_keys: set[str] = set()
    prepared: list[_PendingBarrierOverride] = []
    for res in resources:
        if not res:
            continue
        canon_key = canonical_simlock_resource_key(res)
        if canon_key in checked_keys:
            continue
        checked_keys.add(canon_key)
        try:
            info = _get_held_cooling_barrier_info_locked(leases_dir, canon_key, include_broken=True)
        except FabricError as exc:
            _cleanup_prepared_barrier_override_intents_locked(leases_dir, prepared)
            raise FabricError(
                f"Cannot verify cooling barrier identity for {clean_resource!r} before forced "
                f"release (indeterminate); active lease preserved: {exc}",
                hint="Verify storage health/permissions and retry.",
            ) from exc
        if info is None:
            continue
        if info.lease_id is None:
            _cleanup_prepared_barrier_override_intents_locked(leases_dir, prepared)
            raise FabricError(
                f"Cannot verify cooling barrier identity for {clean_resource!r} before forced "
                "release (indeterminate); active lease preserved: held cooling barrier metadata "
                "is unreadable or missing lease_id",
                hint=(
                    "Re-check barrier/lease state and wait for the in-flight cooling stop to "
                    "complete or restore barrier metadata before retrying."
                ),
            )
        if info.lease_id not in candidate_lease_ids:
            continue
        pending = _PendingBarrierOverride(
            canon_key=canon_key,
            lease_id=info.lease_id,
            op_id=info.op_id,
            barrier_token=info.barrier_token,
            ino_key=info.ino_key,
            recorded_at_ns=time.time_ns(),
        )
        try:
            _persist_pending_barrier_override_strict_locked(leases_dir, pending)
        except (OSError, SimboxError) as exc:
            _cleanup_prepared_barrier_override_intents_locked(leases_dir, prepared)
            with contextlib.suppress(OSError):
                _pending_barrier_override_path(leases_dir, pending.lease_id).unlink(missing_ok=True)
            raise FabricError(
                f"Failed to persist cooling barrier override intent for {clean_resource!r} "
                f"({info.lease_id!r}); active lease preserved: {exc}",
                hint="Verify storage health/permissions and retry.",
            ) from exc
        prepared.append(pending)
    return prepared


def _cleanup_prepared_barrier_override_intents_locked(
    leases_dir: Path,
    prepared: Sequence[_PendingBarrierOverride],
) -> None:
    """Best-effort cleanup of pre-persisted intents when guard removal is confirmed not applied."""
    for pending in prepared:
        _clear_pending_barrier_override(
            leases_dir, pending.lease_id, only_token=pending.barrier_token
        )


def _cleanup_unretired_barrier_override_intents_locked(
    leases_dir: Path,
    prepared: Sequence[_PendingBarrierOverride],
    matched_entries: Sequence[tuple[Path, SimlockLease]],
    now: datetime,
) -> None:
    """Clear a prepared intent ONLY if its guard lease is confirmed still intact on disk.

    Preserves intents whose guard files were already unlinked, are unreadable (indeterminate),
    or have a released tombstone on disk so the operator can finish the override after recovery.
    """
    for pending in prepared:
        if _is_released_tombstone_present(leases_dir, pending.lease_id):
            continue
        paths_for_id = [mp for mp, ml in matched_entries if ml.lease_id == pending.lease_id]
        if not paths_for_id:
            continue
        still_intact = True
        for mp in paths_for_id:
            status, cur_lease, _err = _read_lease_file_status(mp, now)
            if status != "ok" or cur_lease is None or cur_lease.lease_id != pending.lease_id:
                still_intact = False
                break
        if still_intact:
            _clear_pending_barrier_override(
                leases_dir, pending.lease_id, only_token=pending.barrier_token
            )


def _load_pending_barrier_override_locked(
    leases_dir: Path,
    lease_id: str,
) -> _PendingBarrierOverride | None:
    """Load the disk-authoritative forced barrier override intent for ``lease_id`` if present.

    Returns ``None`` when the intent file is absent (or confirmed structurally invalid/corrupt),
    and raises retryable :class:`FabricError` on unexpected I/O failures (such as ``EIO``) while
    leaving the intent file untouched so the caller can retry once reads recover.
    """
    retry_path = _pending_barrier_override_path(leases_dir, lease_id)
    try:
        raw = read_bounded_regular_bytes(retry_path, _PENDING_BARRIER_OVERRIDE_MAX_BYTES)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EINVAL, errno.EFBIG):
            return None
        raise FabricError(
            f"Failed to read pending cooling barrier override intent for {lease_id!r}: {exc}",
            hint="Verify storage health/permissions and retry.",
        ) from exc
    except SimboxError:
        return None
    try:
        parsed = strict_json_loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, OverflowError, RecursionError):
        return None
    if not isinstance(parsed, Mapping):
        return None
    canon_key = parsed.get("canon_key")
    stored_lid = parsed.get("lease_id")
    raw_op = parsed.get("op_id")
    raw_tok = parsed.get("barrier_token")
    raw_ino = parsed.get("ino_key")
    raw_rec_ns = parsed.get("recorded_at_ns")
    if (
        not isinstance(canon_key, str)
        or not canon_key
        or stored_lid != lease_id
        or not isinstance(raw_op, str)
        or not isinstance(raw_rec_ns, int)
        or isinstance(raw_rec_ns, bool)
    ):
        return None
    ino_key: tuple[int, int] | None = None
    if (
        isinstance(raw_ino, list)
        and len(raw_ino) == 2
        and all(isinstance(v, int) and not isinstance(v, bool) for v in raw_ino)
    ):
        ino_key = (raw_ino[0], raw_ino[1])
    return _PendingBarrierOverride(
        canon_key=canon_key,
        lease_id=lease_id,
        op_id=raw_op,
        barrier_token=raw_tok if isinstance(raw_tok, str) and raw_tok else None,
        ino_key=ino_key,
        recorded_at_ns=raw_rec_ns,
    )


def _clear_pending_barrier_override(
    leases_dir: Path,
    lease_id: str,
    *,
    only_token: str | None = None,
) -> None:
    """Clear on-disk pending override retry state for ``lease_id``."""
    if not lease_id:
        return
    retry_path = _pending_barrier_override_path(leases_dir, lease_id)
    if only_token is not None:
        try:
            raw = read_bounded_regular_bytes(retry_path, _PENDING_BARRIER_OVERRIDE_MAX_BYTES)
            parsed = strict_json_loads(raw.decode("utf-8"))
            if isinstance(parsed, Mapping):
                stored_tok = parsed.get("barrier_token")
                if isinstance(stored_tok, str) and stored_tok and stored_tok != only_token:
                    return
        except FileNotFoundError:
            return
        except OSError as exc:
            if exc.errno not in (errno.ELOOP, errno.EINVAL, errno.EFBIG):
                return
        except (SimboxError, UnicodeDecodeError, ValueError, OverflowError, RecursionError):
            pass
    with contextlib.suppress(OSError):
        retry_path.unlink(missing_ok=True)
        fsync_dir(leases_dir)


def _pending_override_matches_barrier(
    pending: _PendingBarrierOverride,
    cur: _HeldCoolingBarrierInfo,
) -> bool:
    """Return True only when ``cur`` is the exact same barrier instance recorded in ``pending``."""
    if cur.lease_id != pending.lease_id:
        return False
    if pending.barrier_token is not None:
        return cur.barrier_token == pending.barrier_token and cur.op_id == pending.op_id
    # External barrier without a token: never match a managed tokenized replacement barrier.
    if cur.barrier_token is not None:
        return False
    if cur.op_id != pending.op_id:
        return False
    return not (
        pending.ino_key is not None and cur.ino_key is not None and cur.ino_key != pending.ino_key
    )


def _is_barrier_force_broken(leases_dir: Path, lease_id: str | None) -> bool:
    if not lease_id:
        return False
    marker = _cooling_barrier_broken_path(leases_dir, lease_id)
    try:
        st = os.lstat(marker)
    except FileNotFoundError:
        return False
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode)


def _write_cooling_barrier_broken_locked(leases_dir: Path, lease_id: str) -> None:
    marker = _cooling_barrier_broken_path(leases_dir, lease_id)
    base_flags = (
        os.O_WRONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    created_new = False
    try:
        fd = os.open(marker, base_flags | os.O_CREAT | os.O_EXCL, 0o600)
        created_new = True
    except FileExistsError:
        fd = os.open(marker, base_flags, 0o600)
        created_new = False
    try:
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(errno.EINVAL, f"Non-regular barrier marker path: {marker}")
            os.fchmod(fd, 0o600)
            os.fsync(fd)
        finally:
            os.close(fd)
        _fsync_dir_strict(leases_dir)
    except OSError as exc:
        marker_removed = False
        rollback_confirmed = False
        if created_new:
            try:
                marker.unlink(missing_ok=True)
                marker_removed = True
            except OSError:
                marker_removed = False
            if marker_removed:
                try:
                    _fsync_dir_strict(leases_dir)
                    rollback_confirmed = True
                except OSError:
                    rollback_confirmed = False
        raise _TombstoneWriteError(
            exc,
            rollback_confirmed=rollback_confirmed,
            tombstone_removed=marker_removed,
        ) from exc


def _raise_barrier_override_failure(
    clean_resource: str,
    released_lease_ids: set[str],
    failures: Sequence[str],
    *,
    indeterminate: bool,
    retry_lease_ids: set[str] | None = None,
) -> None:
    ids_desc = ", ".join(sorted(released_lease_ids))
    retry_candidates = sorted(retry_lease_ids) if retry_lease_ids else sorted(released_lease_ids)
    if len(retry_candidates) == 1:
        retry_cmd = (
            f"'simbox interop simlock release {clean_resource} "
            f"--lease-id {retry_candidates[0]} --force'"
        )
    else:
        retry_cmd = (
            f"'simbox interop simlock release {clean_resource} --lease-id <id> --force' "
            f"for pending override ID(s) ({', '.join(retry_candidates)})"
        )
    if indeterminate:
        raise FabricError(
            f"Released simlock lease(s) ({ids_desc}) for {clean_resource!r}, "
            f"but cooling barrier override outcome is indeterminate: {'; '.join(failures)}",
            hint=(
                "Re-check barrier/lease state; once storage/metadata recovers, retry with "
                f"{retry_cmd} or wait for the in-flight cooling stop to complete."
            ),
        )
    raise FabricError(
        f"Released simlock lease(s) ({ids_desc}) for {clean_resource!r}, "
        f"but failed to override active cooling barrier: {'; '.join(failures)}",
        hint=(
            "Acquisition remains blocked until the in-flight cooling stop completes or you retry "
            f"with {retry_cmd} after storage/permissions recover."
        ),
    )


def _apply_barrier_override_for_info_locked(
    leases_dir: Path,
    canon_key: str,
    info: _HeldCoolingBarrierInfo,
    *,
    lease_id: str,
) -> tuple[bool, bool, str | None]:
    """Attempt to override one matched barrier and verify acquisition is unblocked.

    Returns ``(overridden, indeterminate, failure_message)``.
    """
    try:
        _write_cooling_barrier_broken_locked(leases_dir, lease_id)
    except _TombstoneWriteError as exc:
        if exc.rollback_confirmed:
            return (False, False, f"{canon_key} ({lease_id}): {exc}")
        return (
            False,
            True,
            f"{canon_key} ({lease_id}): rollback durability unconfirmed ({exc})",
        )
    except OSError as exc:
        return (False, False, f"{canon_key} ({lease_id}): {exc}")
    try:
        still_held = _is_cooling_barrier_held_locked(leases_dir, canon_key)
    except FabricError as exc:
        return (False, True, f"{canon_key} ({lease_id}): {exc}")
    if still_held:
        return (False, False, f"{canon_key} ({lease_id}): barrier still blocks acquisition")
    _clear_pending_barrier_override(leases_dir, lease_id, only_token=info.barrier_token)
    return (True, False, None)


def _mark_cooling_barrier_force_broken_locked(
    leases_dir: Path,
    clean_resource: str,
    resources: Sequence[str],
    released_lease_ids: set[str],
    *,
    prepared_intents: Sequence[_PendingBarrierOverride] = (),
) -> bool:
    """Allow an explicit operator ``--force`` release to break a matching cooling barrier.

    Returns ``True`` when a matching cooling barrier was overridden and confirmed no longer
    blocking, or ``False`` when no matching barrier was held. Raises :class:`FabricError`
    (explicitly noting the lease was released while barrier override failed or is indeterminate)
    if inspecting the barrier fails, its identity metadata is unreadable, writing the override
    marker fails, or the barrier still blocks acquisition afterward.
    """
    if not released_lease_ids:
        return False
    prepared_by_id: dict[str, _PendingBarrierOverride] = {p.lease_id: p for p in prepared_intents}
    checked_keys: set[str] = set()
    overridden = False
    indeterminate = False
    failures: list[str] = []
    failed_lease_ids: set[str] = set()
    for res in resources:
        if not res:
            continue
        canon_key = canonical_simlock_resource_key(res)
        if canon_key in checked_keys:
            continue
        checked_keys.add(canon_key)
        try:
            info = _get_held_cooling_barrier_info_locked(leases_dir, canon_key, include_broken=True)
        except FabricError as exc:
            indeterminate = True
            failures.append(f"{canon_key}: {exc}")
            prep_ids = {p.lease_id for p in prepared_intents if p.canon_key == canon_key}
            failed_lease_ids.update(prep_ids or released_lease_ids)
            continue
        if info is None:
            for p in prepared_intents:
                if p.canon_key == canon_key:
                    _clear_pending_barrier_override(
                        leases_dir, p.lease_id, only_token=p.barrier_token
                    )
            continue
        if info.lease_id is None:
            indeterminate = True
            failures.append(
                f"{canon_key}: held cooling barrier metadata is unreadable or missing lease_id"
            )
            prep_ids = {p.lease_id for p in prepared_intents if p.canon_key == canon_key}
            failed_lease_ids.update(prep_ids or released_lease_ids)
            continue
        if info.lease_id in released_lease_ids:
            did_override, is_indet, fail_msg = _apply_barrier_override_for_info_locked(
                leases_dir,
                canon_key,
                info,
                lease_id=info.lease_id,
            )
            if did_override:
                overridden = True
            else:
                if is_indet:
                    indeterminate = True
                if fail_msg is not None:
                    failures.append(fail_msg)
                failed_lease_ids.add(info.lease_id)
                existing_prep = prepared_by_id.get(info.lease_id)
                if existing_prep is None or not _pending_override_matches_barrier(
                    existing_prep, info
                ):
                    with contextlib.suppress(OSError, SimboxError):
                        _persist_pending_barrier_override_strict_locked(
                            leases_dir,
                            _PendingBarrierOverride(
                                canon_key=canon_key,
                                lease_id=info.lease_id,
                                op_id=info.op_id,
                                barrier_token=info.barrier_token,
                                ino_key=info.ino_key,
                                recorded_at_ns=time.time_ns(),
                            ),
                        )
        else:
            for p in prepared_intents:
                if p.canon_key == canon_key and p.lease_id != info.lease_id:
                    _clear_pending_barrier_override(
                        leases_dir, p.lease_id, only_token=p.barrier_token
                    )
    if failures:
        _raise_barrier_override_failure(
            clean_resource,
            released_lease_ids,
            failures,
            indeterminate=indeterminate,
            retry_lease_ids=failed_lease_ids,
        )
    return overridden


def _try_retry_forced_barrier_override_locked(
    leases_dir: Path,
    clean_resource: str,
    clean_lease_id: str,
    *,
    now: datetime,
    clean_owner: str | None = None,
) -> dict[str, Any] | None:
    """Complete a previously failed forced barrier override for ``clean_lease_id`` if still held.

    Matches strictly against the exact barrier instance recorded on the failed forced release so a
    stale retry can never override a replacement cooling barrier. Distinguishes a genuinely
    unlocked barrier from a held barrier hidden by an unsynced override marker so durability is
    always confirmed before clearing the retry intent.
    """
    pending = _load_pending_barrier_override_locked(leases_dir, clean_lease_id)
    if pending is None:
        return None
    canon_key = canonical_simlock_resource_key(clean_resource)
    # Match either the requested resource key or the recorded key if they alias the same inode.
    probe_key = canon_key
    if pending.canon_key != canon_key:
        if _is_same_directory_entry_spelling(
            _cooling_barrier_path(leases_dir, canon_key),
            _cooling_barrier_path(leases_dir, pending.canon_key),
        ):
            probe_key = pending.canon_key
        else:
            return None
    if _is_released_tombstone_present(leases_dir, clean_lease_id):
        try:
            _write_released_tombstone_locked(leases_dir, clean_lease_id, rollback_on_error=False)
        except OSError as tomb_exc:
            raise FabricError(
                f"Failed to confirm durable retirement of simlock lease {clean_lease_id!r} "
                f"before overriding cooling barrier: {tomb_exc}",
                hint="Verify storage health/permissions and retry.",
            ) from tomb_exc
    elif pending.canon_key != canon_key:
        # CodeRabbit R45 #1: On case-insensitive volumes, a differently cased retry (e.g.
        # 'pixel9' for 'Pixel9') excludes the recorded guard from its own scan because the
        # stored resource differs. Verify the guard is actually absent under its recorded
        # resource key before applying the override.
        _rec_canon, rec_matches = _find_matching_simlock_lease_files_locked(
            leases_dir, pending.canon_key, now
        )
        if any(ml is not None and ml.lease_id == clean_lease_id for _mp, ml in rec_matches):
            return None
    try:
        info = _get_held_cooling_barrier_info_locked(leases_dir, probe_key, include_broken=True)
    except FabricError as exc:
        _raise_barrier_override_failure(
            clean_resource,
            {clean_lease_id},
            [f"{probe_key}: {exc}"],
            indeterminate=True,
            retry_lease_ids={clean_lease_id},
        )
    if info is None:
        _clear_pending_barrier_override(
            leases_dir, clean_lease_id, only_token=pending.barrier_token
        )
        return None
    if info.lease_id is None:
        _raise_barrier_override_failure(
            clean_resource,
            {clean_lease_id},
            [f"{probe_key}: held cooling barrier metadata is unreadable or missing lease_id"],
            indeterminate=True,
            retry_lease_ids={clean_lease_id},
        )
    if not _pending_override_matches_barrier(pending, info):
        _clear_pending_barrier_override(
            leases_dir, clean_lease_id, only_token=pending.barrier_token
        )
        return None
    did_override, is_indet, fail_msg = _apply_barrier_override_for_info_locked(
        leases_dir,
        probe_key,
        info,
        lease_id=clean_lease_id,
    )
    if not did_override:
        _raise_barrier_override_failure(
            clean_resource,
            {clean_lease_id},
            [fail_msg or f"{probe_key} ({clean_lease_id}): override failed"],
            indeterminate=is_indet,
            retry_lease_ids={clean_lease_id},
        )
    return {
        "ok": True,
        "released": True,
        "resource": clean_resource,
        "lease_id": clean_lease_id,
        "owner": clean_owner or "",
        "backend_mode": "builtin",
        "cooling_barrier_overridden": True,
        "detail": (
            f"Completed forced cooling barrier override for retired simlock lease "
            f"{clean_lease_id} on {clean_resource}."
        ),
    }


def _try_retry_resource_forced_barrier_override_locked(
    leases_dir: Path,
    clean_resource: str,
    resources: Sequence[str],
    *,
    now: datetime,
    present_lease_ids: set[str] | frozenset[str] = frozenset(),
    clean_owner: str | None = None,
) -> dict[str, Any] | None:
    """Resume any verified pending forced barrier override on a resource-wide forced release.

    Called after a successful full directory scan under ``_simlock_dir_lock``; resumes recovery
    only when a held barrier's lease ID is absent from ``present_lease_ids`` (proven retired).
    Unlocked barriers remain a no-op, while a held barrier whose lease identity cannot be read
    raises a retryable :class:`FabricError` instead of falling through as a successful no-op.
    """
    checked_keys: set[str] = set()
    resumed_result: dict[str, Any] | None = None
    for res in resources:
        if not res:
            continue
        canon_key = canonical_simlock_resource_key(res)
        if canon_key in checked_keys:
            continue
        checked_keys.add(canon_key)
        info = _get_held_cooling_barrier_info_locked(leases_dir, canon_key, include_broken=True)
        if info is None:
            continue
        if info.lease_id is None:
            raise FabricError(
                f"Cooling barrier for {clean_resource!r} is still held and its lease identity "
                "cannot be verified (indeterminate): held cooling barrier metadata is unreadable "
                "or missing lease_id",
                hint=(
                    "Re-check barrier/lease state and wait for the in-flight cooling stop to "
                    "complete or restore barrier metadata before retrying."
                ),
            )
        if info.lease_id in present_lease_ids:
            continue
        retry_res = _try_retry_forced_barrier_override_locked(
            leases_dir,
            clean_resource,
            info.lease_id,
            now=now,
            clean_owner=clean_owner,
        )
        if retry_res is not None:
            resumed_result = retry_res
    return resumed_result


class SimlockCoolingBarrier:
    """Process- and flock-scoped in-flight cooling barrier for simlock resources.

    Prevents any new simlock or warm-pool lease grant while a backend cooling stop is still
    running, even if the periodic cooling guard lease TTL lapses mid-stop. Automatically released
    on :meth:`release` or OS process termination (via kernel ``flock`` cleanup).
    """

    def __init__(self, handles: Sequence[tuple[int, tuple[int, int], Path, str, str, str]]) -> None:
        self._handles: list[tuple[int, tuple[int, int], Path, str, str, str]] = list(handles)
        self._lock = threading.Lock()

    def release(self) -> None:
        """Idempotently release all held cooling barrier locks."""
        with self._lock:
            handles = self._handles
            self._handles = []
        for fd, ino_key, leases_dir, _op_id, lease_id, barrier_token in reversed(handles):
            # CodeRabbit R43 #2 & R44 #1: Clean up this barrier's override marker and token-matched
            # pending intent BEFORE releasing flock, and always remove the active entry, unlock,
            # and close in a finally block so corrupt metadata can never leave a cooling lock held.
            try:
                if lease_id:
                    with contextlib.suppress(OSError):
                        _cooling_barrier_broken_path(leases_dir, lease_id).unlink(missing_ok=True)
                    _clear_pending_barrier_override(leases_dir, lease_id, only_token=barrier_token)
            finally:
                with _ACTIVE_COOL_BARRIERS_LOCK:
                    cur_entry = _ACTIVE_COOL_BARRIERS.get(ino_key)
                    if cur_entry is not None and cur_entry[2] == barrier_token:
                        _ACTIVE_COOL_BARRIERS.pop(ino_key, None)
                with contextlib.suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
                with contextlib.suppress(OSError):
                    os.close(fd)

    def __enter__(self) -> SimlockCoolingBarrier:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.release()


def _get_held_cooling_barrier_info_locked(
    leases_dir: Path,
    canonical_key: str,
    *,
    include_broken: bool = False,
) -> _HeldCoolingBarrierInfo | None:
    """Return held barrier metadata if a cooling barrier is held, else ``None``.

    Must be called while holding ``_simlock_dir_lock(leases_dir)``. Fails closed (raises
    :class:`FabricError`) on unexpected I/O or non-regular lock file errors. When another process
    holds the lock and its metadata cannot be read or lacks a valid ``lease_id``, returns a
    :class:`_HeldCoolingBarrierInfo` with ``lease_id=None`` so force-override treats it as
    indeterminate rather than skippable. When ``include_broken=False`` (default), a barrier with
    a visible force-broken override marker returns ``None``; set ``include_broken=True`` to
    distinguish an unlocked barrier from a still-held barrier with an unsynced override marker.
    """
    barrier_path = _cooling_barrier_path(leases_dir, canonical_key)
    try:
        st = os.lstat(barrier_path)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise FabricError(
            f"Failed to inspect cooling barrier for {canonical_key!r}: {exc}",
            hint="Verify storage health/permissions and retry.",
        ) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise FabricError(
            f"Refusing non-regular cooling barrier file at {barrier_path}",
            hint="Remove the unexpected non-regular entry in the simlock leases directory.",
        )
    ino_key = (st.st_dev, st.st_ino)
    with _ACTIVE_COOL_BARRIERS_LOCK:
        mem_info = _ACTIVE_COOL_BARRIERS.get(ino_key)
    if mem_info is not None:
        mem_op_id, mem_lease_id, mem_token, mem_created_ns = mem_info
        if (
            not include_broken
            and mem_lease_id
            and _is_barrier_force_broken(leases_dir, mem_lease_id)
        ):
            return None
        return _HeldCoolingBarrierInfo(
            op_id=mem_op_id,
            lease_id=mem_lease_id or None,
            barrier_token=mem_token,
            ino_key=ino_key,
            created_ns=mem_created_ns,
        )
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(barrier_path, open_flags)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise FabricError(
            f"Failed to open cooling barrier for {canonical_key!r}: {exc}",
            hint="Verify storage health/permissions and retry.",
        ) from exc
    try:
        fd_st = os.fstat(fd)
        if not stat.S_ISREG(fd_st.st_mode):
            raise FabricError(
                f"Refusing non-regular cooling barrier file at {barrier_path}",
                hint="Remove the unexpected non-regular entry in the simlock leases directory.",
            )
        fd_ino_key = (fd_st.st_dev, fd_st.st_ino)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                op_id = ""
                lease_id: str | None = None
                barrier_token: str | None = None
                created_ns: int | None = None
                try:
                    chunks: list[bytes] = []
                    remaining = _COOLING_BARRIER_METADATA_MAX_BYTES
                    while remaining > 0:
                        chunk = os.read(fd, remaining)
                        if not chunk:
                            break
                        chunks.append(chunk)
                        remaining -= len(chunk)
                    raw = b"".join(chunks)
                    parsed = strict_json_loads(raw.decode("utf-8"))
                    if isinstance(parsed, Mapping):
                        raw_op = parsed.get("op_id")
                        raw_lid = parsed.get("lease_id")
                        raw_tok = parsed.get("barrier_token")
                        raw_cns = parsed.get("created_ns")
                        if isinstance(raw_op, str):
                            op_id = raw_op
                        if isinstance(raw_lid, str) and raw_lid:
                            lease_id = raw_lid
                        if isinstance(raw_tok, str) and raw_tok:
                            barrier_token = raw_tok
                        if isinstance(raw_cns, int) and not isinstance(raw_cns, bool):
                            created_ns = raw_cns
                except (OSError, UnicodeDecodeError, ValueError, OverflowError, RecursionError):
                    lease_id = None
                if (
                    not include_broken
                    and lease_id is not None
                    and _is_barrier_force_broken(leases_dir, lease_id)
                ):
                    return None
                return _HeldCoolingBarrierInfo(
                    op_id=op_id,
                    lease_id=lease_id,
                    barrier_token=barrier_token,
                    ino_key=fd_ino_key,
                    created_ns=created_ns,
                )
            raise FabricError(
                f"Failed to probe cooling barrier for {canonical_key!r}: {exc}",
                hint="Verify filesystem flock support/permissions and retry.",
            ) from exc
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        return None
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def _is_cooling_barrier_held_locked(leases_dir: Path, canonical_key: str) -> bool:
    """Return True if an unbroken in-flight cooling barrier is held for ``canonical_key``."""
    return _get_held_cooling_barrier_info_locked(leases_dir, canonical_key) is not None


def _assert_cooling_barrier_free_locked(
    leases_dir: Path,
    clean_resource: str,
    *,
    extra_resources: Sequence[str] = (),
) -> None:
    """Raise :class:`FabricError` if ``clean_resource`` or an alias spelling has an active stop."""
    checked_keys: set[str] = set()
    for res in (clean_resource, *extra_resources):
        if not res:
            continue
        try:
            canon_key = canonical_simlock_resource_key(res)
            validate_fabric_slug(canon_key, "resource")
        except FabricError:
            continue
        if canon_key in checked_keys:
            continue
        checked_keys.add(canon_key)
        if _is_cooling_barrier_held_locked(leases_dir, canon_key):
            raise FabricError(
                f"Resource {clean_resource!r} has an in-flight cooling stop; "
                "retry after stop completes.",
                hint="Wait for the active cool operation to finish before acquiring this resource.",
            )


def _verify_expected_cooling_guards_locked(
    leases_dir: Path,
    canon_entries: Sequence[tuple[str, str]],
    *,
    expected_owner: str,
    canon_lease_ids: Mapping[str, str],
) -> None:
    """Verify every expected cooling guard is still active and exclusively owned under lock."""
    clean_expected_owner = validate_fabric_slug(expected_owner, "expected_owner")
    verify_now = datetime.now(UTC)
    for orig_res, key in canon_entries:
        expected_lid = canon_lease_ids.get(key, "")
        if not expected_lid:
            raise FabricError(
                f"Missing expected cooling guard lease_id for {orig_res!r}; refusing to install "
                "cooling barrier.",
                hint="Pass lease_ids for every guarded resource when verifying guard ownership.",
            )
        _canon_file, cur_matches = _find_matching_simlock_lease_files_locked(
            leases_dir, orig_res, verify_now
        )
        active_cur = [ml for _mp, ml in cur_matches if ml is not None and ml.active]
        if not active_cur or any(
            ml.backend_mode != "builtin"
            or ml.lease_id != expected_lid
            or ml.owner != clean_expected_owner
            for ml in active_cur
        ):
            raise FabricError(
                f"Cooling guard {expected_lid!r} for {orig_res!r} is missing, expired, or "
                "replaced; refusing to install cooling barrier.",
                hint="Retry cooling once the conflicting owner releases the device.",
            )


def acquire_simlock_cooling_barrier(
    paths: SimboxPaths,
    resources: Sequence[str],
    *,
    op_id: str | None = None,
    lease_ids: Mapping[str, str] | None = None,
    expected_owner: str | None = None,
    timeout_seconds: float = 10.0,
) -> SimlockCoolingBarrier:
    """Acquire non-blocking exclusive in-flight cooling barriers for ``resources``.

    When ``expected_owner`` is provided, validates that every resource still has an active
    built-in simlock lease matching ``(expected_owner, lease_ids[resource])`` while holding the
    same simlock registry lock used to install the barriers, aborting before any barrier is
    installed if any guard is missing, expired, or replaced.
    """
    clean_timeout = validate_mesh_timeout(timeout_seconds, field_name="timeout_seconds")
    clean_op_id = op_id if isinstance(op_id, str) else ""
    canon_lease_ids: dict[str, str] = {}
    if lease_ids is not None:
        for raw_res, raw_lid in lease_ids.items():
            if isinstance(raw_res, str) and isinstance(raw_lid, str):
                canon_lease_ids[canonical_simlock_resource_key(raw_res)] = raw_lid
    canon_entries: list[tuple[str, str]] = []
    seen: set[str] = set()
    for res in resources:
        clean_res, is_slug = _validate_simlock_resource(res)
        if not is_slug:
            raise FabricError(
                f"Cooling barrier resource must be a valid fabric slug, got {clean_res!r}"
            )
        key = canonical_simlock_resource_key(clean_res)
        if key not in seen:
            seen.add(key)
            canon_entries.append((clean_res, key))
    canon_entries.sort(key=lambda item: item[1])
    if not canon_entries:
        return SimlockCoolingBarrier(())

    # Validate encoded metadata length before creating/locking any barrier files.
    for _orig_res, key in canon_entries:
        lid = canon_lease_ids.get(key, "")
        probe_payload = json.dumps(
            {
                "op_id": clean_op_id,
                "lease_id": lid,
                "barrier_token": "0" * 24,
                "created_ns": time.time_ns(),
            }
        ).encode("utf-8")
        if len(probe_payload) > _COOLING_BARRIER_METADATA_MAX_BYTES:
            raise FabricError(
                f"Cooling barrier metadata for {key!r} exceeds "
                f"{_COOLING_BARRIER_METADATA_MAX_BYTES} bytes ({len(probe_payload)} bytes)",
                hint="Pass a shorter op_id when acquiring a cooling barrier.",
            )

    leases_dir = _simlock_leases_dir(paths)
    acquired: list[tuple[int, tuple[int, int], Path, str, str, str]] = []
    acquired_inos: set[tuple[int, int]] = set()
    open_flags = (
        os.O_RDWR
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        with _simlock_dir_lock(leases_dir, timeout_seconds=clean_timeout):
            if expected_owner is not None:
                _verify_expected_cooling_guards_locked(
                    leases_dir,
                    canon_entries,
                    expected_owner=expected_owner,
                    canon_lease_ids=canon_lease_ids,
                )
            prepared_barriers: list[tuple[str, str, str, int, bytes]] = []
            for _orig_res, key in canon_entries:
                lid = canon_lease_ids.get(key, "")
                barrier_token = secrets.token_hex(12)
                created_ns = time.time_ns()
                payload = json.dumps(
                    {
                        "op_id": clean_op_id,
                        "lease_id": lid,
                        "barrier_token": barrier_token,
                        "created_ns": created_ns,
                    }
                ).encode("utf-8")
                if len(payload) > _COOLING_BARRIER_METADATA_MAX_BYTES:
                    raise FabricError(
                        f"Cooling barrier metadata for {key!r} exceeds "
                        f"{_COOLING_BARRIER_METADATA_MAX_BYTES} bytes ({len(payload)} bytes)",
                        hint="Pass a shorter op_id when acquiring a cooling barrier.",
                    )
                prepared_barriers.append((key, lid, barrier_token, created_ns, payload))
            for key, lid, barrier_token, created_ns, payload in prepared_barriers:
                barrier_path = _cooling_barrier_path(leases_dir, key)
                try:
                    fd = os.open(barrier_path, open_flags, 0o600)
                except OSError as exc:
                    raise FabricError(
                        f"Failed to create cooling barrier for {key!r}: {exc}",
                        hint="Verify storage health/permissions and retry.",
                    ) from exc
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        raise FabricError(
                            f"Refusing non-regular cooling barrier file at {barrier_path}"
                        )
                    ino_key = (st.st_dev, st.st_ino)
                    if ino_key in acquired_inos:
                        os.close(fd)
                        continue
                    with _ACTIVE_COOL_BARRIERS_LOCK:
                        if ino_key in _ACTIVE_COOL_BARRIERS:
                            raise FabricError(
                                f"Resource {key!r} already has an in-flight cooling stop.",
                                hint="Wait for the active cool operation to finish.",
                            )
                    os.fchmod(fd, 0o600)
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except OSError as exc:
                        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                            raise FabricError(
                                f"Resource {key!r} already has an in-flight cooling stop.",
                                hint="Wait for the active cool operation to finish.",
                            ) from exc
                        raise FabricError(
                            f"Failed to lock cooling barrier for {key!r}: {exc}",
                            hint="Verify filesystem flock support/permissions and retry.",
                        ) from exc
                    os.ftruncate(fd, 0)
                    os.lseek(fd, 0, os.SEEK_SET)
                    written = 0
                    while written < len(payload):
                        written += os.write(fd, payload[written:])
                    if lid:
                        with contextlib.suppress(OSError):
                            _cooling_barrier_broken_path(leases_dir, lid).unlink(missing_ok=True)
                        _clear_pending_barrier_override(leases_dir, lid)
                except BaseException:
                    with contextlib.suppress(OSError):
                        os.close(fd)
                    raise
                with _ACTIVE_COOL_BARRIERS_LOCK:
                    _ACTIVE_COOL_BARRIERS[ino_key] = (
                        clean_op_id,
                        lid,
                        barrier_token,
                        created_ns,
                    )
                acquired_inos.add(ino_key)
                acquired.append((fd, ino_key, leases_dir, clean_op_id, lid, barrier_token))
    except BaseException:
        SimlockCoolingBarrier(acquired).release()
        raise
    return SimlockCoolingBarrier(acquired)


def find_held_simlock_cooling_barriers(
    paths: SimboxPaths,
    resources: Sequence[str],
    *,
    timeout_seconds: float = 10.0,
) -> dict[str, str]:
    """Return mapping ``{resource: op_id}`` for resources with an active cooling barrier."""
    clean_timeout = validate_mesh_timeout(timeout_seconds, field_name="timeout_seconds")
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for res in resources:
        try:
            clean_res, is_slug = _validate_simlock_resource(res)
        except FabricError:
            continue
        if not is_slug:
            continue
        key = canonical_simlock_resource_key(clean_res)
        if key not in seen:
            seen.add(key)
            pairs.append((clean_res, key))
    if not pairs:
        return {}
    leases_dir = paths.home / "interop" / "leases"
    if not leases_dir.exists() and not leases_dir.is_symlink():
        return {}
    leases_dir = _simlock_leases_dir(paths)
    held: dict[str, str] = {}
    with _simlock_dir_lock(leases_dir, timeout_seconds=clean_timeout):
        for orig, key in pairs:
            info = _get_held_cooling_barrier_info_locked(leases_dir, key)
            if info is not None:
                held[orig] = info.op_id
    return held


def is_simlock_cooling_barrier_held(
    paths: SimboxPaths,
    resource: str,
    *,
    timeout_seconds: float = 10.0,
) -> bool:
    """Return True if ``resource`` currently has an unbroken in-flight cooling barrier held."""
    return bool(
        find_held_simlock_cooling_barriers(paths, (resource,), timeout_seconds=timeout_seconds)
    )


class _TombstoneWriteError(OSError):
    """Structured error raised when writing/syncing a released-lease tombstone fails."""

    def __init__(
        self,
        cause: OSError,
        *,
        rollback_confirmed: bool,
        tombstone_removed: bool,
    ) -> None:
        super().__init__(cause.errno, str(cause))
        self.rollback_confirmed = rollback_confirmed
        self.tombstone_removed = tombstone_removed


def _released_tombstone_path(leases_dir: Path, lease_id: str) -> Path:
    digest = hashlib.sha256(lease_id.encode("utf-8")).hexdigest()[:24]
    return leases_dir / f".released-{digest}"


def _is_released_tombstone_present(leases_dir: Path, lease_id: str) -> bool:
    """Return True if a regular non-symlink retirement tombstone exists for ``lease_id``."""
    if not lease_id:
        return False
    tomb = _released_tombstone_path(leases_dir, lease_id)
    try:
        st = os.lstat(tomb)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode)


def _fsync_dir_strict(directory: Path) -> None:
    """Sync ``directory`` to disk and propagate any open or ``fsync`` ``OSError``."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    dir_fd = os.open(directory, flags)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _write_released_tombstone_locked(
    leases_dir: Path,
    lease_id: str,
    *,
    rollback_on_error: bool = False,
) -> None:
    """Persist an ID-scoped ``0o600`` tombstone to purge surviving duplicates of ``lease_id``.

    When ``rollback_on_error`` is True and syncing fails after creating/touching the tombstone,
    attempts to unlink a newly created marker and strictly sync ``leases_dir``, raising
    :class:`_TombstoneWriteError` indicating whether rollback durability was confirmed.
    """
    tomb = _released_tombstone_path(leases_dir, lease_id)
    base_flags = (
        os.O_WRONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    created_new = False
    try:
        tomb_fd = os.open(tomb, base_flags | os.O_CREAT | os.O_EXCL, 0o600)
        created_new = True
    except FileExistsError:
        tomb_fd = os.open(tomb, base_flags, 0o600)
        created_new = False
    try:
        try:
            if not stat.S_ISREG(os.fstat(tomb_fd).st_mode):
                raise OSError(errno.EINVAL, f"Non-regular tombstone path: {tomb}")
            os.fchmod(tomb_fd, 0o600)
            os.fsync(tomb_fd)
        finally:
            os.close(tomb_fd)
        _fsync_dir_strict(leases_dir)
    except OSError as exc:
        if not rollback_on_error:
            raise
        tombstone_removed = False
        rollback_confirmed = False
        if created_new:
            try:
                tomb.unlink(missing_ok=True)
                tombstone_removed = True
            except OSError:
                tombstone_removed = False
            if tombstone_removed:
                try:
                    _fsync_dir_strict(leases_dir)
                    rollback_confirmed = True
                except OSError:
                    rollback_confirmed = False
        raise _TombstoneWriteError(
            exc,
            rollback_confirmed=rollback_confirmed,
            tombstone_removed=tombstone_removed,
        ) from exc


def _validate_expected_lease_id(
    expected_lease_id: str | None,
    *,
    prefer_builtin: bool,
    reentrant: bool,
) -> str | None:
    """Validate optional ``expected_lease_id`` for strict built-in lease renewal."""
    if expected_lease_id is None:
        return None
    if not isinstance(expected_lease_id, str) or not _LEASE_ID_RE.match(expected_lease_id):
        raise FabricError(f"Invalid expected_lease_id {expected_lease_id!r}")
    if not prefer_builtin or not reentrant:
        raise FabricError(
            "expected_lease_id requires prefer_builtin=True and reentrant=True",
            hint="Use prefer_builtin=True and reentrant=True when renewing a specific lease ID.",
        )
    return expected_lease_id


def _retire_superseded_alternates_before_publish_locked(
    leases_dir: Path,
    canonical_file: Path,
    matches: Sequence[tuple[Path, SimlockLease | None]],
    *,
    published_lease_id: str,
) -> set[str]:
    """Ensure expired alternate copies of superseded lease IDs are removed or tombstoned first.

    Runs BEFORE publishing ``canonical_file`` with a different ``published_lease_id`` so an old
    superseded alternate copy (e.g. carrying an older longer deadline) can never reactivate if
    post-write cleanup fails or crashes. If retirement fails, raises retryable :class:`FabricError`
    while keeping the prior canonical record untouched. Same-ID renewals skip pre-write retirement
    because ``canonical_file`` remains authoritative for that lease ID.
    """
    tombstoned_ids: set[str] = set()
    unlinked_ids: set[str] = set()
    for alt_path, alt_lease in matches:
        if alt_path == canonical_file or alt_lease is None:
            continue
        if alt_lease.lease_id == published_lease_id:
            continue
        if _is_distinct_lstat_file(alt_path, canonical_file):
            try:
                alt_path.unlink(missing_ok=True)
                unlinked_ids.add(alt_lease.lease_id)
                continue
            except OSError:
                pass
        if _is_same_directory_entry_spelling(alt_path, canonical_file):
            continue
        try:
            _write_released_tombstone_locked(leases_dir, alt_lease.lease_id)
            tombstoned_ids.add(alt_lease.lease_id)
        except OSError as exc:
            raise FabricError(
                f"Failed to retire superseded simlock lease {alt_lease.lease_id!r} before "
                f"publishing {published_lease_id!r}: {exc}",
                hint="Verify storage health/permissions and retry.",
            ) from exc
    try:
        _fsync_dir_strict(leases_dir)
    except OSError as sync_exc:
        pending_ids = sorted(unlinked_ids - tombstoned_ids)
        if not pending_ids:
            raise FabricError(
                f"Failed to sync simlock leases directory before publishing "
                f"{published_lease_id!r}: {sync_exc}",
                hint="Verify storage health/permissions and retry.",
            ) from sync_exc
        for old_id in pending_ids:
            try:
                _write_released_tombstone_locked(leases_dir, old_id)
                tombstoned_ids.add(old_id)
            except OSError as tomb_exc:
                raise FabricError(
                    f"Failed to retire superseded simlock lease {old_id!r} after directory "
                    f"sync error ({sync_exc}): {tomb_exc}",
                    hint="Verify storage health/permissions and retry.",
                ) from tomb_exc
    return tombstoned_ids


def _cleanup_alternate_lease_files_locked(
    leases_dir: Path,
    canonical_file: Path,
    matches: Sequence[tuple[Path, SimlockLease | None]],
    *,
    published_lease_id: str,
    tombstoned_ids: set[str] | frozenset[str] = frozenset(),
) -> None:
    """Remove distinct non-canonical legacy lease files after publishing ``canonical_file``.

    Uses :func:`_is_distinct_lstat_file` so an ``lstat`` failure can never unlink the freshly
    published canonical entry on a case-insensitive filesystem. Cleans up any pre-publish
    migration tombstone ONLY after a strict directory sync confirms the alternate's deletion.
    """
    removed_alt = False
    for alt_path, _alt_lease in matches:
        if alt_path == canonical_file:
            continue
        if _is_distinct_lstat_file(alt_path, canonical_file):
            with contextlib.suppress(OSError):
                alt_path.unlink(missing_ok=True)
                removed_alt = True
    if removed_alt or tombstoned_ids:
        dir_synced = False
        try:
            _fsync_dir_strict(leases_dir)
            dir_synced = True
        except OSError:
            dir_synced = False
        if dir_synced:
            for old_id in sorted(set(tombstoned_ids)):
                if old_id != published_lease_id and not _any_other_lease_file_has_id(
                    leases_dir, old_id, exclude=canonical_file
                ):
                    with contextlib.suppress(OSError):
                        _released_tombstone_path(leases_dir, old_id).unlink(missing_ok=True)
                        _fsync_dir_strict(leases_dir)


def _unlink_released_lease_files_locked(
    leases_dir: Path,
    canonical_file: Path,
    matched_entries: Sequence[tuple[Path, SimlockLease]],
    *,
    stale_unparsed: Sequence[Path] = (),
) -> None:
    """Unlink alternate lease copies BEFORE removing the authoritative canonical record.

    Removes confirmed distinct-inode duplicates first and syncs the directory before touching
    same-inode aliases (hard links or case-insensitive spellings) or ``canonical_file`` itself.
    This preserves ``canonical_file`` (and its authoritative shorter renewal deadline) if
    unlinking or syncing any older duplicate fails.
    """
    distinct_alt_paths: list[Path] = []
    other_non_canon_paths: list[Path] = []
    exact_canon_paths: list[Path] = []
    seen: set[Path] = set()
    for path in [*(mp for mp, _ml in matched_entries), *stale_unparsed]:
        if path in seen:
            continue
        seen.add(path)
        if path == canonical_file or _is_same_directory_entry_spelling(path, canonical_file):
            exact_canon_paths.append(path)
        elif _is_distinct_lstat_file(path, canonical_file):
            distinct_alt_paths.append(path)
        else:
            other_non_canon_paths.append(path)

    for alt_path in distinct_alt_paths:
        alt_path.unlink(missing_ok=True)
    if other_non_canon_paths:
        _fsync_dir_strict(leases_dir)
        for other_path in other_non_canon_paths:
            other_path.unlink(missing_ok=True)
    if exact_canon_paths:
        _fsync_dir_strict(leases_dir)
        for canon_path in exact_canon_paths:
            canon_path.unlink(missing_ok=True)
    with contextlib.suppress(OSError):
        fsync_dir(leases_dir)


def _any_other_lease_file_has_id(leases_dir: Path, lease_id: str, *, exclude: Path) -> bool:
    """Return True if another regular JSON file in ``leases_dir`` carries ``lease_id``.

    Fails safe (returns ``True``) on transient ``OSError`` so a released tombstone is never
    prematurely removed while a duplicate local record for the same ``lease_id`` still exists.
    """
    try:
        entries = list(leases_dir.iterdir())
    except OSError:
        return True
    for entry in entries:
        if entry == exclude or not entry.name.endswith(".json"):
            continue
        if _same_lstat_file(entry, exclude):
            continue
        try:
            if not entry.is_file() or entry.is_symlink():
                continue
            raw = read_bounded_regular_bytes(entry, MAX_SIMLOCK_LEASE_BYTES)
        except FileNotFoundError:
            continue
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EINVAL, errno.EFBIG):
                continue
            return True
        except SimboxError:
            continue
        try:
            data = strict_json_loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, OverflowError, RecursionError):
            continue
        if isinstance(data, Mapping) and data.get("lease_id") == lease_id:
            return True
    return False


def _read_lease_file_status(
    lease_path: Path, now: datetime
) -> tuple[Literal["ok", "absent", "corrupt", "io_error"], SimlockLease | None, str | None]:
    """Read a simlock lease file, distinguishing absent, confirmed corrupt, and I/O errors."""
    try:
        st = os.lstat(lease_path)
    except FileNotFoundError:
        return ("absent", None, None)
    except OSError as exc:
        return ("io_error", None, str(exc))
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return ("absent", None, None)
    try:
        raw = read_bounded_regular_bytes(lease_path, MAX_SIMLOCK_LEASE_BYTES)
    except FileNotFoundError:
        return ("absent", None, None)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EINVAL, errno.EFBIG):
            return ("corrupt", None, None)
        return ("io_error", None, str(exc))
    except SimboxError:
        return ("corrupt", None, None)
    try:
        data = strict_json_loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, OverflowError, RecursionError):
        return ("corrupt", None, None)
    if not isinstance(data, Mapping):
        return ("corrupt", None, None)
    resource = data.get("resource")
    lease_id = data.get("lease_id")
    owner = data.get("owner")
    acquired_at = data.get("acquired_at")
    expires_at = data.get("expires_at")
    ttl = data.get("ttl_seconds")
    if not all(
        isinstance(x, str) and x for x in (resource, lease_id, owner, acquired_at, expires_at)
    ):
        return ("corrupt", None, None)
    if not isinstance(lease_id, str) or not _LEASE_ID_RE.match(lease_id):
        return ("corrupt", None, None)
    tomb = _released_tombstone_path(lease_path.parent, lease_id)
    if tomb.is_file() and not tomb.is_symlink():
        removed_and_synced = False
        try:
            lease_path.unlink(missing_ok=True)
            _fsync_dir_strict(lease_path.parent)
            removed_and_synced = True
        except OSError:
            removed_and_synced = False
        if removed_and_synced and not _any_other_lease_file_has_id(
            lease_path.parent, str(lease_id), exclude=lease_path
        ):
            with contextlib.suppress(OSError):
                tomb.unlink(missing_ok=True)
                _fsync_dir_strict(lease_path.parent)
        return ("absent", None, None)
    if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl < 1:
        return ("corrupt", None, None)
    exp_dt = _parse_iso_utc(str(expires_at))
    if exp_dt is None:
        return ("corrupt", None, None)
    pid_raw = data.get("pid")
    pid = pid_raw if isinstance(pid_raw, int) and not isinstance(pid_raw, bool) else None
    host_raw = data.get("hostname")
    hostname = host_raw if isinstance(host_raw, str) else None
    process_scoped = data.get("process_scoped") is True
    is_expired = exp_dt <= now or (process_scoped and _is_local_pid_dead(pid, hostname))
    lease = SimlockLease(
        lease_id=str(lease_id),
        resource=str(resource),
        owner=str(owner),
        acquired_at=str(acquired_at),
        expires_at=str(expires_at),
        ttl_seconds=ttl,
        backend_mode=str(data.get("backend_mode", "builtin")),
        pid=pid,
        hostname=hostname,
        process_scoped=process_scoped,
        active=not is_expired,
        expired=is_expired,
        detail="Expired or stale lease." if is_expired else "Active lease.",
    )
    return ("ok", lease, None)


def _read_lease_file(lease_path: Path, now: datetime) -> SimlockLease | None:
    _status, lease, _err = _read_lease_file_status(lease_path, now)
    return lease


@dataclass(frozen=True)
class _ExternalSimlockProbe:
    """Probed CLI compatibility result for an external ``simlock`` executable."""

    supported: bool
    adapter: str | None
    binary_path: str
    version: str | None = None
    supports_json: bool = False
    supports_timeout: bool = False
    supports_ttl: bool = False
    supports_duration: bool = False
    supports_detach: bool = False
    supports_device: bool = False
    supports_platform: bool = False
    warning: str | None = None


@dataclass(frozen=True)
class _ExternalSimlockLeaseInfo:
    """Parsed lease ID and optional granted deadline/TTL from external ``simlock lease``."""

    lease_id: str
    expires_at: datetime | None = None
    ttl_seconds: float | None = None
    invalid_deadline: bool = False


def _normalize_callstack_platform(raw_platform: object, label: str = "platform") -> str:
    if not isinstance(raw_platform, str) or not raw_platform.strip():
        raise FabricError(
            f"Invalid Callstack simlock {label} {raw_platform!r}",
            hint="Use 'ios' or 'android' (or pass --builtin for arbitrary resource slugs).",
        )
    norm = raw_platform.strip().lower()
    if norm in _CALLSTACK_APPLE_PLATFORMS:
        return "ios"
    if norm == "android":
        return "android"
    raise FabricError(
        f"Unsupported Callstack simlock {label} {raw_platform!r}; expected 'ios' or 'android'",
        hint="Pass --platform ios/android or use --builtin for arbitrary resource slugs.",
    )


def _validate_callstack_device_model(raw_model: object, label: str = "device_model") -> str:
    if not isinstance(raw_model, str):
        raise FabricError(f"{label} must be a string, got {type(raw_model).__name__}")
    cleaned = _validate_safe_arg(raw_model, label, max_len=128)
    if not cleaned.strip() or cleaned != cleaned.strip():
        raise FabricError(f"{label} must not be empty or have leading/trailing whitespace")
    if cleaned.startswith("-") or "/" in cleaned or "\\" in cleaned or ".." in cleaned:
        raise FabricError(f"Invalid Callstack simlock {label} {raw_model!r}")
    return cleaned


def _parse_explicit_callstack_resource(resource: str) -> tuple[str, str] | None:
    if ":" not in resource:
        return None
    prefix, raw_model = resource.split(":", 1)
    plat_key = prefix.strip().lower()
    if plat_key not in _CALLSTACK_APPLE_PLATFORMS and plat_key != "android":
        return None
    plat = _normalize_callstack_platform(plat_key, label="resource platform")
    model = _validate_callstack_device_model(raw_model, label="resource device model")
    return plat, model


def _validate_simlock_resource(resource: object) -> tuple[str, bool]:
    """Validate a simlock resource string, returning ``(clean_resource, is_slug)``."""
    if not isinstance(resource, str) or not resource:
        raise FabricError("resource must be a non-empty string")
    if "\x00" in resource or has_control_chars(resource) or has_surrogates(resource):
        raise FabricError("resource contains disallowed control or surrogate characters")
    if resource != resource.strip() or resource.startswith("-"):
        raise FabricError(f"Invalid resource {resource!r}")
    try:
        return validate_fabric_slug(resource, "resource"), True
    except FabricError:
        if _parse_explicit_callstack_resource(resource) is not None:
            return resource, False
        raise


def _resolve_callstack_simlock_target(
    resource: str,
    *,
    platform: str | None = None,
    device_model: str | None = None,
) -> tuple[str, str]:
    """Map a Simbox resource/preset or explicit target into Callstack ``(platform, device)``."""
    explicit_plat = _normalize_callstack_platform(platform) if platform is not None else None
    explicit_model = (
        _validate_callstack_device_model(device_model) if device_model is not None else None
    )

    parsed_explicit = _parse_explicit_callstack_resource(resource)
    if parsed_explicit is not None:
        res_plat, res_model = parsed_explicit
        if explicit_plat is not None and explicit_plat != res_plat:
            raise FabricError(
                f"Conflicting Callstack simlock platforms: resource specifies {res_plat!r}, "
                f"but platform={explicit_plat!r}"
            )
        if explicit_model is not None and explicit_model != res_model:
            raise FabricError(
                f"Conflicting Callstack simlock device models: resource specifies {res_model!r}, "
                f"but device_model={explicit_model!r}"
            )
        return res_plat, res_model

    if explicit_plat is not None and explicit_model is not None:
        return explicit_plat, explicit_model

    preset = resolve_native_device_preset(resource)
    if preset is None:
        norm_lower = resource.strip().lower()
        for cand in NATIVE_DEVICE_PRESETS:
            if cand.model.lower() == norm_lower:
                preset = cand
                break
    if preset is not None:
        preset_plat = _normalize_callstack_platform(preset.platform)
        if explicit_plat is not None and explicit_plat != preset_plat:
            raise FabricError(
                f"Preset {resource!r} targets {preset_plat!r}, conflicting with "
                f"platform={explicit_plat!r}"
            )
        return preset_plat, (explicit_model if explicit_model is not None else preset.model)

    raise FabricError(
        f"Cannot map simlock resource {resource!r} to a Callstack simlock platform and exact "
        "device model name",
        hint=(
            "Pass --builtin for arbitrary resource slugs, use a known device preset "
            "(e.g. 'iphone-18-pro'), use '<ios|android>:<Model Name>', or pass explicit "
            "--platform and --device-model."
        ),
    )


def _format_simlock_duration(seconds: int | float) -> str:
    """Format a positive duration with explicit Callstack unit suffix (``s`` or ``ms``)."""
    ms = max(1, round(float(seconds) * 1000.0))
    if ms >= 1000 and ms % 1000 == 0:
        return f"{ms // 1000}s"
    return f"{ms}ms"


def _parse_simlock_duration_value(raw: Any, *, default_unit: str = "s") -> float | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        try:
            num = float(raw)
        except OverflowError:
            return None
        if not math.isfinite(num) or num <= 0.0:
            return None
        return num / 1000.0 if default_unit == "ms" else num
    if isinstance(raw, str):
        match = _DURATION_TOKEN_RE.match(raw.strip())
        if match is None:
            return None
        try:
            num = float(match.group(1))
        except (OverflowError, ValueError):
            return None
        if not math.isfinite(num) or num <= 0.0:
            return None
        unit = (match.group(2) or default_unit).lower()
        if unit == "ms":
            return num / 1000.0
        if unit == "s":
            return num
        if unit == "m":
            return num * 60.0
        if unit == "h":
            return num * 3600.0
    return None


def _has_cli_flag(help_text: str, flag: str) -> bool:
    return re.search(rf"(?<![A-Za-z0-9-]){re.escape(flag)}(?![A-Za-z0-9-])", help_text) is not None


def _parse_simlock_deadline_value(raw: Any, *, epoch_unit: str = "auto") -> datetime | None:
    if isinstance(raw, bool):
        return None
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return None
        parsed_iso = _parse_iso_utc(stripped)
        if parsed_iso is not None:
            return parsed_iso
        if epoch_unit == "ms" and re.match(r"^[0-9]+(?:\.[0-9]+)?\Z", stripped):
            try:
                num = float(stripped)
            except (OverflowError, ValueError):
                return None
            if not math.isfinite(num):
                return None
            try:
                return datetime.fromtimestamp(num / 1000.0, tz=UTC)
            except (OverflowError, OSError, ValueError):
                return None
        return None
    if isinstance(raw, (int, float)):
        try:
            num = float(raw)
        except OverflowError:
            return None
        if not math.isfinite(num):
            return None
        if epoch_unit == "ms" or num >= 1e11:
            num /= 1000.0
        try:
            return datetime.fromtimestamp(num, tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
    return None


def _probe_external_simlock_cli(
    simlock_bin: str,
    *,
    timeout: float = 5.0,
    include_version: bool = False,
    require_detach: bool = True,
) -> _ExternalSimlockProbe:
    """Probe ``<simlock_bin> --help`` under ``LC_ALL=C`` to verify Callstack simlock CLI."""
    probe_timeout = min(max(timeout, 0.5), 5.0)
    try:
        proc = run_argv(
            [simlock_bin, "--help"],
            timeout=probe_timeout,
            c_locale=True,
            error_cls=FabricError,
        )
    except (SimboxError, OSError) as exc:
        return _ExternalSimlockProbe(
            supported=False,
            adapter=None,
            binary_path=simlock_bin,
            warning=sanitize_warning(
                f"Failed to probe external simlock CLI at {simlock_bin} ({exc}); "
                "using built-in flock lease manager."
            ),
        )
    if proc.returncode != 0:
        return _ExternalSimlockProbe(
            supported=False,
            adapter=None,
            binary_path=simlock_bin,
            warning=sanitize_warning(
                f"External simlock --help exited {proc.returncode} at {simlock_bin}; "
                "using built-in flock lease manager."
            ),
        )
    help_text = f"{proc.stdout or ''}\n{proc.stderr or ''}"
    has_lease = _SIMLOCK_SUBCMD_LEASE_RE.search(help_text) is not None
    has_release = _SIMLOCK_SUBCMD_RELEASE_RE.search(help_text) is not None
    if not (has_lease and has_release):
        return _ExternalSimlockProbe(
            supported=False,
            adapter=None,
            binary_path=simlock_bin,
            warning=sanitize_warning(
                f"External simlock CLI at {simlock_bin} does not advertise supported "
                "Callstack 'lease' and 'release' subcommands; using built-in flock lease manager."
            ),
        )
    flag_text = help_text
    if require_detach and not _has_cli_flag(flag_text, "--detach"):
        with contextlib.suppress(SimboxError, OSError):
            lease_help = run_argv(
                [simlock_bin, "lease", "--help"],
                timeout=probe_timeout,
                c_locale=True,
                error_cls=FabricError,
            )
            if lease_help.returncode == 0:
                flag_text = f"{flag_text}\n{lease_help.stdout or ''}\n{lease_help.stderr or ''}"
    supports_detach = _has_cli_flag(flag_text, "--detach")
    version = _probe_tool_version(simlock_bin) if include_version else None
    if require_detach and not supports_detach:
        return _ExternalSimlockProbe(
            supported=False,
            adapter="callstack-simlock",
            binary_path=simlock_bin,
            version=version,
            supports_json=_has_cli_flag(flag_text, "--json"),
            supports_timeout=_has_cli_flag(flag_text, "--timeout"),
            supports_ttl=_has_cli_flag(flag_text, "--ttl"),
            supports_duration=_has_cli_flag(flag_text, "--duration"),
            supports_detach=False,
            supports_device=_has_cli_flag(flag_text, "--device"),
            supports_platform=_has_cli_flag(flag_text, "--platform"),
            warning=sanitize_warning(
                f"External simlock CLI at {simlock_bin} does not advertise '--detach' "
                "required for one-shot lease acquisition; using built-in flock lease manager."
            ),
        )
    return _ExternalSimlockProbe(
        supported=True,
        adapter="callstack-simlock",
        binary_path=simlock_bin,
        version=version,
        supports_json=_has_cli_flag(flag_text, "--json"),
        supports_timeout=_has_cli_flag(flag_text, "--timeout"),
        supports_ttl=_has_cli_flag(flag_text, "--ttl"),
        supports_duration=_has_cli_flag(flag_text, "--duration"),
        supports_detach=supports_detach,
        supports_device=_has_cli_flag(flag_text, "--device"),
        supports_platform=_has_cli_flag(flag_text, "--platform"),
    )


def _is_explicit_deadline_value(raw: Any) -> bool:
    """Return True when a deadline field carries an explicit non-null, non-blank value."""
    if raw is None:
        return False
    return not (isinstance(raw, str) and not raw.strip())


def _extract_lease_metadata_from_mapping(
    sources: Sequence[Mapping[str, Any]],
) -> tuple[datetime | None, float | None, bool]:
    """Return ``(expires_at, ttl_seconds, invalid_deadline)`` from parsed JSON lease mappings."""
    for src in sources:
        for dl_key in ("ttlDeadline", "ttl_deadline"):
            if dl_key in src:
                raw_dl = src[dl_key]
                if not _is_explicit_deadline_value(raw_dl):
                    continue
                parsed_dl = _parse_simlock_deadline_value(raw_dl, epoch_unit="ms")
                if parsed_dl is not None:
                    return parsed_dl, None, False
                return None, None, True
    for src in sources:
        for exp_key in ("expiresAt", "expires_at", "deadline", "expiration", "expires"):
            if exp_key in src:
                raw_exp = src[exp_key]
                if not _is_explicit_deadline_value(raw_exp):
                    continue
                parsed_exp = _parse_simlock_deadline_value(raw_exp)
                if parsed_exp is not None:
                    return parsed_exp, None, False
                return None, None, True
    for src in sources:
        for ms_key in ("ttlMs", "ttl_ms", "durationMs", "duration_ms"):
            if ms_key in src:
                parsed_ttl = _parse_simlock_duration_value(src[ms_key], default_unit="ms")
                return None, parsed_ttl, parsed_ttl is None and src[ms_key] is not None
        for sec_key in (
            "ttlSeconds",
            "ttl_seconds",
            "durationSeconds",
            "duration_seconds",
            "ttl",
            "duration",
        ):
            if sec_key in src:
                parsed_ttl = _parse_simlock_duration_value(src[sec_key], default_unit="s")
                return None, parsed_ttl, parsed_ttl is None and src[sec_key] is not None
    return None, None, False


def _parse_external_simlock_lease_output(stdout: str) -> _ExternalSimlockLeaseInfo | None:
    """Extract lease ID and optional granted deadline/TTL from external ``simlock lease`` output."""
    text = stdout.strip()
    if not text:
        return None
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    json_candidates = [text]
    if len(lines) > 1:
        json_candidates.extend(reversed(lines))
    for blob in json_candidates:
        if not blob.startswith("{"):
            continue
        with contextlib.suppress(ValueError, RecursionError):
            parsed = strict_json_loads(blob)
            if isinstance(parsed, Mapping):
                nested_lease = parsed.get("lease")
                sources: list[Mapping[str, Any]] = []
                if isinstance(nested_lease, Mapping):
                    sources.append(nested_lease)
                sources.append(parsed)
                raw_id: Any = None
                for src in sources:
                    raw_id = src.get("lease_id") or src.get("leaseId") or src.get("id")
                    if isinstance(raw_id, str) and raw_id.strip():
                        break
                    raw_id = None
                if isinstance(raw_id, str):
                    candidate = raw_id.strip()
                    if _LEASE_ID_RE.match(candidate):
                        expires_at, ttl_seconds, invalid_deadline = (
                            _extract_lease_metadata_from_mapping(sources)
                        )
                        return _ExternalSimlockLeaseInfo(
                            lease_id=candidate,
                            expires_at=expires_at,
                            ttl_seconds=ttl_seconds,
                            invalid_deadline=invalid_deadline,
                        )
    lease_id: str | None = None
    match = _SIMLOCK_TEXT_LEASE_ID_RE.search(text)
    if match is not None:
        candidate = match.group(1).strip()
        if _LEASE_ID_RE.match(candidate):
            lease_id = candidate
    elif len(lines) == 1 and _LEASE_ID_RE.match(lines[0]):
        lease_id = lines[0]
    if lease_id is None:
        return None

    expires_at = None
    invalid_deadline = False
    ttl_dl_matches = list(_SIMLOCK_TEXT_TTL_DEADLINE_RE.finditer(text))
    ttl_dl_spans = [(m.start(), m.end()) for m in ttl_dl_matches]
    for ttl_dl_match in ttl_dl_matches:
        raw_tok = ttl_dl_match.group(1)
        if raw_tok.lower() == "null":
            continue
        expires_at = _parse_simlock_deadline_value(raw_tok, epoch_unit="ms")
        if expires_at is None:
            invalid_deadline = True
        break
    if expires_at is None and not invalid_deadline:
        for exp_match in _SIMLOCK_TEXT_EXPIRES_RE.finditer(text):
            if any(
                exp_match.start() < span_end and exp_match.end() > span_start
                for span_start, span_end in ttl_dl_spans
            ):
                continue
            raw_tok = exp_match.group(1)
            if raw_tok.lower() == "null":
                continue
            expires_at = _parse_simlock_deadline_value(raw_tok)
            if expires_at is None:
                invalid_deadline = True
            break
    ttl_seconds = None
    if expires_at is None and not invalid_deadline:
        ttl_ms_match = _SIMLOCK_TEXT_TTL_MS_RE.search(text)
        if ttl_ms_match is not None:
            ttl_seconds = _parse_simlock_duration_value(ttl_ms_match.group(1), default_unit="ms")
            invalid_deadline = ttl_seconds is None
        else:
            ttl_match = _SIMLOCK_TEXT_TTL_RE.search(text)
            if ttl_match is not None:
                ttl_seconds = _parse_simlock_duration_value(ttl_match.group(1), default_unit="s")
                invalid_deadline = ttl_seconds is None
    return _ExternalSimlockLeaseInfo(
        lease_id=lease_id,
        expires_at=expires_at,
        ttl_seconds=ttl_seconds,
        invalid_deadline=invalid_deadline,
    )


def _extract_external_simlock_lease_id(stdout: str) -> str | None:
    """Extract a validated lease ID from external ``simlock lease`` JSON or text output."""
    parsed = _parse_external_simlock_lease_output(stdout)
    return parsed.lease_id if parsed is not None else None


def acquire_simlock_lease(
    paths: SimboxPaths,
    resource: str,
    *,
    owner: str | None = None,
    ttl_seconds: int = DEFAULT_SIMLOCK_TTL_SECONDS,
    timeout_seconds: float = 10.0,
    reentrant: bool = False,
    process_scoped: bool | None = None,
    owner_pid: int | None = None,
    prefer_builtin: bool = False,
    platform: str | None = None,
    device_model: str | None = None,
    expected_lease_id: str | None = None,
) -> SimlockLease:
    """Acquire an exclusive lease for ``resource`` via external ``simlock`` or built-in flock.

    Explicit ``platform`` / ``device_model`` targets require a supported external Callstack
    ``simlock`` CLI advertising ``--detach`` and are rejected whenever acquisition would use
    the built-in slug lock manager. When an external ``simlock`` grant includes an absolute
    deadline (such as ``ttlDeadline`` or ``expiresAt``) that is already at or before ``now``,
    acquisition fails closed with :class:`FabricError` rather than returning an active lease.
    """
    clean_resource, is_slug = _validate_simlock_resource(resource)
    clean_owner = validate_fabric_slug(owner or f"pid-{os.getpid()}", "owner")
    clean_ttl = validate_int_range(
        ttl_seconds,
        label="ttl_seconds",
        minimum=MIN_SIMLOCK_TTL_SECONDS,
        maximum=MAX_SIMLOCK_TTL_SECONDS,
        error_cls=FabricError,
    )
    clean_timeout = validate_mesh_timeout(timeout_seconds, field_name="timeout_seconds")
    if process_scoped is not None and not isinstance(process_scoped, bool):
        raise FabricError(
            f"process_scoped must be a bool or None, got {type(process_scoped).__name__}"
        )
    clean_owner_pid = (
        validate_int_range(
            owner_pid,
            label="owner_pid",
            minimum=1,
            maximum=_MAX_PID_T,
            error_cls=FabricError,
        )
        if owner_pid is not None
        else None
    )
    if process_scoped is False and clean_owner_pid is not None:
        raise FabricError(
            "owner_pid cannot be specified when process_scoped is False",
            hint="Omit --no-process-scoped or omit --owner-pid.",
        )

    clean_expected_lease_id = _validate_expected_lease_id(
        expected_lease_id,
        prefer_builtin=prefer_builtin,
        reentrant=reentrant,
    )

    has_explicit_callstack_target = platform is not None or device_model is not None
    if prefer_builtin and has_explicit_callstack_target:
        raise FabricError(
            "Explicit --platform / --device-model targets require a supported external "
            "Callstack simlock CLI and cannot be satisfied by the built-in slug lock",
            hint=(
                "Omit --builtin to delegate to external Callstack simlock, or omit "
                "--platform and --device-model for a built-in slug lock."
            ),
        )

    fallback_note: str | None = None
    simlock_bin = None if prefer_builtin else shutil.which("simlock")
    if simlock_bin is not None:
        ext_probe = _probe_external_simlock_cli(simlock_bin, timeout=clean_timeout)
        if ext_probe.supported and ext_probe.supports_detach:
            if process_scoped is True or clean_owner_pid is not None:
                raise FabricError(
                    "Detached external Callstack simlock leases cannot enforce PID-scoped lifetime "
                    "(--process-scoped / --owner-pid)",
                    hint=(
                        "Pass --builtin to use the built-in PID-scoped flock lease manager, "
                        "or omit --process-scoped and --owner-pid for a TTL-only external lease."
                    ),
                )
            cs_platform, cs_device = _resolve_callstack_simlock_target(
                clean_resource, platform=platform, device_model=device_model
            )
            coord_dir: Path | None = None
            coord_file: Path | None = None
            if is_slug:
                coord_dir = _simlock_leases_dir(paths)
                with _simlock_dir_lock(coord_dir, timeout_seconds=clean_timeout):
                    pre_now = datetime.now(UTC)
                    coord_file, matches_pre = _find_matching_simlock_lease_files_locked(
                        coord_dir, clean_resource, pre_now
                    )
                    active_pre = [
                        lease
                        for _match_path, lease in matches_pre
                        if lease is not None and lease.active
                    ]
                    if active_pre:
                        existing = active_pre[0]
                        raise FabricError(
                            f"Resource {clean_resource!r} is already leased via "
                            f"{existing.backend_mode} simlock by {existing.owner!r} "
                            f"(lease_id={existing.lease_id}, expires_at={existing.expires_at})",
                            hint=(
                                f"Wait until {existing.expires_at} or release it first with "
                                f"'simbox interop simlock release {clean_resource} "
                                f"--lease-id {existing.lease_id}'."
                            ),
                        )
                    reclaimed_pre = _assert_canonical_lease_file_not_foreign_locked(
                        coord_file, clean_resource, pre_now
                    )
                    _assert_cooling_barrier_free_locked(
                        coord_dir,
                        clean_resource,
                        extra_resources=(reclaimed_pre,) if reclaimed_pre is not None else (),
                    )

            cmd = [simlock_bin, "lease", "--platform", cs_platform, "--device", cs_device]
            if ext_probe.supports_ttl:
                cmd.extend(["--ttl", _format_simlock_duration(clean_ttl)])
            elif ext_probe.supports_duration:
                cmd.extend(["--duration", _format_simlock_duration(clean_ttl)])
            if ext_probe.supports_timeout:
                cmd.extend(["--timeout", _format_simlock_duration(clean_timeout)])
            cmd.append("--detach")
            if ext_probe.supports_json:
                cmd.append("--json")
            # Add startup/grant-delivery grace headroom only when Callstack receives --timeout to
            # enforce the queue deadline; otherwise bound the subprocess directly at clean_timeout.
            subproc_timeout = (
                clean_timeout + _EXTERNAL_SIMLOCK_SUBPROCESS_GRACE_SECONDS
                if ext_probe.supports_timeout
                else clean_timeout
            )
            proc = run_argv(
                cmd,
                timeout=subproc_timeout,
                c_locale=True,
                error_cls=FabricError,
            )
            if proc.returncode != 0:
                raise FabricError(
                    f"simlock lease failed (exit {proc.returncode}): "
                    f"{sanitize_detail(proc.stderr or proc.stdout)}",
                    hint="Inspect active leases or release the conflicting lease before retrying.",
                )
            lease_info = _parse_external_simlock_lease_output(proc.stdout)
            if lease_info is None:
                raise FabricError(
                    "External simlock lease succeeded without returning a valid lease ID",
                    hint="Verify the installed simlock CLI version or pass --builtin.",
                )

            def _release_rejected_external_lease(ext_id: str) -> None:
                with contextlib.suppress(SimboxError, OSError):
                    run_argv(
                        [simlock_bin, "release", ext_id],
                        timeout=min(clean_timeout, 10.0),
                        c_locale=True,
                        error_cls=FabricError,
                    )

            if lease_info.invalid_deadline:
                _release_rejected_external_lease(lease_info.lease_id)
                raise FabricError(
                    "External simlock returned an invalid or unrepresentable lease deadline",
                    hint="Verify the installed simlock CLI version or pass --builtin.",
                )
            now = datetime.now(UTC)
            acquired_iso = now.isoformat().replace("+00:00", "Z")
            if lease_info.expires_at is not None:
                expires_dt = lease_info.expires_at.astimezone(UTC)
                if expires_dt <= now:
                    _release_rejected_external_lease(lease_info.lease_id)
                    raise FabricError(
                        "External simlock returned an already-expired lease grant",
                        hint="Increase --ttl or retry lease acquisition.",
                    )
                expires_iso = expires_dt.isoformat().replace("+00:00", "Z")
                effective_ttl = max(1, round((expires_dt - now).total_seconds()))
            elif lease_info.ttl_seconds is not None:
                try:
                    expires_dt = now + timedelta(seconds=lease_info.ttl_seconds)
                    effective_ttl = max(1, round(lease_info.ttl_seconds))
                except (ValueError, OverflowError) as exc:
                    _release_rejected_external_lease(lease_info.lease_id)
                    raise FabricError(
                        "External simlock returned an invalid or unrepresentable lease deadline"
                    ) from exc
                expires_iso = expires_dt.isoformat().replace("+00:00", "Z")
            else:
                effective_ttl = clean_ttl
                expires_iso = (
                    (now + timedelta(seconds=clean_ttl)).isoformat().replace("+00:00", "Z")
                )
            ext_lease = SimlockLease(
                lease_id=lease_info.lease_id,
                resource=clean_resource,
                owner=clean_owner,
                acquired_at=acquired_iso,
                expires_at=expires_iso,
                ttl_seconds=effective_ttl,
                backend_mode="external",
                pid=None,
                hostname=socket.gethostname(),
                process_scoped=False,
                active=True,
                expired=False,
                detail=(
                    f"Acquired external simlock lease {lease_info.lease_id} for "
                    f"{clean_resource} ({cs_platform}:{cs_device})."
                ),
            )
            if coord_dir is not None and coord_file is not None:
                try:
                    with _simlock_dir_lock(coord_dir, timeout_seconds=clean_timeout):
                        commit_now = datetime.now(UTC)
                        coord_file, matches_after = _find_matching_simlock_lease_files_locked(
                            coord_dir, clean_resource, commit_now
                        )
                        active_after = [
                            lease
                            for _match_path, lease in matches_after
                            if lease is not None and lease.active
                        ]
                        if active_after:
                            existing_after = active_after[0]
                            raise FabricError(
                                f"Resource {clean_resource!r} was concurrently leased via "
                                f"{existing_after.backend_mode} simlock by "
                                f"{existing_after.owner!r} (lease_id={existing_after.lease_id})",
                                hint="Retry after the conflicting lease is released or expires.",
                            )
                        reclaimed_commit = _assert_canonical_lease_file_not_foreign_locked(
                            coord_file, clean_resource, commit_now
                        )
                        _assert_cooling_barrier_free_locked(
                            coord_dir,
                            clean_resource,
                            extra_resources=(
                                (reclaimed_commit,) if reclaimed_commit is not None else ()
                            ),
                        )
                        commit_exp = _parse_iso_utc(ext_lease.expires_at)
                        publish_now = max(commit_now, datetime.now(UTC))
                        if commit_exp is None or publish_now >= commit_exp:
                            raise FabricError(
                                "External simlock lease expired before it was published",
                                hint="Increase --ttl or retry lease acquisition.",
                            )
                        _released_tombstone_path(coord_dir, ext_lease.lease_id).unlink(
                            missing_ok=True
                        )
                        tombstoned_ext_ids = _retire_superseded_alternates_before_publish_locked(
                            coord_dir,
                            coord_file,
                            matches_after,
                            published_lease_id=ext_lease.lease_id,
                        )
                        publish_now = max(publish_now, datetime.now(UTC))
                        if publish_now >= commit_exp:
                            raise FabricError(
                                "External simlock lease expired before it was published",
                                hint="Increase --ttl or retry lease acquisition.",
                            )
                        atomic_write_json(coord_file, ext_lease.to_dict(), mode=0o600)
                        _cleanup_alternate_lease_files_locked(
                            coord_dir,
                            coord_file,
                            matches_after,
                            published_lease_id=ext_lease.lease_id,
                            tombstoned_ids=tombstoned_ext_ids,
                        )
                        # CodeRabbit R30 #2: Re-check deadline AFTER write/cleanup while still
                        # holding the directory lock so an already-expired grant is never published!
                        if datetime.now(UTC) >= commit_exp:
                            with contextlib.suppress(OSError):
                                coord_file.unlink(missing_ok=True)
                            with contextlib.suppress(OSError):
                                fsync_dir(coord_dir)
                            raise FabricError(
                                "External simlock lease expired before it was published",
                                hint="Increase --ttl or retry lease acquisition.",
                            )
                except BaseException:
                    _release_rejected_external_lease(ext_lease.lease_id)
                    raise
            else:
                ext_exp = _parse_iso_utc(ext_lease.expires_at)
                if ext_exp is None or datetime.now(UTC) >= ext_exp:
                    _release_rejected_external_lease(ext_lease.lease_id)
                    raise FabricError(
                        "External simlock lease expired before acquisition completed",
                        hint="Increase --ttl or retry lease acquisition.",
                    )
            return ext_lease
        fallback_note = ext_probe.warning or (
            f"External simlock CLI at {simlock_bin} is unsupported; "
            "using built-in flock lease manager."
        )
        if not has_explicit_callstack_target:
            logger.warning("%s", fallback_note)

    if has_explicit_callstack_target:
        reason = fallback_note or "External Callstack simlock CLI is not installed on PATH."
        raise FabricError(
            "Explicit --platform / --device-model targets require a supported external "
            f"Callstack simlock CLI and cannot be satisfied by the built-in slug lock ({reason})",
            hint=(
                "Install a supported Callstack simlock CLI with --detach support, "
                "or omit --platform and --device-model for a built-in slug lock."
            ),
        )

    if not is_slug:
        suffix = f" ({fallback_note})" if fallback_note else ""
        raise FabricError(
            f"Built-in simlock lease resource must be a valid fabric slug, "
            f"got {clean_resource!r}{suffix}",
            hint="Use a slug like 'iphone-18-pro' for local built-in leases.",
        )

    leases_dir = _simlock_leases_dir(paths)
    with _simlock_dir_lock(leases_dir, timeout_seconds=clean_timeout):
        now = datetime.now(UTC)
        lease_file, matches = _find_matching_simlock_lease_files_locked(
            leases_dir, clean_resource, now
        )
        active_matches = [
            (match_path, active_lease)
            for match_path, active_lease in matches
            if active_lease is not None and active_lease.active
        ]
        # CodeRabbit R27 #1: Inspect ALL active matching records across canonical and legacy
        # alternate-spelling files BEFORE granting; fail closed if ANY record conflicts!
        for _match_path, active_lease in active_matches:
            if active_lease.backend_mode != "builtin":
                raise FabricError(
                    f"Resource {clean_resource!r} is already leased via "
                    f"{active_lease.backend_mode} simlock by {active_lease.owner!r} "
                    f"(lease_id={active_lease.lease_id}, expires_at={active_lease.expires_at})",
                    hint=(
                        f"Wait until {active_lease.expires_at} or release it first with "
                        f"'simbox interop simlock release {clean_resource} "
                        f"--lease-id {active_lease.lease_id}'."
                    ),
                )
            if not (reentrant and active_lease.owner == clean_owner):
                raise FabricError(
                    f"Resource {clean_resource!r} is already leased by {active_lease.owner!r} "
                    f"(lease_id={active_lease.lease_id}, expires_at={active_lease.expires_at})",
                    hint=(
                        f"Wait until {active_lease.expires_at} or run "
                        f"'simbox interop simlock release {clean_resource} --force'."
                    ),
                )

        prior_active_lease: SimlockLease | None = None
        if active_matches:
            # CodeRabbit R28 #3: Refuse reentrant renewal when matching files carry distinct
            # active lease IDs (even with matching owner string!) without mutating any record.
            distinct_active_ids = {active_lease.lease_id for _mp, active_lease in active_matches}
            if len(distinct_active_ids) > 1:
                ids_desc = ", ".join(sorted(distinct_active_ids))
                raise FabricError(
                    f"Cannot renew {clean_resource!r} for owner {clean_owner!r}: multiple active "
                    f"built-in leases exist ({ids_desc}); release conflicting lease(s) first.",
                    hint=(
                        "Release individual lease IDs with "
                        f"'simbox interop simlock release {clean_resource} "
                        "--lease-id <lease_id>' or pass '--force'."
                    ),
                )
            # Matches are ordered canonical-first; if only legacy copies exist, pick the latest
            # active expiry so renewal rollback preserves the exact prior authoritative deadline.
            existing = _select_authoritative_prior_lease(lease_file, active_matches)
            if clean_expected_lease_id is not None and existing.lease_id != clean_expected_lease_id:
                raise FabricError(
                    f"Cannot renew simlock lease {clean_expected_lease_id!r} for "
                    f"{clean_resource!r}: active lease is {existing.lease_id!r}, expected lease "
                    "is no longer held",
                    hint="Acquire a fresh lease instead of renewing a superseded lease ID.",
                )
            prior_active_lease = existing
            lease_id = existing.lease_id
            if process_scoped is None and clean_owner_pid is None:
                effective_process_scoped = existing.process_scoped
                effective_pid = existing.pid
                effective_hostname = existing.hostname
            elif process_scoped is True or clean_owner_pid is not None:
                effective_process_scoped = True
                effective_pid = clean_owner_pid if clean_owner_pid is not None else os.getpid()
                effective_hostname = socket.gethostname()
            else:
                effective_process_scoped = False
                effective_pid = None
                effective_hostname = socket.gethostname()
        else:
            if clean_expected_lease_id is not None:
                raise FabricError(
                    f"Cannot renew simlock lease {clean_expected_lease_id!r} for "
                    f"{clean_resource!r}: expected active lease is no longer held",
                    hint="Acquire a fresh lease instead of renewing an expired or released ID.",
                )
            lease_id = f"lease-{secrets.token_hex(8)}"
            if process_scoped is True or clean_owner_pid is not None:
                effective_process_scoped = True
                effective_pid = clean_owner_pid if clean_owner_pid is not None else os.getpid()
                effective_hostname = socket.gethostname()
            else:
                effective_process_scoped = False
                effective_pid = None
                effective_hostname = socket.gethostname()

        # CodeRabbit R29 #4: Start built-in TTL after the registry scan so an uncontended grant
        # or renewal always receives its full requested clean_ttl.
        reclaimed_builtin = _assert_canonical_lease_file_not_foreign_locked(
            lease_file, clean_resource, now
        )
        if clean_expected_lease_id is None:
            _assert_cooling_barrier_free_locked(
                leases_dir,
                clean_resource,
                extra_resources=(reclaimed_builtin,) if reclaimed_builtin is not None else (),
            )
        # CodeRabbit R35 #1 & R39 #2: Retire superseded alternates (including strict pre-publish
        # dir sync) BEFORE calculating the built-in TTL so a slow sync cannot pre-expire the grant.
        tombstoned_builtin_ids = _retire_superseded_alternates_before_publish_locked(
            leases_dir,
            lease_file,
            matches,
            published_lease_id=lease_id,
        )
        grant_now = max(now, datetime.now(UTC))
        grant_exp = grant_now + timedelta(seconds=clean_ttl)
        acquired_iso = grant_now.isoformat().replace("+00:00", "Z")
        expires_iso = grant_exp.isoformat().replace("+00:00", "Z")
        detail = f"Acquired built-in simlock lease {lease_id} for {clean_resource}."
        if fallback_note:
            detail = f"{detail} ({fallback_note})"
        lease = SimlockLease(
            lease_id=lease_id,
            resource=clean_resource,
            owner=clean_owner,
            acquired_at=acquired_iso,
            expires_at=expires_iso,
            ttl_seconds=clean_ttl,
            backend_mode="builtin",
            pid=effective_pid,
            hostname=effective_hostname,
            process_scoped=effective_process_scoped,
            active=True,
            expired=False,
            detail=detail,
        )
        atomic_write_json(lease_file, lease.to_dict(), mode=0o600)
        # Unlink any alternate-spelling legacy files ONLY AFTER the canonical file is durable,
        # checking (st_dev, st_ino) so case-insensitive filesystems (macOS APFS) never unlink
        # the freshly written lease via an alternate-case path to the same directory entry!
        _cleanup_alternate_lease_files_locked(
            leases_dir,
            lease_file,
            matches,
            published_lease_id=lease.lease_id,
            tombstoned_ids=tombstoned_builtin_ids,
        )
        # CodeRabbit R39 #2 & R40 #4: Re-check expiry AFTER write and cleanup while still holding
        # the registry lock so an expired fresh grant is rejected and an expired renewal restores
        # the prior authoritative lease if it is still active (or reports indeterminate renewal).
        if datetime.now(UTC) >= grant_exp:
            _handle_expired_builtin_publish_locked(
                leases_dir,
                lease_file,
                clean_resource,
                lease=lease,
                prior_active_lease=prior_active_lease,
            )
        return lease


def _select_authoritative_prior_lease(
    lease_file: Path,
    active_matches: Sequence[tuple[Path, SimlockLease]],
) -> SimlockLease:
    """Return the authoritative active record from canonical or legacy-only ``active_matches``."""
    for match_path, match_lease in active_matches:
        if match_path == lease_file:
            return match_lease
    best_lease = active_matches[0][1]
    best_exp = _parse_iso_utc(best_lease.expires_at)
    for _match_path, candidate in active_matches[1:]:
        cand_exp = _parse_iso_utc(candidate.expires_at)
        if cand_exp is not None and (best_exp is None or cand_exp > best_exp):
            best_lease = candidate
            best_exp = cand_exp
    return best_lease


def _handle_expired_builtin_publish_locked(
    leases_dir: Path,
    lease_file: Path,
    clean_resource: str,
    *,
    lease: SimlockLease,
    prior_active_lease: SimlockLease | None,
) -> None:
    """Clean up an expired fresh grant or restore a still-active prior lease on failed renewal."""
    post_now = datetime.now(UTC)
    if prior_active_lease is not None:
        prior_exp = _parse_iso_utc(prior_active_lease.expires_at)
        prior_pid_dead = prior_active_lease.process_scoped and _is_local_pid_dead(
            prior_active_lease.pid, prior_active_lease.hostname
        )
        if prior_exp is not None and post_now < prior_exp and not prior_pid_dead:
            try:
                atomic_write_json(lease_file, prior_active_lease.to_dict(), mode=0o600)
                _fsync_dir_strict(leases_dir)
            except (OSError, SimboxError) as rb_exc:
                raise FabricError(
                    f"Indeterminate built-in simlock lease renewal for {clean_resource!r}: "
                    "renewal expired before publication completed and restoring prior active "
                    f"lease {prior_active_lease.lease_id!r} could not be confirmed ({rb_exc})",
                    hint=(
                        "Inspect lease status with 'simbox interop simlock list' and re-acquire "
                        "or release as needed."
                    ),
                ) from rb_exc
            if datetime.now(UTC) < prior_exp:
                raise FabricError(
                    f"Built-in simlock lease renewal for {clean_resource!r} expired before "
                    f"publication completed (prior active lease {prior_active_lease.lease_id!r} "
                    f"preserved until {prior_active_lease.expires_at})",
                    hint="Increase --ttl or retry lease renewal.",
                )
    if not _any_other_lease_file_has_id(leases_dir, lease.lease_id, exclude=lease_file):
        with contextlib.suppress(OSError):
            lease_file.unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            fsync_dir(leases_dir)
    raise FabricError(
        "Built-in simlock lease expired before publication completed",
        hint="Increase --ttl or retry lease acquisition.",
    )


def _build_local_release_result(
    clean_resource: str,
    rep: SimlockLease,
    *,
    barrier_overridden: bool = False,
) -> dict[str, Any]:
    """Build a structured result dict for a completed local simlock lease release."""
    if rep.backend_mode == "external":
        out: dict[str, Any] = {
            "ok": True,
            "released": True,
            "resource": clean_resource,
            "lease_id": rep.lease_id,
            "owner": rep.owner,
            "backend_mode": "external",
            "detail": (
                f"Cleaned up expired external simlock record {rep.lease_id} for {clean_resource}."
            ),
        }
    else:
        out = {
            "ok": True,
            "released": True,
            "resource": clean_resource,
            "lease_id": rep.lease_id,
            "owner": rep.owner,
            "backend_mode": "builtin",
            "detail": f"Released built-in simlock lease {rep.lease_id} for {clean_resource}.",
        }
    if barrier_overridden:
        out["cooling_barrier_overridden"] = True
    return out


def _try_verified_builtin_release_fallback_locked(
    coord_leases_dir: Path,
    clean_resource: str,
    *,
    clean_lease_id: str | None,
    clean_owner: str | None,
    now: datetime,
    force: bool = False,
) -> dict[str, Any] | None:
    """Narrowly scoped release fallback for a positively identified built-in guard under EIO.

    Verifies ONLY the canonical record against ``(canonical_key, builtin, lease_id, owner)``,
    durably tombstones that verified lease ID BEFORE removing the canonical record so any
    surviving legacy copy of that exact ID is discarded once reads recover, and leaves all
    unreadable files untouched.
    """
    if clean_lease_id is None:
        return None
    canon_key = canonical_simlock_resource_key(clean_resource)
    canon_file = coord_leases_dir / f"{canon_key}.json"
    c_status, c_lease, _c_err = _read_lease_file_status(canon_file, now)
    if c_status == "absent" and force:
        # CodeRabbit R42 #3: A missing canonical file alone does NOT prove retirement when the
        # full directory scan failed (a legacy file may still hold the active guard under EIO).
        # Require a regular retirement tombstone for this exact lease ID and confirm its durability
        # before applying any pending forced barrier override.
        if not _is_released_tombstone_present(coord_leases_dir, clean_lease_id):
            return None
        return _try_retry_forced_barrier_override_locked(
            coord_leases_dir,
            clean_resource,
            clean_lease_id,
            now=now,
            clean_owner=clean_owner,
        )
    if clean_owner is None:
        return None
    if not (
        c_status == "ok"
        and c_lease is not None
        and c_lease.backend_mode == "builtin"
        and canonical_simlock_resource_key(c_lease.resource) == canon_key
        and c_lease.lease_id == clean_lease_id
        and c_lease.owner == clean_owner
    ):
        return None
    prepared_intents = (
        _prepare_forced_barrier_override_intents_locked(
            coord_leases_dir,
            clean_resource,
            (clean_resource, c_lease.resource),
            {c_lease.lease_id},
        )
        if force
        else []
    )
    try:
        _write_released_tombstone_locked(
            coord_leases_dir,
            c_lease.lease_id,
            rollback_on_error=True,
        )
    except _TombstoneWriteError as tomb_exc:
        # CodeRabbit R42 #4: Clear prepared intents ONLY when rollback is confirmed (guard
        # definitely remains in force); preserve intents on indeterminate tombstone failure so
        # retry can still finish the override if the visible tombstone retires the guard.
        if tomb_exc.rollback_confirmed:
            _cleanup_prepared_barrier_override_intents_locked(coord_leases_dir, prepared_intents)
            raise FabricError(
                f"Failed to retire simlock lease {c_lease.lease_id!r} during fallback release "
                f"(active lease preserved): {tomb_exc}",
                hint="Verify storage health/permissions and retry.",
            ) from tomb_exc
        raise FabricError(
            f"Indeterminate fallback release for simlock lease {c_lease.lease_id!r}: tombstone "
            f"directory sync failed and rollback durability could not be confirmed ({tomb_exc})",
            hint=(
                "Re-check lease status with 'simbox interop simlock list' and retry release if "
                "still active."
            ),
        ) from tomb_exc
    except OSError as tomb_exc:
        _cleanup_prepared_barrier_override_intents_locked(coord_leases_dir, prepared_intents)
        raise FabricError(
            f"Failed to retire simlock lease {c_lease.lease_id!r} during fallback release: "
            f"{tomb_exc}",
            hint="Verify storage health/permissions and retry.",
        ) from tomb_exc
    with contextlib.suppress(OSError):
        canon_file.unlink(missing_ok=True)
    with contextlib.suppress(OSError):
        fsync_dir(coord_leases_dir)
    barrier_overridden = False
    if force:
        barrier_overridden = _mark_cooling_barrier_force_broken_locked(
            coord_leases_dir,
            clean_resource,
            (clean_resource, c_lease.resource),
            {c_lease.lease_id},
            prepared_intents=prepared_intents,
        )
    out: dict[str, Any] = {
        "ok": True,
        "released": True,
        "resource": clean_resource,
        "lease_id": c_lease.lease_id,
        "owner": c_lease.owner,
        "backend_mode": "builtin",
        "detail": f"Released built-in simlock lease {c_lease.lease_id} for {clean_resource}.",
    }
    if barrier_overridden:
        out["cooling_barrier_overridden"] = True
    return out


def _retire_builtin_matches_and_override_locked(
    coord_leases_dir: Path,
    canonical_file: Path,
    clean_resource: str,
    matched_entries: Sequence[tuple[Path, SimlockLease]],
    *,
    rep: SimlockLease,
    force: bool,
    now: datetime,
    stale_unparsed: Sequence[Path] = (),
    resumed_pending_override: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Persist any matching barrier override intent, unlink leases, then apply barrier override."""
    resources = (clean_resource, *(ml.resource for _mp, ml in matched_entries))
    lease_ids = {ml.lease_id for _mp, ml in matched_entries}
    override_clause = _format_resumed_override_clause(resumed_pending_override)
    override_prefix = _format_resumed_override_prefix(resumed_pending_override)
    try:
        prepared_intents = (
            _prepare_forced_barrier_override_intents_locked(
                coord_leases_dir, clean_resource, resources, lease_ids
            )
            if force
            else []
        )
    except FabricError as prep_exc:
        if override_clause:
            raise FabricError(f"{override_clause}{prep_exc}", hint=prep_exc.hint) from prep_exc
        raise
    try:
        _unlink_released_lease_files_locked(
            coord_leases_dir,
            canonical_file,
            matched_entries,
            stale_unparsed=stale_unparsed,
        )
    except BaseException as unlink_exc:
        _cleanup_unretired_barrier_override_intents_locked(
            coord_leases_dir, prepared_intents, matched_entries, now
        )
        if override_prefix and isinstance(unlink_exc, (FabricError, OSError)):
            raise FabricError(
                f"{override_prefix}local simlock lease cleanup for {clean_resource!r} "
                f"was incomplete: {unlink_exc}",
                hint=(
                    unlink_exc.hint
                    if isinstance(unlink_exc, FabricError)
                    else "Verify storage health/permissions and retry."
                ),
            ) from unlink_exc
        raise
    try:
        barrier_overridden = (
            _mark_cooling_barrier_force_broken_locked(
                coord_leases_dir,
                clean_resource,
                resources,
                lease_ids,
                prepared_intents=prepared_intents,
            )
            if force
            else False
        )
    except FabricError as mark_exc:
        if override_clause:
            raise FabricError(f"{override_clause}{mark_exc}", hint=mark_exc.hint) from mark_exc
        raise
    return _build_local_release_result(
        clean_resource,
        rep,
        barrier_overridden=barrier_overridden or (resumed_pending_override is not None),
    )


def _enforce_release_guardrails(
    clean_resource: str,
    matched_entries: Sequence[tuple[Path, SimlockLease]],
    *,
    prefer_builtin: bool,
    force: bool,
    clean_owner: str | None,
) -> None:
    """Reject ``--builtin`` on active external leases and non-force owner mismatches."""
    if prefer_builtin:
        for _match_path, match_lease in matched_entries:
            if match_lease.backend_mode == "external" and match_lease.active:
                raise FabricError(
                    f"Resource {clean_resource!r} is held by an active external "
                    f"simlock lease {match_lease.lease_id!r}; cannot release with "
                    "--builtin",
                    hint=(
                        "Omit --builtin to release the external lease via the external simlock CLI."
                    ),
                )
    for _match_path, match_lease in matched_entries:
        if (
            not force
            and match_lease.active
            and clean_owner is not None
            and match_lease.owner != clean_owner
        ):
            raise FabricError(
                f"Lease owner mismatch for {clean_resource!r}: held by "
                f"{match_lease.owner!r}, not {clean_owner!r}",
                hint="Pass the matching --owner or use --force.",
            )


def _format_resumed_override_clause(
    resumed_pending_override: Mapping[str, Any] | None,
) -> str:
    """Return a standalone sentence when a pending barrier override already completed."""
    if resumed_pending_override is None:
        return ""
    overridden_id = resumed_pending_override.get("lease_id")
    if isinstance(overridden_id, str) and overridden_id:
        return f"Cooling barrier override completed for retired simlock lease {overridden_id!r}. "
    return "Cooling barrier override completed. "


def _format_resumed_override_prefix(
    resumed_pending_override: Mapping[str, Any] | None,
) -> str:
    """Return an operator-facing prefix when a pending barrier override already completed."""
    if resumed_pending_override is None:
        return ""
    overridden_id = resumed_pending_override.get("lease_id")
    if isinstance(overridden_id, str) and overridden_id:
        return (
            f"Cooling barrier override completed for retired simlock lease {overridden_id!r}, but "
        )
    return "Cooling barrier override completed, but "


def _release_via_external_simlock_cli(
    simlock_bin: str,
    clean_resource: str,
    clean_lease_id: str | None,
    *,
    clean_timeout: float,
    coord_leases_dir: Path | None,
    tracked_external_lease: SimlockLease | None,
    tracked_external_paths: Sequence[Path],
    resumed_pending_override: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Run external ``simlock release`` and reconcile any local tracked registry files."""
    override_prefix = _format_resumed_override_prefix(resumed_pending_override)
    if clean_lease_id is None:
        raise FabricError(
            f"External simlock release requires --lease-id for {clean_resource!r}",
            hint=(
                "Pass the lease ID returned by 'simbox interop simlock acquire' "
                "(or use --builtin for local flock leases)."
            ),
        )
    cmd = [simlock_bin, "release", clean_lease_id]
    try:
        proc = run_argv(cmd, timeout=clean_timeout, c_locale=True, error_cls=FabricError)
    except SubprocessError as run_exc:
        if override_prefix:
            outcome_note = (
                "timed out (release outcome is unknown)"
                if run_exc.returncode is None
                else f"failed (exit {run_exc.returncode})"
            )
            raise SubprocessError(
                f"{override_prefix}external simlock release for lease {clean_lease_id!r} on "
                f"{clean_resource!r} {outcome_note}: {run_exc}",
                cmd=run_exc.cmd,
                returncode=run_exc.returncode,
                stdout=run_exc.stdout,
                stderr=run_exc.stderr,
                hint=(
                    run_exc.hint
                    or (
                        "The cooling barrier override has already been applied; verify lease "
                        f"status and retry releasing external lease {clean_lease_id!r} if still "
                        "active."
                    )
                ),
            ) from run_exc
        raise
    except FabricError as run_exc:
        if override_prefix:
            raise FabricError(
                f"{override_prefix}external simlock release for lease {clean_lease_id!r} on "
                f"{clean_resource!r} failed: {run_exc}",
                hint=run_exc.hint,
            ) from run_exc
        raise
    if proc.returncode != 0:
        detail_text = sanitize_detail(proc.stderr or proc.stdout)
        if override_prefix:
            raise FabricError(
                f"{override_prefix}external simlock release for lease {clean_lease_id!r} on "
                f"{clean_resource!r} failed (exit {proc.returncode}): {detail_text}",
                hint=(
                    "The cooling barrier override has already been applied; retry releasing "
                    f"external lease {clean_lease_id!r} once the external simlock CLI succeeds."
                ),
            )
        raise FabricError(f"simlock release failed (exit {proc.returncode}): {detail_text}")
    if (
        tracked_external_lease is not None
        and coord_leases_dir is not None
        and tracked_external_paths
    ):
        try:
            with _simlock_dir_lock(coord_leases_dir, timeout_seconds=clean_timeout):
                cleanup_now = datetime.now(UTC)
                removed_ext = False
                unreadable_tracked_err: str | None = None
                for ext_path in tracked_external_paths:
                    ext_status, cur, ext_io_err = _read_lease_file_status(ext_path, cleanup_now)
                    if ext_status == "io_error":
                        unreadable_tracked_err = (
                            f"Failed to read tracked simlock lease file "
                            f"{ext_path.name!r}: {ext_io_err}"
                        )
                        continue
                    if (
                        ext_status == "ok"
                        and cur is not None
                        and cur.lease_id == tracked_external_lease.lease_id
                    ):
                        ext_path.unlink(missing_ok=True)
                        removed_ext = True
                if removed_ext:
                    with contextlib.suppress(OSError):
                        fsync_dir(coord_leases_dir)
                if unreadable_tracked_err is not None:
                    raise FabricError(unreadable_tracked_err)
        except (FabricError, OSError):
            # External release already succeeded; record an ID-scoped tombstone (0o600)
            # so subsequent locked reads immediately unblock this resource without
            # re-running external release or ever affecting a newer lease ID.
            try:
                _write_released_tombstone_locked(coord_leases_dir, tracked_external_lease.lease_id)
            except OSError as tomb_exc:
                if resumed_pending_override is not None:
                    overridden_id = resumed_pending_override.get("lease_id")
                    ov_desc = (
                        f"for retired simlock lease {overridden_id!r} "
                        if isinstance(overridden_id, str) and overridden_id
                        else ""
                    )
                    raise FabricError(
                        f"Cooling barrier override completed {ov_desc}and external simlock "
                        f"lease {clean_lease_id} was released, but local registry cleanup "
                        f"failed: {tomb_exc}"
                    ) from tomb_exc
                raise FabricError(
                    f"External simlock lease {clean_lease_id} was released, but local "
                    f"registry cleanup failed: {tomb_exc}"
                ) from tomb_exc
    ext_out: dict[str, Any] = {
        "ok": True,
        "released": True,
        "resource": clean_resource,
        "lease_id": clean_lease_id,
        "backend_mode": "external",
        "detail": f"Released external simlock lease {clean_lease_id} for {clean_resource}.",
    }
    if resumed_pending_override is not None:
        ext_out["cooling_barrier_overridden"] = True
    return ext_out


def release_simlock_lease(
    paths: SimboxPaths,
    resource: str,
    *,
    lease_id: str | None = None,
    owner: str | None = None,
    force: bool = False,
    timeout_seconds: float = 10.0,
    prefer_builtin: bool = False,
) -> dict[str, Any]:
    """Release an active simulator/device lease."""
    clean_resource, is_slug = _validate_simlock_resource(resource)
    clean_timeout = validate_mesh_timeout(timeout_seconds, field_name="timeout_seconds")
    clean_lease_id: str | None = None
    if lease_id is not None:
        if not isinstance(lease_id, str) or not _LEASE_ID_RE.match(lease_id):
            raise FabricError(f"Invalid lease_id {lease_id!r}")
        clean_lease_id = lease_id
    clean_owner = validate_fabric_slug(owner, "owner") if owner is not None else None
    if prefer_builtin and not is_slug:
        raise FabricError(
            f"Built-in simlock lease resource must be a valid fabric slug, got {clean_resource!r}",
            hint="Use a slug like 'iphone-18-pro' for local built-in leases.",
        )

    local_mismatch: SimlockLease | None = None
    tracked_external_lease: SimlockLease | None = None
    tracked_external_paths: list[Path] = []
    resumed_pending_override: dict[str, Any] | None = None
    coord_leases_dir: Path | None = None
    if is_slug:
        coord_leases_dir = _simlock_leases_dir(paths)
        with _simlock_dir_lock(coord_leases_dir, timeout_seconds=clean_timeout):
            now = datetime.now(UTC)
            try:
                canonical_file, matches = _find_matching_simlock_lease_files_locked(
                    coord_leases_dir, clean_resource, now
                )
            except FabricError:
                if prefer_builtin:
                    fallback_result = _try_verified_builtin_release_fallback_locked(
                        coord_leases_dir,
                        clean_resource,
                        clean_lease_id=clean_lease_id,
                        clean_owner=clean_owner,
                        now=now,
                        force=force,
                    )
                    if fallback_result is not None:
                        return fallback_result
                raise
            parsed_matches = [
                (match_path, match_lease)
                for match_path, match_lease in matches
                if match_lease is not None
            ]
            stale_unparsed = [
                match_path for match_path, match_lease in matches if match_lease is None
            ]

            if clean_lease_id is not None:
                id_matches = [
                    (match_path, match_lease)
                    for match_path, match_lease in parsed_matches
                    if match_lease.lease_id == clean_lease_id
                ]
                if not id_matches:
                    if prefer_builtin:
                        for _match_path, match_lease in parsed_matches:
                            if match_lease.backend_mode == "external" and match_lease.active:
                                raise FabricError(
                                    f"Resource {clean_resource!r} is held by an active external "
                                    f"simlock lease {match_lease.lease_id!r}; cannot release with "
                                    "--builtin",
                                    hint=(
                                        "Omit --builtin to release the external lease via the "
                                        "external simlock CLI."
                                    ),
                                )
                    if parsed_matches:
                        active_first = next(
                            (ml for _mp, ml in parsed_matches if ml.active),
                            parsed_matches[0][1],
                        )
                        local_mismatch = active_first
                    if force:
                        retry_result = _try_retry_forced_barrier_override_locked(
                            coord_leases_dir,
                            clean_resource,
                            clean_lease_id,
                            now=now,
                            clean_owner=clean_owner,
                        )
                        if retry_result is not None:
                            return retry_result
                else:
                    # Enforce prefer_builtin external protection & owner check across ALL matched
                    # records BEFORE unlinking any file!
                    _enforce_release_guardrails(
                        clean_resource,
                        id_matches,
                        prefer_builtin=prefer_builtin,
                        force=force,
                        clean_owner=clean_owner,
                    )
                    ext_id_matches = [
                        (mp, ml) for mp, ml in id_matches if ml.backend_mode == "external"
                    ]
                    if ext_id_matches and not prefer_builtin:
                        tracked_external_lease = ext_id_matches[0][1]
                        tracked_external_paths = [mp for mp, _ml in ext_id_matches]
                    else:
                        return _retire_builtin_matches_and_override_locked(
                            coord_leases_dir,
                            canonical_file,
                            clean_resource,
                            id_matches,
                            rep=id_matches[0][1],
                            force=force,
                            now=now,
                        )
            elif parsed_matches:
                # Enforce prefer_builtin external protection & owner check across ALL matching
                # active files BEFORE unlinking anything!
                _enforce_release_guardrails(
                    clean_resource,
                    parsed_matches,
                    prefer_builtin=prefer_builtin,
                    force=force,
                    clean_owner=clean_owner,
                )

                # CodeRabbit R44 #3: Run pending resource-override recovery AFTER external
                # protection and owner checks, BEFORE backend routing, so retired built-in guards'
                # barriers are resumed even when the only remaining record routes externally.
                if force:
                    resumed_pending_override = _try_retry_resource_forced_barrier_override_locked(
                        coord_leases_dir,
                        clean_resource,
                        (clean_resource, *(ml.resource for _mp, ml in parsed_matches)),
                        now=now,
                        present_lease_ids={ml.lease_id for _mp, ml in parsed_matches},
                        clean_owner=clean_owner,
                    )

                ext_matches = [
                    (mp, ml) for mp, ml in parsed_matches if ml.backend_mode == "external"
                ]
                active_ext = [(mp, ml) for mp, ml in ext_matches if ml.active]
                active_builtin = [
                    (mp, ml)
                    for mp, ml in parsed_matches
                    if ml.backend_mode == "builtin" and ml.active
                ]
                if not prefer_builtin and (active_ext or (ext_matches and not active_builtin)):
                    chosen_ext = active_ext[0][1] if active_ext else ext_matches[0][1]
                    tracked_external_lease = chosen_ext
                    tracked_external_paths = [
                        mp for mp, ml in ext_matches if ml.lease_id == chosen_ext.lease_id
                    ]
                    clean_lease_id = chosen_ext.lease_id
                else:
                    rep = next(
                        (ml for _mp, ml in parsed_matches if ml.active),
                        parsed_matches[0][1],
                    )
                    return _retire_builtin_matches_and_override_locked(
                        coord_leases_dir,
                        canonical_file,
                        clean_resource,
                        parsed_matches,
                        rep=rep,
                        force=force,
                        now=now,
                        stale_unparsed=stale_unparsed,
                        resumed_pending_override=resumed_pending_override,
                    )
            else:
                if stale_unparsed:
                    for stale_path in stale_unparsed:
                        stale_path.unlink(missing_ok=True)
                    with contextlib.suppress(OSError):
                        fsync_dir(coord_leases_dir)
                if force:
                    retry_result = _try_retry_resource_forced_barrier_override_locked(
                        coord_leases_dir,
                        clean_resource,
                        (clean_resource,),
                        now=now,
                        clean_owner=clean_owner,
                    )
                    if retry_result is not None:
                        return retry_result

    fallback_note: str | None = None
    simlock_bin = None if prefer_builtin else shutil.which("simlock")
    if simlock_bin is not None:
        ext_probe = _probe_external_simlock_cli(
            simlock_bin, timeout=clean_timeout, require_detach=False
        )
        if ext_probe.supported:
            return _release_via_external_simlock_cli(
                simlock_bin,
                clean_resource,
                clean_lease_id,
                clean_timeout=clean_timeout,
                coord_leases_dir=coord_leases_dir,
                tracked_external_lease=tracked_external_lease,
                tracked_external_paths=tracked_external_paths,
                resumed_pending_override=resumed_pending_override,
            )
        fallback_note = ext_probe.warning
        if fallback_note:
            logger.warning("%s", fallback_note)

    if tracked_external_lease is not None and tracked_external_lease.active:
        reason = fallback_note or "External Callstack simlock CLI is not installed on PATH."
        override_prefix = _format_resumed_override_prefix(resumed_pending_override)
        msg = (
            f"{override_prefix}cannot release active external simlock lease "
            f"{tracked_external_lease.lease_id!r} for {clean_resource!r}: {reason}"
            if override_prefix
            else f"Cannot release active external simlock lease "
            f"{tracked_external_lease.lease_id!r} for {clean_resource!r}: {reason}"
        )
        raise FabricError(
            msg,
            hint=(
                "Install or restore the external simlock CLI on PATH to release the external lease."
            ),
        )

    if local_mismatch is not None:
        raise FabricError(
            f"Lease ID mismatch for {clean_resource!r}: local built-in lease is "
            f"{local_mismatch.lease_id!r}, not {clean_lease_id!r}",
            hint=(
                "Pass the matching --lease-id to release the local lease, or omit --lease-id "
                "with --force to remove it locally."
            ),
        )

    if resumed_pending_override is not None:
        return resumed_pending_override

    detail = f"No active lease held for {clean_resource}."
    if fallback_note:
        detail = f"{detail} ({fallback_note})"
    return {
        "ok": True,
        "released": False,
        "resource": clean_resource,
        "backend_mode": "builtin",
        "detail": detail,
    }


def list_simlock_leases(
    paths: SimboxPaths,
    *,
    include_expired: bool = False,
) -> tuple[SimlockLease, ...]:
    """List current built-in simlock leases stored under ``SIMBOX_HOME/interop/leases``."""
    leases_dir = _simlock_leases_dir(paths)
    found: list[SimlockLease] = []
    with _simlock_dir_lock(leases_dir):
        now = datetime.now(UTC)
        parsed_entries: list[tuple[Path, SimlockLease]] = []
        for entry in sorted(leases_dir.iterdir(), key=lambda p: p.name):
            if not entry.name.endswith(".json"):
                continue
            status, lease, io_err = _read_lease_file_status(entry, now)
            if status == "io_error":
                raise FabricError(
                    f"Failed to read simlock lease file {entry.name!r}: {io_err}",
                    hint="Verify storage health/permissions and retry.",
                )
            if status != "ok" or lease is None:
                continue
            parsed_entries.append((entry, lease))
        # CodeRabbit R34 #2: Canonical records are authoritative over surviving non-canonical
        # legacy duplicates carrying the exact same `(canonical_key, lease_id, backend_mode)`.
        canonical_keys: set[tuple[str, str, str]] = {
            (
                canonical_simlock_resource_key(lease.resource),
                lease.lease_id,
                lease.backend_mode,
            )
            for entry, lease in parsed_entries
            if entry.name == f"{canonical_simlock_resource_key(lease.resource)}.json"
        }
        for entry, lease in parsed_entries:
            canon_key = canonical_simlock_resource_key(lease.resource)
            if (
                entry.name != f"{canon_key}.json"
                and (canon_key, lease.lease_id, lease.backend_mode) in canonical_keys
            ):
                continue
            if lease.expired and not include_expired:
                continue
            found.append(lease)
    return tuple(found)


# ---------------------------------------------------------------------------
# agent-device Session Binding & Command Builder
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AgentDeviceBinding:
    """Resolved target binding connecting a Simbox fabric device to ``agent-device``."""

    device_name: str
    node_id: str
    backend: BackendKind
    platform: str
    preset: str
    udid: str | None
    transport: str
    binary_path: str | None
    available: bool
    suggested_open_argv: tuple[str, ...]
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_name": self.device_name,
            "node_id": self.node_id,
            "backend": self.backend.value,
            "platform": self.platform,
            "preset": self.preset,
            "udid": self.udid,
            "transport": self.transport,
            "binary_path": self.binary_path,
            "available": self.available,
            "suggested_open_argv": list(self.suggested_open_argv),
            "detail": self.detail,
        }


@dataclass(frozen=True)
class AgentDeviceExecResult:
    """Result of executing (or dry-running) an ``agent-device`` command."""

    ok: bool
    action: str
    argv: tuple[str, ...]
    exit_code: int | None
    stdout: str
    stderr: str
    dry_run: bool
    binding: AgentDeviceBinding
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "action": self.action,
            "argv": list(self.argv),
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "dry_run": self.dry_run,
            "binding": self.binding.to_dict(),
            "detail": self.detail,
        }


def build_agent_device_command(
    action: str,
    *,
    binding: AgentDeviceBinding | None = None,
    app: str | None = None,
    args: Sequence[str] = (),
    binary_path: str | None = None,
) -> tuple[str, ...]:
    """Construct a safe argv tuple for ``agent-device`` without shell interpolation."""
    if not isinstance(action, str) or action not in VALID_AGENT_DEVICE_ACTIONS:
        allowed = ", ".join(sorted(VALID_AGENT_DEVICE_ACTIONS))
        raise FabricError(
            f"Unsupported agent-device action {action!r}",
            hint=f"Use one of: {allowed}.",
        )
    if len(args) > MAX_EXTRA_ARGS:
        raise FabricError(f"Too many agent-device arguments ({len(args)} > {MAX_EXTRA_ARGS})")

    exe = binary_path or (binding.binary_path if binding is not None else None) or "agent-device"
    _validate_safe_arg(exe, "agent-device binary")

    argv: list[str] = [exe]
    if binding is not None:
        if binding.udid:
            argv.extend(["--udid", _validate_safe_arg(binding.udid, "udid", max_len=128)])
        else:
            argv.extend(["--device", binding.device_name])
        argv.extend(["--platform", binding.platform])
    argv.append(action)
    if app is not None:
        argv.append(validate_driver_bundle_id(app))
    for idx, raw_arg in enumerate(args):
        argv.append(_validate_safe_arg(raw_arg, f"args[{idx}]"))
    return tuple(argv)


def _live_android_serial(driver: SimboxDriver, selector: str) -> str:
    """Resolve an AVD name or explicit serial only against a unique running emulator."""
    try:
        rows = [
            row
            for row in driver.list_devices()
            if isinstance(row, Mapping)
            and selector in (row.get("name"), row.get("device_id"), row.get("serial"))
        ]
    except (SimboxError, OSError, ValueError) as exc:
        raise FabricError(f"Failed to resolve live Android serial for {selector!r}: {exc}") from exc
    if len(rows) == 1:
        row = rows[0]
        serial = row.get("serial")
        if (
            isinstance(serial, str)
            and is_android_transient_serial(serial)
            and row.get("state") == "running"
            and not row.get("ambiguous")
            and not row.get("serials")
        ):
            return serial
    raise FabricError(f"Expected one running Android emulator with a live serial for {selector!r}")


def bind_agent_device_session(
    paths: SimboxPaths,
    *,
    device_name: str,
    platform: str = "ios",
    preset: str = "iphone-18-pro",
    udid: str | None = None,
    spec: SimboxProjectSpec | None = None,
    policy: PolicyConfig | None = None,
    remote_client: RemoteMeshClient | None = None,
    registry: DriverRegistry | None = None,
    executors: Mapping[str, tuple[NodeCapabilityManifest, SimboxDriver]] | None = None,
    nodes: Sequence[NodeCapabilityManifest] | None = None,
    target_node_id: str | None = None,
) -> AgentDeviceBinding:
    """Resolve a fabric device target into a validated ``agent-device`` session binding."""
    clean_dev = validate_driver_device_name(device_name)
    clean_plat = validate_fabric_slug(platform, "platform")
    clean_udid = _validate_safe_arg(udid, "udid", max_len=128) if udid is not None else None

    if spec is not None:
        for dspec in spec.devices:
            if dspec.name == clean_dev:
                clean_plat = dspec.platform
                preset = dspec.preset
                break

    router = PolicyRouter(
        policy if policy is not None else (spec.policy if spec is not None else None)
    )
    executor_map, manifests = _discover_nodes_for_interop(
        paths,
        spec=spec,
        remote_client=remote_client,
        registry=registry,
        executors=executors,
        nodes=nodes,
    )
    route_manifests = manifests
    if target_node_id is not None:
        clean_target = validate_fabric_slug(target_node_id, "target_node_id")
        route_manifests = [m for m in manifests if m.node_id == clean_target]
        if not route_manifests:
            raise FabricError(f"Target node {clean_target!r} not found among fabric nodes")

    decision = router.select_node(
        route_manifests,
        RouteRequirements(step=StepKind.DEV_RUN, platform=clean_plat),
    )
    selected = decision.selected_node
    if selected is None:
        raise FabricError("No eligible fabric node found for agent-device session binding")

    driver = validate_executor_binding(selected, executor_map.get(selected.node_id))
    resolved_udid = clean_udid
    if selected.backend is BackendKind.ANDROID:
        resolved_udid = _live_android_serial(driver, clean_udid or clean_dev)
    elif resolved_udid is None:
        with contextlib.suppress(SimboxError, OSError, ValueError):
            for dev in driver.list_devices():
                if not isinstance(dev, Mapping):
                    continue
                dev_name_val = dev.get("name")
                dev_id_val = dev.get("udid") or dev.get("device_id") or dev.get("id")
                if dev_name_val == clean_dev or dev_id_val == clean_dev:
                    if isinstance(dev_id_val, str) and dev_id_val.strip():
                        resolved_udid = dev_id_val.strip()
                    break

    ad_bin = shutil.which("agent-device")
    transport = "remote-mesh" if "remote" in selected.labels else "local"
    binding = AgentDeviceBinding(
        device_name=clean_dev,
        node_id=selected.node_id,
        backend=selected.backend,
        platform=clean_plat,
        preset=preset,
        udid=resolved_udid,
        transport=transport,
        binary_path=ad_bin,
        available=ad_bin is not None,
        suggested_open_argv=(),
        detail=(
            f"Bound {clean_dev!r} on {selected.node_id} ({selected.backend.value}) "
            + (f"using {ad_bin}." if ad_bin else "(agent-device CLI not installed on PATH).")
        ),
    )
    suggested = build_agent_device_command("status", binding=binding)
    return AgentDeviceBinding(
        device_name=binding.device_name,
        node_id=binding.node_id,
        backend=binding.backend,
        platform=binding.platform,
        preset=binding.preset,
        udid=binding.udid,
        transport=binding.transport,
        binary_path=binding.binary_path,
        available=binding.available,
        suggested_open_argv=suggested,
        detail=binding.detail,
    )


def run_agent_device_command(
    binding: AgentDeviceBinding,
    action: str,
    *,
    app: str | None = None,
    args: Sequence[str] = (),
    dry_run: bool = False,
    timeout_seconds: float = 60.0,
) -> AgentDeviceExecResult:
    """Execute (or dry-run) an allowlisted ``agent-device`` command against a resolved binding."""
    clean_timeout = validate_mesh_timeout(timeout_seconds, field_name="timeout_seconds")
    argv = build_agent_device_command(action, binding=binding, app=app, args=args)
    if dry_run:
        return AgentDeviceExecResult(
            ok=True,
            action=action,
            argv=argv,
            exit_code=None,
            stdout="",
            stderr="",
            dry_run=True,
            binding=binding,
            detail=f"Dry-run prepared agent-device command: {' '.join(argv)}",
        )
    if binding.transport != "local":
        raise FabricError(
            f"Cannot execute local agent-device CLI against remote binding {binding.node_id!r} "
            f"(transport={binding.transport!r})",
            hint="Target a local node or pass --dry-run to inspect the binding.",
        )
    if not binding.available or binding.binary_path is None:
        raise FabricError(
            "agent-device CLI is not installed on PATH",
            hint="Install agent-device or pass --dry-run to inspect the generated argv.",
        )
    proc = run_argv(argv, timeout=clean_timeout, c_locale=True, error_cls=FabricError)
    ok = proc.returncode == 0
    return AgentDeviceExecResult(
        ok=ok,
        action=action,
        argv=argv,
        exit_code=proc.returncode,
        stdout=sanitize_detail(proc.stdout),
        stderr=sanitize_detail(proc.stderr),
        dry_run=False,
        binding=binding,
        detail=(
            f"agent-device {action} succeeded."
            if ok
            else f"agent-device {action} failed (exit {proc.returncode})."
        ),
    )


# ---------------------------------------------------------------------------
# Maestro YAML Flow Parser, Validator & Portable Runner
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MaestroStep:
    """Single validated step inside a Maestro YAML flow."""

    index: int
    command: str
    args: Any
    raw_line: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "command": self.command,
            "args": sanitize_json_data(self.args) if isinstance(self.args, Mapping) else self.args,
            "raw_line": self.raw_line,
        }


@dataclass(frozen=True)
class MaestroFlow:
    """Parsed and validated Maestro YAML flow document."""

    path: str | None
    app_id: str | None
    env: dict[str, str]
    tags: tuple[str, ...]
    steps: tuple[MaestroStep, ...]
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "app_id": self.app_id,
            "env": dict(self.env),
            "tags": list(self.tags),
            "step_count": len(self.steps),
            "steps": [s.to_dict() for s in self.steps],
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class MaestroRunStepResult:
    """Execution result for a single Maestro step in built-in portable mode."""

    index: int
    command: str
    ok: bool
    skipped: bool
    detail: str
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "command": self.command,
            "ok": self.ok,
            "skipped": self.skipped,
            "detail": self.detail,
            "data": sanitize_json_data(self.data),
        }


@dataclass(frozen=True)
class MaestroRunResult:
    """Outcome of running or dry-running a Maestro flow through Simbox."""

    ok: bool
    mode: str
    flow: MaestroFlow
    node_id: str | None
    backend: BackendKind | None
    device: str
    dry_run: bool
    exit_code: int | None
    steps_executed: int
    step_results: tuple[MaestroRunStepResult, ...]
    stdout: str = ""
    stderr: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "mode": self.mode,
            "flow": self.flow.to_dict(),
            "node_id": self.node_id,
            "backend": self.backend.value if self.backend is not None else None,
            "device": self.device,
            "dry_run": self.dry_run,
            "exit_code": self.exit_code,
            "steps_executed": self.steps_executed,
            "step_results": [r.to_dict() for r in self.step_results],
            "stdout": self.stdout,
            "stderr": self.stderr,
            "detail": self.detail,
        }


_YAML_DOUBLE_QUOTED_ESCAPES: dict[str, str] = {
    "0": "\x00",
    "a": "\x07",
    "b": "\x08",
    "t": "\t",
    "\t": "\t",
    "n": "\n",
    "v": "\x0b",
    "f": "\x0c",
    "r": "\r",
    "e": "\x1b",
    " ": " ",
    '"': '"',
    "/": "/",
    "\\": "\\",
    "N": "\u0085",
    "_": "\u00a0",
    "L": "\u2028",
    "P": "\u2029",
}

_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


def _decode_yaml_double_quoted(inner: str) -> str:
    out: list[str] = []
    idx = 0
    length = len(inner)
    while idx < length:
        ch = inner[idx]
        if ch == '"':
            raise FabricError("Invalid escape in double-quoted Maestro YAML string")
        if ch != "\\":
            out.append(ch)
            idx += 1
            continue
        idx += 1
        if idx >= length:
            raise FabricError("Invalid escape in double-quoted Maestro YAML string")
        esc = inner[idx]
        if esc in _YAML_DOUBLE_QUOTED_ESCAPES:
            out.append(_YAML_DOUBLE_QUOTED_ESCAPES[esc])
            idx += 1
            continue
        if esc in ("x", "u", "U"):
            width = 2 if esc == "x" else (4 if esc == "u" else 8)
            hex_part = inner[idx + 1 : idx + 1 + width]
            if len(hex_part) != width or any(digit not in _HEX_DIGITS for digit in hex_part):
                raise FabricError("Invalid escape in double-quoted Maestro YAML string")
            codepoint = int(hex_part, 16)
            idx += 1 + width
            if (
                esc == "u"
                and 0xD800 <= codepoint <= 0xDBFF
                and idx + 6 <= length
                and inner[idx : idx + 2] == "\\u"
            ):
                low_hex = inner[idx + 2 : idx + 6]
                if all(digit in _HEX_DIGITS for digit in low_hex):
                    low = int(low_hex, 16)
                    if 0xDC00 <= low <= 0xDFFF:
                        codepoint = 0x10000 + ((codepoint - 0xD800) << 10) + (low - 0xDC00)
                        idx += 6
            if 0xD800 <= codepoint <= 0xDFFF or codepoint > 0x10FFFF:
                raise FabricError("Invalid escape in double-quoted Maestro YAML string")
            out.append(chr(codepoint))
            continue
        raise FabricError("Invalid escape in double-quoted Maestro YAML string")
    return "".join(out)


def _unquote_yaml_scalar(raw: str) -> Any:
    text = raw.strip()
    if not text:
        return ""
    if text.startswith('"') and text.endswith('"') and len(text) >= 2:
        return _decode_yaml_double_quoted(text[1:-1])
    if text.startswith("'") and text.endswith("'") and len(text) >= 2:
        return text[1:-1].replace("''", "'")
    lower = text.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if lower in ("null", "~"):
        return None
    if re.match(r"^-?\d+\Z", text):
        return int(text)
    if re.match(r"^-?\d+\.\d+\Z", text):
        return float(text)
    return text


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif (
            ch == "#" and not in_single and not in_double and (idx == 0 or line[idx - 1].isspace())
        ):
            return line[:idx]
    return line


def _split_top_level_yaml_csv(inner: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    depth_brace = 0
    depth_bracket = 0
    escaped = False
    for ch in inner:
        if escaped:
            escaped = False
            buf.append(ch)
            continue
        if in_double and ch == "\\":
            escaped = True
            buf.append(ch)
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
        elif ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
        elif not in_single and not in_double:
            if ch == "{":
                depth_brace += 1
                buf.append(ch)
            elif ch == "}":
                depth_brace -= 1
                buf.append(ch)
            elif ch == "[":
                depth_bracket += 1
                buf.append(ch)
            elif ch == "]":
                depth_bracket -= 1
                buf.append(ch)
            elif ch == "," and depth_brace == 0 and depth_bracket == 0:
                parts.append("".join(buf).strip())
                buf = []
            else:
                buf.append(ch)
        else:
            buf.append(ch)
    if in_single or in_double or depth_brace != 0 or depth_bracket != 0:
        raise ValueError("Unbalanced quotes or brackets in inline YAML collection")
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_inline_yaml_value(raw: str, *, depth: int = 0) -> Any:
    text = raw.strip()
    if not text:
        return ""
    if depth > 8:
        return text
    if text.startswith("{") and text.endswith("}"):
        inner = text[1:-1].strip()
        if not inner:
            return {}
        try:
            items = _split_top_level_yaml_csv(inner)
        except ValueError:
            return text
        parsed_map: dict[str, Any] = {}
        for entry in items:
            colon_idx = entry.find(":")
            if colon_idx <= 0:
                return text
            key = str(_unquote_yaml_scalar(entry[:colon_idx].strip()))
            if not key or not _YAML_KEY_RE.match(f"{key}:"):
                return text
            val_part = entry[colon_idx + 1 :].strip()
            parsed_map[key] = _parse_inline_yaml_value(val_part, depth=depth + 1)
        return parsed_map
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        try:
            items = _split_top_level_yaml_csv(inner)
        except ValueError:
            return text
        return [_parse_inline_yaml_value(item, depth=depth + 1) for item in items]
    return _unquote_yaml_scalar(text)


def _contains_maestro_template_expr(obj: Any, *, depth: int = 0) -> bool:
    if depth > 16:
        return True
    if isinstance(obj, str):
        return "${" in obj
    if isinstance(obj, Mapping):
        return any(
            _contains_maestro_template_expr(k, depth=depth + 1)
            or _contains_maestro_template_expr(v, depth=depth + 1)
            for k, v in obj.items()
        )
    if isinstance(obj, Sequence) and not isinstance(obj, (str, bytes, bytearray)):
        return any(_contains_maestro_template_expr(item, depth=depth + 1) for item in obj)
    return False


def _resolve_contained_subflow_path(
    raw_ref: str,
    *,
    line: int,
    current_dir: Path | None,
    root_dir: Path | None,
) -> tuple[Path, Path]:
    if not raw_ref or not raw_ref.strip() or raw_ref != raw_ref.strip():
        raise FabricError(
            f"Maestro runFlow target at line {line} must be a non-empty relative path",
            hint="Pass a local relative YAML flow path or --allow-run-script for trusted flows.",
        )
    if (
        "\x00" in raw_ref
        or has_control_chars(raw_ref)
        or has_surrogates(raw_ref)
        or "\\" in raw_ref
        or raw_ref.startswith(("~", "{", "["))
        or Path(raw_ref).is_absolute()
    ):
        raise FabricError(
            f"Maestro runFlow target {raw_ref!r} at line {line} is not a verifiable local path",
            hint="Use a relative path inside the flow directory or pass --allow-run-script.",
        )
    if current_dir is None or root_dir is None:
        raise FabricError(
            f"Maestro runFlow target {raw_ref!r} at line {line} cannot be verified without "
            "an on-disk flow directory",
            hint="Load the flow from disk via load_maestro_flow() or pass --allow-run-script.",
        )
    candidate = current_dir
    for part in Path(raw_ref).parts:
        if part == ".":
            continue
        if part == "..":
            candidate = candidate.parent
            if not candidate.is_relative_to(root_dir):
                raise FabricError(
                    f"Maestro runFlow target {raw_ref!r} at line {line} escapes flow root",
                    hint=(
                        "Keep referenced sub-flows inside the flow directory or pass "
                        "--allow-run-script for trusted flows."
                    ),
                )
            continue
        candidate = candidate / part
        if not os.path.lexists(candidate):
            raise FabricError(
                f"Maestro runFlow target {raw_ref!r} at line {line} does not exist: {candidate}",
                hint=(
                    "Ensure the referenced sub-flow file exists locally or pass --allow-run-script."
                ),
            )
        if candidate.is_symlink():
            raise FabricError(
                f"Maestro runFlow target {raw_ref!r} at line {line} traverses a symlink: "
                f"{candidate}",
                hint="Refusing symlinked runFlow targets unless --allow-run-script is set.",
            )
    try:
        resolved = candidate.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise FabricError(
            f"Failed to resolve Maestro runFlow target {raw_ref!r} at line {line}: {exc}",
            hint="Ensure the referenced sub-flow exists locally or pass --allow-run-script.",
        ) from exc
    if not resolved.is_relative_to(root_dir):
        raise FabricError(
            f"Maestro runFlow target {raw_ref!r} at line {line} escapes flow root directory",
            hint="Keep referenced sub-flows inside the flow directory or pass --allow-run-script.",
        )
    if not resolved.is_file():
        raise FabricError(
            f"Maestro runFlow target {raw_ref!r} at line {line} is not a regular file: {resolved}",
            hint="Reference a local YAML flow file or pass --allow-run-script.",
        )
    return resolved, root_dir


def _verify_subflow_file(
    subflow_path: Path,
    *,
    root_dir: Path,
    depth: int,
    parsed_cache: dict[Path, tuple[MaestroFlow, bytes]],
    nested_files: set[Path],
    active_stack: frozenset[Path],
    visit_counter: list[int],
) -> None:
    if depth > MAX_MAESTRO_RUNFLOW_DEPTH:
        raise FabricError(
            f"Maestro runFlow nesting exceeds maximum depth of {MAX_MAESTRO_RUNFLOW_DEPTH} "
            f"at {subflow_path.name}",
            hint="Simplify nested runFlow chains or pass --allow-run-script for trusted flows.",
        )
    if subflow_path in active_stack:
        return
    cached = parsed_cache.get(subflow_path)
    if cached is not None:
        sub_flow, _raw = cached
    else:
        if len(nested_files) >= MAX_MAESTRO_RUNFLOW_FILES:
            raise FabricError(
                f"Maestro flow exceeds maximum of {MAX_MAESTRO_RUNFLOW_FILES} nested runFlow files",
                hint=(
                    "Reduce nested runFlow references or pass --allow-run-script for trusted flows."
                ),
            )
        raw = read_bounded_regular_bytes(subflow_path, MAX_MAESTRO_FLOW_BYTES)
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise FabricError(f"Maestro sub-flow {subflow_path} is not valid UTF-8: {exc}") from exc
        sub_flow = _parse_maestro_flow_raw(text, path=str(subflow_path), allow_run_script=False)
        parsed_cache[subflow_path] = (sub_flow, raw)
        nested_files.add(subflow_path)
    _verify_flow_runflows(
        sub_flow,
        current_dir=subflow_path.parent,
        root_dir=root_dir,
        depth=depth,
        parsed_cache=parsed_cache,
        nested_files=nested_files,
        active_stack=active_stack | {subflow_path},
        visit_counter=visit_counter,
    )


def _verify_runflow_step(
    args: Any,
    *,
    line: int,
    current_dir: Path | None,
    root_dir: Path | None,
    depth: int,
    parsed_cache: dict[Path, tuple[MaestroFlow, bytes]],
    nested_files: set[Path],
    active_stack: frozenset[Path],
    visit_counter: list[int],
) -> None:
    visit_counter[0] += 1
    if visit_counter[0] > MAX_MAESTRO_RUNFLOW_VISITS:
        raise FabricError(
            f"Maestro runFlow graph exceeds maximum of {MAX_MAESTRO_RUNFLOW_VISITS} "
            f"traversals at line {line}",
            hint="Simplify nested runFlow references or pass --allow-run-script for trusted flows.",
        )
    next_depth = depth + 1
    if next_depth > MAX_MAESTRO_RUNFLOW_DEPTH:
        raise FabricError(
            f"Maestro runFlow nesting exceeds maximum depth of {MAX_MAESTRO_RUNFLOW_DEPTH} "
            f"at line {line}",
            hint="Simplify nested runFlow chains or pass --allow-run-script for trusted flows.",
        )
    if _contains_maestro_template_expr(args):
        raise FabricError(
            f"Maestro runFlow at line {line} contains dynamic/templated expression (${{...}}), "
            "which is blocked without --allow-run-script",
            hint="Pass --allow-run-script only when executing trusted Maestro flows.",
        )
    if isinstance(args, str):
        resolved, resolved_root = _resolve_contained_subflow_path(
            args, line=line, current_dir=current_dir, root_dir=root_dir
        )
        _verify_subflow_file(
            resolved,
            root_dir=resolved_root,
            depth=next_depth,
            parsed_cache=parsed_cache,
            nested_files=nested_files,
            active_stack=active_stack,
            visit_counter=visit_counter,
        )
        return
    if not isinstance(args, Mapping):
        raise FabricError(
            f"Maestro runFlow at line {line} has unverifiable form ({type(args).__name__})",
            hint="Use a local relative flow file, inline commands, or pass --allow-run-script.",
        )
    if "when" in args:
        raise FabricError(
            f"Maestro runFlow at line {line} uses conditional 'when' syntax whose executable "
            "content cannot be statically verified without --allow-run-script",
            hint="Pass --allow-run-script only when executing trusted Maestro flows.",
        )
    has_file = "file" in args
    has_commands = "commands" in args
    if (has_file and has_commands) or (not has_file and not has_commands):
        raise FabricError(
            f"Maestro runFlow at line {line} has unrecognized or ambiguous structure",
            hint="Specify either static 'file' or inline 'commands', or pass --allow-run-script.",
        )
    allowed_keys = (
        frozenset({"file", "label", "optional", "env"})
        if has_file
        else frozenset({"commands", "label", "optional", "env"})
    )
    unknown_keys = sorted(str(k) for k in args if k not in allowed_keys)
    if unknown_keys:
        raise FabricError(
            f"Maestro runFlow at line {line} uses unsupported/unverifiable keys: "
            f"{', '.join(unknown_keys)}",
            hint="Pass --allow-run-script only when executing trusted Maestro flows.",
        )
    if "optional" in args and not isinstance(args["optional"], bool):
        raise FabricError(
            f"Maestro runFlow 'optional' property at line {line} must be a boolean",
            hint="Pass --allow-run-script only when executing trusted Maestro flows.",
        )
    if "label" in args and not isinstance(args["label"], str):
        raise FabricError(
            f"Maestro runFlow 'label' property at line {line} must be a string",
            hint="Pass --allow-run-script only when executing trusted Maestro flows.",
        )
    if "env" in args:
        env_obj = args["env"]
        if not isinstance(env_obj, Mapping) or any(
            not isinstance(k, str) or not isinstance(v, (str, int, float, bool))
            for k, v in env_obj.items()
        ):
            raise FabricError(
                f"Maestro runFlow 'env' at line {line} cannot be statically verified",
                hint="Pass --allow-run-script only when executing trusted Maestro flows.",
            )
    if has_file:
        raw_file = args["file"]
        if not isinstance(raw_file, str):
            raise FabricError(
                f"Maestro runFlow 'file' at line {line} must be a static string path",
                hint="Pass --allow-run-script only when executing trusted Maestro flows.",
            )
        resolved, resolved_root = _resolve_contained_subflow_path(
            raw_file, line=line, current_dir=current_dir, root_dir=root_dir
        )
        _verify_subflow_file(
            resolved,
            root_dir=resolved_root,
            depth=next_depth,
            parsed_cache=parsed_cache,
            nested_files=nested_files,
            active_stack=active_stack,
            visit_counter=visit_counter,
        )
        return
    raw_cmds = args["commands"]
    if not isinstance(raw_cmds, list) or not raw_cmds:
        raise FabricError(
            f"Maestro inline runFlow 'commands' at line {line} must be a non-empty command list",
            hint="Pass --allow-run-script only when executing trusted Maestro flows.",
        )
    for entry in raw_cmds:
        if isinstance(entry, str):
            sub_cmd: Any = entry
            sub_args: Any = None
        elif isinstance(entry, Mapping) and len(entry) == 1:
            sub_cmd, sub_args = next(iter(entry.items()))
        else:
            raise FabricError(
                f"Maestro inline runFlow command at line {line} has unverifiable syntax",
                hint="Pass --allow-run-script only when executing trusted Maestro flows.",
            )
        if not isinstance(sub_cmd, str) or sub_cmd not in VALID_MAESTRO_COMMANDS:
            raise FabricError(
                f"Unsupported command {sub_cmd!r} inside inline runFlow at line {line}",
                hint="Use supported Maestro commands or pass --allow-run-script.",
            )
        if sub_cmd in _MAESTRO_SCRIPT_COMMANDS:
            raise FabricError(
                f"Maestro inline runFlow at line {line} uses {sub_cmd!r}, "
                "which is blocked by default",
                hint="Pass --allow-run-script only when executing trusted Maestro flows.",
            )
        if sub_cmd == "runFlow":
            _verify_runflow_step(
                sub_args,
                line=line,
                current_dir=current_dir,
                root_dir=root_dir,
                depth=next_depth,
                parsed_cache=parsed_cache,
                nested_files=nested_files,
                active_stack=active_stack,
                visit_counter=visit_counter,
            )


def _verify_flow_runflows(
    flow: MaestroFlow,
    *,
    current_dir: Path | None,
    root_dir: Path | None,
    depth: int = 0,
    parsed_cache: dict[Path, tuple[MaestroFlow, bytes]],
    nested_files: set[Path],
    active_stack: frozenset[Path],
    visit_counter: list[int],
) -> None:
    for step in flow.steps:
        if step.command == "runFlow":
            _verify_runflow_step(
                step.args,
                line=step.raw_line,
                current_dir=current_dir,
                root_dir=root_dir,
                depth=depth,
                parsed_cache=parsed_cache,
                nested_files=nested_files,
                active_stack=active_stack,
                visit_counter=visit_counter,
            )


def _parse_maestro_flow_raw(
    source: str,
    *,
    path: str | None = None,
    allow_run_script: bool = False,
) -> MaestroFlow:
    """Parse a Maestro YAML flow document without recursively loading external ``runFlow`` files."""
    if not isinstance(source, str):
        raise FabricError(f"Maestro flow source must be a string, got {type(source).__name__}")
    raw_bytes = source.encode("utf-8")
    if len(raw_bytes) > MAX_MAESTRO_FLOW_BYTES:
        raise FabricError(
            f"Maestro flow ({len(raw_bytes)} bytes) exceeds limit of {MAX_MAESTRO_FLOW_BYTES} bytes"
        )
    if "\x00" in source or has_surrogates(source):
        raise FabricError("Maestro flow contains disallowed NUL or surrogate characters")

    lines = source.splitlines()
    sep_idx: int | None = None
    for idx, line in enumerate(lines):
        if line.strip() == "---":
            sep_idx = idx
            break

    header_lines = lines[:sep_idx] if sep_idx is not None else []
    body_start = (sep_idx + 1) if sep_idx is not None else 0
    body_lines = lines[body_start:]

    app_id: str | None = None
    env_map: dict[str, str] = {}
    tags: list[str] = []
    warnings: list[str] = []

    section: str | None = None
    for raw_line in header_lines:
        clean = _strip_yaml_comment(raw_line).rstrip()
        if not clean.strip():
            continue
        indent = len(clean) - len(clean.lstrip(" "))
        stripped = clean.strip()
        if indent == 0:
            section = None
            match = _YAML_KEY_RE.match(stripped)
            if match is None:
                raise FabricError(f"Invalid Maestro frontmatter line: {stripped!r}")
            key, val = match.group(1), match.group(2).strip()
            if key == "appId":
                app_id = validate_driver_bundle_id(str(_unquote_yaml_scalar(val)))
            elif key == "env":
                section = "env"
            elif key == "tags":
                if val.startswith("[") and val.endswith("]"):
                    try:
                        inner = _split_top_level_yaml_csv(val[1:-1])
                    except ValueError as exc:
                        raise FabricError(
                            f"Invalid Maestro frontmatter tags {val!r}: {exc}",
                            hint="Use valid YAML list syntax for Maestro frontmatter tags.",
                        ) from exc
                    tags.extend(str(_unquote_yaml_scalar(t)) for t in inner)
                else:
                    section = "tags"
            elif key in ("onFlowStart", "onFlowComplete"):
                if not allow_run_script:
                    raise FabricError(
                        f"Maestro frontmatter hook {key!r} cannot be statically verified without "
                        "--allow-run-script",
                        hint="Pass --allow-run-script only when executing trusted Maestro flows.",
                    )
                warnings.append(sanitize_warning(f"Ignoring optional Maestro header key {key!r}"))
            else:
                warnings.append(sanitize_warning(f"Ignoring optional Maestro header key {key!r}"))
        elif section == "env":
            match = _YAML_KEY_RE.match(stripped)
            if match is None:
                raise FabricError(f"Invalid Maestro env entry: {stripped!r}")
            env_map[match.group(1)] = str(_unquote_yaml_scalar(match.group(2)))
        elif section == "tags" and stripped.startswith("- "):
            tags.append(str(_unquote_yaml_scalar(stripped[2:])))

    steps: list[MaestroStep] = []
    cur_cmd: str | None = None
    cur_args: Any = None
    cur_line = 0
    cur_indent = 0
    top_indent: int | None = None
    cur_nested_key: str | None = None
    cur_nested_indent: int | None = None
    cur_nested_item_indent: int | None = None

    def _flush_step() -> None:
        nonlocal cur_cmd, cur_args, cur_line
        nonlocal cur_nested_key, cur_nested_indent, cur_nested_item_indent
        if cur_cmd is None:
            return
        if cur_cmd not in VALID_MAESTRO_COMMANDS:
            raise FabricError(
                f"Unsupported Maestro command {cur_cmd!r} at line {cur_line}",
                hint=(
                    "Use supported Maestro commands "
                    "(launchApp, tapOn, inputText, assertVisible, etc.)."
                ),
            )
        if cur_cmd in _MAESTRO_SCRIPT_COMMANDS and not allow_run_script:
            raise FabricError(
                f"Maestro flow uses {cur_cmd!r} at line {cur_line}, which is blocked by default",
                hint="Pass --allow-run-script only when executing trusted Maestro flows.",
            )
        if len(steps) >= MAX_MAESTRO_STEPS:
            raise FabricError(f"Maestro flow exceeds maximum of {MAX_MAESTRO_STEPS} steps")
        steps.append(
            MaestroStep(index=len(steps), command=cur_cmd, args=cur_args, raw_line=cur_line)
        )
        cur_cmd = None
        cur_args = None
        cur_line = 0
        cur_nested_key = None
        cur_nested_indent = None
        cur_nested_item_indent = None

    for rel_idx, raw_line in enumerate(body_lines):
        lineno = body_start + rel_idx + 1
        clean = _strip_yaml_comment(raw_line).rstrip()
        if not clean.strip():
            continue
        indent = len(clean) - len(clean.lstrip(" "))
        stripped = clean.strip()
        if top_indent is None:
            if not stripped.startswith("- "):
                raise FabricError(f"Unexpected line in Maestro flow at line {lineno}: {stripped!r}")
            top_indent = indent
        if stripped.startswith("- ") and indent == top_indent:
            _flush_step()
            item = stripped[2:].strip()
            cur_indent = indent
            cur_line = lineno
            if ":" in item:
                match = _YAML_KEY_RE.match(item)
                if match is None:
                    raise FabricError(f"Invalid Maestro step syntax at line {lineno}: {item!r}")
                cur_cmd = match.group(1)
                val_text = match.group(2).strip()
                cur_args = {} if not val_text else _parse_inline_yaml_value(val_text)
            else:
                cur_cmd = str(_unquote_yaml_scalar(item))
                cur_args = None
        elif cur_cmd is not None and indent > cur_indent:
            if not isinstance(cur_args, dict):
                cur_args = {}
            if (
                cur_nested_key is not None
                and cur_nested_indent is not None
                and indent > cur_nested_indent
            ):
                if stripped.startswith("- "):
                    if cur_args[cur_nested_key] == "":
                        cur_args[cur_nested_key] = []
                    if not isinstance(cur_args[cur_nested_key], list):
                        raise FabricError(
                            f"Invalid nested Maestro list item at line {lineno}: {stripped!r}"
                        )
                    cur_nested_item_indent = indent
                    sub_item = stripped[2:].strip()
                    if ":" in sub_item:
                        sub_match = _YAML_KEY_RE.match(sub_item)
                        if sub_match is None:
                            raise FabricError(
                                f"Invalid nested Maestro step syntax at line {lineno}: {sub_item!r}"
                            )
                        sub_val_text = sub_match.group(2).strip()
                        sub_entry: Any = {
                            sub_match.group(1): (
                                {} if not sub_val_text else _parse_inline_yaml_value(sub_val_text)
                            )
                        }
                    else:
                        sub_entry = _parse_inline_yaml_value(sub_item)
                    cur_args[cur_nested_key].append(sub_entry)
                elif (
                    isinstance(cur_args[cur_nested_key], list)
                    and cur_args[cur_nested_key]
                    and cur_nested_item_indent is not None
                    and indent > cur_nested_item_indent
                ):
                    match = _YAML_KEY_RE.match(stripped)
                    if match is None:
                        raise FabricError(
                            f"Invalid nested Maestro step property at line {lineno}: {stripped!r}"
                        )
                    last_item = cur_args[cur_nested_key][-1]
                    if isinstance(last_item, dict) and len(last_item) == 1:
                        only_key = next(iter(last_item))
                        if not isinstance(last_item[only_key], dict):
                            last_item[only_key] = {}
                        last_item[only_key][match.group(1)] = _parse_inline_yaml_value(
                            match.group(2)
                        )
                    else:
                        raise FabricError(
                            f"Invalid nested Maestro step property at line {lineno}: {stripped!r}"
                        )
                else:
                    match = _YAML_KEY_RE.match(stripped)
                    if match is None:
                        raise FabricError(
                            f"Invalid nested Maestro property at line {lineno}: {stripped!r}"
                        )
                    if cur_args[cur_nested_key] == "":
                        cur_args[cur_nested_key] = {}
                    if not isinstance(cur_args[cur_nested_key], dict):
                        raise FabricError(
                            f"Invalid nested Maestro mapping at line {lineno}: {stripped!r}"
                        )
                    cur_args[cur_nested_key][match.group(1)] = _parse_inline_yaml_value(
                        match.group(2)
                    )
            else:
                cur_nested_key = None
                cur_nested_indent = None
                cur_nested_item_indent = None
                match = _YAML_KEY_RE.match(stripped)
                if match is None:
                    raise FabricError(
                        f"Invalid nested Maestro step property at line {lineno}: {stripped!r}"
                    )
                prop_key = match.group(1)
                prop_val = match.group(2).strip()
                if not prop_val:
                    cur_args[prop_key] = ""
                    cur_nested_key = prop_key
                    cur_nested_indent = indent
                else:
                    cur_args[prop_key] = _parse_inline_yaml_value(prop_val)
        else:
            raise FabricError(f"Unexpected line in Maestro flow at line {lineno}: {stripped!r}")

    _flush_step()
    if not steps:
        raise FabricError(
            "Maestro flow contains zero executable steps",
            hint="Add at least one '- launchApp' or assertion step after '---'.",
        )

    return MaestroFlow(
        path=path,
        app_id=app_id,
        env=env_map,
        tags=tuple(tags),
        steps=tuple(steps),
        warnings=tuple(warnings),
    )


@dataclass(frozen=True)
class _VerifiedMaestroBundle:
    """Validated Maestro flow together with exact verified bytes for root and local sub-flows."""

    flow: MaestroFlow
    root_dir: Path
    root_flow_path: Path
    verified_files: dict[Path, bytes]


def parse_maestro_flow(
    source: str,
    *,
    path: str | None = None,
    allow_run_script: bool = False,
) -> MaestroFlow:
    """Parse and security-validate a Maestro YAML flow using pure stdlib."""
    flow = _parse_maestro_flow_raw(source, path=path, allow_run_script=allow_run_script)
    if not allow_run_script:
        _verify_flow_runflows(
            flow,
            current_dir=None,
            root_dir=None,
            parsed_cache={},
            nested_files=set(),
            active_stack=frozenset(),
            visit_counter=[0],
        )
    return flow


def _load_maestro_flow_bundle(
    flow_path: Path | str,
    *,
    allow_run_script: bool = False,
) -> _VerifiedMaestroBundle:
    """Read, validate, and capture exact verified bytes for a flow and its local ``runFlow`` DAG."""
    clean_path = validate_driver_path(flow_path, "flow_path")
    raw = read_bounded_regular_bytes(clean_path, MAX_MAESTRO_FLOW_BYTES)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FabricError(f"Maestro flow {clean_path} is not valid UTF-8: {exc}") from exc
    flow = _parse_maestro_flow_raw(text, path=str(clean_path), allow_run_script=allow_run_script)
    try:
        resolved_file = clean_path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise FabricError(f"Failed to resolve Maestro flow path {clean_path}: {exc}") from exc
    root_dir = resolved_file.parent
    verified_files: dict[Path, bytes] = {}
    if not allow_run_script:
        parsed_cache: dict[Path, tuple[MaestroFlow, bytes]] = {resolved_file: (flow, raw)}
        _verify_flow_runflows(
            flow,
            current_dir=root_dir,
            root_dir=root_dir,
            depth=0,
            parsed_cache=parsed_cache,
            nested_files=set(),
            active_stack=frozenset({resolved_file}),
            visit_counter=[0],
        )
        verified_files = {p: file_bytes for p, (_, file_bytes) in parsed_cache.items()}
    return _VerifiedMaestroBundle(
        flow=flow,
        root_dir=root_dir,
        root_flow_path=resolved_file,
        verified_files=verified_files,
    )


def load_maestro_flow(
    flow_path: Path | str,
    *,
    allow_run_script: bool = False,
) -> MaestroFlow:
    """Read and validate a Maestro YAML flow file from disk (refusing symlinks)."""
    return _load_maestro_flow_bundle(flow_path, allow_run_script=allow_run_script).flow


@contextlib.contextmanager
def _materialize_maestro_snapshot(
    paths: SimboxPaths,
    bundle: _VerifiedMaestroBundle,
) -> Iterator[Path]:
    """Write exact verified flow + sub-flow bytes into a private ``0o700`` snapshot directory."""
    snapshots_base = paths.home / "interop" / "maestro-snapshots"
    snap_dir: Path | None = None
    try:
        snapshots_base.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(snapshots_base, 0o700)
        snap_dir = Path(tempfile.mkdtemp(prefix="snap-", dir=snapshots_base))
        os.chmod(snap_dir, 0o700)

        all_parents = [str(bundle.root_dir), *(str(p.parent) for p in bundle.verified_files)]
        base_root = Path(os.path.commonpath(all_parents))
        open_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        for orig_path, raw_bytes in bundle.verified_files.items():
            rel_path = orig_path.relative_to(base_root)
            if rel_path.is_absolute() or ".." in rel_path.parts:
                raise FabricError(
                    f"Refusing to materialize unsafe Maestro snapshot relative path: {rel_path}"
                )
            dst_path = snap_dir / rel_path
            if dst_path.parent != snap_dir:
                dst_path.parent.mkdir(parents=True, exist_ok=True)
                cur = dst_path.parent
                while cur != snap_dir:
                    with contextlib.suppress(OSError):
                        os.chmod(cur, 0o700)
                    cur = cur.parent
            fd = os.open(dst_path, open_flags, 0o600)
            try:
                with os.fdopen(fd, "wb") as handle:
                    fd = -1
                    handle.write(raw_bytes)
            finally:
                if fd >= 0:
                    with contextlib.suppress(OSError):
                        os.close(fd)

        root_rel = bundle.root_flow_path.relative_to(base_root)
        snapshot_root_flow = snap_dir / root_rel
    except BaseException as exc:
        if snap_dir is not None:
            remove_path_force(snap_dir)
        if isinstance(exc, OSError):
            raise FabricError(f"Failed to prepare Maestro flow snapshot: {exc}") from exc
        raise

    try:
        yield snapshot_root_flow
    finally:
        remove_path_force(snap_dir)


def _tree_matches_selector(elements: Any, field: str, expected: str) -> tuple[bool, bool]:
    """Return ``(matched, truncated)`` while searching an accessibility tree under a node cap."""
    needle = expected.strip().lower()
    if not needle:
        return False, False
    if field == "id":
        target_keys = _A11Y_ID_FIELDS
    elif field in ("text", "label", "title"):
        target_keys = _A11Y_TEXT_FIELDS
    else:
        target_keys = _A11Y_ALL_FIELDS
    stack: list[Any] = [elements]
    nodes_visited = 0
    total_visits = 0
    truncated = False
    while stack:
        cur = stack.pop()
        total_visits += 1
        if total_visits > _MAX_A11Y_TREE_VISITS:
            truncated = True
            break
        if isinstance(cur, Mapping):
            if nodes_visited >= _MAX_A11Y_TREE_NODES:
                truncated = True
                break
            nodes_visited += 1
            if cur.get("hidden") is True or cur.get("visible") is False:
                continue
            for key in target_keys:
                val = cur.get(key)
                if isinstance(val, str) and needle in val.lower():
                    return True, False
            for ck in ("children", "elements", "subviews"):
                child = cur.get(ck)
                if isinstance(child, Sequence) and not isinstance(child, (str, bytes, bytearray)):
                    stack.extend(child)
        elif isinstance(cur, Sequence) and not isinstance(cur, (str, bytes, bytearray)):
            stack.extend(cur)
    return False, truncated


def _validate_native_assertion_selector(
    command: str, args: Any
) -> tuple[tuple[str, str] | None, str | None]:
    if args is None:
        return None, f"{command} requires a non-empty text, id, label, or title selector."
    if isinstance(args, str):
        cleaned = args.strip()
        if not cleaned:
            return None, f"{command} selector must not be empty."
        return ("any", cleaned), None
    if isinstance(args, Mapping):
        if not args:
            return None, f"{command} selector mapping must not be empty."
        unsupported = sorted(str(k) for k in args if k not in _SUPPORTED_A11Y_SELECTOR_KEYS)
        if unsupported:
            return (
                None,
                f"Native runner does not support {command} selector keys: "
                f"{', '.join(unsupported)}; use text/id/label/title or install Maestro CLI.",
            )
        matched: list[tuple[str, str]] = []
        for key in ("text", "id", "label", "title"):
            if key in args:
                val = args[key]
                if not isinstance(val, str) or not val.strip():
                    return None, f"{command} selector {key!r} must be a non-empty string."
                matched.append((key, val.strip()))
        if len(matched) != 1:
            return (
                None,
                f"Native runner supports exactly one of text/id/label/title in {command} selector.",
            )
        return matched[0], None
    return (
        None,
        f"Unsupported {command} selector type {type(args).__name__!r}; expected string or mapping.",
    )


def _validate_external_maestro_device_target(device_name: object) -> str:
    """Validate a simulator display name, slug, or UDID for external Maestro mode."""
    if not isinstance(device_name, str):
        raise FabricError(f"device_name must be a string, got {type(device_name).__name__}")
    cleaned = _validate_safe_arg(device_name, "device_name", max_len=128)
    if not cleaned.strip() or cleaned != cleaned.strip():
        raise FabricError(
            f"Invalid device_name {device_name!r}: must not be empty or have "
            "leading/trailing whitespace"
        )
    if cleaned.startswith("-") or "/" in cleaned or "\\" in cleaned or ".." in cleaned:
        raise FabricError(f"Invalid device_name {device_name!r}")
    return cleaned


def _extract_maestro_device_id(dev: Mapping[str, Any]) -> str | None:
    for key in ("udid", "device_id"):
        val = dev.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _resolve_external_maestro_device_id(
    selected: NodeCapabilityManifest,
    driver: SimboxDriver,
    device_name: str,
) -> str:
    """Resolve a Maestro-visible simulator/device UDID from the selected local driver."""
    if selected.backend is BackendKind.ANDROID:
        return _live_android_serial(driver, device_name)
    hint = "Use --native to run on Linux x86sim or ensure the simulator exists on mac-native."
    if selected.backend in _EXTERNAL_MAESTRO_UNSUPPORTED_BACKENDS:
        raise FabricError(
            f"External Maestro CLI cannot target backend {selected.backend.value!r} "
            f"(no Maestro-visible simulator/device ID for {device_name!r})",
            hint=hint,
        )
    try:
        devices = driver.list_devices()
    except (SimboxError, OSError, ValueError) as exc:
        raise FabricError(
            f"Failed to resolve Maestro-visible device ID for {device_name!r} on "
            f"{selected.node_id} ({selected.backend.value}): {exc}",
            hint=hint,
        ) from exc

    is_uuid = is_uuid_identifier(device_name)
    id_matches: list[str] = []
    name_matches: list[Mapping[str, Any]] = []
    for dev in devices:
        if not isinstance(dev, Mapping):
            continue
        cand_id = _extract_maestro_device_id(dev)
        if cand_id is not None and (
            (is_uuid and cand_id.lower() == device_name.lower()) or cand_id == device_name
        ):
            id_matches.append(cand_id)
        if dev.get("name") == device_name and dev.get("isAvailable") is not False:
            name_matches.append(dev)

    resolved_id: str | None = None
    if id_matches:
        resolved_id = id_matches[0]
    elif name_matches:
        unique_ids: list[str] = []
        for matched_dev in name_matches:
            cand_id = _extract_maestro_device_id(matched_dev)
            if cand_id is not None and cand_id not in unique_ids:
                unique_ids.append(cand_id)
        if not unique_ids:
            raise FabricError(
                f"Simulator/device {device_name!r} on {selected.node_id} "
                f"({selected.backend.value}) does not expose a Maestro-visible UDID/device_id",
                hint=hint,
            )
        if len(unique_ids) > 1:
            raise FabricError(
                f"Ambiguous simulator/device name {device_name!r} on {selected.node_id}: "
                f"matched multiple device IDs ({', '.join(unique_ids)})",
                hint="Pass the explicit simulator UDID to --device.",
            )
        resolved_id = unique_ids[0]
    else:
        raise FabricError(
            f"Simulator/device {device_name!r} was not found on {selected.node_id} "
            f"({selected.backend.value}) for external Maestro execution",
            hint=hint,
        )

    clean_id = _validate_safe_arg(resolved_id, "device_id", max_len=128)
    if clean_id.startswith("-"):
        raise FabricError(f"Resolved Maestro device ID must not start with '-': {clean_id!r}")
    return clean_id


def _normalize_a11y_tree_payload(tree_res: DriverActionResult) -> Any:
    raw_tree = tree_res.data.get("elements")
    if raw_tree is None:
        raw_tree = tree_res.data.get("tree", [])
    return sanitize_json_data(raw_tree)


def _run_native_assertion_step(
    step: MaestroStep,
    driver: SimboxDriver,
    selected: NodeCapabilityManifest,
    clean_dev: str,
    clean_timeout: float,
) -> MaestroRunStepResult:
    selector, selector_err = _validate_native_assertion_selector(step.command, step.args)
    if selector_err is not None or selector is None:
        return MaestroRunStepResult(
            index=step.index,
            command=step.command,
            ok=False,
            skipped=False,
            detail=selector_err or f"Invalid selector for {step.command!r}.",
        )
    field, needle = selector
    if not isinstance(driver, SweepCapableDriver):
        return MaestroRunStepResult(
            index=step.index,
            command=step.command,
            ok=False,
            skipped=False,
            detail=(
                f"Backend {selected.backend.value!r} does not support accessibility "
                f"assertions for {step.command!r}; install Maestro CLI for full support"
            ),
        )
    tree_res = driver.capture_accessibility_tree(clean_dev, timeout=clean_timeout)
    if (
        not tree_res.ok
        or tree_res.data.get("supported") is False
        or tree_res.data.get("unsupported") is True
        or tree_res.data.get("parse_failed") is True
    ):
        return MaestroRunStepResult(
            index=step.index,
            command=step.command,
            ok=False,
            skipped=False,
            detail=sanitize_detail(tree_res.detail or "Failed to read UI tree"),
        )
    raw_tree = tree_res.data.get("elements")
    if raw_tree is None:
        raw_tree = tree_res.data.get("tree", [])
    matched, truncated = _tree_matches_selector(raw_tree, field, needle)
    sel_desc = f"{needle!r}" if field == "any" else f"{field}={needle!r}"
    if step.command == "assertNotVisible":
        if matched:
            return MaestroRunStepResult(
                index=step.index,
                command=step.command,
                ok=False,
                skipped=False,
                detail=f"{step.command}({sel_desc}) failed: element was visible.",
            )
        if truncated:
            return MaestroRunStepResult(
                index=step.index,
                command=step.command,
                ok=False,
                skipped=False,
                detail=(
                    f"{step.command}({sel_desc}) failed: accessibility tree exceeded traversal "
                    f"budget ({_MAX_A11Y_TREE_NODES} nodes); assertNotVisible is inconclusive."
                ),
                data={"truncated": True},
            )
        return MaestroRunStepResult(
            index=step.index,
            command=step.command,
            ok=True,
            skipped=False,
            detail=f"{step.command}({sel_desc}) passed.",
        )

    if matched:
        return MaestroRunStepResult(
            index=step.index,
            command=step.command,
            ok=True,
            skipped=False,
            detail=f"{step.command}({sel_desc}) passed.",
        )
    if truncated:
        return MaestroRunStepResult(
            index=step.index,
            command=step.command,
            ok=False,
            skipped=False,
            detail=(
                f"{step.command}({sel_desc}) failed: accessibility tree exceeded traversal "
                f"budget ({_MAX_A11Y_TREE_NODES} nodes) before a match was found."
            ),
            data={"truncated": True},
        )
    return MaestroRunStepResult(
        index=step.index,
        command=step.command,
        ok=False,
        skipped=False,
        detail=f"{step.command}({sel_desc}) failed: element not visible.",
    )


def _parse_wait_animation_seconds(
    args: Any, step_timeout: float
) -> tuple[float | None, str | None]:
    if args is None or (isinstance(args, Mapping) and not args):
        default_s = min(
            DEFAULT_WAIT_ANIMATION_MS / 1000.0,
            step_timeout,
            MAX_WAIT_ANIMATION_SECONDS,
        )
        return default_s, None
    if not isinstance(args, Mapping):
        return None, "waitForAnimationToEnd accepts no arguments or a mapping with 'timeout' (ms)."
    unknown = sorted(str(k) for k in args if k != "timeout")
    if unknown:
        return (
            None,
            f"waitForAnimationToEnd does not support keys: {', '.join(unknown)}.",
        )
    raw_ms = args["timeout"]
    if isinstance(raw_ms, bool) or not isinstance(raw_ms, (int, float)):
        return None, "waitForAnimationToEnd 'timeout' must be a positive number (milliseconds)."
    try:
        numeric_ms = float(raw_ms)
    except OverflowError:
        return None, "waitForAnimationToEnd 'timeout' is out of range."
    if not math.isfinite(numeric_ms) or numeric_ms <= 0:
        return None, "waitForAnimationToEnd 'timeout' must be a finite positive number."
    return min(numeric_ms / 1000.0, step_timeout, MAX_WAIT_ANIMATION_SECONDS), None


def _run_native_wait_for_animation(
    step: MaestroStep,
    driver: SimboxDriver,
    selected: NodeCapabilityManifest,
    clean_dev: str,
    clean_timeout: float,
) -> MaestroRunStepResult:
    wait_seconds, err = _parse_wait_animation_seconds(step.args, clean_timeout)
    if err is not None or wait_seconds is None:
        return MaestroRunStepResult(
            index=step.index,
            command=step.command,
            ok=False,
            skipped=False,
            detail=err or "Invalid waitForAnimationToEnd arguments.",
        )
    if not isinstance(driver, SweepCapableDriver):
        return MaestroRunStepResult(
            index=step.index,
            command=step.command,
            ok=False,
            skipped=True,
            detail=(
                f"Backend {selected.backend.value!r} does not support accessibility-tree "
                "stability polling for 'waitForAnimationToEnd'; "
                "install Maestro CLI for full support."
            ),
        )
    poll_interval = 0.05
    deadline = time.monotonic() + wait_seconds
    prev_tree: Any = None
    has_prev = False
    polls = 0
    while True:
        remaining = deadline - time.monotonic()
        if polls > 0 and remaining <= 0:
            break
        per_call_timeout = max(0.05, min(clean_timeout, remaining if remaining > 0 else 0.05))
        tree_res = driver.capture_accessibility_tree(clean_dev, timeout=per_call_timeout)
        if tree_res.data.get("supported") is False or tree_res.data.get("unsupported") is True:
            return MaestroRunStepResult(
                index=step.index,
                command=step.command,
                ok=False,
                skipped=True,
                detail=sanitize_detail(
                    tree_res.detail
                    or (
                        f"waitForAnimationToEnd requires accessibility-tree stability polling, "
                        f"which is unsupported on {selected.backend.value!r}; install Maestro CLI."
                    )
                ),
            )
        if not tree_res.ok or tree_res.data.get("parse_failed") is True:
            if tree_res.data.get("timed_out") is True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                time.sleep(min(poll_interval, remaining))
                continue
            return MaestroRunStepResult(
                index=step.index,
                command=step.command,
                ok=False,
                skipped=False,
                detail=sanitize_detail(
                    tree_res.detail or "Failed to capture accessibility tree during animation wait."
                ),
            )
        cur_tree = _normalize_a11y_tree_payload(tree_res)
        polls += 1
        now_mono = time.monotonic()
        if has_prev and cur_tree == prev_tree and now_mono <= deadline:
            return MaestroRunStepResult(
                index=step.index,
                command=step.command,
                ok=True,
                skipped=False,
                detail=f"Accessibility tree stabilized after {polls} poll(s).",
                data={
                    "polls": polls,
                    "stabilized": True,
                    "timed_out": False,
                    "status": "stabilized",
                },
            )
        prev_tree = cur_tree
        has_prev = True
        remaining = deadline - now_mono
        if remaining <= 0:
            break
        time.sleep(min(poll_interval, remaining))
    return MaestroRunStepResult(
        index=step.index,
        command=step.command,
        ok=True,
        skipped=False,
        detail=(
            f"waitForAnimationToEnd timed out after {wait_seconds:.2f}s ({polls} poll(s)) "
            "before accessibility tree stabilized; continuing flow."
        ),
        data={
            "polls": polls,
            "timeout_seconds": round(wait_seconds, 3),
            "stabilized": False,
            "timed_out": True,
            "status": "timed_out",
        },
    )


def run_maestro_flow(
    paths: SimboxPaths,
    flow_path: Path | str,
    *,
    device_name: str,
    bundle_id: str | None = None,
    platform: str = "ios",
    allow_run_script: bool = False,
    prefer_native: bool = False,
    dry_run: bool = False,
    screenshot_dir: Path | str | None = None,
    spec: SimboxProjectSpec | None = None,
    policy: PolicyConfig | None = None,
    remote_client: RemoteMeshClient | None = None,
    registry: DriverRegistry | None = None,
    executors: Mapping[str, tuple[NodeCapabilityManifest, SimboxDriver]] | None = None,
    nodes: Sequence[NodeCapabilityManifest] | None = None,
    target_node_id: str | None = None,
    timeout_seconds: float = 120.0,
) -> MaestroRunResult:
    """Validate and execute a Maestro flow via external ``maestro`` or built-in native runner."""
    maestro_bin = None if prefer_native else shutil.which("maestro")
    mode = "external" if maestro_bin is not None else "native"
    clean_dev = (
        _validate_external_maestro_device_target(device_name)
        if mode == "external"
        else validate_driver_device_name(device_name)
    )
    clean_timeout = validate_mesh_timeout(timeout_seconds, field_name="timeout_seconds")
    bundle = _load_maestro_flow_bundle(flow_path, allow_run_script=allow_run_script)
    flow = bundle.flow
    effective_bundle = (
        validate_driver_bundle_id(bundle_id) if bundle_id is not None else flow.app_id
    )
    clean_shot_dir = (
        validate_driver_path(screenshot_dir, "screenshot_dir")
        if screenshot_dir is not None
        else (paths.home / "interop" / "maestro-screenshots")
    )

    router = PolicyRouter(
        policy if policy is not None else (spec.policy if spec is not None else None)
    )
    executor_map, manifests = _discover_nodes_for_interop(
        paths,
        spec=spec,
        remote_client=remote_client,
        registry=registry,
        executors=executors,
        nodes=nodes,
    )
    route_manifests = manifests
    if target_node_id is not None:
        clean_target = validate_fabric_slug(target_node_id, "target_node_id")
        route_manifests = [m for m in manifests if m.node_id == clean_target]
        if not route_manifests:
            raise FabricError(f"Target node {clean_target!r} not found among fabric nodes")

    decision = router.select_node(
        route_manifests,
        RouteRequirements(step=StepKind.TEST, platform=validate_fabric_slug(platform, "platform")),
    )
    selected = decision.selected_node
    if selected is None:
        raise FabricError("No eligible fabric node found for Maestro flow execution")
    driver = validate_executor_binding(selected, executor_map.get(selected.node_id))

    if maestro_bin is not None and bundle_id is not None and effective_bundle != flow.app_id:
        raise FabricError(
            "`--bundle-id` override is not supported when delegating to external `maestro`",
            hint="Pass --native or update appId in the flow YAML.",
        )

    if maestro_bin is None:
        # The portable launch API cannot reset app state or implement Maestro's
        # typed key/value arguments. Refuse before executing any preceding step.
        for step in flow.steps:
            if step.command != "launchApp" or step.args is None:
                continue
            if not isinstance(step.args, Mapping) or any(
                key != "appId" and not (key == "clearState" and value is False)
                for key, value in step.args.items()
            ):
                raise FabricError(
                    "Native Maestro launchApp does not support clearState, arguments or "
                    "other launch options. Use external Maestro for these options."
                )

    if dry_run:
        return MaestroRunResult(
            ok=True,
            mode=mode,
            flow=flow,
            node_id=selected.node_id,
            backend=selected.backend,
            device=clean_dev,
            dry_run=True,
            exit_code=None,
            steps_executed=0,
            step_results=(),
            detail=(
                f"Dry-run validated {len(flow.steps)} Maestro step(s) for {clean_dev!r} "
                f"on {selected.node_id} (mode={mode})."
            ),
        )

    if maestro_bin is not None:
        if "remote" in selected.labels:
            raise FabricError(
                f"Cannot execute local Maestro CLI against remote mesh node {selected.node_id!r}",
                hint=("Target a local node or pass --native to run portable steps via the driver."),
            )
        resolved_device_id = _resolve_external_maestro_device_id(selected, driver, clean_dev)
        if not allow_run_script:
            with _materialize_maestro_snapshot(paths, bundle) as snapshot_flow_path:
                flow_arg = str(snapshot_flow_path)
                if flow_arg.startswith("-"):
                    flow_arg = os.path.abspath(flow_arg)
                cmd = [maestro_bin, "test", "--no-ansi", "--device", resolved_device_id, flow_arg]
                proc = run_argv(cmd, timeout=clean_timeout, c_locale=True, error_cls=FabricError)
        else:
            flow_arg = flow.path or str(flow_path)
            if flow_arg.startswith("-"):
                flow_arg = os.path.abspath(flow_arg)
            cmd = [maestro_bin, "test", "--no-ansi", "--device", resolved_device_id, flow_arg]
            proc = run_argv(cmd, timeout=clean_timeout, c_locale=True, error_cls=FabricError)
        ok = proc.returncode == 0
        return MaestroRunResult(
            ok=ok,
            mode="external",
            flow=flow,
            node_id=selected.node_id,
            backend=selected.backend,
            device=clean_dev,
            dry_run=False,
            exit_code=proc.returncode,
            steps_executed=len(flow.steps),
            step_results=(),
            stdout=sanitize_detail(proc.stdout),
            stderr=sanitize_detail(proc.stderr),
            detail=(
                f"External maestro flow succeeded ({len(flow.steps)} steps)."
                if ok
                else f"External maestro flow failed (exit {proc.returncode})."
            ),
        )

    # Built-in portable native runner over SimboxDriver + SweepCapableDriver
    step_results: list[MaestroRunStepResult] = []
    all_ok = True
    for step in flow.steps:
        if step.command == "launchApp":
            target_app = (
                step.args.get("appId")
                if isinstance(step.args, Mapping) and isinstance(step.args.get("appId"), str)
                else effective_bundle
            )
            if not target_app:
                step_results.append(
                    MaestroRunStepResult(
                        index=step.index,
                        command=step.command,
                        ok=False,
                        skipped=False,
                        detail="launchApp requires appId in flow frontmatter or --bundle-id.",
                    )
                )
                all_ok = False
                break
            res = driver.launch_app(
                clean_dev, validate_driver_bundle_id(target_app), timeout=clean_timeout
            )
            step_results.append(
                MaestroRunStepResult(
                    index=step.index,
                    command=step.command,
                    ok=res.ok,
                    skipped=False,
                    detail=sanitize_detail(res.detail or f"Launched {target_app}"),
                )
            )
            if not res.ok:
                all_ok = False
                break
        elif step.command == "stopApp":
            target_app = (
                step.args.get("appId")
                if isinstance(step.args, Mapping) and isinstance(step.args.get("appId"), str)
                else effective_bundle
            )
            if not target_app:
                step_results.append(
                    MaestroRunStepResult(
                        index=step.index,
                        command=step.command,
                        ok=False,
                        skipped=False,
                        detail="stopApp requires appId in flow frontmatter or --bundle-id.",
                    )
                )
                all_ok = False
                break
            if not isinstance(driver, AppTerminateCapableDriver):
                step_results.append(
                    MaestroRunStepResult(
                        index=step.index,
                        command=step.command,
                        ok=False,
                        skipped=True,
                        detail=(
                            f"Backend {selected.backend.value!r} does not support scoped app "
                            "termination (stopApp) without shutting down the simulator."
                        ),
                    )
                )
                all_ok = False
                break
            res = driver.terminate_app(
                clean_dev, validate_driver_bundle_id(target_app), timeout=clean_timeout
            )
            step_results.append(
                MaestroRunStepResult(
                    index=step.index,
                    command=step.command,
                    ok=res.ok,
                    skipped=False,
                    detail=sanitize_detail(res.detail or f"Terminated {target_app}"),
                )
            )
            if not res.ok:
                all_ok = False
                break
        elif step.command == "takeScreenshot":
            raw_name = (
                step.args if isinstance(step.args, str) and step.args else f"step-{step.index}"
            )
            safe_stem = validate_fabric_slug(raw_name.removesuffix(".png"), "screenshot_name")
            clean_shot_dir.mkdir(parents=True, exist_ok=True)
            out_png = clean_shot_dir / f"{safe_stem}.png"
            res = driver.screenshot(clean_dev, out_png, timeout=clean_timeout)
            step_results.append(
                MaestroRunStepResult(
                    index=step.index,
                    command=step.command,
                    ok=res.ok,
                    skipped=False,
                    detail=sanitize_detail(res.detail or f"Saved screenshot to {out_png}"),
                    data={"path": str(out_png)},
                )
            )
            if not res.ok:
                all_ok = False
                break
        elif step.command in ("assertVisible", "assertNotVisible"):
            step_res = _run_native_assertion_step(step, driver, selected, clean_dev, clean_timeout)
            step_results.append(step_res)
            if not step_res.ok:
                all_ok = False
                break
        elif step.command == "waitForAnimationToEnd":
            step_res = _run_native_wait_for_animation(
                step, driver, selected, clean_dev, clean_timeout
            )
            step_results.append(step_res)
            if not step_res.ok:
                all_ok = False
                break
        else:
            step_results.append(
                MaestroRunStepResult(
                    index=step.index,
                    command=step.command,
                    ok=False,
                    skipped=True,
                    detail=(
                        f"Native subset runner does not implement {step.command!r}; "
                        "install Maestro CLI to execute interactive gesture steps."
                    ),
                )
            )
            all_ok = False
            break

    return MaestroRunResult(
        ok=all_ok,
        mode="native",
        flow=flow,
        node_id=selected.node_id,
        backend=selected.backend,
        device=clean_dev,
        dry_run=False,
        exit_code=0 if all_ok else 1,
        steps_executed=len(step_results),
        step_results=tuple(step_results),
        detail=(
            f"Native Maestro runner completed {len(step_results)}/{len(flow.steps)} step(s)."
            if all_ok
            else f"Native Maestro runner stopped at step {len(step_results)}/{len(flow.steps)}."
        ),
    )


# ---------------------------------------------------------------------------
# xtool 2.0 Probe, Workspace Inspector & Policy-Enforced Runner
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class XtoolProbe:
    """Host capability probe for ``xtool`` (v1 vs v2+), Swift, and XCTest platform files."""

    available: bool
    binary_path: str | None
    raw_version: str | None
    semver: tuple[int, int, int] | None
    is_v2_or_newer: bool
    swift_available: bool
    swift_path: str | None
    xctest_platform_available: bool
    xctest_platform_dir: str | None
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "binary_path": self.binary_path,
            "raw_version": self.raw_version,
            "semver": list(self.semver) if self.semver is not None else None,
            "is_v2_or_newer": self.is_v2_or_newer,
            "swift_available": self.swift_available,
            "swift_path": self.swift_path,
            "xctest_platform_available": self.xctest_platform_available,
            "xctest_platform_dir": self.xctest_platform_dir,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class XtoolWorkspace:
    """Safely inspected ``xtool.yml`` / ``Package.swift`` workspace metadata."""

    root: str
    config_path: str | None
    package_swift_path: str | None
    product_name: str | None
    bundle_id: str | None
    deployment_target: str | None
    format_kind: str
    warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "config_path": self.config_path,
            "package_swift_path": self.package_swift_path,
            "product_name": self.product_name,
            "bundle_id": self.bundle_id,
            "deployment_target": self.deployment_target,
            "format_kind": self.format_kind,
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class XtoolRunResult:
    """Policy-enforced ``xtool`` execution result."""

    ok: bool
    subcommand: str
    step: StepKind
    node_id: str
    backend: BackendKind
    provenance: HardwareProvenance
    policy_rule: PolicyRule
    dry_run: bool
    argv: tuple[str, ...]
    exit_code: int | None
    stdout: str = ""
    stderr: str = ""
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "subcommand": self.subcommand,
            "step": self.step.value,
            "node_id": self.node_id,
            "backend": self.backend.value,
            "provenance": self.provenance.value,
            "policy_rule": self.policy_rule.value,
            "dry_run": self.dry_run,
            "argv": list(self.argv),
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "detail": self.detail,
        }


def probe_xtool_status(
    paths: SimboxPaths,
    *,
    env_overrides: Mapping[str, str] | None = None,
) -> XtoolProbe:
    """Probe ``xtool`` version (detecting 2.0+), Swift toolchain, and XCTest platform files."""
    _ = paths
    xtool_bin = shutil.which("xtool")
    raw_ver = _probe_tool_version(xtool_bin) if xtool_bin else None
    semver = _parse_semver(raw_ver)
    is_v2 = semver is not None and semver[0] >= 2

    swift_path_obj: Path | None = None
    with contextlib.suppress(SimboxError, OSError):
        swift_path_obj = resolve_swift_binary()
    swift_str = str(swift_path_obj) if swift_path_obj is not None else shutil.which("swift")

    xctest = probe_xctest_platform(env_overrides)
    detail_parts: list[str] = []
    if xtool_bin:
        ver_label = raw_ver or "unknown version"
        detail_parts.append(f"xtool found ({ver_label})")
        if is_v2:
            detail_parts.append("v2+ supported")
    else:
        detail_parts.append("xtool not installed on PATH")
    detail_parts.append("swift ready" if swift_str else "swift missing")
    detail_parts.append(
        "XCTest platform ready" if xctest.available else "XCTest platform not configured"
    )
    return XtoolProbe(
        available=xtool_bin is not None,
        binary_path=xtool_bin,
        raw_version=raw_ver,
        semver=semver,
        is_v2_or_newer=is_v2,
        swift_available=swift_str is not None,
        swift_path=swift_str,
        xctest_platform_available=xctest.available,
        xctest_platform_dir=str(xctest.platform_dir) if xctest.platform_dir is not None else None,
        detail="; ".join(detail_parts) + ".",
    )


def inspect_xtool_workspace(workspace_dir: Path | str) -> XtoolWorkspace:
    """Safely inspect an ``xtool`` / SwiftPM workspace without executing Swift code."""
    root = validate_driver_path(workspace_dir, "workspace_dir")
    if os.path.lexists(root) and root.is_symlink():
        raise FabricError(f"Refusing to inspect symlink workspace directory: {root}")
    if not root.is_dir():
        raise FabricError(f"Workspace directory does not exist: {root}")

    config_path: Path | None = None
    for name in ("xtool.yml", "xtool.yaml"):
        cand = root / name
        if os.path.lexists(cand):
            if cand.is_symlink():
                raise FabricError(f"Refusing to read symlink config: {cand}")
            if cand.is_file():
                config_path = cand
                break

    pkg_path = root / "Package.swift"
    has_pkg = False
    if os.path.lexists(pkg_path):
        if pkg_path.is_symlink():
            raise FabricError(f"Refusing to read symlink Package.swift: {pkg_path}")
        has_pkg = pkg_path.is_file()

    product_name: str | None = None
    bundle_id: str | None = None
    deployment_target: str | None = None
    warnings: list[str] = []

    if config_path is not None:
        raw_cfg = read_bounded_regular_bytes(config_path, MAX_XTOOL_CONFIG_BYTES).decode(
            "utf-8", errors="replace"
        )
        for line in raw_cfg.splitlines():
            clean = _strip_yaml_comment(line).strip()
            match = _YAML_KEY_RE.match(clean)
            if match is None:
                continue
            key, val = match.group(1), str(_unquote_yaml_scalar(match.group(2)))
            if key in ("bundleID", "bundleId", "bundle_id") and val:
                with contextlib.suppress(FabricError):
                    bundle_id = validate_driver_bundle_id(val)
            elif key in ("product", "productName", "name") and val and product_name is None:
                product_name = sanitize_detail(val)[:128]
            elif key in ("deploymentTarget", "deployment_target", "iosVersion") and val:
                deployment_target = sanitize_detail(val)[:64]

    if has_pkg:
        raw_pkg = read_bounded_regular_bytes(pkg_path, MAX_XTOOL_CONFIG_BYTES).decode(
            "utf-8", errors="replace"
        )
        if product_name is None:
            m = _SWIFT_PKG_NAME_STRICT_RE.search(raw_pkg)
            if m is not None:
                product_name = sanitize_detail(m.group(1))[:128]

    if config_path is not None and has_pkg:
        fmt = "xtool-swiftpm"
    elif config_path is not None:
        fmt = "xtool-only"
    elif has_pkg:
        fmt = "swiftpm-only"
        warnings.append("Found Package.swift without xtool.yml; run 'xtool dev' or add xtool.yml.")
    else:
        fmt = "unknown"
        warnings.append("Neither xtool.yml nor Package.swift was found in workspace.")

    return XtoolWorkspace(
        root=str(root),
        config_path=str(config_path) if config_path is not None else None,
        package_swift_path=str(pkg_path) if has_pkg else None,
        product_name=product_name,
        bundle_id=bundle_id,
        deployment_target=deployment_target,
        format_kind=fmt,
        warnings=tuple(warnings),
    )


def run_xtool_command(
    paths: SimboxPaths,
    subcommand: str,
    *,
    workspace_dir: Path | str,
    extra_args: Sequence[str] = (),
    spec: SimboxProjectSpec | None = None,
    policy: PolicyConfig | None = None,
    remote_client: RemoteMeshClient | None = None,
    registry: DriverRegistry | None = None,
    executors: Mapping[str, tuple[NodeCapabilityManifest, SimboxDriver]] | None = None,
    nodes: Sequence[NodeCapabilityManifest] | None = None,
    target_node_id: str | None = None,
    dry_run: bool = False,
    timeout_seconds: float = 300.0,
) -> XtoolRunResult:
    """Run an allowlisted ``xtool`` subcommand with mandatory hardware-provenance policy checks."""
    if not isinstance(subcommand, str) or subcommand not in VALID_XTOOL_SUBCOMMANDS:
        allowed = ", ".join(sorted(VALID_XTOOL_SUBCOMMANDS))
        raise FabricError(
            f"Unsupported xtool subcommand {subcommand!r}",
            hint=f"Use one of: {allowed}.",
        )
    if len(extra_args) > MAX_EXTRA_ARGS:
        raise FabricError(f"Too many xtool extra_args ({len(extra_args)} > {MAX_EXTRA_ARGS})")
    clean_extra = tuple(
        _validate_safe_arg(arg, f"extra_args[{idx}]") for idx, arg in enumerate(extra_args)
    )
    clean_ws = validate_driver_path(workspace_dir, "workspace_dir")
    if not clean_ws.is_dir():
        raise FabricError(f"xtool workspace directory does not exist: {clean_ws}")
    clean_timeout = validate_mesh_timeout(timeout_seconds, field_name="timeout_seconds")

    step = _XTOOL_SUBCOMMAND_STEPS[subcommand]
    router = PolicyRouter(
        policy if policy is not None else (spec.policy if spec is not None else None)
    )
    executor_map, manifests = _discover_nodes_for_interop(
        paths,
        spec=spec,
        remote_client=remote_client,
        registry=registry,
        executors=executors,
        nodes=nodes,
    )
    route_manifests = manifests
    if target_node_id is not None:
        clean_target = validate_fabric_slug(target_node_id, "target_node_id")
        route_manifests = [m for m in manifests if m.node_id == clean_target]
        if not route_manifests:
            raise FabricError(f"Target node {clean_target!r} not found among fabric nodes")

    decision = router.select_node(route_manifests, RouteRequirements(step=step))
    selected = decision.selected_node
    if selected is None:
        raise FabricError(f"No policy-compliant node available for xtool {subcommand!r}")
    validate_executor_binding(selected, executor_map.get(selected.node_id), step=step)
    applied_rule = router.effective_policy_rule(step)

    raw_xtool_bin = shutil.which("xtool")
    xtool_bin = os.path.abspath(raw_xtool_bin) if raw_xtool_bin is not None else None
    argv = (xtool_bin or "xtool", subcommand, *clean_extra)
    if dry_run:
        return XtoolRunResult(
            ok=True,
            subcommand=subcommand,
            step=step,
            node_id=selected.node_id,
            backend=selected.backend,
            provenance=selected.provenance,
            policy_rule=applied_rule,
            dry_run=True,
            argv=argv,
            exit_code=None,
            detail=(
                f"Dry-run routed 'xtool {subcommand}' (step={step.value}) to "
                f"{selected.node_id} ({selected.provenance.value})."
            ),
        )

    if "remote" in selected.labels:
        raise FabricError(
            f"xtool {subcommand!r} routed to remote node {selected.node_id!r}; "
            "use 'simbox build' / 'simbox test' for remote mesh step dispatch.",
            hint=f"Run: simbox build --target-node {selected.node_id} -- xtool {subcommand}",
        )
    if xtool_bin is None:
        raise FabricError(
            "xtool CLI is not installed on PATH",
            hint="Install xtool 2.0+ or pass --dry-run to inspect policy routing and argv.",
        )

    try:
        proc = run_argv(
            argv,
            cwd=clean_ws,
            timeout=clean_timeout,
            c_locale=True,
            error_cls=FabricError,
        )
    except SubprocessError as exc:
        return XtoolRunResult(
            ok=False,
            subcommand=subcommand,
            step=step,
            node_id=selected.node_id,
            backend=selected.backend,
            provenance=selected.provenance,
            policy_rule=applied_rule,
            dry_run=False,
            argv=argv,
            exit_code=exc.returncode,
            stdout=sanitize_detail(exc.stdout),
            stderr=sanitize_detail(exc.stderr),
            detail=sanitize_detail(exc.message),
        )

    ok = proc.returncode == 0
    return XtoolRunResult(
        ok=ok,
        subcommand=subcommand,
        step=step,
        node_id=selected.node_id,
        backend=selected.backend,
        provenance=selected.provenance,
        policy_rule=applied_rule,
        dry_run=False,
        argv=argv,
        exit_code=proc.returncode,
        stdout=sanitize_detail(proc.stdout),
        stderr=sanitize_detail(proc.stderr),
        detail=(
            f"xtool {subcommand} succeeded on {selected.node_id}."
            if ok
            else f"xtool {subcommand} failed (exit {proc.returncode})."
        ),
    )


__all__ = [
    "DEFAULT_SIMLOCK_TTL_SECONDS",
    "MAX_EXTRA_ARGS",
    "MAX_MAESTRO_FLOW_BYTES",
    "MAX_MAESTRO_STEPS",
    "MAX_SIMLOCK_LEASE_BYTES",
    "MAX_SIMLOCK_TTL_SECONDS",
    "MAX_XTOOL_CONFIG_BYTES",
    "MIN_SIMLOCK_TTL_SECONDS",
    "VALID_AGENT_DEVICE_ACTIONS",
    "VALID_MAESTRO_COMMANDS",
    "VALID_XTOOL_SUBCOMMANDS",
    "AgentDeviceBinding",
    "AgentDeviceExecResult",
    "InteropStatusReport",
    "InteropToolStatus",
    "MaestroFlow",
    "MaestroRunResult",
    "MaestroRunStepResult",
    "MaestroStep",
    "SimlockLease",
    "XtoolProbe",
    "XtoolRunResult",
    "XtoolWorkspace",
    "acquire_simlock_lease",
    "bind_agent_device_session",
    "build_agent_device_command",
    "inspect_xtool_workspace",
    "list_simlock_leases",
    "load_maestro_flow",
    "parse_maestro_flow",
    "probe_interop_status",
    "probe_xtool_status",
    "release_simlock_lease",
    "run_agent_device_command",
    "run_maestro_flow",
    "run_xtool_command",
]
