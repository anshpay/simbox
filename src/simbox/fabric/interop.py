"""Ecosystem interop adapters for ``simlock``, ``agent-device``, ``Maestro``, and ``xtool 2.0``."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import os
import re
import secrets
import shutil
import socket
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from simbox.core.fs import atomic_write_json, read_bounded_regular_bytes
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
    HardwareProvenance,
    NodeCapabilityManifest,
    PolicyConfig,
    PolicyRule,
    RouteRequirements,
    SimboxProjectSpec,
    StepKind,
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
    enforce_mandatory_policy,
    validate_executor_binding,
)
from simbox.native import resolve_swift_binary
from simbox.paths import SimboxPaths
from simbox.turbo.dev import probe_xctest_platform

MAX_MAESTRO_FLOW_BYTES = 512 * 1024  # 512 KiB
MAX_MAESTRO_STEPS = 256
MAX_XTOOL_CONFIG_BYTES = 256 * 1024  # 256 KiB
MAX_SIMLOCK_LEASE_BYTES = 64 * 1024  # 64 KiB
MIN_SIMLOCK_TTL_SECONDS = 5
MAX_SIMLOCK_TTL_SECONDS = 86_400
DEFAULT_SIMLOCK_TTL_SECONDS = 300
MAX_EXTRA_ARGS = 32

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
    }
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

_SEMVER_RE = re.compile(r"\b(?:v)?(\d+)\.(\d+)(?:\.(\d+))?\b")
_YAML_KEY_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.-]*)\s*:\s*(.*)$")
_SWIFT_PKG_NAME_STRICT_RE = re.compile(r'name\s*:\s*"([^"\r\n]{1,128})"')
_LEASE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{3,63}\Z")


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
    match = _SEMVER_RE.search(text)
    if match is None:
        return None
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3) or "0")
    return (major, minor, patch)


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
    simlock_ver = _probe_tool_version(simlock_bin) if simlock_bin else None
    tools["simlock"] = InteropToolStatus(
        tool="simlock",
        available=simlock_bin is not None,
        binary_path=simlock_bin,
        version=simlock_ver,
        fallback_available=True,
        detail=(
            f"External simlock available at {simlock_bin}"
            if simlock_bin
            else "External simlock not installed; built-in flock lease manager is active."
        ),
        metadata={"leases_dir": str(paths.home / "interop" / "leases")},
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
    fd = os.open(lock_path, flags, 0o600)
    deadline = time.monotonic() + max(0.1, timeout_seconds)
    locked = False
    try:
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
        os.close(fd)


def _is_local_pid_dead(pid: int | None, hostname: str | None) -> bool:
    if pid is None or pid <= 0 or hostname != socket.gethostname():
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except PermissionError:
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
    return dt.astimezone(UTC)


def _read_lease_file(lease_path: Path, now: datetime) -> SimlockLease | None:
    if not lease_path.is_file() or lease_path.is_symlink():
        return None
    try:
        raw = read_bounded_regular_bytes(lease_path, MAX_SIMLOCK_LEASE_BYTES)
        data = strict_json_loads(raw.decode("utf-8"))
    except (SimboxError, OSError, UnicodeDecodeError, ValueError):
        return None
    if not isinstance(data, Mapping):
        return None
    resource = data.get("resource")
    lease_id = data.get("lease_id")
    owner = data.get("owner")
    acquired_at = data.get("acquired_at")
    expires_at = data.get("expires_at")
    ttl = data.get("ttl_seconds")
    if not all(
        isinstance(x, str) and x for x in (resource, lease_id, owner, acquired_at, expires_at)
    ):
        return None
    if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl < 1:
        return None
    exp_dt = _parse_iso_utc(str(expires_at))
    if exp_dt is None:
        return None
    pid_raw = data.get("pid")
    pid = pid_raw if isinstance(pid_raw, int) and not isinstance(pid_raw, bool) else None
    host_raw = data.get("hostname")
    hostname = host_raw if isinstance(host_raw, str) else None
    process_scoped = data.get("process_scoped") is True
    is_expired = exp_dt <= now or (process_scoped and _is_local_pid_dead(pid, hostname))
    return SimlockLease(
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


def acquire_simlock_lease(
    paths: SimboxPaths,
    resource: str,
    *,
    owner: str | None = None,
    ttl_seconds: int = DEFAULT_SIMLOCK_TTL_SECONDS,
    timeout_seconds: float = 10.0,
    reentrant: bool = False,
    process_scoped: bool = False,
    owner_pid: int | None = None,
    prefer_builtin: bool = False,
) -> SimlockLease:
    """Acquire an exclusive lease for ``resource`` via external ``simlock`` or built-in flock."""
    clean_resource = validate_fabric_slug(resource, "resource")
    clean_owner = validate_fabric_slug(owner or f"pid-{os.getpid()}", "owner")
    clean_ttl = validate_int_range(
        ttl_seconds,
        label="ttl_seconds",
        minimum=MIN_SIMLOCK_TTL_SECONDS,
        maximum=MAX_SIMLOCK_TTL_SECONDS,
        error_cls=FabricError,
    )
    clean_timeout = validate_mesh_timeout(timeout_seconds, field_name="timeout_seconds")

    simlock_bin = None if prefer_builtin else shutil.which("simlock")
    if simlock_bin is not None:
        proc = run_argv(
            [
                simlock_bin,
                "acquire",
                "--resource",
                clean_resource,
                "--owner",
                clean_owner,
                "--ttl",
                str(clean_ttl),
                "--json",
            ],
            timeout=clean_timeout,
            c_locale=True,
            error_cls=FabricError,
        )
        if proc.returncode != 0:
            raise FabricError(
                f"simlock acquire failed (exit {proc.returncode}): "
                f"{sanitize_detail(proc.stderr or proc.stdout)}",
                hint="Inspect active leases or release the conflicting lease before retrying.",
            )
        now = datetime.now(UTC)
        acquired_iso = now.isoformat().replace("+00:00", "Z")
        expires_iso = (now + timedelta(seconds=clean_ttl)).isoformat().replace("+00:00", "Z")
        lease_id = f"ext-{secrets.token_hex(8)}"
        if proc.stdout.strip():
            with contextlib.suppress(ValueError):
                parsed = strict_json_loads(proc.stdout)
                if isinstance(parsed, Mapping) and isinstance(parsed.get("lease_id"), str):
                    candidate = parsed["lease_id"].strip()
                    if _LEASE_ID_RE.match(candidate):
                        lease_id = candidate
        return SimlockLease(
            lease_id=lease_id,
            resource=clean_resource,
            owner=clean_owner,
            acquired_at=acquired_iso,
            expires_at=expires_iso,
            ttl_seconds=clean_ttl,
            backend_mode="external",
            pid=os.getpid(),
            hostname=socket.gethostname(),
            active=True,
            expired=False,
            detail=f"Acquired external simlock lease {lease_id} for {clean_resource}.",
        )

    leases_dir = _simlock_leases_dir(paths)
    lease_file = leases_dir / f"{clean_resource}.json"
    with _simlock_dir_lock(leases_dir, timeout_seconds=clean_timeout):
        now = datetime.now(UTC)
        existing = _read_lease_file(lease_file, now)
        if existing is not None and existing.active:
            if not (reentrant and existing.owner == clean_owner):
                raise FabricError(
                    f"Resource {clean_resource!r} is already leased by {existing.owner!r} "
                    f"(lease_id={existing.lease_id}, expires_at={existing.expires_at})",
                    hint=(
                        f"Wait until {existing.expires_at} or run "
                        f"'simbox interop simlock release {clean_resource} --force'."
                    ),
                )
            lease_id = existing.lease_id
        else:
            lease_id = f"lease-{secrets.token_hex(8)}"

        acquired_iso = now.isoformat().replace("+00:00", "Z")
        expires_iso = (now + timedelta(seconds=clean_ttl)).isoformat().replace("+00:00", "Z")
        effective_pid: int | None = None
        if process_scoped:
            effective_pid = (
                validate_int_range(owner_pid, label="owner_pid", minimum=1, error_cls=FabricError)
                if owner_pid is not None
                else os.getpid()
            )
        lease = SimlockLease(
            lease_id=lease_id,
            resource=clean_resource,
            owner=clean_owner,
            acquired_at=acquired_iso,
            expires_at=expires_iso,
            ttl_seconds=clean_ttl,
            backend_mode="builtin",
            pid=effective_pid,
            hostname=socket.gethostname(),
            process_scoped=process_scoped,
            active=True,
            expired=False,
            detail=f"Acquired built-in simlock lease {lease_id} for {clean_resource}.",
        )
        atomic_write_json(lease_file, lease.to_dict(), mode=0o600)
        return lease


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
    clean_resource = validate_fabric_slug(resource, "resource")
    clean_timeout = validate_mesh_timeout(timeout_seconds, field_name="timeout_seconds")
    if lease_id is not None and (not isinstance(lease_id, str) or not _LEASE_ID_RE.match(lease_id)):
        raise FabricError(f"Invalid lease_id {lease_id!r}")
    clean_owner = validate_fabric_slug(owner, "owner") if owner is not None else None

    simlock_bin = None if prefer_builtin else shutil.which("simlock")
    if simlock_bin is not None:
        cmd = [simlock_bin, "release", "--resource", clean_resource]
        if lease_id is not None:
            cmd.extend(["--lease-id", lease_id])
        if force:
            cmd.append("--force")
        proc = run_argv(cmd, timeout=clean_timeout, c_locale=True, error_cls=FabricError)
        if proc.returncode != 0:
            raise FabricError(
                f"simlock release failed (exit {proc.returncode}): "
                f"{sanitize_detail(proc.stderr or proc.stdout)}"
            )
        return {
            "ok": True,
            "released": True,
            "resource": clean_resource,
            "backend_mode": "external",
            "detail": f"Released external simlock lease for {clean_resource}.",
        }

    leases_dir = _simlock_leases_dir(paths)
    lease_file = leases_dir / f"{clean_resource}.json"
    with _simlock_dir_lock(leases_dir, timeout_seconds=clean_timeout):
        now = datetime.now(UTC)
        existing = _read_lease_file(lease_file, now)
        if existing is None:
            lease_file.unlink(missing_ok=True)
            return {
                "ok": True,
                "released": False,
                "resource": clean_resource,
                "backend_mode": "builtin",
                "detail": f"No active lease held for {clean_resource}.",
            }
        if not force and existing.active:
            if lease_id is not None and existing.lease_id != lease_id:
                raise FabricError(
                    f"Lease ID mismatch for {clean_resource!r}: held by {existing.lease_id!r}, "
                    f"not {lease_id!r}",
                    hint="Pass the matching --lease-id or use --force.",
                )
            if clean_owner is not None and existing.owner != clean_owner:
                raise FabricError(
                    f"Lease owner mismatch for {clean_resource!r}: held by {existing.owner!r}, "
                    f"not {clean_owner!r}",
                    hint="Pass the matching --owner or use --force.",
                )
        lease_file.unlink(missing_ok=True)
        return {
            "ok": True,
            "released": True,
            "resource": clean_resource,
            "lease_id": existing.lease_id,
            "owner": existing.owner,
            "backend_mode": "builtin",
            "detail": f"Released built-in simlock lease {existing.lease_id} for {clean_resource}.",
        }


def list_simlock_leases(
    paths: SimboxPaths,
    *,
    include_expired: bool = False,
) -> tuple[SimlockLease, ...]:
    """List current built-in simlock leases stored under ``SIMBOX_HOME/interop/leases``."""
    leases_dir = _simlock_leases_dir(paths)
    now = datetime.now(UTC)
    found: list[SimlockLease] = []
    with _simlock_dir_lock(leases_dir):
        for entry in sorted(leases_dir.iterdir(), key=lambda p: p.name):
            if not entry.name.endswith(".json"):
                continue
            lease = _read_lease_file(entry, now)
            if lease is None:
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

    effective_policy = enforce_mandatory_policy(
        policy if policy is not None else (spec.policy if spec is not None else None)
    )
    router = PolicyRouter(effective_policy)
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
    if resolved_udid is None:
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


def _unquote_yaml_scalar(raw: str) -> Any:
    text = raw.strip()
    if not text:
        return ""
    if (text.startswith('"') and text.endswith('"') and len(text) >= 2) or (
        text.startswith("'") and text.endswith("'") and len(text) >= 2
    ):
        return text[1:-1]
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
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif (
            ch == "#" and not in_single and not in_double and (idx == 0 or line[idx - 1].isspace())
        ):
            return line[:idx]
    return line


def parse_maestro_flow(
    source: str,
    *,
    path: str | None = None,
    allow_run_script: bool = False,
) -> MaestroFlow:
    """Parse and security-validate a Maestro YAML flow using pure stdlib."""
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
                    inner = [t.strip() for t in val[1:-1].split(",") if t.strip()]
                    tags.extend(str(_unquote_yaml_scalar(t)) for t in inner)
                else:
                    section = "tags"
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

    def _flush_step() -> None:
        nonlocal cur_cmd, cur_args, cur_line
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
        if cur_cmd == "runScript" and not allow_run_script:
            raise FabricError(
                f"Maestro flow uses 'runScript' at line {cur_line}, which is blocked by default",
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

    for rel_idx, raw_line in enumerate(body_lines):
        lineno = body_start + rel_idx + 1
        clean = _strip_yaml_comment(raw_line).rstrip()
        if not clean.strip():
            continue
        indent = len(clean) - len(clean.lstrip(" "))
        stripped = clean.strip()
        if stripped.startswith("- "):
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
                cur_args = {} if not val_text else _unquote_yaml_scalar(val_text)
            else:
                cur_cmd = str(_unquote_yaml_scalar(item))
                cur_args = None
        elif cur_cmd is not None and indent > cur_indent:
            match = _YAML_KEY_RE.match(stripped)
            if match is None:
                raise FabricError(
                    f"Invalid nested Maestro step property at line {lineno}: {stripped!r}"
                )
            if not isinstance(cur_args, dict):
                cur_args = {}
            cur_args[match.group(1)] = _unquote_yaml_scalar(match.group(2))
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


def load_maestro_flow(
    flow_path: Path | str,
    *,
    allow_run_script: bool = False,
) -> MaestroFlow:
    """Read and validate a Maestro YAML flow file from disk (refusing symlinks)."""
    clean_path = validate_driver_path(flow_path, "flow_path")
    raw = read_bounded_regular_bytes(clean_path, MAX_MAESTRO_FLOW_BYTES)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise FabricError(f"Maestro flow {clean_path} is not valid UTF-8: {exc}") from exc
    return parse_maestro_flow(text, path=str(clean_path), allow_run_script=allow_run_script)


def _tree_contains_text(elements: Any, expected: str) -> bool:
    needle = expected.strip().lower()
    if not needle:
        return False
    stack: list[Any] = [elements]
    visited = 0
    while stack and visited < 10_000:
        cur = stack.pop()
        visited += 1
        if isinstance(cur, Mapping):
            if cur.get("hidden") is True or cur.get("visible") is False:
                continue
            for key in ("label", "accessibilityLabel", "title", "text", "name", "identifier"):
                val = cur.get(key)
                if isinstance(val, str) and needle in val.lower():
                    return True
            for ck in ("children", "elements", "subviews"):
                child = cur.get(ck)
                if isinstance(child, Sequence) and not isinstance(child, (str, bytes)):
                    stack.extend(child)
        elif isinstance(cur, Sequence) and not isinstance(cur, (str, bytes)):
            stack.extend(cur)
    return False


def _extract_step_target_text(args: Any) -> str:
    if isinstance(args, str):
        return args
    if isinstance(args, Mapping):
        for key in ("text", "id", "label"):
            val = args.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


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
    clean_dev = validate_driver_device_name(device_name)
    clean_timeout = validate_mesh_timeout(timeout_seconds, field_name="timeout_seconds")
    flow = load_maestro_flow(flow_path, allow_run_script=allow_run_script)
    effective_bundle = (
        validate_driver_bundle_id(bundle_id) if bundle_id is not None else flow.app_id
    )
    clean_shot_dir = (
        validate_driver_path(screenshot_dir, "screenshot_dir")
        if screenshot_dir is not None
        else (paths.home / "interop" / "maestro-screenshots")
    )

    effective_policy = enforce_mandatory_policy(
        policy if policy is not None else (spec.policy if spec is not None else None)
    )
    router = PolicyRouter(effective_policy)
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

    maestro_bin = None if prefer_native else shutil.which("maestro")
    mode = "external" if maestro_bin is not None else "native"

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
        cmd = [maestro_bin, "test", "--no-ansi", "--device", clean_dev, str(flow_path)]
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
            needle = _extract_step_target_text(step.args)
            if not isinstance(driver, SweepCapableDriver):
                step_results.append(
                    MaestroRunStepResult(
                        index=step.index,
                        command=step.command,
                        ok=False,
                        skipped=False,
                        detail=(
                            f"Backend {selected.backend.value!r} does not support accessibility "
                            f"assertions for {step.command!r}; install Maestro CLI for full support"
                        ),
                    )
                )
                all_ok = False
                break
            tree_res = driver.capture_accessibility_tree(clean_dev, timeout=clean_timeout)
            if not tree_res.ok or tree_res.data.get("parse_failed") is True:
                step_results.append(
                    MaestroRunStepResult(
                        index=step.index,
                        command=step.command,
                        ok=False,
                        skipped=False,
                        detail=sanitize_detail(tree_res.detail or "Failed to read UI tree"),
                    )
                )
                all_ok = False
                break
            raw_tree = tree_res.data.get("elements")
            if raw_tree is None:
                raw_tree = tree_res.data.get("tree", [])
            found = _tree_contains_text(raw_tree, needle)
            passed = found if step.command == "assertVisible" else (not found)
            step_results.append(
                MaestroRunStepResult(
                    index=step.index,
                    command=step.command,
                    ok=passed,
                    skipped=False,
                    detail=(
                        f"{step.command}({needle!r}) passed."
                        if passed
                        else f"{step.command}({needle!r}) failed (found={found})."
                    ),
                )
            )
            if not passed:
                all_ok = False
                break
        elif step.command == "waitForAnimationToEnd":
            time.sleep(0.05)
            step_results.append(
                MaestroRunStepResult(
                    index=step.index,
                    command=step.command,
                    ok=True,
                    skipped=False,
                    detail="Completed animation settle wait.",
                )
            )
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
    effective_policy = enforce_mandatory_policy(
        policy if policy is not None else (spec.policy if spec is not None else None)
    )
    router = PolicyRouter(effective_policy)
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

    xtool_bin = shutil.which("xtool")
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
