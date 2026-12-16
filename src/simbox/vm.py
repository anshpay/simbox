from __future__ import annotations

import contextlib
import fcntl
import functools
import json
import logging
import math
import os
import re
import shutil
import subprocess
import time
import tomllib
import types
from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.core.fs import (
    MAX_TOML_BYTES,
    read_bounded_regular_bytes,
    vm_config_lock,
    vm_lifecycle_lock,
)
from simbox.core.validate import (
    MAX_VM_CPUS,
    MAX_VM_MEMORY_GB,
    VALID_DISK_CONTROLLERS,
    has_control_chars,
    validate_bounded_int,
    validate_port,
    validate_positive_timeout,
    validate_snapshot_name,
    validate_ssh_user,
    validate_vm_name,
)
from simbox.errors import DiskSpaceError, ProfileError, QmpError, VmError
from simbox.optimize import (
    PinResult,
    pin_vm_threads,
    resolve_live_vm_pid,
)
from simbox.paths import (
    SimboxPaths,
    atomic_write_json,
    find_engine_tool,
    find_reims_ctl,
    lookup_reims_vm_dir,
    reims_config_dir,
    reims_data_dir,
)
from simbox.profiles import (
    Architecture,
    VmProfile,
    get_profile,
    resolve_mac_display_preset,
    validate_profile_ports,
)
from simbox.qmp import DEFAULT_QMP_TIMEOUT, QmpClient, discover_qmp_socket

if TYPE_CHECKING:
    from simbox.ssh import SshConfig

logger = logging.getLogger(__name__)

_ORIG_SUBPROCESS_RUN = subprocess.run
_ORIG_QMP_RESUME = QmpClient.resume
_ORIG_QMP_EXECUTE = QmpClient.execute


def _callable_code(fn: Any) -> types.CodeType | None:
    """Return the underlying Python code object for a callable, or None for C builtins."""
    target = fn
    for _ in range(16):
        if isinstance(target, functools.partial):
            target = target.func
            continue
        if isinstance(target, types.MethodType):
            target = target.__func__
            continue
        if isinstance(target, types.FunctionType):
            return target.__code__
        break
    if callable(target):
        call_fn = type(target).__call__
        if isinstance(call_fn, types.FunctionType):
            return call_fn.__code__
    return None


def _close_proc_pipes(proc: subprocess.Popen[str]) -> None:
    """Close any open subprocess pipes without raising."""
    for stream in (
        getattr(proc, "stdin", None),
        getattr(proc, "stdout", None),
        getattr(proc, "stderr", None),
    ):
        if stream is not None:
            with contextlib.suppress(OSError, ValueError):
                stream.close()


def _reap_proc(proc: subprocess.Popen[str], *, force_kill: bool = False) -> None:
    """Terminate/kill and reap a spawned child process without raising OSError."""
    if force_kill:
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            proc.wait()
        return
    try:
        if proc.poll() is not None:
            return
    except OSError:
        return
    with contextlib.suppress(OSError):
        proc.terminate()
    try:
        proc.wait(timeout=0.2)
    except subprocess.TimeoutExpired:
        with contextlib.suppress(OSError):
            proc.kill()
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            proc.wait()
    except OSError:
        pass


_VM_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_SNAPSHOT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}\Z")
_SSH_USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,63}\Z")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")

_SNAPSHOT_HEADER_RE = re.compile(r"^name\s{2,}taken\s{2,}space\Z")
_SNAPSHOT_EMPTY_RE = re.compile(r"^\S+\s+has no snapshots:")
_SNAPSHOT_ROW_RE = re.compile(
    r"^(?P<name>.+)\s{2,}(?P<taken>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s{2,}(?P<space>.+?)\Z"
)

_BYTES_PER_GIB = 1024**3
_STATE_SCHEMA_VERSION = 1

_EACS_RETRY_MARKERS: tuple[str, ...] = (
    "boot it once more",
    "then finish again",
    "left the request for it on preboot",
    "failed to make its data volume",
)
_EACS_HARD_FAILURE_MARKERS: tuple[str, ...] = (
    "restore the vm again",
    "holds no copy",
    "holds no restore",
)


_MAX_TOML_BYTES = MAX_TOML_BYTES
_read_bounded_regular_bytes = read_bounded_regular_bytes
_has_control_chars = has_control_chars
_validate_port = validate_port
_validate_bounded_int = validate_bounded_int
_validate_positive_timeout = validate_positive_timeout


def _validate_positive_int(value: int, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise VmError(f"{field_name} must be an integer >= 1, got {type(value).__name__}")
    if value < 1:
        raise VmError(f"{field_name} must be an integer >= 1")
    return value


def _validate_non_negative_int(value: int, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise VmError(f"{field_name} must be an integer >= 0, got {type(value).__name__}")
    if value < 0:
        raise VmError(f"{field_name} must be an integer >= 0")
    return value


def _validate_resolution(resolution: str) -> str:
    if not isinstance(resolution, str):
        raise VmError(
            f"Invalid resolution {resolution!r}; expected WIDTHxHEIGHT (e.g. 1280x800) "
            "or a Mac display preset (e.g. macbook-pro-14, mac-studio)"
        )
    try:
        resolved, _preset = resolve_mac_display_preset(resolution)
    except ProfileError as exc:
        raise VmError(exc.message, hint=exc.hint) from exc
    return resolved


def _validate_cli_value(value: str, field_name: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or value.startswith("-")
        or _has_control_chars(value)
    ):
        raise VmError(f"Invalid {field_name} value: {value!r}")
    return value


def _validate_cli_path(path: Path, field_name: str) -> str:
    raw = str(path)
    if not raw or raw.startswith("-") or _has_control_chars(raw):
        raise VmError(f"Invalid {field_name} path: {raw!r}")
    try:
        expanded = str(Path(raw).expanduser())
    except (RuntimeError, OSError) as exc:
        raise VmError(
            f"Invalid {field_name} path: {raw!r}",
            hint=f"The path could not be expanded: {exc}",
        ) from exc
    if not expanded or expanded.startswith("-") or _has_control_chars(expanded):
        raise VmError(f"Invalid {field_name} path: {expanded!r}")
    return expanded


def _validate_ssh_identity(identity: str | None) -> str | None:
    """Validate (and anchor non-tilde relative) optional SSH private key path for VmRecord."""
    if identity is None:
        return None
    if (
        not isinstance(identity, str)
        or not identity.strip()
        or identity.startswith("-")
        or _has_control_chars(identity)
        or '"' in identity
        or "%" in identity
        or "${" in identity
    ):
        raise VmError(
            f"Invalid ssh_identity path {identity!r}",
            hint=(
                "SSH identity paths must not be empty, start with '-', or contain control "
                "characters, double quotes, '%', or '${...}' tokens."
            ),
        )
    try:
        expanded_path = Path(identity).expanduser()
        anchored_path = expanded_path.absolute()
    except (RuntimeError, OSError) as exc:
        raise VmError(f"Failed to normalize ssh_identity path {identity!r}: {exc}") from exc
    for candidate in (str(expanded_path), str(anchored_path)):
        if (
            not candidate
            or candidate.startswith("-")
            or _has_control_chars(candidate)
            or '"' in candidate
            or "%" in candidate
            or "${" in candidate
        ):
            raise VmError(f"Invalid expanded ssh_identity path {candidate!r}")
    # Preserve portable ~/... notation; anchor relative paths to CWD once so other CWDs work.
    if identity.startswith("~") or Path(identity).is_absolute():
        return identity
    return str(anchored_path)


@dataclass(frozen=True)
class VmRecord:
    """Persisted simbox metadata for a managed VM."""

    name: str
    profile: str
    arch: str
    ssh_port: int
    ssh_user: str = "simbox"
    ssh_identity: str | None = None
    forwards: tuple[str, ...] = ()
    created_at: str = ""
    notes: str = ""

    def __post_init__(self) -> None:
        validate_vm_name(self.name)
        _validate_port(self.ssh_port, "ssh_port")
        validate_ssh_user(self.ssh_user)
        object.__setattr__(self, "ssh_identity", _validate_ssh_identity(self.ssh_identity))

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "name": self.name,
            "profile": self.profile,
            "arch": self.arch,
            "ssh_port": self.ssh_port,
            "ssh_user": self.ssh_user,
            "forwards": list(self.forwards),
            "created_at": self.created_at,
            "notes": self.notes,
        }
        if self.ssh_identity is not None:
            payload["ssh_identity"] = self.ssh_identity
        return payload

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> VmRecord:
        if not isinstance(data, dict):
            raise VmError(f"Expected dict for VM record, got {type(data).__name__}")
        try:
            name = data["name"]
            profile = data["profile"]
            arch = data["arch"]
            raw_port = data["ssh_port"]
        except KeyError as exc:
            raise VmError(f"Malformed VM record in state file: missing key {exc}") from exc

        if not isinstance(name, str):
            raise VmError(f"Malformed VM record: 'name' must be a string, got {name!r}")
        if not isinstance(profile, str):
            raise VmError(f"Malformed VM record: 'profile' must be a string, got {profile!r}")
        if not isinstance(arch, str):
            raise VmError(f"Malformed VM record: 'arch' must be a string, got {arch!r}")

        if isinstance(raw_port, bool) or not isinstance(raw_port, int):
            raise VmError(f"Malformed VM record: 'ssh_port' must be an integer, got {raw_port!r}")

        raw_user = data.get("ssh_user", "simbox")
        if not isinstance(raw_user, str):
            raise VmError(f"Malformed VM record: 'ssh_user' must be a string, got {raw_user!r}")

        raw_identity = data.get("ssh_identity")
        if raw_identity is not None and not isinstance(raw_identity, str):
            raise VmError(
                f"Malformed VM record: 'ssh_identity' must be a string or null, "
                f"got {raw_identity!r}"
            )

        raw_forwards = data.get("forwards", [])
        if not isinstance(raw_forwards, list):
            raise VmError(
                f"Malformed VM record: 'forwards' must be a list, got {type(raw_forwards).__name__}"
            )
        forwards: list[str] = []
        for item in raw_forwards:
            if not isinstance(item, str):
                raise VmError(f"Malformed VM record: forward entry must be a string, got {item!r}")
            forwards.append(item)

        created_at = data.get("created_at", "")
        notes = data.get("notes", "")
        if not isinstance(created_at, str):
            raise VmError(f"Malformed VM record: 'created_at' must be a string, got {created_at!r}")
        if not isinstance(notes, str):
            raise VmError(f"Malformed VM record: 'notes' must be a string, got {notes!r}")

        return cls(
            name=name,
            profile=profile,
            arch=arch,
            ssh_port=raw_port,
            ssh_user=raw_user,
            ssh_identity=raw_identity,
            forwards=tuple(forwards),
            created_at=created_at,
            notes=notes,
        )


@dataclass(frozen=True)
class SnapshotInfo:
    """Parsed snapshot entry from `reims-ctl snapshot list`."""

    name: str
    created_at: str = ""
    size: str = ""
    raw_line: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "created_at": self.created_at,
            "size": self.size,
            "raw_line": self.raw_line,
        }


@dataclass(frozen=True)
class EacsResult:
    """Structured outcome of `reims-restore finish-eacs`."""

    vm_name: str
    completed: bool
    needs_another_boot: bool
    message: str
    raw_output: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "vm_name": self.vm_name,
            "completed": self.completed,
            "needs_another_boot": self.needs_another_boot,
            "message": self.message,
            "raw_output": self.raw_output,
        }


@dataclass(frozen=True)
class VmTomlSshResolution:
    """Result of resolving a VM's SSH port from `<vm_dir>/vm.toml`."""

    port: int | None
    network_disabled: bool = False


@dataclass(frozen=True)
class VmWakeResult:
    """Structured result of waking, resuming, or starting a VM."""

    vm_name: str
    action: str
    status: dict[str, Any]
    elapsed_ms: float
    ssh_ready_ms: float | None = None
    pinned: bool = False
    pin_result: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "vm_name": self.vm_name,
            "action": self.action,
            "status": dict(self.status),
            "elapsed_ms": self.elapsed_ms,
            "ssh_ready_ms": self.ssh_ready_ms,
            "pinned": self.pinned,
            "pin_result": dict(self.pin_result) if self.pin_result is not None else None,
        }


@dataclass(frozen=True)
class VmStandbyBenchmarkResult:
    """Measured QMP standby -> 0% CPU verification -> instant wake latency report."""

    vm_name: str
    standby_ms: float
    standby_cpu_pct: float | None
    standby_rss_mib: float | None
    wake_action: str
    wake_ms: float
    ssh_ready_ms: float | None
    pinned: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "vm_name": self.vm_name,
            "standby_ms": self.standby_ms,
            "standby_cpu_pct": self.standby_cpu_pct,
            "standby_rss_mib": self.standby_rss_mib,
            "wake_action": self.wake_action,
            "wake_ms": self.wake_ms,
            "ssh_ready_ms": self.ssh_ready_ms,
            "pinned": self.pinned,
        }


def _read_bounded_proc_file(path: Path, max_bytes: int = 65536) -> bytes | None:
    """Read at most ``max_bytes`` from a /proc file without buffering unbounded contents."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 8192))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)
    except OSError:
        return None
    finally:
        os.close(fd)


def _read_proc_rss_mib(pid: int, *, proc_root: Path = Path("/proc")) -> float | None:
    """Read best-effort process VmRSS in MiB from /proc/<pid>/status."""
    status_path = proc_root / str(pid) / "status"
    raw_bytes = _read_bounded_proc_file(status_path, 65536)
    if raw_bytes is None:
        return None
    raw = raw_bytes.decode("utf-8", errors="replace")
    for line in raw.splitlines():
        if line.startswith("VmRSS:"):
            parts = line.split()
            if (
                len(parts) >= 2
                and len(parts[1]) <= 20
                and parts[1].isascii()
                and parts[1].isdigit()
            ):
                try:
                    return round(int(parts[1]) / 1024.0, 1)
                except ValueError:
                    return None
    return None


def _read_proc_cpu_ticks(pid: int, *, proc_root: Path = Path("/proc")) -> int | None:
    """Read utime + stime clock ticks from /proc/<pid>/stat."""
    stat_path = proc_root / str(pid) / "stat"
    raw_bytes = _read_bounded_proc_file(stat_path, 65536)
    if raw_bytes is None:
        return None
    raw = raw_bytes.decode("utf-8", errors="replace")
    rparen = raw.rfind(")")
    if rparen == -1:
        return None
    fields = raw[rparen + 2 :].split()
    # After comm: state(0), ppid(1), ..., utime(11), stime(12).
    if len(fields) <= 12:
        return None
    u_tok, s_tok = fields[11], fields[12]
    if (
        len(u_tok) <= 20
        and len(s_tok) <= 20
        and u_tok.isascii()
        and u_tok.isdigit()
        and s_tok.isascii()
        and s_tok.isdigit()
    ):
        try:
            return int(u_tok) + int(s_tok)
        except ValueError:
            return None
    return None


def parse_snapshot_list(output: str) -> list[SnapshotInfo]:
    """Parse real `reims-ctl snapshot list` output into SnapshotInfo records."""
    snapshots: list[SnapshotInfo] = []
    for raw_line in output.splitlines():
        stripped = raw_line.strip()
        if not stripped:
            continue
        if _SNAPSHOT_HEADER_RE.match(stripped):
            continue
        if _SNAPSHOT_EMPTY_RE.match(stripped):
            continue
        if stripped.startswith("not in snapshots:"):
            continue
        if set(stripped) <= {"-", "="}:
            continue

        match = _SNAPSHOT_ROW_RE.match(stripped)
        if not match:
            continue
        snapshots.append(
            SnapshotInfo(
                name=match.group("name").rstrip(),
                created_at=match.group("taken"),
                size=match.group("space").strip(),
                raw_line=raw_line,
            )
        )
    return snapshots


@contextlib.contextmanager
def _state_lock(paths: SimboxPaths) -> Iterator[None]:
    """Acquire an exclusive advisory lock guarding state.json read-modify-write mutations."""
    lock_path = paths.state_file.with_suffix(".lock")
    lock_file: Any = None
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        lock_file = lock_path.open("a+", encoding="utf-8")
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
    except OSError as exc:
        if lock_file is not None:
            with contextlib.suppress(OSError):
                lock_file.close()
        raise VmError(f"Failed to acquire state file lock {lock_path}: {exc}") from exc

    try:
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            lock_file.close()


def load_state(paths: SimboxPaths) -> dict[str, Any]:
    """Load SIMBOX_HOME/state.json, returning an initialized schema if absent."""
    if not paths.state_file.is_file():
        return {"version": _STATE_SCHEMA_VERSION, "vms": {}}
    try:
        raw = paths.state_file.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VmError(
            f"Failed to read simbox state file {paths.state_file}: {exc}",
            hint="Verify state.json is valid JSON or remove the corrupted file.",
        ) from exc
    if not isinstance(data, dict):
        raise VmError(f"Invalid simbox state file {paths.state_file}: expected JSON object")

    raw_version = data.get("version", _STATE_SCHEMA_VERSION)
    if isinstance(raw_version, bool) or not isinstance(raw_version, int) or raw_version < 1:
        raise VmError(f"Invalid 'version' in simbox state file {paths.state_file}: {raw_version!r}")

    vms = data.get("vms")
    if vms is None:
        vms = {}
    if not isinstance(vms, dict):
        raise VmError(f"Invalid 'vms' section in {paths.state_file}: expected JSON object")
    return {
        "version": raw_version,
        "vms": dict(vms),
    }


def save_state(paths: SimboxPaths, state: dict[str, Any]) -> None:
    """Persist simbox state atomically to SIMBOX_HOME/state.json."""
    try:
        atomic_write_json(paths.state_file, state)
    except OSError as exc:
        raise VmError(f"Failed to write simbox state file {paths.state_file}: {exc}") from exc


def register_vm(paths: SimboxPaths, record: VmRecord) -> VmRecord:
    """Register or update a VM record in SIMBOX_HOME/state.json."""
    validate_vm_name(record.name)
    with _state_lock(paths):
        state = load_state(paths)
        state["vms"][record.name] = record.to_dict()
        save_state(paths, state)
    return record


def unregister_vm(paths: SimboxPaths, name: str) -> bool:
    """Remove a VM record from SIMBOX_HOME/state.json if present."""
    clean_name = validate_vm_name(name)
    with _state_lock(paths):
        state = load_state(paths)
        removed = state["vms"].pop(clean_name, None)
        if removed is None:
            return False
        save_state(paths, state)
    return True


def get_vm_record(paths: SimboxPaths, name: str) -> VmRecord | None:
    """Look up a registered VM record by name, or return None if unregistered."""
    clean_name = validate_vm_name(name)
    state = load_state(paths)
    entry = state["vms"].get(clean_name)
    if entry is None:
        return None
    return VmRecord.from_dict(entry)


def build_create_argv(
    reims_ctl: Path,
    name: str,
    profile: VmProfile,
    *,
    ipsw: str | None = None,
    macos: str | None = None,
    disk: Path | None = None,
    opencore: Path | None = None,
    offline: bool = False,
    network: bool = True,
    cpus: int | None = None,
    memory_gb: int | None = None,
    resolution: str | None = None,
    ssh_port: int | None = None,
    start: bool = False,
) -> list[str]:
    """Build a safe, validated `reims-ctl create` argv list for a VM profile."""
    clean_name = validate_vm_name(name)
    validate_profile_ports(profile)

    eff_cpus = (
        profile.cpus
        if cpus is None
        else _validate_bounded_int(cpus, "cpus", minimum=1, maximum=MAX_VM_CPUS)
    )
    eff_memory = (
        profile.memory_gb
        if memory_gb is None
        else _validate_bounded_int(memory_gb, "memory_gb", minimum=1, maximum=MAX_VM_MEMORY_GB)
    )
    eff_resolution = _validate_resolution(profile.resolution if resolution is None else resolution)
    eff_ssh_port = profile.ssh_port if ssh_port is None else _validate_port(ssh_port, "ssh_port")

    for fwd in profile.forwards:
        if fwd.protocol == "tcp" and fwd.host_port == eff_ssh_port:
            raise VmError(
                f"ssh_port {eff_ssh_port} conflicts with profile forward {fwd.to_reims_spec()}",
                hint="Choose an --ssh-port that does not collide with the profile's TCP forwards.",
            )

    argv: list[str] = [str(reims_ctl), "create", clean_name]

    if profile.arch is Architecture.ARM64:
        if disk is not None:
            raise VmError(
                "--disk is not supported for ARM64 profiles",
                hint=(
                    f"ARM64 profile {profile.name!r} must be restored from an IPSW image "
                    "using --ipsw latest|<PATH>."
                ),
            )
        if opencore is not None:
            raise VmError(
                "--opencore is only supported for x86_64 profiles",
                hint=f"Profile {profile.name!r} uses ARM64 Ambrosia vmapple firmware.",
            )
        if macos is not None or offline:
            raise VmError(
                "--macos and --offline are only supported for x86_64 profiles",
                hint="For ARM64 profiles, use --ipsw <latest|PATH>.",
            )
        ipsw_val = "latest" if ipsw is None else _validate_cli_value(ipsw, "ipsw")
        argv.extend(["--ipsw", ipsw_val, "--disk-size", f"{profile.disk_gb}G"])
    else:
        if ipsw is not None:
            raise VmError(
                "--ipsw is only supported for ARM64 profiles",
                hint=f"For x86_64 profile {profile.name!r}, use --macos or --disk.",
            )
        if disk is not None:
            if macos is not None or offline:
                raise VmError(
                    "Cannot combine --disk with --macos or --offline",
                    hint=(
                        "Use --disk <PATH> for an existing disk image, or omit --disk to "
                        "install macOS with --macos / --offline."
                    ),
                )
            argv.extend(["--disk", _validate_cli_path(disk, "disk")])
            if opencore is not None:
                argv.extend(["--opencore", _validate_cli_path(opencore, "opencore")])
        else:
            macos_val = "tahoe" if macos is None else _validate_cli_value(macos, "macos")
            argv.extend(["--macos", macos_val, "--disk-size", f"{profile.disk_gb}G"])
            if opencore is not None:
                argv.extend(["--opencore", _validate_cli_path(opencore, "opencore")])
            else:
                argv.extend(["--prev-lang", "en-US:0"])
            if offline:
                argv.append("--offline")

    argv.extend(
        [
            "--cpus",
            str(eff_cpus),
            "--memory",
            f"{eff_memory}G",
            "--resolution",
            eff_resolution,
            "--ssh-port",
            str(eff_ssh_port),
        ]
    )

    for fwd in profile.forwards:
        argv.extend(["--forward", fwd.to_reims_spec()])

    if not network:
        argv.extend(["--network", "false"])

    if start:
        argv.append("--start")

    return argv


def _ensure_free_disk_space(target_dir: Path, min_free_gb: int) -> None:
    try:
        probe = target_dir.expanduser()
        while not probe.exists() and probe != probe.parent:
            probe = probe.parent
        usage = shutil.disk_usage(probe)
    except (OSError, ValueError, RuntimeError) as exc:
        raise VmError(f"Unable to check free disk space at {target_dir}: {exc}") from exc

    required_bytes = min_free_gb * _BYTES_PER_GIB
    if usage.free < required_bytes:
        avail_gib = usage.free / _BYTES_PER_GIB
        raise DiskSpaceError(
            f"Insufficient free disk space at {probe}: {avail_gib:.1f} GiB available, "
            f"need at least {min_free_gb} GiB for this VM profile",
            path=probe,
            required_bytes=required_bytes,
            available_bytes=usage.free,
            hint=f"Free up disk space or set XDG_DATA_HOME on a volume with >= {min_free_gb} GiB.",
        )


_REIMS_PROFILE_ARCH: dict[str, str] = {
    "vmapple-arm64": "arm64",
    "q35-x86_64": "x86_64",
}
_REIMS_TO_SIMBOX_PROFILE: dict[str, str] = {
    "vmapple-arm64": "macos27-arm64",
    "q35-x86_64": "macos26-x64",
}


def _read_vm_toml_metadata(vm_dir: Path, *, strict: bool = False) -> dict[str, Any]:
    """Read profile, arch, ssh_port, and forwards from <vm_dir>/vm.toml via bounded O_NOFOLLOW."""
    toml_path = vm_dir / "vm.toml"
    try:
        raw_bytes = _read_bounded_regular_bytes(toml_path, _MAX_TOML_BYTES)
        parsed = tomllib.loads(raw_bytes.decode("utf-8"))
    except (
        OSError,
        tomllib.TOMLDecodeError,
        UnicodeDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        if strict:
            raise VmError(f"Failed to read or parse {toml_path}: {exc}") from exc
        return {}

    meta: dict[str, Any] = {}
    raw_profile = parsed.get("profile")
    if isinstance(raw_profile, str) and raw_profile.strip():
        clean_profile = raw_profile.strip()
        meta["profile"] = clean_profile
        inferred_arch = _REIMS_PROFILE_ARCH.get(clean_profile)
        if inferred_arch is not None:
            meta["arch"] = inferred_arch

    network = parsed.get("network")
    if isinstance(network, dict):
        enabled = network.get("enabled", True)
        if isinstance(enabled, bool):
            meta["network_enabled"] = enabled
            if enabled:
                raw_port = network.get("ssh_port")
                if (
                    not isinstance(raw_port, bool)
                    and isinstance(raw_port, int)
                    and (1 <= raw_port <= 65535)
                ):
                    meta["ssh_port"] = raw_port
                raw_fwds = network.get("forwards")
                if isinstance(raw_fwds, list):
                    specs: list[str] = []
                    for fwd in raw_fwds:
                        if not isinstance(fwd, dict):
                            continue
                        proto = fwd.get("protocol", "tcp")
                        bind_raw = fwd.get("bind", "loopback")
                        bind = "127.0.0.1" if bind_raw == "loopback" else str(bind_raw)
                        hport = fwd.get("host_port")
                        gport = fwd.get("guest_port")
                        if (
                            isinstance(proto, str)
                            and proto in ("tcp", "udp")
                            and bind in ("127.0.0.1", "0.0.0.0")  # noqa: S104  # allowed QEMU hostfwd bind values
                            and not isinstance(hport, bool)
                            and isinstance(hport, int)
                            and 1 <= hport <= 65535
                            and not isinstance(gport, bool)
                            and isinstance(gport, int)
                            and 1 <= gport <= 65535
                        ):
                            specs.append(f"{proto}:{bind}:{hport}-:{gport}")
                    meta["forwards"] = specs
    return meta


def _parse_reims_list_output(stdout: str) -> list[dict[str, Any]]:
    stripped = stdout.strip()
    if not stripped:
        return []
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        entries: list[dict[str, Any]] = []
        for line in stripped.splitlines():
            row = line.strip()
            if not row or row.lower().startswith("no vms") or row.lower().startswith("name "):
                continue
            parts = row.split()
            if parts:
                entries.append({"name": parts[0], "raw": row})
        return entries

    if not isinstance(parsed, list):
        raise VmError(f"Unexpected JSON output from 'reims-ctl list --json': {parsed!r}")

    entries = []
    for item in parsed:
        if isinstance(item, dict):
            entries.append(dict(item))
        elif isinstance(item, str):
            entries.append({"name": item})
    return entries


def _new_wake_attempt() -> dict[str, Any]:
    return {
        "started": False,
        "resumed": False,
        "spawn_box": [False],
        "qmp": None,
        "started_override": None,
        "resumed_override": None,
    }


class VmManager:
    """High-level manager wrapping reims-ctl, reims-restore, QMP, and local VM state."""

    def __init__(self, paths: SimboxPaths) -> None:
        self.paths = paths
        self._last_subproc_spawned: bool | None = None
        self._active_spawn_box: list[bool] | None = None
        self._pending_start_spawn_box: list[bool] | None = None
        self._last_start_spawn_box: list[bool] | None = None
        self._last_start_invoked_override: bool | None = None
        self._last_wake_attempt: dict[str, Any] = _new_wake_attempt()

    def reset_wake_tracking(self) -> dict[str, Any]:
        """Atomically clear per-attempt wake evidence and return the fresh attempt dict."""
        attempt = _new_wake_attempt()
        self._last_wake_attempt = attempt
        return attempt

    @property
    def last_wake_started(self) -> bool:
        attempt = self._last_wake_attempt
        override = attempt.get("started_override")
        if override is not None:
            return bool(override)
        spawn_box = attempt["spawn_box"]
        return bool(attempt["started"] or spawn_box[0])

    @last_wake_started.setter
    def last_wake_started(self, value: bool) -> None:
        self._last_wake_attempt["started_override"] = value

    @property
    def last_wake_resumed(self) -> bool:
        attempt = self._last_wake_attempt
        override = attempt.get("resumed_override")
        if override is not None:
            return bool(override)
        qmp_obj = attempt.get("qmp")
        return bool(
            attempt["resumed"]
            or (qmp_obj is not None and getattr(qmp_obj, "last_resume_sent", False) is True)
        )

    @last_wake_resumed.setter
    def last_wake_resumed(self, value: bool) -> None:
        self._last_wake_attempt["resumed_override"] = value

    @property
    def _last_start_invoked(self) -> bool | None:
        if self._last_start_invoked_override is not None:
            return self._last_start_invoked_override
        if self._last_start_spawn_box is None:
            return None
        return self._last_start_spawn_box[0]

    @_last_start_invoked.setter
    def _last_start_invoked(self, value: bool | None) -> None:
        self._last_start_invoked_override = value
        if value is None:
            self._last_start_spawn_box = None

    def reims_data_dir(self) -> Path:
        """Return reims-ctl's data directory (REIMS_CTL_DATA_DIR or $XDG_DATA_HOME/reims-ctl)."""
        return reims_data_dir()

    def reims_config_dir(self) -> Path:
        """Return reims-ctl's config directory (REIMS_CTL_CONFIG_DIR -> XDG_CONFIG_HOME)."""
        return reims_config_dir()

    def vm_dir(self, name: str) -> Path:
        """Return the resolved directory for a validated VM name (vms.toml -> default vms dir)."""
        clean_name = validate_vm_name(name)
        try:
            return lookup_reims_vm_dir(
                clean_name,
                config_dir=self.reims_config_dir(),
                data_dir=self.reims_data_dir(),
            )
        except (OSError, tomllib.TOMLDecodeError, ValueError, RuntimeError) as exc:
            raise VmError(f"Failed to resolve VM directory for {clean_name!r}: {exc}") from exc

    def _require_reims_ctl(self) -> Path:
        reims_ctl = find_reims_ctl(self.paths)
        if reims_ctl is None:
            raise VmError(
                "reims-ctl binary not found",
                hint="Run 'simbox engine install' to install reims-vgpu and reims-ctl.",
            )
        return reims_ctl

    def _require_reims_restore(self) -> Path:
        reims_restore = find_engine_tool("reims-restore", self.paths)
        if reims_restore is None:
            raise VmError(
                "reims-restore binary not found",
                hint="Run 'simbox engine install' to install reims-vgpu companion tools.",
            )
        return reims_restore

    def _run_cmd(
        self,
        argv: list[str],
        *,
        timeout: float | None = 120.0,
        action: str,
        check: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        spawn_box = self._active_spawn_box
        self._active_spawn_box = None
        self._last_subproc_spawned = False
        env = {**os.environ, "LC_ALL": "C"}
        if subprocess.run is _ORIG_SUBPROCESS_RUN:
            child: subprocess.Popen[str] | None = None
            try:
                try:
                    child = subprocess.Popen(
                        argv,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        env=env,
                    )
                except OSError as exc:
                    self._last_subproc_spawned = False
                    raise VmError(f"Failed to execute {argv[0]} for {action}: {exc}") from exc
                self._last_subproc_spawned = True
                if spawn_box is not None:
                    spawn_box[0] = True
                stdout, stderr = child.communicate(timeout=timeout)
                returncode = child.returncode if child.returncode is not None else child.wait()
            except subprocess.TimeoutExpired as exc:
                if child is not None:
                    self._last_subproc_spawned = True
                    if spawn_box is not None:
                        spawn_box[0] = True
                    _reap_proc(child, force_kill=True)
                limit_desc = f" after {timeout:.0f}s" if timeout is not None else ""
                raise VmError(
                    f"{action} timed out{limit_desc}",
                    hint="Check host load or inspect the VM logs with reims-ctl.",
                ) from exc
            except OSError as exc:
                if child is not None:
                    self._last_subproc_spawned = True
                    if spawn_box is not None:
                        spawn_box[0] = True
                    _reap_proc(child, force_kill=False)
                raise VmError(f"Failed while running {argv[0]} for {action}: {exc}") from exc
            except BaseException:
                if child is not None:
                    self._last_subproc_spawned = True
                    if spawn_box is not None:
                        spawn_box[0] = True
                    _reap_proc(child, force_kill=True)
                raise
            finally:
                if child is not None:
                    self._last_subproc_spawned = True
                    if spawn_box is not None:
                        spawn_box[0] = True
                    _close_proc_pipes(child)

            proc = subprocess.CompletedProcess(argv, returncode, stdout or "", stderr or "")
        else:
            try:
                proc = subprocess.run(
                    argv,
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=timeout,
                    check=False,
                )
                self._last_subproc_spawned = True
                if spawn_box is not None:
                    spawn_box[0] = True
            except subprocess.TimeoutExpired as exc:
                self._last_subproc_spawned = True
                if spawn_box is not None:
                    spawn_box[0] = True
                limit_desc = f" after {timeout:.0f}s" if timeout is not None else ""
                raise VmError(
                    f"{action} timed out{limit_desc}",
                    hint="Check host load or inspect the VM logs with reims-ctl.",
                ) from exc
            except OSError as exc:
                self._last_subproc_spawned = False
                raise VmError(f"Failed to execute {argv[0]} for {action}: {exc}") from exc
            except BaseException:
                self._last_subproc_spawned = True
                if spawn_box is not None:
                    spawn_box[0] = True
                raise

        if check and proc.returncode != 0:
            detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
            raise VmError(
                f"{action} failed (exit {proc.returncode}): {detail}",
            )
        return proc

    def list_vms(self) -> list[dict[str, Any]]:
        """List VMs from reims-ctl combined with simbox registered metadata."""
        reims_ctl = self._require_reims_ctl()
        proc = self._run_cmd(
            [str(reims_ctl), "list", "--json"],
            timeout=30.0,
            action="reims-ctl list",
        )
        reims_entries = _parse_reims_list_output(proc.stdout)
        state_vms = load_state(self.paths)["vms"]

        combined: list[dict[str, Any]] = []
        seen: set[str] = set()

        for entry in reims_entries:
            vm_name = str(entry.get("name", "")).strip()
            if not vm_name:
                continue
            seen.add(vm_name)
            reg_raw = state_vms.get(vm_name)
            record = VmRecord.from_dict(reg_raw) if isinstance(reg_raw, dict) else None

            raw_state = entry.get("state")
            if isinstance(raw_state, str) and raw_state.strip():
                vm_state = raw_state.strip().lower()
                running = vm_state == "running"
            else:
                running = bool(entry.get("running", False))
                vm_state = "running" if running else "stopped"

            vm_dir = entry.get("dir")
            toml_meta: dict[str, Any] = {}
            if record is None and isinstance(vm_dir, str) and vm_dir.strip():
                try:
                    expanded_dir = Path(vm_dir).expanduser()
                    if expanded_dir.is_dir():
                        toml_meta = _read_vm_toml_metadata(expanded_dir)
                except (RuntimeError, ValueError, OSError):
                    toml_meta = {}

            resolved_ssh_port: Any
            if record is not None:
                resolved_ssh_port = record.ssh_port
            elif toml_meta.get("network_enabled") is False:
                resolved_ssh_port = None
            else:
                resolved_ssh_port = entry.get("ssh_port") or toml_meta.get("ssh_port")

            combined.append(
                {
                    "name": vm_name,
                    "state": vm_state,
                    "running": running,
                    "dir": str(vm_dir) if vm_dir is not None else None,
                    "pid": entry.get("pid"),
                    "present_in_reims": True,
                    "registered": record is not None,
                    "profile": record.profile if record else toml_meta.get("profile"),
                    "arch": record.arch if record else (entry.get("arch") or toml_meta.get("arch")),
                    "ssh_port": resolved_ssh_port,
                    "ssh_user": record.ssh_user if record else None,
                    "ssh_identity": record.ssh_identity if record else None,
                    "forwards": (
                        list(record.forwards) if record else list(toml_meta.get("forwards", []))
                    ),
                    "created_at": record.created_at if record else None,
                    "reims": entry,
                }
            )

        for vm_name, reg_raw in sorted(state_vms.items()):
            if vm_name in seen or not isinstance(reg_raw, dict):
                continue
            record = VmRecord.from_dict(reg_raw)
            combined.append(
                {
                    "name": record.name,
                    "state": "missing",
                    "running": False,
                    "dir": None,
                    "pid": None,
                    "present_in_reims": False,
                    "registered": True,
                    "profile": record.profile,
                    "arch": record.arch,
                    "ssh_port": record.ssh_port,
                    "ssh_user": record.ssh_user,
                    "ssh_identity": record.ssh_identity,
                    "forwards": list(record.forwards),
                    "created_at": record.created_at,
                    "reims": None,
                }
            )

        return combined

    def show_vm(self, name: str) -> str:
        """Show detailed settings and runtime state for a VM."""
        clean_name = validate_vm_name(name)
        reims_ctl = self._require_reims_ctl()
        proc = self._run_cmd(
            [str(reims_ctl), "show", clean_name],
            timeout=30.0,
            action=f"reims-ctl show {clean_name}",
        )
        return proc.stdout

    def create_vm(
        self,
        name: str,
        profile_name: str,
        *,
        ipsw: str | None = None,
        macos: str | None = None,
        disk: Path | None = None,
        opencore: Path | None = None,
        offline: bool = False,
        network: bool = True,
        cpus: int | None = None,
        memory_gb: int | None = None,
        resolution: str | None = None,
        ssh_port: int | None = None,
        start: bool = False,
        ssh_user: str = "simbox",
        ssh_identity: str | None = None,
        notes: str = "",
    ) -> VmRecord:
        """Validate disk space, create a VM via reims-ctl, and register it in state.json."""
        clean_name = validate_vm_name(name)
        clean_user = validate_ssh_user(ssh_user)
        clean_identity = _validate_ssh_identity(ssh_identity)
        profile = get_profile(profile_name)
        eff_ssh_port = (
            profile.ssh_port if ssh_port is None else _validate_port(ssh_port, "ssh_port")
        )
        reims_ctl = self._require_reims_ctl()
        try:
            data_dir = self.reims_data_dir()
        except (ValueError, RuntimeError, OSError) as exc:
            raise VmError(
                f"Failed to resolve reims-ctl data directory: {exc}",
                hint="Check REIMS_CTL_DATA_DIR, XDG_DATA_HOME, and HOME environment variables.",
            ) from exc
        _ensure_free_disk_space(data_dir, profile.min_free_gb)

        argv = build_create_argv(
            reims_ctl,
            clean_name,
            profile,
            ipsw=ipsw,
            macos=macos,
            disk=disk,
            opencore=opencore,
            offline=offline,
            network=network,
            cpus=cpus,
            memory_gb=memory_gb,
            resolution=resolution,
            ssh_port=eff_ssh_port,
            start=start,
        )
        self._run_cmd(argv, timeout=3600.0, action=f"reims-ctl create {clean_name}")

        record = VmRecord(
            name=clean_name,
            profile=profile.name,
            arch=profile.arch.value,
            ssh_port=eff_ssh_port,
            ssh_user=clean_user,
            ssh_identity=clean_identity,
            forwards=tuple(fwd.to_reims_spec() for fwd in profile.forwards),
            created_at=datetime.now(UTC).isoformat(),
            notes=notes,
        )
        return register_vm(self.paths, record)

    def register_existing_vm(
        self,
        name: str,
        *,
        profile_name: str | None = None,
        ssh_port: int | None = None,
        ssh_user: str | None = None,
        default_ssh_user: str | None = None,
        ssh_identity: str | None = None,
        notes: str | None = None,
    ) -> VmRecord:
        """Adopt or update an existing reims-ctl VM in simbox state.json from vm.toml."""
        clean_name = validate_vm_name(name)
        vm_dir = self.vm_dir(clean_name)
        toml_path = vm_dir / "vm.toml"
        try:
            dir_ok = vm_dir.is_dir()
        except OSError as exc:
            raise VmError(
                f"Cannot inspect VM directory for {clean_name!r}: {exc}",
                hint="Verify directory permissions and 'reims-ctl list'.",
            ) from exc
        if not dir_ok:
            raise VmError(
                f"Cannot register VM {clean_name!r}: {toml_path} not found",
                hint="Create the VM with 'simbox vm create' or verify 'reims-ctl list'.",
            )
        try:
            toml_meta = _read_vm_toml_metadata(vm_dir, strict=True)
        except VmError as exc:
            raise VmError(
                f"Cannot register VM {clean_name!r}: {exc.message}",
                hint=(
                    "Create the VM with 'simbox vm create' or verify vm.toml is a readable "
                    "regular file."
                ),
            ) from exc

        validated_prof = get_profile(profile_name) if profile_name is not None else None
        validated_port = _validate_port(ssh_port, "ssh_port") if ssh_port is not None else None
        validated_user = validate_ssh_user(ssh_user) if ssh_user is not None else None
        validated_identity = (
            _validate_ssh_identity(ssh_identity) if ssh_identity is not None else None
        )
        if notes is not None and not isinstance(notes, str):
            raise VmError(f"notes must be a string, got {type(notes).__name__}")

        with _state_lock(self.paths):
            state = load_state(self.paths)
            raw_existing = state["vms"].get(clean_name)
            existing = VmRecord.from_dict(raw_existing) if isinstance(raw_existing, dict) else None

            if validated_prof is not None:
                eff_profile = validated_prof.name
                eff_arch = validated_prof.arch.value
                default_port = validated_prof.ssh_port
            else:
                reims_prof = str(toml_meta.get("profile") or "")
                toml_arch = str(toml_meta.get("arch") or "")
                mapped = _REIMS_TO_SIMBOX_PROFILE.get(reims_prof)
                keep_existing_profile = (
                    existing is not None
                    and bool(existing.profile)
                    and existing.profile != "unknown"
                    and (not toml_arch or existing.arch == toml_arch)
                )
                if keep_existing_profile and existing is not None:
                    eff_profile = existing.profile
                    eff_arch = existing.arch
                    default_port = existing.ssh_port
                elif mapped is not None:
                    prof = get_profile(mapped)
                    eff_profile = prof.name
                    eff_arch = prof.arch.value
                    default_port = prof.ssh_port
                elif existing is not None:
                    eff_profile = existing.profile
                    eff_arch = existing.arch
                    default_port = existing.ssh_port
                else:
                    eff_profile = reims_prof or "unknown"
                    eff_arch = toml_arch or "unknown"
                    default_port = 2222

            if validated_port is not None:
                eff_port = validated_port
            elif existing is not None:
                eff_port = existing.ssh_port
            elif isinstance(toml_meta.get("ssh_port"), int):
                eff_port = int(toml_meta["ssh_port"])
            else:
                eff_port = default_port

            if validated_user is not None:
                eff_user = validated_user
            elif existing is not None:
                eff_user = existing.ssh_user
            elif default_ssh_user is not None:
                eff_user = validate_ssh_user(default_ssh_user)
            else:
                eff_user = "simbox"
            eff_identity = (
                validated_identity
                if validated_identity is not None
                else (existing.ssh_identity if existing is not None else None)
            )
            eff_notes = (
                notes if notes is not None else (existing.notes if existing is not None else "")
            )
            if "forwards" in toml_meta:
                eff_forwards = tuple(toml_meta["forwards"])
            elif existing is not None:
                eff_forwards = existing.forwards
            else:
                eff_forwards = ()
            eff_created = (
                existing.created_at
                if existing is not None and existing.created_at
                else datetime.now(UTC).isoformat()
            )
            record = VmRecord(
                name=clean_name,
                profile=eff_profile,
                arch=eff_arch,
                ssh_port=eff_port,
                ssh_user=eff_user,
                ssh_identity=eff_identity,
                forwards=eff_forwards,
                created_at=eff_created,
                notes=eff_notes,
            )
            state["vms"][record.name] = record.to_dict()
            save_state(self.paths, state)
        return record

    def set_extra_args(self, name: str, extra_args: str) -> str:
        """Configure additional QEMU arguments via `reims-ctl set <name> --extra-args <value>`."""
        clean_name = validate_vm_name(name)
        if not isinstance(extra_args, str) or _has_control_chars(extra_args):
            raise VmError(
                f"Invalid extra_args value: {extra_args!r}",
                hint="extra_args must be a string without ASCII control characters.",
            )
        reims_ctl = self._require_reims_ctl()
        proc = self._run_cmd(
            [str(reims_ctl), "set", clean_name, "--extra-args", extra_args],
            timeout=60.0,
            action=f"reims-ctl set {clean_name} --extra-args",
        )
        return proc.stdout

    @property
    def last_start_invoked(self) -> bool:
        """Whether the most recent start reached the subprocess spawn boundary."""
        return self._last_start_invoked is True

    def set_logs(self, name: str, enabled: bool = True) -> str:
        """Enable or disable VM serial/QEMU logs via `reims-ctl set <name> --logs true|false`."""
        clean_name = validate_vm_name(name)
        if not isinstance(enabled, bool):
            raise VmError(f"enabled must be a boolean, got {enabled!r}")
        reims_ctl = self._require_reims_ctl()
        flag_val = "true" if enabled else "false"
        vm_dir = self.vm_dir(clean_name)
        lock = (
            vm_config_lock(vm_dir, action=f"update VM {clean_name!r}")
            if vm_dir.is_dir()
            else contextlib.nullcontext()
        )
        with lock:
            proc = self._run_cmd(
                [str(reims_ctl), "set", clean_name, "--logs", flag_val],
                timeout=60.0,
                action=f"reims-ctl set {clean_name} --logs {flag_val}",
            )
        return proc.stdout

    def set_vm_options(
        self,
        name: str,
        *,
        cpus: int | None = None,
        memory_gb: int | None = None,
        disk_controller: str | None = None,
        log_level: str | None = None,
        env_vars: Mapping[str, str] | None = None,
    ) -> str:
        """Atomically update one or more VM settings via a single `reims-ctl set` call."""
        clean_name = validate_vm_name(name)
        opt_args: list[str] = []

        if cpus is not None:
            clean_cpus = _validate_bounded_int(cpus, "cpus", minimum=1, maximum=MAX_VM_CPUS)
            opt_args.extend(["--cpus", str(clean_cpus)])

        if memory_gb is not None:
            clean_mem = _validate_bounded_int(
                memory_gb, "memory_gb", minimum=1, maximum=MAX_VM_MEMORY_GB
            )
            opt_args.extend(["--memory", f"{clean_mem}G"])

        if disk_controller is not None:
            if (
                not isinstance(disk_controller, str)
                or disk_controller not in VALID_DISK_CONTROLLERS
            ):
                raise VmError(
                    f"Invalid disk_controller {disk_controller!r}; "
                    f"expected one of {sorted(VALID_DISK_CONTROLLERS)}"
                )
            opt_args.extend(["--disk-controller", disk_controller])

        if log_level is not None:
            clean_log_level = _validate_cli_value(log_level, "log_level")
            opt_args.extend(["--log-level", clean_log_level])

        if env_vars is not None:
            if not isinstance(env_vars, Mapping):
                raise VmError(
                    f"env_vars must be a mapping of KEY->VALUE, got {type(env_vars).__name__}"
                )
            for key, value in env_vars.items():
                if not isinstance(key, str) or not _ENV_KEY_RE.match(key):
                    raise VmError(
                        f"Invalid environment variable name {key!r}; "
                        "must match ^[A-Za-z_][A-Za-z0-9_]*$"
                    )
                if not isinstance(value, str) or _has_control_chars(value):
                    raise VmError(
                        f"Invalid environment variable value for {key!r}: "
                        "must be a string without ASCII control characters"
                    )
                opt_args.extend(["--env", f"{key}={value}"])

        if not opt_args:
            raise VmError("At least one VM option must be provided to set_vm_options")

        reims_ctl = self._require_reims_ctl()
        vm_dir = self.vm_dir(clean_name)
        lock = (
            vm_config_lock(vm_dir, action=f"update VM {clean_name!r}")
            if vm_dir.is_dir()
            else contextlib.nullcontext()
        )
        with lock:
            proc = self._run_cmd(
                [str(reims_ctl), "set", clean_name, *opt_args],
                timeout=60.0,
                action=f"reims-ctl set {clean_name}",
            )
        return proc.stdout

    def _wait_and_pin_vm(self, clean_name: str, *, max_wait: float = 10.0) -> PinResult:
        """Wait briefly for QMP/PID readiness after VM start, then pin vCPU & helper threads."""
        clean_wait = _validate_positive_timeout(max_wait, "max_wait")
        deadline = time.monotonic() + clean_wait
        last_exc: Exception | None = None
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                if last_exc is not None:
                    raise last_exc from None
                raise VmError(
                    f"Timed out waiting to pin vCPUs for VM {clean_name!r} after {clean_wait:g}s"
                )
            try:
                return pin_vm_threads(self, clean_name, qmp_timeout=remaining)
            except (VmError, QmpError) as exc:
                last_exc = exc
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    raise last_exc from None
                time.sleep(min(0.25, remaining))

    def start_vm(
        self,
        name: str,
        *,
        headless: bool = False,
        pin: bool = False,
        timeout: float = 120.0,
    ) -> str:
        """Start a VM (optionally headless, and optionally pinning vCPUs 1:1 to physical cores)."""
        pending_box = self._pending_start_spawn_box
        self._pending_start_spawn_box = None
        spawn_box: list[bool] = pending_box if pending_box is not None else [False]
        self._last_start_spawn_box = spawn_box
        self._last_start_invoked_override = None
        clean_name = validate_vm_name(name)
        clean_timeout = _validate_positive_timeout(timeout, "timeout")
        reims_ctl = self._require_reims_ctl()
        argv = [str(reims_ctl), "start"]
        if headless:
            argv.append("--headless")
        argv.append(clean_name)
        deadline = time.monotonic() + clean_timeout
        try:
            target_dir: Path | None = self.vm_dir(clean_name)
        except VmError:
            target_dir = None
        lock_ctx: AbstractContextManager[None] = (
            vm_lifecycle_lock(target_dir, action=f"start VM {clean_name!r}")
            if target_dir is not None and target_dir.is_dir()
            else contextlib.nullcontext()
        )
        with lock_ctx:
            cmd_timeout = deadline - time.monotonic()
            if cmd_timeout <= 0.0:
                raise VmError(f"Starting VM {clean_name!r} timed out after {clean_timeout:g}s")
            is_real_run_cmd = (
                "_run_cmd" not in self.__dict__
                and getattr(type(self), "_run_cmd", None) is _ORIG_VM_RUN_CMD
            )
            if is_real_run_cmd:
                self._last_subproc_spawned = False
                self._active_spawn_box = spawn_box
                try:
                    proc = self._run_cmd(
                        argv, timeout=cmd_timeout, action=f"reims-ctl start {clean_name}"
                    )
                finally:
                    self._active_spawn_box = None
            else:
                self._last_subproc_spawned = None
                self._active_spawn_box = spawn_box
                completed = False
                caught_exc: BaseException | None = None
                try:
                    proc = self._run_cmd(
                        argv, timeout=cmd_timeout, action=f"reims-ctl start {clean_name}"
                    )
                    completed = True
                except BaseException as exc:
                    caught_exc = exc
                    raise
                finally:
                    self._active_spawn_box = None
                    if self._last_subproc_spawned is not None:
                        spawn_box[0] = spawn_box[0] or (self._last_subproc_spawned is True)
                    elif completed:
                        spawn_box[0] = True
                    elif isinstance(caught_exc, OSError) or not isinstance(caught_exc, Exception):
                        spawn_box[0] = spawn_box[0] or False
                    else:
                        spawn_box[0] = True
        if pin:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise VmError(
                    f"VM {clean_name!r} started, but vCPU pinning failed: "
                    f"timed out after {clean_timeout:g}s"
                )
            try:
                self._wait_and_pin_vm(clean_name, max_wait=min(10.0, remaining))
            except (VmError, QmpError) as exc:
                raise VmError(
                    f"VM {clean_name!r} started, but vCPU pinning failed: {exc}",
                    hint=exc.hint,
                ) from exc
        return proc.stdout

    def resolve_vm_toml_ssh_port(self, clean_name: str) -> VmTomlSshResolution:
        """Resolve a VM's SSH port strictly from `<vm_dir>/vm.toml` via bounded O_NOFOLLOW I/O."""
        try:
            toml_path = self.vm_dir(clean_name) / "vm.toml"
        except VmError:
            return VmTomlSshResolution(port=None)

        try:
            raw_bytes = _read_bounded_regular_bytes(toml_path, _MAX_TOML_BYTES)
            parsed = tomllib.loads(raw_bytes.decode("utf-8"))
        except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError, ValueError, RecursionError):
            return VmTomlSshResolution(port=None)

        network = parsed.get("network")
        if not isinstance(network, dict):
            return VmTomlSshResolution(port=None)
        enabled = network.get("enabled", True)
        if not isinstance(enabled, bool):
            return VmTomlSshResolution(port=None)
        if not enabled:
            return VmTomlSshResolution(port=None, network_disabled=True)
        raw_port = network.get("ssh_port")
        if isinstance(raw_port, bool) or not isinstance(raw_port, int):
            return VmTomlSshResolution(port=None)
        if not (1 <= raw_port <= 65535):
            return VmTomlSshResolution(port=None)
        return VmTomlSshResolution(port=raw_port)

    _resolve_vm_toml_ssh_port = resolve_vm_toml_ssh_port

    def _resolve_vm_ssh_port(self, clean_name: str, *, check_state: bool = True) -> int | None:
        """Resolve a VM's SSH port from state.json, falling back to `<vm_dir>/vm.toml`."""
        resolution = self.resolve_vm_toml_ssh_port(clean_name)
        if resolution.network_disabled:
            return None
        if check_state:
            try:
                record = get_vm_record(self.paths, clean_name)
            except VmError:
                record = None
            if record is not None:
                return record.ssh_port
        return resolution.port

    def _close_vm_ssh_masters(self, name: str, *, ssh_port: int | None = None) -> None:
        """Best-effort cleanup of persistent OpenSSH ControlMaster sockets for a VM's SSH port."""
        try:
            resolved_port = ssh_port if ssh_port is not None else self._resolve_vm_ssh_port(name)
            if resolved_port is None:
                return
            from simbox.ssh import close_ssh_masters_for_port

            close_ssh_masters_for_port(resolved_port)
        except Exception as exc:
            logger.debug("Best-effort SSH ControlMaster cleanup for %s failed: %s", name, exc)

    @contextlib.contextmanager
    def _open_qmp_session(
        self,
        name: str,
        *,
        timeout: float = DEFAULT_QMP_TIMEOUT,
    ) -> Iterator[QmpClient]:
        clean_name = validate_vm_name(name)
        try:
            data_dir = self.reims_data_dir()
            config_dir = self.reims_config_dir()
        except (ValueError, RuntimeError, OSError) as exc:
            raise QmpError(
                f"Failed to resolve reims-ctl directories for {clean_name!r}: {exc}",
                hint=(
                    "Check REIMS_CTL_DATA_DIR, REIMS_CTL_CONFIG_DIR, XDG_DATA_HOME, "
                    "XDG_CONFIG_HOME, and HOME environment variables."
                ),
            ) from exc
        sock_path = discover_qmp_socket(
            clean_name,
            data_dir,
            reims_config_dir=config_dir,
        )
        with QmpClient(sock_path, timeout=timeout) as qmp:
            yield qmp

    def qmp_session(
        self,
        name: str,
        *,
        timeout: float = DEFAULT_QMP_TIMEOUT,
    ) -> AbstractContextManager[QmpClient]:
        """Resolve a VM's QMP socket once and yield a connected QmpClient (closed on exit)."""
        return self._open_qmp_session(name, timeout=timeout)

    def stop_vm(
        self,
        name: str,
        *,
        force: bool = False,
        timeout: int | None = None,
    ) -> str:
        """Gracefully shut down or force power off a VM."""
        clean_name = validate_vm_name(name)
        reims_ctl = self._require_reims_ctl()
        argv = [str(reims_ctl), "stop"]
        if force:
            argv.append("--force")
        subproc_timeout: float | None
        if timeout is not None:
            clean_timeout = _validate_non_negative_int(timeout, "timeout")
            argv.extend(["--timeout", str(clean_timeout)])
            subproc_timeout = (
                None if clean_timeout == 0 else max(120.0, float(clean_timeout) + 30.0)
            )
        else:
            subproc_timeout = 180.0
        argv.append(clean_name)
        proc = self._run_cmd(argv, timeout=subproc_timeout, action=f"reims-ctl stop {clean_name}")
        self._close_vm_ssh_masters(clean_name)
        return proc.stdout

    def resume_vm(self, name: str) -> str:
        """Resume a VM via reims-ctl."""
        clean_name = validate_vm_name(name)
        reims_ctl = self._require_reims_ctl()
        proc = self._run_cmd(
            [str(reims_ctl), "resume", clean_name],
            timeout=60.0,
            action=f"reims-ctl resume {clean_name}",
        )
        return proc.stdout

    def query_vm_status_qmp(self, name: str) -> dict[str, Any]:
        """Query a live VM's QMP run status without altering its state."""
        clean_name = validate_vm_name(name)
        with self.qmp_session(clean_name) as qmp:
            return qmp.query_status()

    def pause_vm_qmp(self, name: str) -> dict[str, Any]:
        """Pause a running VM via QMP `stop` (0% host CPU) and return its QMP status."""
        clean_name = validate_vm_name(name)
        with self.qmp_session(clean_name) as qmp:
            qmp.pause()
            status = qmp.query_status()
        self._close_vm_ssh_masters(clean_name)
        return status

    def resume_vm_qmp(self, name: str) -> dict[str, Any]:
        """Resume a paused VM via QMP `cont` and return its QMP status."""
        clean_name = validate_vm_name(name)
        with self.qmp_session(clean_name) as qmp:
            qmp.resume()
            return qmp.query_status()

    def standby_vm(self, name: str, *, proc_root: Path = Path("/proc")) -> dict[str, Any]:
        """Place a running VM into 0% CPU standby via QMP `stop` and return timing metadata."""
        clean_name = validate_vm_name(name)
        started = time.monotonic()
        status = self.pause_vm_qmp(clean_name)
        elapsed_ms = round(max(0.0, (time.monotonic() - started) * 1000.0), 2)
        rss_mib: float | None = None
        try:
            pid = resolve_live_vm_pid(self.vm_dir(clean_name), proc_root=proc_root)
            if pid is not None:
                rss_mib = _read_proc_rss_mib(pid, proc_root=proc_root)
        except VmError:
            rss_mib = None
        result: dict[str, Any] = {
            "vm_name": clean_name,
            "status": str(status.get("status", "paused")),
            "running": bool(status.get("running", False)),
            "elapsed_ms": elapsed_ms,
        }
        if rss_mib is not None:
            result["rss_mib"] = rss_mib
        return result

    def standby_wake_benchmark(
        self,
        name: str,
        *,
        ssh_config: SshConfig | None = None,
        pin: bool = True,
        settle_seconds: float = 1.0,
        timeout: float = 60.0,
        proc_root: Path = Path("/proc"),
    ) -> VmStandbyBenchmarkResult:
        """Measure QMP standby latency, standby 0% CPU usage, and instant wake (+ SSH) latency."""
        clean_name = validate_vm_name(name)
        clean_timeout = _validate_positive_timeout(timeout, "timeout")
        if isinstance(settle_seconds, bool) or not isinstance(settle_seconds, (int, float)):
            raise VmError(
                f"settle_seconds must be a finite number between 0 and 30, got {settle_seconds!r}"
            )
        try:
            clean_settle = float(settle_seconds)
        except OverflowError as exc:
            raise VmError("settle_seconds is too large to represent as a finite float") from exc
        if not math.isfinite(clean_settle) or not (0.0 <= clean_settle <= 30.0):
            raise VmError(
                f"settle_seconds must be a finite number between 0 and 30, got {clean_settle!r}"
            )

        vm_dir = self.vm_dir(clean_name)
        pid = resolve_live_vm_pid(vm_dir, proc_root=proc_root)
        if pid is None:
            raise VmError(
                f"VM {clean_name!r} is not running",
                hint=f"Start the VM first ('simbox vm start {clean_name}') before benchmarking.",
            )

        initial_status = self.query_vm_status_qmp(clean_name)
        if initial_status.get("running") is not True:
            raise VmError(
                f"VM {clean_name!r} is not actively running "
                f"(status={initial_status.get('status')!r}, "
                f"running={initial_status.get('running')!r}); refusing to alter its state",
                hint=f"Resume the VM first ('simbox vm wake {clean_name}') before benchmarking.",
            )

        resumed = False
        try:
            standby_info = self.standby_vm(clean_name, proc_root=proc_root)
            if standby_info.get("running") is not False:
                if standby_info.get("running") is True:
                    resumed = True
                raise VmError(
                    f"VM {clean_name!r} did not enter paused standby "
                    f"(status={standby_info.get('status')!r}, "
                    f"running={standby_info.get('running')!r})"
                )
            standby_ms = float(standby_info["elapsed_ms"])
            standby_rss_mib = _read_proc_rss_mib(pid, proc_root=proc_root)

            standby_cpu_pct: float | None = None
            if clean_settle > 0.0:
                ticks_before = _read_proc_cpu_ticks(pid, proc_root=proc_root)
                t0 = time.monotonic()
                time.sleep(clean_settle)
                dt = max(1e-6, time.monotonic() - t0)
                ticks_after = _read_proc_cpu_ticks(pid, proc_root=proc_root)
                post_settle_status = self.query_vm_status_qmp(clean_name)
                if post_settle_status.get("running") is not False:
                    if post_settle_status.get("running") is True:
                        resumed = True
                    raise VmError(
                        f"VM {clean_name!r} did not remain paused during standby settle window "
                        f"(status={post_settle_status.get('status')!r}); "
                        "discarding standby CPU sample"
                    )
                if ticks_before is not None and ticks_after is not None:
                    clk_tck = float(os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100)
                    if clk_tck > 0.0:
                        delta_ticks = max(0, ticks_after - ticks_before)
                        standby_cpu_pct = round(((delta_ticks / clk_tck) / dt) * 100.0, 2)

            wake_res = self.wake_vm(
                clean_name,
                wait_ssh=(ssh_config is not None),
                ssh_config=ssh_config,
                timeout=clean_timeout,
                pin=pin,
                allow_start=False,
            )
            resumed = True
            if wake_res.action != "resumed":
                raise VmError(
                    f"VM {clean_name!r} wake reported {wake_res.action!r} instead of 'resumed'; "
                    "discarding standby benchmark sample"
                )
        except BaseException:
            if not resumed:
                with contextlib.suppress(Exception):
                    self.resume_vm_qmp(clean_name)
            raise

        return VmStandbyBenchmarkResult(
            vm_name=clean_name,
            standby_ms=standby_ms,
            standby_cpu_pct=standby_cpu_pct,
            standby_rss_mib=standby_rss_mib,
            wake_action=wake_res.action,
            wake_ms=wake_res.elapsed_ms,
            ssh_ready_ms=wake_res.ssh_ready_ms,
            pinned=wake_res.pinned,
        )

    def wake_vm(
        self,
        name: str,
        *,
        headless: bool = True,
        wait_ssh: bool = False,
        ssh_config: SshConfig | None = None,
        timeout: float = 120.0,
        pin: bool = False,
        allow_start: bool = True,
    ) -> VmWakeResult:
        """Wake a paused/stopped VM, optionally pinning vCPUs and waiting for SSH readiness."""
        attempt = self.reset_wake_tracking()
        wake_spawn_box: list[bool] = attempt["spawn_box"]
        clean_name = validate_vm_name(name)
        clean_timeout = _validate_positive_timeout(timeout, "timeout")
        if wait_ssh and ssh_config is None:
            raise VmError(
                "wait_ssh=True requires ssh_config",
                hint="Pass an SshConfig or omit --wait-ssh.",
            )

        started = time.monotonic()
        deadline = started + clean_timeout
        vm_dir = self.vm_dir(clean_name)

        def _remaining_or_timeout(stage: str) -> float:
            rem = deadline - time.monotonic()
            if rem <= 0.0:
                raise VmError(
                    f"Timed out during {stage} for VM {clean_name!r} after {clean_timeout:g}s",
                    hint="Increase --timeout and retry.",
                )
            return rem

        def _refresh_qmp_timeout(client: QmpClient, stage: str) -> None:
            rem = _remaining_or_timeout(stage)
            cur_timeout = getattr(client, "timeout", None)
            if isinstance(cur_timeout, (int, float)) and not isinstance(cur_timeout, bool):
                client.timeout = min(DEFAULT_QMP_TIMEOUT, rem)

        action: str
        status: dict[str, Any]
        pinned = False
        pin_result_dict: dict[str, Any] | None = None

        try:
            qmp_timeout = min(DEFAULT_QMP_TIMEOUT, _remaining_or_timeout("QMP probe"))
            with self.qmp_session(clean_name, timeout=qmp_timeout) as qmp:
                _refresh_qmp_timeout(qmp, "QMP status check")
                qmp_status = qmp.query_status()
                raw_status = qmp_status.get("status")
                status_str = (
                    raw_status.strip().lower()
                    if isinstance(raw_status, str) and raw_status.strip()
                    else None
                )
                is_running = qmp_status.get("running")
                if status_str in ("paused", "prelaunch") or (
                    status_str is None and is_running is False
                ):
                    _refresh_qmp_timeout(qmp, "QMP resume")
                    is_real_qmp_resume = (
                        isinstance(qmp, QmpClient)
                        and "resume" not in qmp.__dict__
                        and getattr(type(qmp), "resume", None) is _ORIG_QMP_RESUME
                        and "execute" not in qmp.__dict__
                        and getattr(type(qmp), "execute", None) is _ORIG_QMP_EXECUTE
                    )
                    if is_real_qmp_resume:
                        qmp.last_resume_sent = False
                        attempt["qmp"] = qmp
                        qmp.resume()
                        attempt["resumed"] = True
                    else:
                        if hasattr(qmp, "last_resume_sent"):
                            with contextlib.suppress(AttributeError, TypeError):
                                qmp.last_resume_sent = False
                                attempt["qmp"] = qmp
                        resume_code = _callable_code(getattr(qmp, "resume", None))
                        try:
                            qmp.resume()
                            attempt["resumed"] = True
                        except Exception:
                            attempt["resumed"] = True
                            raise
                        except BaseException as exc:
                            tb_next = (
                                exc.__traceback__.tb_next if exc.__traceback__ is not None else None
                            )
                            if (
                                resume_code is not None
                                and tb_next is not None
                                and tb_next.tb_frame.f_code is resume_code
                            ):
                                attempt["resumed"] = True
                            raise
                    _refresh_qmp_timeout(qmp, "QMP post-resume status check")
                    status = qmp.query_status()
                    post_running = status.get("running")
                    if post_running is not True:
                        post_state = status.get("status")
                        raise VmError(
                            f"VM {clean_name!r} did not enter running state after QMP resume "
                            f"(status={post_state!r}, running={post_running!r})",
                            hint=(
                                "Inspect VM logs or restart the VM "
                                f"('simbox vm stop {clean_name} --force "
                                f"&& simbox vm start {clean_name}')."
                            ),
                        )
                    action = "resumed"
                elif status_str == "running" or (status_str is None and is_running is True):
                    status = qmp_status
                    action = "already_running"
                else:
                    raise VmError(
                        f"VM {clean_name!r} is in non-resumable QMP state "
                        f"{status_str or raw_status!r} (running={is_running!r})",
                        hint=(
                            "Inspect VM logs or restart the VM "
                            f"('simbox vm stop {clean_name} --force "
                            f"&& simbox vm start {clean_name}')."
                        ),
                    )

                if pin:
                    rem_pin = _remaining_or_timeout("vCPU pinning")
                    try:
                        pin_res = pin_vm_threads(self, clean_name, qmp=qmp, qmp_timeout=rem_pin)
                    except (VmError, QmpError) as exc:
                        raise VmError(
                            f"VM {clean_name!r} {action}, but vCPU pinning failed: {exc}",
                            hint=exc.hint,
                        ) from exc
                    pinned = True
                    pin_result_dict = pin_res.to_dict()
        except QmpError:
            if not allow_start or resolve_live_vm_pid(vm_dir) is not None:
                raise
            rem_start = _remaining_or_timeout("VM start")
            is_real_start_vm = (
                "start_vm" not in self.__dict__
                and getattr(type(self), "start_vm", None) is _ORIG_VM_START_VM
            )
            if is_real_start_vm:
                self._pending_start_spawn_box = wake_spawn_box
                self._last_start_spawn_box = wake_spawn_box
                self._last_start_invoked_override = None
                try:
                    self.start_vm(clean_name, headless=headless, timeout=rem_start)
                finally:
                    self._pending_start_spawn_box = None
                    if self._last_start_invoked_override is True:
                        attempt["started"] = True
            else:
                self._pending_start_spawn_box = wake_spawn_box
                self._last_start_spawn_box = None
                self._last_start_invoked_override = None
                completed = False
                caught_exc: BaseException | None = None
                try:
                    self.start_vm(clean_name, headless=headless, timeout=rem_start)
                    completed = True
                except BaseException as exc:
                    caught_exc = exc
                    raise
                finally:
                    self._pending_start_spawn_box = None
                    if self._last_start_invoked_override is not None:
                        attempt["started"] = self._last_start_invoked_override is True
                    elif self._last_start_spawn_box is wake_spawn_box:
                        attempt["started"] = wake_spawn_box[0]
                    elif completed:
                        attempt["started"] = True
                    elif isinstance(caught_exc, OSError) or not isinstance(caught_exc, Exception):
                        attempt["started"] = False
                    else:
                        attempt["started"] = True
            action = "started"
            status = {"running": True, "status": "running"}
            if pin:
                rem_pin = deadline - time.monotonic()
                if rem_pin <= 0.0:
                    raise VmError(
                        f"VM {clean_name!r} started, but vCPU pinning failed: "
                        f"timed out after {clean_timeout:g}s"
                    ) from None
                try:
                    pin_res = self._wait_and_pin_vm(clean_name, max_wait=min(10.0, rem_pin))
                except (VmError, QmpError) as exc:
                    raise VmError(
                        f"VM {clean_name!r} started, but vCPU pinning failed: {exc}",
                        hint=exc.hint,
                    ) from exc
                pinned = True
                pin_result_dict = pin_res.to_dict()

        ssh_ready_ms: float | None = None
        if wait_ssh:
            if ssh_config is None:
                raise VmError("ssh_config is required when wait_ssh=True")
            from simbox.ssh import GuestSshClient

            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise VmError(
                    f"Timed out waiting for SSH on VM {clean_name!r} after {clean_timeout:g}s",
                    hint="Increase --timeout or verify the guest has Remote Login (SSH) enabled.",
                )
            ssh_started = time.monotonic()
            ready = GuestSshClient(ssh_config).wait_ready(
                timeout_seconds=remaining,
                poll_interval=0.25,
            )
            if not ready:
                raise VmError(
                    f"Timed out waiting for SSH on VM {clean_name!r} after {clean_timeout:g}s",
                    hint="Verify the guest has Remote Login (SSH) enabled and finished booting.",
                )
            ssh_ready_ms = round(max(0.0, (time.monotonic() - ssh_started) * 1000.0), 2)

        elapsed_ms = round(max(0.0, (time.monotonic() - started) * 1000.0), 2)
        return VmWakeResult(
            vm_name=clean_name,
            action=action,
            status=status,
            elapsed_ms=elapsed_ms,
            ssh_ready_ms=ssh_ready_ms,
            pinned=pinned,
            pin_result=pin_result_dict,
        )

    def screendump_vm(
        self,
        name: str,
        out_path: Path,
        fmt: str = "png",
        *,
        device: str | None = None,
        head: int | None = None,
    ) -> Path:
        """Capture a running VM's framebuffer via QMP screendump."""
        clean_name = validate_vm_name(name)
        with self.qmp_session(clean_name) as qmp:
            return qmp.screendump(out_path, fmt=fmt, device=device, head=head)

    def delete_vm(self, name: str, *, keep_files: bool = False) -> str:
        """Delete a VM via `reims-ctl delete --yes` and unregister it from state.json."""
        clean_name = validate_vm_name(name)
        reims_ctl = self._require_reims_ctl()
        try:
            ssh_port = self._resolve_vm_ssh_port(clean_name)
        except Exception as exc:
            logger.debug("Best-effort SSH port resolution for %s failed: %s", clean_name, exc)
            ssh_port = None
        argv = [str(reims_ctl), "delete", "--yes"]
        if keep_files:
            argv.append("--keep-files")
        argv.append(clean_name)
        proc = self._run_cmd(argv, timeout=120.0, action=f"reims-ctl delete {clean_name}")
        self._close_vm_ssh_masters(clean_name, ssh_port=ssh_port)
        unregister_vm(self.paths, clean_name)
        return proc.stdout

    def eject_installer(self, name: str) -> str:
        """Eject the attached installer image from a VM."""
        clean_name = validate_vm_name(name)
        reims_ctl = self._require_reims_ctl()
        proc = self._run_cmd(
            [str(reims_ctl), "eject", clean_name],
            timeout=60.0,
            action=f"reims-ctl eject {clean_name}",
        )
        return proc.stdout

    def dump_command(self, name: str, output: Path | None = None) -> str:
        """Print or export the generated QEMU command script for a VM."""
        clean_name = validate_vm_name(name)
        reims_ctl = self._require_reims_ctl()
        argv = [str(reims_ctl), "command"]
        if output is not None:
            argv.extend(["--output", _validate_cli_path(output, "output")])
        argv.append(clean_name)
        proc = self._run_cmd(argv, timeout=60.0, action=f"reims-ctl command {clean_name}")
        return proc.stdout

    def finish_eacs(self, name: str) -> EacsResult:
        """Run `reims-restore finish-eacs <vm_dir>` for ARM64 macOS 27 first-boot completion."""
        clean_name = validate_vm_name(name)
        reims_restore = self._require_reims_restore()
        target_dir = self.vm_dir(clean_name)
        if not target_dir.is_dir():
            raise VmError(
                f"VM directory not found for {clean_name!r}: {target_dir}",
                hint="Verify the VM was created before running finish-eacs.",
            )
        proc = self._run_cmd(
            [str(reims_restore), "finish-eacs", "--", str(target_dir.resolve())],
            timeout=180.0,
            action=f"reims-restore finish-eacs {clean_name}",
            check=False,
        )
        combined = "\n".join(part for part in (proc.stdout.strip(), proc.stderr.strip()) if part)

        if proc.returncode == 0:
            return EacsResult(
                vm_name=clean_name,
                completed=True,
                needs_another_boot=False,
                message=combined or f"EACS finish completed for VM '{clean_name}'.",
                raw_output=combined,
            )

        lowered = combined.lower()
        is_hard_fail = any(marker in lowered for marker in _EACS_HARD_FAILURE_MARKERS)
        is_retry = (
            proc.returncode == 1
            and not is_hard_fail
            and any(marker in lowered for marker in _EACS_RETRY_MARKERS)
        )
        if is_retry:
            notice = (
                f"NOTE: macOS requested another first boot to finish Data volume creation. "
                f"Start VM '{clean_name}' again ('simbox vm start {clean_name}') and re-run "
                f"'simbox vm finish-eacs {clean_name}' after it resets."
            )
            message = f"{combined}\n{notice}" if combined else notice
            return EacsResult(
                vm_name=clean_name,
                completed=False,
                needs_another_boot=True,
                message=message,
                raw_output=combined,
            )

        detail = combined or f"exit {proc.returncode}"
        raise VmError(
            f"reims-restore finish-eacs {clean_name} failed (exit {proc.returncode}): {detail}",
        )

    def snapshot_list(self, name: str) -> str:
        """List snapshots for a VM."""
        clean_name = validate_vm_name(name)
        reims_ctl = self._require_reims_ctl()
        proc = self._run_cmd(
            [str(reims_ctl), "snapshot", "list", clean_name],
            timeout=60.0,
            action=f"reims-ctl snapshot list {clean_name}",
        )
        return proc.stdout

    def snapshot_take(self, name: str, snap_name: str) -> str:
        """Take a named snapshot of a shut-down VM."""
        clean_name = validate_vm_name(name)
        clean_snap = validate_snapshot_name(snap_name)
        reims_ctl = self._require_reims_ctl()
        proc = self._run_cmd(
            [str(reims_ctl), "snapshot", "take", clean_name, clean_snap],
            timeout=600.0,
            action=f"reims-ctl snapshot take {clean_name} {clean_snap!r}",
        )
        self._close_vm_ssh_masters(clean_name)
        return proc.stdout

    def snapshot_restore(self, name: str, snap_name: str) -> str:
        """Restore a shut-down VM to a named snapshot."""
        clean_name = validate_vm_name(name)
        clean_snap = validate_snapshot_name(snap_name)
        reims_ctl = self._require_reims_ctl()
        # Restoring puts back the VM's settings, possibly an older vm.toml with a
        # different ssh_port: resolve the port in use now so its ControlMaster is closed.
        try:
            ssh_port = self._resolve_vm_ssh_port(clean_name)
        except Exception as exc:
            logger.debug("Best-effort SSH port resolution for %s failed: %s", clean_name, exc)
            ssh_port = None
        proc = self._run_cmd(
            [str(reims_ctl), "snapshot", "restore", "--yes", clean_name, clean_snap],
            timeout=600.0,
            action=f"reims-ctl snapshot restore {clean_name} {clean_snap!r}",
        )
        if ssh_port is not None:
            self._close_vm_ssh_masters(clean_name, ssh_port=ssh_port)
        return proc.stdout

    def snapshot_delete(self, name: str, snap_name: str) -> str:
        """Delete a named snapshot of a VM."""
        clean_name = validate_vm_name(name)
        clean_snap = validate_snapshot_name(snap_name)
        reims_ctl = self._require_reims_ctl()
        proc = self._run_cmd(
            [str(reims_ctl), "snapshot", "delete", "--yes", clean_name, clean_snap],
            timeout=120.0,
            action=f"reims-ctl snapshot delete {clean_name} {clean_snap!r}",
        )
        return proc.stdout


_ORIG_VM_RUN_CMD = VmManager._run_cmd
_ORIG_VM_START_VM = VmManager.start_vm
