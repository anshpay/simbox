from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import shutil
import subprocess
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from simbox.errors import DiskSpaceError, VmError
from simbox.paths import (
    SimboxPaths,
    atomic_write_json,
    find_engine_tool,
    find_reims_ctl,
    lookup_reims_vm_dir,
    reims_config_dir,
    reims_data_dir,
)
from simbox.profiles import Architecture, VmProfile, get_profile, validate_profile_ports
from simbox.qmp import QmpClient, discover_qmp_socket

_VM_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_SNAPSHOT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}\Z")
_RESOLUTION_RE = re.compile(r"^[1-9]\d{2,4}x[1-9]\d{2,4}\Z")
_SSH_USER_RE = re.compile(r"^[a-z_][a-z0-9_.-]{0,63}\Z")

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


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def validate_vm_name(name: str) -> str:
    """Validate a VM name against option injection and path traversal."""
    if not isinstance(name, str) or ".." in name or not _VM_NAME_RE.match(name):
        raise VmError(
            f"Invalid VM name {name!r}",
            hint=(
                "VM names must start with an alphanumeric character, be at most 64 chars, "
                "use only letters, digits, '.', '_', '-', and never contain '..'."
            ),
        )
    return name


def validate_snapshot_name(name: str) -> str:
    """Validate a snapshot name against option injection, path traversal, and control chars."""
    if (
        not isinstance(name, str)
        or ".." in name
        or name != name.strip()
        or not _SNAPSHOT_NAME_RE.match(name)
    ):
        raise VmError(
            f"Invalid snapshot name {name!r}",
            hint=(
                "Snapshot names must start with an alphanumeric character, be at most 64 chars, "
                "and contain only letters, digits, spaces, '.', '_', '-'."
            ),
        )
    return name


def validate_ssh_user(user: str) -> str:
    """Validate a guest SSH username strictly."""
    if not isinstance(user, str) or not _SSH_USER_RE.match(user):
        raise VmError(
            f"Invalid SSH username {user!r}",
            hint="Username must match ^[a-z_][a-z0-9_.-]{0,63}$.",
        )
    return user


def _validate_port(port: int, field_name: str = "ssh_port") -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise VmError(f"{field_name} must be an integer between 1 and 65535, got {port!r}")
    return port


def _validate_positive_int(value: int, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise VmError(f"{field_name} must be an integer >= 1, got {value!r}")
    return value


def _validate_non_negative_int(value: int, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise VmError(f"{field_name} must be an integer >= 0, got {value!r}")
    return value


def _validate_resolution(resolution: str) -> str:
    if not isinstance(resolution, str) or not _RESOLUTION_RE.match(resolution):
        raise VmError(f"Invalid resolution {resolution!r}; expected WIDTHxHEIGHT (e.g. 1280x800)")
    return resolution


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
    expanded = str(Path(raw).expanduser())
    if not expanded or expanded.startswith("-") or _has_control_chars(expanded):
        raise VmError(f"Invalid {field_name} path: {expanded!r}")
    return expanded


@dataclass(frozen=True)
class VmRecord:
    """Persisted simbox metadata for a managed VM."""

    name: str
    profile: str
    arch: str
    ssh_port: int
    ssh_user: str = "simbox"
    forwards: tuple[str, ...] = ()
    created_at: str = ""
    notes: str = ""

    def __post_init__(self) -> None:
        validate_vm_name(self.name)
        _validate_port(self.ssh_port, "ssh_port")
        validate_ssh_user(self.ssh_user)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "profile": self.profile,
            "arch": self.arch,
            "ssh_port": self.ssh_port,
            "ssh_user": self.ssh_user,
            "forwards": list(self.forwards),
            "created_at": self.created_at,
            "notes": self.notes,
        }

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

    eff_cpus = profile.cpus if cpus is None else _validate_positive_int(cpus, "cpus")
    eff_memory = (
        profile.memory_gb if memory_gb is None else _validate_positive_int(memory_gb, "memory_gb")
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
    probe = target_dir.expanduser()
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    try:
        usage = shutil.disk_usage(probe)
    except OSError as exc:
        raise VmError(f"Unable to check free disk space at {probe}: {exc}") from exc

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


class VmManager:
    """High-level manager wrapping reims-ctl, reims-restore, QMP, and local VM state."""

    def __init__(self, paths: SimboxPaths) -> None:
        self.paths = paths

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
        except (OSError, tomllib.TOMLDecodeError, ValueError) as exc:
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
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                env={**os.environ, "LC_ALL": "C"},
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            limit_desc = f" after {timeout:.0f}s" if timeout is not None else ""
            raise VmError(
                f"{action} timed out{limit_desc}",
                hint="Check host load or inspect the VM logs with reims-ctl.",
            ) from exc
        except OSError as exc:
            raise VmError(f"Failed to execute {argv[0]} for {action}: {exc}") from exc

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
            combined.append(
                {
                    "name": vm_name,
                    "state": vm_state,
                    "running": running,
                    "dir": str(vm_dir) if vm_dir is not None else None,
                    "pid": entry.get("pid"),
                    "present_in_reims": True,
                    "registered": record is not None,
                    "profile": record.profile if record else None,
                    "arch": record.arch if record else entry.get("arch"),
                    "ssh_port": record.ssh_port if record else entry.get("ssh_port"),
                    "ssh_user": record.ssh_user if record else None,
                    "forwards": list(record.forwards) if record else [],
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
        notes: str = "",
    ) -> VmRecord:
        """Validate disk space, create a VM via reims-ctl, and register it in state.json."""
        clean_name = validate_vm_name(name)
        clean_user = validate_ssh_user(ssh_user)
        profile = get_profile(profile_name)
        eff_ssh_port = (
            profile.ssh_port if ssh_port is None else _validate_port(ssh_port, "ssh_port")
        )
        reims_ctl = self._require_reims_ctl()
        _ensure_free_disk_space(self.reims_data_dir(), profile.min_free_gb)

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
            forwards=tuple(fwd.to_reims_spec() for fwd in profile.forwards),
            created_at=datetime.now(UTC).isoformat(),
            notes=notes,
        )
        return register_vm(self.paths, record)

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

    def set_logs(self, name: str, enabled: bool = True) -> str:
        """Enable or disable VM serial/QEMU logs via `reims-ctl set <name> --logs true|false`."""
        clean_name = validate_vm_name(name)
        if not isinstance(enabled, bool):
            raise VmError(f"enabled must be a boolean, got {enabled!r}")
        reims_ctl = self._require_reims_ctl()
        flag_val = "true" if enabled else "false"
        proc = self._run_cmd(
            [str(reims_ctl), "set", clean_name, "--logs", flag_val],
            timeout=60.0,
            action=f"reims-ctl set {clean_name} --logs {flag_val}",
        )
        return proc.stdout

    def start_vm(self, name: str, *, headless: bool = False) -> str:
        """Start a VM (optionally headless)."""
        clean_name = validate_vm_name(name)
        reims_ctl = self._require_reims_ctl()
        argv = [str(reims_ctl), "start"]
        if headless:
            argv.append("--headless")
        argv.append(clean_name)
        proc = self._run_cmd(argv, timeout=120.0, action=f"reims-ctl start {clean_name}")
        return proc.stdout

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

    def pause_vm_qmp(self, name: str) -> dict[str, Any]:
        """Pause a running VM via QMP `stop` (0% host CPU) and return its QMP status."""
        clean_name = validate_vm_name(name)
        sock_path = discover_qmp_socket(
            clean_name,
            self.reims_data_dir(),
            reims_config_dir=self.reims_config_dir(),
        )
        with QmpClient(sock_path) as qmp:
            qmp.pause()
            return qmp.query_status()

    def resume_vm_qmp(self, name: str) -> dict[str, Any]:
        """Resume a paused VM via QMP `cont` and return its QMP status."""
        clean_name = validate_vm_name(name)
        sock_path = discover_qmp_socket(
            clean_name,
            self.reims_data_dir(),
            reims_config_dir=self.reims_config_dir(),
        )
        with QmpClient(sock_path) as qmp:
            qmp.resume()
            return qmp.query_status()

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
        sock_path = discover_qmp_socket(
            clean_name,
            self.reims_data_dir(),
            reims_config_dir=self.reims_config_dir(),
        )
        with QmpClient(sock_path) as qmp:
            return qmp.screendump(out_path, fmt=fmt, device=device, head=head)

    def delete_vm(self, name: str, *, keep_files: bool = False) -> str:
        """Delete a VM via `reims-ctl delete --yes` and unregister it from state.json."""
        clean_name = validate_vm_name(name)
        reims_ctl = self._require_reims_ctl()
        argv = [str(reims_ctl), "delete", "--yes"]
        if keep_files:
            argv.append("--keep-files")
        argv.append(clean_name)
        proc = self._run_cmd(argv, timeout=120.0, action=f"reims-ctl delete {clean_name}")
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
        return proc.stdout

    def snapshot_restore(self, name: str, snap_name: str) -> str:
        """Restore a shut-down VM to a named snapshot."""
        clean_name = validate_vm_name(name)
        clean_snap = validate_snapshot_name(snap_name)
        reims_ctl = self._require_reims_ctl()
        proc = self._run_cmd(
            [str(reims_ctl), "snapshot", "restore", "--yes", clean_name, clean_snap],
            timeout=600.0,
            action=f"reims-ctl snapshot restore {clean_name} {clean_snap!r}",
        )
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
