"""btrfs storage optimization, compression flags, snapshot guards, and defragmentation."""

from __future__ import annotations

import errno
import os
import shutil
import stat
import subprocess
from pathlib import Path
from typing import Any

from simbox.core.fs import read_bounded_proc_bytes
from simbox.core.host import parse_mount_fstype
from simbox.core.validate import has_control_chars
from simbox.errors import VmError

_MAX_MOUNTS_BYTES = 4 * 1024 * 1024


def run_btrfs(
    group: str, action: str, path: Path, *extra: str, timeout: float, what: str, timed_out: str
) -> None:
    """Run ``btrfs <group> <action> -- <path> [extra...]`` or raise :class:`VmError`."""
    btrfs_bin = shutil.which("btrfs")
    if not btrfs_bin:
        raise VmError(
            "btrfs command not found in PATH",
            hint="Install btrfs-progs (e.g. Arch: sudo pacman -S btrfs-progs).",
        )
    try:
        proc = subprocess.run(
            [btrfs_bin, group, action, "--", str(path), *extra],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise VmError(timed_out, hint="Check host storage I/O load and retry.") from exc
    except OSError as exc:
        raise VmError(f"Failed to execute {what} for {path}: {exc}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise VmError(f"btrfs {group} {action} failed for {path}: {detail}")


def set_btrfs_compression_none(path: Path) -> bool:
    """Disable transparent btrfs compression on a regular disk file (never uses chattr +C)."""
    raw = str(path)
    if not raw or has_control_chars(raw):
        raise VmError(f"Invalid disk path: {raw!r}")
    clean_path = Path(raw)
    try:
        mode = os.lstat(clean_path).st_mode
    except OSError as exc:
        raise VmError(f"Cannot inspect disk image {clean_path}: {exc}") from exc
    if not stat.S_ISREG(mode):
        kind = "symlink" if stat.S_ISLNK(mode) else "non-regular file"
        raise VmError(f"Refusing to set btrfs compression property on {kind}: {clean_path}")
    run_btrfs(
        "property",
        "set",
        clean_path,
        "compression",
        "none",
        timeout=30.0,
        what="btrfs",
        timed_out=f"Timed out setting btrfs compression=none on {clean_path}",
    )
    return True


def _is_real_dir(path: Path) -> bool:
    """Return False for a missing path or another file type; raise OSError for a symlink."""
    try:
        mode = os.lstat(path).st_mode
    except (FileNotFoundError, NotADirectoryError):
        return False
    if stat.S_ISLNK(mode):
        raise OSError(errno.ELOOP, f"Refusing symlink: {path}")
    return stat.S_ISDIR(mode)


def _real_dir_entries(path: Path) -> list[str]:
    try:
        return os.listdir(path) if _is_real_dir(path) else []
    except (FileNotFoundError, NotADirectoryError):
        return []


def has_external_disk_snapshots(vm_dir: Path) -> bool:
    """Return True if <vm_dir>/snapshots/<snap>/disks/ has external disk snapshots (fail-closed)."""
    snapshots = vm_dir / "snapshots"
    try:
        return any(
            _is_real_dir(snapshots / name) and _real_dir_entries(snapshots / name / "disks")
            for name in _real_dir_entries(snapshots)
        )
    except OSError:
        return True


def resolve_vm_toml_file_path(
    raw_value: Any, vm_dir: Path, resolved_vm_dir: Path, toml_path: Path, label: str
) -> tuple[Path | None, bool]:
    """Validate and resolve a file path configured in vm.toml, returning (path, is_relative)."""
    if not isinstance(raw_value, str) or not raw_value.strip():
        return None, False
    if has_control_chars(raw_value):
        raise VmError(f"Invalid {label} path in {toml_path}: {raw_value!r}")
    raw_p = Path(raw_value)
    if raw_p.name in {"", ".."} or raw_value.endswith(("/", "/.")):
        raise VmError(f"Invalid {label} path in {toml_path}: {raw_value!r} must refer to a file")
    if raw_p.is_absolute():
        return raw_p, False
    if ".." in raw_p.parts:
        raise VmError(
            f"Refusing relative {label} path containing '..' in {toml_path}: {raw_value!r}"
        )

    current = vm_dir
    for depth, part in enumerate(raw_p.parts, start=1):
        current /= part
        try:
            resolved = current.resolve()
        except (OSError, RuntimeError) as exc:
            raise VmError(f"Cannot resolve {label} path {vm_dir / raw_p}: {exc}") from exc
        if not resolved.is_relative_to(resolved_vm_dir):
            how = "with ancestor escaping" if depth < len(raw_p.parts) else "escaping"
            raise VmError(
                f"Refusing relative {label} path {how} VM directory {resolved_vm_dir}: "
                f"{raw_value!r}"
            )
    if resolved == resolved_vm_dir:
        raise VmError(
            f"Invalid {label} path in {toml_path}: {raw_value!r} resolves to the VM directory"
        )
    return resolved_vm_dir / raw_p, True


def detect_path_fstype(target_path: Path, mounts_path: Path) -> str | None:
    try:
        mounts_text = read_bounded_proc_bytes(mounts_path, _MAX_MOUNTS_BYTES).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    try:
        resolved = target_path.resolve()
    except (OSError, RuntimeError):
        resolved = target_path
    return parse_mount_fstype(mounts_text, resolved)
