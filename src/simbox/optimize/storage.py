"""btrfs storage optimization, compression flags, snapshot guards, and defragmentation."""

from __future__ import annotations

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
from simbox.optimize.lock import validate_path_value

_MAX_MOUNTS_BYTES = 4 * 1024 * 1024
_has_control_chars = has_control_chars
_validate_path_value = validate_path_value
_read_bounded_proc_bytes = read_bounded_proc_bytes


def set_btrfs_compression_none(path: Path) -> bool:
    """Disable transparent btrfs compression on a regular disk file (never uses chattr +C)."""
    clean_path = _validate_path_value(path, "disk")
    try:
        st = os.lstat(clean_path)
    except OSError as exc:
        raise VmError(f"Cannot inspect disk image {clean_path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise VmError(f"Refusing to set btrfs compression property on symlink: {clean_path}")
    if not stat.S_ISREG(st.st_mode):
        raise VmError(
            f"Refusing to set btrfs compression property on non-regular file: {clean_path}"
        )

    btrfs_bin = shutil.which("btrfs")
    if not btrfs_bin:
        raise VmError(
            "btrfs command not found in PATH",
            hint="Install btrfs-progs (e.g. Arch: sudo pacman -S btrfs-progs).",
        )

    try:
        proc = subprocess.run(
            [btrfs_bin, "property", "set", "--", str(clean_path), "compression", "none"],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            timeout=30.0,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise VmError(
            f"Timed out setting btrfs compression=none on {clean_path}",
            hint="Check host storage I/O load and retry.",
        ) from exc
    except OSError as exc:
        raise VmError(f"Failed to execute btrfs for {clean_path}: {exc}") from exc

    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise VmError(f"btrfs property set failed for {clean_path}: {detail}")
    return True


def has_external_disk_snapshots(vm_dir: Path) -> bool:
    """Return True if <vm_dir>/snapshots/<snap>/disks/ has external disk snapshots (fail-closed)."""
    snapshots_dir = vm_dir / "snapshots"
    try:
        st = os.lstat(snapshots_dir)
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    if not stat.S_ISDIR(st.st_mode):
        return False

    try:
        snap_entries = list(snapshots_dir.iterdir())
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError:
        return True

    for entry in snap_entries:
        try:
            entry_st = os.lstat(entry)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            return True
        if stat.S_ISLNK(entry_st.st_mode):
            return True
        if not stat.S_ISDIR(entry_st.st_mode):
            continue

        disks_dir = entry / "disks"
        try:
            disks_st = os.lstat(disks_dir)
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            return True
        if stat.S_ISLNK(disks_st.st_mode):
            return True
        if not stat.S_ISDIR(disks_st.st_mode):
            continue

        try:
            if any(disks_dir.iterdir()):
                return True
        except (FileNotFoundError, NotADirectoryError):
            continue
        except OSError:
            return True
    return False


def _resolve_vm_toml_file_path(
    raw_value: Any,
    vm_dir: Path,
    resolved_vm_dir: Path,
    toml_path: Path,
    label: str,
) -> tuple[Path | None, bool]:
    """Validate and resolve a file path configured in vm.toml, returning (path, is_relative)."""
    if not isinstance(raw_value, str) or not raw_value.strip():
        return None, False
    if _has_control_chars(raw_value):
        raise VmError(f"Invalid {label} path in {toml_path}: {raw_value!r}")
    if raw_value.endswith("/") or (os.sep != "/" and raw_value.endswith(os.sep)):
        raise VmError(f"Invalid {label} path in {toml_path}: {raw_value!r} must refer to a file")
    raw_p = Path(raw_value)
    if (
        raw_p.name in {"", ".", ".."}
        or raw_value in {".", ".."}
        or raw_value.endswith(("/.", "/.."))
    ):
        raise VmError(f"Invalid {label} path in {toml_path}: {raw_value!r} must refer to a file")
    if raw_p.is_absolute():
        return raw_p, False
    if ".." in raw_p.parts:
        raise VmError(
            f"Refusing relative {label} path containing '..' in {toml_path}: {raw_value!r}"
        )
    candidate = vm_dir / raw_p
    cur_ancestor = vm_dir
    for part in raw_p.parent.parts:
        cur_ancestor = cur_ancestor / part
        try:
            resolved_ancestor = cur_ancestor.resolve()
        except (OSError, RuntimeError) as exc:
            raise VmError(f"Cannot resolve {label} path {candidate}: {exc}") from exc
        if not resolved_ancestor.is_relative_to(resolved_vm_dir):
            raise VmError(
                f"Refusing relative {label} path with ancestor escaping VM directory "
                f"{resolved_vm_dir}: {raw_value!r}"
            )
    try:
        resolved_candidate = candidate.resolve()
    except (OSError, RuntimeError) as exc:
        raise VmError(f"Cannot resolve {label} path {candidate}: {exc}") from exc
    if not resolved_candidate.is_relative_to(resolved_vm_dir):
        raise VmError(
            f"Refusing relative {label} path escaping VM directory {resolved_vm_dir}: {raw_value!r}"
        )
    if resolved_candidate == resolved_vm_dir:
        raise VmError(
            f"Invalid {label} path in {toml_path}: {raw_value!r} resolves to the VM directory"
        )
    return resolved_vm_dir / raw_p, True


def _detect_path_fstype(target_path: Path, mounts_path: Path) -> str | None:
    try:
        mounts_text = _read_bounded_proc_bytes(mounts_path, _MAX_MOUNTS_BYTES).decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    try:
        resolved = target_path.resolve()
    except (OSError, RuntimeError):
        resolved = target_path
    return parse_mount_fstype(mounts_text, resolved)


resolve_vm_toml_file_path = _resolve_vm_toml_file_path
detect_path_fstype = _detect_path_fstype
