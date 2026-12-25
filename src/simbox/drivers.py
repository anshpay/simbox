from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import plistlib
import re
import secrets
import shutil
import stat
import subprocess
import tomllib
import xml.parsers.expat
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from simbox.core.dirswap import dir_swap
from simbox.core.fs import (
    atomic_write_bytes,
    fsync_dir,
    read_bounded_regular_bytes,
    remove_tree_writable,
)
from simbox.core.validate import has_control_chars
from simbox.errors import DriverError
from simbox.paths import SimboxPaths, atomic_write_json

HYBRID_PROFILE_NAME = "macos27-x64-hybrid"
HYBRID_OPENCORE_BOOT_ARGS = "-v keepsyms=1 amfi_get_out_of_my_way=0x1"
OPENCORE_APPLE_BOOT_ARGS_GUID = "7C436110-AB2A-4BBB-A880-FE41995C9F82"

_DISCOVERY_SUFFIXES: frozenset[str] = frozenset({".kext", ".rom", ".bundle"})
_X64_PREFERRED_NAMES: frozenset[str] = frozenset(
    {"graft.kext", "reimsgraphics.kext", "rgfxgate.kext", "reimsgraphics.rom", "reimsmetal.bundle"}
)
_OVERLAY_GENERATED_FILES: frozenset[str] = frozenset(
    {"driver-manifest.json", "opencore-reims-overlay.plist", "install-reims-overlay.sh"}
)
_HASH_CHUNK_SIZE = 1024 * 1024  # 1 MiB
_MAX_METADATA_BYTES = 1024 * 1024  # 1 MiB cap for Info.plist / set.toml
_MAX_SYMLINK_HOPS = 40
_MIN_KERNEL_RE = re.compile(r"^[0-9]+(?:\.[0-9]+){0,2}\Z")


def _is_safe_artifact_name(name: str) -> bool:
    if not isinstance(name, str) or not name or name in (".", ".."):
        return False
    if name != name.strip():
        return False
    if "/" in name or "\\" in name or ".." in name or has_control_chars(name):
        return False
    return Path(name).name == name


def _expand_raw_path(path: Path | str, label: str) -> Path:
    raw = str(path)
    if not raw or "\x00" in raw or "\n" in raw or "\r" in raw or has_control_chars(raw):
        raise DriverError(f"Invalid {label} path: {raw!r}")
    value = Path(raw)
    try:
        return value.expanduser()
    except (RuntimeError, OSError) as exc:
        raise DriverError(f"Failed to expand {label} path {value}: {exc}") from exc


def _resolve(path: Path, label: str = "") -> Path:
    try:
        return path.resolve()
    except OSError as exc:
        raise DriverError(f"Failed to resolve {label}{path}: {exc}") from exc


def _inspect(path: Path, label: str = "") -> int:
    try:
        return os.lstat(path).st_mode
    except OSError as exc:
        raise DriverError(f"Failed to inspect {label}{path}: {exc}") from exc


def _atomic_write_bytes(path: Path, data: bytes, *, mode: int | None = None) -> None:
    try:
        atomic_write_bytes(path, data, mode=mode)
    except OSError as exc:
        raise DriverError(f"Failed to write {Path(path)}: {exc}") from exc


@dataclass(frozen=True)
class DriverArtifact:
    """Validated, SHA-256-hashed reims-vgpu guest kext, ROM, or Metal bundle."""

    name: str
    arch: str
    path: Path
    sha256: str
    size_bytes: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "arch": self.arch,
            "path": str(self.path),
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True)
class DriverBundleManifest:
    """Manifest describing a staged macOS 27 hybrid driver overlay directory."""

    profile: str
    arch: str
    reims_commit: str | None
    artifacts: list[DriverArtifact]
    opencore_kext_entries: list[dict[str, Any]]
    created_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "arch": self.arch,
            "reims_commit": self.reims_commit,
            "boot_args": HYBRID_OPENCORE_BOOT_ARGS,
            "artifacts": [art.to_dict() for art in self.artifacts],
            "opencore_kext_entries": [dict(entry) for entry in self.opencore_kext_entries],
            "created_at": self.created_at,
        }


def _validate_symlink_within_root(entry_path: Path, raw_target: str, resolved_root: Path) -> Path:
    """Resolve a symlink component-by-component and reject any hop escaping resolved_root."""
    if not raw_target or "\x00" in raw_target:
        raise DriverError(f"Invalid symlink target at {entry_path}")
    if os.path.isabs(raw_target) or Path(raw_target).is_absolute():
        raise DriverError(f"Symlink {entry_path} escapes root via absolute target ({raw_target!r})")

    try:
        rel_parent = entry_path.parent.relative_to(resolved_root)
    except ValueError as exc:
        raise DriverError(f"Symlink {entry_path} is outside allowed root {resolved_root}") from exc

    current_parts: list[str] = list(rel_parent.parts)
    pending = deque(raw_target.split("/"))
    hops = 0

    while pending:
        part = pending.popleft()
        if not part or part == ".":
            continue
        if part == "..":
            if not current_parts:
                raise DriverError(f"Symlink {entry_path} escapes allowed root ({raw_target!r})")
            current_parts.pop()
            continue

        current_parts.append(part)
        candidate = resolved_root.joinpath(*current_parts)
        try:
            st = os.lstat(candidate)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise DriverError(f"Failed to inspect symlink target {candidate}: {exc}") from exc

        if stat.S_ISLNK(st.st_mode):
            hops += 1
            if hops > _MAX_SYMLINK_HOPS:
                raise DriverError(
                    f"Symlink loop or excessive depth at {entry_path} ({raw_target!r})"
                )
            try:
                next_target = os.readlink(candidate)
            except OSError as exc:
                raise DriverError(f"Failed to read chained symlink {candidate}: {exc}") from exc
            if not next_target or "\x00" in next_target:
                raise DriverError(f"Invalid chained symlink target at {candidate}")
            if os.path.isabs(next_target) or Path(next_target).is_absolute():
                raise DriverError(
                    f"Chained symlink {candidate} escapes root via absolute target "
                    f"({next_target!r})"
                )
            current_parts.pop()
            pending.extendleft(reversed(next_target.split("/")))

    final_path = resolved_root.joinpath(*current_parts)
    if not final_path.is_relative_to(resolved_root):
        raise DriverError(f"Symlink {entry_path} resolves outside allowed root ({raw_target!r})")
    return final_path


def _read_symlink(path: Path) -> str:
    try:
        return os.readlink(path)
    except OSError as exc:
        raise DriverError(f"Failed to read symlink {path}: {exc}") from exc


def _validate_path_ancestors_within_root(target: Path, resolved_root: Path) -> Path:
    """Verify every path component from resolved_root down to target stays inside resolved_root.

    Returns the canonicalized in-root path (resolving any validated intermediate/leaf symlinks).
    """
    try:
        rel = target.relative_to(resolved_root)
    except ValueError as exc:
        raise DriverError(f"Path {target} is outside allowed root {resolved_root}") from exc

    current = resolved_root
    parts = rel.parts
    for idx, part in enumerate(parts):
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            return current.joinpath(*parts[idx + 1 :])
        except OSError as exc:
            raise DriverError(f"Failed to inspect {current}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raw_target = _read_symlink(current)
            current = _validate_symlink_within_root(current, raw_target, resolved_root)
    return current


def _open_regular_nofollow(path: Path) -> tuple[int, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise DriverError(f"Failed to open driver file {path}: {exc}") from exc
    try:
        fstat = os.fstat(fd)
        if not stat.S_ISREG(fstat.st_mode):
            raise DriverError(f"Unsupported non-regular file in driver artifact: {path}")
        return fd, fstat
    except Exception:
        os.close(fd)
        raise


def hash_driver_artifact(artifact_path: Path, *, allowed_root: Path) -> tuple[str, int]:
    """Deterministically SHA-256 hash a driver file or directory bundle while blocking escapes."""
    resolved_root = _resolve(allowed_root, "allowed root ")
    artifact_path = _validate_path_ancestors_within_root(artifact_path, resolved_root)

    try:
        st = os.lstat(artifact_path)
    except OSError as exc:
        raise DriverError(f"Failed to stat driver artifact {artifact_path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raw_target = _read_symlink(artifact_path)
        _validate_symlink_within_root(artifact_path, raw_target, resolved_root)
        try:
            target_resolved = artifact_path.resolve()
            if not target_resolved.is_relative_to(resolved_root):
                raise DriverError(
                    f"Driver artifact symlink {artifact_path} resolves outside {resolved_root}"
                )
            artifact_path = target_resolved
            st = os.lstat(artifact_path)
        except OSError as exc:
            raise DriverError(
                f"Failed to resolve driver artifact symlink {artifact_path}: {exc}"
            ) from exc

    hasher = hashlib.sha256()

    def hash_file(path: Path, relative: str | None = None) -> int:
        fd, info = _open_regular_nofollow(path)
        try:
            size = int(info.st_size)
            if relative is not None:
                hasher.update(
                    b"F\0" + relative.encode() + b"\0" + str(size).encode("ascii") + b"\0"
                )
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                while chunk := fh.read(_HASH_CHUNK_SIZE):
                    hasher.update(chunk)
            return size
        except OSError as exc:
            kind = "artifact" if relative is None else "file"
            raise DriverError(f"Failed to read driver {kind} {path}: {exc}") from exc
        finally:
            if fd >= 0:
                os.close(fd)

    if stat.S_ISREG(st.st_mode):
        size = hash_file(artifact_path)
        return hasher.hexdigest().lower(), size

    if not stat.S_ISDIR(st.st_mode):
        raise DriverError(f"Unsupported special file at driver artifact {artifact_path}")

    bundle_root = _resolve(artifact_path, "driver bundle ")
    if not bundle_root.is_relative_to(resolved_root):
        raise DriverError(f"Driver bundle {artifact_path} resolves outside {resolved_root}")

    total_bytes = 0

    def _on_walk_error(exc: OSError) -> None:
        raise DriverError(f"Failed to inspect driver bundle {exc.filename}: {exc}") from exc

    for dirpath, dirnames, filenames in os.walk(
        bundle_root, topdown=True, followlinks=False, onerror=_on_walk_error
    ):
        dirnames.sort()
        cur_dir = Path(dirpath)
        for name in sorted((*dirnames, *filenames)):
            entry = cur_dir / name
            rel_posix = entry.relative_to(bundle_root).as_posix()
            mode = _inspect(entry)
            if stat.S_ISLNK(mode):
                raw_target = _read_symlink(entry)
                _validate_symlink_within_root(entry, raw_target, bundle_root)
                hasher.update(b"L\0" + rel_posix.encode("utf-8") + b"\0")
                hasher.update(raw_target.encode("utf-8") + b"\0")
            elif stat.S_ISDIR(mode):
                hasher.update(b"D\0" + rel_posix.encode("utf-8") + b"\0")
            elif stat.S_ISREG(mode):
                total_bytes += hash_file(entry, rel_posix)
            else:
                raise DriverError(f"Unsupported special file inside driver bundle: {entry}")

    return hasher.hexdigest().lower(), total_bytes


def _source_dir(path: Path, hint: str) -> Path:
    raw = _expand_raw_path(path, "reims_src_dir")
    resolved = _resolve(raw, "reims_src_dir ")
    if not resolved.is_dir():
        raise DriverError(f"reims-vgpu source directory not found: {resolved}", hint=hint)
    return resolved


def resolve_reims_source_dir(paths: SimboxPaths, reims_src_dir: Path | None = None) -> Path:
    """Resolve and validate the local reims-vgpu source checkout directory."""
    if reims_src_dir is not None:
        return _source_dir(reims_src_dir, "Clone reims-vgpu or pass --reims-src <PATH>.")

    candidates = [paths.engine_source_dir, paths.engine_dir / "src"]
    for candidate in candidates:
        try:
            if candidate.is_dir() and (
                (candidate / "guest" / "prebuilt").is_dir()
                or (candidate / "guest" / "prebuilt-arm64e").is_dir()
            ):
                return candidate.resolve()
        except OSError:
            continue

    raise DriverError(
        f"reims-vgpu source checkout not found under {paths.engine_source_dir}",
        hint=(
            "Run 'simbox engine install --from-source' or pass --reims-src <PATH> pointing "
            "to a reims-vgpu checkout."
        ),
    )


def _artifact_sort_key(name: str) -> tuple[int, str]:
    lowered = name.lower()
    if lowered.startswith("graft") and lowered.endswith(".kext"):
        return (0, lowered)
    if lowered == "reimsgraphics.kext":
        return (1, lowered)
    if lowered == "rgfxgate.kext":
        return (2, lowered)
    if lowered.endswith(".kext"):
        return (3, lowered)
    if lowered.endswith(".bundle"):
        return (4, lowered)
    if lowered.endswith(".rom"):
        return (5, lowered)
    return (6, lowered)


def _scan_driver_directory(
    directory: Path, *, arch: str, resolved_src_root: Path
) -> list[DriverArtifact]:
    _validate_path_ancestors_within_root(directory, resolved_src_root)
    if not os.path.lexists(directory):
        return []
    dir_resolved = _resolve(directory)
    if not dir_resolved.is_relative_to(resolved_src_root):
        raise DriverError(f"Driver directory {directory} escapes {resolved_src_root}")
    if not dir_resolved.is_dir():
        return []

    try:
        entries = list(dir_resolved.iterdir())
    except OSError as exc:
        raise DriverError(f"Failed to list {dir_resolved}: {exc}") from exc

    artifacts: list[DriverArtifact] = []
    for entry in sorted(entries, key=lambda p: _artifact_sort_key(p.name)):
        if entry.suffix.lower() not in _DISCOVERY_SUFFIXES:
            continue
        digest, size_bytes = hash_driver_artifact(entry, allowed_root=resolved_src_root)
        artifacts.append(DriverArtifact(entry.name, arch, entry, digest, size_bytes))
    return artifacts


def inspect_reims_guest_drivers(reims_src_dir: Path) -> list[DriverArtifact]:
    """Safely inspect reims-vgpu prebuilt x86_64, arm64e, and firmware ROM guest drivers."""
    resolved_root = _source_dir(
        reims_src_dir, "Verify the path points to a valid reims-vgpu repository."
    )
    artifacts: list[DriverArtifact] = []
    for directory, arch in (("prebuilt", "x86_64"), ("prebuilt-arm64e", "arm64e")):
        artifacts.extend(
            _scan_driver_directory(
                resolved_root / "guest" / directory, arch=arch, resolved_src_root=resolved_root
            )
        )

    rom_path = resolved_root / "firmware" / "prebuilt" / "ReimsGraphics.rom"
    _validate_path_ancestors_within_root(rom_path, resolved_root)
    if os.path.lexists(rom_path):
        digest, size_bytes = hash_driver_artifact(rom_path, allowed_root=resolved_root)
        artifacts.append(
            DriverArtifact(rom_path.name, "x86_64", rom_path.resolve(), digest, size_bytes)
        )
    return artifacts


def _read_bounded_regular_file(path: Path, *, max_bytes: int = _MAX_METADATA_BYTES) -> bytes:
    try:
        return read_bounded_regular_bytes(path, max_bytes)
    except OSError as exc:
        if exc.errno == errno.EINVAL:
            raise DriverError(f"Unsupported non-regular file in driver artifact: {path}") from exc
        if exc.errno == errno.EFBIG:
            raise DriverError(f"Driver metadata file exceeds {max_bytes} bytes: {path}") from exc
        raise DriverError(f"Failed to open driver file {path}: {exc}") from exc


def _read_kext_executable_name(kext_path: Path | None, bundle_name: str) -> str:
    default_exec = Path(bundle_name).stem
    if kext_path is None:
        return default_exec
    contents_dir = kext_path / "Contents"
    if os.path.lexists(contents_dir) and contents_dir.is_symlink():
        raise DriverError(f"Unsafe symlink at kext Contents directory: {contents_dir}")
    info_plist = contents_dir / "Info.plist"
    if not os.path.lexists(info_plist):
        return default_exec
    raw_bytes = _read_bounded_regular_file(info_plist)
    try:
        parsed = plistlib.loads(raw_bytes)
    except (
        plistlib.InvalidFileException,
        ValueError,
        TypeError,
        AttributeError,
        IndexError,
        LookupError,
        xml.parsers.expat.ExpatError,
    ) as exc:
        raise DriverError(f"Failed to parse kext Info.plist {info_plist}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise DriverError(f"Invalid non-dict kext Info.plist: {info_plist}")
    exe = parsed.get("CFBundleExecutable")
    if exe is None:
        return default_exec
    if not isinstance(exe, str):
        raise DriverError(f"Invalid non-string CFBundleExecutable in {info_plist}: {exe!r}")
    cleaned = exe.strip()
    if not _is_safe_artifact_name(cleaned) or "\x00" in exe or has_control_chars(exe):
        raise DriverError(f"Unsafe CFBundleExecutable {exe!r} in {info_plist}")
    return cleaned


def _validate_staged_kext_bundle(kext_path: Path, bundle_name: str) -> str:
    """Verify staged .kext is a real directory with Info.plist and resolved MacOS executable."""
    prefix = f"Staged kext {bundle_name!r}"

    def require(relative: str, *, directory: bool = False, executable: bool = False) -> Path:
        path = kext_path / relative
        label = f"executable {relative}" if executable else relative
        try:
            mode = os.lstat(path).st_mode
        except OSError as exc:
            if not relative:
                raise DriverError(f"Failed to inspect staged kext {path}: {exc}") from exc
            suffix = " directory" if directory else ""
            raise DriverError(f"{prefix} is missing {label}{suffix}: {path}") from exc
        valid = stat.S_ISDIR(mode) if directory else stat.S_ISREG(mode)
        if stat.S_ISLNK(mode) or not valid:
            subject = f"{prefix} {label}" if label else prefix
            kind = "real directory" if directory else "regular file"
            raise DriverError(f"{subject} must be a {kind}: {path}")
        return path

    require("", directory=True)
    require("Contents", directory=True)
    require("Contents/Info.plist")
    exec_name = _read_kext_executable_name(kext_path, bundle_name)
    require("Contents/MacOS", directory=True)
    exec_path = require(f"Contents/MacOS/{exec_name}", executable=True)
    try:
        if not exec_path.resolve().is_relative_to(kext_path.resolve()):
            raise DriverError(
                f"Staged kext {bundle_name!r} executable escapes bundle root: {exec_path}"
            )
    except OSError as exc:
        raise DriverError(f"Failed to verify staged kext executable {exec_path}: {exc}") from exc
    return exec_name


def _validate_min_kernel(value: object, *, label: str, set_toml_path: Path) -> str:
    if not isinstance(value, str) or has_control_chars(value):
        raise DriverError(f"Invalid {label} in {set_toml_path}: {value!r}")
    cleaned = value.strip()
    if cleaned and not _MIN_KERNEL_RE.fullmatch(cleaned):
        raise DriverError(
            f"Invalid {label} {value!r} in {set_toml_path}; "
            "expected '' or a Darwin kernel version like '20.0.0'"
        )
    return cleaned


def _read_set_toml_min_kernels(
    set_toml_path: Path | None, *, arch: str = "x86_64"
) -> tuple[str, dict[str, str]]:
    default_min = "23.0.0" if arch.strip().lower() in ("arm64", "arm64e", "aarch64") else "20.0.0"
    if set_toml_path is None or not os.path.lexists(set_toml_path):
        return default_min, {}

    raw_bytes = _read_bounded_regular_file(set_toml_path)
    try:
        parsed = tomllib.loads(raw_bytes.decode("utf-8"))
    except (RecursionError, ValueError) as exc:
        raise DriverError(f"Failed to parse {set_toml_path}: {exc}") from exc

    if not isinstance(parsed, dict):
        return default_min, {}

    if "MinKernel" in parsed:
        default_min = _validate_min_kernel(
            parsed["MinKernel"], label="MinKernel", set_toml_path=set_toml_path
        )

    per_kext: dict[str, str] = {}
    kext_items = parsed.get("kext")
    if isinstance(kext_items, list):
        for item in kext_items:
            if not isinstance(item, dict) or "MinKernel" not in item:
                continue
            bp = item.get("BundlePath")
            mk = _validate_min_kernel(
                item["MinKernel"], label=f"kext MinKernel ({bp!r})", set_toml_path=set_toml_path
            )
            if isinstance(bp, str) and bp.strip():
                per_kext[bp.strip().lower()] = mk
    return default_min, per_kext


def build_opencore_kext_patch_plist(
    bundle_names: Sequence[str],
    *,
    kext_paths: dict[str, Path] | None = None,
    arch: str = "x86_64",
    set_toml_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Build deterministic OpenCore Kernel -> Add entries in strict reims-vgpu load order."""
    clean_kexts: dict[str, str] = {}
    for raw_name in bundle_names:
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise DriverError(f"Invalid kext bundle name: {raw_name!r}")
        if raw_name != raw_name.strip():
            raise DriverError(
                f"Unsafe kext bundle name with leading or trailing whitespace: {raw_name!r}"
            )
        if not _is_safe_artifact_name(raw_name):
            raise DriverError(f"Unsafe kext bundle name: {raw_name!r}")
        key = raw_name.lower()
        if key.endswith(".kext"):
            clean_kexts.setdefault(key, raw_name)

    effective_set_toml = set_toml_path
    if effective_set_toml is None and kext_paths:
        for kpath in kext_paths.values():
            candidate = kpath.parent / "set.toml"
            if os.path.lexists(candidate):
                effective_set_toml = candidate
                break

    default_min_kernel, per_kext_min_kernels = _read_set_toml_min_kernels(
        effective_set_toml, arch=arch
    )

    ordered = sorted(clean_kexts.values(), key=_artifact_sort_key)
    entries: list[dict[str, Any]] = []
    for bundle_name in ordered:
        lowered = bundle_name.lower()
        if lowered.startswith("graft"):
            comment = "reims-vgpu Graft kext (must load first for macOS 27 x86-64 hybrid)"
        elif lowered == "reimsgraphics.kext":
            comment = "reims-vgpu virtual GPU framebuffer & PCI graphics kext"
        elif lowered == "rgfxgate.kext":
            comment = "reims-vgpu Metal-to-Vulkan user client gate kext"
        else:
            comment = f"reims-vgpu guest driver {bundle_name}"

        kext_dir = kext_paths.get(bundle_name) if kext_paths else None
        exec_name = _read_kext_executable_name(kext_dir, bundle_name)
        entries.append(
            {
                "Arch": arch,
                "BundlePath": bundle_name,
                "Comment": comment,
                "Enabled": True,
                "ExecutablePath": f"Contents/MacOS/{exec_name}",
                "MaxKernel": "",
                "MinKernel": per_kext_min_kernels.get(lowered, default_min_kernel),
                "PlistPath": "Contents/Info.plist",
            }
        )
    return entries


def build_opencore_overlay_plist(kext_entries: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Build a complete OpenCore overlay plist with Kernel->Add and recommended NVRAM boot-args."""
    return {
        "Kernel": {"Add": [dict(entry) for entry in kext_entries]},
        "NVRAM": {
            "Add": {OPENCORE_APPLE_BOOT_ARGS_GUID: {"boot-args": HYBRID_OPENCORE_BOOT_ARGS}},
            "Delete": {OPENCORE_APPLE_BOOT_ARGS_GUID: ["boot-args"]},
        },
    }


def _copy_regular_file_safely(src: Path, dst: Path) -> None:
    fd, fstat = _open_regular_nofollow(src)
    tmp_dst: Path | None = None
    try:
        mode = (stat.S_IMODE(fstat.st_mode) & 0o777) | 0o600
        dst.parent.mkdir(parents=True, exist_ok=True)
        tmp_dst = dst.parent / f".simbox-copy-{secrets.token_hex(6)}.tmp"
        with os.fdopen(fd, "rb") as src_fh:
            fd = -1
            with tmp_dst.open("wb") as dst_fh:
                while chunk := src_fh.read(_HASH_CHUNK_SIZE):
                    dst_fh.write(chunk)
                dst_fh.flush()
                os.fsync(dst_fh.fileno())
        os.chmod(tmp_dst, mode)
        os.replace(tmp_dst, dst)
        tmp_dst = None
    except OSError as exc:
        raise DriverError(f"Failed to copy driver file {src} -> {dst}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_dst is not None:
            with contextlib.suppress(OSError):
                tmp_dst.unlink(missing_ok=True)


def _copy_artifact_safely(src: Path, dst: Path, *, allowed_src_root: Path) -> None:
    """Copy a validated file or bundle directory into dst without following escaping symlinks."""
    resolved_root = allowed_src_root.resolve()
    src = _validate_path_ancestors_within_root(src, resolved_root)
    try:
        st = os.lstat(src)
        if stat.S_ISLNK(st.st_mode):
            raw_target = os.readlink(src)
            _validate_symlink_within_root(src, raw_target, resolved_root)
            src = src.resolve()
            st = os.lstat(src)

        if os.path.lexists(dst):
            remove_tree_writable(dst)

        if stat.S_ISREG(st.st_mode):
            _copy_regular_file_safely(src, dst)
            return

        if not stat.S_ISDIR(st.st_mode):
            raise DriverError(f"Unsupported special file at driver source {src}")

        src_root = src.resolve()
        dst.mkdir(parents=True, exist_ok=True)
        os.chmod(dst, (stat.S_IMODE(st.st_mode) & 0o777) | 0o700)

        def _on_walk_error(exc: OSError) -> None:
            raise DriverError(f"Failed to walk driver bundle {exc.filename}: {exc}") from exc

        for dirpath, dirnames, filenames in os.walk(
            src_root, topdown=True, followlinks=False, onerror=_on_walk_error
        ):
            dirnames.sort()
            filenames.sort()
            cur_src = Path(dirpath)
            rel_dir = cur_src.relative_to(src_root)
            cur_dst = dst / rel_dir

            for is_dir, names in ((True, dirnames), (False, filenames)):
                for name in names:
                    entry = cur_src / name
                    target = cur_dst / name
                    mode = os.lstat(entry).st_mode
                    if stat.S_ISLNK(mode):
                        link = os.readlink(entry)
                        _validate_symlink_within_root(entry, link, src_root)
                        os.symlink(link, target)
                    elif is_dir and stat.S_ISDIR(mode):
                        target.mkdir(parents=True, exist_ok=True)
                        os.chmod(target, (stat.S_IMODE(mode) & 0o777) | 0o700)
                    elif not is_dir and stat.S_ISREG(mode):
                        _copy_regular_file_safely(entry, target)
                    else:
                        kind = "entry" if is_dir else "special file"
                        raise DriverError(f"Unsupported {kind} in driver bundle: {entry}")
    except OSError as exc:
        raise DriverError(f"Failed to stage driver artifact {src} -> {dst}: {exc}") from exc


def _read_git_commit(src_dir: Path) -> str | None:
    if not (src_dir / ".git").exists():
        return None
    git_bin = shutil.which("git")
    if git_bin is None:
        return None
    try:
        proc = subprocess.run(
            [git_bin, "-C", str(src_dir), "rev-parse", "--short=12", "HEAD"],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return (proc.stdout.strip() or None) if proc.returncode == 0 else None


def render_install_overlay_script() -> str:
    """Render an idempotent Bash 3.2 + Apple Python 3.9 OpenCore overlay installer script."""
    from importlib import resources as _resources

    try:
        template = (
            _resources.files("simbox.guest")
            .joinpath("install-driver-overlay.sh")
            .read_text(encoding="utf-8")
        )
    except OSError as exc:
        raise DriverError(
            f"Failed to load packaged OpenCore overlay installer script: {exc}"
        ) from exc
    return template.replace("__APPLE_BOOT_ARGS_GUID__", OPENCORE_APPLE_BOOT_ARGS_GUID)


def _output_directory_exists(out_dir: Path) -> bool:
    if not os.path.lexists(out_dir):
        return False
    mode = _inspect(out_dir, "output_dir ")
    if stat.S_ISLNK(mode):
        raise DriverError(
            f"Refusing to replace symlink output_dir: {out_dir}",
            hint="Pass a dedicated directory path (not a symlink).",
        )
    if not stat.S_ISDIR(mode):
        raise DriverError(
            f"Refusing to replace non-directory output_dir: {out_dir}",
            hint="Pass a new directory path or an existing simbox overlay directory.",
        )

    return True


def _validate_existing_output_dir(out_dir: Path) -> None:
    """Allow only non-existent paths, empty directories, or verified prior simbox overlays."""
    if not _output_directory_exists(out_dir):
        return
    try:
        entries = list(out_dir.iterdir())
    except OSError as exc:
        raise DriverError(f"Failed to inspect contents of {out_dir}: {exc}") from exc
    if not entries:
        return

    def not_overlay() -> DriverError:
        return DriverError(
            f"Refusing to overwrite non-empty directory that is not a simbox overlay: {out_dir}",
            hint="Pass an empty directory, a new path, or a directory previously created "
            "by 'simbox drivers stage'.",
        )

    valid_hint = "Pass a new directory path or a valid prior simbox overlay directory."
    manifest_path = out_dir / "driver-manifest.json"
    overlay_plist = out_dir / "opencore-reims-overlay.plist"
    for required_file in (manifest_path, overlay_plist):
        if not os.path.lexists(required_file):
            raise not_overlay()
        mode = _inspect(required_file, "existing overlay file ")
        if stat.S_ISLNK(mode) or not stat.S_ISREG(mode):
            raise DriverError(
                f"Refusing to overwrite non-empty directory with invalid overlay file "
                f"{required_file}: {out_dir}",
                hint=valid_hint,
            )

    raw_manifest = _read_bounded_regular_file(manifest_path)
    try:
        parsed_manifest = json.loads(raw_manifest.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DriverError(
            f"Refusing to overwrite directory with invalid driver-manifest.json: {out_dir} ({exc})",
            hint=valid_hint,
        ) from exc

    if (
        not isinstance(parsed_manifest, dict)
        or not any(
            isinstance(value, str) and value.strip()
            for value in (parsed_manifest.get("profile"), parsed_manifest.get("reims_src_dir"))
        )
        or not isinstance(parsed_manifest.get("artifacts"), list)
    ):
        raise not_overlay()

    tracked_names: set[str] = set(_OVERLAY_GENERATED_FILES)
    for gen_name in _OVERLAY_GENERATED_FILES:
        gen_path = out_dir / gen_name
        if os.path.lexists(gen_path) and not stat.S_ISREG(_inspect(gen_path)):
            raise DriverError(
                f"Refusing to overwrite directory where generated overlay file {gen_name!r} "
                f"is not a regular file: {gen_path}",
                hint="Remove the non-regular entry or choose a different output directory.",
            )
    for item in parsed_manifest["artifacts"]:
        if not isinstance(item, dict):
            raise DriverError(
                f"Refusing to overwrite directory with invalid artifact entry in "
                f"driver-manifest.json: {out_dir}",
                hint=valid_hint,
            )
        art_name = item.get("name")
        if not isinstance(art_name, str) or not _is_safe_artifact_name(art_name):
            raise DriverError(
                f"Refusing to overwrite directory with unsafe artifact name in "
                f"driver-manifest.json: {art_name!r}",
                hint=valid_hint,
            )
        tracked_names.add(art_name)

    untracked = sorted(entry.name for entry in entries if entry.name not in tracked_names)
    if untracked:
        preview = ", ".join(untracked[:5])
        if len(untracked) > 5:
            preview += f" (+{len(untracked) - 5} more)"
        raise DriverError(
            f"Refusing to overwrite simbox overlay directory {out_dir} containing untracked "
            f"entry/entries: {preview}",
            hint=(
                "Move or remove operator-added files from the overlay directory before restaging, "
                "or choose a different output directory."
            ),
        )


def stage_hybrid_driver_overlay(
    paths: SimboxPaths, output_dir: Path, *, reims_src_dir: Path | None = None
) -> DriverBundleManifest:
    """Stage validated x86_64 reims-vgpu drivers, OpenCore plist, manifest, and installer."""
    src_dir = resolve_reims_source_dir(paths, reims_src_dir)
    raw_out = _expand_raw_path(output_dir, "output_dir")
    _output_directory_exists(raw_out)
    out_dir = _resolve(raw_out, "output_dir ")

    if out_dir == out_dir.parent:
        raise DriverError(
            f"Refusing to stage driver overlay at filesystem root: {out_dir}",
            hint="Choose a dedicated subdirectory for the staged driver overlay.",
        )
    if out_dir == src_dir or out_dir.is_relative_to(src_dir):
        raise DriverError(
            f"Refusing to stage driver overlay inside reims-vgpu source tree: {out_dir}",
            hint="Choose an output directory outside the reims-vgpu checkout.",
        )
    if src_dir.is_relative_to(out_dir):
        raise DriverError(
            f"Refusing to stage driver overlay at an ancestor of reims-vgpu source tree: {out_dir}",
            hint="Choose a dedicated output directory that does not contain the source checkout.",
        )

    _validate_existing_output_dir(out_dir)

    # Preserve discovery priority (guest/prebuilt before firmware) across case variants.
    deduped: dict[str, DriverArtifact] = {}
    for art in inspect_reims_guest_drivers(src_dir):
        if art.arch != "x86_64":
            continue
        lowered = art.name.lower()
        if lowered in _X64_PREFERRED_NAMES or lowered.endswith((".kext", ".bundle")):
            deduped.setdefault(lowered, art)

    selected = sorted(deduped.values(), key=lambda item: _artifact_sort_key(item.name))
    if not any(art.name.lower().endswith(".kext") for art in selected):
        raise DriverError(
            f"No x86_64 guest .kext drivers found under {src_dir / 'guest' / 'prebuilt'}",
            hint="Ensure reims-vgpu contains guest/prebuilt/*.kext before staging.",
        )

    for src_art in selected:
        if not _is_safe_artifact_name(src_art.name):
            raise DriverError(
                f"Unsafe driver artifact name: {src_art.name!r}",
                hint=(
                    "Artifact filenames must be plain basenames without '..', path separators, "
                    "control characters, or surrounding whitespace."
                ),
            )

    try:
        out_dir.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise DriverError(f"Failed to create parent directory for {out_dir}: {exc}") from exc

    with dir_swap(out_dir.parent, prefix=".simbox-stage-", error_cls=DriverError) as swap:
        staging_dir = swap.stage
        staged_artifacts: list[DriverArtifact] = []
        staged_kext_paths: dict[str, Path] = {}
        for src_art in selected:
            staged_path = staging_dir / src_art.name
            final_path = out_dir / src_art.name
            _copy_artifact_safely(src_art.path, staged_path, allowed_src_root=src_dir)
            staged_sha, staged_size = hash_driver_artifact(staged_path, allowed_root=staging_dir)
            if staged_sha != src_art.sha256:
                raise DriverError(
                    f"Staged artifact {src_art.name!r} hash mismatch after copy "
                    f"(expected {src_art.sha256}, got {staged_sha})"
                )
            if src_art.name.lower().endswith(".kext"):
                _validate_staged_kext_bundle(staged_path, src_art.name)
                staged_kext_paths[src_art.name] = staged_path
            staged_artifacts.append(
                DriverArtifact(src_art.name, src_art.arch, final_path, staged_sha, staged_size)
            )

        set_toml_candidate = src_dir / "guest" / "prebuilt" / "set.toml"
        _validate_path_ancestors_within_root(set_toml_candidate, src_dir)
        kext_entries = build_opencore_kext_patch_plist(
            list(staged_kext_paths),
            kext_paths=staged_kext_paths,
            arch="x86_64",
            set_toml_path=set_toml_candidate if os.path.lexists(set_toml_candidate) else None,
        )
        overlay_plist_dict = build_opencore_overlay_plist(kext_entries)
        overlay_plist_bytes = plistlib.dumps(
            overlay_plist_dict, fmt=plistlib.FMT_XML, sort_keys=True
        )
        _atomic_write_bytes(
            staging_dir / "opencore-reims-overlay.plist", overlay_plist_bytes, mode=0o644
        )

        manifest = DriverBundleManifest(
            profile=HYBRID_PROFILE_NAME,
            arch="x86_64",
            reims_commit=_read_git_commit(src_dir),
            artifacts=staged_artifacts,
            opencore_kext_entries=kext_entries,
            created_at=datetime.now(UTC).isoformat(),
        )

        try:
            atomic_write_json(staging_dir / "driver-manifest.json", manifest.to_dict(), mode=0o644)
        except OSError as exc:
            raise DriverError(f"Failed to write driver-manifest.json: {exc}") from exc

        installer_script = render_install_overlay_script().encode("utf-8")
        _atomic_write_bytes(staging_dir / "install-reims-overlay.sh", installer_script, mode=0o755)
        fsync_dir(staging_dir)

        _validate_existing_output_dir(out_dir)
        swap.activate(staging_dir, out_dir)

    return manifest
