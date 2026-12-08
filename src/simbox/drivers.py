from __future__ import annotations

import contextlib
import hashlib
import os
import plistlib
import secrets
import shutil
import stat
import subprocess
import tempfile
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from simbox.engine import _try_atomic_dir_exchange
from simbox.errors import DriverError
from simbox.paths import SimboxPaths, atomic_write_json

HYBRID_PROFILE_NAME = "macos27-x64-hybrid"
HYBRID_OPENCORE_BOOT_ARGS = "-v keepsyms=1 amfi_get_out_of_my_way=0x1"
OPENCORE_APPLE_BOOT_ARGS_GUID = "7C436110-AB2A-4BBB-A880-FE41995C9F82"

_DISCOVERY_SUFFIXES: frozenset[str] = frozenset({".kext", ".rom", ".bundle"})
_X64_PREFERRED_NAMES: frozenset[str] = frozenset(
    {
        "graft.kext",
        "reimsgraphics.kext",
        "rgfxgate.kext",
        "reimsgraphics.rom",
        "reimsmetal.bundle",
    }
)
_HASH_CHUNK_SIZE = 1024 * 1024  # 1 MiB
_MAX_METADATA_BYTES = 1024 * 1024  # 1 MiB cap for Info.plist / set.toml
_MAX_SYMLINK_HOPS = 40


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _validate_raw_path(path: Path | str, label: str) -> Path:
    raw = str(path)
    if not raw or "\x00" in raw or "\n" in raw or "\r" in raw or _has_control_chars(raw):
        raise DriverError(f"Invalid {label} path: {raw!r}")
    return Path(raw)


def _fsync_dir(directory: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        dir_fd = os.open(directory, flags)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def _atomic_write_bytes(path: Path, data: bytes, *, mode: int | None = None) -> None:
    target = Path(path)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise DriverError(f"Failed to create directory for {target}: {exc}") from exc

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".simbox-",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
        tmp_path = None
        _fsync_dir(target.parent)
    except OSError as exc:
        raise DriverError(f"Failed to write {target}: {exc}") from exc
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)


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
    pending: list[str] = raw_target.split("/")
    hops = 0

    while pending:
        part = pending.pop(0)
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
            pending = next_target.split("/") + pending

    final_path = resolved_root.joinpath(*current_parts)
    if not final_path.is_relative_to(resolved_root):
        raise DriverError(f"Symlink {entry_path} resolves outside allowed root ({raw_target!r})")
    return final_path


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
            try:
                raw_target = os.readlink(current)
            except OSError as exc:
                raise DriverError(f"Failed to read symlink {current}: {exc}") from exc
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
    try:
        resolved_root = allowed_root.resolve()
    except OSError as exc:
        raise DriverError(f"Failed to resolve allowed root {allowed_root}: {exc}") from exc
    artifact_path = _validate_path_ancestors_within_root(artifact_path, resolved_root)

    try:
        st = os.lstat(artifact_path)
    except OSError as exc:
        raise DriverError(f"Failed to stat driver artifact {artifact_path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        try:
            raw_target = os.readlink(artifact_path)
        except OSError as exc:
            raise DriverError(f"Failed to read symlink {artifact_path}: {exc}") from exc
        _validate_symlink_within_root(artifact_path, raw_target, resolved_root)
        try:
            target_resolved = artifact_path.resolve()
            if not target_resolved.is_relative_to(resolved_root):
                raise DriverError(
                    f"Driver artifact symlink {artifact_path} resolves outside {resolved_root}"
                )
            artifact_path = target_resolved
            st = os.lstat(artifact_path)
        except DriverError:
            raise
        except OSError as exc:
            raise DriverError(
                f"Failed to resolve driver artifact symlink {artifact_path}: {exc}"
            ) from exc

    hasher = hashlib.sha256()

    if stat.S_ISREG(st.st_mode):
        fd, fstat = _open_regular_nofollow(artifact_path)
        try:
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                while chunk := fh.read(_HASH_CHUNK_SIZE):
                    hasher.update(chunk)
        except OSError as exc:
            raise DriverError(f"Failed to read driver artifact {artifact_path}: {exc}") from exc
        finally:
            if fd >= 0:
                os.close(fd)
        return hasher.hexdigest().lower(), int(fstat.st_size)

    if not stat.S_ISDIR(st.st_mode):
        raise DriverError(f"Unsupported special file at driver artifact {artifact_path}")

    try:
        bundle_root = artifact_path.resolve()
    except OSError as exc:
        raise DriverError(f"Failed to resolve driver bundle {artifact_path}: {exc}") from exc
    if not bundle_root.is_relative_to(resolved_root):
        raise DriverError(f"Driver bundle {artifact_path} resolves outside {resolved_root}")

    total_bytes = 0

    def _on_walk_error(exc: OSError) -> None:
        raise DriverError(f"Failed to inspect driver bundle {exc.filename}: {exc}") from exc

    for dirpath, dirnames, filenames in os.walk(
        bundle_root, topdown=True, followlinks=False, onerror=_on_walk_error
    ):
        dirnames.sort()
        filenames.sort()
        cur_dir = Path(dirpath)
        for name in sorted((*dirnames, *filenames)):
            entry = cur_dir / name
            rel_posix = entry.relative_to(bundle_root).as_posix()
            try:
                est = os.lstat(entry)
            except OSError as exc:
                raise DriverError(f"Failed to inspect {entry}: {exc}") from exc
            mode = est.st_mode
            if stat.S_ISLNK(mode):
                try:
                    raw_target = os.readlink(entry)
                except OSError as exc:
                    raise DriverError(f"Failed to read symlink {entry}: {exc}") from exc
                _validate_symlink_within_root(entry, raw_target, bundle_root)
                hasher.update(b"L\0" + rel_posix.encode("utf-8") + b"\0")
                hasher.update(raw_target.encode("utf-8") + b"\0")
            elif stat.S_ISDIR(mode):
                hasher.update(b"D\0" + rel_posix.encode("utf-8") + b"\0")
            elif stat.S_ISREG(mode):
                fd, fstat = _open_regular_nofollow(entry)
                try:
                    size = int(fstat.st_size)
                    total_bytes += size
                    hasher.update(
                        b"F\0"
                        + rel_posix.encode("utf-8")
                        + b"\0"
                        + str(size).encode("ascii")
                        + b"\0"
                    )
                    with os.fdopen(fd, "rb") as fh:
                        fd = -1
                        while chunk := fh.read(_HASH_CHUNK_SIZE):
                            hasher.update(chunk)
                except OSError as exc:
                    raise DriverError(f"Failed to read driver file {entry}: {exc}") from exc
                finally:
                    if fd >= 0:
                        os.close(fd)
            else:
                raise DriverError(f"Unsupported special file inside driver bundle: {entry}")

    return hasher.hexdigest().lower(), total_bytes


def resolve_reims_source_dir(paths: SimboxPaths, reims_src_dir: Path | None = None) -> Path:
    """Resolve and validate the local reims-vgpu source checkout directory."""
    if reims_src_dir is not None:
        raw = _validate_raw_path(reims_src_dir, "reims_src_dir").expanduser()
        try:
            resolved = raw.resolve()
        except OSError as exc:
            raise DriverError(f"Failed to resolve reims_src_dir {raw}: {exc}") from exc
        if not resolved.is_dir():
            raise DriverError(
                f"reims-vgpu source directory not found: {resolved}",
                hint="Clone reims-vgpu or pass --reims-src <PATH>.",
            )
        return resolved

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
    directory: Path,
    *,
    arch: str,
    resolved_src_root: Path,
) -> list[DriverArtifact]:
    _validate_path_ancestors_within_root(directory, resolved_src_root)
    if not os.path.lexists(directory):
        return []
    try:
        dir_resolved = directory.resolve()
    except OSError as exc:
        raise DriverError(f"Failed to resolve {directory}: {exc}") from exc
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
        artifacts.append(
            DriverArtifact(
                name=entry.name,
                arch=arch,
                path=entry,
                sha256=digest,
                size_bytes=size_bytes,
            )
        )
    return artifacts


def inspect_reims_guest_drivers(reims_src_dir: Path) -> list[DriverArtifact]:
    """Safely inspect reims-vgpu prebuilt x86_64, arm64e, and firmware ROM guest drivers."""
    raw = _validate_raw_path(reims_src_dir, "reims_src_dir").expanduser()
    try:
        resolved_root = raw.resolve()
    except OSError as exc:
        raise DriverError(f"Failed to resolve reims_src_dir {raw}: {exc}") from exc
    if not resolved_root.is_dir():
        raise DriverError(
            f"reims-vgpu source directory not found: {resolved_root}",
            hint="Verify the path points to a valid reims-vgpu repository.",
        )

    artifacts: list[DriverArtifact] = []
    artifacts.extend(
        _scan_driver_directory(
            resolved_root / "guest" / "prebuilt",
            arch="x86_64",
            resolved_src_root=resolved_root,
        )
    )
    artifacts.extend(
        _scan_driver_directory(
            resolved_root / "guest" / "prebuilt-arm64e",
            arch="arm64e",
            resolved_src_root=resolved_root,
        )
    )

    rom_path = resolved_root / "firmware" / "prebuilt" / "ReimsGraphics.rom"
    _validate_path_ancestors_within_root(rom_path, resolved_root)
    if os.path.lexists(rom_path):
        digest, size_bytes = hash_driver_artifact(rom_path, allowed_root=resolved_root)
        artifacts.append(
            DriverArtifact(
                name=rom_path.name,
                arch="x86_64",
                path=rom_path.resolve(),
                sha256=digest,
                size_bytes=size_bytes,
            )
        )

    return artifacts


def _read_bounded_regular_file(path: Path, *, max_bytes: int = _MAX_METADATA_BYTES) -> bytes:
    fd, fstat = _open_regular_nofollow(path)
    try:
        if int(fstat.st_size) > max_bytes:
            raise DriverError(f"Driver metadata file exceeds {max_bytes} bytes: {path}")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise DriverError(f"Driver metadata file exceeds {max_bytes} bytes: {path}")
        return data
    except OSError as exc:
        raise DriverError(f"Failed to read driver metadata file {path}: {exc}") from exc
    finally:
        if fd >= 0:
            os.close(fd)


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
    except (plistlib.InvalidFileException, ValueError):
        return default_exec
    if isinstance(parsed, dict) and "CFBundleExecutable" in parsed:
        exe = parsed.get("CFBundleExecutable")
        if exe is None:
            return default_exec
        if not isinstance(exe, str):
            raise DriverError(f"Invalid non-string CFBundleExecutable in {info_plist}: {exe!r}")
        cleaned = exe.strip()
        if (
            not cleaned
            or cleaned in (".", "..")
            or ".." in cleaned
            or "/" in cleaned
            or "\\" in cleaned
            or "\x00" in exe
            or _has_control_chars(exe)
        ):
            raise DriverError(f"Unsafe CFBundleExecutable {exe!r} in {info_plist}")
        return cleaned
    return default_exec


def _read_set_toml_min_kernels(
    set_toml_path: Path | None,
    *,
    arch: str = "x86_64",
) -> tuple[str, dict[str, str]]:
    default_min = "23.0.0" if arch.strip().lower() in ("arm64", "arm64e", "aarch64") else "20.0.0"
    if set_toml_path is None or not os.path.lexists(set_toml_path):
        return default_min, {}

    raw_bytes = _read_bounded_regular_file(set_toml_path)
    try:
        parsed = tomllib.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise DriverError(f"Failed to parse {set_toml_path}: {exc}") from exc

    if not isinstance(parsed, dict):
        return default_min, {}

    top_min = parsed.get("MinKernel")
    if isinstance(top_min, str) and top_min.strip() and not _has_control_chars(top_min):
        default_min = top_min.strip()

    per_kext: dict[str, str] = {}
    kext_items = parsed.get("kext")
    if isinstance(kext_items, list):
        for item in kext_items:
            if not isinstance(item, dict):
                continue
            bp = item.get("BundlePath")
            mk = item.get("MinKernel")
            if (
                isinstance(bp, str)
                and bp.strip()
                and isinstance(mk, str)
                and mk.strip()
                and not _has_control_chars(mk)
            ):
                per_kext[bp.strip().lower()] = mk.strip()
    return default_min, per_kext


def build_opencore_kext_patch_plist(
    bundle_names: Sequence[str],
    *,
    kext_paths: dict[str, Path] | None = None,
    arch: str = "x86_64",
    set_toml_path: Path | None = None,
) -> list[dict[str, Any]]:
    """Build deterministic OpenCore Kernel -> Add entries in strict reims-vgpu load order."""
    seen: set[str] = set()
    clean_kexts: list[str] = []
    for raw_name in bundle_names:
        if not isinstance(raw_name, str) or not raw_name.strip():
            raise DriverError(f"Invalid kext bundle name: {raw_name!r}")
        name = raw_name.strip()
        if "/" in name or "\\" in name or ".." in name or _has_control_chars(name):
            raise DriverError(f"Unsafe kext bundle name: {raw_name!r}")
        if not name.lower().endswith(".kext"):
            continue
        key = name.lower()
        if key not in seen:
            seen.add(key)
            clean_kexts.append(name)

    effective_set_toml = set_toml_path
    if effective_set_toml is None and kext_paths:
        for kpath in kext_paths.values():
            candidate = kpath.parent / "set.toml"
            if os.path.lexists(candidate):
                effective_set_toml = candidate
                break

    default_min_kernel, per_kext_min_kernels = _read_set_toml_min_kernels(
        effective_set_toml,
        arch=arch,
    )

    ordered = sorted(clean_kexts, key=_artifact_sort_key)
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


def build_opencore_overlay_plist(
    kext_entries: Sequence[dict[str, Any]],
) -> dict[str, Any]:
    """Build a complete OpenCore overlay plist with Kernel->Add and recommended NVRAM boot-args."""
    return {
        "Kernel": {
            "Add": [dict(entry) for entry in kext_entries],
        },
        "NVRAM": {
            "Add": {
                OPENCORE_APPLE_BOOT_ARGS_GUID: {
                    "boot-args": HYBRID_OPENCORE_BOOT_ARGS,
                }
            }
        },
    }


def _rmtree_writable(path: Path) -> None:
    if not os.path.lexists(path):
        return
    if path.is_symlink() or not path.is_dir():
        path.unlink(missing_ok=True)
        return
    for dirpath, dirnames, filenames in os.walk(path, topdown=False, followlinks=False):
        cur = Path(dirpath)
        for name in filenames:
            fp = cur / name
            if not fp.is_symlink():
                with contextlib.suppress(OSError):
                    os.chmod(fp, 0o600)
        for name in dirnames:
            dp = cur / name
            if not dp.is_symlink():
                with contextlib.suppress(OSError):
                    os.chmod(dp, 0o700)
    with contextlib.suppress(OSError):
        os.chmod(path, 0o700)
    shutil.rmtree(path)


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
            _rmtree_writable(dst)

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

            for dname in dirnames:
                src_entry = cur_src / dname
                dst_entry = cur_dst / dname
                est = os.lstat(src_entry)
                if stat.S_ISLNK(est.st_mode):
                    raw_target = os.readlink(src_entry)
                    _validate_symlink_within_root(src_entry, raw_target, src_root)
                    os.symlink(raw_target, dst_entry)
                elif stat.S_ISDIR(est.st_mode):
                    dst_entry.mkdir(parents=True, exist_ok=True)
                    os.chmod(dst_entry, (stat.S_IMODE(est.st_mode) & 0o777) | 0o700)
                else:
                    raise DriverError(f"Unsupported entry in driver bundle: {src_entry}")

            for fname in filenames:
                src_entry = cur_src / fname
                dst_entry = cur_dst / fname
                est = os.lstat(src_entry)
                if stat.S_ISLNK(est.st_mode):
                    raw_target = os.readlink(src_entry)
                    _validate_symlink_within_root(src_entry, raw_target, src_root)
                    os.symlink(raw_target, dst_entry)
                elif stat.S_ISREG(est.st_mode):
                    _copy_regular_file_safely(src_entry, dst_entry)
                else:
                    raise DriverError(f"Unsupported special file in driver bundle: {src_entry}")
    except DriverError:
        raise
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
    if proc.returncode != 0:
        return None
    commit = proc.stdout.strip()
    return commit or None


def render_install_overlay_script() -> str:
    """Render an idempotent Bash 3.2 + Apple Python 3.9 OpenCore overlay installer script."""
    template = r"""#!/usr/bin/env bash
set -euo pipefail

# Idempotent OpenCore overlay installer for reims-vgpu macOS 27 x86-64 hybrid drivers.
# Compatible with macOS /bin/bash 3.2 and Apple Xcode/CLT Python 3.9+.

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 <path-to-EFI/OC-or-config.plist>" >&2
  exit 2
fi

TARGET_ARG="$1"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]:-$0}")" && pwd)"
MANIFEST_PATH="$SCRIPT_DIR/driver-manifest.json"
OVERLAY_PLIST="$SCRIPT_DIR/opencore-reims-overlay.plist"

if [ ! -f "$MANIFEST_PATH" ] || [ ! -f "$OVERLAY_PLIST" ]; then
  echo "error: driver-manifest.json or opencore-reims-overlay.plist missing in $SCRIPT_DIR" >&2
  exit 1
fi

PYTHON_BIN=""
for candidate in python3 /usr/bin/python3 /opt/homebrew/bin/python3 /usr/local/bin/python3; do
  if "$candidate" -c 'import sys' >/dev/null 2>&1; then
    PYTHON_BIN="$candidate"
    break
  fi
done

if [ -z "$PYTHON_BIN" ]; then
  echo "error: a working python3 (Xcode/CLT or Homebrew) is required" >&2
  exit 1
fi

"$PYTHON_BIN" - "$SCRIPT_DIR" "$TARGET_ARG" <<'PYEOF'
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any

APPLE_BOOT_ARGS_GUID = "__APPLE_BOOT_ARGS_GUID__"
HASH_CHUNK = 1024 * 1024
MAX_SYMLINK_HOPS = 40


def fsync_dir(directory: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        dir_fd = os.open(str(directory), flags)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def open_regular_nofollow(path: Path) -> tuple[int, os.stat_result]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError("Unsupported non-regular file: " + str(path))
        return fd, st
    except Exception:
        os.close(fd)
        raise


def rmtree_writable(path: Path) -> None:
    if not os.path.lexists(str(path)):
        return
    if path.is_symlink() or not path.is_dir():
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        return
    for dp, dnames, fnames in os.walk(str(path), topdown=False, followlinks=False):
        cur = Path(dp)
        for fn in fnames:
            fp = cur / fn
            if not fp.is_symlink():
                try:
                    os.chmod(str(fp), 0o600)
                except OSError:
                    pass
        for dn in dnames:
            sub = cur / dn
            if not sub.is_symlink():
                try:
                    os.chmod(str(sub), 0o700)
                except OSError:
                    pass
    try:
        os.chmod(str(path), 0o700)
    except OSError:
        pass
    shutil.rmtree(str(path))


def validate_symlink(entry_path: Path, raw_target: str, resolved_root: Path) -> None:
    if not raw_target or "\x00" in raw_target or os.path.isabs(raw_target):
        raise RuntimeError("Unsafe symlink target at " + str(entry_path))
    rel_parent = entry_path.parent.relative_to(resolved_root)
    cur_parts = list(rel_parent.parts)
    pending = raw_target.split("/")
    hops = 0
    while pending:
        part = pending.pop(0)
        if not part or part == ".":
            continue
        if part == "..":
            if not cur_parts:
                raise RuntimeError("Escaping symlink at " + str(entry_path))
            cur_parts.pop()
            continue
        cur_parts.append(part)
        cand = resolved_root.joinpath(*cur_parts)
        try:
            st = os.lstat(str(cand))
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            hops += 1
            if hops > MAX_SYMLINK_HOPS:
                raise RuntimeError("Symlink loop at " + str(entry_path))
            nxt = os.readlink(str(cand))
            if not nxt or "\x00" in nxt or os.path.isabs(nxt):
                raise RuntimeError("Unsafe chained symlink at " + str(cand))
            cur_parts.pop()
            pending = nxt.split("/") + pending


def hash_artifact(artifact_path: Path, stage_root: Path) -> str:
    st = os.lstat(str(artifact_path))
    if stat.S_ISLNK(st.st_mode):
        raise RuntimeError("Staged artifact must not be a symlink: " + str(artifact_path))
    h = hashlib.sha256()
    if stat.S_ISREG(st.st_mode):
        fd, _ = open_regular_nofollow(artifact_path)
        try:
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                while True:
                    chunk = fh.read(HASH_CHUNK)
                    if not chunk:
                        break
                    h.update(chunk)
        finally:
            if fd >= 0:
                os.close(fd)
        return h.hexdigest().lower()
    if not stat.S_ISDIR(st.st_mode):
        raise RuntimeError("Unsupported artifact type: " + str(artifact_path))
    bundle_root = artifact_path.resolve()
    for dirpath, dirnames, filenames in os.walk(str(bundle_root), topdown=True, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur = Path(dirpath)
        for name in sorted(dirnames + filenames):
            entry = cur / name
            rel = entry.relative_to(bundle_root).as_posix()
            est = os.lstat(str(entry))
            if stat.S_ISLNK(est.st_mode):
                raw_t = os.readlink(str(entry))
                validate_symlink(entry, raw_t, bundle_root)
                h.update(b"L\0" + rel.encode("utf-8") + b"\0" + raw_t.encode("utf-8") + b"\0")
            elif stat.S_ISDIR(est.st_mode):
                h.update(b"D\0" + rel.encode("utf-8") + b"\0")
            elif stat.S_ISREG(est.st_mode):
                fd, fst = open_regular_nofollow(entry)
                try:
                    size = int(fst.st_size)
                    header = (
                        b"F\0" + rel.encode("utf-8") + b"\0" + str(size).encode("ascii") + b"\0"
                    )
                    h.update(header)
                    with os.fdopen(fd, "rb") as fh:
                        fd = -1
                        while True:
                            chunk = fh.read(HASH_CHUNK)
                            if not chunk:
                                break
                            h.update(chunk)
                finally:
                    if fd >= 0:
                        os.close(fd)
            else:
                raise RuntimeError("Unsupported special entry: " + str(entry))
    return h.hexdigest().lower()


def atomic_write_bytes(target: Path, payload: bytes, mode: int | None = None) -> None:
    if mode is None:
        try:
            mode = stat.S_IMODE(os.stat(str(target)).st_mode)
        except OSError:
            mode = 0o644
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=str(target.parent), prefix=".simbox-", suffix=".tmp", delete=False
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(str(tmp_path), mode)
        os.replace(str(tmp_path), str(target))
        tmp_path = None
        fsync_dir(target.parent)
    finally:
        if tmp_path is not None:
            try:
                tmp_path.unlink()
            except OSError:
                pass


def copy_regular_file_safe(src: Path, dst: Path) -> None:
    fd, fst = open_regular_nofollow(src)
    try:
        mode = (stat.S_IMODE(fst.st_mode) & 0o777) | 0o600
        with os.fdopen(fd, "rb") as src_fh:
            fd = -1
            with dst.open("wb") as dst_fh:
                while True:
                    chunk = src_fh.read(HASH_CHUNK)
                    if not chunk:
                        break
                    dst_fh.write(chunk)
                dst_fh.flush()
                os.fsync(dst_fh.fileno())
        os.chmod(str(dst), mode)
    finally:
        if fd >= 0:
            os.close(fd)


def copy_kext_dir(src: Path, dst: Path) -> None:
    src_st = os.lstat(str(src))
    if stat.S_ISLNK(src_st.st_mode) or not stat.S_ISDIR(src_st.st_mode):
        raise RuntimeError("Staged kext must be a real directory: " + str(src))

    src_root = src.resolve()
    dst.parent.mkdir(parents=True, exist_ok=True)
    stage_kext: Path | None = Path(
        tempfile.mkdtemp(prefix=".simbox-kext-", dir=str(dst.parent))
    )
    backup_kext: Path | None = None

    try:
        os.chmod(str(stage_kext), (stat.S_IMODE(src_st.st_mode) & 0o777) | 0o700)
        for dirpath, dirnames, filenames in os.walk(
            str(src_root), topdown=True, followlinks=False
        ):
            dirnames.sort()
            filenames.sort()
            cur_src = Path(dirpath)
            cur_dst = stage_kext / cur_src.relative_to(src_root)
            for dname in dirnames:
                se = cur_src / dname
                de = cur_dst / dname
                est = os.lstat(str(se))
                if stat.S_ISLNK(est.st_mode):
                    raw_t = os.readlink(str(se))
                    validate_symlink(se, raw_t, src_root)
                    os.symlink(raw_t, str(de))
                elif stat.S_ISDIR(est.st_mode):
                    de.mkdir(parents=True, exist_ok=True)
                    os.chmod(str(de), (stat.S_IMODE(est.st_mode) & 0o777) | 0o700)
                else:
                    raise RuntimeError("Unsupported special entry in kext: " + str(se))
            for fname in filenames:
                se = cur_src / fname
                de = cur_dst / fname
                est = os.lstat(str(se))
                if stat.S_ISLNK(est.st_mode):
                    raw_t = os.readlink(str(se))
                    validate_symlink(se, raw_t, src_root)
                    os.symlink(raw_t, str(de))
                elif stat.S_ISREG(est.st_mode):
                    copy_regular_file_safe(se, de)
                else:
                    raise RuntimeError("Unsupported special file in kext: " + str(se))

        fsync_dir(stage_kext)

        if os.path.lexists(str(dst)):
            backup_kext = dst.parent / (".simbox-kext-bak-" + os.urandom(6).hex())
            os.rename(str(dst), str(backup_kext))

        try:
            os.rename(str(stage_kext), str(dst))
            stage_kext = None
            fsync_dir(dst.parent)
        except BaseException as swap_exc:
            if backup_kext is not None and os.path.lexists(str(backup_kext)):
                if os.path.lexists(str(dst)):
                    try:
                        rmtree_writable(dst)
                    except OSError:
                        pass
                try:
                    os.rename(str(backup_kext), str(dst))
                    backup_kext = None
                except OSError as restore_exc:
                    preserved = backup_kext
                    backup_kext = None
                    raise RuntimeError(
                        "Failed to swap kext "
                        + str(dst)
                        + " ("
                        + str(swap_exc)
                        + "); previous kext backup preserved at "
                        + str(preserved)
                        + ": "
                        + str(restore_exc)
                    ) from restore_exc
            raise
    finally:
        if stage_kext is not None:
            try:
                rmtree_writable(stage_kext)
            except OSError:
                pass
        if backup_kext is not None:
            try:
                rmtree_writable(backup_kext)
            except OSError:
                pass


def is_safe_artifact_name(art_name: str) -> bool:
    if not art_name or art_name in (".", ".."):
        return False
    if "/" in art_name or "\\" in art_name or ".." in art_name:
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in art_name):
        return False
    return Path(art_name).name == art_name


def main() -> int:
    stage_dir = Path(sys.argv[1]).resolve()
    target_path = Path(sys.argv[2]).expanduser()

    if target_path.is_dir():
        oc_dir = target_path.resolve()
        config_plist = oc_dir / "config.plist"
    else:
        config_plist = target_path.resolve()
        oc_dir = config_plist.parent

    if not config_plist.is_file():
        print("error: OpenCore config.plist not found at " + str(config_plist), file=sys.stderr)
        return 1

    manifest = json.loads((stage_dir / "driver-manifest.json").read_text(encoding="utf-8"))
    with (stage_dir / "opencore-reims-overlay.plist").open("rb") as fh:
        overlay = plistlib.load(fh)

    artifacts = manifest.get("artifacts", [])
    if not artifacts:
        print("error: driver-manifest.json contains no artifacts", file=sys.stderr)
        return 1

    for art in artifacts:
        art_name = str(art["name"])
        if not is_safe_artifact_name(art_name):
            print("error: unsafe artifact name in manifest: " + art_name, file=sys.stderr)
            return 1
        expected = str(art["sha256"]).lower()
        staged_item = stage_dir / art_name
        if not os.path.lexists(str(staged_item)):
            print("error: missing staged artifact " + art_name, file=sys.stderr)
            return 1
        actual = hash_artifact(staged_item, stage_dir)
        if actual != expected:
            msg = (
                "error: checksum mismatch for "
                + art_name
                + ": expected "
                + expected
                + ", got "
                + actual
            )
            print(msg, file=sys.stderr)
            return 1

    original_bytes = config_plist.read_bytes()
    config_mode = stat.S_IMODE(os.stat(str(config_plist)).st_mode)
    try:
        config: dict[str, Any] = plistlib.loads(original_bytes)
    except Exception as exc:
        print("error: invalid OpenCore config.plist: " + str(exc), file=sys.stderr)
        return 1
    if not isinstance(config, dict):
        print("error: OpenCore config.plist root must be a dict", file=sys.stderr)
        return 1

    overlay_kexts = overlay.get("Kernel", {}).get("Add", [])
    overlay_names = {str(item.get("BundlePath", "")).lower() for item in overlay_kexts}

    kernel_section = config.setdefault("Kernel", {})
    if not isinstance(kernel_section, dict):
        print("error: config.plist Kernel section is not a dict", file=sys.stderr)
        return 1
    existing_add = kernel_section.get("Add", [])
    if not isinstance(existing_add, list):
        print("error: config.plist Kernel -> Add is not a list", file=sys.stderr)
        return 1

    preserved = [
        item
        for item in existing_add
        if not (
            isinstance(item, dict)
            and str(item.get("BundlePath", "")).lower() in overlay_names
        )
    ]
    kernel_section["Add"] = preserved + [dict(item) for item in overlay_kexts]

    overlay_boot_args = (
        overlay.get("NVRAM", {})
        .get("Add", {})
        .get(APPLE_BOOT_ARGS_GUID, {})
        .get("boot-args", "")
    )
    if isinstance(overlay_boot_args, str) and overlay_boot_args.strip():
        nvram_section = config.setdefault("NVRAM", {})
        if isinstance(nvram_section, dict):
            nvram_add = nvram_section.setdefault("Add", {})
            if isinstance(nvram_add, dict):
                guid_map = nvram_add.setdefault(APPLE_BOOT_ARGS_GUID, {})
                if isinstance(guid_map, dict):
                    cur_args = str(guid_map.get("boot-args", "") or "").split()
                    for tok in overlay_boot_args.split():
                        if tok not in cur_args:
                            cur_args.append(tok)
                    guid_map["boot-args"] = " ".join(cur_args)

    updated_bytes = plistlib.dumps(config, fmt=plistlib.FMT_XML, sort_keys=True)

    kexts_dir = oc_dir / "Kexts"
    kexts_dir.mkdir(parents=True, exist_ok=True)
    for art in artifacts:
        art_name = str(art["name"])
        if art_name.lower().endswith(".kext"):
            copy_kext_dir(stage_dir / art_name, kexts_dir / art_name)

    backup_path = config_plist.with_name(config_plist.name + ".bak")
    if not os.path.lexists(str(backup_path)):
        atomic_write_bytes(backup_path, original_bytes, mode=config_mode)

    if updated_bytes != original_bytes:
        atomic_write_bytes(config_plist, updated_bytes, mode=config_mode)

    print("Installed reims-vgpu OpenCore overlay into " + str(config_plist))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
PYEOF
"""
    return template.replace("__APPLE_BOOT_ARGS_GUID__", OPENCORE_APPLE_BOOT_ARGS_GUID)


def stage_hybrid_driver_overlay(
    paths: SimboxPaths,
    output_dir: Path,
    *,
    reims_src_dir: Path | None = None,
) -> DriverBundleManifest:
    """Stage validated x86_64 reims-vgpu drivers, OpenCore plist, manifest, and installer."""
    src_dir = resolve_reims_source_dir(paths, reims_src_dir)
    raw_out = _validate_raw_path(output_dir, "output_dir").expanduser()
    try:
        out_dir = raw_out.resolve()
    except OSError as exc:
        raise DriverError(f"Failed to resolve output_dir {raw_out}: {exc}") from exc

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

    discovered = inspect_reims_guest_drivers(src_dir)
    x64_candidates = [art for art in discovered if art.arch == "x86_64"]

    # Prefer known x86_64 driver artifacts (and keep any additional x86_64 kexts/bundles).
    # Deduplicate by lowercased basename in discovery priority order (guest/prebuilt > firmware).
    deduped: list[DriverArtifact] = []
    seen_names: set[str] = set()
    for art in x64_candidates:
        lowered = art.name.lower()
        if not (lowered in _X64_PREFERRED_NAMES or lowered.endswith((".kext", ".bundle"))):
            continue
        if lowered in seen_names:
            continue
        seen_names.add(lowered)
        deduped.append(art)

    selected = sorted(deduped, key=lambda item: _artifact_sort_key(item.name))
    if not any(art.name.lower().endswith(".kext") for art in selected):
        raise DriverError(
            f"No x86_64 guest .kext drivers found under {src_dir / 'guest' / 'prebuilt'}",
            hint="Ensure reims-vgpu contains guest/prebuilt/*.kext before staging.",
        )

    try:
        out_dir.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise DriverError(f"Failed to create parent directory for {out_dir}: {exc}") from exc

    staging_dir: Path | None = None
    backup_dir: Path | None = None
    failed_dir: Path | None = None

    try:
        try:
            staging_dir = Path(tempfile.mkdtemp(prefix=".simbox-stage-", dir=out_dir.parent))
        except OSError as exc:
            raise DriverError(
                f"Failed to create staging directory under {out_dir.parent}: {exc}"
            ) from exc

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
            staged_artifacts.append(
                DriverArtifact(
                    name=src_art.name,
                    arch=src_art.arch,
                    path=final_path,
                    sha256=staged_sha,
                    size_bytes=staged_size,
                )
            )
            if src_art.name.lower().endswith(".kext"):
                staged_kext_paths[src_art.name] = staged_path

        set_toml_candidate = src_dir / "guest" / "prebuilt" / "set.toml"
        _validate_path_ancestors_within_root(set_toml_candidate, src_dir)
        kext_entries = build_opencore_kext_patch_plist(
            [art.name for art in staged_artifacts if art.name.lower().endswith(".kext")],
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
        _fsync_dir(staging_dir)

        had_existing = os.path.lexists(out_dir)
        if not had_existing:
            try:
                os.rename(staging_dir, out_dir)
                staging_dir = None
                _fsync_dir(out_dir.parent)
            except OSError as exc:
                raise DriverError(
                    f"Failed to activate staged driver overlay at {out_dir}: {exc}"
                ) from exc
        else:
            exchanged = False
            if out_dir.is_dir() and not out_dir.is_symlink():
                exchanged = _try_atomic_dir_exchange(staging_dir, out_dir)
            if exchanged:
                # staging_dir now holds the previous out_dir contents and will be cleaned up.
                _fsync_dir(out_dir.parent)
            else:
                backup_dir = out_dir.parent / f".simbox-backup-{secrets.token_hex(6)}"
                try:
                    os.rename(out_dir, backup_dir)
                except OSError as exc:
                    backup_dir = None
                    raise DriverError(
                        f"Failed to move existing overlay {out_dir} aside: {exc}"
                    ) from exc
                try:
                    os.rename(staging_dir, out_dir)
                    staging_dir = None
                    _fsync_dir(out_dir.parent)
                except BaseException as swap_exc:
                    if os.path.lexists(out_dir):
                        failed_dir = out_dir.parent / f".simbox-failed-{secrets.token_hex(6)}"
                        try:
                            os.rename(out_dir, failed_dir)
                        except OSError:
                            failed_dir = None
                            with contextlib.suppress(OSError):
                                _rmtree_writable(out_dir)
                    try:
                        os.rename(backup_dir, out_dir)
                        backup_dir = None
                    except OSError as restore_exc:
                        preserved = backup_dir
                        backup_dir = None
                        raise DriverError(
                            f"Failed to swap staged driver overlay into {out_dir} ({swap_exc}) "
                            f"and failed to restore previous directory; it remains preserved at "
                            f"{preserved}: {restore_exc}"
                        ) from restore_exc
                    if isinstance(swap_exc, OSError):
                        raise DriverError(
                            f"Failed to swap staged driver overlay into {out_dir}: {swap_exc}"
                        ) from swap_exc
                    raise
    finally:
        if backup_dir is not None:
            with contextlib.suppress(OSError):
                _rmtree_writable(backup_dir)
        if failed_dir is not None:
            with contextlib.suppress(OSError):
                _rmtree_writable(failed_dir)
        if staging_dir is not None:
            with contextlib.suppress(OSError):
                _rmtree_writable(staging_dir)

    return manifest
