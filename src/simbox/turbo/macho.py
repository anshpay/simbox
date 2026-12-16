"""Mach-O binary UUID fingerprinting and incremental app bundle AOT cache diffing."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import plistlib
import stat
import struct
import uuid
import xml.parsers.expat
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from simbox.errors import HostCheckError, IphoneBridgeError, SimboxError
from simbox.native import validate_bundle_id, validate_device_name, validate_path
from simbox.paths import SimboxPaths, atomic_write_json
from simbox.turbo.freeze import dir_advisory_lock, read_bounded_json_file

_validate_device_name = validate_device_name

_MAX_AOT_CACHE_INDEX_BYTES = 2 * 1024 * 1024
_MAX_AOT_CACHE_ENTRIES = 128
_MAX_BUNDLE_WALK_FILES = 4096
_MAX_BUNDLE_HASH_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB safety cap
_MAX_MACHO_HEADER_BYTES = 256 * 1024
_MAX_FAT_SLICES = 16
_MAX_MACHO_LOAD_COMMANDS = 512

_MH_MAGIC = 0xFEEDFACE
_MH_CIGAM = 0xCEFAEDFE
_MH_MAGIC_64 = 0xFEEDFACF
_MH_CIGAM_64 = 0xCFFAEDFE
_FAT_MAGIC = 0xCAFEBABE
_FAT_CIGAM = 0xBEBAFECA
_FAT_MAGIC_64 = 0xCAFEBABF
_FAT_CIGAM_64 = 0xBFBAFECA
_LC_UUID = 0x1B

_validate_bundle_id = validate_bundle_id
_validate_path = validate_path
_dir_advisory_lock = dir_advisory_lock
_read_bounded_json_file = read_bounded_json_file


@dataclass(frozen=True)
class MachOBinarySlice:
    """Fingerprinted Mach-O executable or embedded framework/dylib inside an `.app` bundle."""

    rel_path: str
    kind: str  # "main" | "framework" | "dylib" | "extension" | "other"
    size_bytes: int
    sha256: str
    uuids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "rel_path": self.rel_path,
            "kind": self.kind,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "uuids": list(self.uuids),
        }


class _BundleScanLimitError(IphoneBridgeError):
    """Internal marker indicating an app bundle exceeded AOT cache inspection scan limits."""


@dataclass(frozen=True)
class AppBundleFingerprint:
    """Deterministic fingerprint of an `.app` bundle's Mach-O slices and resources."""

    app_path: str
    bundle_name: str
    bundle_sha256: str
    total_macho_bytes: int
    slices: tuple[MachOBinarySlice, ...]
    resources_sha256: str = ""
    total_resource_bytes: int = 0
    resource_file_count: int = 0
    bundle_id: str | None = None

    @property
    def cache_identity(self) -> str:
        # Keep bundle IDs distinct from legacy basename entries, including IDs ending in .app.
        return f"id:{self.bundle_id}" if self.bundle_id else f"name:{self.bundle_name}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "app_path": self.app_path,
            "bundle_name": self.bundle_name,
            "bundle_id": self.bundle_id,
            "bundle_sha256": self.bundle_sha256,
            "resources_sha256": self.resources_sha256,
            "total_macho_bytes": self.total_macho_bytes,
            "total_resource_bytes": self.total_resource_bytes,
            "resource_file_count": self.resource_file_count,
            "slice_count": len(self.slices),
            "slices": [s.to_dict() for s in self.slices],
        }


@dataclass(frozen=True)
class AppCacheDiff:
    """Comparison between a rebuilt `.app` bundle and the previously cached device install."""

    device: str
    bundle_name: str
    identical: bool
    previous_installed_at: str | None
    unchanged_slices: tuple[str, ...]
    changed_slices: tuple[str, ...]
    added_slices: tuple[str, ...]
    removed_slices: tuple[str, ...]
    unchanged_bytes: int
    changed_bytes: int

    @property
    def reuse_ratio(self) -> float:
        total = self.unchanged_bytes + self.changed_bytes
        if total <= 0:
            return 1.0 if self.identical else 0.0
        return self.unchanged_bytes / total

    def to_dict(self) -> dict[str, Any]:
        return {
            "device": self.device,
            "bundle_name": self.bundle_name,
            "identical": self.identical,
            "previous_installed_at": self.previous_installed_at,
            "unchanged_slices": list(self.unchanged_slices),
            "changed_slices": list(self.changed_slices),
            "added_slices": list(self.added_slices),
            "removed_slices": list(self.removed_slices),
            "unchanged_bytes": self.unchanged_bytes,
            "changed_bytes": self.changed_bytes,
            "reuse_ratio": round(self.reuse_ratio, 4),
        }


def _pread_exact(fd: int, size: int, offset: int) -> bytes:
    """Short-read-safe positional read from ``fd`` at ``offset``."""
    out = bytearray()
    pos = offset
    remaining = size
    while remaining > 0:
        chunk = os.pread(fd, remaining, pos)
        if not chunk:
            break
        out.extend(chunk)
        pos += len(chunk)
        remaining -= len(chunk)
    return bytes(out)


def _parse_single_macho_uuids(buf: bytes, offset: int) -> tuple[bool, list[str]]:
    if offset < 0 or offset + 28 > len(buf):
        return False, []
    (magic,) = struct.unpack_from(">I", buf, offset)
    if magic in {_MH_MAGIC_64, _MH_MAGIC}:
        endian = ">"
        is_64 = magic == _MH_MAGIC_64
    elif magic in {_MH_CIGAM_64, _MH_CIGAM}:
        endian = "<"
        is_64 = magic == _MH_CIGAM_64
    else:
        return False, []

    hdr_size = 32 if is_64 else 28
    if offset + hdr_size > len(buf):
        return False, []
    ncmds = struct.unpack_from(f"{endian}I", buf, offset + 16)[0]
    sizeofcmds = struct.unpack_from(f"{endian}I", buf, offset + 20)[0]
    cmd_off = offset + hdr_size
    end_off = min(len(buf), cmd_off + sizeofcmds)
    uuids: list[str] = []
    for _ in range(min(ncmds, _MAX_MACHO_LOAD_COMMANDS)):
        if cmd_off + 8 > end_off:
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", buf, cmd_off)
        if cmdsize < 8 or cmd_off + cmdsize > end_off:
            break
        if cmd == _LC_UUID and cmdsize >= 24:
            raw_uuid = buf[cmd_off + 8 : cmd_off + 24]
            uuids.append(str(uuid.UUID(bytes=raw_uuid)).upper())
        cmd_off += cmdsize
    return True, uuids


def _parse_macho_uuids_fd(
    fd: int, file_size: int, *, header: bytes | None = None
) -> tuple[bool, tuple[str, ...]]:
    """Parse Mach-O / Fat Mach-O LC_UUID commands from an open regular-file fd."""
    if file_size < 28:
        return False, ()
    try:
        hdr = (
            header
            if header is not None
            else _pread_exact(fd, min(file_size, _MAX_MACHO_HEADER_BYTES), 0)
        )
    except OSError:
        return False, ()
    if len(hdr) < 28:
        return False, ()
    (magic_be,) = struct.unpack_from(">I", hdr, 0)
    if magic_be in {_MH_MAGIC, _MH_CIGAM, _MH_MAGIC_64, _MH_CIGAM_64}:
        ok, found_uuids = _parse_single_macho_uuids(hdr, 0)
        return ok, tuple(dict.fromkeys(found_uuids))

    if magic_be in {_FAT_MAGIC, _FAT_CIGAM, _FAT_MAGIC_64, _FAT_CIGAM_64}:
        is_fat64 = magic_be in {_FAT_MAGIC_64, _FAT_CIGAM_64}
        endian = ">" if magic_be in {_FAT_MAGIC, _FAT_MAGIC_64} else "<"
        nfat = struct.unpack_from(f"{endian}I", hdr, 4)[0]
        if nfat == 0 or nfat > _MAX_FAT_SLICES:
            return False, ()
        arch_entry_size = 32 if is_fat64 else 20
        fat_header_end = 8 + nfat * arch_entry_size
        if fat_header_end > len(hdr):
            return False, ()
        uuids: list[str] = []
        any_valid_slice = False
        for idx in range(nfat):
            ent_off = 8 + idx * arch_entry_size
            if is_fat64:
                slice_off, slice_size = struct.unpack_from(f"{endian}QQ", hdr, ent_off + 8)
            else:
                slice_off, slice_size = struct.unpack_from(f"{endian}II", hdr, ent_off + 8)
            if (
                slice_off < fat_header_end
                or slice_size < 28
                or slice_off > file_size
                or slice_size > file_size - slice_off
            ):
                continue
            want = min(slice_size, _MAX_MACHO_HEADER_BYTES)
            if slice_off + want <= len(hdr):
                # Limit in-memory parser strictly to the declared slice bytes.
                ok, slice_uuids = _parse_single_macho_uuids(hdr[slice_off : slice_off + want], 0)
            else:
                try:
                    slice_buf = _pread_exact(fd, want, slice_off)
                except OSError:
                    continue
                ok, slice_uuids = _parse_single_macho_uuids(slice_buf, 0)
            if ok:
                any_valid_slice = True
                uuids.extend(slice_uuids)
        if not any_valid_slice:
            return False, ()
        return True, tuple(dict.fromkeys(uuids))
    return False, ()


def parse_macho_uuids(file_path: Path) -> tuple[bool, tuple[str, ...]]:
    """Inspect a regular file safely and return ``(is_macho, uuids)`` using stdlib struct."""
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(file_path, open_flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False, ()
        return _parse_macho_uuids_fd(fd, st.st_size)
    except OSError:
        return False, ()
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _hash_fd_bounded(
    fd: int, display_name: str, *, max_bytes: int, prefix: bytes = b""
) -> tuple[int, str]:
    """Hash an already-opened regular-file fd from offset 0 with a strict byte cap."""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise IphoneBridgeError(f"Expected regular file inside app bundle: {display_name}")
        if st.st_size > max_bytes:
            raise _BundleScanLimitError(
                f"App bundle file {display_name} exceeds scan cap ({max_bytes} bytes)"
            )
        hasher = hashlib.sha256(prefix)
        total = pos = len(prefix)
        while True:
            chunk = os.pread(fd, 256 * 1024, pos)
            if not chunk:
                break
            pos += len(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise _BundleScanLimitError(
                    f"App bundle file {display_name} grew past scan cap ({max_bytes} bytes)"
                )
            hasher.update(chunk)
        return total, hasher.hexdigest()
    except IphoneBridgeError:
        raise
    except OSError as exc:
        raise IphoneBridgeError(f"Failed to hash {display_name}: {exc}") from exc


def _extract_bundle_id_from_plist(raw: bytes) -> str | None:
    """Safely extract CFBundleIdentifier from an open Info.plist fd."""
    try:
        doc = plistlib.loads(raw)
    except (
        OSError,
        plistlib.InvalidFileException,
        ValueError,
        TypeError,
        AttributeError,
        IndexError,
        LookupError,
        xml.parsers.expat.ExpatError,
    ):
        return None
    if not isinstance(doc, dict):
        return None
    raw_id = doc.get("CFBundleIdentifier")
    if not isinstance(raw_id, str):
        return None
    try:
        return _validate_bundle_id(raw_id.strip())
    except SimboxError:
        return None


def _hash_regular_file_bounded(file_path: Path, *, max_bytes: int) -> tuple[int, str]:
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(file_path, open_flags)
        return _hash_fd_bounded(fd, file_path.name, max_bytes=max_bytes)
    except IphoneBridgeError:
        raise
    except OSError as exc:
        raise IphoneBridgeError(f"Failed to hash {file_path}: {exc}") from exc
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _classify_macho_slice(rel_path: str) -> str:
    parts = Path(rel_path).parts
    if any(p.endswith(".framework") for p in parts):
        return "framework"
    if rel_path.endswith(".dylib"):
        return "dylib"
    if any(p.endswith(".appex") for p in parts):
        return "extension"
    if len(parts) == 1:
        return "main"
    return "other"


def inspect_app_bundle(app_path: Path | str) -> AppBundleFingerprint:
    """Fingerprint every Mach-O slice and regular resource inside an unpacked `.app` bundle.

    Uses ``dir_fd``-anchored ``O_DIRECTORY | O_NOFOLLOW`` traversal and inspects each file
    through a single verified file descriptor (zero TOCTOU between UUID parsing and hashing).
    """
    validated = _validate_path(app_path, "app bundle")
    try:
        resolved = validated.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise IphoneBridgeError(f"App bundle not found: {validated}") from exc

    dir_flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    root_dir_flags = dir_flags
    file_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )

    try:
        root_fd = os.open(resolved, root_dir_flags)
    except NotADirectoryError as exc:
        raise IphoneBridgeError(
            f"Incremental AOT fingerprinting requires an unpacked .app directory: {resolved}"
        ) from exc
    except OSError as exc:
        raise IphoneBridgeError(f"Failed to open app bundle directory {resolved}: {exc}") from exc

    slices: list[MachOBinarySlice] = []
    resource_records: list[tuple[str, str]] = []
    bundle_id: str | None = None
    files_seen = 0
    total_macho_bytes = 0
    total_resource_bytes = 0
    total_scanned_bytes = 0

    def _walk_dir_fd(cur_fd: int, rel_prefix: str) -> None:
        nonlocal bundle_id, files_seen, total_macho_bytes, total_resource_bytes, total_scanned_bytes
        try:
            names = sorted(os.listdir(cur_fd))
        except OSError as exc:
            raise IphoneBridgeError(f"Failed to scan app bundle directory: {exc}") from exc
        sub_dirs: list[str] = []
        reg_files: list[str] = []
        for name in names:
            try:
                st = os.lstat(name, dir_fd=cur_fd)
            except OSError as exc:
                raise IphoneBridgeError(f"Failed to stat {name!r} in app bundle: {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                files_seen += 1
                try:
                    target = os.fsencode(os.readlink(name, dir_fd=cur_fd))
                except OSError as exc:
                    raise IphoneBridgeError(f"Cannot read bundle symlink {name!r}: {exc}") from exc
                total_scanned_bytes += len(target)
                if (
                    files_seen > _MAX_BUNDLE_WALK_FILES
                    or total_scanned_bytes > _MAX_BUNDLE_HASH_BYTES
                ):
                    raise _BundleScanLimitError("App bundle symlinks exceeded scan cap")
                rel = f"{rel_prefix}/{name}" if rel_prefix else name
                resource_records.append((rel, "link:" + hashlib.sha256(target).hexdigest()))
                total_resource_bytes += len(target)
                continue
            if stat.S_ISDIR(st.st_mode):
                sub_dirs.append(name)
            elif stat.S_ISREG(st.st_mode):
                reg_files.append(name)

        for fname in reg_files:
            files_seen += 1
            if files_seen > _MAX_BUNDLE_WALK_FILES:
                raise _BundleScanLimitError(
                    f"App bundle {resolved.name} exceeded {_MAX_BUNDLE_WALK_FILES} file entries"
                )
            remaining = _MAX_BUNDLE_HASH_BYTES - total_scanned_bytes
            if remaining <= 0:
                raise _BundleScanLimitError(
                    f"App bundle {resolved.name} exceeded {_MAX_BUNDLE_HASH_BYTES} byte scan cap"
                )
            rel_path = f"{rel_prefix}/{fname}" if rel_prefix else fname
            ffd = -1
            try:
                try:
                    ffd = os.open(fname, file_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno == errno.ELOOP:
                        continue
                    raise IphoneBridgeError(
                        f"Failed to open {rel_path} inside app bundle: {exc}"
                    ) from exc
                fst = os.fstat(ffd)
                if not stat.S_ISREG(fst.st_mode):
                    continue
                plist = rel_path == "Info.plist" and 0 < fst.st_size <= 1024 * 1024
                limit = fst.st_size if plist else min(fst.st_size, _MAX_MACHO_HEADER_BYTES)
                try:
                    prefix = _pread_exact(ffd, min(limit, remaining), 0)
                except OSError as exc:
                    raise IphoneBridgeError(f"Cannot read {rel_path}: {exc}") from exc
                if plist:
                    bundle_id = _extract_bundle_id_from_plist(prefix)
                is_macho, uuids = _parse_macho_uuids_fd(ffd, fst.st_size, header=prefix)
                size_bytes, digest = _hash_fd_bounded(
                    ffd, rel_path, max_bytes=remaining, prefix=prefix
                )
            finally:
                if ffd >= 0:
                    with contextlib.suppress(OSError):
                        os.close(ffd)

            total_scanned_bytes += size_bytes
            if is_macho:
                total_macho_bytes += size_bytes
                slices.append(
                    MachOBinarySlice(
                        rel_path=rel_path,
                        kind=_classify_macho_slice(rel_path),
                        size_bytes=size_bytes,
                        sha256=digest,
                        uuids=uuids,
                    )
                )
            else:
                total_resource_bytes += size_bytes
                resource_records.append((rel_path, digest))

        for dname in sub_dirs:
            sub_fd = -1
            try:
                try:
                    sub_fd = os.open(dname, dir_flags, dir_fd=cur_fd)
                except OSError as exc:
                    if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
                        continue
                    raise IphoneBridgeError(
                        f"Failed to descend into {dname!r} inside app bundle: {exc}"
                    ) from exc
                next_prefix = f"{rel_prefix}/{dname}" if rel_prefix else dname
                _walk_dir_fd(sub_fd, next_prefix)
            finally:
                if sub_fd >= 0:
                    with contextlib.suppress(OSError):
                        os.close(sub_fd)

    try:
        _walk_dir_fd(root_fd, "")
    finally:
        with contextlib.suppress(OSError):
            os.close(root_fd)

    slices.sort(key=lambda item: item.rel_path)
    resource_records.sort(key=lambda item: item[0])
    res_hasher = hashlib.sha256()
    for rel, dig in resource_records:
        res_hasher.update(os.fsencode(rel) + b"\0" + dig.encode("ascii") + b"\n")
    resources_sha256 = res_hasher.hexdigest()

    bundle_hasher = hashlib.sha256()
    for sl in slices:
        bundle_hasher.update(
            os.fsencode(sl.rel_path)
            + b"\0"
            + sl.sha256.encode("ascii")
            + b"\0"
            + ",".join(sl.uuids).encode("ascii")
            + b"\n"
        )
    bundle_hasher.update(b"RESOURCES\0" + resources_sha256.encode("ascii") + b"\n")
    return AppBundleFingerprint(
        app_path=str(resolved),
        bundle_name=resolved.name,
        bundle_sha256=bundle_hasher.hexdigest(),
        total_macho_bytes=total_macho_bytes,
        slices=tuple(slices),
        resources_sha256=resources_sha256,
        total_resource_bytes=total_resource_bytes,
        resource_file_count=len(resource_records),
        bundle_id=bundle_id,
    )


def diff_app_bundle_cache(
    paths: SimboxPaths,
    device: str,
    fingerprint: AppBundleFingerprint,
) -> AppCacheDiff:
    """Compare a newly fingerprinted `.app` bundle against the last cached install on `device`."""
    clean_dev = _validate_device_name(device)
    cache_key = f"{clean_dev}:{fingerprint.cache_identity}"
    index_path = paths.app_aot_cache_dir / "index.json"
    if not paths.app_aot_cache_dir.is_dir():
        index: dict[str, Any] = {}
    else:
        with _dir_advisory_lock(paths.app_aot_cache_dir, ".cache.lock"):
            index = _read_bounded_json_file(index_path, max_bytes=_MAX_AOT_CACHE_INDEX_BYTES)
    entries = index.get("entries")
    prev = entries.get(cache_key) if isinstance(entries, dict) else None
    if not isinstance(prev, dict):
        return AppCacheDiff(
            device=clean_dev,
            bundle_name=fingerprint.bundle_name,
            identical=False,
            previous_installed_at=None,
            unchanged_slices=(),
            changed_slices=(),
            added_slices=tuple(s.rel_path for s in fingerprint.slices),
            removed_slices=(),
            unchanged_bytes=0,
            changed_bytes=fingerprint.total_macho_bytes,
        )

    prev_slices_raw = prev.get("slices")
    prev_map: dict[str, str] = {}
    if isinstance(prev_slices_raw, dict):
        for rel, digest in prev_slices_raw.items():
            if isinstance(rel, str) and isinstance(digest, str):
                prev_map[rel] = digest

    unchanged: list[str] = []
    changed: list[str] = []
    added: list[str] = []
    unchanged_bytes = 0
    changed_bytes = 0
    cur_keys: set[str] = set()
    for sl in fingerprint.slices:
        cur_keys.add(sl.rel_path)
        prev_digest = prev_map.get(sl.rel_path)
        if prev_digest is None:
            added.append(sl.rel_path)
            changed_bytes += sl.size_bytes
        elif prev_digest == sl.sha256:
            unchanged.append(sl.rel_path)
            unchanged_bytes += sl.size_bytes
        else:
            changed.append(sl.rel_path)
            changed_bytes += sl.size_bytes
    removed = sorted(k for k in prev_map if k not in cur_keys)
    has_content = bool(fingerprint.slices) or fingerprint.resource_file_count > 0
    identical = (
        has_content
        and prev.get("bundle_sha256") == fingerprint.bundle_sha256
        and prev.get("resources_sha256") == fingerprint.resources_sha256
        and not changed
        and not added
        and not removed
    )
    prev_ts = prev.get("installed_at") if isinstance(prev.get("installed_at"), str) else None
    return AppCacheDiff(
        device=clean_dev,
        bundle_name=fingerprint.bundle_name,
        identical=identical,
        previous_installed_at=prev_ts,
        unchanged_slices=tuple(unchanged),
        changed_slices=tuple(changed),
        added_slices=tuple(added),
        removed_slices=tuple(removed),
        unchanged_bytes=unchanged_bytes,
        changed_bytes=changed_bytes,
    )


def _serialized_index_size(entries: Mapping[str, Any]) -> int:
    payload = json.dumps(
        {"schema": 1, "entries": entries}, indent=2, sort_keys=True, allow_nan=False
    )
    return len(payload.encode("utf-8")) + 1


def record_app_bundle_cache(
    paths: SimboxPaths,
    device: str,
    fingerprint: AppBundleFingerprint,
) -> None:
    """Persist an installed `.app` bundle fingerprint with LRU count & serialized byte-size caps."""
    clean_dev = _validate_device_name(device)
    cache_key = f"{clean_dev}:{fingerprint.cache_identity}"
    index_path = paths.app_aot_cache_dir / "index.json"
    now_iso = datetime.now(UTC).isoformat()
    new_entry: dict[str, Any] = {
        "device": clean_dev,
        "bundle_name": fingerprint.bundle_name,
        "bundle_id": fingerprint.bundle_id,
        "bundle_sha256": fingerprint.bundle_sha256,
        "resources_sha256": fingerprint.resources_sha256,
        "total_macho_bytes": fingerprint.total_macho_bytes,
        "installed_at": now_iso,
        "last_used_at": now_iso,
        "slices": {sl.rel_path: sl.sha256 for sl in fingerprint.slices},
    }
    with _dir_advisory_lock(paths.app_aot_cache_dir, ".cache.lock"):
        index = _read_bounded_json_file(index_path, max_bytes=_MAX_AOT_CACHE_INDEX_BYTES)
        raw_entries = index.get("entries")
        existing_entries: dict[str, Any] = (
            dict(raw_entries) if isinstance(raw_entries, dict) else {}
        )

        def _entry_lru_key(kv: tuple[str, Any]) -> str:
            val = kv[1]
            if not isinstance(val, dict):
                return ""
            return str(val.get("last_used_at") or val.get("installed_at") or "")

        # If the single new entry alone exceeds the index reader cap, omit it without
        # discarding existing valid entries (while still removing any stale entry for cache_key).
        if _serialized_index_size({cache_key: new_entry}) > _MAX_AOT_CACHE_INDEX_BYTES:
            entries = {k: v for k, v in existing_entries.items() if k != cache_key}
        else:
            entries = dict(existing_entries)
            entries[cache_key] = new_entry
            if len(entries) > _MAX_AOT_CACHE_ENTRIES:
                ordered = sorted(entries.items(), key=_entry_lru_key, reverse=True)
                entries = dict(ordered[:_MAX_AOT_CACHE_ENTRIES])

        # Enforce the serialized byte limit by evicting least-recently-used entries.
        if _serialized_index_size(entries) > _MAX_AOT_CACHE_INDEX_BYTES:
            evict_order = sorted(
                (kv for kv in entries.items() if kv[0] != cache_key),
                key=_entry_lru_key,
            )
            for old_key, _ in evict_order:
                entries.pop(old_key, None)
                if _serialized_index_size(entries) <= _MAX_AOT_CACHE_INDEX_BYTES:
                    break
            if _serialized_index_size(entries) > _MAX_AOT_CACHE_INDEX_BYTES:
                entries.pop(cache_key, None)

        try:
            atomic_write_json(index_path, {"schema": 1, "entries": entries})
        except OSError as exc:
            raise HostCheckError(f"Failed to save app AOT cache index: {exc}") from exc


def _invalidate_app_bundle_cache_entry(paths: SimboxPaths, device: str, bundle_name: str) -> None:
    """Best-effort removal of one cache entry after a cache-update failure."""
    cache_key = f"{device}:{bundle_name}"
    index_path = paths.app_aot_cache_dir / "index.json"
    if not paths.app_aot_cache_dir.is_dir():
        return
    with (
        contextlib.suppress(SimboxError, OSError),
        _dir_advisory_lock(paths.app_aot_cache_dir, ".cache.lock"),
    ):
        index = _read_bounded_json_file(index_path, max_bytes=_MAX_AOT_CACHE_INDEX_BYTES)
        entries = index.get("entries")
        if isinstance(entries, dict) and cache_key in entries:
            entries.pop(cache_key, None)
            atomic_write_json(index_path, {"schema": 1, "entries": entries})


def _touch_app_bundle_cache_lru(paths: SimboxPaths, device: str, bundle_name: str) -> None:
    cache_key = f"{device}:{bundle_name}"
    index_path = paths.app_aot_cache_dir / "index.json"
    if not paths.app_aot_cache_dir.is_dir():
        return
    with _dir_advisory_lock(paths.app_aot_cache_dir, ".cache.lock"):
        index = _read_bounded_json_file(index_path, max_bytes=_MAX_AOT_CACHE_INDEX_BYTES)
        entries = index.get("entries")
        if isinstance(entries, dict) and isinstance(entries.get(cache_key), dict):
            entries[cache_key]["last_used_at"] = datetime.now(UTC).isoformat()
            with contextlib.suppress(OSError):
                atomic_write_json(index_path, {"schema": 1, "entries": entries})


def clear_app_bundle_cache(paths: SimboxPaths, *, device: str | None = None) -> int:
    """Remove cached app bundle fingerprints (all or for a single device)."""
    clean_dev = _validate_device_name(device) if device is not None else None
    if not paths.app_aot_cache_dir.is_dir():
        return 0
    index_path = paths.app_aot_cache_dir / "index.json"
    with _dir_advisory_lock(paths.app_aot_cache_dir, ".cache.lock"):
        index = _read_bounded_json_file(index_path, max_bytes=_MAX_AOT_CACHE_INDEX_BYTES)
        entries = index.get("entries")
        if not isinstance(entries, dict):
            return 0
        if clean_dev is None:
            removed = len(entries)
            entries = {}
        else:
            prefix = f"{clean_dev}:"
            kept = {k: v for k, v in entries.items() if not str(k).startswith(prefix)}
            removed = len(entries) - len(kept)
            entries = kept
        try:
            atomic_write_json(index_path, {"schema": 1, "entries": entries})
        except OSError as exc:
            raise HostCheckError(f"Failed to update app AOT cache index: {exc}") from exc
        return removed


BundleScanLimitError = _BundleScanLimitError
invalidate_app_bundle_cache_entry = _invalidate_app_bundle_cache_entry
touch_app_bundle_cache_lru = _touch_app_bundle_cache_lru
