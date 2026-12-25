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
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import simbox.turbo.freeze as _fz
from simbox.errors import HostCheckError, IphoneBridgeError, SimboxError
from simbox.native.models import validate_bundle_id, validate_device_name, validate_path
from simbox.paths import SimboxPaths, atomic_write_json

_MAX_AOT_CACHE_INDEX_BYTES = 2 * 1024 * 1024
_MAX_AOT_CACHE_ENTRIES = 128
_MAX_BUNDLE_WALK_FILES = 4096
_MAX_BUNDLE_HASH_BYTES = 2 * 1024 * 1024 * 1024
_MAX_MACHO_HEADER_BYTES = 256 * 1024
_MAX_FAT_SLICES = 16
_MAX_MACHO_LOAD_COMMANDS = 512
_LC_UUID = 0x1B

_THIN_MAGICS: dict[int, tuple[str, bool]] = {
    0xFEEDFACE: (">", False),
    0xCEFAEDFE: ("<", False),
    0xFEEDFACF: (">", True),
    0xCFFAEDFE: ("<", True),
}
_FAT_MAGICS: dict[int, tuple[str, bool]] = {
    0xCAFEBABE: (">", False),
    0xBEBAFECA: ("<", False),
    0xCAFEBABF: (">", True),
    0xBFBAFECA: ("<", True),
}


@dataclass(frozen=True)
class MachOBinarySlice:
    """Fingerprinted Mach-O executable or embedded framework/dylib inside an `.app` bundle."""

    rel_path: str
    kind: str  # "main" | "framework" | "dylib" | "extension" | "other"
    size_bytes: int
    sha256: str
    uuids: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {**vars(self), "uuids": list(self.uuids)}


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
        return (1.0 if self.identical else 0.0) if total <= 0 else self.unchanged_bytes / total

    def to_dict(self) -> dict[str, Any]:
        return {
            **vars(self),
            "unchanged_slices": list(self.unchanged_slices),
            "changed_slices": list(self.changed_slices),
            "added_slices": list(self.added_slices),
            "removed_slices": list(self.removed_slices),
            "reuse_ratio": round(self.reuse_ratio, 4),
        }


def _pread_exact(fd: int, size: int, offset: int) -> bytes:
    """Short-read-safe positional read from ``fd`` at ``offset``."""
    out = bytearray()
    pos, remaining = offset, size
    while remaining > 0 and (chunk := os.pread(fd, remaining, pos)):
        out.extend(chunk)
        pos += len(chunk)
        remaining -= len(chunk)
    return bytes(out)


def _parse_thin_uuids(buf: bytes) -> tuple[bool, list[str]]:
    if len(buf) < 28 or (spec := _THIN_MAGICS.get(struct.unpack_from(">I", buf, 0)[0])) is None:
        return False, []
    endian, is_64 = spec
    hdr_size = 32 if is_64 else 28
    if len(buf) < hdr_size:
        return False, []
    ncmds, sizeofcmds = struct.unpack_from(f"{endian}II", buf, 16)
    cmd_off, end_off = hdr_size, min(len(buf), hdr_size + sizeofcmds)
    uuids: list[str] = []
    for _ in range(min(ncmds, _MAX_MACHO_LOAD_COMMANDS)):
        if cmd_off + 8 > end_off:
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", buf, cmd_off)
        if cmdsize < 8 or cmd_off + cmdsize > end_off:
            break
        if cmd == _LC_UUID and cmdsize >= 24:
            uuids.append(str(uuid.UUID(bytes=buf[cmd_off + 8 : cmd_off + 24])).upper())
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
            _pread_exact(fd, min(file_size, _MAX_MACHO_HEADER_BYTES), 0)
            if header is None
            else header
        )
    except OSError:
        return False, ()
    if len(hdr) < 28:
        return False, ()
    magic_be = struct.unpack_from(">I", hdr, 0)[0]
    if magic_be in _THIN_MAGICS:
        ok, found = _parse_thin_uuids(hdr)
        return ok, tuple(dict.fromkeys(found))
    if (fat_spec := _FAT_MAGICS.get(magic_be)) is None:
        return False, ()
    endian, is_fat64 = fat_spec
    nfat = struct.unpack_from(f"{endian}I", hdr, 4)[0]
    ent_size = 32 if is_fat64 else 20
    fat_end = 8 + nfat * ent_size
    if nfat == 0 or nfat > _MAX_FAT_SLICES or fat_end > len(hdr):
        return False, ()
    uuids: list[str] = []
    any_valid = False
    slice_fmt = f"{endian}{'QQ' if is_fat64 else 'II'}"
    for idx in range(nfat):
        off, sz = struct.unpack_from(slice_fmt, hdr, 8 + idx * ent_size + 8)
        if off < fat_end or sz < 28 or off > file_size or sz > file_size - off:
            continue
        want = min(sz, _MAX_MACHO_HEADER_BYTES)
        try:
            slice_buf = (
                hdr[off : off + want] if off + want <= len(hdr) else _pread_exact(fd, want, off)
            )
        except OSError:
            continue
        ok, slice_uuids = _parse_thin_uuids(slice_buf)
        if ok:
            any_valid = True
            uuids.extend(slice_uuids)
    return (True, tuple(dict.fromkeys(uuids))) if any_valid else (False, ())


def parse_macho_uuids(file_path: Path) -> tuple[bool, tuple[str, ...]]:
    """Inspect a regular file safely and return ``(is_macho, uuids)`` using stdlib struct."""
    fd = -1
    try:
        fd = os.open(file_path, _fz.O_REG_RO)
        st = os.fstat(fd)
        return _parse_macho_uuids_fd(fd, st.st_size) if stat.S_ISREG(st.st_mode) else (False, ())
    except OSError:
        return False, ()
    finally:
        _fz.close_fds(fd)


def _extract_bundle_id_from_plist(raw: bytes) -> str | None:
    try:
        doc = plistlib.loads(raw)
        raw_id = doc.get("CFBundleIdentifier") if isinstance(doc, dict) else None
        return validate_bundle_id(raw_id.strip()) if isinstance(raw_id, str) else None
    except (
        OSError,
        ValueError,
        TypeError,
        AttributeError,
        LookupError,
        xml.parsers.expat.ExpatError,
        SimboxError,
    ):
        return None


@contextlib.contextmanager
def _open_at(
    name: str, flags: int, dir_fd: int, ignore: tuple[int, ...], err_msg: str
) -> Iterator[int | None]:
    fd = -1
    try:
        try:
            fd = os.open(name, flags, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno in ignore:
                yield None
                return
            raise IphoneBridgeError(f"{err_msg}: {exc}") from exc
        yield fd
    finally:
        _fz.close_fds(fd)


def _classify_macho_slice(rel_path: str) -> str:
    parts = Path(rel_path).parts
    if any(p.endswith(".framework") for p in parts):
        return "framework"
    if rel_path.endswith(".dylib"):
        return "dylib"
    if any(p.endswith(".appex") for p in parts):
        return "extension"
    return "main" if len(parts) == 1 else "other"


def inspect_app_bundle(app_path: Path | str) -> AppBundleFingerprint:
    """Fingerprint every Mach-O slice and regular resource inside an unpacked `.app` bundle."""
    validated = validate_path(app_path, "app bundle")
    try:
        resolved = validated.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise IphoneBridgeError(f"App bundle not found: {validated}") from exc
    try:
        root_fd = os.open(resolved, _fz.O_DIR_RO)
    except NotADirectoryError as exc:
        raise IphoneBridgeError(
            f"Incremental AOT fingerprinting requires an unpacked .app directory: {resolved}"
        ) from exc
    except OSError as exc:
        raise IphoneBridgeError(f"Failed to open app bundle directory {resolved}: {exc}") from exc

    slices: list[MachOBinarySlice] = []
    resources: list[tuple[str, str]] = []
    bundle_id: str | None = None
    files_seen = total_macho_bytes = total_resource_bytes = total_scanned_bytes = 0

    def _walk(cur_fd: int, prefix: str) -> None:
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
                rel = f"{prefix}/{name}" if prefix else name
                resources.append((rel, "link:" + hashlib.sha256(target).hexdigest()))
                total_resource_bytes += len(target)
            elif stat.S_ISDIR(st.st_mode):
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
            rel_path = f"{prefix}/{fname}" if prefix else fname
            with _open_at(
                fname,
                _fz.O_REG_RO,
                cur_fd,
                (errno.ELOOP,),
                f"Failed to open {rel_path} inside app bundle",
            ) as ffd:
                if ffd is None or not stat.S_ISREG((fst := os.fstat(ffd)).st_mode):
                    continue
                plist = rel_path == "Info.plist" and 0 < fst.st_size <= 1024 * 1024
                limit = fst.st_size if plist else min(fst.st_size, _MAX_MACHO_HEADER_BYTES)
                try:
                    head = _pread_exact(ffd, min(limit, remaining), 0)
                except OSError as exc:
                    raise IphoneBridgeError(f"Cannot read {rel_path}: {exc}") from exc
                if plist:
                    bundle_id = _extract_bundle_id_from_plist(head)
                is_macho, uuids = _parse_macho_uuids_fd(ffd, fst.st_size, header=head)
                if fst.st_size > remaining:
                    raise _BundleScanLimitError(
                        f"App bundle file {rel_path} exceeds scan cap ({remaining} bytes)"
                    )
                hasher = hashlib.sha256(head)
                size_bytes = len(head)
                try:
                    while chunk := os.pread(ffd, 256 * 1024, size_bytes):
                        size_bytes += len(chunk)
                        if size_bytes > remaining:
                            raise _BundleScanLimitError(
                                f"App bundle file {rel_path} grew past scan cap ({remaining} bytes)"
                            )
                        hasher.update(chunk)
                except OSError as exc:
                    raise IphoneBridgeError(f"Failed to hash {rel_path}: {exc}") from exc
                digest = hasher.hexdigest()

            total_scanned_bytes += size_bytes
            if is_macho:
                total_macho_bytes += size_bytes
                slices.append(
                    MachOBinarySlice(
                        rel_path, _classify_macho_slice(rel_path), size_bytes, digest, uuids
                    )
                )
            else:
                total_resource_bytes += size_bytes
                resources.append((rel_path, digest))

        for dname in sub_dirs:
            msg = f"Failed to descend into {dname!r} inside app bundle"
            with _open_at(dname, _fz.O_DIR_RO, cur_fd, (errno.ELOOP, errno.ENOTDIR), msg) as sub_fd:
                if sub_fd is not None:
                    _walk(sub_fd, f"{prefix}/{dname}" if prefix else dname)

    try:
        _walk(root_fd, "")
    finally:
        _fz.close_fds(root_fd)

    slices.sort(key=lambda item: item.rel_path)
    resources.sort(key=lambda item: item[0])
    res_hasher = hashlib.sha256()
    for rel, dig in resources:
        res_hasher.update(os.fsencode(rel) + b"\0" + dig.encode("ascii") + b"\n")
    resources_sha256 = res_hasher.hexdigest()

    bundle_hasher = hashlib.sha256()
    for sl in slices:
        line = (
            os.fsencode(sl.rel_path)
            + b"\0"
            + sl.sha256.encode("ascii")
            + b"\0"
            + ",".join(sl.uuids).encode("ascii")
            + b"\n"
        )
        bundle_hasher.update(line)
    bundle_hasher.update(b"RESOURCES\0" + resources_sha256.encode("ascii") + b"\n")
    return AppBundleFingerprint(
        str(resolved),
        resolved.name,
        bundle_hasher.hexdigest(),
        total_macho_bytes,
        tuple(slices),
        resources_sha256,
        total_resource_bytes,
        len(resources),
        bundle_id,
    )


@contextlib.contextmanager
def _locked_cache(paths: SimboxPaths, *, create: bool = False) -> Iterator[dict[str, Any] | None]:
    if not create and not paths.app_aot_cache_dir.is_dir():
        yield None
        return
    with _fz.dir_advisory_lock(paths.app_aot_cache_dir, ".cache.lock"):
        index = _fz.read_bounded_json_file(
            paths.app_aot_cache_dir / "index.json", max_bytes=_MAX_AOT_CACHE_INDEX_BYTES
        )
        entries = index.get("entries")
        yield entries if isinstance(entries, dict) else ({} if create else None)


def _save_cache(paths: SimboxPaths, entries: Mapping[str, Any], action: str | None = None) -> None:
    try:
        atomic_write_json(paths.app_aot_cache_dir / "index.json", {"schema": 1, "entries": entries})
    except OSError as exc:
        if action is not None:
            raise HostCheckError(f"Failed to {action} app AOT cache index: {exc}") from exc


def _entry_lru_key(kv: tuple[str, Any]) -> str:
    val = kv[1]
    return (
        str(val.get("last_used_at") or val.get("installed_at") or "")
        if isinstance(val, dict)
        else ""
    )


def _serialized_index_size(entries: Mapping[str, Any]) -> int:
    raw = json.dumps({"schema": 1, "entries": entries}, indent=2, sort_keys=True, allow_nan=False)
    return len(raw.encode("utf-8")) + 1


def diff_app_bundle_cache(
    paths: SimboxPaths, device: str, fingerprint: AppBundleFingerprint
) -> AppCacheDiff:
    """Compare a newly fingerprinted `.app` bundle against the last cached install on `device`."""
    clean_dev = validate_device_name(device)
    cache_key = f"{clean_dev}:{fingerprint.cache_identity}"
    with _locked_cache(paths) as entries:
        prev = entries.get(cache_key) if entries else None
    if not isinstance(prev, dict):
        prev = {}
    raw_slices = prev.get("slices")
    prev_map = (
        {k: v for k, v in raw_slices.items() if isinstance(k, str) and isinstance(v, str)}
        if isinstance(raw_slices, dict)
        else {}
    )
    unchanged: list[str] = []
    changed: list[str] = []
    added: list[str] = []
    unchanged_bytes = changed_bytes = 0
    for sl in fingerprint.slices:
        prev_digest = prev_map.get(sl.rel_path)
        if prev_digest == sl.sha256:
            unchanged.append(sl.rel_path)
            unchanged_bytes += sl.size_bytes
        else:
            (added if prev_digest is None else changed).append(sl.rel_path)
            changed_bytes += sl.size_bytes
    cur_keys = {sl.rel_path for sl in fingerprint.slices}
    removed = sorted(k for k in prev_map if k not in cur_keys)
    has_content = bool(fingerprint.slices) or fingerprint.resource_file_count > 0
    identical = (
        has_content
        and prev.get("bundle_sha256") == fingerprint.bundle_sha256
        and prev.get("resources_sha256") == fingerprint.resources_sha256
        and not (changed or added or removed)
    )
    prev_ts = prev.get("installed_at") if isinstance(prev.get("installed_at"), str) else None
    return AppCacheDiff(
        clean_dev,
        fingerprint.bundle_name,
        identical,
        prev_ts,
        tuple(unchanged),
        tuple(changed),
        tuple(added),
        tuple(removed),
        unchanged_bytes,
        changed_bytes,
    )


def record_app_bundle_cache(
    paths: SimboxPaths, device: str, fingerprint: AppBundleFingerprint
) -> None:
    """Persist an installed `.app` bundle fingerprint with LRU count & serialized byte-size caps."""
    clean_dev = validate_device_name(device)
    cache_key = f"{clean_dev}:{fingerprint.cache_identity}"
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
    cap = _MAX_AOT_CACHE_INDEX_BYTES
    with _locked_cache(paths, create=True) as existing:
        base = dict(existing or {})
        # If the single new entry alone exceeds the cap, drop stale cache_key without wiping others.
        if _serialized_index_size({cache_key: new_entry}) > cap:
            entries = {k: v for k, v in base.items() if k != cache_key}
        else:
            entries = {**base, cache_key: new_entry}
            if len(entries) > _MAX_AOT_CACHE_ENTRIES:
                ordered = sorted(entries.items(), key=_entry_lru_key, reverse=True)
                entries = dict(ordered[:_MAX_AOT_CACHE_ENTRIES])
        if _serialized_index_size(entries) > cap:
            for old_key, _ in sorted(
                (kv for kv in entries.items() if kv[0] != cache_key), key=_entry_lru_key
            ):
                entries.pop(old_key, None)
                if _serialized_index_size(entries) <= cap:
                    break
            if _serialized_index_size(entries) > cap:
                entries.pop(cache_key, None)
        _save_cache(paths, entries, "save")


def invalidate_app_bundle_cache_entry(paths: SimboxPaths, device: str, bundle_name: str) -> None:
    """Best-effort removal of one cache entry after a cache-update failure."""
    cache_key = f"{device}:{bundle_name}"
    with contextlib.suppress(SimboxError, OSError), _locked_cache(paths) as entries:
        if entries is not None and cache_key in entries:
            entries.pop(cache_key, None)
            _save_cache(paths, entries)


def touch_app_bundle_cache_lru(paths: SimboxPaths, device: str, bundle_name: str) -> None:
    cache_key = f"{device}:{bundle_name}"
    with _locked_cache(paths) as entries:
        if entries is not None and isinstance(entries.get(cache_key), dict):
            entries[cache_key]["last_used_at"] = datetime.now(UTC).isoformat()
            _save_cache(paths, entries)


def clear_app_bundle_cache(paths: SimboxPaths, *, device: str | None = None) -> int:
    """Remove cached app bundle fingerprints (all or for a single device)."""
    clean_dev = validate_device_name(device) if device is not None else None
    with _locked_cache(paths) as entries:
        if entries is None:
            return 0
        if clean_dev is None:
            removed, kept = len(entries), {}
        else:
            prefix = f"{clean_dev}:"
            kept = {k: v for k, v in entries.items() if not str(k).startswith(prefix)}
            removed = len(entries) - len(kept)
        _save_cache(paths, kept, "update")
        return removed


BundleScanLimitError = _BundleScanLimitError
