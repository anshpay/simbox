"""Content-addressed artifact fingerprinting and atomic local cache for Simbox Fabric."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import json
import logging
import os
import plistlib
import re
import secrets
import shutil
import stat
import struct
import sys
import tempfile
import xml.parsers.expat
from collections.abc import Callable, Iterator, Sequence
from datetime import UTC, datetime
from pathlib import Path

from simbox.core.fs import (
    atomic_write_json,
    fsync_dir,
    read_bounded_regular_bytes,
    remove_path_force,
    try_atomic_dir_exchange,
)
from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
    read_exact_fd,
    strict_json_loads,
)
from simbox.errors import FabricError
from simbox.fabric.apk_manifest import inspect_apk_package
from simbox.fabric.models import (
    EMPTY_SHA256,
    VALID_ARTIFACT_KINDS,
    ArtifactEntry,
    ArtifactManifest,
    validate_bundle_identifier,
)
from simbox.paths import SimboxPaths

logger = logging.getLogger(__name__)

ARTIFACT_SCHEMA_VERSION = 1
ARTIFACT_DIGEST_VERSION = 2
MAX_ARTIFACT_FILES = 50_000
MAX_ARTIFACT_TOTAL_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB

_HASH_CHUNK_BYTES = 64 * 1024
_MAX_INFO_PLIST_BYTES = 4 * 1024 * 1024
_MAX_MANIFEST_JSON_BYTES = 32 * 1024 * 1024
_MAX_SYMLINK_HOPS = 40
_MAX_ARTIFACT_NAME_LEN = 255
_AT_FDCWD = -100
_RENAME_NOREPLACE = 1
_DARWIN_RENAME_EXCL = 0x00000004
_EPOCH_MIN_UTC = datetime.min.replace(tzinfo=UTC)

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z")
_DIR_ARTIFACT_KINDS: frozenset[str] = frozenset({"app-bundle", "directory"})
_FILE_ARTIFACT_KINDS: frozenset[str] = frozenset({"file", "xctestrun", "apk", "ipa"})

# Mach-O magic constants (big-endian unpacked values).
_MH_MAGIC = 0xFEEDFACE
_MH_CIGAM = 0xCEFAEDFE
_MH_MAGIC_64 = 0xFEEDFACF
_MH_CIGAM_64 = 0xCFFAEDFE
_FAT_MAGIC = 0xCAFEBABE
_FAT_CIGAM = 0xBEBAFECA
_FAT_MAGIC_64 = 0xCAFEBABF
_FAT_CIGAM_64 = 0xBFBAFECA

# Mach-O CPU types.
_CPU_TYPE_X86 = 0x00000007
_CPU_TYPE_X86_64 = 0x01000007
_CPU_TYPE_ARM = 0x0000000C
_CPU_TYPE_ARM64 = 0x0100000C
_CPU_TYPE_ARM64_32 = 0x0200000C

# ELF machine constants.
_ELF_MAGIC = b"\x7fELF"
_ELF_EM_X86_64 = 62
_ELF_EM_AARCH64 = 183

_PLIST_PARSE_ERRORS = (
    plistlib.InvalidFileException,
    ValueError,
    TypeError,
    AttributeError,
    IndexError,
    LookupError,
    OverflowError,
    RecursionError,
    xml.parsers.expat.ExpatError,
    OSError,
)


class _ManifestExistsError(FabricError):
    """Internal signal that RENAME_NOREPLACE hit EEXIST on fresh manifest publication."""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _manifest_sort_key(item: ArtifactManifest) -> tuple[int, datetime, str, str]:
    """Return a deterministic sort key ordering manifests by UTC timestamp then artifact_id."""
    raw = item.created_at
    if raw:
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            normalized = (
                parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
            )
        except (ValueError, OverflowError):
            pass
        else:
            return (1, normalized, "", item.artifact_id)
    return (0, _EPOCH_MIN_UTC, raw, item.artifact_id)


def _validate_artifact_id(artifact_id: object) -> str:
    if not isinstance(artifact_id, str) or not _SHA256_HEX_RE.match(artifact_id):
        raise FabricError(
            f"Invalid artifact_id {artifact_id!r}: expected 64-character lowercase hex SHA-256"
        )
    return artifact_id


def _validate_input_path(source: Path | str) -> Path:
    """Validate path string for NUL/CR/LF/control chars BEFORE calling Path.resolve()."""
    try:
        raw = os.fspath(source)
    except TypeError as exc:
        raise FabricError(
            f"Artifact path must be a Path or str, got {type(source).__name__}"
        ) from exc
    if not isinstance(raw, str):
        raise FabricError(f"Artifact path must be a str/Path, got {type(raw).__name__}")
    if not raw:
        raise FabricError("Artifact path must not be empty")
    if "\x00" in raw or "\r" in raw or "\n" in raw:
        raise FabricError("Artifact path must not contain NUL, CR, or LF characters")
    if has_control_chars(raw) or has_surrogates(raw):
        raise FabricError("Artifact path must not contain control or surrogate characters")
    try:
        expanded = Path(raw).expanduser()
    except (RuntimeError, ValueError, OSError) as exc:
        raise FabricError(f"Invalid artifact path {raw!r}: {exc}") from exc
    expanded_str = str(expanded)
    if (
        "\x00" in expanded_str
        or "\r" in expanded_str
        or "\n" in expanded_str
        or has_control_chars(expanded_str)
        or has_surrogates(expanded_str)
    ):
        raise FabricError("Expanded artifact path contains control or surrogate characters")
    return expanded


def _validate_artifact_name(name: str) -> str:
    if (
        not name
        or len(name) > _MAX_ARTIFACT_NAME_LEN
        or name != name.strip()
        or name.startswith("-")
        or "/" in name
        or "\\" in name
        or ".." in name
        or "\x00" in name
        or has_control_chars(name)
        or has_surrogates(name)
    ):
        raise FabricError(f"Invalid artifact name {name!r}")
    return name


def _validate_entry_component(name: str, context: Path) -> str:
    if (
        not name
        or name in {".", ".."}
        or "/" in name
        or "\\" in name
        or "\x00" in name
        or has_control_chars(name)
        or has_surrogates(name)
    ):
        raise FabricError(f"Invalid path component {name!r} inside artifact {context}")
    return name


def _classify_artifact_kind(
    *,
    is_dir: bool,
    display_name: str,
    resolved_name: str,
    explicit_kind: str | None,
) -> str:
    if explicit_kind is not None:
        if not isinstance(explicit_kind, str) or explicit_kind not in VALID_ARTIFACT_KINDS:
            allowed = ", ".join(sorted(VALID_ARTIFACT_KINDS))
            raise FabricError(
                f"Invalid artifact kind {explicit_kind!r}; expected one of: {allowed}"
            )
        if is_dir and explicit_kind not in _DIR_ARTIFACT_KINDS:
            raise FabricError(
                f"Artifact kind {explicit_kind!r} requires a regular file, got directory"
            )
        if not is_dir and explicit_kind not in _FILE_ARTIFACT_KINDS:
            raise FabricError(
                f"Artifact kind {explicit_kind!r} requires a directory, got regular file"
            )
        return explicit_kind

    suffix = Path(display_name).suffix.lower() or Path(resolved_name).suffix.lower()
    if is_dir:
        return "app-bundle" if suffix == ".app" else "directory"
    if suffix == ".xctestrun":
        return "xctestrun"
    if suffix == ".apk":
        return "apk"
    if suffix == ".ipa":
        return "ipa"
    return "file"


def _validate_symlink_target_syntax(raw_target: str, link_path: Path) -> None:
    if not raw_target or "\x00" in raw_target:
        raise FabricError(f"Invalid empty or NUL symlink target at {link_path}")
    if has_control_chars(raw_target) or has_surrogates(raw_target):
        raise FabricError(f"Symlink target contains control or surrogate chars at {link_path}")
    if "\\" in raw_target:
        raise FabricError(
            f"Symlink target at {link_path} must not contain backslashes ({raw_target!r})"
        )
    if os.path.isabs(raw_target) or Path(raw_target).is_absolute():
        raise FabricError(
            f"Artifact symlink {link_path} must not use an absolute target ({raw_target!r})"
        )


def _validate_contained_symlink(
    entry_path: Path,
    raw_target: str,
    resolved_root: Path,
) -> None:
    """Resolve symlink component-by-component, rejecting any intermediate escape or loop."""
    _validate_symlink_target_syntax(raw_target, entry_path)

    entry_rel = entry_path.relative_to(resolved_root)
    rel_parent = entry_path.parent.relative_to(resolved_root)
    current_parts: list[str] = list(rel_parent.parts)
    pending: list[str] = raw_target.split("/")
    hops = 0
    seen_states: set[tuple[tuple[str, ...], tuple[str, ...]]] = {(tuple(entry_rel.parts), ())}

    while pending:
        part = pending.pop(0)
        if not part or part == ".":
            continue
        if part == "..":
            if not current_parts:
                raise FabricError(
                    f"Artifact symlink {entry_path} escapes root directory ({raw_target!r})"
                )
            current_parts.pop()
            continue

        current_parts.append(part)
        candidate = resolved_root.joinpath(*current_parts)
        try:
            st = os.lstat(candidate)
        except FileNotFoundError:
            # Continue resolving remaining components so `missing/../../outside` is still caught.
            continue
        except OSError as exc:
            raise FabricError(f"Failed to resolve symlink {entry_path} in artifact: {exc}") from exc

        if stat.S_ISLNK(st.st_mode):
            state = (tuple(current_parts), tuple(pending))
            if state in seen_states:
                raise FabricError(
                    f"Symlink loop detected in artifact at {entry_path} ({raw_target!r})"
                )
            seen_states.add(state)
            hops += 1
            if hops > _MAX_SYMLINK_HOPS:
                raise FabricError(
                    f"Symlink loop or excessive symlink depth at {entry_path} ({raw_target!r})"
                )
            try:
                next_target = os.readlink(candidate)
            except OSError as exc:
                raise FabricError(
                    f"Failed to read chained symlink {candidate} in artifact: {exc}"
                ) from exc
            _validate_symlink_target_syntax(next_target, candidate)
            current_parts.pop()
            pending = next_target.split("/") + pending

    final_path = resolved_root.joinpath(*current_parts)
    if not final_path.is_relative_to(resolved_root):
        raise FabricError(
            f"Artifact symlink {entry_path} resolves outside root directory ({raw_target!r})"
        )


def _open_regular_readonly(path: Path) -> tuple[int, os.stat_result]:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise FabricError(f"Failed to open regular file {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FabricError(f"Expected regular file, got special/non-regular node: {path}")
        return fd, st
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise


def _hash_regular_file(
    path: Path,
    *,
    running_total_bytes: int,
    max_total_bytes: int | None = None,
    inspect_apk: bool = False,
) -> tuple[str, int, int, bytes, str | None]:
    """Stream-hash a regular file opened with O_NOFOLLOW|O_NONBLOCK, returning header bytes too."""
    effective_max_bytes = MAX_ARTIFACT_TOTAL_BYTES if max_total_bytes is None else max_total_bytes
    fd, st = _open_regular_readonly(path)
    try:
        if st.st_size > 0 and running_total_bytes + st.st_size > effective_max_bytes:
            raise FabricError(
                f"Artifact exceeds maximum total size of {effective_max_bytes} bytes at {path}"
            )
        digest = hashlib.sha256()
        total_read = 0
        header = bytearray()
        while True:
            try:
                chunk = os.read(fd, _HASH_CHUNK_BYTES)
            except OSError as exc:
                raise FabricError(f"Failed reading artifact file {path}: {exc}") from exc
            if not chunk:
                break
            total_read += len(chunk)
            if running_total_bytes + total_read > effective_max_bytes:
                raise FabricError(
                    f"Artifact exceeds maximum total size of {effective_max_bytes} bytes at {path}"
                )
            if len(header) < 20:
                needed = 20 - len(header)
                header.extend(chunk[:needed])
            digest.update(chunk)
        mode = stat.S_IMODE(st.st_mode) & 0o777
        # Bind the digest and identity to the same O_NOFOLLOW descriptor.
        package = inspect_apk_package(fd) if inspect_apk else None
        return digest.hexdigest(), total_read, mode, bytes(header), package
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def _detect_binary_arch_from_header(header: bytes) -> str | None:
    """Detect Mach-O (arm64/x86_64/universal) or ELF (arm64/x86_64) arch from leading bytes."""
    if len(header) < 8:
        return None
    (magic_be,) = struct.unpack_from(">I", header, 0)
    if magic_be in (_FAT_MAGIC, _FAT_CIGAM, _FAT_MAGIC_64, _FAT_CIGAM_64):
        return "universal"

    if magic_be in (_MH_MAGIC_64, _MH_MAGIC):
        endian = ">"
    elif magic_be in (_MH_CIGAM_64, _MH_CIGAM):
        endian = "<"
    else:
        if len(header) >= 20 and header[:4] == _ELF_MAGIC:
            ei_data = header[5]
            if ei_data in (1, 2):
                elf_endian = "<" if ei_data == 1 else ">"
                (e_machine,) = struct.unpack_from(f"{elf_endian}H", header, 18)
                if e_machine == _ELF_EM_X86_64:
                    return "x86_64"
                if e_machine == _ELF_EM_AARCH64:
                    return "arm64"
        return None

    (cputype,) = struct.unpack_from(f"{endian}I", header, 4)
    if cputype in (_CPU_TYPE_ARM64, _CPU_TYPE_ARM64_32):
        return "arm64"
    if cputype == _CPU_TYPE_X86_64:
        return "x86_64"
    if cputype == _CPU_TYPE_X86:
        return "x86"
    if cputype == _CPU_TYPE_ARM:
        return "arm"
    return None


def _detect_binary_arch_from_file(path: Path) -> str | None:
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        header = read_exact_fd(fd, 20)
    except OSError:
        return None
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
    return _detect_binary_arch_from_header(header)


def _inspect_app_bundle_metadata(resolved_root: Path) -> tuple[str | None, str | None]:
    """Safely extract (CFBundleIdentifier, binary arch) from an `.app` bundle's Info.plist."""
    plist_candidates = (
        (resolved_root / "Info.plist", False),
        (resolved_root / "Contents" / "Info.plist", True),
    )
    parsed: object = None
    is_macos_layout = False
    for candidate, macos_layout in plist_candidates:
        try:
            raw = read_bounded_regular_bytes(
                candidate, _MAX_INFO_PLIST_BYTES, follow_symlinks=False
            )
        except OSError:
            continue
        try:
            parsed = plistlib.loads(raw)
        except _PLIST_PARSE_ERRORS:
            return None, None
        is_macos_layout = macos_layout
        break

    if not isinstance(parsed, dict):
        return None, None

    bundle_id: str | None = None
    raw_bid = parsed.get("CFBundleIdentifier")
    if isinstance(raw_bid, str):
        try:
            bundle_id = validate_bundle_identifier(raw_bid, "CFBundleIdentifier")
        except FabricError:
            bundle_id = None

    arch: str | None = None
    raw_exe = parsed.get("CFBundleExecutable")
    if (
        isinstance(raw_exe, str)
        and raw_exe
        and raw_exe not in {".", ".."}
        and "/" not in raw_exe
        and "\\" not in raw_exe
        and "\x00" not in raw_exe
        and not has_control_chars(raw_exe)
        and not has_surrogates(raw_exe)
    ):
        exe_candidates = (
            (resolved_root / "Contents" / "MacOS" / raw_exe, resolved_root / raw_exe)
            if is_macos_layout
            else (resolved_root / raw_exe, resolved_root / "Contents" / "MacOS" / raw_exe)
        )
        for exe_path in exe_candidates:
            if not exe_path.is_relative_to(resolved_root):
                continue
            detected = _detect_binary_arch_from_file(exe_path)
            if detected is not None:
                arch = detected
                break

    return bundle_id, arch


def _entry_kind_token(entry: ArtifactEntry) -> str:
    if entry.is_dir:
        return "dir"
    if entry.is_symlink:
        return "symlink"
    return "file"


def _compute_artifact_id(
    entries: Sequence[ArtifactEntry],
    *,
    schema_version: int,
    kind: str,
    root_type: str,
    digest_version: int = ARTIFACT_DIGEST_VERSION,
) -> str:
    """Compute canonical SHA-256 digest over header metadata and sorted entry records."""
    digest = hashlib.sha256()
    header = (
        json.dumps(
            {
                "digest_version": digest_version,
                "schema_version": schema_version,
                "kind": kind,
                "root_type": root_type,
            },
            separators=(",", ":"),
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
        )
        + "\n"
    )
    digest.update(header.encode("utf-8"))
    for entry in entries:
        line = (
            json.dumps(
                [
                    entry.rel_path,
                    _entry_kind_token(entry),
                    entry.sha256,
                    entry.size_bytes,
                    entry.mode & 0o777,
                    entry.link_target,
                ],
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
            + "\n"
        )
        digest.update(line.encode("utf-8"))
    return digest.hexdigest()


def _fingerprint_directory(
    resolved_root: Path,
    *,
    max_files: int | None = None,
    max_total_bytes: int | None = None,
) -> tuple[tuple[ArtifactEntry, ...], int]:
    effective_max_files = MAX_ARTIFACT_FILES if max_files is None else max_files
    effective_max_bytes = MAX_ARTIFACT_TOTAL_BYTES if max_total_bytes is None else max_total_bytes
    entries: list[ArtifactEntry] = []
    running_total = 0

    def _on_walk_error(exc: OSError) -> None:
        raise FabricError(f"Failed to inspect artifact entry {exc.filename}: {exc}") from exc

    for dirpath, dirnames, filenames in os.walk(
        resolved_root,
        topdown=True,
        followlinks=False,
        onerror=_on_walk_error,
    ):
        dirnames.sort()
        filenames.sort()
        current_dir = Path(dirpath)
        rel_dir = current_dir.relative_to(resolved_root)
        rel_dir_parts = rel_dir.parts

        for name in dirnames:
            _validate_entry_component(name, current_dir)
            entry_path = current_dir / name
            try:
                st = os.lstat(entry_path)
            except OSError as exc:
                raise FabricError(
                    f"Failed to inspect artifact directory entry {entry_path}: {exc}"
                ) from exc
            if stat.S_ISLNK(st.st_mode):
                if len(entries) >= effective_max_files:
                    raise FabricError(
                        f"Artifact exceeds maximum entry count of {effective_max_files}: "
                        f"{resolved_root}"
                    )
                try:
                    raw_target = os.readlink(entry_path)
                except OSError as exc:
                    raise FabricError(
                        f"Failed to read symlink {entry_path} in artifact: {exc}"
                    ) from exc
                _validate_contained_symlink(entry_path, raw_target, resolved_root)
                rel_path = "/".join((*rel_dir_parts, name))
                if "\\" in rel_path:
                    raise FabricError(f"Backslash not allowed in artifact path: {rel_path!r}")
                target_bytes = raw_target.encode("utf-8")
                if running_total + len(target_bytes) > effective_max_bytes:
                    raise FabricError(
                        f"Artifact exceeds maximum total size of {effective_max_bytes} bytes"
                    )
                running_total += len(target_bytes)
                entries.append(
                    ArtifactEntry(
                        rel_path=rel_path,
                        sha256=hashlib.sha256(target_bytes).hexdigest(),
                        size_bytes=len(target_bytes),
                        mode=stat.S_IMODE(st.st_mode) & 0o777,
                        is_symlink=True,
                        link_target=raw_target,
                    )
                )
            elif stat.S_ISDIR(st.st_mode):
                if len(entries) >= effective_max_files:
                    raise FabricError(
                        f"Artifact exceeds maximum entry count of {effective_max_files}: "
                        f"{resolved_root}"
                    )
                rel_path = "/".join((*rel_dir_parts, name))
                if "\\" in rel_path:
                    raise FabricError(f"Backslash not allowed in artifact path: {rel_path!r}")
                entries.append(
                    ArtifactEntry(
                        rel_path=rel_path,
                        sha256=EMPTY_SHA256,
                        size_bytes=0,
                        mode=stat.S_IMODE(st.st_mode) & 0o777,
                        is_symlink=False,
                        link_target=None,
                        is_dir=True,
                    )
                )
            else:
                raise FabricError(f"Unsupported special file in artifact: {entry_path}")

        for name in filenames:
            _validate_entry_component(name, current_dir)
            entry_path = current_dir / name
            try:
                st = os.lstat(entry_path)
            except OSError as exc:
                raise FabricError(f"Failed to inspect artifact entry {entry_path}: {exc}") from exc
            if len(entries) >= effective_max_files:
                raise FabricError(
                    f"Artifact exceeds maximum entry count of {effective_max_files}: "
                    f"{resolved_root}"
                )
            rel_path = "/".join((*rel_dir_parts, name))
            if "\\" in rel_path:
                raise FabricError(f"Backslash not allowed in artifact path: {rel_path!r}")

            if stat.S_ISLNK(st.st_mode):
                try:
                    raw_target = os.readlink(entry_path)
                except OSError as exc:
                    raise FabricError(
                        f"Failed to read symlink {entry_path} in artifact: {exc}"
                    ) from exc
                _validate_contained_symlink(entry_path, raw_target, resolved_root)
                target_bytes = raw_target.encode("utf-8")
                if running_total + len(target_bytes) > effective_max_bytes:
                    raise FabricError(
                        f"Artifact exceeds maximum total size of {effective_max_bytes} bytes"
                    )
                running_total += len(target_bytes)
                entries.append(
                    ArtifactEntry(
                        rel_path=rel_path,
                        sha256=hashlib.sha256(target_bytes).hexdigest(),
                        size_bytes=len(target_bytes),
                        mode=stat.S_IMODE(st.st_mode) & 0o777,
                        is_symlink=True,
                        link_target=raw_target,
                    )
                )
            elif stat.S_ISREG(st.st_mode):
                file_sha, file_size, file_mode, _hdr, _ = _hash_regular_file(
                    entry_path,
                    running_total_bytes=running_total,
                    max_total_bytes=effective_max_bytes,
                )
                running_total += file_size
                entries.append(
                    ArtifactEntry(
                        rel_path=rel_path,
                        sha256=file_sha,
                        size_bytes=file_size,
                        mode=file_mode,
                        is_symlink=False,
                        link_target=None,
                    )
                )
            else:
                raise FabricError(f"Unsupported special file in artifact: {entry_path}")

    entries.sort(key=lambda item: item.rel_path)
    return tuple(entries), running_total


def _fingerprint_artifact_internal(
    source: Path | str,
    *,
    kind: str | None = None,
    single_file_rel_path: str | None = None,
    clock: Callable[[], str] | None = None,
) -> ArtifactManifest:
    expanded = _validate_input_path(source)
    try:
        os.lstat(expanded)
    except FileNotFoundError as exc:
        raise FabricError(f"Artifact path does not exist: {expanded}") from exc
    except OSError as exc:
        raise FabricError(f"Failed to stat artifact path {expanded}: {exc}") from exc

    try:
        resolved = expanded.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise FabricError(f"Failed to resolve artifact path {expanded}: {exc}") from exc

    try:
        root_st = os.lstat(resolved)
    except OSError as exc:
        raise FabricError(f"Failed to stat resolved artifact path {resolved}: {exc}") from exc

    is_dir = stat.S_ISDIR(root_st.st_mode)
    is_reg = stat.S_ISREG(root_st.st_mode)
    if not is_dir and not is_reg:
        raise FabricError(f"Artifact must be a regular file or directory, got: {resolved}")

    raw_name = expanded.name or resolved.name
    display_name = _validate_artifact_name(raw_name)
    resolved_kind = _classify_artifact_kind(
        is_dir=is_dir,
        display_name=display_name,
        resolved_name=resolved.name,
        explicit_kind=kind,
    )
    root_type = "directory" if is_dir else "file"

    bundle_id: str | None = None
    arch: str | None = None
    if is_dir:
        entries, total_bytes = _fingerprint_directory(resolved)
        if resolved_kind == "app-bundle":
            bundle_id, arch = _inspect_app_bundle_metadata(resolved)
    else:
        file_sha, file_size, file_mode, header, bundle_id = _hash_regular_file(
            expanded if resolved_kind == "apk" else resolved,
            running_total_bytes=0,
            inspect_apk=resolved_kind == "apk",
        )
        rel_path = single_file_rel_path if single_file_rel_path is not None else display_name
        entry = ArtifactEntry(
            rel_path=rel_path,
            sha256=file_sha,
            size_bytes=file_size,
            mode=file_mode,
            is_symlink=False,
            link_target=None,
            is_dir=False,
        )
        entries = (entry,)
        total_bytes = file_size
        if resolved_kind == "file":
            arch = _detect_binary_arch_from_header(header)

    artifact_id = _compute_artifact_id(
        entries,
        schema_version=ARTIFACT_SCHEMA_VERSION,
        kind=resolved_kind,
        root_type=root_type,
    )
    created_at = _utc_now_iso() if clock is None else clock()
    return ArtifactManifest(
        schema_version=ARTIFACT_SCHEMA_VERSION,
        artifact_id=artifact_id,
        kind=resolved_kind,
        name=display_name,
        bundle_id=bundle_id,
        arch=arch,
        total_bytes=total_bytes,
        file_count=len(entries),
        entries=entries,
        created_at=created_at,
        root_type=root_type,
    )


def fingerprint_artifact(
    source: Path | str,
    *,
    kind: str | None = None,
    clock: Callable[[], str] | None = None,
) -> ArtifactManifest:
    """Compute a deterministic content-addressed :class:`ArtifactManifest` for ``source``."""
    return _fingerprint_artifact_internal(source, kind=kind, clock=clock)


def verify_artifact_path(source: Path | str, expected_manifest: ArtifactManifest) -> bool:
    """Re-hash ``source`` and return True iff it exactly matches ``expected_manifest``."""
    if not isinstance(expected_manifest, ArtifactManifest):
        raise FabricError(
            f"expected_manifest must be an ArtifactManifest, got {type(expected_manifest).__name__}"
        )
    _validate_input_path(source)
    if (
        _compute_artifact_id(
            expected_manifest.entries,
            schema_version=expected_manifest.schema_version,
            kind=expected_manifest.kind,
            root_type=expected_manifest.root_type,
        )
        != expected_manifest.artifact_id
    ):
        return False

    single_rel: str | None = None
    if (
        expected_manifest.root_type == "file"
        and expected_manifest.kind in _FILE_ARTIFACT_KINDS
        and len(expected_manifest.entries) == 1
        and not expected_manifest.entries[0].is_symlink
        and not expected_manifest.entries[0].is_dir
    ):
        single_rel = expected_manifest.entries[0].rel_path

    try:
        actual = _fingerprint_artifact_internal(
            source,
            kind=expected_manifest.kind,
            single_file_rel_path=single_rel,
            clock=lambda: "",
        )
    except FabricError:
        return False

    return (
        actual.schema_version == expected_manifest.schema_version
        and actual.artifact_id == expected_manifest.artifact_id
        and actual.kind == expected_manifest.kind
        and actual.root_type == expected_manifest.root_type
        # Older APK manifests bound the bytes but had no package metadata.
        # Still parse and validate the APK. Installation requires an explicit ID.
        and (
            actual.bundle_id == expected_manifest.bundle_id
            or (actual.kind == "apk" and expected_manifest.bundle_id is None)
        )
        and actual.arch == expected_manifest.arch
        and actual.total_bytes == expected_manifest.total_bytes
        and actual.file_count == expected_manifest.file_count
        and actual.entries == expected_manifest.entries
    )


def _make_tree_writable(root: Path) -> None:
    """Ensure all directories under ``root`` have u+rwx so cleanup never strands read-only trees."""
    try:
        st = os.lstat(root)
    except OSError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return
    with contextlib.suppress(OSError):
        os.chmod(root, (stat.S_IMODE(st.st_mode) & 0o777) | 0o700)
    for dirpath, dirnames, _filenames in os.walk(root, topdown=True, followlinks=False):
        current = Path(dirpath)
        for name in dirnames:
            sub = current / name
            try:
                sub_st = os.lstat(sub)
            except OSError:
                continue
            if stat.S_ISDIR(sub_st.st_mode):
                with contextlib.suppress(OSError):
                    os.chmod(sub, (stat.S_IMODE(sub_st.st_mode) & 0o777) | 0o700)


def _safe_rmtree(path: Path) -> None:
    if not os.path.lexists(path):
        return
    _make_tree_writable(path)
    remove_path_force(path)


def _copy_regular_file_safe(
    src: Path,
    dst: Path,
    *,
    running_total_bytes: int,
    max_total_bytes: int | None = None,
) -> int:
    """Copy a regular file opened with O_NOFOLLOW|O_NONBLOCK to a new O_EXCL destination."""
    effective_max_bytes = MAX_ARTIFACT_TOTAL_BYTES if max_total_bytes is None else max_total_bytes
    src_fd, src_st = _open_regular_readonly(src)
    dst_fd = -1
    try:
        if src_st.st_size > 0 and running_total_bytes + src_st.st_size > effective_max_bytes:
            raise FabricError(
                f"Artifact exceeds maximum total size of {effective_max_bytes} bytes at {src}"
            )
        create_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            dst_fd = os.open(dst, create_flags, 0o600)
        except OSError as exc:
            raise FabricError(f"Failed to create staged artifact file {dst}: {exc}") from exc

        copied = 0
        while True:
            try:
                chunk = os.read(src_fd, _HASH_CHUNK_BYTES)
            except OSError as exc:
                raise FabricError(f"Failed reading artifact file {src}: {exc}") from exc
            if not chunk:
                break
            copied += len(chunk)
            if running_total_bytes + copied > effective_max_bytes:
                raise FabricError(
                    f"Artifact exceeds maximum total size of {effective_max_bytes} bytes at {src}"
                )
            view = memoryview(chunk)
            while view:
                try:
                    written = os.write(dst_fd, view)
                except OSError as exc:
                    raise FabricError(f"Failed writing staged artifact file {dst}: {exc}") from exc
                if written <= 0:
                    raise FabricError(f"Short write staging artifact file {dst}")
                view = view[written:]
        try:
            os.fchmod(dst_fd, stat.S_IMODE(src_st.st_mode) & 0o777)
        except OSError as exc:
            raise FabricError(f"Failed setting permissions on staged file {dst}: {exc}") from exc
        try:
            os.fsync(dst_fd)
        except OSError as exc:
            raise FabricError(f"Failed syncing staged artifact file {dst}: {exc}") from exc
        return copied
    finally:
        if dst_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(dst_fd)
        with contextlib.suppress(OSError):
            os.close(src_fd)


def _fsync_dir_strict(path: Path) -> None:
    """Sync a staged directory strictly, raising :class:`FabricError` on failure."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(path, flags)
        os.fsync(fd)
    except OSError as exc:
        raise FabricError(f"Failed syncing staged artifact directory {path}: {exc}") from exc
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _stage_artifact_payload(
    resolved_source: Path,
    staged_payload: Path,
    *,
    is_dir: bool,
) -> None:
    """Safely stage a regular file or directory tree into ``staged_payload``."""
    if not is_dir:
        _copy_regular_file_safe(resolved_source, staged_payload, running_total_bytes=0)
        return

    try:
        if staged_payload.resolve().is_relative_to(resolved_source):
            raise FabricError("Artifact staging cannot be inside the source directory")
        staged_payload.mkdir(mode=0o755)
    except OSError as exc:
        raise FabricError(f"Failed to create staging payload directory: {exc}") from exc

    running_total = 0
    file_count = 0
    staged_dir_modes: list[tuple[Path, int]] = []

    def _on_walk_error(exc: OSError) -> None:
        raise FabricError(f"Failed to walk source artifact during staging: {exc}") from exc

    for dirpath, dirnames, filenames in os.walk(
        resolved_source,
        topdown=True,
        followlinks=False,
        onerror=_on_walk_error,
    ):
        dirnames.sort()
        filenames.sort()
        current_dir = Path(dirpath)
        rel_dir = current_dir.relative_to(resolved_source)
        dst_dir = staged_payload / rel_dir

        for name in dirnames:
            _validate_entry_component(name, current_dir)
            src_entry = current_dir / name
            dst_entry = dst_dir / name
            try:
                st = os.lstat(src_entry)
            except OSError as exc:
                raise FabricError(f"Failed to inspect {src_entry} during staging: {exc}") from exc
            if stat.S_ISLNK(st.st_mode):
                file_count += 1
                if file_count > MAX_ARTIFACT_FILES:
                    raise FabricError(
                        f"Artifact exceeds maximum entry count of {MAX_ARTIFACT_FILES}"
                    )
                try:
                    raw_target = os.readlink(src_entry)
                except OSError as exc:
                    raise FabricError(f"Failed to read symlink {src_entry}: {exc}") from exc
                _validate_contained_symlink(src_entry, raw_target, resolved_source)
                target_bytes = raw_target.encode("utf-8")
                running_total += len(target_bytes)
                if running_total > MAX_ARTIFACT_TOTAL_BYTES:
                    raise FabricError(
                        f"Artifact exceeds maximum total size of {MAX_ARTIFACT_TOTAL_BYTES} bytes"
                    )
                try:
                    os.symlink(raw_target, dst_entry)
                except OSError as exc:
                    raise FabricError(f"Failed to stage symlink {dst_entry}: {exc}") from exc
            elif stat.S_ISDIR(st.st_mode):
                file_count += 1
                if file_count > MAX_ARTIFACT_FILES:
                    raise FabricError(
                        f"Artifact exceeds maximum entry count of {MAX_ARTIFACT_FILES}"
                    )
                try:
                    dst_entry.mkdir(mode=0o700)
                    os.chmod(dst_entry, 0o700)
                except OSError as exc:
                    raise FabricError(
                        f"Failed to create staged directory {dst_entry}: {exc}"
                    ) from exc
                staged_dir_modes.append((dst_entry, stat.S_IMODE(st.st_mode) & 0o777))
            else:
                raise FabricError(f"Unsupported special file in artifact: {src_entry}")

        for name in filenames:
            _validate_entry_component(name, current_dir)
            src_entry = current_dir / name
            dst_entry = dst_dir / name
            try:
                st = os.lstat(src_entry)
            except OSError as exc:
                raise FabricError(f"Failed to inspect {src_entry} during staging: {exc}") from exc
            file_count += 1
            if file_count > MAX_ARTIFACT_FILES:
                raise FabricError(f"Artifact exceeds maximum entry count of {MAX_ARTIFACT_FILES}")
            if stat.S_ISLNK(st.st_mode):
                try:
                    raw_target = os.readlink(src_entry)
                except OSError as exc:
                    raise FabricError(f"Failed to read symlink {src_entry}: {exc}") from exc
                _validate_contained_symlink(src_entry, raw_target, resolved_source)
                target_bytes = raw_target.encode("utf-8")
                running_total += len(target_bytes)
                if running_total > MAX_ARTIFACT_TOTAL_BYTES:
                    raise FabricError(
                        f"Artifact exceeds maximum total size of {MAX_ARTIFACT_TOTAL_BYTES} bytes"
                    )
                try:
                    os.symlink(raw_target, dst_entry)
                except OSError as exc:
                    raise FabricError(f"Failed to stage symlink {dst_entry}: {exc}") from exc
            elif stat.S_ISREG(st.st_mode):
                copied = _copy_regular_file_safe(
                    src_entry,
                    dst_entry,
                    running_total_bytes=running_total,
                )
                running_total += copied
            else:
                raise FabricError(f"Unsupported special file in artifact: {src_entry}")

    # Sync directory entries bottom-up before applying restrictive modes (e.g. 0o500),
    # then restore exact directory permissions so they still match the canonical digest.
    for dir_path, dir_mode in reversed(staged_dir_modes):
        _fsync_dir_strict(dir_path)
        try:
            os.chmod(dir_path, dir_mode)
        except OSError as exc:
            raise FabricError(
                f"Failed setting permissions on staged directory {dir_path}: {exc}"
            ) from exc
    _fsync_dir_strict(staged_payload)


def _probe_path_stat(path: Path) -> tuple[os.stat_result | None, OSError | None]:
    try:
        return os.lstat(path), None
    except FileNotFoundError:
        return None, None
    except OSError as exc:
        return None, exc


def _path_identity(path: Path) -> tuple[int, int] | None:
    st, err = _probe_path_stat(path)
    if err is not None or st is None:
        return None
    return (int(st.st_dev), int(st.st_ino))


def _probe_regular_file_identity(path: Path) -> tuple[tuple[int, int] | None, OSError | None]:
    st, err = _probe_path_stat(path)
    if err is not None or st is None or not stat.S_ISREG(st.st_mode):
        return None, err
    return (int(st.st_dev), int(st.st_ino)), None


def _probe_dir_identity(path: Path) -> tuple[tuple[int, int] | None, OSError | None]:
    st, err = _probe_path_stat(path)
    if err is not None or st is None or not stat.S_ISDIR(st.st_mode):
        return None, err
    return (int(st.st_dev), int(st.st_ino)), None


def _regular_file_identity(path: Path) -> tuple[int, int] | None:
    identity, _err = _probe_regular_file_identity(path)
    return identity


def _dir_identity(path: Path) -> tuple[int, int] | None:
    identity, _err = _probe_dir_identity(path)
    return identity


def _is_real_dir(path: Path) -> bool:
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def _matches_blob_identity(
    path: Path,
    expected_id: tuple[int, int] | None,
    *,
    expect_dir: bool,
) -> bool:
    if expected_id is None:
        return False
    if expect_dir:
        return _dir_identity(path) == expected_id
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISDIR(st.st_mode):
        return False
    return (int(st.st_dev), int(st.st_ino)) == expected_id


def _try_rename_noreplace(src: Path, dst: Path) -> bool | None:
    """Atomically rename ``src`` to ``dst`` only when ``dst`` does not exist.

    Uses Linux ``renameat2(RENAME_NOREPLACE)`` and macOS ``renamex_np(RENAME_EXCL)``.
    Returns ``True`` on success, ``False`` if ``dst`` already exists (``EEXIST`` / ``ENOTEMPTY``),
    or ``None`` if atomic no-clobber rename is unavailable on this host/FS.
    Raises ``OSError`` for any other rename error.
    """
    if sys.platform == "darwin":
        import ctypes

        try:
            libsystem = ctypes.CDLL("libSystem.B.dylib", use_errno=True)
            renamex_np = libsystem.renamex_np
        except (OSError, AttributeError):
            return None

        renamex_np.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
        renamex_np.restype = ctypes.c_int
        ctypes.set_errno(0)
        rc = renamex_np(
            os.fsencode(src),
            os.fsencode(dst),
            _DARWIN_RENAME_EXCL,
        )
        if rc == 0:
            return True
        err = ctypes.get_errno()
        if err in (errno.EEXIST, errno.ENOTEMPTY):
            return False
        if err in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL, errno.ENOSYS):
            return None
        raise OSError(err, os.strerror(err), str(src), None, str(dst))

    if sys.platform != "linux":
        return None
    import ctypes

    try:
        libc = ctypes.CDLL(None, use_errno=True)
        renameat2 = libc.renameat2
    except (OSError, AttributeError):
        return None

    renameat2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    renameat2.restype = ctypes.c_int
    ctypes.set_errno(0)
    rc = renameat2(
        _AT_FDCWD,
        os.fsencode(src),
        _AT_FDCWD,
        os.fsencode(dst),
        _RENAME_NOREPLACE,
    )
    if rc == 0:
        return True
    err = ctypes.get_errno()
    if err == errno.EEXIST:
        return False
    if err in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
        return None
    raise OSError(err, os.strerror(err), str(src), None, str(dst))


def _path_is_absent(path: Path) -> bool:
    """Return ``True`` only when ``os.lstat(path)`` confirms ``FileNotFoundError``."""
    try:
        os.lstat(path)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return False


def _remove_path_strict(path: Path) -> None:
    if not os.path.lexists(path):
        return
    _make_tree_writable(path)
    if path.is_symlink() or not path.is_dir():
        path.unlink(missing_ok=True)
    else:
        shutil.rmtree(path)


def _backup_manifest_file(src: Path, dst: Path) -> int | None:
    """Copy an existing manifest file or symlink to ``dst`` without modifying ``src``.

    Returns the existing file's POSIX mode if it was a regular file, else ``None``.
    """
    try:
        st = os.lstat(src)
    except OSError as exc:
        raise FabricError(f"Failed to inspect existing artifact manifest {src}: {exc}") from exc

    if stat.S_ISDIR(st.st_mode):
        raise FabricError(f"Expected file at artifact manifest path {src}, got directory")
    if stat.S_ISLNK(st.st_mode):
        try:
            raw_target = os.readlink(src)
            os.symlink(raw_target, dst)
        except OSError as exc:
            raise FabricError(
                f"Failed to back up existing artifact manifest symlink {src}: {exc}"
            ) from exc
        return None
    if not stat.S_ISREG(st.st_mode):
        raise FabricError(f"Unsupported non-regular artifact manifest node at {src}")

    src_fd, src_st = _open_regular_readonly(src)
    dst_fd = -1
    try:
        create_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            dst_fd = os.open(dst, create_flags, 0o600)
        except OSError as exc:
            raise FabricError(f"Failed to create manifest backup {dst}: {exc}") from exc
        while True:
            try:
                chunk = os.read(src_fd, _HASH_CHUNK_BYTES)
            except OSError as exc:
                raise FabricError(
                    f"Failed reading existing artifact manifest {src}: {exc}"
                ) from exc
            if not chunk:
                break
            view = memoryview(chunk)
            while view:
                try:
                    written = os.write(dst_fd, view)
                except OSError as exc:
                    raise FabricError(f"Failed writing manifest backup {dst}: {exc}") from exc
                if written <= 0:
                    raise FabricError(f"Short write creating manifest backup {dst}")
                view = view[written:]
        mode = stat.S_IMODE(src_st.st_mode)
        try:
            os.fchmod(dst_fd, mode)
            os.fsync(dst_fd)
        except OSError as exc:
            raise FabricError(f"Failed finalizing manifest backup {dst}: {exc}") from exc
        return mode
    finally:
        if dst_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(dst_fd)
        with contextlib.suppress(OSError):
            os.close(src_fd)


@contextlib.contextmanager
def _store_advisory_lock(store_root: Path) -> Iterator[None]:
    """Acquire an exclusive advisory lock guarding artifact store mutations."""
    lock_path = store_root / ".simbox-artifacts.lock"
    flags = (
        os.O_CREAT
        | os.O_RDWR
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(lock_path, flags, 0o600)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FabricError(f"Refusing to use non-regular artifact store lock file {lock_path}")
        fcntl.flock(fd, fcntl.LOCK_EX)
    except OSError as exc:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise FabricError(f"Failed to acquire artifact store lock {lock_path}: {exc}") from exc
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise

    try:
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            os.close(fd)


class ArtifactStore:
    """Content-addressed local artifact store anchored under ``SIMBOX_HOME/artifacts``."""

    def __init__(
        self,
        paths: SimboxPaths | None = None,
        *,
        clock: Callable[[], str] | None = None,
    ) -> None:
        self.paths = paths or SimboxPaths()
        self._clock = clock
        self.root = self.paths.home / "artifacts"
        self.blobs_dir = self.root / "blobs"
        self.manifests_dir = self.root / "manifests"

    def _resolve_contained_dir(self, target_dir: Path, *, label: str) -> Path:
        try:
            home_resolved = self.paths.home.resolve()
            root_resolved = self.root.resolve()
            dir_resolved = target_dir.resolve()
        except (OSError, RuntimeError) as exc:
            raise FabricError(
                f"Failed to resolve artifact {label} directory {target_dir}: {exc}"
            ) from exc
        if not root_resolved.is_relative_to(home_resolved):
            raise FabricError(f"Artifact store root escapes SIMBOX_HOME: {self.root}")
        if not dir_resolved.is_relative_to(root_resolved) or dir_resolved != (
            root_resolved / target_dir.name
        ):
            raise FabricError(f"Artifact {label} directory escapes store root: {target_dir}")
        return dir_resolved

    def _ensure_layout(self) -> None:
        self._resolve_contained_dir(self.blobs_dir, label="blobs")
        self._resolve_contained_dir(self.manifests_dir, label="manifests")
        try:
            self.root.mkdir(parents=True, exist_ok=True)
            self.blobs_dir.mkdir(parents=True, exist_ok=True)
            self.manifests_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise FabricError(f"Failed to initialize artifact store at {self.root}: {exc}") from exc
        self._resolve_contained_dir(self.blobs_dir, label="blobs")
        self._resolve_contained_dir(self.manifests_dir, label="manifests")

    def _blob_dir(self, artifact_id: str) -> Path:
        aid = _validate_artifact_id(artifact_id)
        candidate = self.blobs_dir / aid
        base_resolved = self._resolve_contained_dir(self.blobs_dir, label="blobs")
        try:
            candidate_resolved = (base_resolved / aid).resolve()
        except (OSError, RuntimeError) as exc:
            raise FabricError(
                f"Failed to resolve artifact blob path for {artifact_id!r}: {exc}"
            ) from exc
        if candidate.parent != self.blobs_dir or not candidate_resolved.is_relative_to(
            base_resolved
        ):
            raise FabricError(f"Artifact blob path escapes store root: {artifact_id!r}")
        return candidate

    def _manifest_path(self, artifact_id: str) -> Path:
        aid = _validate_artifact_id(artifact_id)
        candidate = self.manifests_dir / f"{aid}.json"
        base_resolved = self._resolve_contained_dir(self.manifests_dir, label="manifests")
        try:
            candidate_resolved = (base_resolved / f"{aid}.json").resolve()
        except (OSError, RuntimeError) as exc:
            raise FabricError(
                f"Failed to resolve artifact manifest path for {artifact_id!r}: {exc}"
            ) from exc
        if candidate.parent != self.manifests_dir or not candidate_resolved.is_relative_to(
            base_resolved
        ):
            raise FabricError(f"Artifact manifest path escapes store root: {artifact_id!r}")
        return candidate

    def payload_path(self, artifact_id: str) -> Path:
        """Return the validated payload path ``artifacts/blobs/<artifact_id>/payload``."""
        blob_dir = self._blob_dir(artifact_id)
        payload = blob_dir / "payload"
        try:
            blob_resolved = blob_dir.resolve()
            payload_resolved = payload.resolve()
        except (OSError, RuntimeError) as exc:
            raise FabricError(
                f"Failed to resolve artifact payload path for {artifact_id!r}: {exc}"
            ) from exc
        if payload.parent != blob_dir or not payload_resolved.is_relative_to(blob_resolved):
            raise FabricError(f"Artifact payload path escapes blob directory: {artifact_id!r}")
        return payload

    def get_manifest(self, artifact_id: str) -> ArtifactManifest:
        """Load and validate a stored :class:`ArtifactManifest` by 64-hex ``artifact_id``."""
        aid = _validate_artifact_id(artifact_id)
        mpath = self._manifest_path(aid)
        try:
            raw_bytes = read_bounded_regular_bytes(
                mpath, _MAX_MANIFEST_JSON_BYTES, follow_symlinks=False
            )
        except FileNotFoundError as exc:
            raise FabricError(
                f"Artifact manifest not found for {aid}",
                hint="Store the artifact first with ArtifactStore.put().",
            ) from exc
        except OSError as exc:
            raise FabricError(f"Failed to read artifact manifest for {aid}: {exc}") from exc

        try:
            text = raw_bytes.decode("utf-8")
            decoded = strict_json_loads(text)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise FabricError(f"Corrupted artifact manifest JSON for {aid}: {exc}") from exc

        manifest = ArtifactManifest.from_dict(decoded)
        if manifest.artifact_id != aid:
            raise FabricError(
                f"Artifact manifest ID mismatch: expected {aid}, found {manifest.artifact_id}"
            )
        return manifest

    def _verify_loaded_manifest(self, aid: str, manifest: ArtifactManifest) -> bool:
        """Verify ``manifest`` and its stored payload without re-reading the manifest file."""
        if (
            _compute_artifact_id(
                manifest.entries,
                schema_version=manifest.schema_version,
                kind=manifest.kind,
                root_type=manifest.root_type,
            )
            != aid
        ):
            return False

        try:
            payload = self.payload_path(aid)
            payload_st = os.lstat(payload)
        except (FabricError, OSError):
            return False
        if stat.S_ISLNK(payload_st.st_mode):
            return False
        return verify_artifact_path(payload, manifest)

    def verified_manifest(self, artifact_id: str) -> ArtifactManifest:
        """Return the exact manifest checked against the stored payload."""
        manifest = self.get_manifest(artifact_id)
        if not self._verify_loaded_manifest(artifact_id, manifest):
            raise FabricError(
                f"CAS artifact {artifact_id!r} failed local integrity verification",
                hint="Store or build the artifact again before installing it.",
            )
        return manifest

    def verify(self, artifact_id: str) -> bool:
        """Re-hash the stored payload and compare against its stored :class:`ArtifactManifest`."""
        aid = _validate_artifact_id(artifact_id)
        try:
            self.verified_manifest(aid)
        except FabricError:
            return False
        return True

    def put(self, source: Path | str, *, kind: str | None = None) -> ArtifactManifest:
        """Fingerprint, atomically stage, verify, and store ``source`` in the artifact cache."""
        manifest = fingerprint_artifact(source, kind=kind, clock=self._clock)
        expanded = _validate_input_path(source)
        try:
            resolved_source = expanded.resolve(strict=True)
            src_st = os.lstat(resolved_source)
            if stat.S_ISDIR(src_st.st_mode) and self.root.resolve().is_relative_to(resolved_source):
                raise FabricError("Artifact cache cannot be inside the source directory")
        except (OSError, RuntimeError) as exc:
            raise FabricError(f"Failed to resolve artifact source {source}: {exc}") from exc
        is_dir = stat.S_ISDIR(src_st.st_mode)

        self._ensure_layout()
        aid = manifest.artifact_id
        dest_blob_dir = self._blob_dir(aid)
        dest_manifest_path = self._manifest_path(aid)

        with _store_advisory_lock(self.root):
            if os.path.lexists(dest_manifest_path) and os.path.lexists(dest_blob_dir / "payload"):
                existing, _ = self._verify_matching_manifest(
                    dest_manifest_path,
                    expected_manifest=manifest,
                )
                if existing is not None and self._verify_loaded_manifest(aid, existing):
                    return existing

            (
                had_existing_blob,
                orig_blob_id,
                dest_blob_is_dir,
                existing_blob_valid,
            ) = self._inspect_existing_blob(dest_blob_dir, manifest)

            try:
                stage_dir = Path(tempfile.mkdtemp(prefix=".staging-", dir=self.root))
            except OSError as exc:
                raise FabricError(f"Failed to create artifact staging directory: {exc}") from exc

            preserve_backup = False
            try:
                # Phase 1: Stage and verify blob (unless an immutable matching blob already
                # exists in place) + stage manifest + capture backups BEFORE mutating live paths.
                staged_blob_dir = stage_dir / "blob"
                backup_dir = stage_dir / "backup"
                try:
                    backup_dir.mkdir(mode=0o700)
                except OSError as exc:
                    raise FabricError(
                        f"Failed to create artifact staging directories: {exc}"
                    ) from exc

                staged_blob_id = (
                    None
                    if existing_blob_valid
                    else self._stage_verified_blob_dir(
                        resolved_source=resolved_source,
                        source=source,
                        is_dir=is_dir,
                        staged_blob_dir=staged_blob_dir,
                        manifest=manifest,
                    )
                )

                dest_manifest_st, dest_manifest_stat_err = _probe_path_stat(dest_manifest_path)
                if dest_manifest_stat_err is not None:
                    raise FabricError(
                        f"Failed to inspect existing artifact manifest {dest_manifest_path}: "
                        f"{dest_manifest_stat_err}"
                    ) from dest_manifest_stat_err
                had_existing_manifest = dest_manifest_st is not None
                orig_manifest_id = (
                    (int(dest_manifest_st.st_dev), int(dest_manifest_st.st_ino))
                    if dest_manifest_st is not None
                    else None
                )
                orig_manifest_meta = (
                    (
                        int(dest_manifest_st.st_size),
                        int(dest_manifest_st.st_mtime_ns),
                        int(dest_manifest_st.st_ctime_ns),
                    )
                    if dest_manifest_st is not None
                    else None
                )
                backup_manifest_path = backup_dir / "manifest.json"
                manifest_backup_path: Path | None = None
                backup_manifest_id: tuple[int, int] | None = None
                existing_manifest_mode: int | None = None
                if had_existing_manifest:
                    existing_manifest_mode = _backup_manifest_file(
                        dest_manifest_path, backup_manifest_path
                    )
                    fsync_dir(backup_dir)
                    manifest_backup_path = backup_manifest_path
                    backup_manifest_id = _path_identity(manifest_backup_path)
                orig_manifest_is_regular = existing_manifest_mode is not None

                staged_manifest_path = stage_dir / "manifest.json"
                try:
                    atomic_write_json(
                        staged_manifest_path,
                        manifest.to_dict(),
                        mode=existing_manifest_mode,
                    )
                    staged_manifest_size = staged_manifest_path.stat().st_size
                except OSError as exc:
                    raise FabricError(
                        f"Failed to stage artifact manifest for {aid}: {exc}"
                    ) from exc
                if staged_manifest_size > _MAX_MANIFEST_JSON_BYTES:
                    raise FabricError(
                        f"Staged artifact manifest for {aid} exceeds maximum size of "
                        f"{_MAX_MANIFEST_JSON_BYTES} bytes ({staged_manifest_size} bytes)"
                    )

                staged_manifest_id = _regular_file_identity(staged_manifest_path)

                # Phase 2: Publish blob_dir AND manifest_path as ONE recoverable transaction,
                # preserving immutable verified blobs untouched in-place.
                backup_blob_dir = backup_dir / "blob"
                blob_backup_path: Path | None = None
                blob_exchanged = False
                blob_reused = existing_blob_valid
                expected_blob_id = orig_blob_id if existing_blob_valid else staged_blob_id
                reused_manifest: ArtifactManifest | None = None
                expected_manifest_id = staged_manifest_id
                forward_displaced_paths: list[Path] = []
                has_existing_state = (
                    had_existing_blob and not existing_blob_valid
                ) or had_existing_manifest
                if has_existing_state:
                    preserve_backup = True

                def _manifest_conflict() -> bool:
                    if not had_existing_manifest:
                        return False
                    staged, original, err = self._inspect_displaced_manifest_entry(
                        staged_manifest_path,
                        staged_manifest_id=staged_manifest_id,
                        orig_manifest_id=orig_manifest_id,
                        orig_manifest_meta=orig_manifest_meta,
                        orig_manifest_is_regular=orig_manifest_is_regular,
                    )
                    return err is not None or (
                        not staged and not original and not _path_is_absent(staged_manifest_path)
                    )

                def _find_active_blob_backup() -> Path | None:
                    if blob_reused or not had_existing_blob or orig_blob_id is None:
                        return None
                    for candidate in (backup_blob_dir, blob_backup_path, staged_blob_dir):
                        if candidate is not None and _matches_blob_identity(
                            candidate, orig_blob_id, expect_dir=dest_blob_is_dir
                        ):
                            return candidate
                    return None

                def _surviving_backup_paths() -> list[Path]:
                    active_blob = _find_active_blob_backup() or blob_backup_path
                    candidates = (manifest_backup_path, active_blob, *forward_displaced_paths)
                    return list(
                        dict.fromkeys(
                            path
                            for path in candidates
                            if path is not None and not _path_is_absent(path)
                        )
                    )

                try:
                    if existing_blob_valid:
                        # Content-addressed blob already verifies cleanly in-place; do not
                        # move, exchange, or rewrite dest_blob_dir.
                        pass
                    elif had_existing_blob:
                        if dest_blob_is_dir and try_atomic_dir_exchange(
                            staged_blob_dir, dest_blob_dir
                        ):
                            blob_exchanged = True
                            blob_backup_path = staged_blob_dir
                            if not _matches_blob_identity(
                                staged_blob_dir, orig_blob_id, expect_dir=dest_blob_is_dir
                            ):
                                forward_displaced_paths.append(staged_blob_dir)
                                with contextlib.suppress(OSError):
                                    fsync_dir(stage_dir)
                                    fsync_dir(self.blobs_dir)
                                raise FabricError(
                                    f"Concurrent blob replacement at {dest_blob_dir} was "
                                    f"displaced into {staged_blob_dir} during atomic exchange; "
                                    f"preserved at {staged_blob_dir}"
                                )
                            os.replace(staged_blob_dir, backup_blob_dir)
                            blob_backup_path = backup_blob_dir
                            fsync_dir(self.blobs_dir)
                        else:
                            self._verify_noreplace_supported(stage_dir)
                            os.replace(dest_blob_dir, backup_blob_dir)
                            blob_backup_path = backup_blob_dir
                            if not _matches_blob_identity(
                                backup_blob_dir, orig_blob_id, expect_dir=dest_blob_is_dir
                            ):
                                forward_displaced_paths.append(backup_blob_dir)
                                with contextlib.suppress(OSError):
                                    fsync_dir(backup_dir)
                                    fsync_dir(self.blobs_dir)
                                raise FabricError(
                                    f"Concurrent blob replacement at {dest_blob_dir} was "
                                    f"displaced into {backup_blob_dir} during replacement; "
                                    f"preserved at {backup_blob_dir}"
                                )
                            blob_published, winning_blob_id = self._publish_staged_blob_noreplace(
                                staged_blob_dir,
                                dest_blob_dir,
                                expected_manifest=manifest,
                            )
                            if not blob_published:
                                blob_reused = True
                                expected_blob_id = winning_blob_id
                    else:
                        blob_published, winning_blob_id = self._publish_staged_blob_noreplace(
                            staged_blob_dir,
                            dest_blob_dir,
                            expected_manifest=manifest,
                        )
                        if not blob_published:
                            blob_reused = True
                            expected_blob_id = winning_blob_id

                    reused_manifest, reused_manifest_id = self._publish_or_reuse_manifest(
                        staged_manifest_path,
                        dest_manifest_path,
                        had_existing_manifest=had_existing_manifest,
                        expected_manifest=manifest,
                    )
                    if _manifest_conflict():
                        raise FabricError(
                            f"Concurrent manifest replacement during repair at {dest_manifest_path}"
                        )
                    if reused_manifest is not None:
                        expected_manifest_id = reused_manifest_id

                    self._verify_published_identities(
                        aid=aid,
                        dest_blob_dir=dest_blob_dir,
                        dest_manifest_path=dest_manifest_path,
                        expected_blob_id=expected_blob_id,
                        expected_manifest_id=expected_manifest_id,
                    )
                except BaseException as exc:
                    preserved_paths: list[Path] = list(forward_displaced_paths)
                    restore_errors: list[str] = []
                    manifest_restored = reused_manifest is not None or not had_existing_manifest
                    blob_restored = blob_reused or not had_existing_blob

                    # On a racing replacement, restore the actual displaced entry
                    # with the same no-clobber protocol as a regular rollback.
                    # Keep the original backup separately for manual recovery.
                    if _manifest_conflict():
                        preserved_paths.append(backup_manifest_path)
                        manifest_backup_path = staged_manifest_path
                        backup_manifest_id = _path_identity(staged_manifest_path)
                        orig_manifest_is_regular = (
                            _regular_file_identity(staged_manifest_path) is not None
                        )
                        restore_errors.append(
                            f"concurrent manifest replacement at {dest_manifest_path}"
                        )

                    try:
                        if reused_manifest is not None:
                            manifest_restored = True
                        else:
                            manifest_restored = self._rollback_manifest(
                                dest_manifest_path=dest_manifest_path,
                                had_existing_manifest=had_existing_manifest,
                                orig_manifest_id=orig_manifest_id,
                                orig_manifest_meta=orig_manifest_meta,
                                orig_manifest_is_regular=orig_manifest_is_regular,
                                manifest_backup_path=manifest_backup_path,
                                backup_manifest_id=backup_manifest_id,
                                staged_manifest_id=staged_manifest_id,
                                stage_dir=stage_dir,
                                preserved_paths=preserved_paths,
                                restore_errors=restore_errors,
                            )
                        preserve_backup = True
                        if blob_reused:
                            blob_restored = True
                        else:
                            blob_restored = self._rollback_blob(
                                dest_blob_dir=dest_blob_dir,
                                had_existing_blob=had_existing_blob,
                                orig_blob_id=orig_blob_id,
                                orig_blob_is_dir=dest_blob_is_dir,
                                active_blob_backup=_find_active_blob_backup(),
                                blob_exchanged=blob_exchanged,
                                staged_blob_id=staged_blob_id,
                                stage_dir=stage_dir,
                                forward_displaced=bool(forward_displaced_paths),
                                preserved_paths=preserved_paths,
                                restore_errors=restore_errors,
                            )
                    except BaseException as rollback_exc:
                        surviving = [p for p in preserved_paths if not _path_is_absent(p)]
                        for surviving_path in _surviving_backup_paths():
                            if surviving_path not in surviving:
                                surviving.append(surviving_path)
                        if surviving or has_existing_state:
                            preserve_backup = True
                        if surviving:
                            preserved_str = ", ".join(str(p) for p in surviving)
                            logger.error(
                                "Artifact rollback for %s interrupted by %s; "
                                "preserving backup(s) at: %s",
                                aid,
                                type(rollback_exc).__name__,
                                preserved_str,
                            )
                        elif preserve_backup:
                            logger.error(
                                "Artifact rollback for %s interrupted by %s; "
                                "preserving staging directory at: %s",
                                aid,
                                type(rollback_exc).__name__,
                                stage_dir,
                            )
                        raise

                    rollback_clean = (
                        manifest_restored
                        and blob_restored
                        and not preserved_paths
                        and not restore_errors
                    )
                    if rollback_clean:
                        preserve_backup = False
                    else:
                        preserve_backup = True
                        for surviving_path in _surviving_backup_paths():
                            if surviving_path not in preserved_paths:
                                preserved_paths.append(surviving_path)

                    if preserve_backup:
                        preserved_str = (
                            ", ".join(str(p) for p in preserved_paths)
                            if preserved_paths
                            else str(stage_dir)
                        )
                        base_msg = exc.message if isinstance(exc, FabricError) else str(exc)
                        detail = "; ".join(restore_errors) or "restoration incomplete"
                        logger.error(
                            "Artifact rollback for %s could not restore previous state (%s); "
                            "preserved backup(s) at: %s",
                            aid,
                            detail,
                            preserved_str,
                        )
                        if not isinstance(exc, Exception):
                            raise
                        raise FabricError(
                            f"Artifact publication failed for {aid} ({base_msg}) and rollback "
                            f"could not restore previous state ({detail}); "
                            f"preserved backup(s) at: {preserved_str}"
                        ) from exc

                    if isinstance(exc, FabricError):
                        raise
                    if isinstance(exc, OSError):
                        if exc.errno in (errno.ENOTEMPTY, errno.EEXIST) and not had_existing_blob:
                            raise FabricError(
                                f"Concurrent artifact blob creation conflict at "
                                f"{dest_blob_dir}: {exc}"
                            ) from exc
                        raise FabricError(f"Failed to publish artifact {aid}: {exc}") from exc
                    raise
                else:
                    preserve_backup = False
                    return reused_manifest if reused_manifest is not None else manifest
            finally:
                if not preserve_backup:
                    _safe_rmtree(stage_dir)

    def _inspect_existing_blob(
        self,
        dest_blob_dir: Path,
        manifest: ArtifactManifest,
    ) -> tuple[bool, tuple[int, int] | None, bool, bool]:
        """Inspect ``dest_blob_dir`` and check whether an immutable valid blob already exists."""
        try:
            dest_blob_st = os.lstat(dest_blob_dir)
        except FileNotFoundError:
            return False, None, False, False
        except OSError as exc:
            raise FabricError(
                f"Failed to inspect existing artifact blob {dest_blob_dir}: {exc}"
            ) from exc

        orig_blob_id: tuple[int, int] | None = (
            int(dest_blob_st.st_dev),
            int(dest_blob_st.st_ino),
        )
        dest_blob_is_dir = stat.S_ISDIR(dest_blob_st.st_mode)
        if not dest_blob_is_dir:
            return True, orig_blob_id, False, False
        existing_blob_valid, verified_blob_id = self._verify_blob_dir(dest_blob_dir, manifest)
        if existing_blob_valid:
            orig_blob_id = verified_blob_id
        return True, orig_blob_id, True, existing_blob_valid

    @staticmethod
    def _stage_verified_blob_dir(
        *,
        resolved_source: Path,
        source: Path | str,
        is_dir: bool,
        staged_blob_dir: Path,
        manifest: ArtifactManifest,
    ) -> tuple[int, int] | None:
        try:
            staged_blob_dir.mkdir(mode=0o755)
        except OSError as exc:
            raise FabricError(f"Failed to create artifact staging directories: {exc}") from exc
        staged_payload = staged_blob_dir / "payload"
        _stage_artifact_payload(resolved_source, staged_payload, is_dir=is_dir)
        if not verify_artifact_path(staged_payload, manifest):
            raise FabricError(
                f"Staged artifact digest verification failed for {source}",
                hint="Ensure the source artifact is not being modified concurrently.",
            )
        _fsync_dir_strict(staged_blob_dir)
        return _dir_identity(staged_blob_dir)

    def _publish_or_reuse_manifest(
        self,
        staged_manifest_path: Path,
        dest_manifest_path: Path,
        *,
        had_existing_manifest: bool,
        expected_manifest: ArtifactManifest,
    ) -> tuple[ArtifactManifest | None, tuple[int, int] | None]:
        try:
            self._publish_staged_manifest(
                staged_manifest_path,
                dest_manifest_path,
                had_existing_manifest=had_existing_manifest,
            )
        except _ManifestExistsError:
            if had_existing_manifest:
                raise
            existing_manifest, existing_manifest_id = self._verify_matching_manifest(
                dest_manifest_path,
                expected_manifest=expected_manifest,
            )
            if existing_manifest is None or existing_manifest_id is None:
                raise
            return existing_manifest, existing_manifest_id
        return None, None

    @staticmethod
    def _verify_blob_dir(
        blob_dir: Path,
        expected_manifest: ArtifactManifest,
    ) -> tuple[bool, tuple[int, int] | None]:
        """Verify ``blob_dir`` is a real directory whose payload matches ``expected_manifest``."""
        blob_st, blob_err = _probe_path_stat(blob_dir)
        if blob_err is not None or blob_st is None or not stat.S_ISDIR(blob_st.st_mode):
            return False, None
        blob_id = (int(blob_st.st_dev), int(blob_st.st_ino))
        payload = blob_dir / "payload"
        payload_st, payload_err = _probe_path_stat(payload)
        if payload_err is not None or payload_st is None or stat.S_ISLNK(payload_st.st_mode):
            return False, None
        try:
            valid = verify_artifact_path(payload, expected_manifest)
        except (FabricError, OSError, RuntimeError):
            return False, None
        if not valid:
            return False, None
        post_id, post_err = _probe_dir_identity(blob_dir)
        if post_err is not None or post_id != blob_id:
            return False, None
        return True, blob_id

    @staticmethod
    def _verify_matching_manifest(
        manifest_path: Path,
        *,
        expected_manifest: ArtifactManifest,
    ) -> tuple[ArtifactManifest | None, tuple[int, int] | None]:
        """Return ``(manifest, identity)`` iff ``manifest_path`` matches ``expected_manifest``."""
        pre_id, pre_err = _probe_regular_file_identity(manifest_path)
        if pre_err is not None or pre_id is None:
            return None, None
        try:
            raw_bytes = read_bounded_regular_bytes(
                manifest_path, _MAX_MANIFEST_JSON_BYTES, follow_symlinks=False
            )
            decoded = strict_json_loads(raw_bytes.decode("utf-8"))
            parsed = ArtifactManifest.from_dict(decoded)
        except (FabricError, OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return None, None

        if (
            parsed.schema_version != expected_manifest.schema_version
            or parsed.artifact_id != expected_manifest.artifact_id
            or _compute_artifact_id(
                parsed.entries,
                schema_version=parsed.schema_version,
                kind=parsed.kind,
                root_type=parsed.root_type,
            )
            != expected_manifest.artifact_id
            or parsed.kind != expected_manifest.kind
            or parsed.root_type != expected_manifest.root_type
            or parsed.bundle_id != expected_manifest.bundle_id
            or parsed.arch != expected_manifest.arch
            or parsed.total_bytes != expected_manifest.total_bytes
            or parsed.file_count != expected_manifest.file_count
            or parsed.entries != expected_manifest.entries
        ):
            return None, None

        post_id, post_err = _probe_regular_file_identity(manifest_path)
        if post_err is not None or post_id != pre_id:
            return None, None
        return parsed, post_id

    @staticmethod
    def _verify_noreplace_supported(stage_dir: Path) -> None:
        token = secrets.token_hex(6)
        probe_src = stage_dir / f".noreplace-probe-src-{token}"
        probe_dst = stage_dir / f".noreplace-probe-dst-{token}"
        try:
            probe_src.mkdir(mode=0o700)
            noreplace_probe = _try_rename_noreplace(probe_src, probe_dst)
        except OSError as exc:
            raise FabricError(
                f"Failed to probe atomic no-clobber rename support in {stage_dir}: {exc}"
            ) from exc
        finally:
            with contextlib.suppress(OSError):
                if os.path.lexists(probe_src):
                    probe_src.rmdir()
            with contextlib.suppress(OSError):
                if os.path.lexists(probe_dst):
                    probe_dst.rmdir()
        if noreplace_probe is not True:
            raise FabricError(
                "Atomic no-clobber artifact blob publication (RENAME_NOREPLACE) is unavailable "
                "on this platform/filesystem",
                hint="Use a filesystem supporting atomic RENAME_NOREPLACE.",
            )

    def _publish_staged_blob_noreplace(
        self,
        staged_blob_dir: Path,
        dest_blob_dir: Path,
        *,
        expected_manifest: ArtifactManifest | None = None,
    ) -> tuple[bool, tuple[int, int] | None]:
        noreplace = _try_rename_noreplace(staged_blob_dir, dest_blob_dir)
        if noreplace is True:
            fsync_dir(self.blobs_dir)
            return True, None
        if noreplace is False:
            if expected_manifest is not None:
                valid, winning_blob_id = self._verify_blob_dir(dest_blob_dir, expected_manifest)
                if valid and winning_blob_id is not None:
                    return False, winning_blob_id
            raise FabricError(
                f"Concurrent artifact blob creation conflict at {dest_blob_dir}: "
                f"destination already exists"
            )
        raise FabricError(
            "Atomic no-clobber artifact blob publication (RENAME_NOREPLACE) is unavailable "
            "on this platform/filesystem",
            hint="Use a filesystem supporting atomic RENAME_NOREPLACE.",
        )

    def _publish_staged_manifest(
        self,
        staged_manifest_path: Path,
        dest_manifest_path: Path,
        *,
        had_existing_manifest: bool = True,
    ) -> None:
        if had_existing_manifest:
            # Keep the displaced entry at the staging path for the caller to
            # verify, including if publication is interrupted after the syscall.
            if try_atomic_dir_exchange(staged_manifest_path, dest_manifest_path):
                fsync_dir(staged_manifest_path.parent)
                fsync_dir(self.manifests_dir)
                return
            incoming = staged_manifest_path.with_name("incoming.json")
            os.rename(staged_manifest_path, incoming)
            if _try_rename_noreplace(dest_manifest_path, staged_manifest_path) is not True:
                raise FabricError(f"Cannot isolate existing manifest at {dest_manifest_path}")
            fsync_dir(staged_manifest_path.parent)
            staged_manifest_path = incoming
        noreplace = _try_rename_noreplace(staged_manifest_path, dest_manifest_path)
        if noreplace is True:
            fsync_dir(self.manifests_dir)
            return
        if noreplace is False:
            raise _ManifestExistsError(
                f"Concurrent artifact manifest creation conflict at {dest_manifest_path}: "
                f"destination already exists"
            )
        raise FabricError(
            "Atomic no-clobber artifact manifest publication (RENAME_NOREPLACE) is unavailable "
            "on this platform/filesystem",
            hint="Use a filesystem supporting atomic RENAME_NOREPLACE.",
        )

    @staticmethod
    def _verify_published_identities(
        *,
        aid: str,
        dest_blob_dir: Path,
        dest_manifest_path: Path,
        expected_blob_id: tuple[int, int] | None,
        expected_manifest_id: tuple[int, int] | None,
    ) -> None:
        post_blob_st, post_blob_err = _probe_path_stat(dest_blob_dir)
        post_manifest_st, post_manifest_err = _probe_path_stat(dest_manifest_path)
        blob_verified = (
            expected_blob_id is not None
            and post_blob_err is None
            and post_blob_st is not None
            and stat.S_ISDIR(post_blob_st.st_mode)
            and (int(post_blob_st.st_dev), int(post_blob_st.st_ino)) == expected_blob_id
        )
        manifest_verified = (
            expected_manifest_id is not None
            and post_manifest_err is None
            and post_manifest_st is not None
            and stat.S_ISREG(post_manifest_st.st_mode)
            and (int(post_manifest_st.st_dev), int(post_manifest_st.st_ino)) == expected_manifest_id
        )
        if blob_verified and manifest_verified:
            return
        mismatches: list[str] = []
        if not blob_verified:
            if post_blob_err is not None:
                mismatches.append(
                    f"blob directory inspection failed at {dest_blob_dir} ({post_blob_err})"
                )
            elif post_blob_st is None:
                mismatches.append(f"blob directory missing at {dest_blob_dir}")
            else:
                mismatches.append(f"blob directory identity mismatch at {dest_blob_dir}")
        if not manifest_verified:
            if post_manifest_err is not None:
                mismatches.append(
                    f"manifest inspection failed at {dest_manifest_path} ({post_manifest_err})"
                )
            elif post_manifest_st is None:
                mismatches.append(f"manifest missing at {dest_manifest_path}")
            else:
                mismatches.append(f"manifest identity mismatch at {dest_manifest_path}")
        raise FabricError(
            f"Post-publication artifact verification failed for {aid}: " + "; ".join(mismatches)
        )

    @staticmethod
    def _inspect_displaced_manifest_entry(
        path: Path,
        *,
        staged_manifest_id: tuple[int, int] | None,
        orig_manifest_id: tuple[int, int] | None,
        orig_manifest_meta: tuple[int, int, int] | None,
        orig_manifest_is_regular: bool,
    ) -> tuple[bool, bool, OSError | None]:
        displaced_st, displaced_stat_err = _probe_path_stat(path)
        if displaced_stat_err is not None or displaced_st is None:
            return False, False, displaced_stat_err
        displaced_is_reg = stat.S_ISREG(displaced_st.st_mode)
        displaced_is_symlink = stat.S_ISLNK(displaced_st.st_mode)
        displaced_id = (int(displaced_st.st_dev), int(displaced_st.st_ino))
        displaced_reg_id = displaced_id if displaced_is_reg else None
        displaced_size_mtime = (
            int(displaced_st.st_size),
            int(displaced_st.st_mtime_ns),
        )
        # Note: moving an entry across directories via os.rename() updates st_ctime_ns
        # per POSIX, while st_dev, st_ino, st_size, and st_mtime_ns remain invariant.
        matches_staged = staged_manifest_id is not None and displaced_reg_id == staged_manifest_id
        matches_orig = (
            orig_manifest_id is not None
            and (
                orig_manifest_meta is None
                or displaced_size_mtime == (orig_manifest_meta[0], orig_manifest_meta[1])
            )
            and (
                displaced_reg_id == orig_manifest_id
                if orig_manifest_is_regular
                else (displaced_is_symlink and displaced_id == orig_manifest_id)
            )
        )
        return matches_staged, matches_orig, None

    def _handle_unrelated_isolated_manifest(
        self,
        *,
        displaced_live: Path,
        dest_manifest_path: Path,
        stage_dir: Path,
        manifest_backup_path: Path | None,
        displaced_stat_err: OSError | None,
        preserved_paths: list[Path],
        restore_errors: list[str],
    ) -> None:
        if not _path_is_absent(displaced_live) and displaced_live not in preserved_paths:
            preserved_paths.append(displaced_live)
        if (
            manifest_backup_path is not None
            and not _path_is_absent(manifest_backup_path)
            and manifest_backup_path not in preserved_paths
        ):
            preserved_paths.append(manifest_backup_path)

        restored_unrelated = False
        noreplace_unavailable = False
        if displaced_stat_err is None:
            try:
                noreplace_result = _try_rename_noreplace(displaced_live, dest_manifest_path)
                if noreplace_result is True:
                    restored_unrelated = True
                    with contextlib.suppress(OSError):
                        fsync_dir(self.manifests_dir)
                elif noreplace_result is None:
                    noreplace_unavailable = True
            except OSError:
                restored_unrelated = False

        backup_suffix = (
            f"; preserved backup at {manifest_backup_path}"
            if manifest_backup_path is not None
            else ""
        )
        if restored_unrelated:
            if displaced_live in preserved_paths:
                preserved_paths.remove(displaced_live)
            restore_errors.append(
                f"manifest rollback conflict: concurrent replacement at {dest_manifest_path} "
                f"was isolated and restored to {dest_manifest_path}{backup_suffix}"
            )
            return

        with contextlib.suppress(OSError):
            fsync_dir(stage_dir)
        backup_and = (
            f" and backup at {manifest_backup_path}" if manifest_backup_path is not None else ""
        )
        if displaced_stat_err is not None:
            restore_errors.append(
                f"manifest rollback conflict: could not inspect isolated entry at "
                f"{displaced_live} ({displaced_stat_err}); preserved at "
                f"{displaced_live}{backup_and}"
            )
        elif noreplace_unavailable:
            restore_errors.append(
                f"manifest rollback conflict: concurrent replacement at {dest_manifest_path} "
                f"was isolated into staging and atomic no-clobber restoration "
                f"(RENAME_NOREPLACE) is unavailable; preserved at "
                f"{displaced_live}{backup_and}"
            )
        else:
            restore_errors.append(
                f"manifest rollback conflict: concurrent replacement at "
                f"{dest_manifest_path} was isolated into staging; preserved at "
                f"{displaced_live}{backup_and}"
            )

    def _cleanup_isolated_manifest(
        self,
        displaced_live: Path,
        *,
        dest_manifest_path: Path,
        preserved_paths: list[Path],
        restore_errors: list[str],
    ) -> bool:
        try:
            os.unlink(displaced_live)
        except FileNotFoundError:
            if displaced_live in preserved_paths:
                preserved_paths.remove(displaced_live)
            return True
        except OSError as cleanup_exc:
            if _path_is_absent(displaced_live):
                if displaced_live in preserved_paths:
                    preserved_paths.remove(displaced_live)
                return True
            if displaced_live not in preserved_paths:
                preserved_paths.append(displaced_live)
            with contextlib.suppress(OSError):
                fsync_dir(displaced_live.parent)
            restore_errors.append(
                f"manifest rollback cleanup failed at {dest_manifest_path} ({cleanup_exc})"
            )
            return False
        if not _path_is_absent(displaced_live):
            if displaced_live not in preserved_paths:
                preserved_paths.append(displaced_live)
            with contextlib.suppress(OSError):
                fsync_dir(displaced_live.parent)
            restore_errors.append(
                f"manifest rollback cleanup incomplete: isolated entry remains at {displaced_live}"
            )
            return False
        if displaced_live in preserved_paths:
            preserved_paths.remove(displaced_live)
        return True

    def _rollback_manifest(
        self,
        *,
        dest_manifest_path: Path,
        had_existing_manifest: bool,
        orig_manifest_id: tuple[int, int] | None,
        orig_manifest_meta: tuple[int, int, int] | None,
        orig_manifest_is_regular: bool,
        manifest_backup_path: Path | None,
        backup_manifest_id: tuple[int, int] | None,
        staged_manifest_id: tuple[int, int] | None,
        stage_dir: Path,
        preserved_paths: list[Path],
        restore_errors: list[str],
    ) -> bool:
        if had_existing_manifest:
            dest_st, dest_stat_err = _probe_path_stat(dest_manifest_path)
            if dest_stat_err is not None:
                backup_suffix = ""
                if manifest_backup_path is not None and not _path_is_absent(manifest_backup_path):
                    if manifest_backup_path not in preserved_paths:
                        preserved_paths.append(manifest_backup_path)
                    backup_suffix = f"; preserved backup at {manifest_backup_path}"
                restore_errors.append(
                    f"manifest rollback identity check failed at {dest_manifest_path} "
                    f"({dest_stat_err}){backup_suffix}"
                )
                return False

            dest_exists = dest_st is not None
            cur_reg_id = (
                (int(dest_st.st_dev), int(dest_st.st_ino))
                if dest_st is not None and stat.S_ISREG(dest_st.st_mode)
                else None
            )
            cur_is_symlink = dest_st is not None and stat.S_ISLNK(dest_st.st_mode)
            cur_path_id = (
                (int(dest_st.st_dev), int(dest_st.st_ino)) if dest_st is not None else None
            )
            cur_meta = (
                (int(dest_st.st_size), int(dest_st.st_mtime_ns), int(dest_st.st_ctime_ns))
                if dest_st is not None
                else None
            )
            matches_orig = (
                orig_manifest_id is not None
                and (orig_manifest_meta is None or cur_meta == orig_manifest_meta)
                and (
                    cur_reg_id == orig_manifest_id
                    if orig_manifest_is_regular
                    else (cur_is_symlink and cur_path_id == orig_manifest_id)
                )
            )
            if matches_orig:
                return True
            if manifest_backup_path is not None:
                backup_st, backup_stat_err = _probe_path_stat(manifest_backup_path)
                if backup_stat_err is not None:
                    if manifest_backup_path not in preserved_paths:
                        preserved_paths.append(manifest_backup_path)
                    restore_errors.append(
                        f"manifest backup inspection failed at {manifest_backup_path} "
                        f"({backup_stat_err}); preserved backup at {manifest_backup_path}"
                    )
                    return False
                if backup_st is not None:
                    matches_staged = (
                        staged_manifest_id is not None and cur_reg_id == staged_manifest_id
                    )
                    if dest_exists and not (matches_staged or matches_orig):
                        if manifest_backup_path not in preserved_paths:
                            preserved_paths.append(manifest_backup_path)
                        restore_errors.append(
                            f"manifest rollback conflict: unrelated entry at {dest_manifest_path} "
                            f"left untouched; preserved backup at {manifest_backup_path}"
                        )
                        return False

                    # Atomically isolate dest_manifest_path into stage_dir before restoring
                    # backup so a concurrent replacement in the check-then-replace window
                    # is never clobbered.
                    displaced_live = stage_dir / "displaced-manifest.json"
                    live_was_isolated = False
                    displaced_matches_staged = False
                    displaced_cleanup_ok = True
                    if displaced_live not in preserved_paths:
                        preserved_paths.append(displaced_live)
                    try:
                        os.rename(dest_manifest_path, displaced_live)
                        live_was_isolated = True
                    except FileNotFoundError:
                        if displaced_live in preserved_paths and _path_is_absent(displaced_live):
                            preserved_paths.remove(displaced_live)
                        live_was_isolated = False
                    except OSError as isolate_exc:
                        if displaced_live in preserved_paths and _path_is_absent(displaced_live):
                            preserved_paths.remove(displaced_live)
                        if (
                            not _path_is_absent(manifest_backup_path)
                            and manifest_backup_path not in preserved_paths
                        ):
                            preserved_paths.append(manifest_backup_path)
                        restore_errors.append(
                            f"manifest rollback could not isolate live path {dest_manifest_path} "
                            f"({isolate_exc}); preserved backup at {manifest_backup_path}"
                        )
                        return False

                    if live_was_isolated:
                        (
                            displaced_matches_staged,
                            displaced_matches_orig,
                            displaced_stat_err,
                        ) = self._inspect_displaced_manifest_entry(
                            displaced_live,
                            staged_manifest_id=staged_manifest_id,
                            orig_manifest_id=orig_manifest_id,
                            orig_manifest_meta=orig_manifest_meta,
                            orig_manifest_is_regular=orig_manifest_is_regular,
                        )
                        if not (displaced_matches_staged or displaced_matches_orig):
                            self._handle_unrelated_isolated_manifest(
                                displaced_live=displaced_live,
                                dest_manifest_path=dest_manifest_path,
                                stage_dir=stage_dir,
                                manifest_backup_path=manifest_backup_path,
                                displaced_stat_err=displaced_stat_err,
                                preserved_paths=preserved_paths,
                                restore_errors=restore_errors,
                            )
                            return False
                        if displaced_matches_staged:
                            displaced_cleanup_ok = self._cleanup_isolated_manifest(
                                displaced_live,
                                dest_manifest_path=dest_manifest_path,
                                preserved_paths=preserved_paths,
                                restore_errors=restore_errors,
                            )

                    try:
                        noreplace_restore = _try_rename_noreplace(
                            manifest_backup_path, dest_manifest_path
                        )
                        if noreplace_restore is False:
                            if (
                                not _path_is_absent(manifest_backup_path)
                                and manifest_backup_path not in preserved_paths
                            ):
                                preserved_paths.append(manifest_backup_path)
                            if (
                                live_was_isolated
                                and not _path_is_absent(displaced_live)
                                and displaced_live not in preserved_paths
                            ):
                                preserved_paths.append(displaced_live)
                            restore_errors.append(
                                f"manifest rollback conflict: concurrent entry appeared at "
                                f"{dest_manifest_path} before restore; "
                                f"preserved backup at {manifest_backup_path}"
                            )
                            return False
                        if noreplace_restore is None:
                            if (
                                not _path_is_absent(manifest_backup_path)
                                and manifest_backup_path not in preserved_paths
                            ):
                                preserved_paths.append(manifest_backup_path)
                            if (
                                live_was_isolated
                                and not _path_is_absent(displaced_live)
                                and displaced_live not in preserved_paths
                            ):
                                preserved_paths.append(displaced_live)
                            with contextlib.suppress(OSError):
                                fsync_dir(manifest_backup_path.parent)
                                if manifest_backup_path.parent != stage_dir:
                                    fsync_dir(stage_dir)
                            restore_errors.append(
                                f"manifest rollback aborted: atomic no-clobber restoration "
                                f"(RENAME_NOREPLACE) is unavailable for {dest_manifest_path}; "
                                f"preserved backup at {manifest_backup_path}"
                            )
                            return False
                        fsync_dir(self.manifests_dir)
                    except OSError as restore_exc:
                        if (
                            not _path_is_absent(manifest_backup_path)
                            and manifest_backup_path not in preserved_paths
                        ):
                            preserved_paths.append(manifest_backup_path)
                        restore_errors.append(
                            f"manifest restore failed ({restore_exc}); "
                            f"preserved backup at {manifest_backup_path}"
                        )
                        return False
                    restored_st, restored_stat_err = _probe_path_stat(dest_manifest_path)
                    if restored_stat_err is not None:
                        if (
                            not _path_is_absent(manifest_backup_path)
                            and manifest_backup_path not in preserved_paths
                        ):
                            preserved_paths.append(manifest_backup_path)
                        restore_errors.append(
                            f"manifest restore verification failed at {dest_manifest_path} "
                            f"({restored_stat_err})"
                        )
                        return False
                    restored = (
                        backup_manifest_id is not None
                        and restored_st is not None
                        and (
                            manifest_backup_path == stage_dir / "manifest.json"
                            or (
                                stat.S_ISREG(restored_st.st_mode)
                                if orig_manifest_is_regular
                                else stat.S_ISLNK(restored_st.st_mode)
                            )
                        )
                        and (int(restored_st.st_dev), int(restored_st.st_ino)) == backup_manifest_id
                    )
                    if restored:
                        if live_was_isolated and not displaced_matches_staged:
                            displaced_cleanup_ok = self._cleanup_isolated_manifest(
                                displaced_live,
                                dest_manifest_path=dest_manifest_path,
                                preserved_paths=preserved_paths,
                                restore_errors=restore_errors,
                            )
                    else:
                        if (
                            not _path_is_absent(manifest_backup_path)
                            and manifest_backup_path not in preserved_paths
                        ):
                            preserved_paths.append(manifest_backup_path)
                        restore_errors.append(
                            "manifest restore verification failed: destination identity mismatch"
                        )
                    return restored and displaced_cleanup_ok
            if not matches_orig:
                restore_errors.append("manifest backup missing during rollback")
            return matches_orig

        # Fresh put: NEVER unlink dest_manifest_path directly on the live path.
        # Isolate into stage_dir first, verify identity against staged_manifest_id,
        # and only unlink if it matches — restoring or preserving any unrelated entry.
        if staged_manifest_id is None:
            return True
        cur_manifest_id, stat_err = _probe_regular_file_identity(dest_manifest_path)
        if stat_err is not None:
            restore_errors.append(
                f"manifest rollback identity check failed at {dest_manifest_path} ({stat_err})"
            )
            return False
        if cur_manifest_id != staged_manifest_id:
            return True

        displaced_live = stage_dir / "displaced-manifest.json"
        if displaced_live not in preserved_paths:
            preserved_paths.append(displaced_live)
        try:
            os.rename(dest_manifest_path, displaced_live)
        except FileNotFoundError:
            if displaced_live in preserved_paths and _path_is_absent(displaced_live):
                preserved_paths.remove(displaced_live)
            return True
        except OSError as cleanup_exc:
            if displaced_live in preserved_paths and _path_is_absent(displaced_live):
                preserved_paths.remove(displaced_live)
            restore_errors.append(
                f"manifest rollback cleanup failed at {dest_manifest_path} ({cleanup_exc})"
            )
            return False

        (
            displaced_matches_staged,
            _displaced_matches_orig,
            displaced_stat_err,
        ) = self._inspect_displaced_manifest_entry(
            displaced_live,
            staged_manifest_id=staged_manifest_id,
            orig_manifest_id=None,
            orig_manifest_meta=None,
            orig_manifest_is_regular=False,
        )
        if displaced_matches_staged:
            if not self._cleanup_isolated_manifest(
                displaced_live,
                dest_manifest_path=dest_manifest_path,
                preserved_paths=preserved_paths,
                restore_errors=restore_errors,
            ):
                return False
            try:
                fsync_dir(self.manifests_dir)
            except OSError as cleanup_exc:
                restore_errors.append(
                    f"manifest rollback cleanup failed at {dest_manifest_path} ({cleanup_exc})"
                )
                return False
            return True

        self._handle_unrelated_isolated_manifest(
            displaced_live=displaced_live,
            dest_manifest_path=dest_manifest_path,
            stage_dir=stage_dir,
            manifest_backup_path=None,
            displaced_stat_err=displaced_stat_err,
            preserved_paths=preserved_paths,
            restore_errors=restore_errors,
        )
        return False

    @staticmethod
    def _inspect_displaced_blob_entry(
        path: Path,
        *,
        staged_blob_id: tuple[int, int] | None,
        orig_blob_id: tuple[int, int] | None,
        orig_blob_is_dir: bool,
    ) -> tuple[bool, bool, OSError | None]:
        displaced_stat: os.stat_result | None = None
        displaced_stat_err: OSError | None = None
        try:
            displaced_stat = os.lstat(path)
        except OSError as stat_exc:
            displaced_stat_err = stat_exc

        displaced_is_dir = displaced_stat is not None and stat.S_ISDIR(displaced_stat.st_mode)
        displaced_dir_id = (
            (int(displaced_stat.st_dev), int(displaced_stat.st_ino))
            if displaced_stat is not None and displaced_is_dir
            else None
        )
        displaced_matches_staged = staged_blob_id is not None and displaced_dir_id == staged_blob_id
        displaced_matches_orig = orig_blob_id is not None and (
            displaced_dir_id == orig_blob_id
            if orig_blob_is_dir
            else (
                displaced_stat is not None
                and not displaced_is_dir
                and (int(displaced_stat.st_dev), int(displaced_stat.st_ino)) == orig_blob_id
            )
        )
        return displaced_matches_staged, displaced_matches_orig, displaced_stat_err

    def _handle_unrelated_isolated_blob(
        self,
        *,
        displaced_live: Path,
        dest_blob_dir: Path,
        stage_dir: Path,
        active_blob_backup: Path | None,
        displaced_stat_err: OSError | None,
        preserved_paths: list[Path],
        restore_errors: list[str],
    ) -> None:
        if not _path_is_absent(displaced_live) and displaced_live not in preserved_paths:
            preserved_paths.append(displaced_live)
        if (
            active_blob_backup is not None
            and not _path_is_absent(active_blob_backup)
            and active_blob_backup not in preserved_paths
        ):
            preserved_paths.append(active_blob_backup)

        restored_unrelated = False
        noreplace_unavailable = False
        if displaced_stat_err is None:
            try:
                noreplace_result = _try_rename_noreplace(displaced_live, dest_blob_dir)
                if noreplace_result is True:
                    restored_unrelated = True
                    with contextlib.suppress(OSError):
                        fsync_dir(self.blobs_dir)
                elif noreplace_result is None:
                    noreplace_unavailable = True
            except OSError:
                restored_unrelated = False

        backup_suffix = (
            f"; preserved backup at {active_blob_backup}" if active_blob_backup is not None else ""
        )
        if restored_unrelated:
            if displaced_live in preserved_paths:
                preserved_paths.remove(displaced_live)
            restore_errors.append(
                f"blob rollback conflict: concurrent replacement at {dest_blob_dir} "
                f"was isolated and restored to {dest_blob_dir}{backup_suffix}"
            )
            return

        with contextlib.suppress(OSError):
            fsync_dir(stage_dir)
        backup_and = (
            f" and backup at {active_blob_backup}" if active_blob_backup is not None else ""
        )
        if displaced_stat_err is not None:
            restore_errors.append(
                f"blob rollback conflict: could not inspect isolated entry at "
                f"{displaced_live} ({displaced_stat_err}); preserved at "
                f"{displaced_live}{backup_and}"
            )
        elif noreplace_unavailable:
            restore_errors.append(
                f"blob rollback conflict: concurrent replacement at {dest_blob_dir} "
                f"was isolated into staging and atomic no-clobber restoration "
                f"(RENAME_NOREPLACE) is unavailable; preserved at "
                f"{displaced_live}{backup_and}"
            )
        else:
            restore_errors.append(
                f"blob rollback conflict: concurrent replacement at "
                f"{dest_blob_dir} was isolated into staging; preserved at "
                f"{displaced_live}{backup_and}"
            )

    def _cleanup_isolated_staged_blob(
        self,
        displaced_live: Path,
        *,
        preserved_paths: list[Path],
        restore_errors: list[str],
    ) -> bool:
        try:
            _remove_path_strict(displaced_live)
        except OSError as cleanup_exc:
            if _path_is_absent(displaced_live):
                if displaced_live in preserved_paths:
                    preserved_paths.remove(displaced_live)
                return True
            if displaced_live not in preserved_paths:
                preserved_paths.append(displaced_live)
            with contextlib.suppress(OSError):
                fsync_dir(displaced_live.parent)
            restore_errors.append(
                f"blob rollback cleanup failed for {displaced_live} ({cleanup_exc})"
            )
            return False
        if not _path_is_absent(displaced_live):
            if displaced_live not in preserved_paths:
                preserved_paths.append(displaced_live)
            with contextlib.suppress(OSError):
                fsync_dir(displaced_live.parent)
            restore_errors.append(
                f"blob rollback cleanup incomplete: isolated entry remains at {displaced_live}"
            )
            return False
        if displaced_live in preserved_paths:
            preserved_paths.remove(displaced_live)
        return True

    def _rollback_blob_fallback(
        self,
        *,
        dest_blob_dir: Path,
        orig_blob_id: tuple[int, int] | None,
        orig_blob_is_dir: bool,
        active_blob_backup: Path,
        staged_blob_id: tuple[int, int] | None,
        stage_dir: Path,
        preserved_paths: list[Path],
        restore_errors: list[str],
    ) -> bool:
        # Fallback restore path: NEVER delete dest_blob_dir directly on the live path.
        # Atomically isolate whatever currently occupies dest_blob_dir into stage_dir
        # first, then inspect the isolated entry's identity before restoring backup.
        displaced_live = stage_dir / f"rollback-displaced-{secrets.token_hex(6)}"
        live_was_isolated = False
        displaced_matches_orig = False
        if displaced_live not in preserved_paths:
            preserved_paths.append(displaced_live)
        try:
            os.rename(dest_blob_dir, displaced_live)
            live_was_isolated = True
        except FileNotFoundError:
            if displaced_live in preserved_paths and _path_is_absent(displaced_live):
                preserved_paths.remove(displaced_live)
            live_was_isolated = False
        except OSError as isolate_exc:
            if displaced_live in preserved_paths and _path_is_absent(displaced_live):
                preserved_paths.remove(displaced_live)
            if (
                not _path_is_absent(active_blob_backup)
                and active_blob_backup not in preserved_paths
            ):
                preserved_paths.append(active_blob_backup)
            restore_errors.append(
                f"blob rollback could not isolate live path {dest_blob_dir} "
                f"({isolate_exc}); preserved backup at {active_blob_backup}"
            )
            return False

        restore_source = active_blob_backup
        displaced_cleanup_ok = True
        if live_was_isolated:
            (
                displaced_matches_staged,
                displaced_matches_orig,
                displaced_stat_err,
            ) = self._inspect_displaced_blob_entry(
                displaced_live,
                staged_blob_id=staged_blob_id,
                orig_blob_id=orig_blob_id,
                orig_blob_is_dir=orig_blob_is_dir,
            )
            if not (displaced_matches_staged or displaced_matches_orig):
                self._handle_unrelated_isolated_blob(
                    displaced_live=displaced_live,
                    dest_blob_dir=dest_blob_dir,
                    stage_dir=stage_dir,
                    active_blob_backup=active_blob_backup,
                    displaced_stat_err=displaced_stat_err,
                    preserved_paths=preserved_paths,
                    restore_errors=restore_errors,
                )
                return False

            if displaced_matches_staged:
                displaced_cleanup_ok = self._cleanup_isolated_staged_blob(
                    displaced_live,
                    preserved_paths=preserved_paths,
                    restore_errors=restore_errors,
                )
            elif displaced_matches_orig and _path_is_absent(active_blob_backup):
                restore_source = displaced_live
            else:
                if displaced_live in preserved_paths:
                    preserved_paths.remove(displaced_live)

        try:
            noreplace_restore = _try_rename_noreplace(restore_source, dest_blob_dir)
            if noreplace_restore is False:
                if not _path_is_absent(restore_source) and restore_source not in preserved_paths:
                    preserved_paths.append(restore_source)
                if (
                    live_was_isolated
                    and not _path_is_absent(displaced_live)
                    and displaced_live not in preserved_paths
                ):
                    preserved_paths.append(displaced_live)
                restore_errors.append(
                    f"blob rollback conflict: concurrent entry appeared at {dest_blob_dir} "
                    f"before restore; preserved backup at {restore_source}"
                )
                return False
            if noreplace_restore is None:
                if not _path_is_absent(restore_source) and restore_source not in preserved_paths:
                    preserved_paths.append(restore_source)
                if (
                    live_was_isolated
                    and not _path_is_absent(displaced_live)
                    and displaced_live not in preserved_paths
                ):
                    preserved_paths.append(displaced_live)
                with contextlib.suppress(OSError):
                    fsync_dir(restore_source.parent)
                    if restore_source.parent != stage_dir:
                        fsync_dir(stage_dir)
                extra_displaced = (
                    f" and isolated entry at {displaced_live}"
                    if (
                        live_was_isolated
                        and displaced_live != restore_source
                        and not _path_is_absent(displaced_live)
                    )
                    else ""
                )
                restore_errors.append(
                    f"blob rollback aborted: atomic no-clobber restoration "
                    f"(RENAME_NOREPLACE) is unavailable for {dest_blob_dir}; "
                    f"preserved backup at {restore_source}{extra_displaced}"
                )
                return False
            fsync_dir(self.blobs_dir)
        except OSError as restore_exc:
            if not _path_is_absent(restore_source) and restore_source not in preserved_paths:
                preserved_paths.append(restore_source)
            restore_errors.append(
                f"blob restore failed ({restore_exc}); preserved backup at {restore_source}"
            )
            return False

        restored_st, restored_stat_err = _probe_path_stat(dest_blob_dir)
        if restored_stat_err is not None:
            if not _path_is_absent(restore_source) and restore_source not in preserved_paths:
                preserved_paths.append(restore_source)
            restore_errors.append(
                f"blob restore verification failed at {dest_blob_dir} ({restored_stat_err})"
            )
            return False
        restored = (
            orig_blob_id is not None
            and restored_st is not None
            and stat.S_ISDIR(restored_st.st_mode) == orig_blob_is_dir
            and (int(restored_st.st_dev), int(restored_st.st_ino)) == orig_blob_id
        )
        if restored:
            if restore_source in preserved_paths and _path_is_absent(restore_source):
                preserved_paths.remove(restore_source)
        else:
            if not _path_is_absent(restore_source) and restore_source not in preserved_paths:
                preserved_paths.append(restore_source)
            restore_errors.append("blob restore verification failed: destination identity mismatch")
        return restored and displaced_cleanup_ok

    def _rollback_fresh_blob(
        self,
        *,
        dest_blob_dir: Path,
        staged_blob_id: tuple[int, int] | None,
        stage_dir: Path,
        preserved_paths: list[Path],
        restore_errors: list[str],
    ) -> bool:
        # Fresh put: ONLY remove dest_blob_dir if it is a directory with
        # the exact (st_dev, st_ino) staged by THIS transaction. Never delete
        # dest_blob_dir directly on the live path — isolate into stage_dir first.
        if staged_blob_id is None:
            return True
        cur_blob_id, stat_err = _probe_dir_identity(dest_blob_dir)
        if stat_err is not None:
            restore_errors.append(
                f"blob rollback identity check failed at {dest_blob_dir} ({stat_err})"
            )
            return False
        if cur_blob_id != staged_blob_id:
            return True

        displaced_live = stage_dir / f"rollback-displaced-{secrets.token_hex(6)}"
        if displaced_live not in preserved_paths:
            preserved_paths.append(displaced_live)
        try:
            os.rename(dest_blob_dir, displaced_live)
        except FileNotFoundError:
            if displaced_live in preserved_paths and _path_is_absent(displaced_live):
                preserved_paths.remove(displaced_live)
            return True
        except OSError as cleanup_exc:
            if displaced_live in preserved_paths and _path_is_absent(displaced_live):
                preserved_paths.remove(displaced_live)
            restore_errors.append(
                f"blob rollback cleanup failed at {dest_blob_dir} ({cleanup_exc})"
            )
            return False

        (
            displaced_matches_staged,
            _displaced_matches_orig,
            displaced_stat_err,
        ) = self._inspect_displaced_blob_entry(
            displaced_live,
            staged_blob_id=staged_blob_id,
            orig_blob_id=None,
            orig_blob_is_dir=False,
        )
        if displaced_matches_staged:
            if not self._cleanup_isolated_staged_blob(
                displaced_live,
                preserved_paths=preserved_paths,
                restore_errors=restore_errors,
            ):
                return False
            try:
                fsync_dir(self.blobs_dir)
            except OSError as cleanup_exc:
                restore_errors.append(f"blob rollback fsync failed ({cleanup_exc})")
                return False
            return True

        self._handle_unrelated_isolated_blob(
            displaced_live=displaced_live,
            dest_blob_dir=dest_blob_dir,
            stage_dir=stage_dir,
            active_blob_backup=None,
            displaced_stat_err=displaced_stat_err,
            preserved_paths=preserved_paths,
            restore_errors=restore_errors,
        )
        return False

    def _rollback_blob(
        self,
        *,
        dest_blob_dir: Path,
        had_existing_blob: bool,
        orig_blob_id: tuple[int, int] | None,
        orig_blob_is_dir: bool,
        active_blob_backup: Path | None,
        blob_exchanged: bool,
        staged_blob_id: tuple[int, int] | None,
        stage_dir: Path,
        forward_displaced: bool,
        preserved_paths: list[Path],
        restore_errors: list[str],
    ) -> bool:
        if not had_existing_blob:
            return self._rollback_fresh_blob(
                dest_blob_dir=dest_blob_dir,
                staged_blob_id=staged_blob_id,
                stage_dir=stage_dir,
                preserved_paths=preserved_paths,
                restore_errors=restore_errors,
            )

        dest_st, dest_stat_err = _probe_path_stat(dest_blob_dir)
        if dest_stat_err is not None:
            backup_suffix = ""
            if active_blob_backup is not None:
                if active_blob_backup not in preserved_paths:
                    preserved_paths.append(active_blob_backup)
                backup_suffix = f"; preserved backup at {active_blob_backup}"
            restore_errors.append(
                f"blob rollback identity check failed at {dest_blob_dir} "
                f"({dest_stat_err}){backup_suffix}"
            )
            return False

        dest_exists = dest_st is not None
        dest_is_dir = dest_st is not None and stat.S_ISDIR(dest_st.st_mode)
        cur_dir_id = (
            (int(dest_st.st_dev), int(dest_st.st_ino))
            if dest_st is not None and dest_is_dir
            else None
        )
        matches_orig = (
            orig_blob_id is not None
            and dest_st is not None
            and dest_is_dir == orig_blob_is_dir
            and (int(dest_st.st_dev), int(dest_st.st_ino)) == orig_blob_id
        )
        if active_blob_backup is None:
            if forward_displaced:
                restore_errors.append(
                    f"blob rollback skipped: forward replacement at {dest_blob_dir} "
                    f"displaced an unrelated entry instead of original blob"
                )
                return False
            if not matches_orig:
                restore_errors.append("blob backup missing during rollback")
            return matches_orig

        matches_staged = staged_blob_id is not None and cur_dir_id == staged_blob_id
        if dest_exists and not (matches_staged or matches_orig):
            if active_blob_backup not in preserved_paths:
                preserved_paths.append(active_blob_backup)
            restore_errors.append(
                f"blob rollback conflict: unrelated entry at {dest_blob_dir} left untouched; "
                f"preserved backup at {active_blob_backup}"
            )
            return False

        exchanged_back = False
        if (
            blob_exchanged
            and dest_exists
            and (matches_staged or matches_orig)
            and cur_dir_id is not None
            and _is_real_dir(active_blob_backup)
        ):
            exchanged_back = try_atomic_dir_exchange(active_blob_backup, dest_blob_dir)
        if exchanged_back:
            (
                displaced_matches_staged,
                displaced_matches_orig,
                displaced_stat_err,
            ) = self._inspect_displaced_blob_entry(
                active_blob_backup,
                staged_blob_id=staged_blob_id,
                orig_blob_id=orig_blob_id,
                orig_blob_is_dir=orig_blob_is_dir,
            )
            displaced_conflict = not (displaced_matches_staged or displaced_matches_orig)
            if displaced_conflict:
                if active_blob_backup not in preserved_paths:
                    preserved_paths.append(active_blob_backup)
                if displaced_stat_err is not None:
                    restore_errors.append(
                        f"blob rollback exchange conflict: could not inspect displaced "
                        f"entry at {active_blob_backup} ({displaced_stat_err}); "
                        f"preserved staging path at {active_blob_backup}"
                    )
                else:
                    restore_errors.append(
                        f"blob rollback exchange conflict: concurrent replacement at "
                        f"{dest_blob_dir} was displaced during exchange; "
                        f"preserved at {active_blob_backup}"
                    )

            try:
                fsync_dir(self.blobs_dir)
                if displaced_conflict:
                    fsync_dir(active_blob_backup.parent)
            except OSError as restore_exc:
                restore_errors.append(f"blob restore fsync failed ({restore_exc})")
                return False

            restored_st, restored_stat_err = _probe_path_stat(dest_blob_dir)
            if restored_stat_err is not None:
                restore_errors.append(
                    f"blob restore verification failed at {dest_blob_dir} ({restored_stat_err})"
                )
                return False
            restored = (
                orig_blob_id is not None
                and restored_st is not None
                and stat.S_ISDIR(restored_st.st_mode) == orig_blob_is_dir
                and (int(restored_st.st_dev), int(restored_st.st_ino)) == orig_blob_id
            )
            if not restored:
                restore_errors.append(
                    "blob restore verification failed: destination identity mismatch"
                )
            return restored and not displaced_conflict

        return self._rollback_blob_fallback(
            dest_blob_dir=dest_blob_dir,
            orig_blob_id=orig_blob_id,
            orig_blob_is_dir=orig_blob_is_dir,
            active_blob_backup=active_blob_backup,
            staged_blob_id=staged_blob_id,
            stage_dir=stage_dir,
            preserved_paths=preserved_paths,
            restore_errors=restore_errors,
        )

    def list_manifests(self) -> list[ArtifactManifest]:
        """List stored manifests, sorted newest-first with deterministic artifact_id tiebreak."""
        self._resolve_contained_dir(self.manifests_dir, label="manifests")
        if not os.path.lexists(self.manifests_dir):
            return []
        try:
            dir_entries = sorted(os.listdir(self.manifests_dir))
        except OSError as exc:
            raise FabricError(
                f"Failed to list artifact manifests in {self.manifests_dir}: {exc}"
            ) from exc

        manifests: list[ArtifactManifest] = []
        for filename in dir_entries:
            if not filename.endswith(".json"):
                continue
            stem = filename[:-5]
            if not _SHA256_HEX_RE.match(stem):
                continue
            manifests.append(self.get_manifest(stem))
        manifests.sort(key=_manifest_sort_key, reverse=True)
        return manifests

    def delete(self, artifact_id: str) -> bool:
        """Delete an artifact's manifest and blob directory. Return True if anything was removed."""
        aid = _validate_artifact_id(artifact_id)
        if not self.root.exists():
            return False
        mpath = self._manifest_path(aid)
        blob_dir = self._blob_dir(aid)
        with _store_advisory_lock(self.root):
            existed = os.path.lexists(mpath) or os.path.lexists(blob_dir)
            if not existed:
                return False
            try:
                if os.path.lexists(mpath):
                    mpath.unlink(missing_ok=True)
                    fsync_dir(self.manifests_dir)
            except OSError as exc:
                raise FabricError(f"Failed to delete artifact manifest for {aid}: {exc}") from exc
            if os.path.lexists(blob_dir):
                _make_tree_writable(blob_dir)
                try:
                    if blob_dir.is_symlink() or not blob_dir.is_dir():
                        blob_dir.unlink(missing_ok=True)
                    else:
                        shutil.rmtree(blob_dir)
                    fsync_dir(self.blobs_dir)
                except OSError as exc:
                    raise FabricError(f"Failed to delete artifact blob for {aid}: {exc}") from exc
            return True


def inspect_app_bundle_id(bundle_path: Path) -> str | None:
    """Safely inspect ``Info.plist`` inside a directory bundle and return ``CFBundleIdentifier``."""
    try:
        resolved = bundle_path.resolve(strict=True)
    except OSError:
        return None
    if not resolved.is_dir():
        return None
    bundle_id, _arch = _inspect_app_bundle_metadata(resolved)
    return bundle_id


__all__ = [
    "ARTIFACT_DIGEST_VERSION",
    "ARTIFACT_SCHEMA_VERSION",
    "MAX_ARTIFACT_FILES",
    "MAX_ARTIFACT_TOTAL_BYTES",
    "ArtifactStore",
    "fingerprint_artifact",
    "inspect_app_bundle_id",
    "verify_artifact_path",
]
