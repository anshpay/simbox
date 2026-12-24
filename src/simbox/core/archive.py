"""Hardened tar.gz extraction and SHA-256 checksum parsing/verification."""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from pathlib import Path, PurePosixPath

from simbox.errors import ChecksumMismatchError, EngineInstallError, UnsafeArchiveError

MAX_ARCHIVE_MEMBERS = 20_000
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB
SHA256_CHUNK_SIZE = 1024 * 1024  # 1 MiB
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")


def parse_sha256sums(text: str) -> dict[str, str]:
    """Parse standard SHA256SUMS lines (`sha256  file` or `sha256 *file`) into {filename: hex}."""
    checksums: dict[str, str] = {}
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise EngineInstallError(f"Malformed SHA256SUMS entry on line {line_no}: {raw_line!r}")
        digest, raw_name = parts[0], parts[1].strip()
        if not _HEX64_RE.match(digest):
            raise EngineInstallError(
                f"Invalid SHA-256 digest on line {line_no}: {digest!r} (expected 64 hex chars)"
            )
        filename = raw_name.removeprefix("*").removeprefix("./").strip()
        if not filename:
            raise EngineInstallError(f"Empty filename in SHA256SUMS on line {line_no}")
        lowered = digest.lower()
        existing = checksums.get(filename)
        if existing is not None and existing != lowered:
            raise EngineInstallError(f"Conflicting SHA-256 entries for {filename!r} in SHA256SUMS")
        checksums[filename] = lowered

    if not checksums:
        raise EngineInstallError("SHA256SUMS file contained no valid checksum entries")
    return checksums


def verify_sha256(file_path: Path, expected_hex: str) -> str:
    """Stream file_path in 1 MiB chunks and verify its SHA-256 digest strictly."""
    if not _HEX64_RE.match(expected_hex):
        raise EngineInstallError(
            f"Expected SHA-256 checksum is malformed: {expected_hex!r} (need 64 hex chars)"
        )
    expected = expected_hex.lower()
    hasher = hashlib.sha256()
    with file_path.open("rb") as handle:
        while chunk := handle.read(SHA256_CHUNK_SIZE):
            hasher.update(chunk)
    actual = hasher.hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise ChecksumMismatchError(
            f"SHA-256 mismatch for {file_path.name}: expected {expected}, got {actual}",
            expected=expected,
            actual=actual,
            path=file_path,
            hint="Re-download the release archive or check upstream SHA256SUMS.",
        )
    return actual


def _validate_archive_member_path(name: str, *, label: str) -> PurePosixPath:
    if not name or "\x00" in name:
        raise UnsafeArchiveError(f"Archive {label} is empty or contains NUL bytes: {name!r}")
    if "\\" in name:
        raise UnsafeArchiveError(
            f"Archive {label} contains disallowed backslash character: {name!r}"
        )
    if name.startswith("/"):
        raise UnsafeArchiveError(f"Archive {label} uses an absolute path: {name!r}")
    posix = PurePosixPath(name)
    if ".." in posix.parts:
        raise UnsafeArchiveError(f"Archive {label} contains parent traversal '..': {name!r}")
    return posix


def _resolve_virtual_path(
    dest_root: Path,
    rel_path: PurePosixPath,
    symlinks: dict[Path, Path],
) -> Path:
    """Resolve rel_path against dest_root while tracking archive-internal symlinks."""
    current = dest_root
    for part in rel_path.parts:
        current = (current / part).resolve(strict=False)
        if current in symlinks:
            current = symlinks[current]
        if not current.is_relative_to(dest_root):
            raise UnsafeArchiveError(
                f"Archive entry {rel_path.as_posix()!r} escapes destination directory"
            )
    return current


def _verify_extracted_symlinks(dest_root: Path) -> None:
    """Walk extracted tree without following symlinks and verify every symlink stays inside root."""
    for walk_root, dirnames, filenames in os.walk(dest_root, followlinks=False):
        root_path = Path(walk_root)
        for entry_name in (*dirnames, *filenames):
            entry_path = root_path / entry_name
            if not entry_path.is_symlink():
                continue
            try:
                resolved = entry_path.resolve(strict=False)
            except (OSError, RuntimeError) as exc:
                raise UnsafeArchiveError(
                    f"Extracted symlink {entry_path} could not be safely resolved: {exc}"
                ) from exc
            if not resolved.is_relative_to(dest_root):
                raise UnsafeArchiveError(
                    f"Extracted symlink {entry_path} resolves outside destination directory"
                )


def safe_extract_tar_gz(
    archive_path: Path,
    dest_dir: Path,
    *,
    max_members: int | None = None,
    max_uncompressed_bytes: int | None = None,
) -> Path:
    """Safely extract a .tar.gz archive, blocking tar-slip, special nodes, bombs, and escapes."""
    import tarfile

    effective_max_members = MAX_ARCHIVE_MEMBERS if max_members is None else max_members
    effective_max_bytes = (
        MAX_ARCHIVE_UNCOMPRESSED_BYTES if max_uncompressed_bytes is None else max_uncompressed_bytes
    )

    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_root = dest_dir.resolve()

    try:
        with tarfile.open(archive_path, mode="r:gz") as tf:
            members = tf.getmembers()
            if len(members) > effective_max_members:
                raise UnsafeArchiveError(
                    f"Archive contains {len(members)} members, exceeding limit of "
                    f"{effective_max_members}"
                )

            symlinks: dict[Path, Path] = {}
            seen_paths: set[PurePosixPath] = set()
            seen_targets: set[Path] = set()
            safe_members: list[tarfile.TarInfo] = []
            total_uncompressed_bytes = 0

            for member in members:
                if member.isdev():
                    raise UnsafeArchiveError(
                        f"Archive member {member.name!r} is a disallowed special device/FIFO node"
                    )
                if not (member.isreg() or member.isdir() or member.issym() or member.islnk()):
                    raise UnsafeArchiveError(
                        f"Archive member {member.name!r} has unsupported tar entry type "
                        f"{member.type!r}"
                    )
                if member.size < 0:
                    raise UnsafeArchiveError(
                        f"Archive member {member.name!r} has negative size {member.size}"
                    )
                total_uncompressed_bytes += member.size
                if total_uncompressed_bytes > effective_max_bytes:
                    raise UnsafeArchiveError(
                        f"Archive uncompressed size exceeds limit of {effective_max_bytes} bytes"
                    )

                rel_posix = _validate_archive_member_path(member.name, label="member path")
                if not rel_posix.parts:
                    if not member.isdir():
                        raise UnsafeArchiveError(
                            f"Archive member {member.name!r} targets archive root "
                            "and is not a directory"
                        )
                    continue

                if rel_posix in seen_paths:
                    raise UnsafeArchiveError(
                        f"Archive contains duplicate member path: {rel_posix.as_posix()!r}"
                    )
                seen_paths.add(rel_posix)

                resolved_parent = _resolve_virtual_path(dest_root, rel_posix.parent, symlinks)
                target = (resolved_parent / rel_posix.name).resolve(strict=False)
                if not target.is_relative_to(dest_root):
                    raise UnsafeArchiveError(
                        f"Archive member {member.name!r} resolves outside destination directory"
                    )
                if target in seen_targets:
                    raise UnsafeArchiveError(
                        f"Archive contains duplicate resolved path: {rel_posix.as_posix()!r}"
                    )
                seen_targets.add(target)

                if member.issym():
                    linkname = member.linkname
                    if "\\" in linkname:
                        raise UnsafeArchiveError(
                            f"Archive symlink {member.name!r} contains disallowed backslash "
                            f"in target {linkname!r}"
                        )
                    if not linkname or "\x00" in linkname or linkname.startswith("/"):
                        raise UnsafeArchiveError(
                            f"Archive symlink {member.name!r} has unsafe target {linkname!r}"
                        )
                    link_target = (resolved_parent / linkname).resolve(strict=False)
                    if not link_target.is_relative_to(dest_root):
                        raise UnsafeArchiveError(
                            f"Archive symlink {member.name!r} -> {linkname!r} escapes destination"
                        )
                    symlinks[target] = link_target

                elif member.islnk():
                    link_posix = _validate_archive_member_path(
                        member.linkname, label=f"hardlink target for {member.name!r}"
                    )
                    _resolve_virtual_path(dest_root, link_posix, symlinks)

                safe_members.append(member)

            tf.extractall(path=dest_root, members=safe_members, filter="data")
            _verify_extracted_symlinks(dest_root)
    except tarfile.FilterError as exc:
        raise UnsafeArchiveError(f"Tar safety filter rejected archive: {exc}") from exc
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise EngineInstallError(f"Failed to extract archive {archive_path}: {exc}") from exc

    return dest_root
