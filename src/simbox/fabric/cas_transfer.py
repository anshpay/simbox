"""Hardened streaming CAS tar.gz packaging, verification, and materialization for Simbox Fabric."""

from __future__ import annotations

import contextlib
import gzip
import io
import json
import os
import re
import secrets
import shutil
import stat
import tarfile
import tempfile
import zlib
from pathlib import Path
from typing import Any, BinaryIO

from simbox.core.fs import fsync_dir, remove_path_force
from simbox.core.validate import has_control_chars, has_surrogates, strict_json_loads
from simbox.errors import DiskSpaceError, FabricError
from simbox.fabric.artifacts import (
    ArtifactStore,
    fingerprint_artifact,
    verify_artifact_path,
)
from simbox.fabric.models import ArtifactManifest

MAX_CAS_WIRE_BYTES = 256 * 1024 * 1024  # 256 MiB compressed wire cap
MAX_CAS_UNCOMPRESSED_BYTES = 512 * 1024 * 1024  # 512 MiB expanded staging cap
MAX_CAS_MANIFEST_BYTES = 4 * 1024 * 1024  # 4 MiB manifest JSON cap
MAX_CAS_MEMBERS = 50_000
_STREAM_CHUNK_BYTES = 64 * 1024
_MAX_SYMLINK_HOPS = 40
_MAX_ARTIFACT_NAME_LEN = 255
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)


class ArtifactTransferLimit(FabricError):
    """This artifact cannot fit in the mesh archive format."""


class ArtifactUnavailable(FabricError):
    """The local CAS entry is missing or failed verification."""


class _BoundedWriteStream(io.RawIOBase):
    """Fail-closed write wrapper aborting as soon as compressed bytes exceed ``max_bytes``."""

    def __init__(self, inner: BinaryIO, max_bytes: int) -> None:
        self._inner = inner
        self._max_bytes = max_bytes
        self.written = 0

    def writable(self) -> bool:
        return True

    def write(self, b: Any) -> int:
        view = memoryview(b)
        if self.written + len(view) > self._max_bytes:
            raise ArtifactTransferLimit(
                f"Packed CAS archive exceeds {self._max_bytes} byte wire limit",
                hint="Reduce artifact bundle size before remote mesh transfer.",
            )
        n = self._inner.write(view)
        self.written += n
        return n

    def flush(self) -> None:
        if not self.closed and not getattr(self._inner, "closed", False):
            self._inner.flush()

    def close(self) -> None:
        if not self.closed:
            if not getattr(self._inner, "closed", False):
                self._inner.flush()
            super().close()


class _BoundedDecompressedStream(io.RawIOBase):
    """Fail-closed read wrapper bounding total decompressed tar bytes (headers + payloads)."""

    def __init__(self, inner: Any, max_bytes: int) -> None:
        self._inner = inner
        self._max_bytes = max_bytes
        self.total_read = 0

    def readable(self) -> bool:
        return True

    def flush(self) -> None:
        return None

    def close(self) -> None:
        if not self.closed:
            super().close()

    def read(self, size: int = -1) -> bytes:
        to_read = (
            _STREAM_CHUNK_BYTES if size is None or size < 0 else min(size, _STREAM_CHUNK_BYTES)
        )
        chunk = bytes(self._inner.read(to_read))
        if chunk:
            self.total_read += len(chunk)
            if self.total_read > self._max_bytes:
                raise FabricError(
                    f"CAS archive decompressed stream exceeds {self._max_bytes} byte limit"
                )
        return chunk

    def readinto(self, b: Any) -> int:
        mv = memoryview(b)
        chunk = self.read(len(mv))
        n = len(chunk)
        mv[:n] = chunk
        return n


def _restore_writable_tree_for_cleanup(root: Path) -> None:
    """Restore owner rwx top-down on non-symlink dirs so read-only staging trees delete cleanly."""
    if not os.path.lexists(root) or root.is_symlink():
        return
    if os.path.isdir(root):
        with contextlib.suppress(OSError):
            os.chmod(root, 0o700)
    for dirpath, dirnames, _filenames in os.walk(root, topdown=True, followlinks=False):
        cur = Path(dirpath)
        for dname in dirnames:
            dpath = cur / dname
            with contextlib.suppress(OSError):
                if not stat.S_ISLNK(os.lstat(dpath).st_mode):
                    os.chmod(dpath, 0o700)


def validate_cas_artifact_id(artifact_id: object) -> str:
    """Validate a 64-character lowercase hex SHA-256 artifact identifier."""
    if not isinstance(artifact_id, str) or not _SHA256_HEX_RE.match(artifact_id):
        raise FabricError(
            f"Invalid artifact_id {artifact_id!r}: expected 64-character lowercase hex SHA-256"
        )
    return artifact_id


def validate_safe_artifact_filename(name: object, *, field_name: str = "artifact_name") -> str:
    """Validate a single-segment artifact basename matching ``ArtifactStore`` rules."""
    if not isinstance(name, str) or not name:
        raise FabricError(f"{field_name} must be a non-empty string")
    if (
        len(name) > _MAX_ARTIFACT_NAME_LEN
        or name != name.strip()
        or name.startswith("-")
        or name in (".", "..")
        or "/" in name
        or "\\" in name
        or ".." in name
        or "\x00" in name
        or has_control_chars(name)
        or has_surrogates(name)
    ):
        raise FabricError(f"Invalid {field_name} {name!r}: expected a safe single-segment filename")
    return name


def _normalize_tar_path(raw_name: str) -> str:
    if (
        not raw_name
        or "\x00" in raw_name
        or has_control_chars(raw_name)
        or has_surrogates(raw_name)
    ):
        raise FabricError(f"Unsafe tar member name {raw_name!r}")
    if "\\" in raw_name or raw_name.startswith("/"):
        raise FabricError(f"Unsafe tar member path {raw_name!r}")
    cleaned = raw_name
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.rstrip("/")
    if not cleaned or cleaned == ".":
        raise FabricError(f"Disallowed root tar member path {raw_name!r}")
    parts = cleaned.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise FabricError(f"Path traversal in tar member {raw_name!r}")
    return cleaned


def _validate_basic_symlink_target(link_rel_path: str, raw_target: str) -> None:
    """Reject absolute, backslash, or control-char symlink targets before tree validation."""
    if (
        not raw_target
        or raw_target.startswith("/")
        or "\\" in raw_target
        or "\x00" in raw_target
        or has_control_chars(raw_target)
        or has_surrogates(raw_target)
    ):
        raise FabricError(f"Unsafe symlink target {raw_target!r} at {link_rel_path!r}")


def _resolve_symlink_components_contained(
    start_dir: Path, raw_target: str, *, resolved_root: Path, entry: Path, hops: list[int]
) -> Path:
    """Resolve ``raw_target`` component-by-component following intermediate symlinks inside root."""
    cur = start_dir
    for part in raw_target.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if cur == resolved_root:
                raise FabricError(f"Symlink {entry} -> {raw_target!r} escapes CAS payload root")
            cur = cur.parent
            continue
        cur = cur / part
        if not cur.is_relative_to(resolved_root):
            raise FabricError(f"Symlink {entry} -> {raw_target!r} escapes CAS payload root")
        if os.path.lexists(cur) and stat.S_ISLNK(os.lstat(cur).st_mode):
            hops[0] += 1
            if hops[0] > _MAX_SYMLINK_HOPS:
                raise FabricError(f"Symlink loop detected in CAS artifact at {entry}")
            nested_raw = os.readlink(cur)
            if not nested_raw or nested_raw.startswith("/") or "\\" in nested_raw:
                raise FabricError(f"Unsafe symlink target {nested_raw!r} at {cur}")
            cur = _resolve_symlink_components_contained(
                cur.parent,
                nested_raw,
                resolved_root=resolved_root,
                entry=entry,
                hops=hops,
            )
    return cur


def _verify_symlink_tree_contained(root_dir: Path) -> None:
    """Walk ``root_dir`` without following symlinks and verify every symlink resolves inside."""
    resolved_root = root_dir.resolve(strict=True)
    for dirpath, dirnames, filenames in os.walk(root_dir, topdown=True, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur_dir = Path(dirpath)
        for name in (*dirnames, *filenames):
            entry = cur_dir / name
            st = os.lstat(entry)
            if not stat.S_ISLNK(st.st_mode):
                continue
            raw = os.readlink(entry)
            if not raw or raw.startswith("/") or "\\" in raw:
                raise FabricError(f"Unsafe symlink target {raw!r} at {entry}")
            rel_base = entry.parent.resolve(strict=True)
            if not rel_base.is_relative_to(resolved_root):
                raise FabricError(f"Symlink base escapes CAS root at {entry}")
            _resolve_symlink_components_contained(
                rel_base, raw, resolved_root=resolved_root, entry=entry, hops=[1]
            )


def _check_disk_headroom(target_dir: Path, required_bytes: int) -> None:
    try:
        usage = shutil.disk_usage(target_dir)
    except OSError as exc:
        raise FabricError(f"Failed checking disk space for {target_dir}: {exc}") from exc
    if usage.free < required_bytes:
        raise DiskSpaceError(
            f"Insufficient disk space in {target_dir} "
            f"(free={usage.free} bytes, required={required_bytes} bytes)",
            hint="Free disk space under SIMBOX_HOME before transferring artifacts.",
        )


def _deterministic_tarinfo(name: str, *, mode: int, size: int = 0) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name=name)
    info.uid = 0
    info.gid = 0
    info.uname = ""
    info.gname = ""
    info.mtime = 0
    info.mode = mode & 0o777
    info.size = size
    return info


def pack_artifact_archive(
    store: ArtifactStore,
    artifact_id: str,
    dest_path: Path | str,
    *,
    max_wire_bytes: int = MAX_CAS_WIRE_BYTES,
) -> Path:
    """Deterministically pack a verified CAS entry (``manifest.json`` + ``payload``) to tar.gz.

    Preserves single-file original filenames (under ``payload/<orig_name>``), contained
    relative symlinks, and exact POSIX permission bits (``mode & 0o777``) so remote
    unpacking reproduces the exact ``artifact_id``.
    """
    aid = validate_cas_artifact_id(artifact_id)
    try:
        manifest = store.verified_manifest(aid)
    except FabricError as exc:
        raise ArtifactUnavailable(exc.message, hint=exc.hint) from exc
    if manifest.total_bytes > MAX_CAS_UNCOMPRESSED_BYTES:
        raise ArtifactTransferLimit(
            f"Artifact {aid} expanded size ({manifest.total_bytes} bytes) exceeds "
            f"{MAX_CAS_UNCOMPRESSED_BYTES} byte transfer limit"
        )
    if len(manifest.entries) + 2 > MAX_CAS_MEMBERS:
        raise ArtifactTransferLimit(
            f"Artifact {aid} member count ({len(manifest.entries)}) exceeds "
            f"{MAX_CAS_MEMBERS} transfer limit"
        )
    payload_path = store.payload_path(aid)
    if manifest.root_type != "file":
        _verify_symlink_tree_contained(payload_path)
    dest = Path(dest_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest.parent / f".cas-pack-{secrets.token_hex(8)}.tar.gz"

    manifest_bytes = (
        json.dumps(manifest.to_dict(), indent=2, sort_keys=True, allow_nan=False) + "\n"
    ).encode("utf-8")
    if len(manifest_bytes) > MAX_CAS_MANIFEST_BYTES:
        raise ArtifactTransferLimit(
            f"Artifact manifest exceeds {MAX_CAS_MANIFEST_BYTES} byte transfer cap"
        )

    try:
        with tmp_path.open("wb") as raw_fh:
            with (
                _BoundedWriteStream(raw_fh, max_wire_bytes) as bounded_out,
                gzip.GzipFile(filename="", mode="wb", fileobj=bounded_out, mtime=0) as gz,
                tarfile.open(fileobj=gz, mode="w") as tar,
            ):
                m_info = _deterministic_tarinfo(
                    "manifest.json", mode=0o644, size=len(manifest_bytes)
                )
                tar.addfile(m_info, io.BytesIO(manifest_bytes))

                if manifest.root_type == "file":
                    if not manifest.entries:
                        raise FabricError(f"Single-file manifest {aid} has no entries")
                    orig_rel = manifest.entries[0].rel_path
                    safe_rel = validate_safe_artifact_filename(orig_rel, field_name="rel_path")
                    st = os.lstat(payload_path)
                    if not stat.S_ISREG(st.st_mode):
                        raise FabricError(f"CAS single-file payload {payload_path} not regular")
                    f_info = _deterministic_tarinfo(
                        f"payload/{safe_rel}", mode=st.st_mode, size=st.st_size
                    )
                    with payload_path.open("rb") as pf:
                        tar.addfile(f_info, pf)
                else:
                    root_st = os.lstat(payload_path)
                    if not stat.S_ISDIR(root_st.st_mode):
                        raise FabricError(f"CAS directory payload {payload_path} not a dir")
                    root_dir_info = _deterministic_tarinfo("payload", mode=root_st.st_mode)
                    root_dir_info.type = tarfile.DIRTYPE
                    tar.addfile(root_dir_info)

                    for dirpath, dirnames, filenames in os.walk(
                        payload_path, topdown=True, followlinks=False
                    ):
                        dirnames.sort()
                        filenames.sort()
                        cur_dir = Path(dirpath)
                        rel_dir = cur_dir.relative_to(payload_path)
                        for entry_name in (*dirnames, *filenames):
                            entry_path = cur_dir / entry_name
                            rel = (
                                entry_name
                                if rel_dir == Path(".")
                                else f"{rel_dir.as_posix()}/{entry_name}"
                            )
                            arcname = f"payload/{rel}"
                            st = os.lstat(entry_path)
                            if stat.S_ISLNK(st.st_mode):
                                link_target = os.readlink(entry_path)
                                _validate_basic_symlink_target(arcname, link_target)
                                s_info = _deterministic_tarinfo(arcname, mode=0o777, size=0)
                                s_info.type = tarfile.SYMTYPE
                                s_info.linkname = link_target
                                tar.addfile(s_info)
                            elif stat.S_ISDIR(st.st_mode):
                                d_info = _deterministic_tarinfo(arcname, mode=st.st_mode)
                                d_info.type = tarfile.DIRTYPE
                                tar.addfile(d_info)
                            elif stat.S_ISREG(st.st_mode):
                                f_info = _deterministic_tarinfo(
                                    arcname, mode=st.st_mode, size=st.st_size
                                )
                                with entry_path.open("rb") as ef:
                                    tar.addfile(f_info, ef)
                            else:
                                raise FabricError(
                                    f"Unsupported special file in CAS payload: {entry_path}"
                                )
            raw_fh.flush()
            os.fsync(raw_fh.fileno())

        wire_size = tmp_path.stat().st_size
        if wire_size > max_wire_bytes:
            raise ArtifactTransferLimit(
                f"Packed CAS archive ({wire_size} bytes) exceeds {max_wire_bytes} byte limit",
                hint="Reduce artifact bundle size before remote mesh transfer.",
            )
        os.replace(tmp_path, dest)
        fsync_dir(dest.parent)
        return dest
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _extract_regular_member_bounded(
    tar: tarfile.TarFile,
    member: tarfile.TarInfo,
    dest_path: Path,
    *,
    running_bytes: int,
    max_uncompressed_bytes: int,
) -> int:
    src = tar.extractfile(member)
    if src is None:
        raise FabricError(f"Failed reading regular tar member {member.name!r}")
    dest_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    written_total = 0
    try:
        fd = os.open(dest_path, flags, 0o600)
        with src:
            while True:
                chunk = src.read(_STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                written_total += len(chunk)
                if running_bytes + written_total > max_uncompressed_bytes:
                    raise FabricError(
                        f"CAS archive uncompressed payload exceeds {max_uncompressed_bytes} bytes"
                    )
                view = memoryview(chunk)
                while view:
                    n = os.write(fd, view)
                    if n <= 0:
                        raise FabricError(f"Short write extracting CAS member {member.name!r}")
                    view = view[n:]
        os.fchmod(fd, member.mode & 0o777)
    except OSError as exc:
        raise FabricError(f"Failed extracting CAS member {member.name!r}: {exc}") from exc
    finally:
        if fd != -1:
            with contextlib.suppress(OSError):
                os.close(fd)
    return written_total


def _resolve_unpacked_payload_target(
    *,
    stage_dir: Path,
    payload_root: Path,
    declared: ArtifactManifest,
    aid: str,
    extracted_payload_files: list[str],
    seen_paths: set[str],
    has_payload_dir: bool,
) -> Path:
    if declared.root_type == "file":
        if len(declared.entries) != 1 or len(extracted_payload_files) != 1:
            raise FabricError(f"Single-file CAS archive {aid} must contain exactly 1 file")
        orig_name = validate_safe_artifact_filename(
            declared.entries[0].rel_path, field_name="rel_path"
        )
        if extracted_payload_files[0] != orig_name:
            raise FabricError(
                f"Single-file CAS payload {extracted_payload_files[0]!r} != {orig_name!r}"
            )
        allowed_single = {"manifest.json", "payload", f"payload/{orig_name}"}
        extra_members = seen_paths - allowed_single
        if extra_members:
            raise FabricError(
                f"Single-file CAS archive contains unexpected entries: {sorted(extra_members)}"
            )
        return payload_root / orig_name

    if not has_payload_dir:
        payload_root.mkdir(mode=0o755, exist_ok=True)
    try:
        safe_dir_name = validate_safe_artifact_filename(declared.name, field_name="manifest.name")
    except FabricError:
        safe_dir_name = "payload"
    if safe_dir_name != "payload":
        named_target = stage_dir / safe_dir_name
        os.replace(payload_root, named_target)
        return named_target
    return payload_root


def unpack_and_import_artifact_archive(
    archive_path: Path | str,
    *,
    expected_artifact_id: str,
    store: ArtifactStore,
    max_wire_bytes: int = MAX_CAS_WIRE_BYTES,
    max_uncompressed_bytes: int = MAX_CAS_UNCOMPRESSED_BYTES,
    max_members: int = MAX_CAS_MEMBERS,
) -> ArtifactManifest:
    """Stream-extract a CAS tar.gz archive, verify exact digest, and import into ``store``.

    Iterates members one-by-one via ``tar.next()`` (never ``tar.getmembers()``), enforces
    wire/expanded/member caps, preserves contained relative symlinks and exact POSIX modes,
    stages single-file payloads under their original filename so ``ArtifactStore.put()``
    reproduces the exact ``expected_artifact_id``, and fails closed on any mismatch.
    """
    aid = validate_cas_artifact_id(expected_artifact_id)
    src_path = Path(archive_path)
    store.root.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        archive_fd = os.open(src_path, open_flags)
    except OSError as exc:
        raise FabricError(f"Cannot inspect CAS archive {src_path}: {exc}") from exc

    stage_dir: Path | None = None
    try:
        try:
            st = os.fstat(archive_fd)
        except OSError as exc:
            raise FabricError(f"Cannot inspect CAS archive {src_path}: {exc}") from exc
        if not stat.S_ISREG(st.st_mode):
            raise FabricError(f"Refusing non-regular CAS archive {src_path}")
        if st.st_size <= 0 or st.st_size > max_wire_bytes:
            raise FabricError(
                f"CAS archive size ({st.st_size} bytes) out of bounds (1..{max_wire_bytes})"
            )

        # Require at least 2x wire size (capped at max_uncompressed_bytes) free headroom upfront.
        _check_disk_headroom(
            store.root, min(max_uncompressed_bytes, max(st.st_size * 2, 1024 * 1024))
        )

        stage_dir = Path(tempfile.mkdtemp(prefix=".cas-import-", dir=store.root))
        os.chmod(stage_dir, 0o700)

        manifest_data: dict[str, Any] | None = None
        seen_paths: set[str] = set()
        non_dir_paths: set[str] = set()
        dir_modes: list[tuple[Path, int]] = []
        member_count = 0
        running_bytes = 0
        has_payload_dir = False
        extracted_payload_files: list[str] = []

        try:
            # Bound ALL decompressed tar bytes (metadata + payloads) and verify complete gzip EOF.
            decompressed_stream_cap = (
                max_uncompressed_bytes
                + MAX_CAS_MANIFEST_BYTES
                + min(max_members, MAX_CAS_MEMBERS) * 1024
                + 131_072
            )
            with os.fdopen(archive_fd, "rb") as archive_fh:
                archive_fd = -1
                with (
                    gzip.GzipFile(fileobj=archive_fh, mode="rb") as gz_in,
                    _BoundedDecompressedStream(gz_in, decompressed_stream_cap) as bounded_gz,
                ):
                    with tarfile.open(fileobj=bounded_gz, mode="r|") as tar:
                        while (member := tar.next()) is not None:
                            member_count += 1
                            if member_count > max_members:
                                raise FabricError(
                                    f"CAS archive exceeds max member count ({max_members})"
                                )
                            norm = _normalize_tar_path(member.name)
                            if norm in seen_paths:
                                raise FabricError(
                                    f"Duplicate tar member path in CAS archive: {norm!r}"
                                )
                            # Reject any member whose ancestor was already extracted as a symlink
                            # or regular file (prevents symlink-ancestor extraction overwrite).
                            parts = norm.split("/")
                            for depth in range(1, len(parts)):
                                ancestor = "/".join(parts[:depth])
                                if ancestor in non_dir_paths:
                                    raise FabricError(
                                        f"Tar member {norm!r} traverses non-directory ancestor "
                                        f"{ancestor!r}"
                                    )
                            seen_paths.add(norm)

                            if member.islnk() or member.isdev() or member.isfifo():
                                raise FabricError(
                                    f"Disallowed tar entry type in CAS archive: {norm!r}"
                                )

                            if norm == "manifest.json":
                                if not member.isreg():
                                    raise FabricError(
                                        "CAS archive manifest.json must be a regular file"
                                    )
                                if member.size < 0 or member.size > MAX_CAS_MANIFEST_BYTES:
                                    raise FabricError(
                                        f"CAS archive manifest.json exceeds "
                                        f"{MAX_CAS_MANIFEST_BYTES} bytes"
                                    )
                                mf = tar.extractfile(member)
                                if mf is None:
                                    raise FabricError(
                                        "Failed reading manifest.json from CAS archive"
                                    )
                                with mf:
                                    raw_m = mf.read(MAX_CAS_MANIFEST_BYTES + 1)
                                if len(raw_m) > MAX_CAS_MANIFEST_BYTES:
                                    raise FabricError(
                                        f"CAS archive manifest.json exceeds "
                                        f"{MAX_CAS_MANIFEST_BYTES} bytes"
                                    )
                                try:
                                    parsed = strict_json_loads(raw_m.decode("utf-8"))
                                except (UnicodeDecodeError, ValueError, RecursionError) as exc:
                                    raise FabricError(f"Invalid CAS manifest.json: {exc}") from exc
                                if not isinstance(parsed, dict):
                                    raise FabricError("CAS manifest.json must be a JSON object")
                                manifest_data = parsed
                                declared_preview = ArtifactManifest.from_dict(manifest_data)
                                if declared_preview.artifact_id != aid:
                                    raise FabricError(
                                        f"CAS archive manifest artifact_id "
                                        f"{declared_preview.artifact_id!r} != expected {aid!r}"
                                    )
                                if declared_preview.total_bytes > max_uncompressed_bytes:
                                    raise FabricError(
                                        f"CAS archive declared total_bytes "
                                        f"({declared_preview.total_bytes}) exceeds "
                                        f"{max_uncompressed_bytes}"
                                    )
                                _check_disk_headroom(
                                    store.root,
                                    declared_preview.total_bytes * 2 + 1024 * 1024,
                                )
                                non_dir_paths.add(norm)
                                continue

                            if manifest_data is None:
                                raise FabricError(
                                    "CAS archive must include manifest.json before payload entries"
                                )

                            if norm == "payload":
                                if not member.isdir():
                                    raise FabricError(
                                        "CAS archive 'payload' root entry must be a dir"
                                    )
                                p_dir = stage_dir / "payload"
                                p_dir.mkdir(mode=0o700, exist_ok=True)
                                dir_modes.append((p_dir, member.mode & 0o777))
                                has_payload_dir = True
                                continue

                            if not norm.startswith("payload/"):
                                raise FabricError(
                                    f"Unexpected member outside payload/ in CAS: {norm!r}"
                                )

                            dest_entry = stage_dir / norm
                            if member.isdir():
                                dest_entry.mkdir(mode=0o700, parents=True, exist_ok=True)
                                dir_modes.append((dest_entry, member.mode & 0o777))
                            elif member.issym():
                                _validate_basic_symlink_target(norm, member.linkname)
                                running_bytes += len(member.linkname.encode("utf-8"))
                                if running_bytes > max_uncompressed_bytes:
                                    raise FabricError("CAS archive exceeds uncompressed size limit")
                                dest_entry.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                                if os.path.lexists(dest_entry):
                                    raise FabricError(
                                        f"Tar symlink {norm!r} collides with existing path"
                                    )
                                try:
                                    os.symlink(member.linkname, dest_entry)
                                except OSError as exc:
                                    raise FabricError(
                                        f"Failed creating symlink {norm!r} in CAS staging: {exc}"
                                    ) from exc
                                non_dir_paths.add(norm)
                            elif member.isreg():
                                if (
                                    member.size < 0
                                    or running_bytes + member.size > max_uncompressed_bytes
                                ):
                                    raise FabricError(
                                        f"CAS archive uncompressed size exceeds "
                                        f"{max_uncompressed_bytes}"
                                    )
                                written = _extract_regular_member_bounded(
                                    tar,
                                    member,
                                    dest_entry,
                                    running_bytes=running_bytes,
                                    max_uncompressed_bytes=max_uncompressed_bytes,
                                )
                                running_bytes += written
                                extracted_payload_files.append(norm[len("payload/") :])
                                non_dir_paths.add(norm)
                            else:
                                raise FabricError(
                                    f"Unsupported tar member type in CAS archive: {norm!r}"
                                )
                    # Drain gzip stream to EOF so CRC32/ISIZE trailer truncation ALWAYS fails!
                    while bounded_gz.read(_STREAM_CHUNK_BYTES):
                        pass
        except (tarfile.TarError, gzip.BadGzipFile, zlib.error, EOFError, OSError) as exc:
            raise FabricError(f"Corrupt or unreadable CAS archive {src_path}: {exc}") from exc

        payload_root = stage_dir / "payload"
        if payload_root.is_dir():
            _verify_symlink_tree_contained(payload_root)

        if manifest_data is None:
            raise FabricError("CAS archive is missing required manifest.json")
        declared = ArtifactManifest.from_dict(manifest_data)
        if declared.artifact_id != aid:
            raise FabricError(
                f"CAS archive manifest artifact_id {declared.artifact_id!r} != expected {aid!r}"
            )

        if not payload_root.is_dir():
            raise FabricError("CAS archive is missing payload content")

        # Restore exact directory permissions bottom-up so read-only dirs match digest modes.
        for dpath, dmode in sorted(dir_modes, key=lambda item: len(item[0].parts), reverse=True):
            os.chmod(dpath, dmode)

        staged_target = _resolve_unpacked_payload_target(
            stage_dir=stage_dir,
            payload_root=payload_root,
            declared=declared,
            aid=aid,
            extracted_payload_files=extracted_payload_files,
            seen_paths=seen_paths,
            has_payload_dir=has_payload_dir,
        )

        # Re-fingerprint BEFORE committing to ArtifactStore and verify exact digest & kind match!
        actual = fingerprint_artifact(staged_target, kind=declared.kind)
        if actual.artifact_id != aid:
            raise FabricError(
                f"CAS payload digest mismatch: expected {aid}, computed {actual.artifact_id}",
                hint="The uploaded archive does not match its content-addressed artifact_id.",
            )
        if not verify_artifact_path(staged_target, declared):
            raise FabricError(
                f"CAS payload metadata/content verification failed for {aid}",
                hint="Ensure bundle_id, arch, permissions, and file digests match manifest.json.",
            )

        stored = store.put(staged_target, kind=declared.kind)
        if stored.artifact_id != aid:
            raise FabricError(
                f"ArtifactStore published unexpected artifact_id {stored.artifact_id} != {aid}"
            )
        return stored
    finally:
        if archive_fd != -1:
            with contextlib.suppress(OSError):
                os.close(archive_fd)
        if stage_dir is not None:
            _restore_writable_tree_for_cleanup(stage_dir)
            with contextlib.suppress(OSError):
                remove_path_force(stage_dir)


def validate_app_platform(manifest: ArtifactManifest, platform: str) -> None:
    """Check a verified installation payload against one target platform."""
    if platform == "android":
        if manifest.kind != "apk" or manifest.bundle_id is None:
            raise FabricError(
                f"Android requires an Android APK with a package ID, got kind={manifest.kind!r}"
            )
    elif platform not in {"ios", "ipados", "watchos", "tvos", "visionos"}:
        raise FabricError(f"Unsupported app artifact platform {platform!r}")
    elif manifest.kind == "apk":
        raise FabricError(f"Cannot install an Android APK on {platform!r}")
    elif manifest.kind != "app-bundle" or manifest.bundle_id is None:
        raise FabricError(
            f"Artifact {manifest.artifact_id[:12]} (kind={manifest.kind!r}) must be an "
            "Apple app-bundle with an authoritative CFBundleIdentifier in Info.plist.",
            hint="Supply an unpacked .app with a valid Info.plist or its app-bundle CAS ID.",
        )


def resolve_app_artifact(
    store: ArtifactStore,
    *,
    app_path: Path | None,
    artifact_id: str | None,
    bundle_id: str | None,
    platform: str = "ios",
    dry_run: bool = False,
) -> ArtifactManifest | None:
    """Bind a sweep or verification launch to the app that will be installed."""
    if app_path is not None:
        manifest = fingerprint_artifact(app_path) if dry_run else store.put(app_path)
    elif artifact_id is not None:
        manifest = store.verified_manifest(artifact_id)
    else:
        return None  # Launch a pre-installed app.

    validate_app_platform(manifest, platform)
    if bundle_id is not None and manifest.bundle_id != bundle_id:
        raise FabricError(
            f"Artifact {manifest.artifact_id[:12]} has bundle_id {manifest.bundle_id!r}, "
            f"which does not match requested bundle_id {bundle_id!r}",
            hint="Pass the matching --bundle-id for the supplied --app or --artifact-id.",
        )
    return manifest


def materialize_artifact_for_install(
    store: ArtifactStore,
    artifact_id: str,
    dest_parent: Path,
    *,
    artifact_name: str | None = None,
) -> Path:
    """Copy a verified CAS artifact into ``dest_parent`` with an install-safe filename.

    Preserve the immutable CAS blob and supply the suffix required by the installer
    even for an explicitly classified artifact stored under a generic filename.
    """
    aid = validate_cas_artifact_id(artifact_id)
    manifest = store.verified_manifest(aid)
    src = store.payload_path(aid)
    dest_parent.mkdir(mode=0o700, parents=True, exist_ok=True)

    raw_name = artifact_name if artifact_name is not None else manifest.name
    try:
        target_name = validate_safe_artifact_filename(raw_name, field_name="artifact_name")
    except FabricError:
        target_name = f"artifact-{aid[:12]}"
    required_suffix = (
        ".app" if manifest.kind == "app-bundle" else ".apk" if manifest.kind == "apk" else ""
    )
    if required_suffix and not target_name.endswith(required_suffix):
        candidate = f"{target_name}{required_suffix}"
        if len(candidate.encode("utf-8")) > 255:
            target_name = f"artifact-{aid[:12]}{required_suffix}"
        else:
            target_name = candidate
    target = dest_parent / target_name
    if os.path.lexists(target):
        remove_path_force(target)

    if manifest.root_type == "file":
        shutil.copy2(src, target, follow_symlinks=False)
        os.chmod(target, stat.S_IMODE(os.lstat(src).st_mode) & 0o777)
        return target

    # Copy directory tree preserving relative symlinks and exact POSIX modes (incl. executables).
    dir_modes: list[tuple[Path, int]] = []
    target.mkdir(mode=0o700)
    dir_modes.append((target, stat.S_IMODE(os.lstat(src).st_mode) & 0o777))
    for dirpath, dirnames, filenames in os.walk(src, topdown=True, followlinks=False):
        dirnames.sort()
        filenames.sort()
        cur = Path(dirpath)
        rel = cur.relative_to(src)
        dst_dir = target if rel == Path(".") else target / rel
        for dname in dirnames:
            s_entry = cur / dname
            d_entry = dst_dir / dname
            st = os.lstat(s_entry)
            if stat.S_ISLNK(st.st_mode):
                os.symlink(os.readlink(s_entry), d_entry)
            else:
                d_entry.mkdir(mode=0o700)
                dir_modes.append((d_entry, stat.S_IMODE(st.st_mode) & 0o777))
        for fname in filenames:
            s_entry = cur / fname
            d_entry = dst_dir / fname
            st = os.lstat(s_entry)
            if stat.S_ISLNK(st.st_mode):
                os.symlink(os.readlink(s_entry), d_entry)
            else:
                shutil.copy2(s_entry, d_entry, follow_symlinks=False)
                os.chmod(d_entry, stat.S_IMODE(st.st_mode) & 0o777)
    for dpath, dmode in sorted(dir_modes, key=lambda item: len(item[0].parts), reverse=True):
        os.chmod(dpath, dmode)
    return target


__all__ = [
    "MAX_CAS_MANIFEST_BYTES",
    "MAX_CAS_MEMBERS",
    "MAX_CAS_UNCOMPRESSED_BYTES",
    "MAX_CAS_WIRE_BYTES",
    "ArtifactTransferLimit",
    "ArtifactUnavailable",
    "materialize_artifact_for_install",
    "pack_artifact_archive",
    "resolve_app_artifact",
    "unpack_and_import_artifact_archive",
    "validate_app_platform",
    "validate_cas_artifact_id",
    "validate_safe_artifact_filename",
]
