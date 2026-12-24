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
from collections.abc import Iterator
from pathlib import Path, PurePosixPath
from typing import IO, Any, BinaryIO

from simbox.core.fs import fsync_dir, remove_path_force, remove_tree_writable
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


def _raise_walk_error(exc: OSError) -> None:
    raise FabricError(f"Failed to traverse CAS payload: {exc}") from exc


def _walk(root: Path, *, root_type: str) -> Iterator[tuple[Path, os.stat_result]]:
    """Yield ``root`` and everything below it, folders before their contents, in a fixed order.

    The payload may have been swapped since it was verified, so another kind of root is refused.
    """
    root_stat = os.lstat(root)
    is_file = root_type == "file"
    if is_file and not stat.S_ISREG(root_stat.st_mode):
        raise FabricError(f"CAS single-file payload {root} not regular")
    if not is_file and not stat.S_ISDIR(root_stat.st_mode):
        raise FabricError(f"CAS directory payload {root} not a dir")
    yield root, root_stat
    if not is_file:
        for folder, dirnames, filenames in os.walk(root, onerror=_raise_walk_error):
            dirnames.sort()
            filenames.sort()
            for name in (*dirnames, *filenames):
                entry = Path(folder, name)
                yield entry, os.lstat(entry)


def _apply_folder_modes(modes: list[tuple[Path, int]]) -> None:
    """Set folder permissions deepest first, so a read-only parent never blocks its children."""
    for folder, mode in sorted(modes, key=lambda item: len(item[0].parts), reverse=True):
        os.chmod(folder, stat.S_IMODE(mode) & 0o777)


def _has_unsafe_text(value: str) -> bool:
    return "\\" in value or has_control_chars(value) or has_surrogates(value)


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
        or ".." in name
        or _has_unsafe_text(name)
    ):
        raise FabricError(f"Invalid {field_name} {name!r}: expected a safe single-segment filename")
    return name


def _safe_filename_or(name: str, fallback: str) -> str:
    try:
        return validate_safe_artifact_filename(name)
    except FabricError:
        return fallback


def _normalize_tar_path(raw_name: str) -> str:
    if not raw_name or has_control_chars(raw_name) or has_surrogates(raw_name):
        raise FabricError(f"Unsafe tar member name {raw_name!r}")
    if "\\" in raw_name or raw_name.startswith("/"):
        raise FabricError(f"Unsafe tar member path {raw_name!r}")
    cleaned = raw_name
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.rstrip("/")
    if cleaned in ("", "."):
        raise FabricError(f"Disallowed root tar member path {raw_name!r}")
    if any(part in ("", ".", "..") for part in cleaned.split("/")):
        raise FabricError(f"Path traversal in tar member {raw_name!r}")
    return cleaned


def _validate_basic_symlink_target(link_rel_path: str, raw_target: str) -> None:
    """Reject absolute, backslash, or control-char symlink targets before tree validation."""
    if not raw_target or raw_target.startswith("/") or _has_unsafe_text(raw_target):
        raise FabricError(f"Unsafe symlink target {raw_target!r} at {link_rel_path!r}")


def _verify_symlink_contained(link: Path, root: Path) -> None:
    """Follow ``link`` one path component at a time and require every step to stay in ``root``."""
    current, hops = link.parent, 0
    pending = [(link.name, "")]
    while pending:
        part, target = pending.pop()
        if part == "..":
            if current == root:
                raise FabricError(f"Symlink {link} -> {target!r} escapes CAS payload root")
            current = current.parent
        elif part not in ("", "."):
            step = current / part
            if not os.path.islink(step):
                current = step
                continue
            hops += 1
            if hops > _MAX_SYMLINK_HOPS:
                raise FabricError(f"Symlink loop detected in CAS artifact at {link}")
            target = os.readlink(step)
            if not target or target.startswith("/") or "\\" in target:
                raise FabricError(f"Unsafe symlink target {target!r} at {step}")
            pending += [(name, target) for name in reversed(target.split("/"))]


def _verify_symlink_tree_contained(root: Path) -> None:
    for entry, entry_stat in _walk(root, root_type="directory"):
        if stat.S_ISLNK(entry_stat.st_mode):
            _verify_symlink_contained(entry, root)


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


def _add_member(tar: tarfile.TarFile, name: str, source: Path, source_stat: os.stat_result) -> None:
    """Add one entry whose header holds only its name, type, permissions and size."""
    info = tarfile.TarInfo(name)
    info.mode = source_stat.st_mode & 0o777
    if stat.S_ISREG(source_stat.st_mode):
        info.size = source_stat.st_size
        with source.open("rb") as content:
            tar.addfile(info, content)
        return
    if stat.S_ISLNK(source_stat.st_mode):
        info.type, info.mode, info.linkname = tarfile.SYMTYPE, 0o777, os.readlink(source)
        _validate_basic_symlink_target(name, info.linkname)
    elif stat.S_ISDIR(source_stat.st_mode):
        info.type = tarfile.DIRTYPE
    else:
        raise FabricError(f"Unsupported special file in CAS payload: {source}")
    tar.addfile(info)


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
                info = tarfile.TarInfo("manifest.json")
                info.size = len(manifest_bytes)
                tar.addfile(info, io.BytesIO(manifest_bytes))
                arc_root = Path("payload")
                if manifest.root_type == "file":
                    arc_root /= validate_safe_artifact_filename(
                        manifest.entries[0].rel_path, field_name="rel_path"
                    )
                for entry, entry_stat in _walk(payload_path, root_type=manifest.root_type):
                    name = (arc_root / entry.relative_to(payload_path)).as_posix()
                    _add_member(tar, name, entry, entry_stat)
            raw_fh.flush()
            os.fsync(raw_fh.fileno())

        os.replace(tmp_path, dest)
        fsync_dir(dest.parent)
        return dest
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


class _ArchiveReader:
    """Checks the members of one CAS archive and writes them to a private staging folder."""

    def __init__(self, stage_dir: Path, artifact_id: str, max_bytes: int) -> None:
        self.stage_dir = stage_dir
        self.artifact_id = artifact_id
        self.max_bytes = max_bytes
        self.manifest: ArtifactManifest | None = None
        self.seen: set[str] = set()
        self.non_dirs: set[str] = set()
        self.files: list[str] = []
        self.dir_modes: list[tuple[Path, int]] = []
        self.total_bytes = 0

    def add(self, tar: tarfile.TarFile, member: tarfile.TarInfo) -> None:
        norm = _normalize_tar_path(member.name)
        if norm in self.seen:
            raise FabricError(f"Duplicate tar member path in CAS archive: {norm!r}")
        # A member below an extracted symlink could be written outside the staging folder.
        for ancestor in map(str, PurePosixPath(norm).parents):
            if ancestor in self.non_dirs:
                raise FabricError(
                    f"Tar member {norm!r} traverses non-directory ancestor {ancestor!r}"
                )
        self.seen.add(norm)
        if member.islnk() or member.isdev():
            raise FabricError(f"Disallowed tar entry type in CAS archive: {norm!r}")
        if not member.isdir():
            self.non_dirs.add(norm)

        if norm == "manifest.json":
            self.manifest = self._read_manifest(tar, member)
        elif self.manifest is None:
            raise FabricError("CAS archive must include manifest.json before payload entries")
        elif norm == "payload" and not member.isdir():
            raise FabricError("CAS archive 'payload' root entry must be a dir")
        elif norm != "payload" and not norm.startswith("payload/"):
            raise FabricError(f"Unexpected member outside payload/ in CAS: {norm!r}")
        else:
            self._extract(tar, member, norm)

    def _read_manifest(self, tar: tarfile.TarFile, member: tarfile.TarInfo) -> ArtifactManifest:
        if not member.isreg():
            raise FabricError("CAS archive manifest.json must be a regular file")
        if not 0 <= member.size <= MAX_CAS_MANIFEST_BYTES:
            raise FabricError(f"CAS archive manifest.json exceeds {MAX_CAS_MANIFEST_BYTES} bytes")
        try:
            data = strict_json_loads(_open_member(tar, member).read().decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise FabricError(f"Invalid CAS manifest.json: {exc}") from exc
        if not isinstance(data, dict):
            raise FabricError("CAS manifest.json must be a JSON object")
        manifest = ArtifactManifest.from_dict(data)
        if manifest.artifact_id != self.artifact_id:
            raise FabricError(
                f"CAS archive manifest artifact_id {manifest.artifact_id!r} "
                f"!= expected {self.artifact_id!r}"
            )
        if manifest.total_bytes > self.max_bytes:
            raise FabricError(
                f"CAS archive declared total_bytes ({manifest.total_bytes}) "
                f"exceeds {self.max_bytes}"
            )
        _check_disk_headroom(self.stage_dir.parent, manifest.total_bytes * 2 + 1024 * 1024)
        return manifest

    def _extract(self, tar: tarfile.TarFile, member: tarfile.TarInfo, norm: str) -> None:
        dest = self.stage_dir / norm
        if member.isdir():
            dest.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.dir_modes.append((dest, member.mode))
        elif member.issym():
            _validate_basic_symlink_target(norm, member.linkname)
            self.total_bytes += len(member.linkname.encode("utf-8"))
            if self.total_bytes > self.max_bytes:
                raise FabricError("CAS archive exceeds uncompressed size limit")
            dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if os.path.lexists(dest):
                raise FabricError(f"Tar symlink {norm!r} collides with existing path")
            try:
                os.symlink(member.linkname, dest)
            except OSError as exc:
                raise FabricError(
                    f"Failed creating symlink {norm!r} in CAS staging: {exc}"
                ) from exc
        elif member.isreg():
            if not 0 <= member.size <= self.max_bytes - self.total_bytes:
                raise FabricError(f"CAS archive uncompressed size exceeds {self.max_bytes}")
            self.total_bytes += member.size
            dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                with _open_member(tar, member) as src, dest.open("xb") as out:
                    shutil.copyfileobj(src, out, _STREAM_CHUNK_BYTES)
                    os.fchmod(out.fileno(), member.mode & 0o777)
            except OSError as exc:
                raise FabricError(f"Failed extracting CAS member {member.name!r}: {exc}") from exc
            self.files.append(norm.removeprefix("payload/"))
        else:
            raise FabricError(f"Unsupported tar member type in CAS archive: {norm!r}")

    def finish(self) -> tuple[ArtifactManifest, Path]:
        """Check the staged payload as a whole and return it under its original name."""
        if self.manifest is None:
            raise FabricError("CAS archive is missing required manifest.json")
        payload = self.stage_dir / "payload"
        if not payload.is_dir():
            raise FabricError("CAS archive is missing payload content")
        _verify_symlink_tree_contained(payload)
        _apply_folder_modes(self.dir_modes)

        if self.manifest.root_type == "file":
            entries = self.manifest.entries
            if len(entries) != 1 or len(self.files) != 1:
                raise FabricError(
                    f"Single-file CAS archive {self.artifact_id} must contain exactly 1 file"
                )
            name = validate_safe_artifact_filename(entries[0].rel_path, field_name="rel_path")
            if self.files != [name]:
                raise FabricError(f"Single-file CAS payload {self.files[0]!r} != {name!r}")
            extra = self.seen - {"manifest.json", "payload", f"payload/{name}"}
            if extra:
                raise FabricError(
                    f"Single-file CAS archive contains unexpected entries: {sorted(extra)}"
                )
            return self.manifest, payload / name

        named = self.stage_dir / _safe_filename_or(self.manifest.name, "payload")
        os.replace(payload, named)
        return self.manifest, named


def _open_member(tar: tarfile.TarFile, member: tarfile.TarInfo) -> IO[bytes]:
    content = tar.extractfile(member)
    if content is None:
        raise FabricError(f"Failed reading regular tar member {member.name!r}")
    return content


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
        st = os.fstat(archive_fd)
        if not stat.S_ISREG(st.st_mode):
            raise FabricError(f"Refusing non-regular CAS archive {src_path}")
        if not 0 < st.st_size <= max_wire_bytes:
            raise FabricError(
                f"CAS archive size ({st.st_size} bytes) out of bounds (1..{max_wire_bytes})"
            )
        # Require at least 2x wire size (capped at max_uncompressed_bytes) free headroom upfront.
        _check_disk_headroom(
            store.root, min(max_uncompressed_bytes, max(st.st_size * 2, 1024 * 1024))
        )
        stage_dir = Path(tempfile.mkdtemp(prefix=".cas-import-", dir=store.root))
        reader = _ArchiveReader(stage_dir, aid, max_uncompressed_bytes)
        # Bounds every decompressed byte, tar headers included.
        stream_cap = (
            max_uncompressed_bytes
            + MAX_CAS_MANIFEST_BYTES
            + min(max_members, MAX_CAS_MEMBERS) * 1024
            + 131_072
        )
        try:
            with (
                os.fdopen(archive_fd, "rb", closefd=False) as archive_fh,
                gzip.GzipFile(fileobj=archive_fh, mode="rb") as gz_in,
                _BoundedDecompressedStream(gz_in, stream_cap) as bounded_gz,
            ):
                with tarfile.open(fileobj=bounded_gz, mode="r|") as tar:
                    member_count = 0
                    while (member := tar.next()) is not None:
                        member_count += 1
                        if member_count > max_members:
                            raise FabricError(
                                f"CAS archive exceeds max member count ({max_members})"
                            )
                        reader.add(tar, member)
                # Drain gzip stream to EOF so CRC32/ISIZE trailer truncation ALWAYS fails!
                while bounded_gz.read():
                    pass
        except (tarfile.TarError, zlib.error, EOFError, OSError) as exc:
            raise FabricError(f"Corrupt or unreadable CAS archive {src_path}: {exc}") from exc

        declared, staged = reader.finish()
        if not verify_artifact_path(staged, declared):
            actual = fingerprint_artifact(staged, kind=declared.kind)
            if actual.artifact_id != aid:
                raise FabricError(
                    f"CAS payload digest mismatch: expected {aid}, computed {actual.artifact_id}",
                    hint="The uploaded archive does not match its content-addressed artifact_id.",
                )
            raise FabricError(
                f"CAS payload metadata/content verification failed for {aid}",
                hint="Ensure bundle_id, arch, permissions, and file digests match manifest.json.",
            )
        stored = store.put(staged, kind=declared.kind)
        if stored.artifact_id != aid:
            raise FabricError(
                f"ArtifactStore published unexpected artifact_id {stored.artifact_id} != {aid}"
            )
        return stored
    finally:
        with contextlib.suppress(OSError):
            os.close(archive_fd)
        if stage_dir is not None:
            with contextlib.suppress(OSError):
                remove_tree_writable(stage_dir)


def validate_app_platform(manifest: ArtifactManifest, platform: str) -> None:
    """Check a verified installation payload against one target platform."""
    if platform == "android":
        if manifest.kind != "apk" or manifest.bundle_id is None:
            raise FabricError(
                f"Android requires an Android APK with a package ID, got kind={manifest.kind!r}"
            )
    elif platform not in {"ios", "ipados", "watchos", "tvos", "visionos", "macos"}:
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

    generic_name = f"artifact-{aid[:12]}"
    target_name = _safe_filename_or(
        manifest.name if artifact_name is None else artifact_name, generic_name
    )
    suffix = {"app-bundle": ".app", "apk": ".apk"}.get(manifest.kind, "")
    if not target_name.endswith(suffix):
        target_name += suffix
        if len(target_name.encode("utf-8")) > _MAX_ARTIFACT_NAME_LEN:
            target_name = generic_name + suffix
    target = dest_parent / target_name
    if os.path.lexists(target):
        remove_path_force(target)

    dir_modes: list[tuple[Path, int]] = []
    for entry, entry_stat in _walk(src, root_type=manifest.root_type):
        dest = target / entry.relative_to(src)
        if stat.S_ISLNK(entry_stat.st_mode):
            os.symlink(os.readlink(entry), dest)
        elif stat.S_ISDIR(entry_stat.st_mode):
            dest.mkdir(mode=0o700)
            dir_modes.append((dest, entry_stat.st_mode))
        else:
            shutil.copy2(entry, dest, follow_symlinks=False)
            os.chmod(dest, stat.S_IMODE(entry_stat.st_mode) & 0o777)
    _apply_folder_modes(dir_modes)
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
