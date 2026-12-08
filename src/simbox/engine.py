from __future__ import annotations

import contextlib
import ctypes
import hashlib
import hmac
import http.client
import json
import logging
import os
import platform
import re
import secrets
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO

from simbox import __version__
from simbox.errors import (
    ChecksumMismatchError,
    DiskSpaceError,
    EngineInstallError,
    SubprocessError,
    UnsafeArchiveError,
)
from simbox.paths import (
    SimboxPaths,
    atomic_write_json,
    atomic_write_text,
    find_engine_tool,
    find_qemu_binary,
    find_reims_ctl,
    is_generic_system_root,
)

REIMS_RELEASES_API = "https://api.github.com/repos/steelbrain/reims-vgpu/releases"
REIMS_REPO_URL = "https://github.com/steelbrain/reims-vgpu.git"
USER_AGENT = f"simbox/{__version__}"

MIN_INSTALL_FREE_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB
MAX_ARCHIVE_MEMBERS = 20_000
MAX_ARCHIVE_UNCOMPRESSED_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB
MAX_RELEASES_JSON_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_CHECKSUMS_BYTES = 1 * 1024 * 1024  # 1 MiB
MAX_ARCHIVE_DOWNLOAD_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB
_MAX_REDIRECTS = 5

_ALLOWED_API_HOSTS: frozenset[str] = frozenset({"api.github.com"})
_ALLOWED_DOWNLOAD_HOSTS: frozenset[str] = frozenset(
    {
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)

logger = logging.getLogger(__name__)

_SHA256_CHUNK_SIZE = 1024 * 1024  # 1 MiB
_DOWNLOAD_CHUNK_SIZE = 256 * 1024  # 256 KiB
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_FULL_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$")
_LDD_MISSING_RE = re.compile(r"^\s*([^\s=>]+)\s*=>\s*not found\b")
_LDCONFIG_LEFT_RE = re.compile(r"^\s*([^\s(]+)\s*\(([^)]*)\)\s*$")
_MACHINE_ABI_QUALIFIER: dict[str, str] = {
    "x86_64": "x86-64",
    "amd64": "x86-64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
}
_LDCONFIG_FALLBACK_PATHS: tuple[Path, ...] = (
    Path("/sbin/ldconfig"),
    Path("/usr/sbin/ldconfig"),
)
_SPICE_LIB_CANDIDATES: tuple[Path, ...] = (
    Path("/usr/lib64/libspice-server.so"),
    Path("/usr/lib64/libspice-server.so.1"),
    Path("/usr/lib/x86_64-linux-gnu/libspice-server.so.1"),
    Path("/usr/lib/x86_64-linux-gnu/libspice-server.so"),
    Path("/usr/lib/aarch64-linux-gnu/libspice-server.so.1"),
    Path("/usr/lib/aarch64-linux-gnu/libspice-server.so"),
    Path("/usr/lib/libspice-server.so"),
    Path("/usr/lib/libspice-server.so.1"),
)
_LINUX_X64_CASE_RE = re.compile(
    r"(Linux/x86_64\)(?:(?!;;).)*?^[ \t]*QEMU_CONFIGURE=)(\([^)]*\))",
    flags=re.DOTALL | re.MULTILINE,
)
_ENABLE_SPICE_FLAG_RE = re.compile(r"(?<=[\s(])--enable-spice(?=\s|\)|$)")
_DISABLE_SPICE_FLAG_RE = re.compile(r"(?<=[\s(])--disable-spice(?=\s|\)|$)")
_ENABLE_SPICE_PROTOCOL_FLAG_RE = re.compile(r"(?<=[\s(])--enable-spice-protocol(?=\s|\)|$)")
_COMPANION_TOOLS: tuple[str, ...] = ("reims-vgpu-compile", "reims-restore", "reims-util")
_BIN_COMPANION_TOOLS: tuple[str, ...] = ("reims-restore", "reims-util")

_AT_FDCWD = -100
_RENAME_EXCHANGE = 2


@dataclass(frozen=True)
class ReleaseAsset:
    """Downloadable file asset attached to a GitHub release."""

    name: str
    download_url: str
    size: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "download_url": self.download_url,
            "size": self.size,
        }


@dataclass(frozen=True)
class ReleaseInfo:
    """Selected reims-vgpu Linux x86_64 release metadata."""

    tag: str
    version: str
    name: str
    archive_asset: ReleaseAsset
    checksums_asset: ReleaseAsset
    published_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "tag": self.tag,
            "version": self.version,
            "name": self.name,
            "published_at": self.published_at,
            "archive_asset": self.archive_asset.to_dict(),
            "checksums_asset": self.checksums_asset.to_dict(),
        }


@dataclass(frozen=True)
class EngineStatus:
    """Current discovered state of the reims-vgpu engine on this host."""

    installed: bool
    version: str | None
    tag: str | None
    source: str | None
    engine_root: Path | None
    reims_ctl: Path | None
    qemu_x86_64: Path | None
    qemu_aarch64: Path | None
    tools: dict[str, Path | None]
    manifest_path: Path | None
    sha256: str | None = None
    installed_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "installed": self.installed,
            "version": self.version,
            "tag": self.tag,
            "source": self.source,
            "engine_root": str(self.engine_root) if self.engine_root else None,
            "reims_ctl": str(self.reims_ctl) if self.reims_ctl else None,
            "qemu_x86_64": str(self.qemu_x86_64) if self.qemu_x86_64 else None,
            "qemu_aarch64": str(self.qemu_aarch64) if self.qemu_aarch64 else None,
            "tools": {name: str(path) if path else None for name, path in self.tools.items()},
            "manifest_path": str(self.manifest_path) if self.manifest_path else None,
            "sha256": self.sha256,
            "installed_at": self.installed_at,
        }


@dataclass(frozen=True)
class LibCheckResult:
    """Result of running `ldd` on a single engine binary."""

    binary_name: str
    binary_path: Path | None
    present: bool
    missing_libs: tuple[str, ...] = ()
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.present and not self.missing_libs and not self.error

    def to_dict(self) -> dict[str, Any]:
        return {
            "binary_name": self.binary_name,
            "binary_path": str(self.binary_path) if self.binary_path else None,
            "present": self.present,
            "ok": self.ok,
            "missing_libs": list(self.missing_libs),
            "error": self.error,
        }


def _validate_safe_segment(value: str, *, label: str) -> str:
    """Ensure a remote version or asset name is a single safe path segment."""
    if (
        not isinstance(value, str)
        or not value
        or "\x00" in value
        or "/" in value
        or "\\" in value
        or ".." in value
        or not _SAFE_SEGMENT_RE.match(value)
    ):
        raise EngineInstallError(f"Unsafe {label}: {value!r}")
    return value


def _validate_git_ref(ref: str) -> str:
    """Validate a git branch, tag, or commit SHA to block git option/ref injection."""
    if not isinstance(ref, str) or not ref or not _GIT_REF_RE.match(ref):
        raise EngineInstallError(
            f"Invalid git ref: {ref!r}",
            hint="Use a valid branch name, tag, or commit SHA (e.g. master, v1.0.0).",
        )
    if (
        ".." in ref
        or "//" in ref
        or "@{" in ref
        or ref.endswith(".")
        or ref.endswith(".lock")
        or ref.endswith("/")
    ):
        raise EngineInstallError(
            f"Invalid git ref: {ref!r}",
            hint="Use a valid branch name, tag, or commit SHA (e.g. master, v1.0.0).",
        )
    for part in ref.split("/"):
        if not part or part.startswith(".") or part.endswith(".") or part.endswith(".lock"):
            raise EngineInstallError(
                f"Invalid git ref component in {ref!r}",
                hint="Use a valid branch name, tag, or commit SHA (e.g. master, v1.0.0).",
            )
    return ref


def _validate_https_url(url: str, *, allowed_hosts: frozenset[str]) -> str:
    """Validate that url uses HTTPS, has no userinfo, and targets an allowlisted host."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise EngineInstallError(f"Malformed URL {url!r}: {exc}") from exc

    if parsed.scheme.lower() != "https":
        raise EngineInstallError(f"Refusing non-HTTPS URL: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise EngineInstallError(f"Refusing URL with embedded credentials: {url!r}")
    hostname = (parsed.hostname or "").lower()
    if hostname not in allowed_hosts:
        allowed = ", ".join(sorted(allowed_hosts))
        raise EngineInstallError(
            f"Refusing request to untrusted host {hostname!r} (allowed: {allowed})"
        )
    return url


class _AllowlistedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler enforcing HTTPS, hostname allowlist, and max redirect hops."""

    def __init__(
        self,
        allowed_hosts: frozenset[str],
        *,
        max_redirects: int = _MAX_REDIRECTS,
    ) -> None:
        super().__init__()
        self._allowed_hosts = allowed_hosts
        self._max_redirects = max_redirects
        self._redirect_count = 0

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        self._redirect_count += 1
        try:
            if self._redirect_count > self._max_redirects:
                raise EngineInstallError(
                    f"Too many HTTP redirects (>{self._max_redirects}) for {req.full_url}"
                )
            resolved_url = urllib.parse.urljoin(req.full_url, newurl)
            _validate_https_url(resolved_url, allowed_hosts=self._allowed_hosts)
        except Exception:
            if fp is not None:
                with contextlib.suppress(Exception):
                    fp.close()
            raise
        return super().redirect_request(req, fp, code, msg, headers, resolved_url)


def _build_url_opener(allowed_hosts: frozenset[str]) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        _AllowlistedRedirectHandler(allowed_hosts, max_redirects=_MAX_REDIRECTS)
    )


def _read_bounded_stream(
    resp: Any,
    *,
    max_bytes: int,
    deadline: float,
    url: str,
    sink: BinaryIO | None = None,
) -> bytes:
    """Stream from an HTTP response with strict byte limit and wall-clock deadline."""
    chunks: list[bytes] = []
    total_bytes = 0
    while True:
        if time.monotonic() > deadline:
            raise EngineInstallError(f"Download from {url} exceeded wall-clock deadline")
        chunk = resp.read(_DOWNLOAD_CHUNK_SIZE)
        if not chunk:
            break
        total_bytes += len(chunk)
        if total_bytes > max_bytes:
            raise EngineInstallError(
                f"Response from {url} exceeded size limit of {max_bytes} bytes"
            )
        if sink is not None:
            sink.write(chunk)
        else:
            chunks.append(chunk)
    return b"" if sink is not None else b"".join(chunks)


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


def _extract_release_assets(
    release: dict[str, Any],
) -> tuple[ReleaseAsset | None, ReleaseAsset | None]:
    archive_asset: ReleaseAsset | None = None
    checksums_asset: ReleaseAsset | None = None

    for asset in release.get("assets", []):
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name", ""))
        url = str(asset.get("browser_download_url", ""))
        size = int(asset.get("size", 0) or 0)
        if not name or not url:
            continue
        if name.startswith("reims-vgpu-") and name.endswith("-linux-x86_64.tar.gz"):
            archive_asset = ReleaseAsset(name=name, download_url=url, size=size)
        elif name == "SHA256SUMS":
            checksums_asset = ReleaseAsset(name=name, download_url=url, size=size)

    return archive_asset, checksums_asset


def _build_release_info(
    release: dict[str, Any],
    release_tag: str,
    archive_asset: ReleaseAsset,
    checksums_asset: ReleaseAsset,
) -> ReleaseInfo:
    version = release_tag.lstrip("v") or release_tag
    _validate_safe_segment(version, label="release version")
    _validate_safe_segment(archive_asset.name, label="archive asset name")
    return ReleaseInfo(
        tag=release_tag,
        version=version,
        name=str(release.get("name") or release_tag),
        archive_asset=archive_asset,
        checksums_asset=checksums_asset,
        published_at=str(release.get("published_at") or ""),
    )


def select_linux_x86_64_release(
    releases: list[dict[str, Any]],
    tag: str | None = None,
    *,
    include_prerelease: bool = False,
) -> ReleaseInfo:
    """Select the requested tag or newest release with linux-x86_64.tar.gz and SHA256SUMS."""
    if not releases:
        raise EngineInstallError("No releases returned from GitHub API")

    if tag is not None:
        for release in releases:
            if release.get("tag_name") == tag:
                archive_asset, checksums_asset = _extract_release_assets(release)
                if archive_asset is None or checksums_asset is None:
                    raise EngineInstallError(
                        f"Release {tag!r} is missing required "
                        "reims-vgpu-*-linux-x86_64.tar.gz or SHA256SUMS assets"
                    )
                return _build_release_info(release, tag, archive_asset, checksums_asset)
        raise EngineInstallError(f"Release tag {tag!r} was not found in reims-vgpu releases")

    candidates: list[ReleaseInfo] = []
    skipped_prerelease = False
    for release in releases:
        if release.get("draft"):
            continue
        release_tag = str(release.get("tag_name") or "").strip()
        if not release_tag:
            continue
        archive_asset, checksums_asset = _extract_release_assets(release)
        if archive_asset is None or checksums_asset is None:
            continue
        if release.get("prerelease") and not include_prerelease:
            skipped_prerelease = True
            continue
        candidates.append(_build_release_info(release, release_tag, archive_asset, checksums_asset))

    if not candidates:
        if skipped_prerelease and not include_prerelease:
            raise EngineInstallError(
                "No stable reims-vgpu release found (only pre-releases matched). "
                "Re-run with --prerelease or specify --tag <TAG>.",
                hint="Use 'simbox engine install --prerelease' or '--tag <TAG>'.",
            )
        raise EngineInstallError(
            "No published reims-vgpu release found with both reims-vgpu-*-linux-x86_64.tar.gz "
            "and SHA256SUMS. Try --prerelease or --tag <TAG>."
        )

    candidates.sort(key=lambda item: item.published_at or "", reverse=True)
    return candidates[0]


def verify_sha256(file_path: Path, expected_hex: str) -> str:
    """Stream file_path in 1 MiB chunks and verify its SHA-256 digest strictly."""
    if not _HEX64_RE.match(expected_hex):
        raise EngineInstallError(
            f"Expected SHA-256 checksum is malformed: {expected_hex!r} (need 64 hex chars)"
        )
    expected = expected_hex.lower()
    hasher = hashlib.sha256()
    with Path(file_path).open("rb") as handle:
        while chunk := handle.read(_SHA256_CHUNK_SIZE):
            hasher.update(chunk)
    actual = hasher.hexdigest().lower()
    if not hmac.compare_digest(actual, expected):
        raise ChecksumMismatchError(
            f"SHA-256 mismatch for {file_path.name}: expected {expected}, got {actual}",
            expected=expected,
            actual=actual,
            path=Path(file_path),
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
    if posix.is_absolute():
        raise UnsafeArchiveError(f"Archive {label} is absolute: {name!r}")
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
        if part in ("", "."):
            continue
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


def safe_extract_tar_gz(archive_path: Path, dest_dir: Path) -> Path:
    """Safely extract a .tar.gz archive, blocking tar-slip, special nodes, bombs, and escapes."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_root = dest_dir.resolve()

    try:
        with tarfile.open(archive_path, mode="r:gz") as tf:
            members = tf.getmembers()
            if len(members) > MAX_ARCHIVE_MEMBERS:
                raise UnsafeArchiveError(
                    f"Archive contains {len(members)} members, exceeding limit of "
                    f"{MAX_ARCHIVE_MEMBERS}"
                )

            symlinks: dict[Path, Path] = {}
            seen_paths: set[PurePosixPath] = set()
            seen_targets: set[Path] = set()
            safe_members: list[tarfile.TarInfo] = []
            total_uncompressed_bytes = 0

            for member in members:
                if member.ischr() or member.isblk() or member.isfifo():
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
                if total_uncompressed_bytes > MAX_ARCHIVE_UNCOMPRESSED_BYTES:
                    raise UnsafeArchiveError(
                        f"Archive uncompressed size exceeds limit of "
                        f"{MAX_ARCHIVE_UNCOMPRESSED_BYTES} bytes"
                    )

                rel_posix = _validate_archive_member_path(member.name, label="member path")
                if not rel_posix.parts or rel_posix.parts == (".",):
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

                # Check every ancestor component against earlier symlinks before resolving leaf.
                parent_posix = rel_posix.parent
                resolved_parent = _resolve_virtual_path(dest_root, parent_posix, symlinks)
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
                    link_target = _resolve_virtual_path(dest_root, link_posix, symlinks)
                    if not link_target.is_relative_to(dest_root):
                        raise UnsafeArchiveError(
                            f"Archive hardlink {member.name!r} -> {member.linkname!r} "
                            "escapes destination"
                        )

                safe_members.append(member)

            tf.extractall(path=dest_root, members=safe_members, filter="data")
            _verify_extracted_symlinks(dest_root)
    except UnsafeArchiveError:
        raise
    except tarfile.FilterError as exc:
        raise UnsafeArchiveError(f"Tar safety filter rejected archive: {exc}") from exc
    except (tarfile.TarError, OSError) as exc:
        raise EngineInstallError(f"Failed to extract archive {archive_path}: {exc}") from exc

    return dest_root


def parse_ldd_missing(output: str) -> list[str]:
    """Extract missing shared library sonames (`libfoo.so.X => not found`) from `ldd` output."""
    missing: list[str] = []
    seen: set[str] = set()
    for line in output.splitlines():
        match = _LDD_MISSING_RE.match(line)
        if match:
            lib = match.group(1)
            if lib not in seen:
                seen.add(lib)
                missing.append(lib)
    return missing


def detect_spice_openssl_mismatch(ldd_output: str) -> bool:
    """Return True if `ldd` output for libspice-server reports missing OpenSSL/transitive libs."""
    if not isinstance(ldd_output, str) or not ldd_output:
        return False
    missing = parse_ldd_missing(ldd_output)
    return bool(missing)


def _parse_ldconfig_spice_path(output: str, *, machine: str | None = None) -> Path | None:
    """Resolve native 64-bit libspice-server.so path from `ldconfig -p` output."""
    arch = (machine if machine is not None else platform.machine()).strip().lower()
    required_abi = _MACHINE_ABI_QUALIFIER.get(arch)

    for line in output.splitlines():
        if "=>" not in line:
            continue
        left, right = line.split("=>", 1)
        lib_path = right.strip()
        if not lib_path or "/lib32/" in lib_path or "/i386-linux-gnu/" in lib_path:
            continue

        match = _LDCONFIG_LEFT_RE.match(left)
        if not match:
            continue
        soname = match.group(1)
        if soname != "libspice-server.so" and not soname.startswith("libspice-server.so."):
            continue
        abi_tokens = {token.strip().lower() for token in match.group(2).split(",")}
        if required_abi is not None and required_abi not in abi_tokens:
            continue
        return Path(lib_path)
    return None


def _find_spice_library() -> Path | None:
    ldconfig_bin = shutil.which("ldconfig")
    if ldconfig_bin is None:
        for fallback in _LDCONFIG_FALLBACK_PATHS:
            try:
                if fallback.is_file():
                    ldconfig_bin = str(fallback)
                    break
            except OSError:
                continue

    if ldconfig_bin is not None:
        try:
            proc = subprocess.run(
                [ldconfig_bin, "-p"],
                capture_output=True,
                text=True,
                env={**os.environ, "LC_ALL": "C"},
                timeout=15,
                check=False,
            )
            if proc.returncode == 0:
                resolved = _parse_ldconfig_spice_path(proc.stdout)
                if resolved is not None:
                    try:
                        if resolved.is_file():
                            return resolved
                    except OSError:
                        pass
        except (OSError, subprocess.TimeoutExpired):
            pass

    for candidate in _SPICE_LIB_CANDIDATES:
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


def should_disable_spice_for_source_build() -> bool:
    """Probe host libspice-server.so with `LC_ALL=C ldd` for missing transitive libraries."""
    ldd_bin = shutil.which("ldd")
    if ldd_bin is None:
        return False

    target = _find_spice_library()
    if target is None:
        return False

    try:
        proc = subprocess.run(
            [ldd_bin, "--", str(target)],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False

    if proc.returncode != 0:
        return False
    return detect_spice_openssl_mismatch(f"{proc.stdout}\n{proc.stderr}")


def _patch_install_ctl_disable_spice(script_text: str) -> tuple[str, bool]:
    """Patch Linux/x86_64 QEMU_CONFIGURE in scripts/install-ctl.sh to disable SPICE server."""
    match = _LINUX_X64_CASE_RE.search(script_text)
    if match is None:
        raise EngineInstallError(
            "Could not locate Linux/x86_64 QEMU_CONFIGURE=(...) block in scripts/install-ctl.sh",
            hint="Upstream reims-vgpu scripts/install-ctl.sh format may have changed.",
        )

    prefix = match.group(1)
    configure_block = match.group(2)
    has_enable = bool(_ENABLE_SPICE_FLAG_RE.search(configure_block))
    has_disable = bool(_DISABLE_SPICE_FLAG_RE.search(configure_block))
    if not has_enable and not has_disable:
        raise EngineInstallError(
            "Linux/x86_64 QEMU_CONFIGURE=(...) block in scripts/install-ctl.sh contains "
            "neither --enable-spice nor --disable-spice",
            hint="Upstream reims-vgpu scripts/install-ctl.sh format may have changed.",
        )
    if not has_enable:
        return script_text, False

    has_protocol = bool(_ENABLE_SPICE_PROTOCOL_FLAG_RE.search(configure_block))
    replacement = "--disable-spice" if has_protocol else "--disable-spice --enable-spice-protocol"
    new_block = _ENABLE_SPICE_FLAG_RE.sub(replacement, configure_block)
    patched = script_text[: match.start()] + prefix + new_block + script_text[match.end() :]
    return patched, patched != script_text


def _load_manifest_file(manifest_path: Path) -> tuple[Path | None, dict[str, Any]]:
    if not manifest_path.is_file():
        return None, {}
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return manifest_path, data
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        pass
    return manifest_path, {}


def _load_manifest(engine_root: Path | None) -> tuple[Path | None, dict[str, Any]]:
    if engine_root is None:
        return None, {}
    return _load_manifest_file(engine_root / "engine-manifest.json")


def _source_manifest_path(paths: SimboxPaths) -> Path:
    return paths.engine_dir / "source-manifest.json"


def get_engine_status(paths: SimboxPaths) -> EngineStatus:
    """Inspect installed reims-vgpu binaries, QEMU executables, and manifest metadata."""
    reims_ctl = find_reims_ctl(paths)
    qemu_x64 = find_qemu_binary("x86_64", paths)
    qemu_arm64 = find_qemu_binary("aarch64", paths)
    tools = {name: find_engine_tool(name, paths) for name in _COMPANION_TOOLS}

    current_resolved: Path | None = None
    if paths.engine_current_link.exists():
        current_resolved = paths.engine_current_link.resolve()

    engine_root: Path | None = None
    reims_under_current = False
    if reims_ctl is None:
        engine_root = current_resolved
    else:
        reims_resolved = reims_ctl.resolve()
        if current_resolved is not None and reims_resolved.is_relative_to(current_resolved):
            engine_root = current_resolved
            reims_under_current = True
        else:
            candidate_root = reims_resolved.parent.parent
            if not is_generic_system_root(candidate_root):
                engine_root = candidate_root

    manifest_path, manifest = _load_manifest(engine_root)
    if (
        not manifest
        and reims_ctl is not None
        and not reims_under_current
        and _source_manifest_path(paths).is_file()
    ):
        manifest_path, manifest = _load_manifest_file(_source_manifest_path(paths))
        if engine_root is None and paths.engine_source_dir.is_dir():
            engine_root = paths.engine_source_dir

    return EngineStatus(
        installed=reims_ctl is not None,
        version=manifest.get("version"),
        tag=manifest.get("tag"),
        source=manifest.get("source"),
        engine_root=engine_root,
        reims_ctl=reims_ctl,
        qemu_x86_64=qemu_x64,
        qemu_aarch64=qemu_arm64,
        tools=tools,
        manifest_path=manifest_path,
        sha256=manifest.get("sha256"),
        installed_at=manifest.get("installed_at"),
    )


def check_engine_libs(paths: SimboxPaths) -> list[LibCheckResult]:
    """Run `ldd` on discovered engine binaries and report any missing shared libraries."""
    targets: list[tuple[str, Path | None]] = [
        ("reims-ctl", find_reims_ctl(paths)),
        ("qemu-system-x86_64", find_qemu_binary("x86_64", paths)),
        ("qemu-system-aarch64", find_qemu_binary("aarch64", paths)),
        ("reims-vgpu-compile", find_engine_tool("reims-vgpu-compile", paths)),
    ]

    ldd_bin = shutil.which("ldd")
    ldd_env = {**os.environ, "LC_ALL": "C"}
    results: list[LibCheckResult] = []
    for name, binary_path in targets:
        if binary_path is None:
            results.append(LibCheckResult(binary_name=name, binary_path=None, present=False))
            continue
        if ldd_bin is None:
            results.append(
                LibCheckResult(
                    binary_name=name,
                    binary_path=binary_path,
                    present=True,
                    error="ldd binary not found in PATH",
                )
            )
            continue

        try:
            proc = subprocess.run(
                [ldd_bin, str(binary_path)],
                capture_output=True,
                text=True,
                env=ldd_env,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            results.append(
                LibCheckResult(
                    binary_name=name,
                    binary_path=binary_path,
                    present=True,
                    error=str(exc),
                )
            )
            continue

        combined = f"{proc.stdout}\n{proc.stderr}"
        missing = tuple(parse_ldd_missing(combined))
        # Static executables make ldd exit 1 with "not a dynamic executable" — treat as clean.
        if (
            proc.returncode != 0
            and "not a dynamic executable" not in combined.lower()
            and not missing
        ):
            err_msg = (
                proc.stderr.strip() or proc.stdout.strip() or f"ldd exited with {proc.returncode}"
            )
            results.append(
                LibCheckResult(
                    binary_name=name,
                    binary_path=binary_path,
                    present=True,
                    missing_libs=missing,
                    error=err_msg,
                )
            )
        else:
            results.append(
                LibCheckResult(
                    binary_name=name,
                    binary_path=binary_path,
                    present=True,
                    missing_libs=missing,
                )
            )
    return results


def _ensure_free_disk_space(target_dir: Path, min_bytes: int) -> None:
    probe = target_dir.expanduser()
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    usage = shutil.disk_usage(probe)
    if usage.free < min_bytes:
        free_gib = usage.free / (1024**3)
        need_gib = min_bytes / (1024**3)
        raise DiskSpaceError(
            f"Insufficient free disk space at {probe}: {free_gib:.2f} GiB free, "
            f"need at least {need_gib:.2f} GiB",
            path=probe,
            required_bytes=min_bytes,
            available_bytes=usage.free,
            hint="Free up disk space or set SIMBOX_HOME on another volume.",
        )


def _fetch_releases(
    api_url: str = REIMS_RELEASES_API,
    *,
    tag: str | None = None,
    timeout: float = 30.0,
) -> list[dict[str, Any]]:
    base_url = api_url.rstrip("/")
    if tag is not None:
        quoted_tag = urllib.parse.quote(tag, safe="")
        target_url = f"{base_url}/tags/{quoted_tag}"
    else:
        target_url = f"{base_url}?per_page=50" if "?" not in base_url else base_url

    _validate_https_url(target_url, allowed_hosts=_ALLOWED_API_HOSTS)
    req = urllib.request.Request(
        target_url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.github+json",
        },
    )
    opener = _build_url_opener(_ALLOWED_API_HOSTS)
    deadline = time.monotonic() + timeout
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw_bytes = _read_bounded_stream(
                resp,
                max_bytes=MAX_RELEASES_JSON_BYTES,
                deadline=deadline,
                url=target_url,
            )
        payload = json.loads(raw_bytes.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if tag is not None and exc.code == 404:
            raise EngineInstallError(
                f"Release tag {tag!r} was not found in reims-vgpu releases"
            ) from exc
        raise EngineInstallError(
            f"Failed to fetch reims-vgpu releases from {target_url}: {exc}"
        ) from exc
    except EngineInstallError:
        raise
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        json.JSONDecodeError,
        UnicodeDecodeError,
        OSError,
        ValueError,
    ) as exc:
        raise EngineInstallError(
            f"Failed to fetch reims-vgpu releases from {target_url}: {exc}"
        ) from exc

    if tag is not None:
        if not isinstance(payload, dict):
            raise EngineInstallError(
                "Unexpected GitHub release-by-tag response format (expected JSON object)"
            )
        return [payload]

    if not isinstance(payload, list):
        raise EngineInstallError("Unexpected GitHub releases response format (expected JSON list)")
    return payload


def _download_to_file(
    url: str,
    dest_path: Path,
    timeout: float = 120.0,
    *,
    max_bytes: int = MAX_ARCHIVE_DOWNLOAD_BYTES,
) -> Path:
    _validate_https_url(url, allowed_hosts=_ALLOWED_DOWNLOAD_HOSTS)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    opener = _build_url_opener(_ALLOWED_DOWNLOAD_HOSTS)
    deadline = time.monotonic() + timeout
    completed = False
    try:
        with opener.open(req, timeout=timeout) as resp, dest_path.open("wb") as out:
            _read_bounded_stream(
                resp,
                max_bytes=max_bytes,
                deadline=deadline,
                url=url,
                sink=out,
            )
        completed = True
    except EngineInstallError:
        raise
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        UnicodeDecodeError,
        OSError,
        ValueError,
    ) as exc:
        raise EngineInstallError(f"Failed to download {url}: {exc}") from exc
    finally:
        if not completed:
            dest_path.unlink(missing_ok=True)
    return dest_path


def _atomic_update_symlink(link_path: Path, target: Path) -> None:
    link_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_link = link_path.parent / f".{link_path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    try:
        os.symlink(target, tmp_link)
        os.replace(tmp_link, link_path)
    except OSError as exc:
        tmp_link.unlink(missing_ok=True)
        raise EngineInstallError(
            f"Failed to atomically update symlink {link_path} -> {target}: {exc}"
        ) from exc


def _remove_path_force(path: Path) -> None:
    """Remove a file, symlink (including dangling), or directory tree without raising."""
    if not os.path.lexists(path):
        return
    if path.is_symlink() or not path.is_dir():
        path.unlink(missing_ok=True)
    else:
        shutil.rmtree(path, ignore_errors=True)


def _try_atomic_dir_exchange(path_a: Path, path_b: Path) -> bool:
    """Atomically exchange two paths via Linux glibc renameat2(RENAME_EXCHANGE) if available."""
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        renameat2 = libc.renameat2
    except (OSError, AttributeError):
        return False

    renameat2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    renameat2.restype = ctypes.c_int
    rc = renameat2(
        _AT_FDCWD,
        os.fsencode(path_a),
        _AT_FDCWD,
        os.fsencode(path_b),
        _RENAME_EXCHANGE,
    )
    return rc == 0


def _normalize_extracted_release(staging_dir: Path) -> Path:
    """Unwrap single top-level directory and ensure <release>/bin/reims-ctl is an executable."""
    entries = list(staging_dir.iterdir())
    if len(entries) == 1 and entries[0].is_dir() and not entries[0].is_symlink():
        root = entries[0]
    else:
        root = staging_dir

    bin_dir = root / "bin"
    if os.path.lexists(bin_dir) and (bin_dir.is_symlink() or not bin_dir.is_dir()):
        raise EngineInstallError(
            "Extracted reims-vgpu archive has a symlink or non-directory at bin/"
        )

    reims_ctl = bin_dir / "reims-ctl"
    if os.path.lexists(reims_ctl):
        if reims_ctl.is_symlink() or not reims_ctl.is_file():
            raise EngineInstallError(
                "Extracted bin/reims-ctl must be a regular executable file, not a symlink"
            )
        if not os.access(reims_ctl, os.X_OK):
            raise EngineInstallError("Extracted bin/reims-ctl is not executable")
        return root

    top_ctl = root / "reims-ctl"
    if os.path.lexists(top_ctl):
        if top_ctl.is_symlink() or not top_ctl.is_file():
            raise EngineInstallError(
                "Extracted reims-ctl must be a regular executable file, not a symlink"
            )
        if not os.access(top_ctl, os.X_OK):
            raise EngineInstallError("Extracted reims-ctl is not executable")
        bin_dir.mkdir(parents=True, exist_ok=True)
        shutil.move(str(top_ctl), str(reims_ctl))
        # Only relocate bin/ companions; never relocate reims-vgpu-compile out of qemu/bin/.
        for tool in _BIN_COMPANION_TOOLS:
            top_tool = root / tool
            if top_tool.is_file() and not top_tool.is_symlink():
                shutil.move(str(top_tool), str(bin_dir / tool))
        return root

    raise EngineInstallError(
        "Extracted reims-vgpu archive does not contain executable bin/reims-ctl or reims-ctl"
    )


def install_prebuilt_engine(
    paths: SimboxPaths,
    tag: str | None = None,
    force: bool = False,
    include_prerelease: bool = False,
) -> EngineStatus:
    """Download, SHA-256 verify, safely extract, and atomically activate a reims-vgpu release."""
    _ensure_free_disk_space(paths.home, MIN_INSTALL_FREE_BYTES)
    try:
        paths.ensure_dirs()
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to prepare simbox directories under {paths.home}: {exc}",
            hint="Check directory permissions or set SIMBOX_HOME to a writable path.",
        ) from exc

    releases = _fetch_releases(tag=tag)
    release = select_linux_x86_64_release(releases, tag=tag, include_prerelease=include_prerelease)

    _validate_safe_segment(release.version, label="release version")
    _validate_safe_segment(release.archive_asset.name, label="archive asset name")

    releases_root = paths.engine_releases_dir.resolve()
    release_dir = paths.engine_releases_dir / release.version
    if release_dir.parent.resolve() != releases_root or release_dir.name != release.version:
        raise EngineInstallError(f"Resolved release path {release_dir} escapes releases directory")
    if not release_dir.is_symlink() and release_dir.resolve(strict=False).parent != releases_root:
        raise EngineInstallError(f"Resolved release path {release_dir} escapes releases directory")

    if os.path.lexists(release_dir) and not force:
        if (
            release_dir.is_dir()
            and not release_dir.is_symlink()
            and (release_dir / "bin" / "reims-ctl").is_file()
            and not (release_dir / "bin" / "reims-ctl").is_symlink()
            and os.access(release_dir / "bin" / "reims-ctl", os.X_OK)
        ):
            _atomic_update_symlink(paths.engine_current_link, Path("releases") / release.version)
            _source_manifest_path(paths).unlink(missing_ok=True)
            return get_engine_status(paths)
        raise EngineInstallError(
            f"Existing release entry {release_dir} is incomplete or invalid; re-run with --force"
        )

    try:
        download_tmp_dir = Path(
            tempfile.mkdtemp(prefix=f"reims-{release.version}-", dir=paths.downloads_dir)
        )
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to create download staging directory under {paths.downloads_dir}: {exc}",
            hint="Check directory permissions or set SIMBOX_HOME to a writable path.",
        ) from exc
    staging_dir: Path | None = None
    backup_dir: Path | None = None
    failed_dir: Path | None = None

    try:
        checksums_path = _download_to_file(
            release.checksums_asset.download_url,
            download_tmp_dir / "SHA256SUMS",
            timeout=30.0,
            max_bytes=MAX_CHECKSUMS_BYTES,
        )
        try:
            checksums_text = checksums_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise EngineInstallError(f"Failed to read downloaded SHA256SUMS: {exc}") from exc

        checksums = parse_sha256sums(checksums_text)
        expected_sha256 = checksums.get(release.archive_asset.name)
        if expected_sha256 is None:
            raise EngineInstallError(
                f"SHA256SUMS does not contain an entry for {release.archive_asset.name!r}"
            )

        archive_path = _download_to_file(
            release.archive_asset.download_url,
            download_tmp_dir / release.archive_asset.name,
            timeout=300.0,
            max_bytes=MAX_ARCHIVE_DOWNLOAD_BYTES,
        )
        verified_sha256 = verify_sha256(archive_path, expected_sha256)

        staging_dir = Path(
            tempfile.mkdtemp(prefix=f".stage-{release.version}-", dir=paths.engine_releases_dir)
        )
        safe_extract_tar_gz(archive_path, staging_dir)
        normalized_root = _normalize_extracted_release(staging_dir)

        manifest_payload = {
            "version": release.version,
            "tag": release.tag,
            "sha256": verified_sha256,
            "installed_at": datetime.now(UTC).isoformat(),
            "source": "prebuilt",
            "archive_name": release.archive_asset.name,
        }
        atomic_write_json(normalized_root / "engine-manifest.json", manifest_payload)

        exchanged = False
        had_existing = os.path.lexists(release_dir)
        if had_existing:
            if release_dir.is_dir() and not release_dir.is_symlink():
                exchanged = _try_atomic_dir_exchange(normalized_root, release_dir)
            if exchanged:
                # normalized_root now holds the previous release_dir contents.
                backup_dir = normalized_root
            else:
                backup_dir = paths.engine_releases_dir / (
                    f".backup-{release.version}-{secrets.token_hex(4)}"
                )
                os.rename(release_dir, backup_dir)

        try:
            if not exchanged:
                os.rename(normalized_root, release_dir)
            _atomic_update_symlink(paths.engine_current_link, Path("releases") / release.version)
        except BaseException:
            if backup_dir is not None and os.path.lexists(backup_dir):
                restored = False
                if (
                    exchanged
                    and os.path.lexists(release_dir)
                    and release_dir.is_dir()
                    and not release_dir.is_symlink()
                ):
                    restored = _try_atomic_dir_exchange(backup_dir, release_dir)
                if not restored:
                    if os.path.lexists(release_dir):
                        failed_dir = paths.engine_releases_dir / (
                            f".failed-{release.version}-{secrets.token_hex(4)}"
                        )
                        try:
                            os.rename(release_dir, failed_dir)
                        except OSError:
                            _remove_path_force(release_dir)
                    try:
                        os.rename(backup_dir, release_dir)
                    except OSError as exc:
                        preserved_backup = backup_dir
                        backup_dir = None
                        if exchanged:
                            # Previous release resides under staging_dir; keep it intact.
                            staging_dir = None
                        raise EngineInstallError(
                            "Failed to restore previous engine release; "
                            f"it remains preserved at {preserved_backup}: {exc}"
                        ) from exc
                else:
                    failed_dir = backup_dir
                backup_dir = None
            elif not had_existing and os.path.lexists(release_dir):
                failed_dir = paths.engine_releases_dir / (
                    f".failed-{release.version}-{secrets.token_hex(4)}"
                )
                try:
                    os.rename(release_dir, failed_dir)
                except OSError:
                    _remove_path_force(release_dir)
            raise

        _source_manifest_path(paths).unlink(missing_ok=True)
    finally:
        _remove_path_force(download_tmp_dir)
        if backup_dir is not None:
            _remove_path_force(backup_dir)
        if failed_dir is not None:
            _remove_path_force(failed_dir)
        if staging_dir is not None:
            _remove_path_force(staging_dir)

    return get_engine_status(paths)


def _run_checked(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 300.0,
) -> subprocess.CompletedProcess[str]:
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise SubprocessError(
            f"Command timed out after {timeout:.0f}s: {' '.join(cmd)}",
            cmd=cmd,
        ) from exc
    except OSError as exc:
        raise SubprocessError(
            f"Failed to launch command {' '.join(cmd)}: {exc}",
            cmd=cmd,
        ) from exc

    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or "no output"
        raise SubprocessError(
            f"Command failed (exit {proc.returncode}): {' '.join(cmd)}\n{detail}",
            cmd=cmd,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )
    return proc


def install_engine_from_source(
    paths: SimboxPaths,
    ref: str = "master",
    disable_spice: bool | None = None,
) -> EngineStatus:
    """Shallow-clone reims-vgpu (no --recursive) and run scripts/install-ctl.sh --yes."""
    validated_ref = _validate_git_ref(ref)
    if disable_spice is not None and not isinstance(disable_spice, bool):
        raise EngineInstallError(
            f"disable_spice must be True, False, or None, got {disable_spice!r}"
        )
    _ensure_free_disk_space(paths.home, MIN_INSTALL_FREE_BYTES)
    try:
        paths.ensure_dirs()
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to prepare simbox directories under {paths.home}: {exc}",
            hint="Check directory permissions or set SIMBOX_HOME to a writable path.",
        ) from exc

    git_bin = shutil.which("git")
    if git_bin is None:
        raise EngineInstallError(
            "git is required to build reims-vgpu from source",
            hint="Install git and retry 'simbox engine install --from-source'.",
        )
    bash_bin = shutil.which("bash")
    if bash_bin is None:
        raise EngineInstallError(
            "bash is required to run reims-vgpu's scripts/install-ctl.sh",
            hint="Install bash and retry 'simbox engine install --from-source'.",
        )

    src_dir = paths.engine_source_dir
    if (src_dir / ".git").exists():
        _run_checked(
            [git_bin, "-C", str(src_dir), "fetch", "--depth", "1", "origin", "--", validated_ref]
        )
        _run_checked([git_bin, "-C", str(src_dir), "checkout", "--force", "FETCH_HEAD"])
    else:
        src_dir.parent.mkdir(parents=True, exist_ok=True)
        if os.path.lexists(src_dir):
            _remove_path_force(src_dir)
        if _FULL_SHA_RE.match(validated_ref):
            src_dir.mkdir(parents=True, exist_ok=True)
            _run_checked([git_bin, "-C", str(src_dir), "init"])
            _run_checked(
                [git_bin, "-C", str(src_dir), "remote", "add", "origin", "--", REIMS_REPO_URL]
            )
            _run_checked(
                [
                    git_bin,
                    "-C",
                    str(src_dir),
                    "fetch",
                    "--depth",
                    "1",
                    "origin",
                    "--",
                    validated_ref,
                ]
            )
            _run_checked([git_bin, "-C", str(src_dir), "checkout", "--force", "FETCH_HEAD"])
        else:
            _run_checked(
                [
                    git_bin,
                    "clone",
                    "--depth",
                    "1",
                    "--branch",
                    validated_ref,
                    "--",
                    REIMS_REPO_URL,
                    str(src_dir),
                ]
            )

    install_script = src_dir / "scripts" / "install-ctl.sh"
    if not install_script.is_file():
        raise EngineInstallError(
            f"Source installer script not found at {install_script}",
            hint="Verify the selected git ref contains scripts/install-ctl.sh.",
        )

    effective_disable_spice = (
        should_disable_spice_for_source_build() if disable_spice is None else disable_spice
    )
    original_script: str | None = None
    script_patched = False
    if effective_disable_spice:
        try:
            original_script = install_script.read_text(encoding="utf-8")
            patched_script, changed = _patch_install_ctl_disable_spice(original_script)
            if changed:
                atomic_write_text(install_script, patched_script)
                script_patched = True
        except EngineInstallError:
            raise
        except (OSError, UnicodeDecodeError) as exc:
            raise EngineInstallError(
                f"Failed to patch {install_script} to disable SPICE: {exc}",
                hint="Check write permissions on the cloned reims-vgpu source directory.",
            ) from exc

    env = dict(os.environ)
    env["REIMS_INSTALL_SKIP_HOST_CHECKS"] = "1"
    try:
        _run_checked(
            [bash_bin, str(install_script), "--yes"],
            cwd=src_dir,
            env=env,
            timeout=1800.0,
        )
    finally:
        if script_patched and original_script is not None:
            try:
                atomic_write_text(install_script, original_script)
            except OSError as exc:
                logger.warning("Failed to restore original %s after build: %s", install_script, exc)

    # Remove stale prebuilt symlink so find_reims_ctl() resolves the freshly built source binary.
    if os.path.lexists(paths.engine_current_link):
        _remove_path_force(paths.engine_current_link)

    atomic_write_json(
        _source_manifest_path(paths),
        {
            "source": "source",
            "tag": validated_ref,
            "version": None,
            "spice_disabled": effective_disable_spice,
            "installed_at": datetime.now(UTC).isoformat(),
        },
    )
    return get_engine_status(paths)
