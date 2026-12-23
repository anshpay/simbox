"""x86sim AppImage GitHub release selection, SHA-256 + ELF64 verification, and atomic install."""

from __future__ import annotations

import contextlib
import fcntl
import json
import logging
import os
import secrets
import shutil
import stat
import struct
import tempfile
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from simbox.compat import UPSTREAM_COMPAT_BASELINES
from simbox.core.archive import parse_sha256sums, verify_sha256
from simbox.core.fs import (
    atomic_write_json,
    fsync_dir,
    remove_path_force,
    try_atomic_dir_exchange,
)
from simbox.core.net import (
    ALLOWED_API_HOSTS,
    ALLOWED_DOWNLOAD_HOSTS,
    MAX_CHECKSUMS_BYTES,
    MAX_RELEASES_JSON_BYTES,
    USER_AGENT,
    build_url_opener,
    download_https_file,
    read_bounded_stream,
    validate_https_url,
)
from simbox.core.validate import strict_json_loads, validate_safe_segment
from simbox.errors import DiskSpaceError, EngineInstallError
from simbox.native.models import (
    MAX_MANIFEST_BYTES,
    MAX_RELEASE_PAGES,
    MAX_X86SIM_APPIMAGE_BYTES,
    MIN_X86SIM_INSTALL_FREE_BYTES,
    X86SIM_RELEASES_API,
    X86SimInstallStatus,
    X86SimReleaseAsset,
    X86SimReleaseInfo,
    check_x86sim_host_supported,
    validate_timeout,
)
from simbox.paths import SimboxPaths, find_x86sim_binary

logger = logging.getLogger("simbox.native")

_ELF_MAGIC = b"\x7fELF"
_ELFCLASS64 = 2
_ELFDATA2LSB = 1
_EV_CURRENT = 1
_ET_EXEC = 2
_ET_DYN = 3
_EM_X86_64 = 62
_ELF64_EHDR_SIZE = 64
_ELF64_PHDR_MIN_SIZE = 56
_ELF64_SHDR_MIN_SIZE = 64

_ALLOWED_API_HOSTS = ALLOWED_API_HOSTS
_ALLOWED_DOWNLOAD_HOSTS = ALLOWED_DOWNLOAD_HOSTS
_MAX_MANIFEST_BYTES = MAX_MANIFEST_BYTES
_MAX_RELEASE_PAGES = MAX_RELEASE_PAGES
_strict_json_loads = strict_json_loads
_validate_safe_segment = validate_safe_segment
_validate_https_url = validate_https_url
_validate_timeout = validate_timeout
_build_url_opener = build_url_opener
_read_bounded_stream = read_bounded_stream
_remove_path_force = remove_path_force
_try_atomic_dir_exchange = try_atomic_dir_exchange
_fsync_dir = fsync_dir


def _verify_elf64_x86_64(file_path: Path) -> None:
    """Verify downloaded AppImage has a complete, structurally valid 64-bit x86-64 ELF header."""
    try:
        with file_path.open("rb") as handle:
            st = os.fstat(handle.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise EngineInstallError(
                    f"Downloaded file {file_path.name} is not a regular file",
                    hint="Verify the release asset is a Linux x86-64 AppImage.",
                )
            hdr = handle.read(_ELF64_EHDR_SIZE)
    except EngineInstallError:
        raise
    except OSError as exc:
        raise EngineInstallError(f"Failed to read downloaded binary header: {exc}") from exc

    if st.st_size < _ELF64_EHDR_SIZE or len(hdr) < _ELF64_EHDR_SIZE or hdr[:4] != _ELF_MAGIC:
        raise EngineInstallError(
            f"Downloaded file {file_path.name} is not a valid ELF64 executable "
            "(complete 64-byte header required)",
            hint="Verify the release asset is a complete Linux x86-64 AppImage.",
        )
    ei_class = hdr[4]
    ei_data = hdr[5]
    ei_version = hdr[6]
    if ei_class != _ELFCLASS64 or ei_data != _ELFDATA2LSB or ei_version != _EV_CURRENT:
        raise EngineInstallError(
            f"Downloaded file {file_path.name} is not a 64-bit little-endian ELF binary"
        )
    (
        e_type,
        e_machine,
        e_version,
        _e_entry,
        e_phoff,
        e_shoff,
        _e_flags,
        e_ehsize,
        e_phentsize,
        e_phnum,
        e_shentsize,
        e_shnum,
        _e_shstrndx,
    ) = struct.unpack_from("<HHIQQQIHHHHHH", hdr, 16)
    if e_type not in (_ET_EXEC, _ET_DYN):
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has unexpected ELF type {e_type} "
            "(expected ET_EXEC or ET_DYN)"
        )
    if e_machine != _EM_X86_64:
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has unexpected ELF machine {e_machine} "
            f"(expected x86-64 / {_EM_X86_64})"
        )
    if e_version != _EV_CURRENT:
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has invalid ELF version {e_version}"
        )
    if e_ehsize < _ELF64_EHDR_SIZE or e_ehsize > st.st_size:
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has truncated or invalid ELF header size {e_ehsize}"
        )
    if (
        e_phnum == 0
        or e_phentsize < _ELF64_PHDR_MIN_SIZE
        or e_phoff < _ELF64_EHDR_SIZE
        or e_phoff + e_phnum * e_phentsize > st.st_size
    ):
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has truncated or invalid ELF program header table"
        )
    if e_shnum > 0 and (
        e_shentsize < _ELF64_SHDR_MIN_SIZE
        or e_shoff < _ELF64_EHDR_SIZE
        or e_shoff + e_shnum * e_shentsize > st.st_size
    ):
        raise EngineInstallError(
            f"Downloaded file {file_path.name} has truncated or invalid ELF section header table"
        )


def _extract_x86sim_release_assets(
    release: dict[str, Any],
) -> tuple[X86SimReleaseAsset | None, X86SimReleaseAsset | None]:
    raw_assets = release.get("assets")
    if not isinstance(raw_assets, list):
        return None, None
    version = str(release.get("tag_name") or "").strip().lstrip("v")
    appimage_asset: X86SimReleaseAsset | None = None
    checksums_asset: X86SimReleaseAsset | None = None
    for asset in raw_assets:
        if not isinstance(asset, dict):
            continue
        name = str(asset.get("name", ""))
        url = str(asset.get("browser_download_url", ""))
        raw_size = asset.get("size", 0)
        size = 0 if isinstance(raw_size, bool) or not isinstance(raw_size, int) else raw_size
        if not name or not url:
            continue
        if name == f"x86sim-{version}-x86_64.AppImage":
            appimage_asset = X86SimReleaseAsset(name=name, download_url=url, size=size)
        elif name == "SHA256SUMS":
            checksums_asset = X86SimReleaseAsset(name=name, download_url=url, size=size)
    return appimage_asset, checksums_asset


def select_x86sim_release(
    releases: list[dict[str, Any]],
    tag: str | None = None,
    *,
    include_prerelease: bool = False,
) -> X86SimReleaseInfo:
    """Select the requested tag or newest x86sim x86_64 AppImage release with SHA256SUMS."""

    if not releases:
        raise EngineInstallError("No releases returned from x86sim GitHub API")

    def _build(
        rel: dict[str, Any],
        rel_tag: str,
        app: X86SimReleaseAsset,
        sums: X86SimReleaseAsset,
    ) -> X86SimReleaseInfo:
        version = rel_tag.lstrip("v") or rel_tag
        _validate_safe_segment(version, label="x86sim release version")
        _validate_safe_segment(app.name, label="x86sim AppImage filename")
        return X86SimReleaseInfo(
            tag=rel_tag,
            version=version,
            name=str(rel.get("name") or rel_tag),
            appimage_asset=app,
            checksums_asset=sums,
            published_at=str(rel.get("published_at") or ""),
        )

    if tag is not None:
        for release in releases:
            if not isinstance(release, dict):
                continue
            if release.get("tag_name") == tag:
                app_asset, sums_asset = _extract_x86sim_release_assets(release)
                if app_asset is None or sums_asset is None:
                    raise EngineInstallError(
                        f"x86sim release {tag!r} is missing "
                        f"x86sim-{tag.lstrip('v')}-x86_64.AppImage or SHA256SUMS"
                    )
                return _build(release, tag, app_asset, sums_asset)
        raise EngineInstallError(f"x86sim release tag {tag!r} not found")

    candidates: list[X86SimReleaseInfo] = []
    skipped_prerelease = False
    for release in releases:
        if not isinstance(release, dict):
            continue
        if release.get("draft"):
            continue
        rel_tag = str(release.get("tag_name") or "").strip()
        if not rel_tag:
            continue
        app_asset, sums_asset = _extract_x86sim_release_assets(release)
        if app_asset is None or sums_asset is None:
            continue
        if release.get("prerelease") and not include_prerelease:
            skipped_prerelease = True
            continue
        candidates.append(_build(release, rel_tag, app_asset, sums_asset))

    if not candidates:
        if skipped_prerelease and not include_prerelease:
            raise EngineInstallError(
                "No stable x86sim release found (only pre-releases matched).",
                hint="Pass --prerelease or --tag <TAG> to install a specific release.",
            )
        raise EngineInstallError(
            "No published x86sim release found with x86sim-*-x86_64.AppImage and SHA256SUMS."
        )

    candidates.sort(key=lambda item: item.published_at or "", reverse=True)
    return candidates[0]


def _fetch_x86sim_releases(
    *,
    tag: str | None = None,
    timeout: float = 30.0,
    include_prerelease: bool = False,
) -> list[dict[str, Any]]:
    import http.client
    import urllib.error
    import urllib.parse
    import urllib.request

    clean_timeout = _validate_timeout(timeout)
    opener = _build_url_opener(_ALLOWED_API_HOSTS)
    deadline = time.monotonic() + clean_timeout

    def _fetch_json(url: str) -> Any:
        _validate_https_url(url, allowed_hosts=_ALLOWED_API_HOSTS)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise EngineInstallError(
                f"Timed out querying x86sim GitHub releases after {clean_timeout:.1f}s",
                hint="Retry or pass --tag <TAG>.",
            )
        req = urllib.request.Request(  # noqa: S310  # HTTPS URL/host validated above
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "User-Agent": USER_AGENT,
            },
        )
        try:
            with opener.open(req, timeout=remaining) as resp:
                raw = _read_bounded_stream(
                    resp,
                    max_bytes=MAX_RELEASES_JSON_BYTES,
                    deadline=deadline,
                    url=url,
                )
        except EngineInstallError:
            raise
        except urllib.error.HTTPError as exc:
            raise EngineInstallError(
                f"GitHub API request for x86sim failed with HTTP {exc.code}: {exc.reason}",
                hint="Verify network connectivity or pass --tag <TAG>.",
            ) from exc
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OSError,
            UnicodeDecodeError,
            ValueError,
        ) as exc:
            raise EngineInstallError(
                f"Failed to query x86sim GitHub releases: {exc}",
                hint="Check internet connectivity and TLS certificates.",
            ) from exc
        try:
            return _strict_json_loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise EngineInstallError(f"Invalid JSON returned by x86sim GitHub API: {exc}") from exc

    if tag is not None:
        clean_tag = _validate_safe_segment(tag, label="release tag")
        url = f"{X86SIM_RELEASES_API}/tags/{urllib.parse.quote(clean_tag, safe='')}"
        data = _fetch_json(url)
        if not isinstance(data, dict):
            raise EngineInstallError("Unexpected GitHub release object for pinned x86sim tag")
        return [data]

    per_page = 30
    collected: list[dict[str, Any]] = []
    for page in range(1, _MAX_RELEASE_PAGES + 1):
        url = f"{X86SIM_RELEASES_API}?per_page={per_page}&page={page}"
        data = _fetch_json(url)
        if not isinstance(data, list):
            raise EngineInstallError("Unexpected GitHub releases list payload for x86sim")
        page_entries = [entry for entry in data if isinstance(entry, dict)]
        collected.extend(page_entries)
        has_eligible = False
        for rel in page_entries:
            if rel.get("draft"):
                continue
            if not include_prerelease and rel.get("prerelease"):
                continue
            app_asset, sums_asset = _extract_x86sim_release_assets(rel)
            if app_asset is not None and sums_asset is not None:
                has_eligible = True
                break
        if has_eligible or len(data) < per_page:
            break
    return collected


def _download_x86sim_file(
    url: str,
    dest: Path,
    *,
    max_bytes: int,
    timeout: float,
    progress: Callable[[int, int | None], None] | None = None,
) -> Path:
    clean_timeout = _validate_timeout(timeout)
    return download_https_file(
        url,
        dest,
        timeout=clean_timeout,
        max_bytes=max_bytes,
        allowed_hosts=_ALLOWED_DOWNLOAD_HOSTS,
        opener_factory=_build_url_opener,
        progress=progress,
    )


def _read_bounded_manifest_json_optional(path: Path) -> dict[str, Any] | None:
    """Read a small regular JSON manifest with O_NOFOLLOW|O_NONBLOCK and a strict size cap."""
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = -1
    try:
        fd = os.open(path, open_flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > _MAX_MANIFEST_BYTES:
            return None
        chunks: list[bytes] = []
        total = 0
        while total <= _MAX_MANIFEST_BYTES:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > _MAX_MANIFEST_BYTES:
                return None
            chunks.append(chunk)
        raw = b"".join(chunks)
        parsed = _strict_json_loads(raw.decode("utf-8"))
        return parsed if isinstance(parsed, dict) else None
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _read_bounded_manifest_json(path: Path) -> dict[str, Any]:
    """Read a small regular JSON manifest, returning {} when missing or invalid."""
    parsed = _read_bounded_manifest_json_optional(path)
    return parsed if parsed is not None else {}


@contextlib.contextmanager
def _x86sim_install_lock(x86sim_dir: Path) -> Iterator[None]:
    """Serialize concurrent x86sim installations under SIMBOX_HOME/engine/x86sim."""
    lock_path = x86sim_dir / ".install.lock"
    open_flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = -1
    locked = False
    try:
        try:
            x86sim_dir.mkdir(parents=True, exist_ok=True)
            fd = os.open(lock_path, open_flags, 0o600)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise EngineInstallError(
                    f"x86sim install lock path is not a regular file: {lock_path}"
                )
            fcntl.flock(fd, fcntl.LOCK_EX)
            locked = True
        except EngineInstallError:
            raise
        except OSError as exc:
            raise EngineInstallError(
                f"Failed to acquire x86sim install lock {lock_path}: {exc}"
            ) from exc
        yield
    finally:
        if fd >= 0:
            try:
                if locked:
                    with contextlib.suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                with contextlib.suppress(OSError):
                    os.close(fd)


def _atomic_swap_symlink(link_path: Path, target: Path) -> None:
    try:
        link_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to prepare symlink parent {link_path.parent}: {exc}"
        ) from exc
    tmp_link = link_path.parent / f".{link_path.name}.{secrets.token_hex(6)}.tmp"
    try:
        os.symlink(str(target), tmp_link)
        os.replace(tmp_link, link_path)
        _fsync_dir(link_path.parent)
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to activate symlink {link_path} -> {target}: {exc}"
        ) from exc
    finally:
        with contextlib.suppress(OSError):
            tmp_link.unlink(missing_ok=True)


def get_x86sim_status(paths: SimboxPaths | None = None) -> X86SimInstallStatus:
    """Inspect managed or system x86sim installation status without making network calls."""
    resolved_paths = paths or SimboxPaths()
    supported, host_note, hint = check_x86sim_host_supported()
    note = host_note if supported else f"{host_note}. {hint}"

    binary = find_x86sim_binary(resolved_paths)
    manifest_path = resolved_paths.x86sim_manifest_file

    if binary is None:
        return X86SimInstallStatus(
            installed=False,
            binary_path=None,
            host_supported=supported,
            host_note=note,
        )

    managed_root = resolved_paths.x86sim_dir
    is_managed = False
    resolved_binary: Path | None = None
    try:
        resolved_binary = binary.resolve(strict=True)
        is_managed = resolved_binary.is_relative_to(managed_root.resolve())
    except (OSError, RuntimeError):
        is_managed = False

    if is_managed and resolved_binary is not None:
        # Bind metadata strictly to the resolved release directory of the selected binary.
        selected_manifest_path = resolved_binary.parent / "install-manifest.json"
        manifest = _read_bounded_manifest_json(selected_manifest_path)
        effective_manifest_path: Path | None = (
            selected_manifest_path if selected_manifest_path.is_file() else None
        )
        is_current_target = False
        try:
            if resolved_paths.x86sim_current_link.exists():
                is_current_target = (
                    resolved_paths.x86sim_current_link.resolve(strict=True)
                    == resolved_binary.parent
                )
        except (OSError, RuntimeError):
            is_current_target = False

        if not manifest and is_current_target:
            manifest = _read_bounded_manifest_json(manifest_path)
            if manifest and manifest_path.is_file():
                effective_manifest_path = manifest_path
        elif manifest and is_current_target and manifest_path.is_file():
            effective_manifest_path = manifest_path

        if manifest:
            return X86SimInstallStatus(
                installed=True,
                binary_path=binary,
                version=str(manifest.get("version")) if manifest.get("version") else None,
                tag=str(manifest.get("tag")) if manifest.get("tag") else None,
                source=str(manifest.get("source")) if manifest.get("source") else "github-release",
                sha256=str(manifest.get("sha256")) if manifest.get("sha256") else None,
                installed_at=(
                    str(manifest.get("installed_at")) if manifest.get("installed_at") else None
                ),
                manifest_path=effective_manifest_path,
                host_supported=supported,
                host_note=note,
            )

    return X86SimInstallStatus(
        installed=True,
        binary_path=binary,
        source="system",
        manifest_path=None,
        host_supported=supported,
        host_note=note,
    )


def _rollback_x86sim_manifest(
    manifest_path: Path,
    prev_manifest_stat: os.stat_result | None,
    had_prev_manifest: bool,
    prev_manifest: dict[str, Any] | None,
) -> None:
    """Restore or remove install-manifest.json if a failed write actually changed it."""
    cur_manifest_stat: os.stat_result | None = None
    try:
        cur_manifest_stat = os.lstat(manifest_path)
    except OSError:
        cur_manifest_stat = None
    manifest_unchanged = (
        prev_manifest_stat is not None
        and cur_manifest_stat is not None
        and os.path.samestat(prev_manifest_stat, cur_manifest_stat)
    ) or (prev_manifest_stat is None and cur_manifest_stat is None)
    if manifest_unchanged:
        return
    if had_prev_manifest:
        if prev_manifest is not None:
            with contextlib.suppress(OSError):
                atomic_write_json(manifest_path, prev_manifest)
    else:
        with contextlib.suppress(OSError):
            manifest_path.unlink(missing_ok=True)


def _rollback_x86sim_current_link(
    current_link: Path,
    prev_link_stat: os.stat_result | None,
    had_prev_link: bool,
    prev_link_target: str | None,
) -> tuple[bool, Exception | None]:
    """Restore or remove the `current` symlink if a failed swap actually changed it."""
    cur_link_stat: os.stat_result | None = None
    link_restore_err: Exception | None = None
    try:
        cur_link_stat = os.lstat(current_link)
    except FileNotFoundError:
        cur_link_stat = None
    except OSError as stat_link_exc:
        cur_link_stat = None
        link_restore_err = stat_link_exc
    link_unchanged = link_restore_err is None and (
        (
            prev_link_stat is not None
            and cur_link_stat is not None
            and os.path.samestat(prev_link_stat, cur_link_stat)
        )
        or (prev_link_stat is None and cur_link_stat is None)
    )
    if link_unchanged:
        return True, None
    if prev_link_target is not None:
        try:
            _atomic_swap_symlink(current_link, Path(prev_link_target))
            return True, None
        except (EngineInstallError, OSError) as restore_link_exc:
            return False, restore_link_exc
    if not had_prev_link:
        try:
            current_link.unlink(missing_ok=True)
            return True, None
        except OSError as restore_link_exc:
            return False, restore_link_exc
    return False, OSError("previous current entry was not a symlink")


def install_x86sim(
    paths: SimboxPaths,
    *,
    tag: str | None = None,
    force: bool = False,
    include_prerelease: bool = False,
    timeout: float = 600.0,
    progress: Callable[[int, int | None], None] | None = None,
    before_activate: Callable[[], None] | None = None,
) -> X86SimInstallStatus:
    """Download, SHA-256 verify, and atomically activate one x86sim AppImage release.

    Without ``tag`` this installs the release simbox is built for, not the newest one, so an
    upstream release cannot change what a fresh install gets. ``include_prerelease`` without
    ``tag`` picks the newest release of any kind. ``before_activate`` runs after the download,
    while no other install can run, and stops the switch by raising.
    """

    if tag is None and not include_prerelease:
        tag = UPSTREAM_COMPAT_BASELINES["x86sim"].verified_tag
    clean_timeout = _validate_timeout(timeout)
    supported, reason, hint = check_x86sim_host_supported()
    if not supported:
        raise EngineInstallError(reason, hint=hint)

    try:
        paths.ensure_dirs()
        paths.x86sim_releases_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to prepare x86sim install directory {paths.x86sim_releases_dir}: {exc}"
        ) from exc

    with _x86sim_install_lock(paths.x86sim_dir):
        try:
            usage = shutil.disk_usage(paths.x86sim_releases_dir)
        except OSError as exc:
            raise EngineInstallError(f"Failed to inspect free disk space: {exc}") from exc
        if usage.free < MIN_X86SIM_INSTALL_FREE_BYTES:
            raise DiskSpaceError(
                f"Insufficient free disk space for x86sim install in {paths.x86sim_releases_dir} "
                f"({usage.free / (1024**3):.2f} GiB free, need >= 1.00 GiB)",
                path=paths.x86sim_releases_dir,
                required_bytes=MIN_X86SIM_INSTALL_FREE_BYTES,
                available_bytes=usage.free,
                hint="Free at least 1 GiB in SIMBOX_HOME before installing x86sim.",
            )

        releases = _fetch_x86sim_releases(
            tag=tag,
            timeout=min(clean_timeout, 60.0),
            include_prerelease=include_prerelease,
        )
        selected = select_x86sim_release(releases, tag=tag, include_prerelease=include_prerelease)

        releases_root = paths.x86sim_releases_dir
        release_dir = releases_root / selected.version
        try:
            resolved_releases_root = releases_root.resolve(strict=True)
            resolved_release_parent = release_dir.parent.resolve(strict=True)
            if (
                release_dir.parent != releases_root
                or resolved_release_parent != resolved_releases_root
                or not (resolved_releases_root / selected.version).is_relative_to(
                    resolved_releases_root
                )
            ):
                raise EngineInstallError(
                    f"Refusing x86sim release path outside {releases_root}: {release_dir}"
                )
        except EngineInstallError:
            raise
        except (OSError, RuntimeError) as exc:
            raise EngineInstallError(
                f"Failed to validate x86sim release directory {release_dir}: {exc}"
            ) from exc

        installed_appimage = release_dir / "x86sim.AppImage"
        # Check reuse strictly against the managed `current` target, independent of
        # SIMBOX_X86SIM_BIN or PATH discovery overrides.
        if not force and installed_appimage.is_file() and os.access(installed_appimage, os.X_OK):
            managed_current_points_here = False
            try:
                if paths.x86sim_current_link.exists():
                    managed_current_points_here = paths.x86sim_current_link.resolve(
                        strict=True
                    ) == release_dir.resolve(strict=True)
            except (OSError, RuntimeError):
                managed_current_points_here = False
            release_manifest = _read_bounded_manifest_json(release_dir / "install-manifest.json")
            if managed_current_points_here and release_manifest.get("tag") == selected.tag:
                return X86SimInstallStatus(
                    installed=True,
                    binary_path=paths.x86sim_current_link / "x86sim.AppImage",
                    version=(
                        str(release_manifest.get("version"))
                        if release_manifest.get("version")
                        else selected.version
                    ),
                    tag=selected.tag,
                    source=(
                        str(release_manifest.get("source"))
                        if release_manifest.get("source")
                        else "github-release"
                    ),
                    sha256=(
                        str(release_manifest.get("sha256"))
                        if release_manifest.get("sha256")
                        else None
                    ),
                    installed_at=(
                        str(release_manifest.get("installed_at"))
                        if release_manifest.get("installed_at")
                        else None
                    ),
                    manifest_path=(
                        paths.x86sim_manifest_file
                        if paths.x86sim_manifest_file.is_file()
                        else release_dir / "install-manifest.json"
                    ),
                    host_supported=True,
                    host_note=reason,
                )

        try:
            stage_dir: Path | None = Path(
                tempfile.mkdtemp(prefix=".simbox-x86sim-", dir=releases_root)
            )
        except OSError as exc:
            raise EngineInstallError(
                f"Failed to create x86sim staging directory in {releases_root}: {exc}"
            ) from exc

        backup_dir: Path | None = None
        failed_dir: Path | None = None
        preserve_backup = False
        try:
            if stage_dir is None:
                raise EngineInstallError("Internal error: staging directory was not created")
            sums_path = stage_dir / "SHA256SUMS"
            _download_x86sim_file(
                selected.checksums_asset.download_url,
                sums_path,
                max_bytes=MAX_CHECKSUMS_BYTES,
                timeout=min(clean_timeout, 60.0),
            )
            try:
                checksums = parse_sha256sums(sums_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError) as exc:
                raise EngineInstallError(f"Failed to read downloaded SHA256SUMS: {exc}") from exc

            expected_sha = checksums.get(selected.appimage_asset.name)
            if not expected_sha:
                raise EngineInstallError(
                    f"SHA256SUMS does not contain checksum for {selected.appimage_asset.name!r}"
                )

            downloads_dir = paths.x86sim_dir / ".downloads"
            try:
                downloads_dir.mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                raise EngineInstallError(
                    f"Failed to prepare x86sim download directory {downloads_dir}: {exc}"
                ) from exc
            cached_appimage = downloads_dir / selected.appimage_asset.name
            if cached_appimage.parent != downloads_dir:
                raise EngineInstallError(
                    f"Refusing x86sim download path outside {downloads_dir}: {cached_appimage}"
                )

            staged_appimage = stage_dir / "x86sim.AppImage"
            if progress is not None:
                _download_x86sim_file(
                    selected.appimage_asset.download_url,
                    cached_appimage,
                    max_bytes=MAX_X86SIM_APPIMAGE_BYTES,
                    timeout=clean_timeout,
                    progress=progress,
                )
            else:
                _download_x86sim_file(
                    selected.appimage_asset.download_url,
                    cached_appimage,
                    max_bytes=MAX_X86SIM_APPIMAGE_BYTES,
                    timeout=clean_timeout,
                )
            try:
                os.replace(cached_appimage, staged_appimage)
            except OSError as exc:
                with contextlib.suppress(OSError):
                    cached_appimage.unlink(missing_ok=True)
                raise EngineInstallError(
                    f"Failed to stage downloaded x86sim binary into {staged_appimage}: {exc}"
                ) from exc
            actual_sha = verify_sha256(staged_appimage, expected_sha)
            _verify_elf64_x86_64(staged_appimage)
            try:
                os.chmod(staged_appimage, 0o755)  # noqa: S103  # executable permission for AppImage binary
            except OSError as exc:
                raise EngineInstallError(
                    f"Failed to mark staged x86sim binary executable: {exc}"
                ) from exc

            now_iso = datetime.now(UTC).isoformat()
            manifest_payload = {
                "backend": "x86sim",
                "tag": selected.tag,
                "version": selected.version,
                "asset_name": selected.appimage_asset.name,
                "source": "github-release",
                "sha256": actual_sha,
                "installed_at": now_iso,
            }
            try:
                atomic_write_json(stage_dir / "install-manifest.json", manifest_payload)
            except OSError as exc:
                raise EngineInstallError(
                    f"Failed to write staged x86sim release manifest: {exc}"
                ) from exc

            if before_activate is not None:
                before_activate()

            prev_link_stat: os.stat_result | None = None
            prev_link_target: str | None = None
            try:
                prev_link_stat = os.lstat(paths.x86sim_current_link)
            except FileNotFoundError:
                prev_link_stat = None
            had_prev_link = prev_link_stat is not None
            if prev_link_stat is not None and stat.S_ISLNK(prev_link_stat.st_mode):
                with contextlib.suppress(OSError):
                    prev_link_target = os.readlink(paths.x86sim_current_link)
            prev_manifest_stat: os.stat_result | None = None
            try:
                prev_manifest_stat = os.lstat(paths.x86sim_manifest_file)
            except FileNotFoundError:
                prev_manifest_stat = None
            had_prev_manifest = prev_manifest_stat is not None
            prev_manifest = (
                _read_bounded_manifest_json_optional(paths.x86sim_manifest_file)
                if had_prev_manifest
                else None
            )

            had_existing = os.path.lexists(release_dir)
            exchanged = False
            link_updated = False
            manifest_updated = False
            try:
                if had_existing:
                    if release_dir.is_dir() and not release_dir.is_symlink():
                        exchanged = _try_atomic_dir_exchange(stage_dir, release_dir)
                    if exchanged:
                        # stage_dir now holds the previous release_dir contents.
                        backup_dir = stage_dir
                    else:
                        backup_dir = releases_root / (
                            f".{release_dir.name}.bak-{secrets.token_hex(4)}"
                        )
                        os.rename(release_dir, backup_dir)

                if not exchanged:
                    os.rename(stage_dir, release_dir)
                    stage_dir = None
                _fsync_dir(releases_root)

                # Publish a link-parent-relative target so relative SIMBOX_HOME paths work.
                link_target = Path("releases") / release_dir.name
                # Rename may have completed when SIGINT reaches Python.
                link_updated = True
                _atomic_swap_symlink(paths.x86sim_current_link, link_target)

                try:
                    manifest_updated = True
                    atomic_write_json(paths.x86sim_manifest_file, manifest_payload)
                except OSError as exc:
                    raise EngineInstallError(
                        f"Failed to write x86sim manifest {paths.x86sim_manifest_file}: {exc}"
                    ) from exc
            except BaseException as exc:
                # A second interruption during recovery must not discard the previous release.
                preserve_backup = True
                if manifest_updated:
                    _rollback_x86sim_manifest(
                        paths.x86sim_manifest_file,
                        prev_manifest_stat,
                        had_prev_manifest,
                        prev_manifest,
                    )
                link_restored = True
                link_restore_err: Exception | None = None
                if link_updated:
                    link_restored, link_restore_err = _rollback_x86sim_current_link(
                        paths.x86sim_current_link,
                        prev_link_stat,
                        had_prev_link,
                        prev_link_target,
                    )

                if not link_restored:
                    # Never remove release_dir while `current` still points to it; retain both.
                    preserved_backup_path = backup_dir
                    preserve_backup = True
                    backup_dir = None
                    if exchanged:
                        stage_dir = None
                    recovery_note = (
                        f"previous release preserved at {preserved_backup_path}; "
                        if preserved_backup_path is not None
                        else ""
                    )
                    raise EngineInstallError(
                        f"x86sim activation failed ({exc}) and restoring "
                        f"{paths.x86sim_current_link} failed ({link_restore_err}); "
                        f"{recovery_note}active link still points to {release_dir}"
                    ) from exc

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
                            failed_dir = releases_root / (
                                f".{release_dir.name}.failed-{secrets.token_hex(4)}"
                            )
                            try:
                                os.rename(release_dir, failed_dir)
                            except OSError:
                                with contextlib.suppress(OSError):
                                    _remove_path_force(release_dir)
                        try:
                            os.rename(backup_dir, release_dir)
                        except OSError as restore_exc:
                            preserved_path = backup_dir
                            preserve_backup = True
                            backup_dir = None
                            if exchanged:
                                stage_dir = None
                            raise EngineInstallError(
                                f"x86sim activation failed ({exc}) and rollback restore failed "
                                f"({restore_exc}); previous installation preserved at "
                                f"{preserved_path}"
                            ) from exc
                    else:
                        failed_dir = backup_dir
                        stage_dir = None
                    backup_dir = None
                elif not had_existing and os.path.lexists(release_dir):
                    failed_dir = releases_root / (
                        f".{release_dir.name}.failed-{secrets.token_hex(4)}"
                    )
                    try:
                        os.rename(release_dir, failed_dir)
                    except OSError:
                        with contextlib.suppress(OSError):
                            _remove_path_force(release_dir)
                preserve_backup = False
                if isinstance(exc, OSError):
                    raise EngineInstallError(f"Failed to activate x86sim release: {exc}") from exc
                raise

            return X86SimInstallStatus(
                installed=True,
                binary_path=paths.x86sim_current_link / "x86sim.AppImage",
                version=selected.version,
                tag=selected.tag,
                source="github-release",
                sha256=actual_sha,
                installed_at=now_iso,
                manifest_path=paths.x86sim_manifest_file,
                host_supported=True,
                host_note=reason,
            )
        finally:
            if not preserve_backup and backup_dir is not None and os.path.lexists(backup_dir):
                with contextlib.suppress(OSError):
                    _remove_path_force(backup_dir)
            if failed_dir is not None and os.path.lexists(failed_dir):
                with contextlib.suppress(OSError):
                    _remove_path_force(failed_dir)
            if not preserve_backup and stage_dir is not None and os.path.lexists(stage_dir):
                with contextlib.suppress(OSError):
                    _remove_path_force(stage_dir)
