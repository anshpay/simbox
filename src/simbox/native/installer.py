"""x86sim AppImage GitHub release selection, SHA-256 + ELF64 verification, and atomic install."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import shutil
import stat
import struct
import time
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any

import simbox.core.net as net
import simbox.native.models as m
from simbox.compat import UPSTREAM_COMPAT_BASELINES
from simbox.core.archive import parse_sha256sums, verify_sha256
from simbox.core.dirswap import dir_swap
from simbox.core.fs import (
    LockFileTypeError,
    atomic_write_bytes,
    atomic_write_json,
    open_locked,
    read_bounded_regular_bytes,
    unlock_and_close,
)
from simbox.core.validate import strict_json_loads, validate_safe_segment
from simbox.errors import DiskSpaceError, EngineInstallError
from simbox.native.models import (
    X86SimInstallStatus,
    X86SimReleaseAsset,
    X86SimReleaseInfo,
    check_x86sim_host_supported,
)
from simbox.paths import SimboxPaths, find_x86sim_binary

logger = logging.getLogger("simbox.native")

# Kept as module attribute because tests monkeypatch it directly.
_build_url_opener = net.build_url_opener


@contextlib.contextmanager
def _install_step(msg: str, *, catch: tuple[type[Exception], ...] = (OSError,)) -> Iterator[None]:
    try:
        yield
    except catch as exc:
        raise EngineInstallError(f"{msg}: {exc}") from exc


def _verify_elf64_x86_64(file_path: Path) -> None:
    try:
        with file_path.open("rb") as handle:
            st = os.fstat(handle.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise EngineInstallError(
                    f"Downloaded file {file_path.name} is not a regular file",
                    hint="Verify the release asset is a Linux x86-64 AppImage.",
                )
            hdr = handle.read(64)
    except EngineInstallError:
        raise
    except OSError as exc:
        raise EngineInstallError(f"Failed to read downloaded binary header: {exc}") from exc

    if st.st_size < 64 or len(hdr) < 64 or hdr[:4] != b"\x7fELF":
        raise EngineInstallError(
            f"Downloaded file {file_path.name} is not a valid ELF64 executable "
            "(complete 64-byte header required)",
            hint="Verify the release asset is a complete Linux x86-64 AppImage.",
        )
    if hdr[4:7] != b"\x02\x01\x01":
        raise EngineInstallError(
            f"Downloaded file {file_path.name} is not a 64-bit little-endian ELF binary"
        )
    vals = struct.unpack_from("<HHIQQQIHHHHHH", hdr, 16)
    e_type, e_mach, e_ver, e_phoff, e_shoff = vals[0], vals[1], vals[2], vals[4], vals[5]
    e_ehsize, e_phent, e_phnum, e_shent, e_shnum = vals[7], vals[8], vals[9], vals[10], vals[11]
    bad_ph = (
        e_phnum == 0 or e_phent < 56 or e_phoff < 64 or e_phoff + e_phnum * e_phent > st.st_size
    )
    bad_sh = e_shnum > 0 and (
        e_shent < 64 or e_shoff < 64 or e_shoff + e_shnum * e_shent > st.st_size
    )
    for failed, detail in (
        (e_type not in (2, 3), f"unexpected ELF type {e_type} (expected ET_EXEC or ET_DYN)"),
        (e_mach != 62, f"unexpected ELF machine {e_mach} (expected x86-64 / 62)"),
        (e_ver != 1, f"invalid ELF version {e_ver}"),
        (
            e_ehsize < 64 or e_ehsize > st.st_size,
            f"truncated or invalid ELF header size {e_ehsize}",
        ),
        (bad_ph, "truncated or invalid ELF program header table"),
        (bad_sh, "truncated or invalid ELF section header table"),
    ):
        if failed:
            raise EngineInstallError(f"Downloaded file {file_path.name} has {detail}")


def _extract_release_assets(
    release: dict[str, Any],
) -> tuple[X86SimReleaseAsset | None, X86SimReleaseAsset | None]:
    raw_assets = release.get("assets")
    if not isinstance(raw_assets, list):
        return None, None
    ver = str(release.get("tag_name") or "").strip().lstrip("v")
    expected_app = f"x86sim-{ver}-x86_64.AppImage"
    app_asset: X86SimReleaseAsset | None = None
    sums_asset: X86SimReleaseAsset | None = None
    for asset in raw_assets:
        if not isinstance(asset, dict):
            continue
        name, url = str(asset.get("name", "")), str(asset.get("browser_download_url", ""))
        if not name or not url:
            continue
        raw_sz = asset.get("size", 0)
        size = 0 if isinstance(raw_sz, bool) or not isinstance(raw_sz, int) else raw_sz
        if name == expected_app:
            app_asset = X86SimReleaseAsset(name=name, download_url=url, size=size)
        elif name == "SHA256SUMS":
            sums_asset = X86SimReleaseAsset(name=name, download_url=url, size=size)
    return app_asset, sums_asset


def select_x86sim_release(
    releases: list[dict[str, Any]], tag: str | None = None, *, include_prerelease: bool = False
) -> X86SimReleaseInfo:
    if not releases:
        raise EngineInstallError("No releases returned from x86sim GitHub API")

    def _build(
        rel: dict[str, Any], rel_tag: str, app: X86SimReleaseAsset, sums: X86SimReleaseAsset
    ) -> X86SimReleaseInfo:
        version = rel_tag.lstrip("v") or rel_tag
        validate_safe_segment(version, label="x86sim release version")
        validate_safe_segment(app.name, label="x86sim AppImage filename")
        return X86SimReleaseInfo(
            tag=rel_tag,
            version=version,
            name=str(rel.get("name") or rel_tag),
            appimage_asset=app,
            checksums_asset=sums,
            published_at=str(rel.get("published_at") or ""),
        )

    if tag is not None:
        for rel in releases:
            if isinstance(rel, dict) and rel.get("tag_name") == tag:
                app, sums = _extract_release_assets(rel)
                if app is None or sums is None:
                    raise EngineInstallError(
                        f"x86sim release {tag!r} is missing "
                        f"x86sim-{tag.lstrip('v')}-x86_64.AppImage or SHA256SUMS"
                    )
                return _build(rel, tag, app, sums)
        raise EngineInstallError(f"x86sim release tag {tag!r} not found")

    candidates: list[X86SimReleaseInfo] = []
    skipped_pre = False
    for rel in releases:
        if not isinstance(rel, dict) or rel.get("draft"):
            continue
        rel_tag = str(rel.get("tag_name") or "").strip()
        if not rel_tag:
            continue
        app, sums = _extract_release_assets(rel)
        if app is None or sums is None:
            continue
        if rel.get("prerelease") and not include_prerelease:
            skipped_pre = True
            continue
        candidates.append(_build(rel, rel_tag, app, sums))

    if not candidates:
        if skipped_pre and not include_prerelease:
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
    *, tag: str | None = None, timeout: float = 30.0, include_prerelease: bool = False
) -> list[dict[str, Any]]:
    import http.client
    import urllib.error
    import urllib.parse
    import urllib.request

    clean_timeout = m.validate_timeout(timeout)
    opener = _build_url_opener(net.ALLOWED_API_HOSTS)
    deadline = time.monotonic() + clean_timeout

    def _fetch_json(url: str) -> Any:
        net.validate_https_url(url, allowed_hosts=net.ALLOWED_API_HOSTS)
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise EngineInstallError(
                f"Timed out querying x86sim GitHub releases after {clean_timeout:.1f}s",
                hint="Retry or pass --tag <TAG>.",
            )
        req = urllib.request.Request(  # noqa: S310  # HTTPS URL/host validated above
            url, headers={"Accept": "application/vnd.github+json", "User-Agent": net.USER_AGENT}
        )
        try:
            with opener.open(req, timeout=rem) as resp:
                raw = net.read_bounded_stream(
                    resp, max_bytes=net.MAX_RELEASES_JSON_BYTES, deadline=deadline, url=url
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
            return strict_json_loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise EngineInstallError(f"Invalid JSON returned by x86sim GitHub API: {exc}") from exc

    if tag is not None:
        clean_tag = validate_safe_segment(tag, label="release tag")
        data = _fetch_json(f"{m.X86SIM_RELEASES_API}/tags/{urllib.parse.quote(clean_tag, safe='')}")
        if not isinstance(data, dict):
            raise EngineInstallError("Unexpected GitHub release object for pinned x86sim tag")
        return [data]

    per_page = 30
    collected: list[dict[str, Any]] = []
    for page in range(1, m.MAX_RELEASE_PAGES + 1):
        data = _fetch_json(f"{m.X86SIM_RELEASES_API}?per_page={per_page}&page={page}")
        if not isinstance(data, list):
            raise EngineInstallError("Unexpected GitHub releases list payload for x86sim")
        entries = [entry for entry in data if isinstance(entry, dict)]
        collected.extend(entries)
        has_eligible = any(
            not rel.get("draft")
            and (include_prerelease or not rel.get("prerelease"))
            and all(_extract_release_assets(rel))
            for rel in entries
        )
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
    return net.download_https_file(
        url,
        dest,
        timeout=m.validate_timeout(timeout),
        max_bytes=max_bytes,
        allowed_hosts=net.ALLOWED_DOWNLOAD_HOSTS,
        opener_factory=_build_url_opener,
        progress=progress,
    )


def _read_manifest(path: Path) -> dict[str, Any]:
    try:
        parsed = strict_json_loads(
            read_bounded_regular_bytes(path, m.MAX_MANIFEST_BYTES).decode("utf-8")
        )
    except (OSError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _link_points_to(link: Path, target_dir: Path) -> bool:
    try:
        return link.exists() and link.resolve(strict=True) == target_dir.resolve(strict=True)
    except (OSError, RuntimeError):
        return False


def _status_from_manifest(
    binary_path: Path,
    manifest: dict[str, Any],
    *,
    manifest_path: Path | None,
    host_supported: bool,
    host_note: str,
    default_version: str | None = None,
    default_tag: str | None = None,
) -> X86SimInstallStatus:
    return X86SimInstallStatus(
        installed=True,
        binary_path=binary_path,
        version=str(manifest["version"]) if manifest.get("version") else default_version,
        tag=str(manifest["tag"]) if manifest.get("tag") else default_tag,
        source=str(manifest["source"]) if manifest.get("source") else "github-release",
        sha256=str(manifest["sha256"]) if manifest.get("sha256") else None,
        installed_at=str(manifest["installed_at"]) if manifest.get("installed_at") else None,
        manifest_path=manifest_path,
        host_supported=host_supported,
        host_note=host_note,
    )


@contextlib.contextmanager
def _x86sim_install_lock(x86sim_dir: Path) -> Iterator[None]:
    lock_path = x86sim_dir / ".install.lock"
    fd = -1
    try:
        try:
            x86sim_dir.mkdir(parents=True, exist_ok=True)
            fd = open_locked(lock_path)
        except LockFileTypeError as exc:
            raise EngineInstallError(
                f"x86sim install lock path is not a regular file: {lock_path}"
            ) from exc
        except OSError as exc:
            raise EngineInstallError(
                f"Failed to acquire x86sim install lock {lock_path}: {exc}"
            ) from exc
        yield
    finally:
        unlock_and_close(fd)


def get_x86sim_status(paths: SimboxPaths | None = None) -> X86SimInstallStatus:
    resolved_paths = paths or SimboxPaths()
    supported, host_note, hint = check_x86sim_host_supported()
    note = host_note if supported else f"{host_note}. {hint}"

    binary = find_x86sim_binary(resolved_paths)
    if binary is None:
        return X86SimInstallStatus(
            installed=False, binary_path=None, host_supported=supported, host_note=note
        )

    resolved_bin: Path | None = None
    is_managed = False
    with contextlib.suppress(OSError, RuntimeError):
        resolved_bin = binary.resolve(strict=True)
        is_managed = resolved_bin.is_relative_to(resolved_paths.x86sim_dir.resolve())

    if is_managed and resolved_bin is not None:
        top_mf = resolved_paths.x86sim_manifest_file
        rel_mf = resolved_bin.parent / "install-manifest.json"
        manifest = _read_manifest(rel_mf)
        eff_mf: Path | None = rel_mf if rel_mf.is_file() else None
        is_cur = _link_points_to(resolved_paths.x86sim_current_link, resolved_bin.parent)
        if not manifest and is_cur:
            manifest = _read_manifest(top_mf)
            if manifest and top_mf.is_file():
                eff_mf = top_mf
        elif manifest and is_cur and top_mf.is_file():
            eff_mf = top_mf
        if manifest:
            return _status_from_manifest(
                binary, manifest, manifest_path=eff_mf, host_supported=supported, host_note=note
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
    path: Path, previous_stat: os.stat_result | None, previous: bytes | None
) -> None:
    with contextlib.suppress(OSError):
        try:
            current_stat = os.lstat(path)
        except FileNotFoundError:
            return
        if previous_stat is None:
            path.unlink(missing_ok=True)
        elif previous is not None and not os.path.samestat(previous_stat, current_stat):
            atomic_write_bytes(path, previous)


def _validate_release_dir(releases_root: Path, version: str) -> Path:
    release_dir = releases_root / version
    try:
        root_res = releases_root.resolve(strict=True)
        if (
            release_dir.parent != releases_root
            or release_dir.parent.resolve(strict=True) != root_res
            or not (root_res / version).is_relative_to(root_res)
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
    return release_dir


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
    clean_timeout = m.validate_timeout(timeout)
    supported, reason, hint = check_x86sim_host_supported()
    if not supported:
        raise EngineInstallError(reason, hint=hint)

    with _install_step(f"Failed to prepare x86sim install directory {paths.x86sim_releases_dir}"):
        paths.ensure_dirs()
        paths.x86sim_releases_dir.mkdir(parents=True, exist_ok=True)

    with _x86sim_install_lock(paths.x86sim_dir):
        with _install_step("Failed to inspect free disk space"):
            usage = shutil.disk_usage(paths.x86sim_releases_dir)
        if usage.free < m.MIN_X86SIM_INSTALL_FREE_BYTES:
            raise DiskSpaceError(
                f"Insufficient free disk space for x86sim install in {paths.x86sim_releases_dir} "
                f"({usage.free / (1024**3):.2f} GiB free, need >= 1.00 GiB)",
                path=paths.x86sim_releases_dir,
                required_bytes=m.MIN_X86SIM_INSTALL_FREE_BYTES,
                available_bytes=usage.free,
                hint="Free at least 1 GiB in SIMBOX_HOME before installing x86sim.",
            )

        releases = _fetch_x86sim_releases(
            tag=tag, timeout=min(clean_timeout, 60.0), include_prerelease=include_prerelease
        )
        selected = select_x86sim_release(releases, tag=tag, include_prerelease=include_prerelease)
        releases_root = paths.x86sim_releases_dir
        release_dir = _validate_release_dir(releases_root, selected.version)

        installed_app = release_dir / "x86sim.AppImage"
        # Reuse is checked against the managed `current` target only, never against
        # SIMBOX_X86SIM_BIN or PATH discovery overrides.
        if not force and installed_app.is_file() and os.access(installed_app, os.X_OK):
            rel_mf = _read_manifest(release_dir / "install-manifest.json")
            if (
                _link_points_to(paths.x86sim_current_link, release_dir)
                and rel_mf.get("tag") == selected.tag
            ):
                eff_mf = (
                    paths.x86sim_manifest_file
                    if paths.x86sim_manifest_file.is_file()
                    else release_dir / "install-manifest.json"
                )
                return _status_from_manifest(
                    paths.x86sim_current_link / "x86sim.AppImage",
                    rel_mf,
                    manifest_path=eff_mf,
                    host_supported=True,
                    host_note=reason,
                    default_version=selected.version,
                    default_tag=selected.tag,
                )

        with dir_swap(
            releases_root, prefix=".simbox-x86sim-", error_cls=EngineInstallError
        ) as swap:
            stage_dir = swap.stage
            sums_path = stage_dir / "SHA256SUMS"
            _download_x86sim_file(
                selected.checksums_asset.download_url,
                sums_path,
                max_bytes=net.MAX_CHECKSUMS_BYTES,
                timeout=min(clean_timeout, 60.0),
            )
            with _install_step(
                "Failed to read downloaded SHA256SUMS", catch=(OSError, UnicodeDecodeError)
            ):
                checksums = parse_sha256sums(sums_path.read_text(encoding="utf-8"))
            expected_sha = checksums.get(selected.appimage_asset.name)
            if not expected_sha:
                raise EngineInstallError(
                    f"SHA256SUMS does not contain checksum for {selected.appimage_asset.name!r}"
                )

            downloads_dir = paths.x86sim_dir / ".downloads"
            with _install_step(f"Failed to prepare x86sim download directory {downloads_dir}"):
                downloads_dir.mkdir(parents=True, exist_ok=True)
            cached_app = downloads_dir / selected.appimage_asset.name
            if cached_app.parent != downloads_dir:
                raise EngineInstallError(
                    f"Refusing x86sim download path outside {downloads_dir}: {cached_app}"
                )

            staged_app = stage_dir / "x86sim.AppImage"
            dl_kw: dict[str, Any] = {
                "max_bytes": m.MAX_X86SIM_APPIMAGE_BYTES,
                "timeout": clean_timeout,
            }
            if progress is not None:
                dl_kw["progress"] = progress
            _download_x86sim_file(selected.appimage_asset.download_url, cached_app, **dl_kw)
            try:
                os.replace(cached_app, staged_app)
            except OSError as exc:
                with contextlib.suppress(OSError):
                    cached_app.unlink(missing_ok=True)
                raise EngineInstallError(
                    f"Failed to stage downloaded x86sim binary into {staged_app}: {exc}"
                ) from exc

            actual_sha = verify_sha256(staged_app, expected_sha)
            _verify_elf64_x86_64(staged_app)
            with _install_step("Failed to mark staged x86sim binary executable"):
                os.chmod(staged_app, 0o755)  # noqa: S103  # executable permission for AppImage binary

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
            with _install_step("Failed to write staged x86sim release manifest"):
                atomic_write_json(stage_dir / "install-manifest.json", manifest_payload)

            if before_activate is not None:
                before_activate()

            prev_stat: os.stat_result | None = None
            prev_bytes: bytes | None = None
            with contextlib.suppress(FileNotFoundError):
                prev_stat = os.lstat(paths.x86sim_manifest_file)
            with contextlib.suppress(OSError):
                prev_bytes = read_bounded_regular_bytes(
                    paths.x86sim_manifest_file, m.MAX_MANIFEST_BYTES
                )

            swap.activate(stage_dir, release_dir)
            # A link-parent-relative target keeps relative SIMBOX_HOME paths working.
            swap.point(paths.x86sim_current_link, Path("releases") / release_dir.name)
            swap.undo_after_link = partial(
                _rollback_x86sim_manifest, paths.x86sim_manifest_file, prev_stat, prev_bytes
            )
            with _install_step(f"Failed to write x86sim manifest {paths.x86sim_manifest_file}"):
                atomic_write_json(paths.x86sim_manifest_file, manifest_payload)

            return _status_from_manifest(
                paths.x86sim_current_link / "x86sim.AppImage",
                manifest_payload,
                manifest_path=paths.x86sim_manifest_file,
                host_supported=True,
                host_note=reason,
            )
