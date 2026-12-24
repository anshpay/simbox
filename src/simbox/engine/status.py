"""Engine installation status probing and source-manifest binary verification."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import hmac
import json
import os
import re
import stat
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from simbox.core.fs import read_bounded_regular_bytes
from simbox.engine.models import (
    BINARY_HASH_CHUNK_SIZE,
    COMPANION_TOOLS,
    MAX_BINARY_HASH_BYTES,
    MAX_MANIFEST_BYTES,
    MAX_TCG_TB_SIZE_MB,
    EngineStatus,
    derive_native_cpu,
)
from simbox.paths import (
    XDG_DATA_HOME_ENV,
    SimboxPaths,
    find_engine_tool,
    find_qemu_binary,
    find_reims_ctl,
    is_generic_system_root,
)

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}\Z")
_derive_native_cpu = derive_native_cpu

_MAX_MANIFEST_BYTES = MAX_MANIFEST_BYTES
_BINARY_HASH_CHUNK_SIZE = BINARY_HASH_CHUNK_SIZE
_MAX_BINARY_HASH_BYTES = MAX_BINARY_HASH_BYTES
_MAX_TCG_TB_SIZE_MB = MAX_TCG_TB_SIZE_MB
_COMPANION_TOOLS = COMPANION_TOOLS


def _load_manifest_file(manifest_path: Path) -> tuple[Path | None, dict[str, Any]]:
    try:
        raw = read_bounded_regular_bytes(manifest_path, _MAX_MANIFEST_BYTES)
    except OSError as exc:
        return (manifest_path if exc.errno == errno.EFBIG else None), {}

    try:
        data = json.loads(raw.decode("utf-8"))
        if isinstance(data, dict):
            return manifest_path, data
    except (ValueError, RecursionError):
        pass
    return manifest_path, {}


def _hash_regular_file_sha256(
    path: Path,
    *,
    max_bytes: int = _MAX_BINARY_HASH_BYTES,
) -> str | None:
    """Compute SHA-256 of a regular file without blocking on FIFOs or device nodes."""
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    fd = -1
    try:
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            return None
        hasher = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            while True:
                chunk = handle.read(_BINARY_HASH_CHUNK_SIZE)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    return None
                hasher.update(chunk)
        return hasher.hexdigest()
    except OSError:
        return None
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)


def _resolve_cargo_install_root(env: Mapping[str, str], src_dir: Path) -> Path | None:
    """Resolve Cargo's install root matching scripts/install-ctl.sh precedence.

    Mirrors ``${CARGO_INSTALL_ROOT:-${CARGO_HOME:-$HOME/.cargo}}``. Relative paths
    are anchored to ``src_dir.absolute()`` (the installer script's working directory)
    so the resolved path is always absolute and idempotent.
    """
    install_root = env.get("CARGO_INSTALL_ROOT") or env.get("CARGO_HOME")
    if install_root:
        base = Path(install_root)
        if not base.is_absolute():
            base = src_dir.absolute() / base
        return base
    home_dir = env.get("HOME")
    if home_dir:
        base = Path(home_dir)
        if not base.is_absolute():
            base = src_dir.absolute() / base
    else:
        try:
            base = Path.home()
        except (RuntimeError, OSError):
            return None
    return base / ".cargo"


def _resolve_source_installed_reims_ctl(env: Mapping[str, str], src_dir: Path) -> Path | None:
    """Return the exact reims-ctl binary path installed by scripts/install-ctl.sh.

    Mirrors upstream ``scripts/install-ctl.sh``:
    ``BIN="${CARGO_INSTALL_ROOT:-${CARGO_HOME:-$HOME/.cargo}}/bin/reims-ctl"``.
    Neither Cargo nor Bash tilde-expands these env values, and relative paths
    are resolved against ``src_dir`` (the script's working directory).
    """
    install_root = _resolve_cargo_install_root(env, src_dir)
    if install_root is None:
        return None
    return install_root / "bin" / "reims-ctl"


def _resolve_cargo_target_dir(env: Mapping[str, str], src_dir: Path) -> Path | None:
    """Return an explicit ``CARGO_TARGET_DIR`` anchored to ``src_dir`` when relative."""
    raw_target = env.get("CARGO_TARGET_DIR", "")
    if not raw_target or "\x00" in raw_target:
        return None
    target_path = Path(raw_target)
    if not target_path.is_absolute():
        target_path = src_dir.absolute() / target_path
    return target_path


def _resolve_source_installed_qemu_data_root(
    env: Mapping[str, str],
    src_dir: Path | None = None,
) -> Path | None:
    """Return the reims-ctl data root that scripts/install-ctl.sh installs QEMU into."""
    env_home = env.get("HOME")
    home_path: Path | None
    if env_home:
        home_path = Path(env_home)
        if src_dir is not None and not home_path.is_absolute():
            home_path = src_dir.absolute() / home_path
    else:
        try:
            home_path = Path.home()
        except (RuntimeError, OSError):
            home_path = None

    env_xdg = env.get(XDG_DATA_HOME_ENV, "")
    xdg_base: Path | None
    if env_xdg.startswith("/"):
        xdg_base = Path(env_xdg)
    elif home_path is not None:
        xdg_base = home_path / ".local" / "share"
    else:
        xdg_base = None

    if xdg_base is None:
        return None
    return xdg_base / "reims-ctl"


def _resolve_source_installed_qemu_cache_root(
    env: Mapping[str, str],
    src_dir: Path | None = None,
) -> Path | None:
    """Return the reims-ctl cache root that scripts/install-ctl.sh builds QEMU inside."""
    env_xdg_cache = env.get("XDG_CACHE_HOME", "")
    if env_xdg_cache.startswith("/"):
        return Path(env_xdg_cache) / "reims-ctl"

    env_home = env.get("HOME")
    home_path: Path | None
    if env_home:
        home_path = Path(env_home)
        if src_dir is not None and not home_path.is_absolute():
            home_path = src_dir.absolute() / home_path
    else:
        try:
            home_path = Path.home()
        except (RuntimeError, OSError):
            home_path = None

    if home_path is None:
        return None
    return home_path / ".cache" / "reims-ctl"


def _resolve_source_installed_qemu_binary(
    arch: str,
    env: Mapping[str, str],
    src_dir: Path | None = None,
) -> Path | None:
    """Locate the QEMU binary installed by scripts/install-ctl.sh for ``arch``.

    Mirrors upstream ``scripts/install-ctl.sh``, which installs QEMU strictly under
    ``$XDG_DATA_HOME/reims-ctl/qemu/current/bin`` when ``XDG_DATA_HOME`` is an
    absolute path (starting with ``/``), otherwise
    ``$HOME/.local/share/reims-ctl/qemu/current/bin``. Intentionally ignores
    ``REIMS_CTL_DATA_DIR`` because ``scripts/install-ctl.sh`` never writes there.
    """
    binary_name = f"qemu-system-{arch}"
    data_root = _resolve_source_installed_qemu_data_root(env, src_dir)
    if data_root is None:
        return None

    candidate = data_root / "qemu" / "current" / "bin" / binary_name
    try:
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    except (OSError, ValueError):
        return None
    return None


def _verify_source_manifest_binaries(
    manifest: Mapping[str, Any],
    discovered: Mapping[str, Path | None],
) -> tuple[bool, bool, bool]:
    """Verify source manifest binary SHA-256 digests.

    Returns ``(manifest_ok, qemu_ok, qemu_aarch64_ok)``.

    Legacy manifests without ``binary_sha256`` remain backward-compatible ``(True, True, True)``.
    Otherwise, ``reims_ctl`` must match to attach the manifest at all, at least one
    recorded QEMU binary digest (with all recorded QEMU digests matching) is required
    before trusting QEMU-specific build metadata, and ``qemu_aarch64`` itself must be
    recorded and verified before trusting ARM64 TCG metadata (``tcg_tb_size_mb``).
    """
    if "binary_sha256" not in manifest:
        return True, True, True
    raw_hashes = manifest["binary_sha256"]
    if not isinstance(raw_hashes, dict) or not raw_hashes or "reims_ctl" not in raw_hashes:
        return False, False, False
    for key, expected_hash in raw_hashes.items():
        if not isinstance(key, str) or key not in discovered:
            return False, False, False
        if not isinstance(expected_hash, str) or not _HEX64_RE.match(expected_hash):
            return False, False, False

    ctl_path = discovered.get("reims_ctl")
    if ctl_path is None:
        return False, False, False
    actual_ctl_hash = _hash_regular_file_sha256(ctl_path)
    if actual_ctl_hash is None or not hmac.compare_digest(
        actual_ctl_hash, raw_hashes["reims_ctl"].lower()
    ):
        return False, False, False

    qemu_keys = [k for k in ("qemu_x86_64", "qemu_aarch64") if k in raw_hashes]
    if not qemu_keys:
        return True, False, False

    for qkey in qemu_keys:
        qpath = discovered.get(qkey)
        if qpath is None:
            return True, False, False
        actual_qhash = _hash_regular_file_sha256(qpath)
        if actual_qhash is None or not hmac.compare_digest(actual_qhash, raw_hashes[qkey].lower()):
            return True, False, False
    return True, True, ("qemu_aarch64" in raw_hashes)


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
    try:
        if paths.engine_current_link.exists():
            current_resolved = paths.engine_current_link.resolve()
    except (OSError, RuntimeError):
        current_resolved = None

    engine_root: Path | None = None
    reims_under_current = False
    if reims_ctl is None:
        engine_root = current_resolved
    else:
        try:
            reims_resolved = reims_ctl.resolve()
        except (OSError, RuntimeError):
            reims_resolved = reims_ctl
        if current_resolved is not None and reims_resolved.is_relative_to(current_resolved):
            engine_root = current_resolved
            reims_under_current = True
        else:
            candidate_root = reims_resolved.parent.parent
            if not is_generic_system_root(candidate_root):
                engine_root = candidate_root

    manifest_path, manifest = _load_manifest(engine_root)
    qemu_verified = True
    qemu_aarch64_verified = True
    if not manifest and reims_ctl is not None and not reims_under_current:
        src_manifest_path, src_manifest = _load_manifest_file(_source_manifest_path(paths))
        if src_manifest_path is not None and src_manifest:
            manifest_ok, src_qemu_verified, src_qemu_aarch64_verified = (
                _verify_source_manifest_binaries(
                    src_manifest,
                    {
                        "reims_ctl": reims_ctl,
                        "qemu_x86_64": qemu_x64,
                        "qemu_aarch64": qemu_arm64,
                    },
                )
            )
            if manifest_ok:
                manifest_path, manifest = src_manifest_path, src_manifest
                qemu_verified = src_qemu_verified
                qemu_aarch64_verified = src_qemu_aarch64_verified
                try:
                    if engine_root is None and paths.engine_source_dir.is_dir():
                        engine_root = paths.engine_source_dir
                except OSError:
                    pass

    raw_tb = manifest.get("tcg_tb_size_mb") if (qemu_verified and qemu_aarch64_verified) else None
    tcg_tb_size_mb = (
        raw_tb
        if (
            isinstance(raw_tb, int)
            and not isinstance(raw_tb, bool)
            and 0 < raw_tb <= _MAX_TCG_TB_SIZE_MB
        )
        else None
    )
    raw_qemu_march = manifest.get("qemu_native_march") if qemu_verified else None
    qemu_native_march = raw_qemu_march if isinstance(raw_qemu_march, bool) else None
    raw_rust_native = manifest.get("rust_native_cpu")
    rust_native_cpu = raw_rust_native if isinstance(raw_rust_native, bool) else None
    if qemu_native_march is not None or rust_native_cpu is not None:
        native_cpu = _derive_native_cpu(qemu_native_march, rust_native_cpu)
    elif qemu_verified:
        raw_native = manifest.get("native_cpu")
        native_cpu = raw_native if isinstance(raw_native, bool) else None
    else:
        native_cpu = None
    raw_qom = manifest.get("qom_cast_debug_disabled") if qemu_verified else None
    qom_cast_debug_disabled = raw_qom if isinstance(raw_qom, bool) else None
    raw_uring = manifest.get("io_uring_enabled") if qemu_verified else None
    io_uring_enabled = raw_uring if isinstance(raw_uring, bool) else None
    raw_uring_state = manifest.get("io_uring_state") if qemu_verified else None
    if not qemu_verified:
        io_uring_state: str | None = None
    elif io_uring_enabled is True:
        io_uring_state = "enabled"
    elif io_uring_enabled is False:
        io_uring_state = "disabled"
    elif (
        "io_uring_enabled" in manifest
        and raw_uring is None
        and (
            raw_uring_state == "auto"
            or ("io_uring_state" not in manifest and qom_cast_debug_disabled is not None)
        )
    ):
        io_uring_state = "auto"
    else:
        io_uring_state = None
    raw_storage_tuned = manifest.get("qemu_storage_tuned")
    qemu_storage_tuned = raw_storage_tuned if isinstance(raw_storage_tuned, bool) else None
    raw_virtio_uring = manifest.get("virtio_io_uring_patched") if qemu_verified else None
    virtio_io_uring_patched = raw_virtio_uring if isinstance(raw_virtio_uring, bool) else None
    raw_vmapple_io = manifest.get("vmapple_iothread_patched")
    vmapple_iothread_patched = raw_vmapple_io if isinstance(raw_vmapple_io, bool) else None
    raw_legacy_hda = manifest.get("legacy_hda_gated")
    legacy_hda_gated = raw_legacy_hda if isinstance(raw_legacy_hda, bool) else None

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
        tcg_tb_size_mb=tcg_tb_size_mb,
        native_cpu=native_cpu,
        qemu_native_march=qemu_native_march,
        rust_native_cpu=rust_native_cpu,
        qom_cast_debug_disabled=qom_cast_debug_disabled,
        io_uring_enabled=io_uring_enabled,
        io_uring_state=io_uring_state,
        qemu_storage_tuned=qemu_storage_tuned,
        virtio_io_uring_patched=virtio_io_uring_patched,
        vmapple_iothread_patched=vmapple_iothread_patched,
        legacy_hda_gated=legacy_hda_gated,
    )


load_manifest_file = _load_manifest_file
hash_regular_file_sha256 = _hash_regular_file_sha256
resolve_cargo_install_root = _resolve_cargo_install_root
resolve_source_installed_reims_ctl = _resolve_source_installed_reims_ctl
resolve_cargo_target_dir = _resolve_cargo_target_dir
resolve_source_installed_qemu_data_root = _resolve_source_installed_qemu_data_root
resolve_source_installed_qemu_cache_root = _resolve_source_installed_qemu_cache_root
resolve_source_installed_qemu_binary = _resolve_source_installed_qemu_binary
verify_source_manifest_binaries = _verify_source_manifest_binaries
load_manifest = _load_manifest
source_manifest_path = _source_manifest_path
