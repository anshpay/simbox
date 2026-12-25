"""Engine installation status probing and source-manifest binary verification."""

from __future__ import annotations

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


def _load_manifest_file(manifest_path: Path) -> tuple[Path | None, dict[str, Any]]:
    try:
        raw = read_bounded_regular_bytes(manifest_path, MAX_MANIFEST_BYTES)
    except OSError as exc:
        return (manifest_path if exc.errno == errno.EFBIG else None), {}
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        data = None
    return manifest_path, data if isinstance(data, dict) else {}


def hash_regular_file_sha256(
    path: Path,
    *,
    max_bytes: int = MAX_BINARY_HASH_BYTES,
) -> str | None:
    """Compute SHA-256 of a regular file without blocking on FIFOs or device nodes."""
    try:
        with open(path, "rb", opener=lambda p, flags: os.open(p, flags | os.O_NONBLOCK)) as handle:
            st = os.fstat(handle.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
                return None
            hasher = hashlib.sha256()
            total = 0
            while chunk := handle.read(BINARY_HASH_CHUNK_SIZE):
                total += len(chunk)
                if total > max_bytes:
                    return None
                hasher.update(chunk)
    except OSError:
        return None
    return hasher.hexdigest()


def _anchored(raw: str, src_dir: Path | None) -> Path:
    return Path(raw) if src_dir is None else src_dir.absolute() / raw


def _home_dir(env: Mapping[str, str], src_dir: Path | None) -> Path | None:
    if home := env.get("HOME"):
        return _anchored(home, src_dir)
    try:
        return Path.home()
    except (RuntimeError, OSError):
        return None


def resolve_cargo_install_root(env: Mapping[str, str], src_dir: Path) -> Path | None:
    """Resolve Cargo's install root matching scripts/install-ctl.sh precedence.

    Mirrors ``${CARGO_INSTALL_ROOT:-${CARGO_HOME:-$HOME/.cargo}}``. Relative paths
    are anchored to ``src_dir.absolute()`` (the installer script's working directory)
    so the resolved path is always absolute and idempotent.
    """
    if install_root := env.get("CARGO_INSTALL_ROOT") or env.get("CARGO_HOME"):
        return _anchored(install_root, src_dir)
    home = _home_dir(env, src_dir)
    return home / ".cargo" if home is not None else None


def resolve_source_installed_reims_ctl(env: Mapping[str, str], src_dir: Path) -> Path | None:
    """Return the exact reims-ctl binary path installed by scripts/install-ctl.sh.

    Neither Cargo nor Bash tilde-expands the environment values that select it.
    """
    install_root = resolve_cargo_install_root(env, src_dir)
    return install_root / "bin" / "reims-ctl" if install_root is not None else None


def resolve_cargo_target_dir(env: Mapping[str, str], src_dir: Path) -> Path | None:
    """Return an explicit ``CARGO_TARGET_DIR`` anchored to ``src_dir`` when relative."""
    raw_target = env.get("CARGO_TARGET_DIR", "")
    return _anchored(raw_target, src_dir) if raw_target and "\x00" not in raw_target else None


def _reims_ctl_root(
    env: Mapping[str, str], src_dir: Path | None, xdg_var: str, *home_default: str
) -> Path | None:
    xdg_base = env.get(xdg_var, "")
    if xdg_base.startswith("/"):
        return Path(xdg_base) / "reims-ctl"
    home = _home_dir(env, src_dir)
    return home.joinpath(*home_default, "reims-ctl") if home is not None else None


def resolve_source_installed_qemu_data_root(
    env: Mapping[str, str],
    src_dir: Path | None = None,
) -> Path | None:
    """Return the reims-ctl data root that scripts/install-ctl.sh installs QEMU into.

    Ignores ``REIMS_CTL_DATA_DIR`` because that script never writes there.
    """
    return _reims_ctl_root(env, src_dir, XDG_DATA_HOME_ENV, ".local", "share")


def resolve_source_installed_qemu_cache_root(
    env: Mapping[str, str],
    src_dir: Path | None = None,
) -> Path | None:
    """Return the reims-ctl cache root that scripts/install-ctl.sh builds QEMU inside."""
    return _reims_ctl_root(env, src_dir, "XDG_CACHE_HOME", ".cache")


def resolve_source_installed_qemu_binary(
    arch: str,
    env: Mapping[str, str],
    src_dir: Path | None = None,
) -> Path | None:
    """Locate the QEMU binary installed by scripts/install-ctl.sh for ``arch``."""
    data_root = resolve_source_installed_qemu_data_root(env, src_dir)
    if data_root is None:
        return None
    candidate = data_root / "qemu" / "current" / "bin" / f"qemu-system-{arch}"
    try:
        return candidate if candidate.is_file() and os.access(candidate, os.X_OK) else None
    except (OSError, ValueError):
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
    recorded = manifest["binary_sha256"]
    if not isinstance(recorded, dict) or not all(
        key in discovered and isinstance(digest, str) and _HEX64_RE.match(digest)
        for key, digest in recorded.items()
    ):
        return False, False, False

    def matches(key: str) -> bool:
        path = discovered[key]
        actual = hash_regular_file_sha256(path) if path is not None else None
        return actual is not None and hmac.compare_digest(actual, recorded[key].lower())

    if "reims_ctl" not in recorded or not matches("reims_ctl"):
        return False, False, False
    qemu_keys = [key for key in ("qemu_x86_64", "qemu_aarch64") if key in recorded]
    qemu_ok = bool(qemu_keys) and all(matches(key) for key in qemu_keys)
    return True, qemu_ok, qemu_ok and "qemu_aarch64" in recorded


def load_manifest(engine_root: Path | None) -> tuple[Path | None, dict[str, Any]]:
    if engine_root is None:
        return None, {}
    return _load_manifest_file(engine_root / "engine-manifest.json")


def source_manifest_path(paths: SimboxPaths) -> Path:
    return paths.engine_dir / "source-manifest.json"


def get_engine_status(paths: SimboxPaths) -> EngineStatus:
    """Inspect installed reims-vgpu binaries, QEMU executables, and manifest metadata."""
    reims_ctl = find_reims_ctl(paths)
    qemu_x64 = find_qemu_binary("x86_64", paths)
    qemu_arm64 = find_qemu_binary("aarch64", paths)
    tools = {name: find_engine_tool(name, paths) for name in COMPANION_TOOLS}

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

    manifest_path, manifest = load_manifest(engine_root)
    qemu_verified = qemu_aarch64_verified = True
    if not manifest and reims_ctl is not None and not reims_under_current:
        src_manifest_path, src_manifest = _load_manifest_file(source_manifest_path(paths))
        if src_manifest:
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

    # Build facts about QEMU hold only for the binary whose digest was recorded.
    qemu_facts = manifest if qemu_verified else {}

    def flag(facts: Mapping[str, Any], key: str) -> bool | None:
        value = facts.get(key)
        return value if isinstance(value, bool) else None

    tcg_tb_size_mb = qemu_facts.get("tcg_tb_size_mb") if qemu_aarch64_verified else None
    if type(tcg_tb_size_mb) is not int or not 0 < tcg_tb_size_mb <= MAX_TCG_TB_SIZE_MB:
        tcg_tb_size_mb = None
    qemu_native_march = flag(qemu_facts, "qemu_native_march")
    rust_native_cpu = flag(manifest, "rust_native_cpu")
    if qemu_native_march is not None or rust_native_cpu is not None:
        native_cpu = derive_native_cpu(qemu_native_march, rust_native_cpu)
    else:
        native_cpu = flag(qemu_facts, "native_cpu")
    qom_cast_debug_disabled = flag(qemu_facts, "qom_cast_debug_disabled")
    io_uring_enabled = flag(qemu_facts, "io_uring_enabled")
    io_uring_state: str | None = None
    if io_uring_enabled is not None:
        io_uring_state = "enabled" if io_uring_enabled else "disabled"
    elif qemu_facts.get("io_uring_enabled", "absent") is None and (
        qemu_facts.get("io_uring_state") == "auto"
        or ("io_uring_state" not in qemu_facts and qom_cast_debug_disabled is not None)
    ):
        io_uring_state = "auto"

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
        qemu_storage_tuned=flag(manifest, "qemu_storage_tuned"),
        virtio_io_uring_patched=flag(qemu_facts, "virtio_io_uring_patched"),
        vmapple_iothread_patched=flag(manifest, "vmapple_iothread_patched"),
        legacy_hda_gated=flag(manifest, "legacy_hda_gated"),
    )
