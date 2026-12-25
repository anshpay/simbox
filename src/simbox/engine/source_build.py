"""Native source build installer for reims-vgpu (QEMU + reims-ctl)."""

from __future__ import annotations

import errno
import logging
import os
import platform
import re
import shlex
import shutil
import subprocess
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from simbox.core.fs import (
    atomic_write_json,
    atomic_write_text,
    ensure_free_disk_space,
    read_bounded_regular_bytes_with_mode,
    remove_path_force,
)
from simbox.core.subproc import run_process_group_bounded
from simbox.engine.libs import should_disable_spice_for_source_build
from simbox.engine.lock import engine_install_locks, prepare_engine_dir
from simbox.engine.models import (
    DEFAULT_TCG_TB_SIZE_MB,
    MAX_SOURCE_PATCH_FILE_BYTES,
    MIN_INSTALL_FREE_BYTES,
    MIN_TCG_TB_2G_RAM_BYTES,
    REIMS_REPO_URL,
    EngineStatus,
    derive_native_cpu,
)
from simbox.engine.patches import (
    MIN_LIBURING_VERSION,
    append_native_encoded_rustflags,
    append_native_rustflags,
    configure_has_march,
    configure_tri_state_flag,
    detect_host_ram_bytes,
    detect_install_ctl_host_key,
    find_qemu_configure_block,
    normalize_pkg_config_env,
    patch_install_ctl_disable_spice,
    patch_install_ctl_perf_flags,
    patch_reims_ctl_qemu_rs,
    patch_reims_ctl_tcg_tb_size,
    pkg_config_exists,
    rust_env_targets_native_cpu,
    tokenize_configure_block,
    vmapple_tcg_line,
)
from simbox.engine.status import (
    get_engine_status,
    hash_regular_file_sha256,
    resolve_cargo_install_root,
    resolve_cargo_target_dir,
    resolve_source_installed_qemu_binary,
    resolve_source_installed_qemu_cache_root,
    resolve_source_installed_qemu_data_root,
    resolve_source_installed_reims_ctl,
    source_manifest_path,
)
from simbox.errors import EngineInstallError, SubprocessError
from simbox.paths import SimboxPaths

logger = logging.getLogger("simbox.engine")

_GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$")
_FULL_SHA_RE = re.compile(r"^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$")
_MAX_CHECKED_STREAM_BYTES = 4 * 1024 * 1024

# Manifest facts that hold only while the installed reims-ctl or QEMU binary is verified.
_CTL_BUILD_FIELDS = (
    "tcg_tb_size_mb",
    "rust_native_cpu",
    "qemu_storage_tuned",
    "virtio_io_uring_patched",
    "vmapple_iothread_patched",
    "legacy_hda_gated",
)
_QEMU_BUILD_FIELDS = (
    "qemu_native_march",
    "qom_cast_debug_disabled",
    "io_uring_enabled",
    "io_uring_state",
    "virtio_io_uring_patched",
)


def _validate_git_ref(ref: str) -> str:
    """Validate a git branch, tag, or commit SHA to block git option/ref injection."""
    problem = ""
    if (
        not isinstance(ref, str)
        or not _GIT_REF_RE.match(ref)
        or any(bad in ref for bad in ("..", "//", "@{"))
        or ref.endswith((".", ".lock", "/"))
    ):
        problem = f"Invalid git ref: {ref!r}"
    elif any(part.startswith(".") or part.endswith((".", ".lock")) for part in ref.split("/")):
        problem = f"Invalid git ref component in {ref!r}"
    if problem:
        raise EngineInstallError(
            problem, hint="Use a valid branch name, tag, or commit SHA (e.g. master, v1.0.0)."
        )
    return ref


def _refuse_symlinked_dirs(src_dir: Path, parts: tuple[str, ...]) -> None:
    cur = src_dir
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            raise EngineInstallError(
                f"Refusing symlinked directory in source checkout: {cur}",
                hint="Verify no parent directories inside the source checkout are symlinks.",
            )


def _read_repo_source_text(
    path: Path,
    src_dir: Path,
    *,
    max_bytes: int = MAX_SOURCE_PATCH_FILE_BYTES,
) -> tuple[str, int]:
    """Read a regular, non-symlinked text file strictly contained inside src_dir.

    Returns ``(text, orig_mode)`` where ``orig_mode`` is ``stat.S_IMODE(st.st_mode)``.
    """
    if path.is_symlink():
        raise EngineInstallError(
            f"Refusing to read or patch symlinked source file: {path}",
            hint="Verify the reims-vgpu source checkout has not been tampered with.",
        )
    if not path.is_relative_to(src_dir):
        raise EngineInstallError(f"Source file {path} is not inside checkout {src_dir}")
    _refuse_symlinked_dirs(src_dir, path.relative_to(src_dir).parts[:-1])

    try:
        resolved_root = src_dir.resolve()
        resolved_path = path.resolve()
    except OSError as exc:
        raise EngineInstallError(f"Cannot resolve source file {path}: {exc}") from exc
    if not resolved_path.is_relative_to(resolved_root):
        raise EngineInstallError(
            f"Refusing source file escaping checkout {resolved_root}: {path}",
            hint="Verify no parent directories inside the source checkout are symlinks.",
        )

    try:
        data, orig_mode = read_bounded_regular_bytes_with_mode(path, max_bytes)
        return data.decode("utf-8"), orig_mode
    except UnicodeDecodeError as exc:
        raise EngineInstallError(
            f"Failed to read {path}: {exc}",
            hint="Verify the cloned reims-vgpu checkout is intact.",
        ) from exc
    except OSError as exc:
        if exc.errno == errno.EINVAL:
            raise EngineInstallError(f"Refusing non-regular source file: {path}") from exc
        if exc.errno == errno.EFBIG:
            raise EngineInstallError(
                f"Source file {path} exceeds maximum readable size ({max_bytes} bytes)"
            ) from exc
        raise EngineInstallError(
            f"Failed to read {path}: {exc}",
            hint="Check read permissions on the cloned reims-vgpu source directory.",
        ) from exc


def _run_checked(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: float = 300.0,
) -> subprocess.CompletedProcess[str]:
    rc, stdout, stderr, stdout_trunc, stderr_trunc = run_process_group_bounded(
        cmd,
        cwd=cwd,
        env=env if env is not None else os.environ,
        timeout_seconds=timeout,
        max_stream_bytes=_MAX_CHECKED_STREAM_BYTES,
        keep_tail=True,
    )
    if stdout_trunc:
        stdout = f"[earlier output truncated]\n{stdout}"
    if stderr_trunc:
        stderr = f"[earlier output truncated]\n{stderr}"
    if rc != 0:
        detail = stderr.strip() or stdout.strip() or "no output"
        raise SubprocessError(
            f"Command failed (exit {rc}): {' '.join(cmd)}\n{detail}",
            cmd=cmd,
            returncode=rc,
            stdout=stdout,
            stderr=stderr,
        )
    return subprocess.CompletedProcess(cmd, rc, stdout, stderr)


def _check_source_dir_symlinks(paths: SimboxPaths, src_dir: Path) -> None:
    """Reject symlinked source parent or checkout directories before/after locking."""
    if src_dir.parent != paths.engine_dir.absolute() and os.path.islink(src_dir.parent):
        raise EngineInstallError(
            f"Refusing symlinked source parent directory: {src_dir.parent}",
            hint="Remove the symlinked directory under SIMBOX_HOME/engine and retry.",
        )
    if os.path.islink(src_dir):
        raise EngineInstallError(
            f"Refusing symlinked source checkout directory: {src_dir}",
            hint="Remove the symlinked source checkout and retry.",
        )


def _is_path_within(candidate: Path, root: Path) -> bool:
    """Return True if candidate is at or beneath root by normalized or resolved path."""
    try:
        if Path(os.path.normpath(candidate.absolute())).is_relative_to(
            os.path.normpath(root.absolute())
        ):
            return True
    except (OSError, ValueError):
        pass
    try:
        return candidate.resolve(strict=False).is_relative_to(root.resolve(strict=False))
    except (OSError, RuntimeError, ValueError):
        return False


def _require_tool(name: str, purpose: str) -> str:
    tool = shutil.which(name)
    if tool is None:
        raise EngineInstallError(
            f"{name} is required to {purpose}",
            hint=f"Install {name} and retry 'simbox engine install --from-source'.",
        )
    return tool


def _record_qemu_build_flags(
    build: dict[str, Any], script_text: str, host_key: str | None, install_script: Path
) -> None:
    """Record the QEMU build flags that take effect in the final install script."""
    match = find_qemu_configure_block(script_text, host_key=host_key)
    if match is None:
        problem = (
            f"Could not locate {host_key} QEMU_CONFIGURE=(...) block in"
            if host_key is not None
            else f"Unsupported build host {platform.system()}/{platform.machine()} for "
            "scripts/install-ctl.sh QEMU_CONFIGURE=(...) in"
        )
        logger.warning(
            "%s %s; QEMU build flags will not be modified or recorded", problem, install_script
        )
        return
    tokens = tokenize_configure_block(match.group(2))
    io_uring = configure_tri_state_flag(
        tokens, "--enable-linux-io-uring", "--disable-linux-io-uring"
    )
    build.update(
        qom_cast_debug_disabled=configure_tri_state_flag(
            tokens, "--disable-qom-cast-debug", "--enable-qom-cast-debug"
        )
        is True,
        io_uring_enabled=io_uring,
        io_uring_state={True: "enabled", False: "disabled", None: "auto"}[io_uring],
        qemu_native_march=configure_has_march(tokens, native_only=True),
    )


def install_engine_from_source(
    paths: SimboxPaths,
    ref: str = "master",
    disable_spice: bool | None = None,
    *,
    optimize_tcg: bool = True,
    native_cpu: bool = False,
) -> EngineStatus:
    """Shallow-clone reims-vgpu (no --recursive) and run scripts/install-ctl.sh --yes.

    When ``optimize_tcg=True``, ``PKG_CONFIG`` (when it resolves to a space-free
    absolute executable via relative path or ``PATH`` lookup) and relative entries
    in ``PKG_CONFIG_PATH`` and ``PKG_CONFIG_LIBDIR`` are resolved once against the
    invoking working directory so both the ``liburing`` probe and
    ``scripts/install-ctl.sh`` (which runs with ``cwd=src_dir``) observe
    identical ``pkg-config`` settings. When ``optimize_tcg=False``, those
    environment variables are passed through unmodified.
    """
    validated_ref = _validate_git_ref(ref)
    if disable_spice is not None and not isinstance(disable_spice, bool):
        raise EngineInstallError(
            f"disable_spice must be True, False, or None, got {disable_spice!r}"
        )
    if not isinstance(optimize_tcg, bool):
        raise EngineInstallError(f"optimize_tcg must be a bool, got {optimize_tcg!r}")
    if not isinstance(native_cpu, bool):
        raise EngineInstallError(f"native_cpu must be a bool, got {native_cpu!r}")
    ensure_free_disk_space(paths.home, MIN_INSTALL_FREE_BYTES)
    prepare_engine_dir(paths)
    git_bin = _require_tool("git", "build reims-vgpu from source")
    bash_bin = _require_tool("bash", "run reims-vgpu's scripts/install-ctl.sh")

    src_dir = paths.engine_source_dir.absolute()
    _check_source_dir_symlinks(paths, src_dir)
    env = dict(os.environ)
    if optimize_tcg:
        normalize_pkg_config_env(env)
    env["REIMS_INSTALL_SKIP_HOST_CHECKS"] = "1"
    cargo_root = resolve_cargo_install_root(env, src_dir)
    if not env.get("CARGO_INSTALL_ROOT") and cargo_root is not None:
        env["CARGO_INSTALL_ROOT"] = str(cargo_root)
    if native_cpu:
        if "CARGO_ENCODED_RUSTFLAGS" in env:
            env["CARGO_ENCODED_RUSTFLAGS"] = append_native_encoded_rustflags(
                env["CARGO_ENCODED_RUSTFLAGS"]
            )
        else:
            env["RUSTFLAGS"] = append_native_rustflags(env.get("RUSTFLAGS"))
    build: dict[str, Any] = dict.fromkeys((*_CTL_BUILD_FIELDS, *_QEMU_BUILD_FIELDS))
    build["rust_native_cpu"] = rust_env_targets_native_cpu(env)

    qemu_data_root = resolve_source_installed_qemu_data_root(env, src_dir)
    qemu_cache_root = resolve_source_installed_qemu_cache_root(env, src_dir)
    cargo_target_root = resolve_cargo_target_dir(env, src_dir)
    if cargo_target_root is not None and not os.path.isabs(env["CARGO_TARGET_DIR"]):
        env["CARGO_TARGET_DIR"] = str(cargo_target_root)
    src_has_git = (src_dir / ".git").exists()
    # Creating a lock directory inside a checkout that is not cloned yet would block the clone.
    shared_lock_dirs = [
        root
        for root in (cargo_root, qemu_data_root, qemu_cache_root, cargo_target_root)
        if root is not None and (src_has_git or not _is_path_within(root, src_dir))
    ]

    def git(*args: str) -> None:
        _run_checked([git_bin, *args])

    def fetch_ref() -> None:
        git("-C", str(src_dir), "fetch", "--depth", "1", "origin", "--", validated_ref)
        git("-C", str(src_dir), "checkout", "--force", "FETCH_HEAD")

    patched_files: list[tuple[Path, str, int]] = []

    def patch_file(path: Path, original: str, mode: int, text: str, purpose: str = "") -> None:
        if text == original:
            return
        patched_files.append((path, original, mode))
        try:
            atomic_write_text(path, text, mode=mode)
        except OSError as exc:
            raise EngineInstallError(
                f"Failed to patch {path}{purpose}: {exc}",
                hint="Check write permissions on the cloned reims-vgpu source directory.",
            ) from exc

    cleanup_warnings: list[str] = []
    with engine_install_locks(paths, shared_lock_dirs, lock_label="engine source install"):
        _check_source_dir_symlinks(paths, src_dir)
        if (src_dir / ".git").exists():
            fetch_ref()
        else:
            src_dir.parent.mkdir(parents=True, exist_ok=True)
            if os.path.lexists(src_dir):
                remove_path_force(src_dir)
            if _FULL_SHA_RE.match(validated_ref):
                src_dir.mkdir(parents=True, exist_ok=True)
                git("-C", str(src_dir), "init")
                git("-C", str(src_dir), "remote", "add", "origin", "--", REIMS_REPO_URL)
                fetch_ref()
            else:
                git(
                    *("clone", "--depth", "1", "--branch", validated_ref),
                    *("--", REIMS_REPO_URL, str(src_dir)),
                )

        install_script = src_dir / "scripts" / "install-ctl.sh"
        _refuse_symlinked_dirs(src_dir, ("scripts",))
        if not os.path.lexists(install_script):
            raise EngineInstallError(
                f"Source installer script not found at {install_script}",
                hint="Verify the selected git ref contains scripts/install-ctl.sh.",
            )

        if disable_spice is None:
            disable_spice = should_disable_spice_for_source_build()
        want_io_uring = (
            optimize_tcg
            and platform.system() == "Linux"
            and pkg_config_exists("liburing", min_version=MIN_LIBURING_VERSION, env=env)
        )
        want_tcg_tb_2g = optimize_tcg and (detect_host_ram_bytes() or 0) >= MIN_TCG_TB_2G_RAM_BYTES
        host_key = detect_install_ctl_host_key()

        try:
            original, mode = _read_repo_source_text(install_script, src_dir)
            script = original
            if disable_spice:
                script, _ = patch_install_ctl_disable_spice(script, host_key=host_key)
            script, _ = patch_install_ctl_perf_flags(
                script,
                disable_qom_cast_debug=optimize_tcg,
                enable_io_uring=want_io_uring,
                native_march=native_cpu,
                host_key=host_key,
            )
            patch_file(install_script, original, mode, script)
            _record_qemu_build_flags(build, script, host_key, install_script)

            if optimize_tcg:
                ctl_parts = ("crates", "reims-ctl", "src")
                _refuse_symlinked_dirs(src_dir, ctl_parts)
                host_rs = src_dir.joinpath(*ctl_parts, "host.rs")
                qemu_rs = src_dir.joinpath(*ctl_parts, "qemu.rs")
                if want_tcg_tb_2g and os.path.lexists(host_rs):
                    original, mode = _read_repo_source_text(host_rs, src_dir)
                    text, _ = patch_reims_ctl_tcg_tb_size(original)
                    patch_file(host_rs, original, mode, text, " for TCG TB cache size")
                    if vmapple_tcg_line(DEFAULT_TCG_TB_SIZE_MB) in text:
                        build["tcg_tb_size_mb"] = DEFAULT_TCG_TB_SIZE_MB
                if os.path.lexists(qemu_rs):
                    original, mode = _read_repo_source_text(qemu_rs, src_dir)
                    qemu_patch = patch_reims_ctl_qemu_rs(
                        original, io_uring_enabled=build["io_uring_enabled"] is True
                    )
                    patch_file(
                        qemu_rs,
                        original,
                        mode,
                        qemu_patch.patched_text,
                        " for QEMU storage/HDA tuning",
                    )
                    build.update(
                        qemu_storage_tuned=qemu_patch.qemu_storage_tuned,
                        virtio_io_uring_patched=qemu_patch.virtio_io_uring_patched,
                        vmapple_iothread_patched=qemu_patch.vmapple_iothread_patched,
                        legacy_hda_gated=qemu_patch.legacy_hda_gated,
                    )

            _run_checked(
                [bash_bin, str(install_script), "--yes"],
                cwd=src_dir,
                env=env,
                timeout=1800.0,
            )
        finally:
            for path, original, mode in patched_files:
                try:
                    atomic_write_text(path, original, mode=mode)
                except OSError as exc:
                    warn_msg = (
                        f"Failed to restore original {path} after build ({exc}); "
                        f"recover with: git -C {shlex.quote(str(src_dir))} "
                        f"checkout -- {shlex.quote(path.relative_to(src_dir).as_posix())}"
                    )
                    logger.warning("%s", warn_msg)
                    cleanup_warnings.append(warn_msg)

        # Remove stale prebuilt symlink so find_reims_ctl() resolves the freshly built binary.
        if os.path.lexists(paths.engine_current_link):
            remove_path_force(paths.engine_current_link)

        binary_sha256: dict[str, str] = {}
        installed_reims_ctl = resolve_source_installed_reims_ctl(env, src_dir)
        ctl_digest = installed_reims_ctl and hash_regular_file_sha256(installed_reims_ctl)
        if ctl_digest:
            binary_sha256["reims_ctl"] = ctl_digest
        else:
            build.update(dict.fromkeys(_CTL_BUILD_FIELDS))

        qemu_arches = (
            ("aarch64",) if host_key in ("Linux/aarch64", "Darwin/arm64") else ("x86_64", "aarch64")
        )
        qemu_digests = {
            f"qemu_{arch}": hash_regular_file_sha256(qemu)
            for arch in qemu_arches
            if (qemu := resolve_source_installed_qemu_binary(arch, env, src_dir)) is not None
        }
        verified = {key: digest for key, digest in qemu_digests.items() if digest is not None}
        qemu_verified = bool(verified) and len(verified) == len(qemu_digests)
        if qemu_verified:
            binary_sha256.update(verified)
        else:
            build.update(dict.fromkeys(_QEMU_BUILD_FIELDS))
        if "qemu_aarch64" not in binary_sha256:
            build["tcg_tb_size_mb"] = None

        atomic_write_json(
            source_manifest_path(paths),
            {
                "source": "source",
                "tag": validated_ref,
                "version": None,
                "spice_disabled": disable_spice if qemu_verified else None,
                "native_cpu": derive_native_cpu(
                    build["qemu_native_march"], build["rust_native_cpu"]
                ),
                **build,
                "binary_sha256": binary_sha256,
                "installed_at": datetime.now(UTC).isoformat(),
            },
        )
        status = get_engine_status(paths)

    return replace(status, warnings=tuple(cleanup_warnings)) if cleanup_warnings else status
