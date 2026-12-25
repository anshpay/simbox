"""Shared advisory file locking for concurrent prebuilt and source engine installs."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import logging
import os
import stat
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path

from simbox.core.fs import unlock_and_close
from simbox.errors import EngineInstallError
from simbox.paths import SimboxPaths

logger = logging.getLogger("simbox.engine")

ENGINE_INSTALL_LOCK_NAME = ".install.lock"
# Older source installers still publish into this engine directory during upgrades.
LEGACY_SOURCE_INSTALL_LOCK_NAME = ".source-install.lock"
SHARED_SOURCE_INSTALL_LOCK_NAME = ".simbox-source-install.lock"


def prepare_engine_dir(paths: SimboxPaths) -> None:
    """Create the simbox directories, refusing a symlinked engine directory."""
    if os.path.islink(paths.engine_dir):
        raise EngineInstallError(
            f"Refusing symlinked engine directory: {paths.engine_dir}",
            hint="Use a regular directory for SIMBOX_HOME/engine.",
        )
    try:
        paths.ensure_dirs()
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to prepare simbox directories under {paths.home}: {exc}",
            hint="Check directory permissions or set SIMBOX_HOME to a writable path.",
        ) from exc


@contextlib.contextmanager
def acquire_dir_lock(
    lock_dir: Path,
    lock_name: str,
    *,
    reject_dir_symlink: bool,
    optional_dir: bool,
    lock_label: str = "engine install",
) -> Iterator[None]:
    """Acquire an exclusive non-blocking advisory lock file inside ``lock_dir``."""
    lock_path = lock_dir / lock_name
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    if reject_dir_symlink:
        dir_flags |= getattr(os, "O_NOFOLLOW", 0)
    lock_flags = (
        os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    )
    dir_fd = -1
    fd = -1
    try:
        try:
            dir_fd = os.open(lock_dir, dir_flags)
        except OSError as exc:
            if reject_dir_symlink:
                is_symlink = False
                if exc.errno == errno.ENOTDIR:
                    with contextlib.suppress(OSError):
                        is_symlink = lock_dir.is_symlink()
                if exc.errno == errno.ELOOP or is_symlink:
                    raise EngineInstallError(
                        f"Refusing symlinked engine directory: {lock_dir}",
                        hint="Use a regular directory for SIMBOX_HOME/engine.",
                    ) from exc
            if optional_dir:
                logger.debug("Skipping optional %s lock for %s: %s", lock_label, lock_dir, exc)
            else:
                raise EngineInstallError(
                    f"Failed to open engine directory {lock_dir} for lock: {exc}",
                    hint="Verify permissions and ensure SIMBOX_HOME/engine is a regular directory.",
                ) from exc

        if dir_fd >= 0:
            try:
                fd = os.open(lock_name, lock_flags, 0o600, dir_fd=dir_fd)
            except OSError as exc:
                if optional_dir and exc.errno not in (errno.ELOOP, errno.EISDIR):
                    logger.debug(
                        "Skipping optional %s lock file %s: %s", lock_label, lock_path, exc
                    )
                else:
                    raise EngineInstallError(
                        f"Failed to acquire {lock_label} lock {lock_path}: {exc}",
                        hint=(
                            "Verify permissions and ensure the lock path is not a symlink "
                            "or directory."
                        ),
                    ) from exc
            finally:
                os.close(dir_fd)
                dir_fd = -1

        if fd >= 0:
            try:
                st = os.fstat(fd)
            except OSError as exc:
                raise EngineInstallError(
                    f"Failed to acquire {lock_label} lock {lock_path}: {exc}",
                    hint="Verify permissions and ensure the lock path is not a symlink.",
                ) from exc
            if not stat.S_ISREG(st.st_mode):
                raise EngineInstallError(
                    f"Refusing non-regular {lock_label} lock file: {lock_path}",
                    hint="Remove the unexpected non-regular lock file and retry.",
                )
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if isinstance(exc, BlockingIOError) or exc.errno in (
                    errno.EAGAIN,
                    errno.EWOULDBLOCK,
                ):
                    raise EngineInstallError(
                        f"Another {lock_label} is already in progress ({lock_path})",
                        hint="Wait for the concurrent 'simbox engine install' to finish and retry.",
                    ) from exc
                raise EngineInstallError(
                    f"Failed to acquire {lock_label} lock {lock_path}: {exc}",
                    hint="Verify filesystem lock support and permissions.",
                ) from exc
    except BaseException:
        if dir_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(dir_fd)
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise

    try:
        yield
    finally:
        unlock_and_close(fd)


@contextlib.contextmanager
def engine_install_locks(
    paths: SimboxPaths,
    lock_dirs: Sequence[Path] = (),
    *,
    lock_label: str = "engine install",
    acquire_fn: Callable[..., contextlib.AbstractContextManager[None]] | None = None,
) -> Iterator[None]:
    """Acquire exclusive non-blocking locks on engine_dir and shared output dirs in sorted order."""
    engine_dir = paths.engine_dir
    try:
        engine_key = (
            str(engine_dir.absolute()) if engine_dir.is_symlink() else str(engine_dir.resolve())
        )
    except (OSError, RuntimeError, ValueError):
        engine_key = str(engine_dir.absolute())

    targets_by_key: dict[tuple[str, str], tuple[Path, str, bool, bool]] = {
        (engine_key, name): (engine_dir, name, True, False)
        for name in (ENGINE_INSTALL_LOCK_NAME, LEGACY_SOURCE_INSTALL_LOCK_NAME)
    }

    for extra_dir in lock_dirs:
        try:
            lock_root = extra_dir.resolve(strict=False)
            lock_root.mkdir(parents=True, exist_ok=True)
            resolved_extra = lock_root.resolve()
        except (OSError, RuntimeError, ValueError) as exc:
            logger.debug("Skipping unavailable %s lock root %s: %s", lock_label, extra_dir, exc)
            continue
        extra_key = (str(resolved_extra), SHARED_SOURCE_INSTALL_LOCK_NAME)
        if extra_key not in targets_by_key:
            targets_by_key[extra_key] = (
                resolved_extra,
                SHARED_SOURCE_INSTALL_LOCK_NAME,
                False,
                True,
            )

    ordered_targets = sorted(targets_by_key.items(), key=lambda item: item[0])
    with contextlib.ExitStack() as stack:
        for _, (target_dir, lock_name, reject_dir_symlink, optional_dir) in ordered_targets:
            if acquire_fn is not None:
                ctx = acquire_fn(
                    target_dir,
                    lock_name,
                    reject_dir_symlink=reject_dir_symlink,
                    optional_dir=optional_dir,
                )
            else:
                ctx = acquire_dir_lock(
                    target_dir,
                    lock_name,
                    reject_dir_symlink=reject_dir_symlink,
                    optional_dir=optional_dir,
                    lock_label=lock_label,
                )
            stack.enter_context(ctx)
        yield


@contextlib.contextmanager
def engine_install_lock(
    paths: SimboxPaths,
    *,
    lock_label: str = "engine install",
) -> Iterator[None]:
    """Acquire the shared engine install lock under ``paths.engine_dir``."""
    with engine_install_locks(paths, lock_label=lock_label):
        yield
