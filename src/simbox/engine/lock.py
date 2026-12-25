"""Shared advisory file locking for concurrent prebuilt and source engine installs."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import logging
import os
import stat
from collections.abc import Iterator, Sequence
from pathlib import Path

from simbox.core.fs import unlock_and_close
from simbox.errors import EngineInstallError
from simbox.paths import SimboxPaths

logger = logging.getLogger("simbox.engine")

ENGINE_INSTALL_LOCK_NAME = ".install.lock"
# Older source installers still publish into this engine directory during upgrades.
LEGACY_SOURCE_INSTALL_LOCK_NAME = ".source-install.lock"
SHARED_SOURCE_INSTALL_LOCK_NAME = ".simbox-source-install.lock"


def refuse_symlinked_engine_dir(engine_dir: Path) -> EngineInstallError:
    return EngineInstallError(
        f"Refusing symlinked engine directory: {engine_dir}",
        hint="Use a regular directory for SIMBOX_HOME/engine.",
    )


def prepare_engine_dir(paths: SimboxPaths) -> None:
    """Create the simbox directories, refusing a symlinked engine directory."""
    if os.path.islink(paths.engine_dir):
        raise refuse_symlinked_engine_dir(paths.engine_dir)
    try:
        paths.ensure_dirs()
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to prepare simbox directories under {paths.home}: {exc}",
            hint="Check directory permissions or set SIMBOX_HOME to a writable path.",
        ) from exc


def _open_lock_file(lock_dir: Path, lock_name: str, *, optional: bool, lock_label: str) -> int:
    """Open ``lock_name`` through its directory, or return -1 when optional and unavailable.

    Only an optional directory may be reached through a symlink.
    """
    try:
        dir_fd = os.open(
            lock_dir, os.O_RDONLY | os.O_DIRECTORY | (0 if optional else os.O_NOFOLLOW)
        )
    except OSError as exc:
        if optional:
            logger.debug("Skipping optional %s lock for %s: %s", lock_label, lock_dir, exc)
            return -1
        if exc.errno == errno.ELOOP or (exc.errno == errno.ENOTDIR and os.path.islink(lock_dir)):
            raise refuse_symlinked_engine_dir(lock_dir) from exc
        raise EngineInstallError(
            f"Failed to open engine directory {lock_dir} for lock: {exc}",
            hint="Verify permissions and ensure SIMBOX_HOME/engine is a regular directory.",
        ) from exc
    try:
        return os.open(
            lock_name,
            os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
            0o600,
            dir_fd=dir_fd,
        )
    except OSError as exc:
        lock_path = lock_dir / lock_name
        if optional and exc.errno not in (errno.ELOOP, errno.EISDIR):
            logger.debug("Skipping optional %s lock file %s: %s", lock_label, lock_path, exc)
            return -1
        raise EngineInstallError(
            f"Failed to acquire {lock_label} lock {lock_path}: {exc}",
            hint="Verify permissions and ensure the lock path is not a symlink or directory.",
        ) from exc
    finally:
        os.close(dir_fd)


@contextlib.contextmanager
def acquire_dir_lock(
    lock_dir: Path,
    lock_name: str,
    *,
    optional: bool = False,
    lock_label: str = "engine install",
) -> Iterator[None]:
    """Acquire an exclusive non-blocking advisory lock file inside ``lock_dir``."""
    lock_path = lock_dir / lock_name
    fd = _open_lock_file(lock_dir, lock_name, optional=optional, lock_label=lock_label)
    try:
        if fd >= 0:
            try:
                regular = stat.S_ISREG(os.fstat(fd).st_mode)
                if regular:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise EngineInstallError(
                    f"Another {lock_label} is already in progress ({lock_path})",
                    hint="Wait for the concurrent 'simbox engine install' to finish and retry.",
                ) from exc
            except OSError as exc:
                raise EngineInstallError(
                    f"Failed to acquire {lock_label} lock {lock_path}: {exc}",
                    hint="Verify filesystem lock support and permissions.",
                ) from exc
            if not regular:
                raise EngineInstallError(
                    f"Refusing non-regular {lock_label} lock file: {lock_path}",
                    hint="Remove the unexpected non-regular lock file and retry.",
                )
        yield
    finally:
        unlock_and_close(fd)


@contextlib.contextmanager
def engine_install_locks(
    paths: SimboxPaths,
    lock_dirs: Sequence[Path] = (),
    *,
    lock_label: str = "engine install",
) -> Iterator[None]:
    """Acquire exclusive non-blocking locks on engine_dir and shared output dirs in sorted order."""
    engine_dir = paths.engine_dir
    engine_key = str(engine_dir.absolute())
    with contextlib.suppress(OSError, RuntimeError, ValueError):
        if not engine_dir.is_symlink():
            engine_key = str(engine_dir.resolve())

    targets = {
        (engine_key, name): (engine_dir, False)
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
        targets[str(resolved_extra), SHARED_SOURCE_INSTALL_LOCK_NAME] = (resolved_extra, True)

    with contextlib.ExitStack() as stack:
        for (_, lock_name), (target_dir, optional) in sorted(targets.items()):
            stack.enter_context(
                acquire_dir_lock(target_dir, lock_name, optional=optional, lock_label=lock_label)
            )
        yield
