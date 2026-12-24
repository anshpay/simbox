"""Atomic filesystem operations, dir_fd anchoring, locking, bounded reads, and disk guards."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import logging
import os
import secrets
import shutil
import stat
import sys
import tempfile
import threading
import weakref
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from simbox._png import MAX_PNG_FILE_BYTES
from simbox.errors import (
    DiskSpaceError,
    EngineInstallError,
    IphoneBridgeError,
    SimboxError,
    VmError,
)

logger = logging.getLogger(__name__)

MAX_TOML_BYTES = 2 * 1024 * 1024  # 2 MiB cap for reading vm.toml / vms.toml
VM_LIFECYCLE_LOCK_NAME = ".simbox-vm.lock"

_AT_FDCWD = -100
_RENAME_NOREPLACE = 1
_RENAME_EXCHANGE = 2
_DARWIN_RENAME_EXCL = 0x00000004


def fsync_dir(directory: Path) -> None:
    """Fsync a directory for rename/unlink crash durability where the filesystem allows it."""
    with contextlib.suppress(OSError):
        fsync_dir_strict(directory)


def fsync_dir_strict(directory: Path, *, follow_symlinks: bool = True) -> None:
    """Strictly fsync a directory fd, propagating open or sync OSErrors."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    if not follow_symlinks:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    dir_fd = os.open(directory, flags)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


class LockFileTypeError(OSError):
    """Something other than a regular file sits at a lock file's path."""


def open_locked(path: str | Path, *, private: bool = False, blocking: bool = True) -> int:
    """Open and exclusively ``flock`` a lock file; release it with ``unlock_and_close``.

    Failures surface as ``OSError``: ``ELOOP`` for a symlink, ``LockFileTypeError`` for any other
    non-regular file, ``BlockingIOError`` when not ``blocking`` and the lock is held elsewhere.
    """
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise LockFileTypeError(f"Not a regular file: {path}")
        if private:
            os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX if blocking else fcntl.LOCK_EX | fcntl.LOCK_NB)
        # A lock on a file that was removed or replaced meanwhile excludes nobody.
        if not os.path.samestat(os.fstat(fd), os.lstat(path)):
            raise OSError(errno.ESTALE, "Lock file was replaced, try again", str(path))
        return fd
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise


def unlock_and_close(fd: int | None) -> None:
    """Release a held ``flock`` descriptor, leaving its lock file in place."""
    if fd is None or fd < 0:
        return
    try:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def atomic_write_text(
    path: Path,
    content: str,
    *,
    encoding: str = "utf-8",
    mode: int | None = None,
) -> None:
    """Atomically write text via a same-directory temp file and os.replace."""
    atomic_write_bytes(path, content.encode(encoding), mode=mode)


def atomic_write_bytes(path: Path, content: bytes, *, mode: int | None = None) -> None:
    """Atomically write raw bytes via a same-directory temp file and os.replace."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    effective_mode = mode
    if effective_mode is None:
        try:
            effective_mode = stat.S_IMODE(target.stat().st_mode)
        except FileNotFoundError:
            effective_mode = None

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".simbox-",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        if effective_mode is not None:
            os.chmod(tmp_path, effective_mode)
        os.replace(tmp_path, target)
        tmp_path = None
        fsync_dir(target.parent)
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)


def atomic_write_json(
    path: Path,
    payload: Any,
    *,
    indent: int | None = 2,
    mode: int | None = None,
) -> None:
    """Atomically serialize payload as strict formatted JSON (allow_nan=False)."""
    serialized = json.dumps(payload, indent=indent, sort_keys=True, allow_nan=False) + "\n"
    atomic_write_text(path, serialized, mode=mode)


def atomic_update_symlink(
    link_path: Path,
    target: Path,
    *,
    error_cls: type[SimboxError] = EngineInstallError,
) -> None:
    """Atomically replace a symlink via temp-symlink + os.replace."""
    tmp_link = link_path.parent / f".simbox-link-{secrets.token_hex(6)}.tmp"
    try:
        link_path.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, tmp_link)
        os.replace(tmp_link, link_path)
        fsync_dir(link_path.parent)
    except BaseException as exc:
        with contextlib.suppress(OSError):
            tmp_link.unlink(missing_ok=True)
        if not isinstance(exc, OSError):
            raise
        raise error_cls(
            f"Failed to atomically update symlink {link_path} -> {target}: {exc}"
        ) from exc


def remove_path_force(path: Path) -> None:
    """Remove a file, symlink (including dangling), or directory tree without raising."""
    if not os.path.lexists(path):
        return
    if path.is_symlink() or not path.is_dir():
        path.unlink(missing_ok=True)
    else:
        shutil.rmtree(path, ignore_errors=True)


def remove_tree_writable(path: Path) -> None:
    """Remove ``path`` even if it holds read-only folders, never following a symlink."""
    if path.is_symlink() or not path.is_dir():
        path.unlink(missing_ok=True)
        return
    # Python reports a symlink here as NotImplementedError or ValueError, not OSError.
    unchangeable = (OSError, NotImplementedError, ValueError)
    with contextlib.suppress(*unchangeable):
        os.chmod(path, 0o700, follow_symlinks=False)
    for _, folders, _, dir_fd in os.fwalk(path):
        for name in folders:
            with contextlib.suppress(*unchangeable):
                os.chmod(name, 0o700, dir_fd=dir_fd, follow_symlinks=False)
    shutil.rmtree(path)


def try_atomic_dir_exchange(path_a: Path, path_b: Path) -> bool:
    """Atomically exchange two paths via Linux glibc renameat2(RENAME_EXCHANGE) if available."""
    import ctypes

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


def try_rename_noreplace(src: Path, dst: Path) -> bool | None:
    """Atomically rename ``src`` to ``dst`` only when ``dst`` does not exist.

    Uses macOS ``renamex_np(RENAME_EXCL)`` and Linux ``renameat2(RENAME_NOREPLACE)``.
    Returns ``True`` on success, ``False`` if ``dst`` already exists (``EEXIST``/``ENOTEMPTY``),
    or ``None`` if atomic no-replace rename is unavailable on this host/filesystem.
    Re-raises ``OSError`` for any other rename failure.
    """
    if sys.platform == "darwin":
        import ctypes

        try:
            libsystem = ctypes.CDLL("libSystem.B.dylib", use_errno=True)
            renamex_np = libsystem.renamex_np
        except (OSError, AttributeError):
            return None

        renamex_np.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
        renamex_np.restype = ctypes.c_int
        ctypes.set_errno(0)
        rc = renamex_np(
            os.fsencode(src),
            os.fsencode(dst),
            _DARWIN_RENAME_EXCL,
        )
        if rc == 0:
            return True
        err = ctypes.get_errno()
        if err in (errno.EEXIST, errno.ENOTEMPTY):
            return False
        if err in (errno.ENOTSUP, errno.EOPNOTSUPP, errno.EINVAL, errno.ENOSYS):
            return None
        raise OSError(err, os.strerror(err), str(src), None, str(dst))

    if sys.platform != "linux":
        return None

    import ctypes

    try:
        libc = ctypes.CDLL(None, use_errno=True)
        renameat2 = libc.renameat2
    except (OSError, AttributeError):
        return None

    renameat2.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    renameat2.restype = ctypes.c_int
    ctypes.set_errno(0)
    rc = renameat2(
        _AT_FDCWD,
        os.fsencode(src),
        _AT_FDCWD,
        os.fsencode(dst),
        _RENAME_NOREPLACE,
    )
    if rc == 0:
        return True
    err = ctypes.get_errno()
    if err in (errno.EEXIST, errno.ENOTEMPTY):
        return False
    if err in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP, errno.ENOTSUP):
        return None
    raise OSError(err, os.strerror(err), str(src), None, str(dst))


def read_bounded_proc_bytes(path: Path, max_bytes: int) -> bytes:
    """Read at most max_bytes from a virtual procfs/sysfs file."""
    with path.open("rb") as fh:
        return fh.read(max_bytes)


def read_bounded_regular_bytes_with_mode(
    path: Path | str, max_bytes: int, *, follow_symlinks: bool = False, dir_fd: int | None = None
) -> tuple[bytes, int]:
    """Read a regular file up to max_bytes, returning (bytes, mode) without FD leaks.

    Refusals surface as ``OSError``: ``EINVAL`` for a non-regular file, ``EFBIG`` above the limit,
    ``ELOOP`` for a symlink. A disk fault that reports ``EINVAL`` or ``EFBIG`` becomes ``EIO``.
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0)
    if not follow_symlinks:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    data = b""
    try:
        fd = os.open(path, flags, dir_fd=dir_fd)
        st = os.fstat(fd)
        if stat.S_ISREG(st.st_mode) and st.st_size <= max_bytes:
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                data = fh.read(max_bytes + 1)
    except OSError as exc:
        if exc.errno in {errno.EINVAL, errno.EFBIG}:
            raise OSError(errno.EIO, f"Cannot read {path}: {exc.strerror}") from exc
        raise
    finally:
        if fd >= 0:
            os.close(fd)
    if not stat.S_ISREG(st.st_mode):
        raise OSError(errno.EINVAL, f"Not a regular file: {path}")
    if st.st_size > max_bytes or len(data) > max_bytes:
        raise OSError(errno.EFBIG, f"File exceeds {max_bytes} bytes: {path}")
    return data, stat.S_IMODE(st.st_mode)


def read_bounded_regular_bytes(
    path: Path | str, max_bytes: int, *, follow_symlinks: bool = False, dir_fd: int | None = None
) -> bytes:
    """Read a regular file up to max_bytes."""
    return read_bounded_regular_bytes_with_mode(
        path, max_bytes, follow_symlinks=follow_symlinks, dir_fd=dir_fd
    )[0]


def ensure_free_disk_space(
    target_dir: Path,
    min_bytes: int,
    *,
    hint: str = "Free up disk space or set SIMBOX_HOME on another volume.",
) -> None:
    """Guard against allocating or downloading large images onto a nearly full volume."""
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
            hint=hint,
        )


@contextlib.contextmanager
def vm_lifecycle_lock(vm_dir: Path, *, action: str) -> Iterator[None]:
    """Acquire a non-blocking exclusive advisory lock guarding VM start/--defrag concurrency."""
    lock_path = vm_dir / VM_LIFECYCLE_LOCK_NAME
    try:
        fd = open_locked(lock_path, blocking=False)
    except LockFileTypeError as exc:
        raise VmError(
            f"Refusing to use non-regular VM lifecycle lock file {lock_path}",
            hint="Remove the unexpected non-regular lock file and retry.",
        ) from exc
    except BlockingIOError as exc:
        raise VmError(
            f"Cannot {action}: another VM lifecycle operation (such as start or --defrag) "
            f"is currently in progress for {vm_dir.name!r}",
            hint="Wait for the concurrent operation to finish and retry.",
        ) from exc
    except OSError as exc:
        raise VmError(f"Failed to acquire VM lifecycle lock {lock_path}: {exc}") from exc

    try:
        yield
    finally:
        unlock_and_close(fd)


_CONFIG_LOCK_STATE = threading.local()


@contextlib.contextmanager
def vm_config_lock(vm_dir: Path, *, action: str) -> Iterator[None]:
    """Nest configuration edits within one offline transaction, never within a start."""
    key = (os.getpid(), os.path.realpath(vm_dir))
    held = getattr(_CONFIG_LOCK_STATE, "held", None)
    if held == key:
        yield
        return
    with vm_lifecycle_lock(vm_dir, action=action):
        try:
            _CONFIG_LOCK_STATE.held = key
            yield
        finally:
            _CONFIG_LOCK_STATE.held = held


def open_dir_anchored(
    target_dir: Path,
    *,
    create: bool = True,
    resolve: bool = True,
) -> int:
    """Open target_dir via step-by-step O_DIRECTORY|O_NOFOLLOW traversal from '/'."""
    canonical = target_dir.resolve() if resolve else target_dir
    if not canonical.is_absolute():
        raise OSError(f"Expected absolute directory path, got {canonical}")
    base_flag = getattr(os, "O_PATH", os.O_RDONLY)
    root_flags = base_flag | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    step_flags = root_flags | getattr(os, "O_NOFOLLOW", 0)
    cur_fd = os.open("/", root_flags)
    next_fd = -1
    try:
        for part in canonical.parts[1:]:
            if not part or part in {".", ".."} or "/" in part:
                raise OSError(f"Invalid directory component: {part!r}")
            try:
                next_fd = os.open(part, step_flags, dir_fd=cur_fd)
            except FileNotFoundError:
                if not create:
                    raise
                with contextlib.suppress(FileExistsError):
                    os.mkdir(part, 0o777, dir_fd=cur_fd)
                next_fd = os.open(part, step_flags, dir_fd=cur_fd)
            prev_fd, cur_fd, next_fd = cur_fd, next_fd, -1
            os.close(prev_fd)
        return cur_fd
    except BaseException:
        if next_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(next_fd)
        if cur_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(cur_fd)
        raise


def backup_regular_file_in_dir(
    dir_fd: int,
    out_name: str,
    backup_name: str,
    created_backups: list[str],
    *,
    max_bytes: int = MAX_PNG_FILE_BYTES,
) -> tuple[int, int] | None:
    """Preserve an existing regular file at out_name into backup_name without moving out_name."""
    open_ro_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        src_fd = os.open(out_name, open_ro_flags, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise OSError(errno.ELOOP, f"Refusing to overwrite symlink: {out_name}") from exc
        raise

    def _pop_recorded_backup() -> None:
        if created_backups and created_backups[-1] == backup_name:
            created_backups.pop()

    try:
        st = os.fstat(src_fd)
        if stat.S_ISDIR(st.st_mode):
            raise IsADirectoryError(errno.EISDIR, f"Target is a directory: {out_name}")
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Target is not a regular file: {out_name}")
        orig_id = (int(st.st_dev), int(st.st_ino))

        created_backups.append(backup_name)
        linked = False
        try:
            os.link(
                out_name,
                backup_name,
                src_dir_fd=dir_fd,
                dst_dir_fd=dir_fd,
                follow_symlinks=False,
            )
            linked = True
        except FileExistsError:
            _pop_recorded_backup()
            raise
        except OSError as link_exc:
            if link_exc.errno not in {
                errno.EPERM,
                errno.EACCES,
                errno.EOPNOTSUPP,
                errno.ENOSYS,
                errno.EXDEV,
                errno.EMLINK,
            }:
                raise

        if linked:
            bak_st = os.lstat(backup_name, dir_fd=dir_fd)
            if stat.S_ISREG(bak_st.st_mode) and (int(bak_st.st_dev), int(bak_st.st_ino)) == orig_id:
                return orig_id
            with contextlib.suppress(FileNotFoundError):
                os.unlink(backup_name, dir_fd=dir_fd)
            raise OSError(f"Target changed concurrently during screenshot commit: {out_name}")

        if st.st_size > max_bytes:
            _pop_recorded_backup()
            raise OSError(f"Existing file {out_name} exceeds backup size limit ({max_bytes} bytes)")
        create_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            bak_fd = os.open(backup_name, create_flags, 0o600, dir_fd=dir_fd)
        except FileExistsError:
            _pop_recorded_backup()
            raise
        try:
            copied = 0
            while True:
                chunk = os.read(src_fd, 65536)
                if not chunk:
                    break
                copied += len(chunk)
                if copied > max_bytes:
                    raise OSError(
                        f"Existing file {out_name} grew past backup size limit ({max_bytes} bytes)"
                    )
                view = memoryview(chunk)
                while view:
                    written = os.write(bak_fd, view)
                    if written <= 0:
                        raise OSError(f"Short write creating screenshot backup {backup_name}")
                    view = view[written:]
            os.fchmod(bak_fd, stat.S_IMODE(st.st_mode))
        finally:
            os.close(bak_fd)
        return orig_id
    finally:
        os.close(src_fd)


class _DirMutex:
    __slots__ = ("__weakref__", "lock")

    def __init__(self) -> None:
        self.lock = threading.Lock()


_SCREENSHOT_DIR_LOCKS_GUARD = threading.Lock()
_SCREENSHOT_DIR_LOCKS: weakref.WeakValueDictionary[tuple[int, int], _DirMutex] = (
    weakref.WeakValueDictionary()
)


@contextlib.contextmanager
def screenshot_dir_lock(dir_fd: int) -> Iterator[None]:
    """Serialize screenshot publication & rollback directly on dir_fd's directory inode."""
    try:
        dir_st = os.fstat(dir_fd)
    except OSError as exc:
        raise IphoneBridgeError(f"Failed to inspect screenshot output directory: {exc}") from exc
    key = (int(dir_st.st_dev), int(dir_st.st_ino))
    with _SCREENSHOT_DIR_LOCKS_GUARD:
        mutex = _SCREENSHOT_DIR_LOCKS.get(key)
        if mutex is None:
            mutex = _DirMutex()
            _SCREENSHOT_DIR_LOCKS[key] = mutex

    with mutex.lock:
        lock_fd = -1
        try:
            open_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
            try:
                lock_fd = os.open(".", open_flags, dir_fd=dir_fd)
                lock_st = os.fstat(lock_fd)
                if (int(lock_st.st_dev), int(lock_st.st_ino)) != key:
                    raise OSError("Opened directory lock descriptor does not match target inode")
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
            except OSError as exc:
                raise IphoneBridgeError(
                    f"Failed to acquire shared screenshot directory lock: {exc}"
                ) from exc
            yield
        finally:
            unlock_and_close(lock_fd)


@contextlib.contextmanager
def private_staging_dir(
    dir_fd: int,
    parent_path: Path,
    *,
    log: logging.Logger | None = None,
) -> Iterator[tuple[Path, int, list[str]]]:
    """Create and anchor a private 0o700 staging directory inside dir_fd."""
    active_logger = log if log is not None else logger
    stage_dir_name = f".simbox-stage-{os.getpid()}-{secrets.token_hex(6)}"
    stage_dir_created = False
    stage_id: tuple[int, int] | None = None
    stage_fd = -1
    allocated_temps: list[str] = []
    uid = os.geteuid()
    try:
        try:
            stage_dir_created = True
            os.mkdir(stage_dir_name, 0o700, dir_fd=dir_fd)
        except OSError as exc:
            stage_dir_created = False
            raise IphoneBridgeError(
                f"Failed to create private screenshot staging directory: {exc}"
            ) from exc

        try:
            stage_flags = (
                getattr(os, "O_PATH", os.O_RDONLY)
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            stage_fd = os.open(stage_dir_name, stage_flags, dir_fd=dir_fd)
            stage_st = os.fstat(stage_fd)
            if not stat.S_ISDIR(stage_st.st_mode) or stage_st.st_uid != uid:
                stage_dir_created = False
                raise OSError(
                    f"Unsafe private staging directory {stage_dir_name} "
                    f"(uid={stage_st.st_uid}, mode={oct(stage_st.st_mode)})"
                )
            stage_id = (int(stage_st.st_dev), int(stage_st.st_ino))
            if (stat.S_IMODE(stage_st.st_mode) & 0o777) != 0o700:
                raise OSError(
                    f"Unsafe private staging directory mode for {stage_dir_name}: "
                    f"{oct(stat.S_IMODE(stage_st.st_mode))} (expected 0o700)"
                )
        except OSError as exc:
            raise IphoneBridgeError(
                f"Failed to open private screenshot staging directory: {exc}"
            ) from exc

        yield parent_path / stage_dir_name, stage_fd, allocated_temps
    finally:
        if stage_fd >= 0:
            try:
                for tmp_name in allocated_temps:
                    try:
                        os.unlink(tmp_name, dir_fd=stage_fd)
                    except FileNotFoundError:
                        pass
                    except OSError as exc:
                        active_logger.warning(
                            "Failed to remove temporary local screenshot %s: %s",
                            parent_path / stage_dir_name / tmp_name,
                            exc,
                        )
            finally:
                with contextlib.suppress(OSError):
                    os.close(stage_fd)
        if stage_dir_created:
            cur_st: os.stat_result | None = None
            try:
                cur_st = os.lstat(stage_dir_name, dir_fd=dir_fd)
            except FileNotFoundError:
                cur_st = None
            except OSError as exc:
                active_logger.warning(
                    "Failed to inspect private screenshot staging directory %s before removal: %s",
                    parent_path / stage_dir_name,
                    exc,
                )
                cur_st = None
            if (
                cur_st is not None
                and stat.S_ISDIR(cur_st.st_mode)
                and cur_st.st_uid == uid
                and (stage_id is None or (int(cur_st.st_dev), int(cur_st.st_ino)) == stage_id)
            ):
                try:
                    os.rmdir(stage_dir_name, dir_fd=dir_fd)
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    active_logger.warning(
                        "Failed to remove private screenshot staging directory %s: %s",
                        parent_path / stage_dir_name,
                        exc,
                    )


def verify_staged_identity(
    stage_fd: int,
    tmp_name: str,
    expected_sig: tuple[int, int, int, int, int],
) -> tuple[int, int]:
    """Verify staged entry still refers to the exact regular file that passed PNG validation."""
    try:
        cur_st = os.lstat(tmp_name, dir_fd=stage_fd)
    except OSError as exc:
        raise IphoneBridgeError(
            f"Staged screenshot {tmp_name} is no longer accessible before publication: {exc}"
        ) from exc
    cur_sig = (
        int(cur_st.st_dev),
        int(cur_st.st_ino),
        int(cur_st.st_size),
        int(cur_st.st_mtime_ns),
        int(cur_st.st_ctime_ns),
    )
    if not stat.S_ISREG(cur_st.st_mode) or cur_sig != expected_sig:
        raise IphoneBridgeError(
            f"Staged screenshot {tmp_name} changed after PNG validation; refusing to publish."
        )
    return (expected_sig[0], expected_sig[1])


def resolve_verified_backup_dir(dir_fd: int, resolved_parent: Path) -> Path | None:
    """Return a verified pathname for dir_fd (original or moved), or None if unverifiable."""
    try:
        dir_st = os.fstat(dir_fd)
    except OSError:
        return None
    target_id = (int(dir_st.st_dev), int(dir_st.st_ino))

    def _matches_dir_fd(candidate: Path) -> bool:
        check_fd = -1
        try:
            check_fd = open_dir_anchored(candidate, create=False, resolve=False)
            check_st = os.fstat(check_fd)
            return (int(check_st.st_dev), int(check_st.st_ino)) == target_id
        except (OSError, RuntimeError):
            return False
        finally:
            if check_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(check_fd)

    if _matches_dir_fd(resolved_parent):
        return resolved_parent

    with contextlib.suppress(OSError):
        raw_link = os.readlink(f"/proc/self/fd/{dir_fd}")
        if raw_link.startswith("/") and not raw_link.endswith(" (deleted)"):
            moved_path = Path(raw_link)
            if _matches_dir_fd(moved_path):
                return moved_path
    return None


def format_preserved_backup_location(
    verified_dir: Path | None,
    resolved_parent: Path,
    backup_name: str,
) -> str:
    """Format a preserved backup path without pointing callers at a stale/moved directory."""
    if verified_dir is not None:
        return str(verified_dir / backup_name)
    return f"{backup_name} (in moved directory formerly at {resolved_parent})"


def rollback_screenshot_commits(
    dir_fd: int,
    resolved_parent: Path,
    commit_log: Sequence[Sequence[Any]],
    preserved_backup_names: set[str],
    commit_exc: BaseException,
    *,
    log: logging.Logger | None = None,
) -> None:
    """Roll back committed/in-flight screenshot renames while preserving concurrent writers."""
    active_logger = log if log is not None else logger
    preserved_backup_list: list[str] = []
    for out_name, out_path, backup_name, orig_id, tmp_id, confirmed in reversed(commit_log):
        try:
            cur_st = os.lstat(out_name, dir_fd=dir_fd)
        except FileNotFoundError:
            if backup_name is not None:
                active_logger.warning(
                    "Output %s missing during rollback; preserving backup %s",
                    out_path,
                    backup_name,
                )
                preserved_backup_names.add(backup_name)
                preserved_backup_list.append(backup_name)
            continue
        except OSError as stat_exc:
            if backup_name is not None:
                active_logger.warning(
                    "Failed to verify rollback state for %s (%s); preserving backup %s",
                    out_path,
                    stat_exc,
                    backup_name,
                )
                preserved_backup_names.add(backup_name)
                preserved_backup_list.append(backup_name)
            else:
                active_logger.warning(
                    "Failed to verify rollback state for %s: %s",
                    out_path,
                    stat_exc,
                )
            continue

        is_reg = stat.S_ISREG(cur_st.st_mode)
        cur_id = (int(cur_st.st_dev), int(cur_st.st_ino))
        if is_reg and cur_id == tmp_id:
            if backup_name is not None:
                try:
                    os.replace(
                        backup_name,
                        out_name,
                        src_dir_fd=dir_fd,
                        dst_dir_fd=dir_fd,
                    )
                except OSError as restore_exc:
                    active_logger.warning(
                        "Failed to restore screenshot backup %s -> %s: %s",
                        backup_name,
                        out_path,
                        restore_exc,
                    )
                    preserved_backup_names.add(backup_name)
                    preserved_backup_list.append(backup_name)
                else:
                    preserved_backup_names.discard(backup_name)
            else:
                try:
                    os.unlink(out_name, dir_fd=dir_fd)
                except FileNotFoundError:
                    pass
                except OSError as unlink_exc:
                    active_logger.warning(
                        "Failed to roll back newly created screenshot %s: %s",
                        out_path,
                        unlink_exc,
                    )
        elif is_reg and not confirmed and orig_id is not None and cur_id == orig_id:
            if backup_name is not None:
                preserved_backup_names.discard(backup_name)
        else:
            if backup_name is not None:
                active_logger.warning(
                    "Output %s changed concurrently; leaving current file untouched and "
                    "preserving backup %s",
                    out_path,
                    backup_name,
                )
                preserved_backup_names.add(backup_name)
                preserved_backup_list.append(backup_name)
    if preserved_backup_list:
        verified_dir = resolve_verified_backup_dir(dir_fd, resolved_parent)
        preserved_locs = [
            format_preserved_backup_location(verified_dir, resolved_parent, name)
            for name in preserved_backup_list
        ]
        if isinstance(commit_exc, IphoneBridgeError):
            raise IphoneBridgeError(
                f"{commit_exc.message} (rollback preserved backup(s) at: "
                f"{', '.join(preserved_locs)})"
            ) from commit_exc
        active_logger.warning(
            "Rollback preserved screenshot backup(s) at: %s",
            ", ".join(preserved_locs),
        )


def verify_published_paths(
    dir_fd: int,
    parent_path: Path,
    outputs: Sequence[tuple[str, Path, tuple[int, int]]],
) -> None:
    """Verify caller-visible paths still resolve to dir_fd and each pre-rename published inode."""
    try:
        dir_st = os.fstat(dir_fd)
    except OSError as exc:
        raise IphoneBridgeError(
            f"Failed to verify published screenshot outputs in {parent_path}: {exc}"
        ) from exc

    check_dir_fd = -1
    try:
        try:
            check_dir_fd = open_dir_anchored(parent_path, create=False, resolve=False)
            check_dir_st = os.fstat(check_dir_fd)
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(
                f"Screenshot output directory {parent_path} moved or was replaced during "
                f"capture; refusing to return stale path(s): {exc}"
            ) from exc
        if (int(check_dir_st.st_dev), int(check_dir_st.st_ino)) != (
            int(dir_st.st_dev),
            int(dir_st.st_ino),
        ):
            raise IphoneBridgeError(
                f"Screenshot output directory {parent_path} moved or was replaced during "
                "capture; refusing to return stale path(s)."
            )
        for out_name, out_path, expected_id in outputs:
            try:
                cur_st = os.lstat(out_name, dir_fd=check_dir_fd)
            except OSError as exc:
                raise IphoneBridgeError(
                    f"Published screenshot path {out_path} is no longer accessible: {exc}"
                ) from exc
            if (
                not stat.S_ISREG(cur_st.st_mode)
                or (int(cur_st.st_dev), int(cur_st.st_ino)) != expected_id
            ):
                raise IphoneBridgeError(
                    f"Published screenshot path {out_path} no longer identifies the saved PNG."
                )
    finally:
        if check_dir_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(check_dir_fd)
