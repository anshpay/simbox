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

_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_DIR_FLAGS = os.O_DIRECTORY | os.O_CLOEXEC
_ANCHOR_FLAGS = getattr(os, "O_PATH", os.O_RDONLY) | _DIR_FLAGS
_NO_HARDLINK_ERRNOS = frozenset(
    {errno.EPERM, errno.EACCES, errno.EOPNOTSUPP, errno.ENOSYS, errno.EXDEV, errno.EMLINK}
)


def _file_id(st: os.stat_result) -> tuple[int, int]:
    return st.st_dev, st.st_ino


def fsync_dir(directory: Path) -> None:
    """Fsync a directory for rename/unlink crash durability where the filesystem allows it."""
    with contextlib.suppress(OSError):
        fsync_dir_strict(directory)


def fsync_dir_strict(directory: Path, *, follow_symlinks: bool = True) -> None:
    """Strictly fsync a directory fd, propagating open or sync OSErrors."""
    flags = os.O_RDONLY | _DIR_FLAGS
    dir_fd = os.open(directory, flags if follow_symlinks else flags | os.O_NOFOLLOW)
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
    if mode is None:
        with contextlib.suppress(FileNotFoundError):
            mode = stat.S_IMODE(target.stat().st_mode)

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
        if mode is not None:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, target)
        tmp_path = None
        fsync_dir(target.parent)
    finally:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)


def json_file_bytes(payload: object, *, indent: int | None = 2) -> bytes:
    serialized = json.dumps(payload, indent=indent, sort_keys=True, allow_nan=False) + "\n"
    return serialized.encode("utf-8")


def atomic_write_json(
    path: Path,
    payload: Any,
    *,
    indent: int | None = 2,
    mode: int | None = None,
) -> None:
    """Atomically serialize payload as strict formatted JSON (allow_nan=False)."""
    atomic_write_bytes(path, json_file_bytes(payload, indent=indent), mode=mode)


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


def _rename_with_flag(src: Path, dst: Path, flag: int) -> int | None:
    """Rename through the C library; return its errno (0 when done), or None if it cannot."""
    import ctypes

    args: tuple[Any, ...]
    try:
        if sys.platform == "darwin":
            rename = ctypes.CDLL("libSystem.B.dylib", use_errno=True).renamex_np
            rename.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint]
            args = (os.fsencode(src), os.fsencode(dst), flag)
        else:
            rename = ctypes.CDLL(None, use_errno=True).renameat2
            at_path: list[Any] = [ctypes.c_int, ctypes.c_char_p]
            rename.argtypes = [*at_path, *at_path, ctypes.c_uint]
            args = (_AT_FDCWD, os.fsencode(src), _AT_FDCWD, os.fsencode(dst), flag)
    except (OSError, AttributeError):
        return None
    rename.restype = ctypes.c_int
    ctypes.set_errno(0)
    return 0 if rename(*args) == 0 else ctypes.get_errno()


def try_atomic_dir_exchange(path_a: Path, path_b: Path) -> bool:
    """Atomically exchange two paths via Linux glibc renameat2(RENAME_EXCHANGE) if available."""
    return sys.platform != "darwin" and _rename_with_flag(path_a, path_b, _RENAME_EXCHANGE) == 0


def try_rename_noreplace(src: Path, dst: Path) -> bool | None:
    """Atomically rename ``src`` to ``dst`` only when ``dst`` does not exist.

    Uses macOS ``renamex_np(RENAME_EXCL)`` and Linux ``renameat2(RENAME_NOREPLACE)``.
    Returns ``True`` on success, ``False`` if ``dst`` already exists (``EEXIST``/``ENOTEMPTY``),
    or ``None`` if atomic no-replace rename is unavailable on this host/filesystem.
    Re-raises ``OSError`` for any other rename failure.
    """
    if sys.platform not in {"darwin", "linux"}:
        return None
    flag = _DARWIN_RENAME_EXCL if sys.platform == "darwin" else _RENAME_NOREPLACE
    err = _rename_with_flag(src, dst, flag)
    if err == 0:
        return True
    if err in (errno.EEXIST, errno.ENOTEMPTY):
        return False
    if err in (None, errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP, errno.ENOTSUP):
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
    flags = os.O_RDONLY | os.O_NONBLOCK | (0 if follow_symlinks else os.O_NOFOLLOW)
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
        raise DiskSpaceError(
            f"Insufficient free disk space at {probe}: {usage.free / 1024**3:.2f} GiB free, "
            f"need at least {min_bytes / 1024**3:.2f} GiB",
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
    step_flags = _ANCHOR_FLAGS | os.O_NOFOLLOW
    cur_fd = os.open("/", _ANCHOR_FLAGS)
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
        for fd in {next_fd, cur_fd} - {-1}:
            with contextlib.suppress(OSError):
                os.close(fd)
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
    try:
        src_fd = os.open(out_name, _READ_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise OSError(errno.ELOOP, f"Refusing to overwrite symlink: {out_name}") from exc
        raise

    try:
        st = os.fstat(src_fd)
        if stat.S_ISDIR(st.st_mode):
            raise IsADirectoryError(errno.EISDIR, f"Target is a directory: {out_name}")
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Target is not a regular file: {out_name}")
        orig_id = _file_id(st)

        # Recorded first, so an interrupt cannot leave a backup nobody knows about.
        created_backups.append(backup_name)
        try:
            os.link(
                out_name, backup_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd, follow_symlinks=False
            )
        except FileExistsError:
            created_backups.pop()
            raise
        except OSError as exc:
            if exc.errno not in _NO_HARDLINK_ERRNOS:
                raise
        else:
            backup_st = os.lstat(backup_name, dir_fd=dir_fd)
            if stat.S_ISREG(backup_st.st_mode) and _file_id(backup_st) == orig_id:
                return orig_id
            with contextlib.suppress(FileNotFoundError):
                os.unlink(backup_name, dir_fd=dir_fd)
            raise OSError(f"Target changed concurrently during screenshot commit: {out_name}")

        if st.st_size > max_bytes:
            created_backups.pop()
            raise OSError(f"Existing file {out_name} exceeds backup size limit ({max_bytes} bytes)")
        create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            backup_fd = os.open(backup_name, create_flags, 0o600, dir_fd=dir_fd)
        except FileExistsError:
            created_backups.pop()
            raise
        with os.fdopen(backup_fd, "wb") as backup:
            copied = 0
            while chunk := os.read(src_fd, 65536):
                copied += len(chunk)
                if copied > max_bytes:
                    raise OSError(
                        f"Existing file {out_name} grew past backup size limit ({max_bytes} bytes)"
                    )
                backup.write(chunk)
            backup.flush()
            os.fchmod(backup_fd, stat.S_IMODE(st.st_mode))
        return orig_id
    finally:
        os.close(src_fd)


_SCREENSHOT_DIR_LOCKS_GUARD = threading.Lock()
_SCREENSHOT_DIR_LOCKS: weakref.WeakValueDictionary[tuple[int, int], threading.Lock] = (
    weakref.WeakValueDictionary()
)


@contextlib.contextmanager
def screenshot_dir_lock(dir_fd: int) -> Iterator[None]:
    """Serialize screenshot publication & rollback directly on dir_fd's directory inode."""
    try:
        key = _file_id(os.fstat(dir_fd))
    except OSError as exc:
        raise IphoneBridgeError(f"Failed to inspect screenshot output directory: {exc}") from exc
    with _SCREENSHOT_DIR_LOCKS_GUARD:
        mutex = _SCREENSHOT_DIR_LOCKS.setdefault(key, threading.Lock())

    with mutex:
        lock_fd = -1
        try:
            try:
                lock_fd = os.open(".", os.O_RDONLY | _DIR_FLAGS, dir_fd=dir_fd)
                if _file_id(os.fstat(lock_fd)) != key:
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
def _warn_unless_gone(log: logging.Logger, message: str, path: Path) -> Iterator[None]:
    """Log a cleanup failure instead of raising it; a file that is already gone is fine."""
    try:
        yield
    except FileNotFoundError:
        pass
    except OSError as exc:
        log.warning(message, path, exc)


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
    stage_path = parent_path / stage_dir_name
    ours = True
    stage_id: tuple[int, int] | None = None
    stage_fd = -1
    allocated_temps: list[str] = []
    uid = os.geteuid()
    try:
        try:
            os.mkdir(stage_dir_name, 0o700, dir_fd=dir_fd)
        except OSError as exc:
            ours = False
            raise IphoneBridgeError(
                f"Failed to create private screenshot staging directory: {exc}"
            ) from exc

        try:
            stage_fd = os.open(stage_dir_name, _ANCHOR_FLAGS | os.O_NOFOLLOW, dir_fd=dir_fd)
            st = os.fstat(stage_fd)
            if st.st_uid != uid:
                ours = False
                raise OSError(
                    f"Unsafe private staging directory {stage_dir_name} "
                    f"(uid={st.st_uid}, mode={oct(st.st_mode)})"
                )
            stage_id = _file_id(st)
            if (stat.S_IMODE(st.st_mode) & 0o777) != 0o700:
                raise OSError(
                    f"Unsafe private staging directory mode for {stage_dir_name}: "
                    f"{oct(stat.S_IMODE(st.st_mode))} (expected 0o700)"
                )
        except OSError as exc:
            raise IphoneBridgeError(
                f"Failed to open private screenshot staging directory: {exc}"
            ) from exc

        yield stage_path, stage_fd, allocated_temps
    finally:
        if stage_fd >= 0:
            try:
                for tmp_name in allocated_temps:
                    message = "Failed to remove temporary local screenshot %s: %s"
                    with _warn_unless_gone(active_logger, message, stage_path / tmp_name):
                        os.unlink(tmp_name, dir_fd=stage_fd)
            finally:
                with contextlib.suppress(OSError):
                    os.close(stage_fd)
        if ours:
            left: os.stat_result | None = None
            message = "Failed to inspect private screenshot staging directory %s before removal: %s"
            with _warn_unless_gone(active_logger, message, stage_path):
                left = os.lstat(stage_dir_name, dir_fd=dir_fd)
            if (
                left is not None
                and stat.S_ISDIR(left.st_mode)
                and left.st_uid == uid
                and stage_id in {None, _file_id(left)}
            ):
                message = "Failed to remove private screenshot staging directory %s: %s"
                with _warn_unless_gone(active_logger, message, stage_path):
                    os.rmdir(stage_dir_name, dir_fd=dir_fd)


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
    cur_sig = (*_file_id(cur_st), cur_st.st_size, cur_st.st_mtime_ns, cur_st.st_ctime_ns)
    if not stat.S_ISREG(cur_st.st_mode) or cur_sig != expected_sig:
        raise IphoneBridgeError(
            f"Staged screenshot {tmp_name} changed after PNG validation; refusing to publish."
        )
    return _file_id(cur_st)


def _anchored_dir_id(path: Path) -> tuple[int, int]:
    """Identify the directory at ``path``, refusing any symlink on the way there."""
    fd = open_dir_anchored(path, create=False, resolve=False)
    try:
        return _file_id(os.fstat(fd))
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def resolve_verified_backup_dir(dir_fd: int, resolved_parent: Path) -> Path | None:
    """Return a verified pathname for dir_fd (original or moved), or None if unverifiable."""
    try:
        target_id = _file_id(os.fstat(dir_fd))
    except OSError:
        return None
    with contextlib.suppress(OSError, RuntimeError):
        if _anchored_dir_id(resolved_parent) == target_id:
            return resolved_parent
    with contextlib.suppress(OSError, RuntimeError):
        moved = os.readlink(f"/proc/self/fd/{dir_fd}")
        if not moved.endswith(" (deleted)") and _anchored_dir_id(Path(moved)) == target_id:
            return Path(moved)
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

    def keep(backup: str, message: str, *args: object) -> None:
        active_logger.warning(message, *args)
        preserved_backup_names.add(backup)
        preserved_backup_list.append(backup)

    for out_name, out_path, backup_name, orig_id, tmp_id, confirmed in reversed(commit_log):
        try:
            cur_st = os.lstat(out_name, dir_fd=dir_fd)
        except OSError as exc:
            if backup_name is None:
                if not isinstance(exc, FileNotFoundError):
                    message = "Failed to verify rollback state for %s: %s"
                    active_logger.warning(message, out_path, exc)
            elif isinstance(exc, FileNotFoundError):
                message = "Output %s missing during rollback; preserving backup %s"
                keep(backup_name, message, out_path, backup_name)
            else:
                message = "Failed to verify rollback state for %s (%s); preserving backup %s"
                keep(backup_name, message, out_path, exc, backup_name)
            continue

        cur_id = _file_id(cur_st) if stat.S_ISREG(cur_st.st_mode) else None
        if cur_id is not None and cur_id == tmp_id:
            if backup_name is None:
                message = "Failed to roll back newly created screenshot %s: %s"
                with _warn_unless_gone(active_logger, message, out_path):
                    os.unlink(out_name, dir_fd=dir_fd)
                continue
            try:
                os.replace(backup_name, out_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            except OSError as exc:
                message = "Failed to restore screenshot backup %s -> %s: %s"
                keep(backup_name, message, backup_name, out_path, exc)
            else:
                preserved_backup_names.discard(backup_name)
        elif cur_id is not None and not confirmed and cur_id == orig_id:
            preserved_backup_names.discard(backup_name)
        elif backup_name is not None:
            message = (
                "Output %s changed concurrently; leaving current file untouched and "
                "preserving backup %s"
            )
            keep(backup_name, message, out_path, backup_name)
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
        dir_id = _file_id(os.fstat(dir_fd))
    except OSError as exc:
        raise IphoneBridgeError(
            f"Failed to verify published screenshot outputs in {parent_path}: {exc}"
        ) from exc

    moved = (
        f"Screenshot output directory {parent_path} moved or was replaced during "
        "capture; refusing to return stale path(s)"
    )
    check_dir_fd = -1
    try:
        try:
            check_dir_fd = open_dir_anchored(parent_path, create=False, resolve=False)
            check_dir_id = _file_id(os.fstat(check_dir_fd))
        except (OSError, RuntimeError) as exc:
            raise IphoneBridgeError(f"{moved}: {exc}") from exc
        if check_dir_id != dir_id:
            raise IphoneBridgeError(f"{moved}.")
        for out_name, out_path, expected_id in outputs:
            try:
                cur_st = os.lstat(out_name, dir_fd=check_dir_fd)
            except OSError as exc:
                raise IphoneBridgeError(
                    f"Published screenshot path {out_path} is no longer accessible: {exc}"
                ) from exc
            if not stat.S_ISREG(cur_st.st_mode) or _file_id(cur_st) != expected_id:
                raise IphoneBridgeError(
                    f"Published screenshot path {out_path} no longer identifies the saved PNG."
                )
    finally:
        if check_dir_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(check_dir_fd)
