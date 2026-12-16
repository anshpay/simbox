"""OpenSSH ControlMaster socket discovery, inode-verified locking, and cleanup."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import logging
import os
import stat
import subprocess
import time
from collections.abc import Iterator
from pathlib import Path

from simbox.errors import SshError
from simbox.ssh.config import (
    format_ssh_config_path,
    validate_port,
    validate_ssh_config_path,
    validate_ssh_host,
    validate_ssh_user,
    validate_timeout_float,
)

logger = logging.getLogger("simbox.ssh")

CONTROL_SOCKET_PATH_LIMIT = 86
CONTROL_SOCKET_ERROR_MARKERS: tuple[str, ...] = (
    "control socket connect",
    "mux_client_hello_exchange",
)
_CONTROL_SOCKET_PATH_LIMIT = CONTROL_SOCKET_PATH_LIMIT
_CONTROL_SOCKET_ERROR_MARKERS = CONTROL_SOCKET_ERROR_MARKERS
_format_ssh_config_path = format_ssh_config_path
_validate_port = validate_port
_validate_ssh_config_path = validate_ssh_config_path
_validate_ssh_host = validate_ssh_host
_validate_ssh_user = validate_ssh_user
_validate_timeout_float = validate_timeout_float


def _ssh_control_dir_candidates() -> list[Path]:
    """Ordered candidate directories for private 0o700 OpenSSH ControlMaster sockets."""
    uid = os.getuid()
    candidates: list[Path] = []
    env_runtime = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if env_runtime:
        rt_path = Path(env_runtime)
        if rt_path.is_absolute():
            candidates.append(rt_path / "simbox-ssh")
    env_tmp = os.environ.get("TMPDIR", "").strip()
    if env_tmp:
        tmp_path = Path(env_tmp)
        if tmp_path.is_absolute():
            cand = tmp_path / f"simbox-ssh-{uid}"
            if cand not in candidates:
                candidates.append(cand)
    for fallback in (Path(f"/tmp/simbox-ssh-{uid}"), Path(f"/tmp/sbx-{uid}")):  # noqa: S108  # short Unix socket fallback dir (0o700, UID-scoped)
        if fallback not in candidates:
            candidates.append(fallback)
    return candidates


def _ssh_host_tag(host: str) -> str:
    """Return a compact host tag ('l' for 127.0.0.1, else 'h<sha256[:6]>') for mux scoping."""
    clean_host = _validate_ssh_host(host)
    if clean_host == "127.0.0.1":
        return "l"
    return f"h{hashlib.sha256(clean_host.encode('utf-8')).hexdigest()[:6]}"


def _candidate_control_dir_is_safe(base_dir: Path) -> bool:
    """Return True if base_dir is creatable under a writable dir or is a real uid-owned dir."""
    try:
        st = os.lstat(base_dir)
    except FileNotFoundError:
        ancestor = base_dir.parent
        while True:
            try:
                lst = os.lstat(ancestor)
            except FileNotFoundError:
                if ancestor == ancestor.parent:
                    return False
                ancestor = ancestor.parent
                continue
            except OSError:
                return False
            if stat.S_ISLNK(lst.st_mode):
                try:
                    ast = os.stat(ancestor)
                except OSError:
                    return False
            else:
                ast = lst
            return stat.S_ISDIR(ast.st_mode) and os.access(ancestor, os.W_OK | os.X_OK)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return False
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_DIRECTORY", 0)
    try:
        fd = os.open(base_dir, flags)
    except OSError:
        return False
    try:
        fst = os.fstat(fd)
        return stat.S_ISDIR(fst.st_mode) and fst.st_uid == os.getuid()
    except OSError:
        return False
    finally:
        os.close(fd)


def _iter_eligible_control_dirs(sample_filename: str) -> list[Path]:
    """Return all validated candidate mux dirs (<86-byte socket path) in priority order."""
    eligible: list[Path] = []
    seen: set[Path] = set()
    for base_dir in _ssh_control_dir_candidates():
        sock_path = base_dir / sample_filename
        if len(os.fsencode(sock_path)) >= _CONTROL_SOCKET_PATH_LIMIT:
            continue
        try:
            valid_dir = _validate_ssh_config_path(base_dir, "control_dir")
            valid_sock = _validate_ssh_config_path(sock_path, "control_path")
        except SshError:
            continue
        if len(os.fsencode(valid_sock)) >= _CONTROL_SOCKET_PATH_LIMIT:
            continue
        if valid_dir not in seen:
            seen.add(valid_dir)
            eligible.append(valid_dir)
    return eligible


def _open_verified_existing_control_dir(control_dir: Path) -> tuple[int, os.stat_result] | None:
    """Open an existing 0o700 uid-owned non-symlink mux directory, returning (fd, fstat) or None."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_DIRECTORY", 0)
    try:
        dir_fd = os.open(control_dir, flags)
    except OSError:
        return None
    uid = os.getuid()
    try:
        dir_st = os.fstat(dir_fd)
        if (
            not stat.S_ISDIR(dir_st.st_mode)
            or dir_st.st_uid != uid
            or stat.S_IMODE(dir_st.st_mode) != 0o700
        ):
            os.close(dir_fd)
            return None
        return dir_fd, dir_st
    except OSError:
        with contextlib.suppress(OSError):
            os.close(dir_fd)
        return None


def _resolve_control_path(filename: str, *, ensure_dir: bool = False) -> Path:
    """Resolve a deterministic ControlPath strictly < 86 bytes that passes SSH path validation.

    When ``ensure_dir`` is True, also create/verify the 0o700 mux directory for the chosen
    candidate, falling back to subsequent candidates if directory preparation fails.
    """
    last_error: SshError | None = None
    for valid_dir in _iter_eligible_control_dirs(filename):
        valid_sock = valid_dir / filename
        if ensure_dir:
            try:
                _ensure_control_dir(valid_dir)
            except SshError as exc:
                last_error = exc
                continue
            return valid_sock
        if not _candidate_control_dir_is_safe(valid_dir):
            continue
        return valid_sock
    if last_error is not None:
        raise last_error
    raise SshError(
        f"Unable to construct a valid SSH ControlPath shorter than "
        f"{_CONTROL_SOCKET_PATH_LIMIT} bytes",
        hint="Ensure XDG_RUNTIME_DIR or TMPDIR points to a short, safe local directory.",
    )


def _ensure_control_dir(control_dir: Path) -> Path:
    """Create/verify a private 0o700 mux directory owned by current uid (rejecting symlinks)."""
    try:
        try:
            st = os.lstat(control_dir)
        except FileNotFoundError:
            control_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            st = os.lstat(control_dir)

        if stat.S_ISLNK(st.st_mode):
            raise SshError(f"SSH control directory must not be a symlink: {control_dir}")
        if not stat.S_ISDIR(st.st_mode):
            raise SshError(f"SSH control path is not a directory: {control_dir}")

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_DIRECTORY", 0)
        fd = os.open(control_dir, flags)
        try:
            fst = os.fstat(fd)
            if fst.st_uid != os.getuid():
                raise SshError(
                    f"SSH control directory {control_dir} is owned by uid {fst.st_uid}, "
                    f"expected {os.getuid()}"
                )
            if stat.S_IMODE(fst.st_mode) != 0o700:
                os.fchmod(fd, 0o700)
        finally:
            os.close(fd)
    except SshError:
        raise
    except OSError as exc:
        raise SshError(f"Failed to prepare SSH control directory {control_dir}: {exc}") from exc
    return control_dir


def _is_control_socket_error(stderr_text: str) -> bool:
    lowered = stderr_text.lower()
    return any(marker in lowered for marker in _CONTROL_SOCKET_ERROR_MARKERS)


@contextlib.contextmanager
def _control_dir_lock(control_dir: Path, *, deadline: float | None = None) -> Iterator[int]:
    """Acquire a per-control-dir advisory flock on `.simbox-mux.lock` inside a 0o700 mux dir."""
    uid = os.getuid()
    opened = _open_verified_existing_control_dir(control_dir)
    if opened is None:
        raise OSError(f"Refusing to lock missing or untrusted SSH control directory: {control_dir}")
    dir_fd, _ = opened
    lock_fd = -1
    try:
        lock_flags = (
            os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )
        lock_fd = os.open(".simbox-mux.lock", lock_flags, 0o600, dir_fd=dir_fd)
        lock_st = os.fstat(lock_fd)
        if not stat.S_ISREG(lock_st.st_mode) or lock_st.st_uid != uid:
            raise OSError(f"Refusing to lock invalid mux lock file in {control_dir}")
        if deadline is None:
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
        else:
            while True:
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError as exc:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError("Timed out acquiring mux lock") from exc
                    time.sleep(min(0.02, rem))
    except BaseException:
        if lock_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(lock_fd)
        with contextlib.suppress(OSError):
            os.close(dir_fd)
        raise

    try:
        yield dir_fd
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        with contextlib.suppress(OSError):
            os.close(lock_fd)
        with contextlib.suppress(OSError):
            os.close(dir_fd)


def _unlink_if_same_socket(
    dir_fd: int,
    socket_name: str,
    expected_dev: int,
    expected_ino: int,
) -> bool:
    """Unlink socket_name in dir_fd ONLY if it is still the exact same uid-owned socket inode."""
    try:
        st_after = os.lstat(socket_name, dir_fd=dir_fd)
    except OSError:
        return False
    if (
        not stat.S_ISSOCK(st_after.st_mode)
        or st_after.st_uid != os.getuid()
        or (st_after.st_dev, st_after.st_ino) != (expected_dev, expected_ino)
    ):
        return False
    try:
        os.unlink(socket_name, dir_fd=dir_fd)
        return True
    except OSError:
        return False


def check_confirms_dead(proc: subprocess.CompletedProcess[str]) -> bool:
    """Only a local connection refusal proves that the master is no longer listening."""
    return proc.returncode == 255 and any(
        line.startswith("Control socket connect") and line.endswith(": Connection refused")
        for line in (proc.stderr or "").splitlines()
    )


def _close_or_unlink_control_socket(
    control_path: Path,
    *,
    target: str,
    port: int | None = None,
    timeout: float = 5.0,
) -> bool:
    """Ask an OpenSSH ControlMaster to exit, or unlink the socket if `-O check` confirms dead."""
    if timeout <= 0 or not os.path.lexists(control_path):
        return False
    valid_path = _validate_ssh_config_path(control_path, "control_path")
    socket_name = valid_path.name
    base_opts = [
        "ssh",
        "-F",
        "/dev/null",
        "-o",
        "BatchMode=yes",
        "-o",
        f"ControlPath={_format_ssh_config_path(valid_path)}",
    ]
    port_args = ["-p", str(port)] if port is not None else []
    env = {**os.environ, "LC_ALL": "C"}
    deadline = time.monotonic() + timeout
    uid = os.getuid()

    try:
        with _control_dir_lock(valid_path.parent, deadline=deadline) as dir_fd:
            try:
                st_init = os.lstat(socket_name, dir_fd=dir_fd)
            except OSError:
                return False
            if not stat.S_ISSOCK(st_init.st_mode) or st_init.st_uid != uid:
                return False

            rem_exit = deadline - time.monotonic()
            if rem_exit <= 0:
                return False
            try:
                exit_proc = subprocess.run(
                    [*base_opts, "-O", "exit", *port_args, "--", target],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=rem_exit,
                    check=False,
                )
                if exit_proc.returncode == 0:
                    return True
            except (subprocess.TimeoutExpired, OSError):
                pass

            try:
                st_before = os.lstat(socket_name, dir_fd=dir_fd)
            except OSError:
                return False
            if not stat.S_ISSOCK(st_before.st_mode) or st_before.st_uid != uid:
                return False

            rem_check = deadline - time.monotonic()
            if rem_check <= 0:
                return False
            try:
                check_proc = subprocess.run(
                    [*base_opts, "-O", "check", *port_args, "--", target],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=rem_check,
                    check=False,
                )
            except (subprocess.TimeoutExpired, OSError):
                return False

            if check_confirms_dead(check_proc):
                return _unlink_if_same_socket(
                    dir_fd, socket_name, st_before.st_dev, st_before.st_ino
                )
            return False
    except OSError:
        return False


def close_ssh_masters_for_port(
    port: int,
    *,
    host: str = "127.0.0.1",
    timeout: float = 5.0,
) -> int:
    """Close/clean OpenSSH ControlMaster sockets matching `m-{host_tag}-{port}-*.sock`."""
    clean_port = _validate_port(port)
    clean_host = _validate_ssh_host(host)
    clean_timeout = _validate_timeout_float(timeout, "timeout")
    host_tag = _ssh_host_tag(clean_host)
    sample_filename = f"m-{host_tag}-{clean_port}-{'0' * 12}.sock"
    uid = os.getuid()
    prefix = f"m-{host_tag}-{clean_port}-"
    target = f"simbox@{clean_host}"
    deadline = time.monotonic() + clean_timeout
    closed = 0
    visited_dirs: set[tuple[int, int]] = set()

    for control_dir in _iter_eligible_control_dirs(sample_filename):
        if deadline - time.monotonic() <= 0:
            return closed
        opened = _open_verified_existing_control_dir(control_dir)
        if opened is None:
            continue
        dir_fd, dir_st = opened
        dir_key = (dir_st.st_dev, dir_st.st_ino)
        matching_names: list[str] = []
        try:
            if dir_key in visited_dirs:
                continue
            visited_dirs.add(dir_key)
            for name in sorted(os.listdir(dir_fd)):
                if not (name.startswith(prefix) and name.endswith(".sock")):
                    continue
                try:
                    st = os.lstat(name, dir_fd=dir_fd)
                except OSError:
                    continue
                if stat.S_ISSOCK(st.st_mode) and st.st_uid == uid:
                    matching_names.append(name)
        except OSError:
            continue
        finally:
            os.close(dir_fd)

        for name in matching_names:
            rem = deadline - time.monotonic()
            if rem <= 0:
                return closed
            entry = control_dir / name
            try:
                valid_entry = _validate_ssh_config_path(entry, "control_path")
            except SshError:
                continue
            if _close_or_unlink_control_socket(
                valid_entry,
                target=target,
                port=clean_port,
                timeout=rem,
            ):
                closed += 1
    return closed


ssh_control_dir_candidates = _ssh_control_dir_candidates
ssh_host_tag = _ssh_host_tag
candidate_control_dir_is_safe = _candidate_control_dir_is_safe
iter_eligible_control_dirs = _iter_eligible_control_dirs
open_verified_existing_control_dir = _open_verified_existing_control_dir
resolve_control_path = _resolve_control_path
ensure_control_dir = _ensure_control_dir
is_control_socket_error = _is_control_socket_error
control_dir_lock = _control_dir_lock
unlink_if_same_socket = _unlink_if_same_socket
close_or_unlink_control_socket = _close_or_unlink_control_socket
