"""OpenSSH ControlMaster socket discovery, inode-verified locking, and cleanup."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import os
import stat
import subprocess
import time
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path

from simbox.core.fs import unlock_and_close
from simbox.core.subproc import c_locale_env
from simbox.errors import SshError
from simbox.ssh.config import (
    format_ssh_config_path,
    validate_port,
    validate_ssh_config_path,
    validate_ssh_host,
    validate_timeout_float,
)

CONTROL_SOCKET_PATH_LIMIT = 86
CONTROL_SOCKET_ERROR_MARKERS: tuple[str, ...] = (
    "control socket connect",
    "mux_client_hello_exchange",
)


def _open_dir(path: Path) -> int:
    return os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)


def _own_socket(name: str, dir_fd: int) -> os.stat_result | None:
    """Return the entry's status if it is a Unix socket belonging to this user."""
    try:
        st = os.lstat(name, dir_fd=dir_fd)
    except OSError:
        return None
    return st if stat.S_ISSOCK(st.st_mode) and st.st_uid == os.getuid() else None


def ssh_control_dir_candidates() -> list[Path]:
    """Ordered candidate directories for private 0o700 OpenSSH ControlMaster sockets."""
    uid = os.getuid()
    candidates: list[Path] = []
    for variable, name in (("XDG_RUNTIME_DIR", "simbox-ssh"), ("TMPDIR", f"simbox-ssh-{uid}")):
        base = Path(os.environ.get(variable, "").strip())
        if base.is_absolute():
            candidates.append(base / name)
    candidates += [Path(f"/tmp/simbox-ssh-{uid}"), Path(f"/tmp/sbx-{uid}")]  # noqa: S108  # short Unix socket fallback dir (0o700, UID-scoped)
    return list(dict.fromkeys(candidates))


def ssh_host_tag(host: str) -> str:
    """Return a compact host tag ('l' for 127.0.0.1, else 'h<sha256[:6]>') for mux scoping."""
    clean_host = validate_ssh_host(host)
    if clean_host == "127.0.0.1":
        return "l"
    return f"h{hashlib.sha256(clean_host.encode('utf-8')).hexdigest()[:6]}"


def candidate_control_dir_is_safe(base_dir: Path) -> bool:
    """Return True if base_dir is creatable under a writable dir or is a real uid-owned dir."""
    try:
        fd = _open_dir(base_dir)
    except FileNotFoundError:
        for ancestor in base_dir.parents:
            try:
                os.lstat(ancestor)
            except FileNotFoundError:
                continue
            except OSError:
                return False
            return ancestor.is_dir() and os.access(ancestor, os.W_OK | os.X_OK)
        return False
    except OSError:
        return False
    try:
        return os.fstat(fd).st_uid == os.getuid()
    except OSError:
        return False
    finally:
        os.close(fd)


def iter_eligible_control_dirs(sample_filename: str) -> list[Path]:
    """Return all validated candidate mux dirs (<86-byte socket path) in priority order."""
    eligible: list[Path] = []
    for base_dir in ssh_control_dir_candidates():
        try:
            valid_dir = validate_ssh_config_path(base_dir, "control_dir")
            valid_sock = validate_ssh_config_path(base_dir / sample_filename, "control_path")
        except SshError:
            continue
        if len(os.fsencode(valid_sock)) < CONTROL_SOCKET_PATH_LIMIT and valid_dir not in eligible:
            eligible.append(valid_dir)
    return eligible


def open_verified_existing_control_dir(control_dir: Path) -> tuple[int, os.stat_result] | None:
    """Open an existing 0o700 uid-owned non-symlink mux directory, returning (fd, fstat) or None."""
    try:
        dir_fd = _open_dir(control_dir)
    except OSError:
        return None
    try:
        dir_st = os.fstat(dir_fd)
        if dir_st.st_uid == os.getuid() and stat.S_IMODE(dir_st.st_mode) == 0o700:
            return dir_fd, dir_st
    except OSError:
        pass
    os.close(dir_fd)
    return None


def resolve_control_path(filename: str, *, ensure_dir: bool = False) -> Path:
    """Resolve a deterministic ControlPath strictly < 86 bytes that passes SSH path validation.

    When ``ensure_dir`` is True, also create/verify the 0o700 mux directory for the chosen
    candidate, falling back to subsequent candidates if directory preparation fails.
    """
    last_error: SshError | None = None
    for valid_dir in iter_eligible_control_dirs(filename):
        if ensure_dir:
            try:
                ensure_control_dir(valid_dir)
            except SshError as exc:
                last_error = exc
                continue
        elif not candidate_control_dir_is_safe(valid_dir):
            continue
        return valid_dir / filename
    if last_error is not None:
        raise last_error
    raise SshError(
        f"Unable to construct a valid SSH ControlPath shorter than "
        f"{CONTROL_SOCKET_PATH_LIMIT} bytes",
        hint="Ensure XDG_RUNTIME_DIR or TMPDIR points to a short, safe local directory.",
    )


def ensure_control_dir(control_dir: Path) -> Path:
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

        fd = _open_dir(control_dir)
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
    except OSError as exc:
        raise SshError(f"Failed to prepare SSH control directory {control_dir}: {exc}") from exc
    return control_dir


def is_control_socket_error(stderr_text: str) -> bool:
    lowered = stderr_text.lower()
    return any(marker in lowered for marker in CONTROL_SOCKET_ERROR_MARKERS)


@contextlib.contextmanager
def control_dir_lock(control_dir: Path, *, deadline: float | None = None) -> Iterator[int]:
    """Acquire a per-control-dir advisory flock on `.simbox-mux.lock` inside a 0o700 mux dir."""
    opened = open_verified_existing_control_dir(control_dir)
    if opened is None:
        raise OSError(f"Refusing to lock missing or untrusted SSH control directory: {control_dir}")
    dir_fd, _ = opened
    lock_fd = -1
    try:
        lock_flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        lock_fd = os.open(".simbox-mux.lock", lock_flags, 0o600, dir_fd=dir_fd)
        lock_st = os.fstat(lock_fd)
        if not stat.S_ISREG(lock_st.st_mode) or lock_st.st_uid != os.getuid():
            raise OSError(f"Refusing to lock invalid mux lock file in {control_dir}")
        while True:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | (0 if deadline is None else fcntl.LOCK_NB))
                break
            except BlockingIOError as exc:
                rem = (deadline or 0.0) - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("Timed out acquiring mux lock") from exc
                time.sleep(min(0.02, rem))
        yield dir_fd
    finally:
        unlock_and_close(lock_fd)
        with contextlib.suppress(OSError):
            os.close(dir_fd)


def unlink_if_same_socket(
    dir_fd: int,
    socket_name: str,
    expected_dev: int,
    expected_ino: int,
) -> bool:
    """Unlink socket_name in dir_fd ONLY if it is still the exact same uid-owned socket inode."""
    st = _own_socket(socket_name, dir_fd)
    if st is None or (st.st_dev, st.st_ino) != (expected_dev, expected_ino):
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


def close_or_unlink_control_socket(
    control_path: Path,
    *,
    target: str,
    port: int | None = None,
    timeout: float = 5.0,
    ask_to_exit: bool = True,
) -> bool:
    """Ask an OpenSSH ControlMaster to exit, or unlink the socket if `-O check` confirms dead."""
    if timeout <= 0 or not os.path.lexists(control_path):
        return False
    valid_path = validate_ssh_config_path(control_path, "control_path")
    name = valid_path.name
    port_args = ["-p", str(port)] if port is not None else []
    deadline = time.monotonic() + timeout

    def ask(request: str) -> subprocess.CompletedProcess[str] | None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        options = ["-F", "/dev/null", "-o", "BatchMode=yes"]
        options += ["-o", f"ControlPath={format_ssh_config_path(valid_path)}", "-O", request]
        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
            return subprocess.run(
                ["ssh", *options, *port_args, "--", target],  # noqa: S607  # ssh resolved via PATH intentionally
                capture_output=True,
                text=True,
                env=c_locale_env(),
                timeout=remaining,
                check=False,
            )
        return None

    try:
        with control_dir_lock(valid_path.parent, deadline=deadline) as dir_fd:
            if ask_to_exit:
                if _own_socket(name, dir_fd) is None:
                    return False
                exited = ask("exit")
                if exited is not None and exited.returncode == 0:
                    return True
            before = _own_socket(name, dir_fd)
            if before is None:
                return False
            checked = ask("check")
            return (
                checked is not None
                and check_confirms_dead(checked)
                and unlink_if_same_socket(dir_fd, name, before.st_dev, before.st_ino)
            )
    except OSError:
        return False


def close_control_sockets(
    sample_filename: str,
    names_in: Callable[[int], Sequence[str]],
    *,
    target: str,
    port: int,
    timeout: float,
) -> int:
    """Close the named sockets in every eligible mux dir within one shared time limit."""
    deadline = time.monotonic() + timeout
    closed = 0
    visited_dirs: set[tuple[int, int]] = set()
    for control_dir in iter_eligible_control_dirs(sample_filename):
        if deadline - time.monotonic() <= 0:
            return closed
        opened = open_verified_existing_control_dir(control_dir)
        if opened is None:
            continue
        dir_fd, dir_st = opened
        try:
            if (dir_st.st_dev, dir_st.st_ino) in visited_dirs:
                continue
            visited_dirs.add((dir_st.st_dev, dir_st.st_ino))
            names = [name for name in names_in(dir_fd) if _own_socket(name, dir_fd) is not None]
        except OSError:
            continue
        finally:
            os.close(dir_fd)

        for name in names:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return closed
            try:
                entry = validate_ssh_config_path(control_dir / name, "control_path")
            except SshError:
                continue
            closed += close_or_unlink_control_socket(
                entry, target=target, port=port, timeout=remaining
            )
    return closed


def close_ssh_masters_for_port(
    port: int,
    *,
    host: str = "127.0.0.1",
    timeout: float = 5.0,
) -> int:
    """Close/clean OpenSSH ControlMaster sockets matching `m-{host_tag}-{port}-*.sock`."""
    clean_port = validate_port(port)
    clean_host = validate_ssh_host(host)
    clean_timeout = validate_timeout_float(timeout, "timeout")
    prefix = f"m-{ssh_host_tag(clean_host)}-{clean_port}-"
    return close_control_sockets(
        f"{prefix}{'0' * 12}.sock",
        lambda dir_fd: [
            name
            for name in sorted(os.listdir(dir_fd))
            if name.startswith(prefix) and name.endswith(".sock")
        ],
        target=f"simbox@{clean_host}",
        port=clean_port,
        timeout=clean_timeout,
    )
