"""Safe, non-interactive OpenSSH / SCP control plane client for macOS guests."""

from __future__ import annotations

import contextlib
import hashlib
import io
import ipaddress
import json
import logging
import math
import os
import secrets
import selectors
import shlex
import stat
import subprocess
import threading
import time
from collections.abc import Buffer, Callable, Sequence
from pathlib import Path
from typing import IO, cast

from simbox.core.fs import open_dir_anchored
from simbox.core.subproc import drain_stream_bounded, wait_proc_locked
from simbox.core.validate import has_control_chars
from simbox.errors import IphoneBridgeError, SshError
from simbox.paths import SimboxPaths
from simbox.ssh.config import (
    MAX_GUEST_SCRIPT_BYTES,
    MAX_GUEST_TIMEOUT_SECS,
    MAX_HOST_SSH_TIMEOUT_SECS,
    UNSET,
    WAIT_READY_AUTH_FAIL_THRESHOLD,
    SshConfig,
    UnsetType,
    format_ssh_config_path,
    parse_tunnel_port_spec,
    validate_local_path_raw,
    validate_non_negative_float,
    validate_port,
    validate_remote_path,
    validate_ssh_config_path,
    validate_timeout_float,
)
from simbox.ssh.mux import (
    check_confirms_dead,
    close_or_unlink_control_socket,
    control_dir_lock,
    ensure_control_dir,
    is_control_socket_error,
    iter_eligible_control_dirs,
    open_verified_existing_control_dir,
    resolve_control_path,
    ssh_host_tag,
    unlink_if_same_socket,
)

logger = logging.getLogger("simbox.ssh")

_MAX_GUEST_SCRIPT_BYTES = MAX_GUEST_SCRIPT_BYTES
_MAX_GUEST_TIMEOUT_SECS = MAX_GUEST_TIMEOUT_SECS
_MAX_HOST_SSH_TIMEOUT_SECS = MAX_HOST_SSH_TIMEOUT_SECS
_WAIT_READY_AUTH_FAIL_THRESHOLD = WAIT_READY_AUTH_FAIL_THRESHOLD
_UNSET = UNSET
_UnsetType = UnsetType
_has_control_chars = has_control_chars
_open_dir_anchored = open_dir_anchored
_format_ssh_config_path = format_ssh_config_path
_validate_local_path_raw = validate_local_path_raw
_validate_non_negative_float = validate_non_negative_float
_validate_port = validate_port
_validate_remote_path = validate_remote_path
_validate_ssh_config_path = validate_ssh_config_path
_validate_timeout_float = validate_timeout_float
_close_or_unlink_control_socket = close_or_unlink_control_socket
_control_dir_lock = control_dir_lock
_ensure_control_dir = ensure_control_dir
_is_control_socket_error = is_control_socket_error
_iter_eligible_control_dirs = iter_eligible_control_dirs
_open_verified_existing_control_dir = open_verified_existing_control_dir
_resolve_control_path = resolve_control_path
_ssh_host_tag = ssh_host_tag
_unlink_if_same_socket = unlink_if_same_socket
_drain_stream_bounded = drain_stream_bounded
_wait_proc_locked = wait_proc_locked


def _wrap_guest_timeout(
    cmd: str,
    timeout_seconds: float,
    *,
    secs_arg: str | None = None,
) -> str:
    """Wrap a guest command in a Bash 3.2-safe watchdog with HUP/INT/TERM cleanup (exit 124)."""
    if not isinstance(cmd, str) or not cmd or "\x00" in cmd:
        raise IphoneBridgeError("Guest command must be a non-empty string without NUL bytes")
    clean_timeout = _validate_timeout_float(timeout_seconds, "timeout")
    secs = min(_MAX_GUEST_TIMEOUT_SECS, max(1, math.ceil(clean_timeout)))
    limit_expr = '"$1"' if secs_arg is not None else str(secs)
    script = (
        '_sbx_pid=""; _sbx_wd=""; _sbx_tree=""; _sbx_seen=""; '
        '_sbx_flag="$(mktemp "${TMPDIR:-/tmp}/.simbox-to.XXXXXX" 2>/dev/null '
        '|| mktemp "/tmp/.simbox-to.XXXXXX" 2>/dev/null || true)"; '
        'if [ -z "$_sbx_flag" ] || [ ! -f "$_sbx_flag" ]; then '
        "printf 'simbox: failed to create guest watchdog marker\\n' >&2; "
        "exit 125; "
        "fi; "
        "_sbx_any_alive() { "
        'local _p=""; '
        'for _p in "$@"; do '
        'if kill -0 "$_p" 2>/dev/null; then return 0; fi; '
        "done; "
        "return 1; "
        "}; "
        "_sbx_children() { "
        'local _p="$1" _pid="" _ppid=""; '
        "if command -v pgrep >/dev/null 2>&1; then "
        'pgrep -P "$_p" 2>/dev/null || true; '
        "elif command -v ps >/dev/null 2>&1; then "
        "ps -eo pid=,ppid= 2>/dev/null | while read -r _pid _ppid; do "
        'if [ "$_ppid" = "$_p" ]; then printf \'%s\\n\' "$_pid"; fi; '
        "done || true; "
        "fi; "
        "}; "
        "_sbx_freeze_tree() { "
        'local _p="$1" _c=""; '
        'case " $_sbx_seen " in *" $_p "*) return 0 ;; esac; '
        '_sbx_seen="$_sbx_seen $_p"; '
        'case " $_sbx_tree " in *" $_p "*) ;; *) _sbx_tree="$_sbx_tree $_p" ;; esac; '
        'kill -STOP "$_p" 2>/dev/null || true; '
        'for _c in $(_sbx_children "$_p"); do '
        '_sbx_freeze_tree "$_c"; '
        "done; "
        "}; "
        "_sbx_signal_tree() { "
        'local _p="$1" _sig="$2" _c=""; '
        'kill "-$_sig" "$_p" 2>/dev/null || true; '
        "if command -v pgrep >/dev/null 2>&1 || command -v ps >/dev/null 2>&1; then "
        'for _c in $(_sbx_children "$_p"); do '
        '_sbx_signal_tree "$_c" "$_sig"; '
        "done; "
        "elif command -v pkill >/dev/null 2>&1; then "
        'pkill "-$_sig" -P "$_p" 2>/dev/null || true; '
        "fi; "
        "}; "
        "_sbx_term_tree() { "
        'local _p="$1" _k="" _prc=0; '
        '_sbx_tree=""; _sbx_seen=""; '
        "if command -v pgrep >/dev/null 2>&1 || command -v ps >/dev/null 2>&1; then "
        '_sbx_freeze_tree "$_p"; '
        'for _k in $_sbx_tree; do kill -TERM "$_k" 2>/dev/null || true; done; '
        'for _k in $_sbx_tree; do kill -CONT "$_k" 2>/dev/null || true; done; '
        "else "
        '_sbx_tree="$_p"; '
        'kill -STOP "$_p" 2>/dev/null || true; '
        "if command -v pkill >/dev/null 2>&1; then "
        'pkill -TERM -P "$_p" 2>/dev/null || true; '
        '_prc=0; pkill -0 -P "$_p" 2>/dev/null || _prc=$?; '
        'if [ "$_prc" -eq 0 ] || [ "$_prc" -gt 1 ]; then '
        "sleep 1 </dev/null >/dev/null 2>&1 & _sbx_slp=$!; "
        'wait "$_sbx_slp" 2>/dev/null || true; _sbx_slp=""; '
        'pkill -KILL -P "$_p" 2>/dev/null || true; '
        "fi; "
        "fi; "
        'kill -TERM "$_p" 2>/dev/null || true; '
        'kill -CONT "$_p" 2>/dev/null || true; '
        "fi; "
        "}; "
        "_sbx_kill_survivors() { "
        'local _p="$1" _k="" _prev="$_sbx_tree"; '
        '_sbx_seen=""; '
        "if command -v pgrep >/dev/null 2>&1 || command -v ps >/dev/null 2>&1; then "
        'if kill -0 "$_p" 2>/dev/null; then _sbx_freeze_tree "$_p"; fi; '
        "for _k in $_prev; do "
        'if kill -0 "$_k" 2>/dev/null; then _sbx_freeze_tree "$_k"; fi; '
        "done; "
        'for _k in $_sbx_tree; do kill -KILL "$_k" 2>/dev/null || true; done; '
        'for _k in $_sbx_tree; do kill -CONT "$_k" 2>/dev/null || true; done; '
        "else "
        'case " $_sbx_tree " in *" $_p "*) ;; *) _sbx_tree="$_sbx_tree $_p" ;; esac; '
        'kill -STOP "$_p" 2>/dev/null || true; '
        "if command -v pkill >/dev/null 2>&1; then "
        'pkill -KILL -P "$_p" 2>/dev/null || true; '
        "fi; "
        'kill -KILL "$_p" 2>/dev/null || true; '
        'kill -CONT "$_p" 2>/dev/null || true; '
        "fi; "
        "}; "
        "_sbx_cleanup() { "
        "trap ':' HUP INT TERM; "
        'if [ -n "$_sbx_wd" ]; then '
        '_sbx_signal_tree "$_sbx_wd" TERM; '
        'wait "$_sbx_wd" 2>/dev/null || true; '
        '_sbx_wd=""; '
        "fi; "
        'if [ -n "$_sbx_pid" ]; then '
        'if kill -0 "$_sbx_pid" 2>/dev/null; then '
        '_sbx_term_tree "$_sbx_pid"; '
        'if kill -0 "$_sbx_pid" 2>/dev/null || _sbx_any_alive $_sbx_tree; then '
        "sleep 1 || true; "
        "fi; "
        'if kill -0 "$_sbx_pid" 2>/dev/null || _sbx_any_alive $_sbx_tree; then '
        '_sbx_kill_survivors "$_sbx_pid"; '
        "fi; "
        "fi; "
        'wait "$_sbx_pid" 2>/dev/null || true; '
        '_sbx_pid=""; '
        "fi; "
        'if [ -n "$_sbx_flag" ]; then rm -f -- "$_sbx_flag" 2>/dev/null || true; _sbx_flag=""; fi; '
        "}; "
        "trap '_sbx_cleanup; exit 129' HUP; "
        "trap '_sbx_cleanup; exit 130' INT; "
        "trap '_sbx_cleanup; exit 143' TERM; "
        f"( {cmd} ) & "
        "_sbx_pid=$!; "
        "( "
        '_sbx_slp=""; _sbx_wd_cancel=0; '
        'trap \'if [ -n "$_sbx_slp" ]; then kill "$_sbx_slp" 2>/dev/null || true; fi; exit 0\' '
        "TERM INT HUP; "
        "SECONDS=0; "
        f'while [ "$SECONDS" -lt {limit_expr} ]; do '
        'kill -0 "$_sbx_pid" 2>/dev/null || exit 0; '
        'sleep 1 </dev/null >/dev/null 2>&1 & _sbx_slp=$!; wait "$_sbx_slp" 2>/dev/null || true; '
        '_sbx_slp=""; '
        "done; "
        'if kill -0 "$_sbx_pid" 2>/dev/null; then '
        "trap '_sbx_wd_cancel=1; "
        'if [ -n "$_sbx_slp" ]; then kill "$_sbx_slp" 2>/dev/null || true; fi\' '
        "TERM INT HUP; "
        'if [ -n "$_sbx_flag" ]; then printf \'1\\n\' > "$_sbx_flag" 2>/dev/null || true; fi; '
        '_sbx_term_tree "$_sbx_pid"; '
        'if [ "$_sbx_wd_cancel" -eq 0 ]; then '
        'if kill -0 "$_sbx_pid" 2>/dev/null || _sbx_any_alive $_sbx_tree; then '
        'sleep 1 </dev/null >/dev/null 2>&1 & _sbx_slp=$!; wait "$_sbx_slp" 2>/dev/null || true; '
        '_sbx_slp=""; '
        "fi; "
        "fi; "
        'if [ "$_sbx_wd_cancel" -eq 0 ]; then '
        'if kill -0 "$_sbx_pid" 2>/dev/null || _sbx_any_alive $_sbx_tree; then '
        'sleep 1 </dev/null >/dev/null 2>&1 & _sbx_slp=$!; wait "$_sbx_slp" 2>/dev/null || true; '
        '_sbx_slp=""; '
        "fi; "
        "fi; "
        'if kill -0 "$_sbx_pid" 2>/dev/null || _sbx_any_alive $_sbx_tree; then '
        '_sbx_kill_survivors "$_sbx_pid"; '
        "fi; "
        "fi "
        ") </dev/null >/dev/null 2>&1 & "
        "_sbx_wd=$!; "
        "_sbx_rc=0; "
        'wait "$_sbx_pid" || _sbx_rc=$?; '
        '_sbx_pid=""; '
        'if [ -n "$_sbx_flag" ] && [ -s "$_sbx_flag" ]; then '
        'wait "$_sbx_wd" 2>/dev/null || true; '
        "else "
        '_sbx_signal_tree "$_sbx_wd" TERM; '
        'wait "$_sbx_wd" 2>/dev/null || true; '
        "fi; "
        '_sbx_wd=""; '
        "_sbx_to=0; "
        'if [ -n "$_sbx_flag" ] && [ -s "$_sbx_flag" ]; then _sbx_to=1; fi; '
        'if [ -n "$_sbx_flag" ]; then rm -f -- "$_sbx_flag" 2>/dev/null || true; _sbx_flag=""; fi; '
        'if [ "$_sbx_to" -eq 1 ]; then '
        f"printf 'simbox: guest command timed out after %ds\\n' {secs} >&2; "
        "exit 124; "
        "fi; "
        'exit "$_sbx_rc"'
    )
    if secs_arg is not None:
        return f"bash -c {shlex.quote(script)} _ {secs_arg}"
    return f"bash -c {shlex.quote(script)}"


def _scp_local_path(path: Path) -> Path:
    raw = _validate_local_path_raw(path, "local path", err_cls=SshError)
    try:
        resolved = raw.expanduser().resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise SshError(f"Invalid local path {path!r}: {exc}") from exc
    return _validate_local_path_raw(resolved, "local path", err_cls=SshError)


class _UploadPipe(io.RawIOBase):
    """Write complete chunks without ever blocking in write(2) or flush on close."""

    def __init__(self, fd: int, selector: selectors.BaseSelector, deadline: float) -> None:
        self._fd = fd
        self._selector = selector
        self._deadline = deadline
        os.set_blocking(fd, False)
        selector.register(fd, selectors.EVENT_WRITE)

    def writable(self) -> bool:
        return True

    def write(self, data: Buffer, /) -> int:
        view = memoryview(data).cast("B")
        size = len(view)
        while view:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0 or not self._selector.select(remaining):
                raise TimeoutError("SSH upload deadline expired")
            try:
                count = os.write(self._fd, view)
            except BlockingIOError:
                continue
            view = view[count:]
        return size


class GuestSshClient:
    """Safe, non-interactive OpenSSH / SCP control plane client for macOS guests."""

    def __init__(self, config: SshConfig) -> None:
        self.config = config

    @property
    def known_hosts_path(self) -> Path:
        if self.config.known_hosts_file is not None:
            return _validate_ssh_config_path(self.config.known_hosts_file, "known_hosts_file")
        return _validate_ssh_config_path(SimboxPaths().home / "known_hosts", "known_hosts_file")

    def _control_socket_filename(self) -> str:
        identity_key = (
            str(self.config.identity_file) if self.config.identity_file is not None else None
        )
        hash_payload = json.dumps(
            [
                self.config.host,
                self.config.port,
                self.config.user,
                identity_key,
                str(self.known_hosts_path),
            ],
            separators=(",", ":"),
        ).encode("utf-8")
        host_tag = _ssh_host_tag(self.config.host)
        digest = hashlib.sha256(hash_payload).hexdigest()[:12]
        return f"m-{host_tag}-{self.config.port}-{digest}.sock"

    @property
    def control_path(self) -> Path | None:
        """Deterministic <86-byte OpenSSH ControlPath, or None when multiplexing is disabled."""
        if not self.config.multiplex:
            return None
        return _resolve_control_path(self._control_socket_filename())

    def _common_options(
        self,
        *,
        _control_path: Path | _UnsetType | None = _UNSET,
    ) -> list[str]:
        opts = [
            "-F",
            "/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={self.config.connect_timeout}",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f"UserKnownHostsFile={_format_ssh_config_path(self.known_hosts_path)}",
            "-o",
            "LogLevel=ERROR",
        ]
        ctrl_path = self.control_path if isinstance(_control_path, _UnsetType) else _control_path
        if ctrl_path is not None:
            persist_val = (
                "no" if self.config.control_persist == 0 else str(self.config.control_persist)
            )
            opts.extend(
                [
                    "-o",
                    "ControlMaster=auto",
                    "-o",
                    f"ControlPath={_format_ssh_config_path(ctrl_path)}",
                    "-o",
                    f"ControlPersist={persist_val}",
                    "-o",
                    "ServerAliveInterval=15",
                    "-o",
                    "ServerAliveCountMax=3",
                ]
            )
        if self.config.identity_file is not None:
            identity = _validate_ssh_config_path(self.config.identity_file, "identity_file")
            opts.extend(["-o", "IdentitiesOnly=yes", "-i", str(identity)])
        return opts

    def _target(self) -> str:
        return f"{self.config.user}@{self.config.host}"

    def _scp_target(self) -> str:
        try:
            addr = ipaddress.ip_address(self.config.host)
            if isinstance(addr, ipaddress.IPv6Address):
                return f"{self.config.user}@[{self.config.host}]"
        except ValueError:
            pass
        return f"{self.config.user}@{self.config.host}"

    @staticmethod
    def _validate_remote_cmd(remote_cmd: str) -> str:
        if not isinstance(remote_cmd, str) or not remote_cmd or "\x00" in remote_cmd:
            raise SshError("remote_cmd must be a non-empty string without NUL bytes")
        return remote_cmd

    def build_ssh_argv(
        self,
        remote_cmd: str,
        *,
        _control_path: Path | _UnsetType | None = _UNSET,
    ) -> list[str]:
        """Build a safe ssh argv list with option-injection protection."""
        clean_cmd = self._validate_remote_cmd(remote_cmd)
        return [
            "ssh",
            *self._common_options(_control_path=_control_path),
            "-p",
            str(self.config.port),
            "--",
            self._target(),
            clean_cmd,
        ]

    def build_scp_to_guest_argv(
        self,
        local_path: Path,
        remote_path: str,
        *,
        recursive: bool = False,
        _control_path: Path | _UnsetType | None = _UNSET,
    ) -> list[str]:
        """Build a safe scp upload argv list."""
        clean_remote = _validate_remote_path(remote_path)
        resolved_local = _scp_local_path(local_path)
        argv = [
            "scp",
            *self._common_options(_control_path=_control_path),
            "-P",
            str(self.config.port),
        ]
        if recursive:
            argv.append("-r")
        argv.extend(["--", str(resolved_local), f"{self._scp_target()}:{clean_remote}"])
        return argv

    def build_scp_from_guest_argv(
        self,
        remote_path: str,
        local_path: Path,
        *,
        _control_path: Path | _UnsetType | None = _UNSET,
    ) -> list[str]:
        """Build a safe scp download argv list."""
        clean_remote = _validate_remote_path(remote_path)
        resolved_local = _scp_local_path(local_path)
        return [
            "scp",
            *self._common_options(_control_path=_control_path),
            "-P",
            str(self.config.port),
            "--",
            f"{self._scp_target()}:{clean_remote}",
            str(resolved_local),
        ]

    def ensure_known_hosts_dir(self) -> Path:
        known_hosts_dir = self.known_hosts_path.parent
        try:
            known_hosts_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise SshError(
                f"Failed to create known_hosts directory {known_hosts_dir}: {exc}"
            ) from exc
        return known_hosts_dir

    _ensure_known_hosts_dir = ensure_known_hosts_dir

    def _prepare_control_path(self) -> Path | None:
        """Ensure known_hosts dir and resolve+create/verify the 0o700 mux dir once."""
        self._ensure_known_hosts_dir()
        if not self.config.multiplex:
            return None
        return _resolve_control_path(self._control_socket_filename(), ensure_dir=True)

    def close_master(self, timeout: float = 5.0) -> bool:
        """Close active/stale OpenSSH ControlMaster sockets across all eligible mux dirs."""
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        if not self.config.multiplex:
            return False
        filename = self._control_socket_filename()
        uid = os.getuid()
        deadline = time.monotonic() + clean_timeout
        visited_dirs: set[tuple[int, int]] = set()
        closed_any = False

        for control_dir in _iter_eligible_control_dirs(filename):
            if deadline - time.monotonic() <= 0:
                break
            opened = _open_verified_existing_control_dir(control_dir)
            if opened is None:
                continue
            dir_fd, dir_st = opened
            dir_key = (dir_st.st_dev, dir_st.st_ino)
            try:
                if dir_key in visited_dirs:
                    continue
                visited_dirs.add(dir_key)
                try:
                    st = os.lstat(filename, dir_fd=dir_fd)
                except OSError:
                    continue
            finally:
                os.close(dir_fd)
            if not stat.S_ISSOCK(st.st_mode) or st.st_uid != uid:
                continue
            entry = control_dir / filename
            try:
                valid_entry = _validate_ssh_config_path(entry, "control_path")
            except SshError:
                continue
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            if _close_or_unlink_control_socket(
                valid_entry,
                target=self._target(),
                port=self.config.port,
                timeout=rem,
            ):
                closed_any = True
        return closed_any

    def _recover_stale_control_socket(
        self,
        *,
        timeout: float = 5.0,
        _control_path: Path | _UnsetType | None = _UNSET,
    ) -> bool:
        """Probe ControlMaster via `-O check` and unlink dead socket so a single retry can run."""
        if timeout <= 0:
            return False
        ctrl_path = self.control_path if isinstance(_control_path, _UnsetType) else _control_path
        if ctrl_path is None or not os.path.lexists(ctrl_path):
            return False
        valid_path = _validate_ssh_config_path(ctrl_path, "control_path")
        socket_name = valid_path.name
        probe_timeout = min(5.0, float(timeout))
        deadline = time.monotonic() + probe_timeout
        uid = os.getuid()

        try:
            with _control_dir_lock(valid_path.parent, deadline=deadline) as dir_fd:
                try:
                    st_before = os.lstat(socket_name, dir_fd=dir_fd)
                except OSError:
                    return False
                if not stat.S_ISSOCK(st_before.st_mode) or st_before.st_uid != uid:
                    return False
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return False
                try:
                    check_proc = subprocess.run(
                        [  # noqa: S607  # ssh resolved via PATH intentionally
                            "ssh",
                            "-F",
                            "/dev/null",
                            "-o",
                            "BatchMode=yes",
                            "-o",
                            f"ControlPath={_format_ssh_config_path(valid_path)}",
                            "-O",
                            "check",
                            "-p",
                            str(self.config.port),
                            "--",
                            self._target(),
                        ],
                        capture_output=True,
                        text=True,
                        env={**os.environ, "LC_ALL": "C"},
                        timeout=rem,
                        check=False,
                    )
                except (subprocess.TimeoutExpired, OSError):
                    return False
                if not check_confirms_dead(check_proc):
                    return False
                return _unlink_if_same_socket(
                    dir_fd, socket_name, st_before.st_dev, st_before.st_ino
                )
        except OSError:
            return False

    def _format_timeout_error(self, action: str, timeout: float) -> SshError:
        formatted_timeout = f"{timeout:.2f}s" if timeout < 1 else f"{timeout:.0f}s"
        return SshError(
            f"{action} timed out after {formatted_timeout}",
            hint=(
                f"Verify SSH is enabled in the macOS guest and port {self.config.port} "
                "is forwarded."
            ),
        )

    def _exec(
        self,
        argv: list[str],
        *,
        timeout: float,
        action: str,
        retry_on_stale_mux: bool = False,
        _control_path: Path | _UnsetType | None = _UNSET,
    ) -> subprocess.CompletedProcess[str]:
        clean_timeout = _validate_timeout_float(
            timeout, "timeout", max_value=_MAX_HOST_SSH_TIMEOUT_SECS
        )
        ctrl_path = (
            self._prepare_control_path() if isinstance(_control_path, _UnsetType) else _control_path
        )
        deadline = time.monotonic() + clean_timeout
        env = {**os.environ, "LC_ALL": "C"}

        for attempt in (0, 1):
            remaining = clean_timeout if attempt == 0 else deadline - time.monotonic()
            if remaining <= 0:
                raise self._format_timeout_error(action, clean_timeout)
            try:
                proc = subprocess.run(
                    argv,
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=remaining,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                raise self._format_timeout_error(action, clean_timeout) from exc
            except FileNotFoundError as exc:
                raise SshError(
                    f"Failed to run {argv[0]} for {action}: {exc}",
                    hint="Install the OpenSSH client ('ssh'/'scp') on the host.",
                ) from exc
            except OSError as exc:
                raise SshError(f"Failed to run {argv[0]} for {action}: {exc}") from exc

            if proc.returncode == 0:
                return proc

            recover_budget = deadline - time.monotonic()
            if (
                retry_on_stale_mux
                and attempt == 0
                and proc.returncode == 255
                and self.config.multiplex
                and _is_control_socket_error(proc.stderr)
                and recover_budget > 0
                and self._recover_stale_control_socket(
                    timeout=min(5.0, recover_budget),
                    _control_path=ctrl_path,
                )
                and (deadline - time.monotonic()) > 0
            ):
                continue

            detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
            raise SshError(
                f"{action} failed (exit {proc.returncode}): {detail}",
                hint=(
                    f"Verify Remote Login (SSH) is enabled on {self._target()}:{self.config.port} "
                    "and key-based auth is configured."
                ),
            )
        raise AssertionError("unreachable")  # pragma: no cover

    def run(
        self,
        remote_cmd: str,
        *,
        timeout: float = 60.0,
        retry_on_stale_mux: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        """Run a command inside the guest over SSH."""
        clean_timeout = _validate_timeout_float(
            timeout, "timeout", max_value=_MAX_HOST_SSH_TIMEOUT_SECS
        )
        clean_cmd = self._validate_remote_cmd(remote_cmd)
        ctrl_path = self._prepare_control_path()
        argv = self.build_ssh_argv(clean_cmd, _control_path=ctrl_path)
        return self._exec(
            argv,
            timeout=clean_timeout,
            action="SSH command",
            retry_on_stale_mux=retry_on_stale_mux,
            _control_path=ctrl_path,
        )

    def run_bytes(
        self,
        remote_cmd: str,
        *,
        stdin_bytes: bytes | None = None,
        timeout: float = 60.0,
        retry_on_stale_mux: bool = False,
    ) -> subprocess.CompletedProcess[bytes]:
        """Run an SSH command with raw binary stdin/stdout and optional stale-mux recovery."""
        clean_timeout = _validate_timeout_float(
            timeout, "timeout", max_value=_MAX_HOST_SSH_TIMEOUT_SECS
        )
        clean_cmd = self._validate_remote_cmd(remote_cmd)
        ctrl_path = self._prepare_control_path()
        argv = self.build_ssh_argv(clean_cmd, _control_path=ctrl_path)
        deadline = time.monotonic() + clean_timeout
        env = {**os.environ, "LC_ALL": "C"}

        for attempt in (0, 1):
            remaining = clean_timeout if attempt == 0 else deadline - time.monotonic()
            if remaining <= 0:
                raise self._format_timeout_error("SSH command", clean_timeout)
            try:
                proc = subprocess.run(
                    argv,
                    input=stdin_bytes,
                    capture_output=True,
                    text=False,
                    env=env,
                    timeout=remaining,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                raise self._format_timeout_error("SSH command", clean_timeout) from exc
            except FileNotFoundError as exc:
                raise SshError(
                    f"Failed to run {argv[0]} for SSH command: {exc}",
                    hint="Install the OpenSSH client ('ssh'/'scp') on the host.",
                ) from exc
            except OSError as exc:
                raise SshError(f"Failed to run {argv[0]} for SSH command: {exc}") from exc

            if proc.returncode == 0:
                return proc

            stderr_text = proc.stderr.decode("utf-8", errors="replace")
            recover_budget = deadline - time.monotonic()
            if (
                retry_on_stale_mux
                and attempt == 0
                and proc.returncode == 255
                and self.config.multiplex
                and _is_control_socket_error(stderr_text)
                and recover_budget > 0
                and self._recover_stale_control_socket(
                    timeout=min(5.0, recover_budget),
                    _control_path=ctrl_path,
                )
                and (deadline - time.monotonic()) > 0
            ):
                continue

            stdout_text = proc.stdout.decode("utf-8", errors="replace")
            detail = stderr_text.strip() or stdout_text.strip() or f"exit {proc.returncode}"
            raise SshError(
                f"SSH command failed (exit {proc.returncode}): {detail}",
                hint=(
                    f"Verify Remote Login (SSH) is enabled on {self._target()}:{self.config.port} "
                    "and key-based auth is configured."
                ),
            )
        raise AssertionError("unreachable")  # pragma: no cover

    def run_stdout_to_dir_fd(
        self,
        remote_cmd: str,
        dir_fd: int,
        dest_name: str,
        *,
        display_path: Path,
        max_bytes: int,
        timeout: float = 60.0,
    ) -> int:
        """Stream SSH stdout to dest_name anchored to an open directory file descriptor."""
        action = "SSH command"
        clean_timeout = _validate_timeout_float(
            timeout, "timeout", max_value=_MAX_HOST_SSH_TIMEOUT_SECS
        )
        if isinstance(dir_fd, bool) or not isinstance(dir_fd, int) or dir_fd < 0:
            raise SshError(f"dir_fd must be a non-negative integer file descriptor, got {dir_fd!r}")
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
            raise SshError(f"max_bytes must be a positive integer, got {max_bytes!r}")
        if (
            not isinstance(dest_name, str)
            or not dest_name
            or dest_name in {".", ".."}
            or "/" in dest_name
            or "\\" in dest_name
            or _has_control_chars(dest_name)
        ):
            raise SshError(f"Invalid output filename: {dest_name!r}")
        clean_cmd = self._validate_remote_cmd(remote_cmd)

        try:
            dest_st = os.lstat(dest_name, dir_fd=dir_fd)
        except FileNotFoundError:
            dest_st = None
        except OSError as exc:
            raise SshError(f"Failed to inspect output path {display_path}: {exc}") from exc
        if dest_st is not None:
            if stat.S_ISLNK(dest_st.st_mode):
                raise SshError(f"Output path must not be a symlink: {display_path}")
            if not stat.S_ISREG(dest_st.st_mode):
                raise SshError(f"Output path is not a regular file: {display_path}")

        ctrl_path = self._prepare_control_path()
        argv = self.build_ssh_argv(clean_cmd, _control_path=ctrl_path)
        env = {**os.environ, "LC_ALL": "C"}
        max_stderr_bytes = 64 * 1024

        tmp_name = f".simbox-out-{os.getpid()}-{secrets.token_hex(6)}.tmp"
        tmp_display = display_path.parent / tmp_name
        open_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            tmp_fd = os.open(tmp_name, open_flags, 0o600, dir_fd=dir_fd)
        except OSError as exc:
            raise SshError(f"Failed to create staging output file {tmp_display}: {exc}") from exc

        replaced = False
        try:
            proc_lock = threading.Lock()
            stderr_buf = bytearray()
            stop_drain = threading.Event()
            drain_timed_out = threading.Event()
            t_err: threading.Thread | None = None
            t_err_started = False
            total_bytes = 0

            def _terminate_proc(
                p: subprocess.Popen[bytes],
                lock: threading.Lock = proc_lock,
            ) -> None:
                with lock:
                    if p.poll() is not None:
                        return
                    with contextlib.suppress(OSError):
                        p.terminate()
                if _wait_proc_locked(p, lock, 0.5) is None:
                    with lock:
                        if p.poll() is None:
                            with contextlib.suppress(OSError):
                                p.kill()
                    _wait_proc_locked(p, lock, 2.0)

            deadline = time.monotonic() + clean_timeout
            try:
                proc = subprocess.Popen(
                    argv,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    bufsize=0,
                    env=env,
                )
            except FileNotFoundError as exc:
                raise SshError(
                    f"Failed to run {argv[0]} for {action}: {exc}",
                    hint="Install the OpenSSH client ('ssh'/'scp') on the host.",
                ) from exc
            except OSError as exc:
                raise SshError(f"Failed to run {argv[0]} for {action}: {exc}") from exc

            try:
                t_err = threading.Thread(
                    target=_drain_stream_bounded,
                    args=(proc.stderr, stderr_buf),
                    kwargs={
                        "deadline": deadline,
                        "stop_event": stop_drain,
                        "max_bytes": max_stderr_bytes,
                        "timed_out_flag": drain_timed_out,
                    },
                    daemon=True,
                )
                t_err.start()
                t_err_started = True

                if proc.stdout is None:
                    raise SshError("SSH subprocess was created without a stdout pipe")
                stdout_fd = proc.stdout.fileno()
                with contextlib.suppress(OSError):
                    os.set_blocking(stdout_fd, False)

                selector = selectors.DefaultSelector()
                registered = False
                try:
                    selector.register(proc.stdout, selectors.EVENT_READ)
                    registered = True
                    with os.fdopen(tmp_fd, "wb") as out_fh:
                        tmp_fd = -1
                        while True:
                            remaining = deadline - time.monotonic()
                            if remaining <= 0:
                                raise self._format_timeout_error(action, clean_timeout)
                            events = selector.select(timeout=max(0.0, remaining))
                            if not events:
                                raise self._format_timeout_error(action, clean_timeout)
                            read_size = min(65536, max_bytes - total_bytes + 1)
                            try:
                                chunk = os.read(stdout_fd, read_size)
                            except BlockingIOError:
                                if time.monotonic() >= deadline:
                                    raise self._format_timeout_error(
                                        action, clean_timeout
                                    ) from None
                                continue
                            if not chunk:
                                break
                            total_bytes += len(chunk)
                            if total_bytes > max_bytes:
                                raise SshError(
                                    f"SSH command stdout exceeded maximum size of {max_bytes} bytes"
                                )
                            out_fh.write(chunk)
                except OSError as exc:
                    raise SshError(
                        f"Failed to write SSH command stdout to {display_path}: {exc}"
                    ) from exc
                finally:
                    if registered:
                        with contextlib.suppress(Exception):
                            selector.unregister(proc.stdout)
                    selector.close()

                with contextlib.suppress(OSError):
                    proc.stdout.close()

                wait_left = deadline - time.monotonic()
                if wait_left <= 0:
                    raise self._format_timeout_error(action, clean_timeout)

                rc = _wait_proc_locked(proc, proc_lock, wait_left)
                if rc is None:
                    raise self._format_timeout_error(action, clean_timeout)

                t_err.join(timeout=max(0.0, deadline - time.monotonic()))
                if t_err.is_alive() or drain_timed_out.is_set():
                    raise self._format_timeout_error(action, clean_timeout)

                if rc != 0:
                    stderr_text = stderr_buf.decode("utf-8", errors="replace")
                    detail = stderr_text.strip() or f"exit {rc}"
                    raise SshError(
                        f"SSH command failed (exit {rc}): {detail}",
                        hint=(
                            f"Verify Remote Login (SSH) is enabled on "
                            f"{self._target()}:{self.config.port} "
                            "and key-based auth is configured."
                        ),
                    )

                try:
                    os.replace(tmp_name, dest_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                except OSError as exc:
                    raise SshError(f"Failed to replace output file {display_path}: {exc}") from exc
                replaced = True
                return total_bytes
            except BaseException:
                stop_drain.set()
                if proc.stdout is not None:
                    with contextlib.suppress(OSError):
                        proc.stdout.close()
                if not t_err_started and proc.stderr is not None:
                    with contextlib.suppress(OSError):
                        proc.stderr.close()
                _terminate_proc(proc)
                if t_err_started and t_err is not None:
                    t_err.join(timeout=1.0)
                raise
        finally:
            if tmp_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(tmp_fd)
            if not replaced:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_name, dir_fd=dir_fd)

    def run_stdout_to_file(
        self,
        remote_cmd: str,
        dest_path: Path,
        *,
        max_bytes: int,
        timeout: float = 60.0,
    ) -> int:
        """Run an SSH command streaming raw stdout directly to dest_path up to max_bytes."""
        clean_timeout = _validate_timeout_float(
            timeout, "timeout", max_value=_MAX_HOST_SSH_TIMEOUT_SECS
        )
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
            raise SshError(f"max_bytes must be a positive integer, got {max_bytes!r}")
        clean_cmd = self._validate_remote_cmd(remote_cmd)
        raw_dest = _validate_local_path_raw(dest_path, "dest_path", err_cls=SshError)
        try:
            clean_dest = raw_dest.expanduser()
        except (RuntimeError, OSError) as exc:
            raise SshError(f"Failed to expand dest_path {raw_dest}: {exc}") from exc

        if os.path.islink(clean_dest):
            raise SshError(f"Output path must not be a symlink: {clean_dest}")
        dest_name = clean_dest.name
        if not dest_name or dest_name in {".", ".."} or "/" in dest_name or "\\" in dest_name:
            raise SshError(f"Output path is not a regular file: {clean_dest}")

        try:
            dir_fd = _open_dir_anchored(clean_dest.parent, create=True)
        except (OSError, RuntimeError) as exc:
            raise SshError(f"Failed to create output directory {clean_dest.parent}: {exc}") from exc
        try:
            return self.run_stdout_to_dir_fd(
                clean_cmd,
                dir_fd,
                dest_name,
                display_path=clean_dest,
                max_bytes=max_bytes,
                timeout=clean_timeout,
            )
        finally:
            with contextlib.suppress(OSError):
                os.close(dir_fd)

    def run_stream_stdin(
        self,
        remote_cmd: str,
        writer: Callable[[IO[bytes]], None],
        *,
        timeout: float = 300.0,
    ) -> subprocess.CompletedProcess[str]:
        """Run an SSH command streaming binary data to stdin without pipe deadlocks."""
        clean_timeout = _validate_timeout_float(
            timeout, "timeout", max_value=_MAX_HOST_SSH_TIMEOUT_SECS
        )
        clean_cmd = self._validate_remote_cmd(remote_cmd)
        ctrl_path = self._prepare_control_path()
        argv = self.build_ssh_argv(clean_cmd, _control_path=ctrl_path)
        deadline = time.monotonic() + clean_timeout
        env = {**os.environ, "LC_ALL": "C"}

        proc_lock = threading.Lock()
        timed_out = threading.Event()
        finished_event = threading.Event()
        stop_drain = threading.Event()
        drain_timed_out = threading.Event()
        drain_error = threading.Event()
        stdout_buf = bytearray()
        stderr_buf = bytearray()
        t_out: threading.Thread | None = None
        t_err: threading.Thread | None = None
        t_out_started = False
        t_err_started = False
        timer: threading.Timer | None = None
        timer_started = False

        def _terminate_proc(
            p: subprocess.Popen[bytes],
            lock: threading.Lock = proc_lock,
            done: threading.Event = finished_event,
        ) -> None:
            with lock:
                if p.poll() is not None:
                    done.set()
                    return
                with contextlib.suppress(OSError):
                    p.terminate()
            if _wait_proc_locked(p, lock, 0.5, finished_event=done) is None:
                with lock:
                    if p.poll() is None:
                        with contextlib.suppress(OSError):
                            p.kill()
                _wait_proc_locked(p, lock, 2.0, finished_event=done)
            done.set()

        def _on_deadline(
            p: subprocess.Popen[bytes],
            lock: threading.Lock = proc_lock,
            evt: threading.Event = timed_out,
            done: threading.Event = finished_event,
        ) -> None:
            with lock:
                if done.is_set() or p.poll() is not None:
                    return
                evt.set()
                with contextlib.suppress(OSError):
                    p.terminate()
            done.wait(0.5)
            with lock:
                if done.is_set() or p.poll() is not None:
                    return
                with contextlib.suppress(OSError):
                    p.kill()

        try:
            proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
            )
        except FileNotFoundError as exc:
            raise SshError(
                f"Failed to run {argv[0]} for SSH streaming command: {exc}",
                hint="Install the OpenSSH client ('ssh'/'scp') on the host.",
            ) from exc
        except OSError as exc:
            raise SshError(f"Failed to run {argv[0]} for SSH streaming command: {exc}") from exc

        try:
            t_out = threading.Thread(
                target=_drain_stream_bounded,
                args=(proc.stdout, stdout_buf),
                kwargs={
                    "deadline": deadline,
                    "stop_event": stop_drain,
                    "timed_out_flag": drain_timed_out,
                    "error_flag": drain_error,
                },
                daemon=True,
            )
            t_err = threading.Thread(
                target=_drain_stream_bounded,
                args=(proc.stderr, stderr_buf),
                kwargs={
                    "deadline": deadline,
                    "stop_event": stop_drain,
                    "timed_out_flag": drain_timed_out,
                    "error_flag": drain_error,
                },
                daemon=True,
            )
            t_out.start()
            t_out_started = True
            t_err.start()
            t_err_started = True

            timer = threading.Timer(
                max(0.0, deadline - time.monotonic()), _on_deadline, args=(proc,)
            )
            timer.daemon = True
            timer.start()
            timer_started = True

            if proc.stdin is None:
                raise SshError("SSH subprocess was created without a stdin pipe")
            try:
                with (
                    selectors.DefaultSelector() as selector,
                    _UploadPipe(proc.stdin.fileno(), selector, deadline) as stream,
                ):
                    writer(cast(IO[bytes], stream))
            except TimeoutError as exc:
                raise self._format_timeout_error("SSH streaming command", clean_timeout) from exc
            except BrokenPipeError:
                pass
            except OSError as exc:
                raise SshError(
                    "SSH streaming command failed while reading process output "
                    f"or writing input: {exc}"
                ) from exc
            finally:
                with contextlib.suppress(OSError):
                    proc.stdin.close()

            wait_left = deadline - time.monotonic()
            if timed_out.is_set() or wait_left <= 0:
                raise self._format_timeout_error("SSH streaming command", clean_timeout)

            rc = _wait_proc_locked(
                proc,
                proc_lock,
                wait_left,
                wake_event=timed_out,
                finished_event=finished_event,
            )
            if rc is None or timed_out.is_set():
                raise self._format_timeout_error("SSH streaming command", clean_timeout)

            t_out.join(timeout=max(0.0, deadline - time.monotonic()))
            t_err.join(timeout=max(0.0, deadline - time.monotonic()))
            if (
                t_out.is_alive()
                or t_err.is_alive()
                or timed_out.is_set()
                or drain_timed_out.is_set()
            ):
                raise self._format_timeout_error("SSH streaming command", clean_timeout)
            if drain_error.is_set():
                raise SshError(
                    "SSH streaming command failed while reading process output",
                    hint="Check host file-descriptor limits and retry the command.",
                )
        except BaseException:
            stop_drain.set()
            if timer is not None:
                timer.cancel()
            if proc.stdin is not None:
                with contextlib.suppress(OSError):
                    proc.stdin.close()
            if not t_out_started and proc.stdout is not None:
                with contextlib.suppress(OSError):
                    proc.stdout.close()
            if not t_err_started and proc.stderr is not None:
                with contextlib.suppress(OSError):
                    proc.stderr.close()
            _terminate_proc(proc)
            if t_out_started and t_out is not None:
                t_out.join(timeout=1.0)
            if t_err_started and t_err is not None:
                t_err.join(timeout=1.0)
            raise
        finally:
            if timer is not None:
                timer.cancel()
            finished_event.set()
            if timer_started and timer is not None:
                timer.join(timeout=1.0)

        stdout_str = stdout_buf.decode("utf-8", errors="replace")
        stderr_str = stderr_buf.decode("utf-8", errors="replace")

        if proc.returncode == 0:
            return subprocess.CompletedProcess(
                args=argv,
                returncode=0,
                stdout=stdout_str,
                stderr=stderr_str,
            )

        detail = stderr_str.strip() or stdout_str.strip() or f"exit {proc.returncode}"
        raise SshError(
            f"SSH streaming command failed (exit {proc.returncode}): {detail}",
            hint=(
                f"Verify Remote Login (SSH) is enabled on {self._target()}:{self.config.port} "
                "and key-based auth is configured."
            ),
        )

    def copy_to_guest(
        self,
        local_path: Path,
        remote_path: str,
        *,
        recursive: bool = False,
        timeout: float = 120.0,
    ) -> subprocess.CompletedProcess[str]:
        """Copy a local file or directory into the macOS guest over SCP."""
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        _validate_remote_path(remote_path)
        src = _scp_local_path(local_path)
        if not src.exists():
            raise SshError(f"Local path does not exist: {src}")
        if src.is_dir() and not recursive:
            raise SshError(f"Local path {src} is a directory; pass recursive=True to copy it")
        ctrl_path = self._prepare_control_path()
        argv = self.build_scp_to_guest_argv(
            src, remote_path, recursive=recursive, _control_path=ctrl_path
        )
        return self._exec(
            argv,
            timeout=clean_timeout,
            action=f"SCP upload to {remote_path}",
            _control_path=ctrl_path,
        )

    def copy_from_guest(
        self,
        remote_path: str,
        local_path: Path,
        *,
        timeout: float = 120.0,
    ) -> subprocess.CompletedProcess[str]:
        """Copy a remote file from the macOS guest to local_path over SCP."""
        clean_timeout = _validate_timeout_float(timeout, "timeout")
        _validate_remote_path(remote_path)
        dest = _scp_local_path(local_path)
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise SshError(f"Failed to create destination directory {dest.parent}: {exc}") from exc
        ctrl_path = self._prepare_control_path()
        argv = self.build_scp_from_guest_argv(remote_path, dest, _control_path=ctrl_path)
        return self._exec(
            argv,
            timeout=clean_timeout,
            action=f"SCP download from {remote_path}",
            _control_path=ctrl_path,
        )

    def build_reverse_tunnel_argv(
        self,
        port_specs: Sequence[str],
        *,
        dual_stack: bool = True,
    ) -> list[str]:
        """Build a safe non-interactive SSH reverse tunnel argv (`-R`) for host dev servers.

        When ``dual_stack=True`` (the default), each port is bound on BOTH ``127.0.0.1`` and
        ``[::1]`` inside the macOS guest because macOS resolves ``localhost`` to ``::1`` before
        ``127.0.0.1`` (preventing IPv6 connect delays or failures for Metro / FastAPI dev servers).
        """
        if not isinstance(dual_stack, bool):
            raise SshError(f"dual_stack must be a boolean, got {dual_stack!r}")
        if (
            not isinstance(port_specs, Sequence)
            or isinstance(port_specs, (str, bytes))
            or not port_specs
        ):
            raise SshError(
                "At least one port specification must be provided (e.g. '8081' or '8000:8000')"
            )
        parsed_specs: list[tuple[int, int]] = []
        seen_guest_ports: set[int] = set()
        for raw_spec in port_specs:
            host_port, guest_port = parse_tunnel_port_spec(raw_spec)
            if guest_port in seen_guest_ports:
                raise SshError(f"Duplicate guest reverse-tunnel port {guest_port}")
            seen_guest_ports.add(guest_port)
            parsed_specs.append((host_port, guest_port))

        argv = [
            "ssh",
            *self._common_options(_control_path=None),
            "-N",
            "-o",
            "ExitOnForwardFailure=yes",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
        ]
        for host_port, guest_port in parsed_specs:
            argv.extend(["-R", f"127.0.0.1:{guest_port}:127.0.0.1:{host_port}"])
            if dual_stack:
                argv.extend(["-R", f"[::1]:{guest_port}:127.0.0.1:{host_port}"])
        argv.extend(["-p", str(self.config.port), "--", self._target()])
        return argv

    def wait_ready(
        self,
        timeout_seconds: float = 120.0,
        poll_interval: float = 2.0,
        *,
        fail_fast_on_auth_error: bool = True,
    ) -> bool:
        """Poll SSH until the guest accepts a command or timeout_seconds elapses."""
        clean_timeout_seconds = _validate_timeout_float(timeout_seconds, "timeout_seconds")
        clean_poll_interval = _validate_non_negative_float(poll_interval, "poll_interval")
        if not isinstance(fail_fast_on_auth_error, bool):
            raise SshError(
                f"fail_fast_on_auth_error must be a boolean, got {fail_fast_on_auth_error!r}"
            )

        self._ensure_known_hosts_dir()

        deadline = time.monotonic() + clean_timeout_seconds
        consecutive_auth_errors = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            probe_timeout = min(float(self.config.connect_timeout), remaining)
            try:
                self.run("true", timeout=probe_timeout, retry_on_stale_mux=True)
                return True
            except SshError as exc:
                lowered_msg = exc.message.lower()
                is_auth_err = (
                    "permission denied (" in lowered_msg
                    or "too many authentication failures" in lowered_msg
                )
                if fail_fast_on_auth_error and is_auth_err:
                    consecutive_auth_errors += 1
                    if consecutive_auth_errors >= _WAIT_READY_AUTH_FAIL_THRESHOLD:
                        raise SshError(
                            f"Guest SSH at {self._target()}:{self.config.port} is reachable "
                            f"but rejected authentication: {exc.message}",
                            hint=(
                                "Pass --identity <PRIVATE_KEY> or persist the VM key with "
                                "'simbox vm register <VM> --identity <PRIVATE_KEY>'."
                            ),
                        ) from exc
                else:
                    consecutive_auth_errors = 0
                remaining_after = deadline - time.monotonic()
                if remaining_after <= 0:
                    return False
                if clean_poll_interval > 0:
                    time.sleep(min(clean_poll_interval, remaining_after))


wrap_guest_timeout = _wrap_guest_timeout
