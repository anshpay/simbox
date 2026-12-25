"""Safe, non-interactive OpenSSH / SCP control plane client for macOS guests."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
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
from typing import IO, Any, cast

from simbox.core.fs import open_dir_anchored
from simbox.core.subproc import c_locale_env, drain_stream_bounded, wait_proc_locked
from simbox.core.validate import has_control_chars
from simbox.errors import IphoneBridgeError, SshError
from simbox.paths import SimboxPaths
from simbox.ssh.config import (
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
    validate_remote_path,
    validate_ssh_config_path,
    validate_timeout_float,
)
from simbox.ssh.mux import (
    close_control_sockets,
    close_or_unlink_control_socket,
    is_control_socket_error,
    resolve_control_path,
    ssh_host_tag,
)

_MAX_STDERR_BYTES = 64 * 1024

# Sent to the guest as one line, joined with spaces, so no line may end inside a word or comment.
_WATCHDOG_LINES = r"""
_sbx_pid=""; _sbx_wd=""; _sbx_tree=""; _sbx_seen="";
_sbx_flag="$(mktemp "${TMPDIR:-/tmp}/.simbox-to.XXXXXX" 2>/dev/null
    || mktemp "/tmp/.simbox-to.XXXXXX" 2>/dev/null || true)";
if [ -z "$_sbx_flag" ] || [ ! -f "$_sbx_flag" ]; then
    printf 'simbox: failed to create guest watchdog marker\n' >&2; exit 125;
fi;
_sbx_any_alive() {
    local _p="";
    for _p in "$@"; do if kill -0 "$_p" 2>/dev/null; then return 0; fi; done;
    return 1;
};
_sbx_children() {
    local _p="$1" _pid="" _ppid="";
    if command -v pgrep >/dev/null 2>&1; then pgrep -P "$_p" 2>/dev/null || true;
    elif command -v ps >/dev/null 2>&1; then
        ps -eo pid=,ppid= 2>/dev/null | while read -r _pid _ppid; do
            if [ "$_ppid" = "$_p" ]; then printf '%s\n' "$_pid"; fi;
        done || true;
    fi;
};
_sbx_freeze_tree() {
    local _p="$1" _c="";
    case " $_sbx_seen " in *" $_p "*) return 0 ;; esac;
    _sbx_seen="$_sbx_seen $_p";
    case " $_sbx_tree " in *" $_p "*) ;; *) _sbx_tree="$_sbx_tree $_p" ;; esac;
    kill -STOP "$_p" 2>/dev/null || true;
    for _c in $(_sbx_children "$_p"); do _sbx_freeze_tree "$_c"; done;
};
_sbx_signal_tree() {
    local _p="$1" _sig="$2" _c="";
    kill "-$_sig" "$_p" 2>/dev/null || true;
    if command -v pgrep >/dev/null 2>&1 || command -v ps >/dev/null 2>&1; then
        for _c in $(_sbx_children "$_p"); do _sbx_signal_tree "$_c" "$_sig"; done;
    elif command -v pkill >/dev/null 2>&1; then pkill "-$_sig" -P "$_p" 2>/dev/null || true;
    fi;
};
_sbx_term_tree() {
    local _p="$1" _k="" _prc=0;
    _sbx_tree=""; _sbx_seen="";
    if command -v pgrep >/dev/null 2>&1 || command -v ps >/dev/null 2>&1; then
        _sbx_freeze_tree "$_p";
        for _k in $_sbx_tree; do kill -TERM "$_k" 2>/dev/null || true; done;
        for _k in $_sbx_tree; do kill -CONT "$_k" 2>/dev/null || true; done;
    else
        _sbx_tree="$_p";
        kill -STOP "$_p" 2>/dev/null || true;
        if command -v pkill >/dev/null 2>&1; then
            pkill -TERM -P "$_p" 2>/dev/null || true;
            _prc=0; pkill -0 -P "$_p" 2>/dev/null || _prc=$?;
            if [ "$_prc" -eq 0 ] || [ "$_prc" -gt 1 ]; then
                @NAP@
                pkill -KILL -P "$_p" 2>/dev/null || true;
            fi;
        fi;
        kill -TERM "$_p" 2>/dev/null || true;
        kill -CONT "$_p" 2>/dev/null || true;
    fi;
};
_sbx_kill_survivors() {
    local _p="$1" _k="" _prev="$_sbx_tree";
    _sbx_seen="";
    if command -v pgrep >/dev/null 2>&1 || command -v ps >/dev/null 2>&1; then
        if kill -0 "$_p" 2>/dev/null; then _sbx_freeze_tree "$_p"; fi;
        for _k in $_prev; do
            if kill -0 "$_k" 2>/dev/null; then _sbx_freeze_tree "$_k"; fi;
        done;
        for _k in $_sbx_tree; do kill -KILL "$_k" 2>/dev/null || true; done;
        for _k in $_sbx_tree; do kill -CONT "$_k" 2>/dev/null || true; done;
    else
        case " $_sbx_tree " in *" $_p "*) ;; *) _sbx_tree="$_sbx_tree $_p" ;; esac;
        kill -STOP "$_p" 2>/dev/null || true;
        if command -v pkill >/dev/null 2>&1; then pkill -KILL -P "$_p" 2>/dev/null || true; fi;
        kill -KILL "$_p" 2>/dev/null || true;
        kill -CONT "$_p" 2>/dev/null || true;
    fi;
};
_sbx_cleanup() {
    trap ':' HUP INT TERM;
    if [ -n "$_sbx_wd" ]; then
        _sbx_signal_tree "$_sbx_wd" TERM;
        wait "$_sbx_wd" 2>/dev/null || true;
        _sbx_wd="";
    fi;
    if [ -n "$_sbx_pid" ]; then
        if kill -0 "$_sbx_pid" 2>/dev/null; then
            _sbx_term_tree "$_sbx_pid";
            if @ALIVE@ then sleep 1 || true; fi;
            if @ALIVE@ then _sbx_kill_survivors "$_sbx_pid"; fi;
        fi;
        wait "$_sbx_pid" 2>/dev/null || true;
        _sbx_pid="";
    fi;
    if [ -n "$_sbx_flag" ]; then rm -f -- "$_sbx_flag" 2>/dev/null || true; _sbx_flag=""; fi;
};
trap '_sbx_cleanup; exit 129' HUP;
trap '_sbx_cleanup; exit 130' INT;
trap '_sbx_cleanup; exit 143' TERM;
( @COMMAND@ ) & _sbx_pid=$!;
(
    _sbx_slp=""; _sbx_wd_cancel=0;
    trap 'if [ -n "$_sbx_slp" ]; then kill "$_sbx_slp" 2>/dev/null || true; fi; exit 0'
        TERM INT HUP;
    SECONDS=0;
    while [ "$SECONDS" -lt @LIMIT@ ]; do kill -0 "$_sbx_pid" 2>/dev/null || exit 0; @NAP@ done;
    if kill -0 "$_sbx_pid" 2>/dev/null; then
        trap '_sbx_wd_cancel=1;
            if [ -n "$_sbx_slp" ]; then kill "$_sbx_slp" 2>/dev/null || true; fi' TERM INT HUP;
        if [ -n "$_sbx_flag" ]; then printf '1\n' > "$_sbx_flag" 2>/dev/null || true; fi;
        _sbx_term_tree "$_sbx_pid";
        if [ "$_sbx_wd_cancel" -eq 0 ]; then if @ALIVE@ then @NAP@ fi; fi;
        if [ "$_sbx_wd_cancel" -eq 0 ]; then if @ALIVE@ then @NAP@ fi; fi;
        if @ALIVE@ then _sbx_kill_survivors "$_sbx_pid"; fi;
    fi
) </dev/null >/dev/null 2>&1 & _sbx_wd=$!;
_sbx_rc=0;
wait "$_sbx_pid" || _sbx_rc=$?;
_sbx_pid="";
if [ -n "$_sbx_flag" ] && [ -s "$_sbx_flag" ]; then wait "$_sbx_wd" 2>/dev/null || true;
else
    _sbx_signal_tree "$_sbx_wd" TERM;
    wait "$_sbx_wd" 2>/dev/null || true;
fi;
_sbx_wd="";
_sbx_to=0;
if [ -n "$_sbx_flag" ] && [ -s "$_sbx_flag" ]; then _sbx_to=1; fi;
if [ -n "$_sbx_flag" ]; then rm -f -- "$_sbx_flag" 2>/dev/null || true; _sbx_flag=""; fi;
if [ "$_sbx_to" -eq 1 ]; then
    printf 'simbox: guest command timed out after %ds\n' @SECS@ >&2; exit 124;
fi;
exit "$_sbx_rc"
"""
_WATCHDOG = " ".join(line.strip() for line in _WATCHDOG_LINES.strip().splitlines())
_WATCHDOG = _WATCHDOG.replace(
    "@NAP@",
    "sleep 1 </dev/null >/dev/null 2>&1 & _sbx_slp=$!; "
    'wait "$_sbx_slp" 2>/dev/null || true; _sbx_slp="";',
).replace("@ALIVE@", 'kill -0 "$_sbx_pid" 2>/dev/null || _sbx_any_alive $_sbx_tree;')


def wrap_guest_timeout(
    cmd: str,
    timeout_seconds: float,
    *,
    secs_arg: str | None = None,
) -> str:
    """Wrap a guest command in a Bash 3.2-safe watchdog with HUP/INT/TERM cleanup (exit 124)."""
    if not isinstance(cmd, str) or not cmd or "\x00" in cmd:
        raise IphoneBridgeError("Guest command must be a non-empty string without NUL bytes")
    clean_timeout = validate_timeout_float(timeout_seconds, "timeout")
    secs = str(min(MAX_GUEST_TIMEOUT_SECS, max(1, math.ceil(clean_timeout))))
    script = (
        _WATCHDOG.replace("@LIMIT@", secs if secs_arg is None else '"$1"')
        .replace("@SECS@", secs)
        .replace("@COMMAND@", cmd)
    )
    return f"bash -c {shlex.quote(script)}" + ("" if secs_arg is None else f" _ {secs_arg}")


def _options(*settings: str) -> list[str]:
    return [part for setting in settings for part in ("-o", setting)]


def _host_timeout(timeout: float) -> float:
    return validate_timeout_float(timeout, "timeout", max_value=MAX_HOST_SSH_TIMEOUT_SECS)


def _clean_command(remote_cmd: str) -> str:
    if not isinstance(remote_cmd, str) or not remote_cmd or "\x00" in remote_cmd:
        raise SshError("remote_cmd must be a non-empty string without NUL bytes")
    return remote_cmd


def _clean_max_bytes(max_bytes: int) -> int:
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise SshError(f"max_bytes must be a positive integer, got {max_bytes!r}")
    return max_bytes


def _scp_local_path(path: Path) -> Path:
    raw = validate_local_path_raw(path, "local path", err_cls=SshError)
    try:
        resolved = raw.expanduser().resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise SshError(f"Invalid local path {path!r}: {exc}") from exc
    return validate_local_path_raw(resolved, "local path", err_cls=SshError)


def _start_failed(argv: Sequence[str], action: str, exc: OSError) -> SshError:
    missing = isinstance(exc, FileNotFoundError)
    return SshError(
        f"Failed to run {argv[0]} for {action}: {exc}",
        hint="Install the OpenSSH client ('ssh'/'scp') on the host." if missing else None,
    )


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


class _Running:
    """One ssh process whose output is drained in the background; a failure stops and reaps it."""

    def __init__(self, argv: list[str], action: str, deadline: float, late: SshError) -> None:
        self._argv = argv
        self._action = action
        self._deadline = deadline
        self._late = late
        self.drain_failed = threading.Event()
        self._drain_expired = threading.Event()
        self._expired = threading.Event()
        self._finished = threading.Event()
        self._stop_draining = threading.Event()
        self._lock = threading.Lock()
        self._readers: dict[IO[bytes], threading.Thread] = {}
        self._timer: threading.Timer | None = None

    def start(self, stdin: int) -> _Running:
        try:
            self.proc = subprocess.Popen(
                self._argv,
                stdin=stdin,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                env=c_locale_env(),
            )
        except OSError as exc:
            raise _start_failed(self._argv, self._action, exc) from exc
        return self

    def __enter__(self) -> _Running:
        return self

    def __exit__(self, exc_type: type[BaseException] | None, *_: object) -> None:
        if self._timer is not None:
            self._timer.cancel()
        try:
            if exc_type is not None:
                self._abandon()
        finally:
            self._finished.set()
            if self._timer is not None:
                self._timer.join(timeout=1.0)

    def _abandon(self) -> None:
        self._stop_draining.set()
        for pipe in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if pipe is not None and pipe not in self._readers:
                with contextlib.suppress(OSError):
                    pipe.close()
        for send, grace in ((self.proc.terminate, 0.5), (self.proc.kill, 2.0)):
            if not self._signal(send) or self._wait(grace) is not None:
                break
        for reader in self._readers.values():
            reader.join(timeout=1.0)

    def _signal(self, send: Callable[[], None], expired: bool = False) -> bool:
        with self._lock:
            if self._finished.is_set() or self.proc.poll() is not None:
                return False
            if expired:
                self._expired.set()
            with contextlib.suppress(OSError):
                send()
            return True

    def _wait(self, seconds: float, wake: threading.Event | None = None) -> int | None:
        return wait_proc_locked(
            self.proc, self._lock, seconds, wake_event=wake, finished_event=self._finished
        )

    def _expire(self) -> None:
        if self._signal(self.proc.terminate, expired=True):
            self._finished.wait(0.5)
            self._signal(self.proc.kill)

    def stop_at_deadline(self) -> None:
        """Stop the process at the deadline even while this thread is busy elsewhere."""
        timer = threading.Timer(max(0.0, self._deadline - time.monotonic()), self._expire)
        timer.daemon = True
        timer.start()
        self._timer = timer

    def drain(self, pipe: IO[bytes] | None, max_bytes: int | None = None) -> bytearray:
        """Collect a pipe's output in the background."""
        output = bytearray()
        if pipe is None:
            return output
        reader = threading.Thread(
            target=drain_stream_bounded,
            args=(pipe, output),
            kwargs={
                "deadline": self._deadline,
                "stop_event": self._stop_draining,
                "max_bytes": max_bytes,
                "timed_out_flag": self._drain_expired,
                "error_flag": self.drain_failed,
            },
            daemon=True,
        )
        reader.start()
        self._readers[pipe] = reader
        return output

    def finish(self) -> int:
        """Wait until the process and its output have ended, and return the exit code."""
        remaining = self._deadline - time.monotonic()
        if self._expired.is_set() or remaining <= 0:
            raise self._late
        code = self._wait(remaining, wake=self._expired)
        if code is None or self._expired.is_set():
            raise self._late
        for reader in self._readers.values():
            reader.join(timeout=max(0.0, self._deadline - time.monotonic()))
        if (
            any(reader.is_alive() for reader in self._readers.values())
            or self._expired.is_set()
            or self._drain_expired.is_set()
        ):
            raise self._late
        return code


class GuestSshClient:
    """Safe, non-interactive OpenSSH / SCP control plane client for macOS guests."""

    def __init__(self, config: SshConfig) -> None:
        self.config = config

    @property
    def known_hosts_path(self) -> Path:
        path = self.config.known_hosts_file or SimboxPaths().home / "known_hosts"
        return validate_ssh_config_path(path, "known_hosts_file")

    def _control_socket_filename(self) -> str:
        cfg = self.config
        identity_key = str(cfg.identity_file) if cfg.identity_file is not None else None
        hash_payload = json.dumps(
            [
                cfg.host,
                cfg.port,
                cfg.user,
                identity_key,
                str(self.known_hosts_path),
                cfg.require_known_host,
            ],
            separators=(",", ":"),
        ).encode("utf-8")
        digest = hashlib.sha256(hash_payload).hexdigest()[:12]
        return f"m-{ssh_host_tag(cfg.host)}-{cfg.port}-{digest}.sock"

    @property
    def control_path(self) -> Path | None:
        """Deterministic <86-byte OpenSSH ControlPath, or None when multiplexing is disabled."""
        if not self.config.multiplex:
            return None
        return resolve_control_path(self._control_socket_filename())

    def _common_options(self, control_path: Path | UnsetType | None) -> list[str]:
        cfg = self.config
        checking = "yes" if cfg.require_known_host else "accept-new"
        opts = ["-F", "/dev/null"]
        opts += _options(
            "BatchMode=yes",
            f"ConnectTimeout={cfg.connect_timeout}",
            f"StrictHostKeyChecking={checking}",
            f"UserKnownHostsFile={format_ssh_config_path(self.known_hosts_path)}",
            "LogLevel=ERROR",
        )
        if cfg.require_known_host:
            opts += _options("GlobalKnownHostsFile=/dev/null", "UpdateHostKeys=no")
        ctrl_path = self.control_path if isinstance(control_path, UnsetType) else control_path
        if ctrl_path is not None:
            opts += _options(
                "ControlMaster=auto",
                f"ControlPath={format_ssh_config_path(ctrl_path)}",
                f"ControlPersist={cfg.control_persist or 'no'}",
                "ServerAliveInterval=15",
                "ServerAliveCountMax=3",
            )
        if cfg.identity_file is not None:
            identity = validate_ssh_config_path(cfg.identity_file, "identity_file")
            opts += [*_options("IdentitiesOnly=yes"), "-i", str(identity)]
        return opts

    def _target(self) -> str:
        return f"{self.config.user}@{self.config.host}"

    def _scp_target(self) -> str:
        host = self.config.host
        return f"{self.config.user}@[{host}]" if ":" in host else self._target()

    def build_ssh_argv(
        self,
        remote_cmd: str,
        *,
        _control_path: Path | UnsetType | None = UNSET,
    ) -> list[str]:
        """Build a safe ssh argv list with option-injection protection."""
        clean_cmd = _clean_command(remote_cmd)
        options = self._common_options(_control_path)
        return ["ssh", *options, "-p", str(self.config.port), "--", self._target(), clean_cmd]

    def build_scp_to_guest_argv(
        self,
        local_path: Path,
        remote_path: str,
        *,
        recursive: bool = False,
        _control_path: Path | UnsetType | None = UNSET,
    ) -> list[str]:
        """Build a safe scp upload argv list."""
        remote = f"{self._scp_target()}:{validate_remote_path(remote_path)}"
        local = str(_scp_local_path(local_path))
        options = [*self._common_options(_control_path), "-P", str(self.config.port)]
        return ["scp", *options, *(["-r"] if recursive else []), "--", local, remote]

    def build_scp_from_guest_argv(
        self,
        remote_path: str,
        local_path: Path,
        *,
        _control_path: Path | UnsetType | None = UNSET,
    ) -> list[str]:
        """Build a safe scp download argv list."""
        remote = f"{self._scp_target()}:{validate_remote_path(remote_path)}"
        local = str(_scp_local_path(local_path))
        options = [*self._common_options(_control_path), "-P", str(self.config.port)]
        return ["scp", *options, "--", remote, local]

    def ensure_known_hosts_dir(self) -> Path:
        known_hosts_dir = self.known_hosts_path.parent
        try:
            known_hosts_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise SshError(
                f"Failed to create known_hosts directory {known_hosts_dir}: {exc}"
            ) from exc
        return known_hosts_dir

    def _prepare_control_path(self) -> Path | None:
        """Ensure known_hosts dir and resolve+create/verify the 0o700 mux dir once."""
        self.ensure_known_hosts_dir()
        if not self.config.multiplex:
            return None
        return resolve_control_path(self._control_socket_filename(), ensure_dir=True)

    def close_master(self, timeout: float = 5.0) -> bool:
        """Close active/stale OpenSSH ControlMaster sockets across all eligible mux dirs."""
        clean_timeout = validate_timeout_float(timeout, "timeout")
        if not self.config.multiplex:
            return False
        filename = self._control_socket_filename()
        closed = close_control_sockets(
            filename,
            lambda _dir_fd: [filename],
            target=self._target(),
            port=self.config.port,
            timeout=clean_timeout,
        )
        return closed > 0

    def _recover_stale_control_socket(
        self,
        *,
        timeout: float = 5.0,
        _control_path: Path | UnsetType | None = UNSET,
    ) -> bool:
        """Probe ControlMaster via `-O check` and unlink dead socket so a single retry can run."""
        if timeout <= 0:
            return False
        ctrl_path = self.control_path if isinstance(_control_path, UnsetType) else _control_path
        return ctrl_path is not None and close_or_unlink_control_socket(
            ctrl_path,
            target=self._target(),
            port=self.config.port,
            timeout=min(5.0, float(timeout)),
            ask_to_exit=False,
        )

    def _timed_out(self, action: str, timeout: float) -> SshError:
        formatted_timeout = f"{timeout:.2f}s" if timeout < 1 else f"{timeout:.0f}s"
        return SshError(
            f"{action} timed out after {formatted_timeout}",
            hint=(
                f"Verify SSH is enabled in the macOS guest and port {self.config.port} "
                "is forwarded."
            ),
        )

    def _failed(self, action: str, code: int, *outputs: str) -> SshError:
        detail = next((text for output in outputs if (text := output.strip())), f"exit {code}")
        return SshError(
            f"{action} failed (exit {code}): {detail}",
            hint=(
                f"Verify Remote Login (SSH) is enabled on {self._target()}:{self.config.port} "
                "and key-based auth is configured."
            ),
        )

    def _exec(
        self,
        argv: list[str],
        *,
        timeout: float,
        action: str,
        retry_on_stale_mux: bool = False,
        stdin_bytes: bytes | None = None,
        text: bool = True,
        _control_path: Path | UnsetType | None = UNSET,
    ) -> subprocess.CompletedProcess[Any]:
        clean_timeout = _host_timeout(timeout)
        ctrl_path = (
            self._prepare_control_path() if isinstance(_control_path, UnsetType) else _control_path
        )
        may_retry = retry_on_stale_mux and self.config.multiplex
        deadline = time.monotonic() + clean_timeout
        remaining = clean_timeout
        while True:
            try:
                proc = subprocess.run(
                    argv,
                    input=stdin_bytes,
                    capture_output=True,
                    text=text,
                    env=c_locale_env(),
                    timeout=remaining,
                    check=False,
                )
            except subprocess.TimeoutExpired as exc:
                raise self._timed_out(action, clean_timeout) from exc
            except OSError as exc:
                raise _start_failed(argv, action, exc) from exc
            if proc.returncode == 0:
                return proc

            stderr, stdout = (
                output if isinstance(output, str) else output.decode("utf-8", errors="replace")
                for output in (proc.stderr, proc.stdout)
            )
            if not (
                may_retry
                and proc.returncode == 255
                and is_control_socket_error(stderr)
                and self._recover_stale_control_socket(
                    timeout=deadline - time.monotonic(), _control_path=ctrl_path
                )
                and (remaining := deadline - time.monotonic()) > 0
            ):
                raise self._failed(action, proc.returncode, stderr, stdout)
            may_retry = False

    def _ssh_argv(self, remote_cmd: str) -> tuple[list[str], Path | None]:
        clean_cmd = _clean_command(remote_cmd)
        ctrl_path = self._prepare_control_path()
        return self.build_ssh_argv(clean_cmd, _control_path=ctrl_path), ctrl_path

    def run(
        self,
        remote_cmd: str,
        *,
        timeout: float = 60.0,
        retry_on_stale_mux: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        """Run a command inside the guest over SSH."""
        clean_timeout = _host_timeout(timeout)
        argv, ctrl_path = self._ssh_argv(remote_cmd)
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
        clean_timeout = _host_timeout(timeout)
        argv, ctrl_path = self._ssh_argv(remote_cmd)
        return self._exec(
            argv,
            timeout=clean_timeout,
            action="SSH command",
            retry_on_stale_mux=retry_on_stale_mux,
            stdin_bytes=stdin_bytes,
            text=False,
            _control_path=ctrl_path,
        )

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
        clean_timeout = _host_timeout(timeout)
        if isinstance(dir_fd, bool) or not isinstance(dir_fd, int) or dir_fd < 0:
            raise SshError(f"dir_fd must be a non-negative integer file descriptor, got {dir_fd!r}")
        _clean_max_bytes(max_bytes)
        if (
            not isinstance(dest_name, str)
            or dest_name in {"", ".", ".."}
            or "/" in dest_name
            or "\\" in dest_name
            or has_control_chars(dest_name)
        ):
            raise SshError(f"Invalid output filename: {dest_name!r}")
        clean_cmd = _clean_command(remote_cmd)

        try:
            dest_mode = os.lstat(dest_name, dir_fd=dir_fd).st_mode
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise SshError(f"Failed to inspect output path {display_path}: {exc}") from exc
        else:
            if stat.S_ISLNK(dest_mode):
                raise SshError(f"Output path must not be a symlink: {display_path}")
            if not stat.S_ISREG(dest_mode):
                raise SshError(f"Output path is not a regular file: {display_path}")

        argv, _ = self._ssh_argv(clean_cmd)
        late = self._timed_out(action, clean_timeout)
        tmp_name = f".simbox-out-{os.getpid()}-{secrets.token_hex(6)}.tmp"
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            staged = os.fdopen(os.open(tmp_name, open_flags, 0o600, dir_fd=dir_fd), "wb")
        except OSError as exc:
            staging_path = display_path.parent / tmp_name
            raise SshError(f"Failed to create staging output file {staging_path}: {exc}") from exc
        try:
            total_bytes = 0
            deadline = time.monotonic() + clean_timeout
            with (
                _Running(argv, action, deadline, late).start(subprocess.DEVNULL) as running,
                selectors.DefaultSelector() as selector,
            ):
                stderr = running.drain(running.proc.stderr, max_bytes=_MAX_STDERR_BYTES)
                stdout = cast(IO[bytes], running.proc.stdout)
                stdout_fd = stdout.fileno()
                with contextlib.suppress(OSError):
                    os.set_blocking(stdout_fd, False)
                try:
                    selector.register(stdout, selectors.EVENT_READ)
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0 or not selector.select(remaining):
                            raise late
                        try:
                            chunk = os.read(stdout_fd, min(65536, max_bytes - total_bytes + 1))
                        except BlockingIOError:
                            continue
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > max_bytes:
                            raise SshError(
                                f"SSH command stdout exceeded maximum size of {max_bytes} bytes"
                            )
                        staged.write(chunk)
                    staged.close()
                except OSError as exc:
                    raise SshError(
                        f"Failed to write SSH command stdout to {display_path}: {exc}"
                    ) from exc
                selector.unregister(stdout)
                with contextlib.suppress(OSError):
                    stdout.close()
                code = running.finish()
                if code != 0:
                    raise self._failed(action, code, stderr.decode("utf-8", errors="replace"))
            try:
                os.replace(tmp_name, dest_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
            except OSError as exc:
                raise SshError(f"Failed to replace output file {display_path}: {exc}") from exc
            return total_bytes
        except BaseException:
            with contextlib.suppress(OSError):
                staged.close()
            with contextlib.suppress(OSError):
                os.unlink(tmp_name, dir_fd=dir_fd)
            raise

    def run_stdout_to_file(
        self,
        remote_cmd: str,
        dest_path: Path,
        *,
        max_bytes: int,
        timeout: float = 60.0,
    ) -> int:
        """Run an SSH command streaming raw stdout directly to dest_path up to max_bytes."""
        clean_timeout = _host_timeout(timeout)
        _clean_max_bytes(max_bytes)
        clean_cmd = _clean_command(remote_cmd)
        raw_dest = validate_local_path_raw(dest_path, "dest_path", err_cls=SshError)
        try:
            clean_dest = raw_dest.expanduser()
        except (RuntimeError, OSError) as exc:
            raise SshError(f"Failed to expand dest_path {raw_dest}: {exc}") from exc

        if os.path.islink(clean_dest):
            raise SshError(f"Output path must not be a symlink: {clean_dest}")
        if clean_dest.name in {"", ".."} or "\\" in clean_dest.name:
            raise SshError(f"Output path is not a regular file: {clean_dest}")

        try:
            dir_fd = open_dir_anchored(clean_dest.parent, create=True)
        except (OSError, RuntimeError) as exc:
            raise SshError(f"Failed to create output directory {clean_dest.parent}: {exc}") from exc
        try:
            return self.run_stdout_to_dir_fd(
                clean_cmd,
                dir_fd,
                clean_dest.name,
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
        action = "SSH streaming command"
        clean_timeout = _host_timeout(timeout)
        argv, _ = self._ssh_argv(remote_cmd)
        late = self._timed_out(action, clean_timeout)
        deadline = time.monotonic() + clean_timeout
        with _Running(argv, action, deadline, late).start(subprocess.PIPE) as running:
            stdout = running.drain(running.proc.stdout)
            stderr = running.drain(running.proc.stderr)
            running.stop_at_deadline()
            stdin = cast(IO[bytes], running.proc.stdin)
            try:
                with (
                    selectors.DefaultSelector() as selector,
                    _UploadPipe(stdin.fileno(), selector, deadline) as stream,
                ):
                    writer(cast(IO[bytes], stream))
            except TimeoutError as exc:
                raise late from exc
            except BrokenPipeError:
                pass
            except OSError as exc:
                raise SshError(
                    f"{action} failed while reading process output or writing input: {exc}"
                ) from exc
            finally:
                with contextlib.suppress(OSError):
                    stdin.close()
            code = running.finish()
            if running.drain_failed.is_set():
                raise SshError(
                    f"{action} failed while reading process output",
                    hint="Check host file-descriptor limits and retry the command.",
                )

        out, err = (output.decode("utf-8", errors="replace") for output in (stdout, stderr))
        if code != 0:
            raise self._failed(action, code, err, out)
        return subprocess.CompletedProcess(args=argv, returncode=0, stdout=out, stderr=err)

    def copy_to_guest(
        self,
        local_path: Path,
        remote_path: str,
        *,
        recursive: bool = False,
        timeout: float = 120.0,
    ) -> subprocess.CompletedProcess[str]:
        """Copy a local file or directory into the macOS guest over SCP."""
        clean_timeout = validate_timeout_float(timeout, "timeout")
        validate_remote_path(remote_path)
        src = _scp_local_path(local_path)
        if not src.exists():
            raise SshError(f"Local path does not exist: {src}")
        if src.is_dir() and not recursive:
            raise SshError(f"Local path {src} is a directory; pass recursive=True to copy it")
        ctrl_path = self._prepare_control_path()
        return self._exec(
            self.build_scp_to_guest_argv(
                src, remote_path, recursive=recursive, _control_path=ctrl_path
            ),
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
        clean_timeout = validate_timeout_float(timeout, "timeout")
        validate_remote_path(remote_path)
        dest = _scp_local_path(local_path)
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise SshError(f"Failed to create destination directory {dest.parent}: {exc}") from exc
        ctrl_path = self._prepare_control_path()
        return self._exec(
            self.build_scp_from_guest_argv(remote_path, dest, _control_path=ctrl_path),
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

        forwarding = _options(
            "ExitOnForwardFailure=yes", "ServerAliveInterval=15", "ServerAliveCountMax=3"
        )
        argv = ["ssh", *self._common_options(None), "-N", *forwarding]
        for host_port, guest_port in parsed_specs:
            for bind in ("127.0.0.1", "[::1]") if dual_stack else ("127.0.0.1",):
                argv += ["-R", f"{bind}:{guest_port}:127.0.0.1:{host_port}"]
        return [*argv, "-p", str(self.config.port), "--", self._target()]

    def wait_ready(
        self,
        timeout_seconds: float = 120.0,
        poll_interval: float = 2.0,
        *,
        fail_fast_on_auth_error: bool = True,
    ) -> bool:
        """Poll SSH until the guest accepts a command or timeout_seconds elapses."""
        clean_timeout_seconds = validate_timeout_float(timeout_seconds, "timeout_seconds")
        clean_poll_interval = validate_non_negative_float(poll_interval, "poll_interval")
        if not isinstance(fail_fast_on_auth_error, bool):
            raise SshError(
                f"fail_fast_on_auth_error must be a boolean, got {fail_fast_on_auth_error!r}"
            )

        self.ensure_known_hosts_dir()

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
                    if consecutive_auth_errors >= WAIT_READY_AUTH_FAIL_THRESHOLD:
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
