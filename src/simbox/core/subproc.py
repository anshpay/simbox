"""Safe argv subprocess execution, LC_ALL=C environment helpers, and bounded pipe draining."""

from __future__ import annotations

import contextlib
import os
import selectors
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import IO

from simbox.errors import SimboxError, SubprocessError


def c_locale_env(
    base: Mapping[str, str] | None = None,
    *,
    extra: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return a copy of the process environment with LC_ALL=C forced."""
    env = dict(os.environ if base is None else base)
    if extra:
        env.update(extra)
    env["LC_ALL"] = "C"
    return env


def _text(data: bytes | bytearray | str | None) -> str:
    if isinstance(data, (bytes, bytearray)):
        return data.decode("utf-8", errors="replace")
    return data or ""


def run_argv(
    cmd: Sequence[str],
    *,
    timeout: float | None = None,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
    check: bool = False,
    c_locale: bool = False,
    error_cls: type[SimboxError] = SubprocessError,
) -> subprocess.CompletedProcess[str]:
    """Run an external command strictly via argv list (never shell=True)."""
    argv = list(cmd)
    if not argv:
        raise error_cls("Command argv must not be empty")
    try:
        proc = subprocess.run(
            argv,
            cwd=cwd,
            env=c_locale_env(env) if c_locale else env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise SubprocessError(
            f"Command timed out after {timeout}s: {' '.join(argv)}",
            cmd=argv,
            stdout=_text(exc.stdout),
            stderr=_text(exc.stderr),
        ) from exc
    except OSError as exc:
        raise error_cls(f"Failed to execute {argv[0]!r}: {exc}") from exc

    if check and proc.returncode != 0:
        raise SubprocessError(
            f"Command failed (exit {proc.returncode}): {' '.join(argv)}",
            cmd=argv,
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
        )
    return proc


def drain_stream_bounded(
    stream: IO[bytes] | None,
    sink: bytearray,
    *,
    deadline: float,
    stop_event: threading.Event,
    max_bytes: int | None = None,
    timed_out_flag: threading.Event | None = None,
    error_flag: threading.Event | None = None,
) -> None:
    """Drain a subprocess pipe using non-blocking selector reads bounded by deadline/stop_event."""
    if stream is None:
        return
    try:
        fd = stream.fileno()
        with contextlib.suppress(OSError):
            os.set_blocking(fd, False)
        with selectors.DefaultSelector() as selector:
            selector.register(fd, selectors.EVENT_READ)
            while not stop_event.is_set():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    if timed_out_flag is not None:
                        timed_out_flag.set()
                    return
                if not selector.select(timeout=min(0.05, remaining)):
                    continue
                with contextlib.suppress(BlockingIOError):
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        return
                    room = len(chunk) if max_bytes is None else max(0, max_bytes - len(sink))
                    sink.extend(chunk[:room])
    except (OSError, ValueError):
        if error_flag is not None and not stop_event.is_set():
            error_flag.set()
    finally:
        with contextlib.suppress(OSError, ValueError):
            stream.close()


def wait_proc_locked(
    proc: subprocess.Popen[bytes],
    lock: threading.Lock,
    timeout: float,
    *,
    wake_event: threading.Event | None = None,
    finished_event: threading.Event | None = None,
) -> int | None:
    """Wait for proc to exit, serializing every poll/reap under lock."""
    end = time.monotonic() + max(0.0, timeout)
    delay = 0.002
    while True:
        with lock:
            rc = proc.poll()
            if rc is not None:
                if finished_event is not None:
                    finished_event.set()
                return rc
        if wake_event is not None and wake_event.is_set():
            return None
        rem = end - time.monotonic()
        if rem <= 0:
            return None
        step = min(delay, rem)
        if wake_event is not None:
            if wake_event.wait(step):
                return None
        else:
            time.sleep(step)
        delay = min(delay * 2.0, 0.025)


def _signal_group(proc: subprocess.Popen[bytes], sig: signal.Signals) -> None:
    """Signal the whole process group, and its leader directly in case the group call fails."""
    with contextlib.suppress(OSError):
        os.killpg(proc.pid, sig)
    with contextlib.suppress(OSError):
        proc.send_signal(sig)


def _terminate_group(proc: subprocess.Popen[bytes], grace: float) -> None:
    """Ask the process group to stop, then SIGKILL all of it and reap ``proc``."""
    try:
        _signal_group(proc, signal.SIGTERM)
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.wait(timeout=grace)
    finally:
        # Even when the leader exited cleanly, a descendant may still hold the pipes open.
        # In ``finally``: a second Ctrl-C during the grace period must not skip this.
        _signal_group(proc, signal.SIGKILL)
        with contextlib.suppress(subprocess.TimeoutExpired, OSError):
            proc.wait(timeout=grace)


class _Capture:
    """The first or last ``limit`` bytes of one output stream."""

    def __init__(self, limit: int, *, keep_tail: bool) -> None:
        self.limit = limit
        self.keep_tail = keep_tail
        self.data = bytearray()
        self.truncated = False

    def add(self, chunk: bytes) -> None:
        self.data += chunk
        if len(self.data) > self.limit:
            self.truncated = True
            if self.keep_tail:
                del self.data[: -self.limit]
            else:
                del self.data[self.limit :]

    def text(self) -> str:
        return _text(self.data)


def _run_group(
    argv: list[str],
    *,
    cwd: str | None,
    env: Mapping[str, str] | None,
    timeout: float,
    captures: tuple[_Capture, _Capture],
    grace: float,
    stage: list[str],
    on_stderr_chunk: Callable[[bytes], None] | None = None,
) -> int:
    """Run ``argv`` in its own process group on one thread; never leave any of it running.

    ``stage`` reads ``pre_launch``, then ``spawning`` while inside ``Popen``, then ``launched``.
    """
    deadline = time.monotonic() + timeout
    with selectors.DefaultSelector() as selector:
        stage[:] = ["spawning"]
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            cwd=cwd,
            start_new_session=True,
        )
        try:
            stage[:] = ["launched"]
            for pipe, capture in zip((proc.stdout, proc.stderr), captures, strict=True):
                if pipe is None:
                    raise OSError("Missing subprocess pipe")
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ, capture)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(argv, timeout)
                for key, _ in selector.select(min(remaining, 1.0)):
                    try:
                        chunk = os.read(key.fd, 65536)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    key.data.add(chunk)
                    if on_stderr_chunk is not None and key.data is captures[1]:
                        on_stderr_chunk(chunk)
            try:
                return proc.wait(timeout=max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                raise subprocess.TimeoutExpired(argv, timeout) from None
        except BaseException:
            _terminate_group(proc, grace)
            raise
        finally:
            for pipe in (proc.stdout, proc.stderr):
                if pipe is not None:
                    with contextlib.suppress(OSError, ValueError):
                        pipe.close()


def run_bounded(
    argv: list[str],
    *,
    env: Mapping[str, str],
    cwd: str | None,
    timeout: float,
    max_bytes: int,
    stage_out: list[str] | None = None,
    on_stderr_chunk: Callable[[bytes], None] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Drain both pipes on one thread, retaining a bounded tail of each stream.

    When ``stage_out`` is provided, records:
    - ``["pre_launch"]`` before validation and selector creation (``Popen`` was never entered),
    - ``["spawning"]`` immediately before calling ``subprocess.Popen`` (errors inside ``Popen``
      may be confirmed pre-exec/pipe-setup failures or post-fork parent-side errors), and
    - ``["launched"]`` immediately after ``subprocess.Popen`` returns (child has launched).
    """
    stage = [] if stage_out is None else stage_out
    stage[:] = ["pre_launch"]
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    out, err = _Capture(max_bytes, keep_tail=True), _Capture(max_bytes, keep_tail=True)
    code = _run_group(
        argv,
        cwd=cwd,
        env=env,
        timeout=timeout,
        captures=(out, err),
        grace=0.2,
        stage=stage,
        on_stderr_chunk=on_stderr_chunk,
    )

    def decode(capture: _Capture) -> str:
        # Never let a truncated suffix masquerade as a complete JSON document.
        prefix = "[output truncated]\n" if capture.truncated else ""
        return prefix + capture.text().replace("\r\n", "\n").replace("\r", "\n")

    return subprocess.CompletedProcess(argv, code, decode(out), decode(err))


def run_process_group_bounded(
    argv: Sequence[str],
    *,
    cwd: Path | str | None,
    env: Mapping[str, str],
    timeout_seconds: float,
    max_stream_bytes: int,
    keep_tail: bool = False,
) -> tuple[int, str, str, bool, bool]:
    """Run ``argv`` in a dedicated session/process group with bounded pipe capture.

    Kills the entire process group (``SIGTERM`` then unconditional ``SIGKILL``) on timeout or
    any ``BaseException``, and returns ``(rc, stdout, stderr, stdout_trunc, stderr_trunc)``.
    """
    cmd = list(argv)
    if not cmd:
        raise SubprocessError("Command argv must not be empty")
    if max_stream_bytes <= 0:
        raise ValueError("max_stream_bytes must be positive")
    out = _Capture(max_stream_bytes, keep_tail=keep_tail)
    err = _Capture(max_stream_bytes, keep_tail=keep_tail)
    stage = ["pre_launch"]
    try:
        rc = _run_group(
            cmd,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            timeout=timeout_seconds,
            captures=(out, err),
            grace=2.0,
            stage=stage,
        )
    except subprocess.TimeoutExpired as exc:
        raise SubprocessError(
            f"Command timed out after {timeout_seconds:g}s",
            cmd=cmd,
            stdout=out.text(),
            stderr=err.text(),
        ) from exc
    except OSError as exc:
        if stage != ["spawning"]:
            raise
        raise SubprocessError(f"Failed to execute {cmd[0]!r}: {exc}", cmd=cmd) from exc
    return rc, out.text(), err.text(), out.truncated, err.truncated
