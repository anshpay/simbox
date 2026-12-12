"""Safe argv subprocess execution, LC_ALL=C environment helpers, and bounded pipe draining."""

from __future__ import annotations

import contextlib
import os
import selectors
import subprocess
import threading
import time
from collections.abc import Mapping, Sequence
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
    effective_env: dict[str, str] | None
    if c_locale:
        effective_env = c_locale_env(env)
    elif env is not None:
        effective_env = dict(env)
    else:
        effective_env = None

    try:
        proc = subprocess.run(
            argv,
            cwd=cwd,
            env=effective_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        out_txt = (
            exc.stdout.decode("utf-8", errors="replace")
            if isinstance(exc.stdout, (bytes, bytearray))
            else (exc.stdout if isinstance(exc.stdout, str) else "")
        )
        err_txt = (
            exc.stderr.decode("utf-8", errors="replace")
            if isinstance(exc.stderr, (bytes, bytearray))
            else (exc.stderr if isinstance(exc.stderr, str) else "")
        )
        raise SubprocessError(
            f"Command timed out after {timeout}s: {' '.join(argv)}",
            cmd=argv,
            stdout=out_txt,
            stderr=err_txt,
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
    selector: selectors.DefaultSelector | None = None
    registered = False
    fd = -1
    try:
        fd = stream.fileno()
        with contextlib.suppress(OSError):
            os.set_blocking(fd, False)
        selector = selectors.DefaultSelector()
        selector.register(fd, selectors.EVENT_READ)
        registered = True
        while not stop_event.is_set():
            rem = deadline - time.monotonic()
            if rem <= 0:
                if timed_out_flag is not None:
                    timed_out_flag.set()
                break
            events = selector.select(timeout=min(0.05, rem))
            if not events:
                continue
            while not stop_event.is_set():
                try:
                    chunk = os.read(fd, 65536)
                except BlockingIOError:
                    break
                if not chunk:
                    return
                if max_bytes is None:
                    sink.extend(chunk)
                else:
                    rem_bytes = max_bytes - len(sink)
                    if rem_bytes > 0:
                        sink.extend(chunk[:rem_bytes])
                if time.monotonic() >= deadline:
                    if timed_out_flag is not None:
                        timed_out_flag.set()
                    return
    except (OSError, ValueError):
        if error_flag is not None and not stop_event.is_set():
            error_flag.set()
    finally:
        if selector is not None:
            if registered:
                with contextlib.suppress(Exception):
                    selector.unregister(fd)
            with contextlib.suppress(Exception):
                selector.close()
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


def run_bounded(
    argv: list[str],
    *,
    env: Mapping[str, str],
    cwd: str | None,
    timeout: float,
    max_bytes: int,
) -> subprocess.CompletedProcess[str]:
    """Drain both pipes on one thread, retaining a bounded tail of each stream."""
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    deadline = time.monotonic() + timeout
    buffers = (bytearray(), bytearray())
    truncated = [False, False]
    with (
        selectors.DefaultSelector() as selector,
        subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            cwd=cwd,
        ) as proc,
    ):
        try:
            for index, pipe in enumerate((proc.stdout, proc.stderr)):
                if pipe is None:
                    raise OSError("Missing subprocess pipe")
                os.set_blocking(pipe.fileno(), False)
                selector.register(pipe, selectors.EVENT_READ, index)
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
                        selector.unregister(key.fd)
                        continue
                    buf = buffers[key.data]
                    buf.extend(chunk)
                    if len(buf) > max_bytes:
                        truncated[key.data] = True
                        del buf[:-max_bytes]
            code = proc.wait(timeout=max(0.0, deadline - time.monotonic()))
        except BaseException:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=0.2)
                except subprocess.TimeoutExpired:
                    proc.kill()
            raise

    def decode(index: int) -> str:
        # Never let a truncated suffix masquerade as a complete JSON document.
        prefix = "[output truncated]\n" if truncated[index] else ""
        value = buffers[index].decode("utf-8", errors="replace")
        return prefix + value.replace("\r\n", "\n").replace("\r", "\n")

    return subprocess.CompletedProcess(argv, code, decode(0), decode(1))
