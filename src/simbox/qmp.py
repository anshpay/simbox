from __future__ import annotations

import contextlib
import json
import math
import os
import re
import secrets
import shutil
import signal
import socket
import stat
import tempfile
import time
from collections import deque
from collections.abc import Callable, Iterator, Sequence
from contextlib import AbstractContextManager
from pathlib import Path
from types import TracebackType
from typing import Any, Self

from simbox.core.fs import open_dir_anchored
from simbox.core.validate import has_control_chars
from simbox.errors import IphoneBridgeError, QmpError
from simbox.paths import lookup_reims_vm_dir, reims_runtime_dirs

DEFAULT_QMP_TIMEOUT = 10.0
DEFAULT_MAX_LINE_BYTES = 1024 * 1024  # 1 MiB
DEFAULT_MAX_EVENTS = 256
_QEMU_ABS_MAX = 32767
_OWN_SOCKET_PATH_LIMIT = 100

_FNV1A_64_OFFSET = 0xCBF29CE484222325
_FNV1A_64_PRIME = 0x100000001B3
_FNV1A_64_MASK = 0xFFFFFFFFFFFFFFFF

_QKEYCODE_RE = re.compile(r"^[a-z0-9_]+\Z")
_VM_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_VALID_SCREENDUMP_FORMATS = frozenset({"png", "ppm"})
_VALID_MOUSE_BUTTONS = frozenset({"left", "right", "middle"})

_MAX_INPUT_DELAY_MS = 60_000
_MAX_JIT_INT_DIGITS = 30


def _jit_line_re(label: str, value: str = "([0-9]+)") -> re.Pattern[str]:
    return re.compile(rf"^[ \t]*{label}[ \t]+{value}(?=[ \t]*(?:\r?$|\())", re.MULTILINE)


_JIT_GEN_CODE_RE = _jit_line_re("gen code size", "([0-9]+)/([0-9]+)")
_JIT_COUNTERS = {
    "tb_count": _jit_line_re("TB count"),
    "tb_flush_count": _jit_line_re("TB flush count"),
    "tb_invalidate_count": _jit_line_re("TB invalidate count"),
    "tlb_full_flushes": _jit_line_re("TLB full flushes"),
    "tlb_partial_flushes": _jit_line_re("TLB partial flushes"),
    "tlb_elided_flushes": _jit_line_re("TLB elided flushes"),
}

_QMP_CONTENTION_HINT = (
    "Verify the VM is running and no other QMP client (such as reims-ctl) is holding "
    "QEMU's single-client QMP monitor socket open."
)


def _build_ascii_keymap() -> dict[str, tuple[str, ...]]:
    keymap: dict[str, tuple[str, ...]] = {" ": ("spc",), "\n": ("ret",), "\t": ("tab",)}
    keymap["\b"] = ("backspace",)
    named = (
        ("-_", "minus"),
        ("=+", "equal"),
        ("[{", "bracket_left"),
        ("]}", "bracket_right"),
        (";:", "semicolon"),
        ("'\"", "apostrophe"),
        ("`~", "grave_accent"),
        ("\\|", "backslash"),
        (",<", "comma"),
        (".>", "dot"),
        ("/?", "slash"),
    )
    digits = zip("0123456789", ")!@#$%^&*(", strict=True)
    pairs = [
        *named,
        *((low + high, low) for low, high in digits),
        *((low + low.upper(), low) for low in "abcdefghijklmnopqrstuvwxyz"),
    ]
    for chars, key in pairs:
        keymap[chars[0]] = (key,)
        keymap[chars[1]] = ("shift", key)
    return keymap


_ASCII_TO_QKEY = _build_ascii_keymap()


def _validate_raw_path(path: Path | str, label: str) -> Path:
    raw = str(path)
    if not raw or has_control_chars(raw):
        raise QmpError(f"Invalid {label} path: {raw!r}")
    return Path(raw)


def _safe_value_repr(value: Any) -> str:
    if isinstance(value, int) and not isinstance(value, bool) and value.bit_length() > 1024:
        return f"<int ({value.bit_length()} bits)>"
    return repr(value)


def _validate_positive_timeout(value: float, label: str) -> float:
    try:
        valid = (
            not isinstance(value, bool)
            and isinstance(value, (int, float))
            and math.isfinite(value)
            and value > 0
        )
    except OverflowError:
        valid = False
    if not valid:
        raise QmpError(f"{label} must be a finite number > 0, got {_safe_value_repr(value)}")
    return float(value)


def _validate_int(
    value: int,
    label: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise QmpError(f"{label} must be an integer, got {_safe_value_repr(value)}")
    if minimum is not None and value < minimum:
        raise QmpError(f"{label} must be >= {minimum}, got {_safe_value_repr(value)}")
    if maximum is not None and value > maximum:
        raise QmpError(f"{label} must be <= {maximum}, got {_safe_value_repr(value)}")
    return value


def _validate_vm_name_for_qmp(vm_name: str) -> str:
    if not isinstance(vm_name, str) or ".." in vm_name or not _VM_NAME_RE.match(vm_name):
        raise QmpError(
            f"Invalid VM name: {vm_name!r}",
            hint="VM names must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ without '..'.",
        )
    return vm_name


def fnv1a_64(data: bytes) -> int:
    """Compute the 64-bit FNV-1a hash matching reims-ctl's hashed QMP socket naming."""
    h = _FNV1A_64_OFFSET
    for byte in data:
        h = ((h ^ byte) * _FNV1A_64_PRIME) & _FNV1A_64_MASK
    return h


def _parse_jit_int_digits(raw_digits: str) -> int | None:
    if len(raw_digits) > _MAX_JIT_INT_DIGITS:
        return None
    try:
        return int(raw_digits)
    except ValueError:
        return None


def parse_qemu_jit_info(raw_text: str) -> dict[str, bool | int | float | str | None]:
    """Parse QEMU HMP `info jit` output into structured TCG JIT cache and TLB statistics."""
    if not isinstance(raw_text, str):
        raise QmpError(f"raw_text must be a string, got {type(raw_text).__name__}")

    stats: dict[str, bool | int | float | str | None] = {
        "tcg_active": False,
        "gen_code_bytes": None,
        "tb_capacity_bytes": None,
        "utilization_pct": None,
        **dict.fromkeys(_JIT_COUNTERS),
        "message": None,
    }
    gen_match = _JIT_GEN_CODE_RE.search(raw_text)
    if gen_match is None:
        stats["message"] = raw_text.strip() or None
        return stats

    used, capacity = (_parse_jit_int_digits(digits) for digits in gen_match.groups())
    stats.update(tcg_active=True, gen_code_bytes=used, tb_capacity_bytes=capacity)
    if used is not None and capacity:
        with contextlib.suppress(OverflowError):
            pct = (used / capacity) * 100.0
            stats["utilization_pct"] = round(pct, 2) if math.isfinite(pct) else None
    for name, pattern in _JIT_COUNTERS.items():
        if match := pattern.search(raw_text):
            stats[name] = _parse_jit_int_digits(match.group(1))
    return stats


def _is_unix_socket(path: Path) -> bool:
    try:
        st = os.stat(path)
    except OSError:
        return False
    return stat.S_ISSOCK(st.st_mode)


def discover_qmp_socket(
    vm_name: str,
    reims_data_dir: Path | None = None,
    *,
    reims_config_dir: Path | None = None,
    vm_dir: Path | None = None,
) -> Path:
    """Locate the QEMU QMP Unix domain socket for a reims-ctl VM."""
    clean_name = _validate_vm_name_for_qmp(vm_name)

    def override(path: Path | None, label: str) -> Path | None:
        return None if path is None else _validate_raw_path(path, label).expanduser()

    try:
        resolved_vm_dir = override(vm_dir, "vm_dir")
        if resolved_vm_dir is None:
            data_dir = override(reims_data_dir, "reims_data_dir")
            config_dir = override(reims_config_dir, "reims_config_dir")
            resolved_vm_dir = lookup_reims_vm_dir(
                clean_name, config_dir=config_dir, data_dir=data_dir
            )
    except (OSError, ValueError, RuntimeError) as exc:
        raise QmpError(f"Failed to resolve VM directory for {clean_name!r}: {exc}") from exc

    if not resolved_vm_dir.is_dir():
        raise QmpError(
            f"VM directory not found for {clean_name!r}: {resolved_vm_dir}",
            hint=f"Verify VM {clean_name!r} exists with 'simbox vm list'.",
        )

    own_sock = resolved_vm_dir / "qmp.sock"
    canonical_bytes = os.fsencode(os.path.realpath(resolved_vm_dir))
    hashed_name = f"{fnv1a_64(canonical_bytes):016x}.qmp"
    candidates = [rt_dir / hashed_name for rt_dir in reims_runtime_dirs()]
    # QEMU cannot bind a longer path, so such a VM listens on the hashed runtime socket.
    fits = len(os.fsencode(own_sock)) < _OWN_SOCKET_PATH_LIMIT
    candidates.insert(0 if fits else len(candidates), own_sock)
    candidates.append(resolved_vm_dir / "monitor.sock")
    try:
        candidates += sorted(
            entry
            for entry in resolved_vm_dir.iterdir()
            if entry.name.endswith(".sock") and "qmp" in entry.name.lower()
        )
    except OSError as exc:
        raise QmpError(f"Unable to inspect VM directory {resolved_vm_dir}: {exc}") from exc

    for candidate in candidates:
        if _is_unix_socket(candidate):
            return candidate

    raise QmpError(
        f"No QMP socket found for VM {clean_name!r} in {resolved_vm_dir}",
        hint=(
            f"Ensure VM {clean_name!r} is running ('simbox vm start {clean_name}') "
            "and exposes a Unix QMP socket (qmp.sock or hashed runtime .qmp socket)."
        ),
    )


@contextlib.contextmanager
def _resume_receipt() -> Iterator[None]:
    """Preserve the caller's per-thread signal mask across a QMP write."""
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)


def _unlink_if_left(name: str, dir_fd: int) -> None:
    with contextlib.suppress(OSError):
        os.unlink(name, dir_fd=dir_fd)


def _validate_screen_point(x: int, y: int, width: int, height: int) -> tuple[int, int, int, int]:
    w = _validate_int(width, "width", minimum=1)
    h = _validate_int(height, "height", minimum=1)
    px = _validate_int(x, "x", minimum=0)
    py = _validate_int(y, "y", minimum=0)
    for axis, value, side, size in (("x", px, "width", w), ("y", py, "height", h)):
        if value > size:
            raise QmpError(
                f"{axis} coordinate {_safe_value_repr(value)} "
                f"exceeds screen {side} {_safe_value_repr(size)}"
            )
    return px, py, w, h


def _validate_mouse_button(button: str) -> None:
    if not isinstance(button, str) or button not in _VALID_MOUSE_BUTTONS:
        raise QmpError(
            f"Invalid mouse button {_safe_value_repr(button)}; "
            f"expected one of {sorted(_VALID_MOUSE_BUTTONS)}"
        )


class QmpClient:
    """Pure-stdlib Unix domain socket JSON-RPC client for QEMU Machine Protocol (QMP)."""

    def __init__(
        self,
        socket_path: Path,
        timeout: float = DEFAULT_QMP_TIMEOUT,
        *,
        max_line_bytes: int = DEFAULT_MAX_LINE_BYTES,
    ) -> None:
        self.socket_path = _validate_raw_path(socket_path, "socket_path").expanduser()
        self.timeout = _validate_positive_timeout(timeout, "timeout")
        self.max_line_bytes = _validate_int(max_line_bytes, "max_line_bytes", minimum=64)
        self._sock: socket.socket | None = None
        self._recv_buf = bytearray()
        self.greeting: dict[str, Any] | None = None
        self.events: deque[dict[str, Any]] = deque(maxlen=DEFAULT_MAX_EVENTS)
        self._resume_unsent = 1

    @property
    def last_resume_sent(self) -> bool:
        """True once QEMU may have received a complete ``cont``, whether or not it replied."""
        return self._resume_unsent <= 0

    @last_resume_sent.setter
    def last_resume_sent(self, value: bool) -> None:
        self._resume_unsent = 0 if value else 1

    @property
    def connected(self) -> bool:
        return self._sock is not None

    def __enter__(self) -> Self:
        self.connect()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def connect(self) -> dict[str, Any]:
        """Connect to the QMP Unix socket, read the greeting, and complete handshake."""
        if self._sock is not None:
            return self.greeting or {}

        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            return self._handshake(self._sock)
        except BaseException as exc:
            self.close()
            if isinstance(exc, QmpError):
                if "timed out" in exc.message.lower() and not exc.hint:
                    raise QmpError(exc.message, hint=_QMP_CONTENTION_HINT) from exc
            elif isinstance(exc, TimeoutError):
                raise QmpError(
                    f"Timed out connecting to QMP socket {self.socket_path} after {self.timeout}s",
                    hint=_QMP_CONTENTION_HINT,
                ) from exc
            elif isinstance(exc, OSError):
                raise QmpError(
                    f"Failed to connect to QMP socket {self.socket_path}: {exc}",
                    hint="Verify the VM is running and the QMP socket path is accessible.",
                ) from exc
            raise

    def _handshake(self, sock: socket.socket) -> dict[str, Any]:
        deadline = time.monotonic() + self.timeout
        sock.settimeout(self.timeout)
        sock.connect(str(self.socket_path))
        self._recv_buf.clear()

        greeting = self._read_json_line(deadline)
        if "QMP" not in greeting:
            raise QmpError(
                f"Unexpected QMP greeting from {self.socket_path}: {greeting!r}",
                hint="Verify the socket is a QEMU QMP monitor endpoint.",
            )
        # Complete capabilities negotiation to enter command mode.
        self._send_json({"execute": "qmp_capabilities"}, deadline)
        self._read_response("qmp_capabilities", deadline)
        self.greeting = greeting
        return greeting

    def close(self) -> None:
        """Close the QMP socket cleanly (idempotent)."""
        sock = self._sock
        self._sock = None
        self._recv_buf.clear()
        self.greeting = None
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.close()

    def _drop(self, message: str, hint: str | None = None) -> QmpError:
        """Close the connection and return the error to raise."""
        self.close()
        return QmpError(message, hint=hint)

    def _require_socket(self) -> socket.socket:
        if self._sock is None:
            raise QmpError(
                "QmpClient is not connected",
                hint="Call connect() or use 'with QmpClient(...) as qmp:'.",
            )
        return self._sock

    def _remaining_timeout(self, deadline: float, context: str) -> float:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise self._drop(f"QMP operation timed out ({context}) after {self.timeout}s")
        return remaining

    def _send_json(self, payload: dict[str, Any], deadline: float) -> None:
        sock = self._require_socket()
        try:
            encoded = (json.dumps(payload, allow_nan=False) + "\n").encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise QmpError(f"Failed to encode QMP payload: {exc}") from exc

        is_resume = payload["execute"] == "cont"
        if is_resume:
            # QEMU can parse the complete object before the trailing newline.
            self._resume_unsent = len(encoded) - 1
        offset = 0
        try:
            while offset < len(encoded):
                sock.settimeout(self._remaining_timeout(deadline, f"send {payload['execute']}"))
                rest = memoryview(encoded)[offset:]
                if is_resume:
                    # Defer Ctrl-C only through the bounded send and its receipt, and keep both
                    # in one statement so nothing can land between them.
                    with _resume_receipt():
                        self._resume_unsent -= (sent := sock.send(rest))
                else:
                    sent = sock.send(rest)
                if sent <= 0:
                    raise self._drop(f"Unexpected EOF writing to QMP socket {self.socket_path}")
                offset += sent
        except TimeoutError as exc:
            raise self._drop(f"Timed out sending QMP command after {self.timeout}s") from exc
        except OSError as exc:
            raise self._drop(f"Failed writing to QMP socket {self.socket_path}: {exc}") from exc
        except BaseException:
            self.close()
            raise

    def _read_json_line(self, deadline: float) -> dict[str, Any]:
        sock = self._require_socket()
        while True:
            newline_idx = self._recv_buf.find(b"\n")
            if newline_idx != -1:
                if newline_idx > self.max_line_bytes:
                    raise self._drop(
                        f"QMP message exceeded max_line_bytes ({self.max_line_bytes} bytes)"
                    )
                raw_line = bytes(self._recv_buf[:newline_idx])
                del self._recv_buf[: newline_idx + 1]
                break

            if len(self._recv_buf) > self.max_line_bytes:
                raise self._drop(
                    f"QMP message exceeded max_line_bytes ({self.max_line_bytes} bytes) "
                    "without a newline delimiter"
                )

            remaining = self._remaining_timeout(deadline, "read")
            read_size = min(65536, self.max_line_bytes - len(self._recv_buf) + 1)
            try:
                sock.settimeout(remaining)
                chunk = sock.recv(read_size)
            except TimeoutError as exc:
                raise self._drop(
                    f"Timed out reading from QMP socket after {self.timeout}s"
                ) from exc
            except OSError as exc:
                raise self._drop(
                    f"Error reading from QMP socket {self.socket_path}: {exc}"
                ) from exc

            if not chunk:
                raise self._drop(
                    f"Unexpected EOF from QMP socket {self.socket_path}",
                    hint="The QEMU process may have exited or closed the monitor connection.",
                )
            self._recv_buf.extend(chunk)

        try:
            decoded = raw_line.decode("utf-8").strip()
            parsed = json.loads(decoded)
        except (ValueError, RecursionError) as exc:
            raise self._drop(f"Malformed JSON received from QMP socket: {exc}") from exc

        if not isinstance(parsed, dict):
            raise self._drop(f"Expected JSON object from QMP socket, got {type(parsed).__name__}")
        return parsed

    def _read_response(self, command: str, deadline: float) -> Any:
        while True:
            msg = self._read_json_line(deadline)
            if "event" in msg:
                self.events.append(msg)
                continue
            if "error" in msg:
                err = msg["error"]
                if isinstance(err, dict):
                    err_class = err.get("class", "GenericError")
                    err_desc = err.get("desc", str(err))
                    raise QmpError(f"QMP command {command!r} failed ({err_class}): {err_desc}")
                raise QmpError(f"QMP command {command!r} failed: {err!r}")
            if "return" in msg:
                return msg["return"]
            raise self._drop(f"Unexpected QMP message while awaiting {command!r} response: {msg!r}")

    def execute(self, command: str, arguments: dict[str, Any] | None = None) -> Any:
        """Execute a QMP command and return its 'return' payload."""
        if not isinstance(command, str) or not command.strip():
            raise QmpError(f"QMP command must be a non-empty string, got {command!r}")

        payload: dict[str, Any] = {"execute": command}
        if arguments is not None:
            if not isinstance(arguments, dict):
                raise QmpError("QMP arguments must be a dictionary or None")
            payload["arguments"] = arguments

        deadline = time.monotonic() + self.timeout
        try:
            self._send_json(payload, deadline)
            return self._read_response(command, deadline)
        except QmpError:
            raise
        except BaseException:
            # There are no request IDs. A delayed reply must never satisfy another RPC.
            self.close()
            raise

    def query_status(self) -> dict[str, Any]:
        """Query QEMU VM run state (`running`, `status`, `singlestep`)."""
        result = self.execute("query-status")
        if not isinstance(result, dict):
            raise QmpError(f"Unexpected query-status response: {result!r}")
        return result

    def query_cpus(self) -> list[dict[str, Any]]:
        """Query QEMU guest vCPU entries via QMP `query-cpus-fast`."""
        result = self.execute("query-cpus-fast")
        if not isinstance(result, list):
            raise QmpError(f"Unexpected query-cpus-fast response: {result!r}")

        validated: list[dict[str, Any]] = []
        seen_indices: set[int] = set()
        for idx, entry in enumerate(result):
            if not isinstance(entry, dict):
                raise QmpError(
                    f"Malformed query-cpus-fast entry at index {idx}: "
                    f"expected object, got {type(entry).__name__}"
                )
            if "cpu-index" not in entry:
                raise QmpError(
                    f"Malformed query-cpus-fast entry at index {idx}: missing 'cpu-index'"
                )
            for key, minimum in (("cpu-index", 0), ("thread-id", 1)):
                value = entry.get(key, minimum)
                if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
                    raise QmpError(
                        f"Malformed query-cpus-fast entry at index {idx}: "
                        f"{key!r} must be an integer >= {minimum}, got {value!r}"
                    )
            if entry["cpu-index"] in seen_indices:
                raise QmpError(
                    "Malformed query-cpus-fast response: "
                    f"duplicate 'cpu-index' {entry['cpu-index']}"
                )
            seen_indices.add(entry["cpu-index"])
            validated.append(dict(entry))
        return validated

    def pause(self) -> None:
        """Pause guest vCPU execution via QMP `stop` (drops VM to 0% host CPU)."""
        self.execute("stop")

    def resume(self) -> None:
        """Resume paused guest vCPU execution via QMP `cont`."""
        self.last_resume_sent = False
        self.execute("cont")

    def system_powerdown(self) -> None:
        """Trigger an ACPI/hardware system powerdown event in the guest."""
        self.execute("system_powerdown")

    def screendump(
        self,
        out_path: Path,
        fmt: str = "png",
        *,
        device: str | None = None,
        head: int | None = None,
    ) -> Path:
        """Capture the guest framebuffer to out_path in png or ppm format."""
        if fmt not in _VALID_SCREENDUMP_FORMATS:
            raise QmpError(
                f"Unsupported screendump format {fmt!r}; expected one of "
                f"{sorted(_VALID_SCREENDUMP_FORMATS)}"
            )
        raw_path = _validate_raw_path(out_path, "screendump output")
        if device is not None and (
            not isinstance(device, str) or not device.strip() or has_control_chars(device)
        ):
            raise QmpError(f"Invalid screendump device: {device!r}")
        if head is not None:
            _validate_int(head, "head", minimum=0)

        prior_timeout = self.timeout
        deadline = time.monotonic() + prior_timeout
        try:
            with contextlib.ExitStack() as cleanup:
                cleanup.callback(setattr, self, "timeout", prior_timeout)
                expanded = raw_path.expanduser()
                name = expanded.name
                if name in {"", ".", ".."}:
                    raise QmpError(f"Invalid screendump output path: {raw_path}")
                parent = expanded.parent.resolve()
                directory = open_dir_anchored(parent, resolve=False)
                cleanup.callback(os.close, directory)
                with contextlib.suppress(FileNotFoundError):
                    existing = os.stat(name, dir_fd=directory, follow_symlinks=False)
                    if not stat.S_ISREG(existing.st_mode):
                        raise QmpError(f"Unsafe screendump target: {parent / name}")
                # Stage QEMU output in a private temp directory outside the destination
                # parent so another user with write access to it cannot substitute a
                # symlink before QEMU writes.
                stage_dir = Path(tempfile.mkdtemp(prefix="simbox-qmp-stage-"))
                cleanup.callback(shutil.rmtree, stage_dir, ignore_errors=True)
                os.chmod(stage_dir, 0o700)
                stage_fd = os.open(stage_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                cleanup.callback(os.close, stage_fd)
                stage_st = os.fstat(stage_fd)
                if stage_st.st_uid != os.geteuid() or stage_st.st_mode & 0o077:
                    raise QmpError(f"Unsafe screendump staging directory: {stage_dir}")
                frame = f"frame.{fmt}"
                args: dict[str, Any] = {"filename": str(stage_dir / frame), "format": fmt}
                if device is not None:
                    args["device"] = device
                if head is not None:
                    args["head"] = head
                self.timeout = min(prior_timeout, self._remaining_timeout(deadline, "screendump"))
                self.execute("screendump", args)

                src_fd = os.open(frame, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=stage_fd)
                cleanup.callback(os.close, src_fd)
                result = os.fstat(src_fd)
                if not stat.S_ISREG(result.st_mode) or not result.st_size:
                    raise QmpError("QMP did not produce a regular nonempty screendump")
                with os.fdopen(src_fd, "rb", closefd=False) as src:
                    self._remaining_timeout(deadline, "screendump")
                    tmp_name = f".simbox-qmp-{secrets.token_hex(8)}.tmp"
                    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                    dst_fd = os.open(tmp_name, flags, 0o600, dir_fd=directory)
                    cleanup.callback(os.close, dst_fd)
                    cleanup.callback(_unlink_if_left, tmp_name, directory)
                    with os.fdopen(dst_fd, "wb", closefd=False) as dst:
                        shutil.copyfileobj(src, dst, 65536)
                        dst.flush()
                        os.fsync(dst_fd)
                self._remaining_timeout(deadline, "screendump")
                os.replace(tmp_name, name, src_dir_fd=directory, dst_dir_fd=directory)
                return parent / name
        except (OSError, RuntimeError, ValueError, IphoneBridgeError) as exc:
            raise QmpError(f"Failed to save screendump {raw_path}: {exc}") from exc

    def send_key(self, keys: Sequence[str], hold_time_ms: int = 50) -> None:
        """Send a simultaneous QKeyCode chord via QMP `send-key`."""
        if isinstance(keys, (str, bytes)) or not keys:
            raise QmpError("keys must be a non-empty sequence of QKeyCode strings")
        hold_ms = _validate_int(hold_time_ms, "hold_time_ms", minimum=1)

        validated: list[dict[str, str]] = []
        for key in keys:
            if not isinstance(key, str) or not _QKEYCODE_RE.match(key):
                raise QmpError(
                    f"Invalid QKeyCode {key!r}; must match ^[a-z0-9_]+$",
                    hint="Use QEMU QKeyCode names such as 'ret', 'shift', 'a', 'spc'.",
                )
            validated.append({"type": "qcode", "data": key})

        self.execute("send-key", {"keys": validated, "hold-time": hold_ms})

    def send_text(self, text: str, delay_ms: int = 20) -> None:
        """Type printable ASCII text (plus newline, tab, backspace) using QKeyCode chords."""
        if not isinstance(text, str):
            raise QmpError(f"text must be a string, got {type(text).__name__}")
        delay = _validate_int(delay_ms, "delay_ms", minimum=0)

        # Validate the entire string upfront so invalid input never partially types into the VM.
        chords: list[tuple[str, ...]] = []
        for idx, ch in enumerate(text):
            chord = _ASCII_TO_QKEY.get(ch)
            if chord is None:
                raise QmpError(
                    f"Unsupported character {ch!r} (U+{ord(ch):04X}) at index {idx} in send_text",
                    hint="Only printable ASCII plus newline (\\n), tab (\\t), and backspace "
                    "(\\b) are supported.",
                )
            chords.append(chord)

        for idx, chord in enumerate(chords):
            self.send_key(chord)
            if delay > 0 and idx + 1 < len(chords):
                time.sleep(delay / 1000.0)

    def mouse_move_abs(self, x: int, y: int, width: int, height: int) -> None:
        """Move absolute pointer to pixel (x, y) within a (width x height) screen."""
        px, py, w, h = _validate_screen_point(x, y, width, height)
        abs_x = round((px / w) * _QEMU_ABS_MAX)
        abs_y = round((py / h) * _QEMU_ABS_MAX)
        self.execute(
            "input-send-event",
            {
                "events": [
                    {"type": "abs", "data": {"axis": "x", "value": abs_x}},
                    {"type": "abs", "data": {"axis": "y", "value": abs_y}},
                ]
            },
        )

    def mouse_click(self, button: str = "left", hold_ms: int = 20) -> None:
        """Press and release a mouse button as two separate QMP `input-send-event` calls."""
        _validate_mouse_button(button)
        hold = _validate_int(hold_ms, "hold_ms", minimum=0, maximum=_MAX_INPUT_DELAY_MS)

        def send_button(down: bool) -> None:
            self.execute(
                "input-send-event",
                {"events": [{"type": "btn", "data": {"down": down, "button": button}}]},
            )

        was_connected = self.connected
        try:
            send_button(True)
            if hold > 0:
                time.sleep(hold / 1000.0)
            send_button(False)
        except BaseException:
            # A cancelled press may have reached QEMU even if its reply did not.
            with contextlib.suppress(QmpError, OSError):
                if was_connected and not self.connected:
                    with self:
                        send_button(False)
                else:
                    send_button(False)
            raise

    def click_at(
        self,
        x: int,
        y: int,
        width: int,
        height: int,
        *,
        button: str = "left",
        settle_ms: int = 50,
        hold_ms: int = 50,
    ) -> None:
        """Move absolute pointer to (x, y) on a (width x height) screen and click."""
        px, py, w, h = _validate_screen_point(x, y, width, height)
        _validate_mouse_button(button)
        settle = _validate_int(settle_ms, "settle_ms", minimum=0, maximum=_MAX_INPUT_DELAY_MS)
        hold = _validate_int(hold_ms, "hold_ms", minimum=0, maximum=_MAX_INPUT_DELAY_MS)

        self.mouse_move_abs(px, py, w, h)
        if settle > 0:
            time.sleep(settle / 1000.0)
        self.mouse_click(button=button, hold_ms=hold)

    def human_monitor_command(self, command_line: str) -> str:
        """Execute a QEMU HMP command via QMP `human-monitor-command` and return its text output."""
        if (
            not isinstance(command_line, str)
            or not command_line.strip()
            or has_control_chars(command_line)
        ):
            raise QmpError(
                f"HMP command_line must be a non-empty string without control chars, "
                f"got {_safe_value_repr(command_line)}"
            )
        result = self.execute("human-monitor-command", {"command-line": command_line})
        if not isinstance(result, str):
            raise QmpError(
                f"Unexpected human-monitor-command response: expected str, "
                f"got {type(result).__name__}"
            )
        return result

    def query_jit_stats(self) -> dict[str, bool | int | float | str | None]:
        """Query QEMU TCG JIT cache and TLB statistics via HMP `info jit`."""
        raw_output = self.human_monitor_command("info jit")
        return parse_qemu_jit_info(raw_output)


QmpTarget = Path | QmpClient | Callable[[], AbstractContextManager[QmpClient]]


@contextlib.contextmanager
def _open_qmp_target(target: QmpTarget) -> Iterator[QmpClient]:
    """Open a short-lived QMP session for a Path/factory, or borrow an open QmpClient."""
    if isinstance(target, Path):
        target = QmpClient(target)
    session: AbstractContextManager[QmpClient]
    if isinstance(target, QmpClient):
        session = contextlib.nullcontext(target) if target.connected else target
    elif callable(target):
        session = target()
    else:
        raise QmpError(
            "Expected QMP socket Path, QmpClient, or context-manager factory, "
            f"got {type(target).__name__}"
        )
    with session as client:
        yield client


class AutoPauseController:
    """Tracks idle time and pauses/resumes a VM via short-lived QMP sessions."""

    def __init__(self, idle_seconds: float = 300.0, *, now: float | None = None) -> None:
        self.idle_seconds: float = _validate_positive_timeout(idle_seconds, "idle_seconds")
        self.last_activity_monotonic: float = _monotonic_or_now(now)
        self.paused: bool = False

    def record_activity(self, now: float | None = None) -> None:
        """Update the last-activity timestamp to now."""
        self.last_activity_monotonic = _monotonic_or_now(now)

    def should_pause(self, now: float | None = None) -> bool:
        """Return True if the VM is running and idle duration reached idle_seconds."""
        if self.paused:
            return False
        return (_monotonic_or_now(now) - self.last_activity_monotonic) >= self.idle_seconds

    def tick(self, socket_or_factory: QmpTarget, now: float | None = None) -> bool:
        """Pause the VM via QMP if idle threshold has elapsed; return True if paused now."""
        if not self.should_pause(now=now):
            return False
        with _open_qmp_target(socket_or_factory) as client:
            client.pause()
        self.paused = True
        return True

    def ensure_running(self, socket_or_factory: QmpTarget, now: float | None = None) -> bool:
        """Resume the VM via QMP if currently paused, record activity, return True if resumed."""
        resumed = False
        if self.paused:
            with _open_qmp_target(socket_or_factory) as client:
                client.resume()
            self.paused = False
            resumed = True
        self.record_activity(now=now)
        return resumed


def _monotonic_or_now(value: float | None) -> float:
    if value is None:
        return time.monotonic()
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise QmpError(f"now must be a finite numeric timestamp, got {value!r}")
    return float(value)
