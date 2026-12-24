from __future__ import annotations

import codecs
import contextlib
import math
import os
import re
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from simbox.core.fs import read_bounded_regular_bytes
from simbox.errors import VmError
from simbox.vm import VmManager, parse_snapshot_list, validate_vm_name

_AMBROSIA_EARLY_CONSOLE_RE = re.compile(
    r"Ambrosia(?:(?:[^\S\r\n]*[\r\n])+|[^\S\r\n])[^:\r\n]+:\s*early console"
)
_EARLY_CONSOLE_COLON_RE = re.compile(r":\s*early console")
_AMBROSIA_PENDING_AFTER_COLON_START_RE = re.compile(
    r"\AAmbrosia(?:(?:[^\S\r\n]*[\r\n])+|[^\S\r\n])[^:\r\n]+:\s*([^\s:\r\n][^:\r\n]*)?\Z"
)
_AMBROSIA_PENDING_VERSION_START_RE = re.compile(r"\AAmbrosia(\s+)([^\s:\r\n][^:\r\n]*)?\Z")
_EACS_BOOT_MARKERS: tuple[str, ...] = (
    "LocalPolicy holds no single policy",
    "can't read the boot objects",
    "boot failed:",
)
_QEMU_SHUTDOWN_TRACE_RE = re.compile(r"(?:^|[\s:])qemu_system_shutdown_request\s+reason=")
_QEMU_SHUTDOWN_PREFIX_RE = re.compile(r"\Aqemu_system_shutdown_request\s+reason=")
_QEMU_SHUTDOWN_PENDING_RE = re.compile(r"(?:^|[\s:])qemu_system_shutdown_request\s+([a-z=]{0,7})\Z")
_QEMU_SHUTDOWN_PENDING_START_RE = re.compile(r"\Aqemu_system_shutdown_request\s+([a-z=]{0,7})\Z")
_ALREADY_STOPPED_HINTS: tuple[str, ...] = (
    "not running",
    "already stopped",
    "not started",
    "no running",
)
_LOG_CHUNK_BYTES = 256 * 1024  # 256 KiB incremental read chunk
_LOG_FIRST_LINE_CAP = 4096
_MAX_PARTIAL_LINE_CHARS = 4096
_PARTIAL_OVERLAP_CHARS = 256
_SERIAL_TAIL_LINES = 30
_SERIAL_TAIL_CHARS = 2000


def _ambrosia_version_prefix(segment: str) -> str:
    """Keep only whether the version has started, even across a line break."""
    if "Ambrosia" not in segment:
        return ""
    start = max(segment.rfind("\n"), segment.rfind("\r")) + 1
    tail = segment[start:]
    if start and segment[:start].rstrip().endswith("Ambrosia"):
        return "Ambrosia x" if tail else "Ambrosia "
    if match := re.search(r"Ambrosia\s", tail):
        return "Ambrosia x" if match.end() < len(tail) else "Ambrosia "
    return ""


def _find_ambrosia_early_console_ends(text: str) -> list[int]:
    """Find non-overlapping end offsets of 'Ambrosia <ver>: early console' in strict O(N) time."""
    if "early console" not in text or "Ambrosia" not in text:
        return []
    ends: list[int] = []
    last_match_end = 0
    for m in _EARLY_CONSOLE_COLON_RE.finditer(text):
        colon_pos = m.start()
        if colon_pos < last_match_end:
            continue
        prev_colon = text.rfind(":", last_match_end, colon_pos)
        seg_start = prev_colon + 1 if prev_colon != -1 else last_match_end
        if _ambrosia_version_prefix(text[seg_start:colon_pos]) == "Ambrosia x":
            ends.append(m.end())
            last_match_end = m.end()
    return ends


def _extract_pending_ambrosia_prefix(text: str, *, anchored: bool = False) -> str:
    if "Ambrosia" not in text:
        return ""
    if anchored:
        m = _AMBROSIA_PENDING_AFTER_COLON_START_RE.search(text)
        if m is not None:
            after_colon = m.group(1) or ""
            if not after_colon or "early console".startswith(after_colon):
                return f"Ambrosia x: {after_colon}"
            return ""
        m = _AMBROSIA_PENDING_VERSION_START_RE.search(text)
        if m is not None:
            ws = m.group(1)
            ver = m.group(2) or ""
            if ver or (len(ws) >= 2 and ws[-1] not in ("\r", "\n")):
                return "Ambrosia x"
            return "Ambrosia "
        return ""

    before, colon, tail = text.rpartition(":")
    suffix = tail.lstrip()
    if (
        colon
        and "early console".startswith(suffix)
        and _ambrosia_version_prefix(before.rpartition(":")[2]) == "Ambrosia x"
    ):
        return f"Ambrosia x: {suffix}"
    return _ambrosia_version_prefix(tail)


def _extract_pending_qemu_prefix(text: str, *, anchored: bool = False) -> str:
    pat = _QEMU_SHUTDOWN_PENDING_START_RE if anchored else _QEMU_SHUTDOWN_PENDING_RE
    m = pat.search(text)
    if m is not None:
        after_ws = m.group(1)
        if not after_ws or "reason=".startswith(after_ws):
            return f"qemu_system_shutdown_request {after_ws}"
    return ""


@dataclass
class _IncrementalLogCursor:
    active_inode: int | None
    offset: int
    baseline_first_line: bytes
    rotated: bool = False
    partial_line: str = ""
    partial_ambrosia_counted: int = 0
    pending_ambrosia_prefix: str = ""
    pending_qemu_shutdown_prefix: str = ""
    partial_line_truncated: bool = False
    saw_qemu_separator: bool = False
    shutdown_seen: bool = False
    decoder: codecs.IncrementalDecoder = field(
        default_factory=lambda: codecs.getincrementaldecoder("utf-8")(errors="replace")
    )

    def reset_stream(self, new_inode: int | None, new_first_line: bytes) -> None:
        self.active_inode = new_inode
        self.baseline_first_line = new_first_line
        self.offset = 0
        self.rotated = True
        self.partial_line = ""
        self.partial_ambrosia_counted = 0
        self.pending_ambrosia_prefix = ""
        self.pending_qemu_shutdown_prefix = ""
        self.partial_line_truncated = False
        self.saw_qemu_separator = False
        self.shutdown_seen = False
        self.decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")


@dataclass
class _AttemptLogState:
    serial_cursor: _IncrementalLogCursor
    qemu_cursor: _IncrementalLogCursor
    ambrosia_early_console_count: int = 0
    eacs_marker_seen: bool = False
    serial_tail_lines: deque[str] = field(default_factory=lambda: deque(maxlen=_SERIAL_TAIL_LINES))
    serial_tail: str = ""

    @classmethod
    def from_paths(cls, serial_log_path: Path, qemu_log_path: Path) -> _AttemptLogState:
        return cls(_snapshot_log(serial_log_path), _snapshot_log(qemu_log_path))

    @property
    def shutdown_trace_seen(self) -> bool:
        return self.qemu_cursor.shutdown_seen

    def _check_markers(self, line: str) -> None:
        if not self.eacs_marker_seen:
            for marker in _EACS_BOOT_MARKERS:
                if marker in line:
                    self.eacs_marker_seen = True
                    break

    def _advance_pending_ambrosia(self, fragment: str, *, is_complete: bool) -> tuple[str, bool]:
        pending = self.serial_cursor.pending_ambrosia_prefix
        if not pending:
            return fragment, False
        combined = pending + fragment
        match = _AMBROSIA_EARLY_CONSOLE_RE.match(combined) if "early console" in combined else None
        if match is not None:
            self.ambrosia_early_console_count += 1
            self.serial_cursor.pending_ambrosia_prefix = ""
            consumed_len = max(0, match.end() - len(pending))
            return fragment[consumed_len:], True
        if is_complete:
            self.serial_cursor.pending_ambrosia_prefix = ""
        else:
            self.serial_cursor.pending_ambrosia_prefix = _extract_pending_ambrosia_prefix(
                combined, anchored=True
            )
        return fragment, False

    def _consume_serial_line(
        self, text: str, *, complete: bool, display_line: str | None = None
    ) -> None:
        cur = self.serial_cursor
        ends = _find_ambrosia_early_console_ends(text)
        if len(ends) > cur.partial_ambrosia_counted:
            self.ambrosia_early_console_count += len(ends) - cur.partial_ambrosia_counted
        self._check_markers(text)
        if complete:
            cur.partial_line = ""
            cur.partial_ambrosia_counted = 0
            self.serial_tail_lines.append(text if display_line is None else display_line)
        elif len(text) <= _MAX_PARTIAL_LINE_CHARS:
            cur.partial_line = text
            cur.partial_ambrosia_counted = len(ends)
        else:
            trimmed = text[-_PARTIAL_OVERLAP_CHARS:]
            cur.partial_line = trimmed
            trimmed_ends = _find_ambrosia_early_console_ends(trimmed)
            cur.partial_ambrosia_counted = len(trimmed_ends)
            if not cur.pending_ambrosia_prefix:
                unmatched = trimmed[trimmed_ends[-1] :] if trimmed_ends else trimmed
                pending = _extract_pending_ambrosia_prefix(text[ends[-1] :] if ends else text)
                if pending and not _extract_pending_ambrosia_prefix(unmatched):
                    cur.pending_ambrosia_prefix = pending

    def _advance_pending_qemu_shutdown(self, fragment: str, *, is_complete: bool) -> None:
        cur = self.qemu_cursor
        pending = cur.pending_qemu_shutdown_prefix
        if not pending:
            return
        combined = pending + fragment
        if _QEMU_SHUTDOWN_PREFIX_RE.match(combined) is not None:
            cur.pending_qemu_shutdown_prefix = ""
            cur.shutdown_seen = True
            return
        if is_complete:
            cur.pending_qemu_shutdown_prefix = ""
        else:
            cur.pending_qemu_shutdown_prefix = _extract_pending_qemu_prefix(combined, anchored=True)

    def _store_qemu_partial(self, text: str) -> None:
        cur = self.qemu_cursor
        if len(text) > _MAX_PARTIAL_LINE_CHARS:
            cur.partial_line_truncated = True
            trimmed = text[-_PARTIAL_OVERLAP_CHARS:]
            cur.partial_line = trimmed
            if not cur.pending_qemu_shutdown_prefix:
                pending = _extract_pending_qemu_prefix(text)
                if pending and not _extract_pending_qemu_prefix(trimmed):
                    cur.pending_qemu_shutdown_prefix = pending
        else:
            cur.partial_line = text

    def _consume_qemu_line(self, line: str, *, is_complete: bool, truncated: bool = False) -> None:
        cur = self.qemu_cursor
        if is_complete and not truncated and not cur.saw_qemu_separator and line.strip() == "----":
            cur.saw_qemu_separator = True
            cur.shutdown_seen = False
            return
        if _QEMU_SHUTDOWN_TRACE_RE.search(line):
            cur.shutdown_seen = True

    def _ingest_serial_chunk(self, chunk_text: str) -> None:
        if not chunk_text:
            return
        cur = self.serial_cursor
        parts = chunk_text.split("\n")
        complete = len(parts) > 1
        first = parts[0].rstrip("\r") if complete else parts[0]
        rest, matched = self._advance_pending_ambrosia(first, is_complete=complete)
        joined = cur.partial_line + first
        if matched:
            # The retained overlap still matters for a boot marker spanning the boundary.
            self._check_markers(joined)
            cur.partial_line = ""
            cur.partial_ambrosia_counted = 0
            if complete or rest:
                self._consume_serial_line(rest, complete=complete, display_line=first)
        else:
            self._consume_serial_line(
                joined.rstrip("\r") if complete else joined, complete=complete
            )

        for middle in parts[1:-1]:
            self._consume_serial_line(middle.rstrip("\r"), complete=True)
        if complete and parts[-1]:
            self._consume_serial_line(parts[-1], complete=False)

    def _ingest_qemu_chunk(self, chunk_text: str) -> None:
        if not chunk_text:
            return
        cur = self.qemu_cursor
        parts = chunk_text.split("\n")
        if len(parts) == 1:
            self._advance_pending_qemu_shutdown(parts[0], is_complete=False)
            combined = cur.partial_line + parts[0]
            self._consume_qemu_line(combined.rstrip("\r"), is_complete=False)
            self._store_qemu_partial(combined)
            return

        first_part = parts[0].rstrip("\r")
        self._advance_pending_qemu_shutdown(first_part, is_complete=True)
        first_line = (cur.partial_line + first_part).rstrip("\r")
        was_truncated = cur.partial_line_truncated
        cur.partial_line = ""
        cur.partial_line_truncated = False
        self._consume_qemu_line(first_line, is_complete=True, truncated=was_truncated)

        for middle in parts[1:-1]:
            self._consume_qemu_line(middle.rstrip("\r"), is_complete=True)

        trailing = parts[-1]
        if trailing:
            self._consume_qemu_line(trailing.rstrip("\r"), is_complete=False)
            self._store_qemu_partial(trailing)

    def format_serial_tail(self) -> str:
        lines = list(self.serial_tail_lines)
        if self.serial_cursor.partial_line:
            lines.append(self.serial_cursor.partial_line.rstrip("\r"))
        tail = "\n".join(lines[-_SERIAL_TAIL_LINES:]).strip()
        if len(tail) > _SERIAL_TAIL_CHARS:
            tail = tail[-_SERIAL_TAIL_CHARS:]
        self.serial_tail = tail
        return tail

    def poll(
        self,
        serial_log_path: Path,
        qemu_log_path: Path,
        *,
        deadline: float | None = None,
        clock_fn: Callable[[], float] = time.monotonic,
    ) -> bool:
        for path, cursor, ingest in (
            (serial_log_path, self.serial_cursor, self._ingest_serial_chunk),
            (qemu_log_path, self.qemu_cursor, self._ingest_qemu_chunk),
        ):
            timed_out = _poll_log_incremental(
                path, cursor, ingest, deadline=deadline, clock_fn=clock_fn
            )
            if timed_out:
                break
        self.format_serial_tail()
        return timed_out


@dataclass(frozen=True)
class EacsMonitorResult:
    """Outcome of automated ARM64 macOS 27 EACS first-boot orchestration."""

    vm_name: str
    attempts: int
    completed: bool
    snapshot_taken: bool
    elapsed_seconds: float
    serial_tail: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "vm_name": self.vm_name,
            "attempts": self.attempts,
            "completed": self.completed,
            "snapshot_taken": self.snapshot_taken,
            "elapsed_seconds": self.elapsed_seconds,
            "serial_tail": self.serial_tail,
            "message": self.message,
        }


def _qemu_log_body(qemu_log_text: str) -> str:
    """Return lines after the reims-ctl '----' command separator when present."""
    lines = qemu_log_text.splitlines()
    for idx, line in enumerate(lines):
        if line.strip() == "----":
            return "\n".join(lines[idx + 1 :])
    return qemu_log_text


def detect_eacs_reset(
    serial_text: str,
    qemu_log_text: str,
    vm_running: bool,
    *,
    ambrosia_early_console_count: int = 0,
    eacs_marker_seen: bool = False,
    shutdown_trace_seen: bool = False,
) -> tuple[bool, str]:
    """Return (True, reason) once the ARM64 macOS 27 EACS first-boot reset has occurred.

    Never counts bare 'Ambrosia <ver>', which appears twice during a single normal boot.
    """
    if not vm_running:
        return True, "vm_exited"

    extra_ambrosia = len(_find_ambrosia_early_console_ends(serial_text))
    total_ambrosia = ambrosia_early_console_count + extra_ambrosia
    if total_ambrosia >= 2:
        return True, "second_ambrosia_boot"

    if eacs_marker_seen:
        return True, "eacs_boot_marker"
    for marker in _EACS_BOOT_MARKERS:
        if marker in serial_text:
            return True, "eacs_boot_marker"

    if shutdown_trace_seen or _QEMU_SHUTDOWN_TRACE_RE.search(_qemu_log_body(qemu_log_text)):
        return True, "qemu_shutdown_trace"

    return False, ""


def _arg_references_vm(arg: str, pid_strs: set[str], dir_strs: set[str]) -> bool:
    for pid_str in pid_strs:
        if arg == pid_str or arg.endswith(f"={pid_str}") or f"{pid_str}," in arg:
            return True
    for dir_str in dir_strs:
        prefix = dir_str.rstrip("/") + "/"
        if arg == dir_str or prefix in arg:
            return True
    return False


def is_vm_process_running(vm_dir: Path) -> bool:
    """Return True if <vm_dir>/qemu.pid references a live QEMU process belonging to vm_dir."""
    pid_file = vm_dir / "qemu.pid"
    try:
        raw_pid = read_bounded_regular_bytes(pid_file, 64).decode("ascii").strip()
    except (OSError, UnicodeDecodeError):
        return False

    if not raw_pid:
        return False
    try:
        pid = int(raw_pid)
    except ValueError:
        return False
    if not 0 < pid <= 2**31 - 1:
        return False

    try:
        os.kill(pid, 0)
    except (ProcessLookupError, PermissionError, OSError):
        return False

    # Guard against Linux zombie / dead processes or exited PIDs.
    stat_path = Path(f"/proc/{pid}/stat")
    try:
        stat_text = stat_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    rparen = stat_text.rfind(")")
    if rparen == -1:
        return False
    after = stat_text[rparen + 1 :].lstrip()
    if not after or after[0] in ("Z", "X"):
        return False

    # Verify PID wasn't reused by an unrelated process (matches reims-ctl runtime.rs).
    cmdline_path = Path(f"/proc/{pid}/cmdline")
    try:
        raw_cmdline = cmdline_path.read_bytes()
    except OSError:
        return False
    if not raw_cmdline:
        return False

    argv = [part.decode("utf-8", errors="replace") for part in raw_cmdline.split(b"\x00") if part]
    if not argv:
        return False
    if "qemu" not in Path(argv[0]).name.lower():
        return False

    pid_strs = {str(pid_file)}
    with contextlib.suppress(OSError):
        pid_strs.add(str(pid_file.resolve()))
    dir_strs = {str(vm_dir)}
    with contextlib.suppress(OSError):
        dir_strs.add(str(vm_dir.resolve()))

    return any(_arg_references_vm(arg, pid_strs, dir_strs) for arg in argv)


def _snapshot_log(path: Path) -> _IncrementalLogCursor:
    """Record (inode, size, first_line) before starting a VM so stale logs cannot false-trigger."""
    try:
        with path.open("rb") as fh:
            st = os.fstat(fh.fileno())
            first_line = fh.readline(_LOG_FIRST_LINE_CAP)
    except OSError:
        return _IncrementalLogCursor(None, 0, b"")
    return _IncrementalLogCursor(st.st_ino, int(st.st_size), first_line)


def _poll_log_incremental(
    path: Path,
    cursor: _IncrementalLogCursor,
    on_chunk: Callable[[str], None],
    *,
    deadline: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> bool:
    """Read newly appended bytes in bounded chunks, detecting rotation or truncation cleanly.

    Returns True when polling stops early because ``deadline`` has been reached.
    """
    if deadline is not None and clock_fn() >= deadline:
        return True
    try:
        with path.open("rb") as fh:
            st = os.fstat(fh.fileno())
            size = int(st.st_size)

            if (
                cursor.active_inode is None
                or st.st_ino != cursor.active_inode
                or size < cursor.offset
            ):
                first_line = fh.readline(_LOG_FIRST_LINE_CAP)
                cursor.reset_stream(st.st_ino, first_line)
            elif not cursor.rotated:
                first_line = fh.readline(_LOG_FIRST_LINE_CAP)
                if first_line != cursor.baseline_first_line:
                    if (
                        cursor.baseline_first_line
                        and not cursor.baseline_first_line.endswith(b"\n")
                        and first_line.startswith(cursor.baseline_first_line)
                    ):
                        cursor.baseline_first_line = first_line
                    else:
                        cursor.reset_stream(st.st_ino, first_line)

            if size <= cursor.offset:
                return False

            fh.seek(cursor.offset)
            remaining = size - cursor.offset
            while remaining > 0:
                if deadline is not None and clock_fn() >= deadline:
                    return True
                raw = fh.read(min(_LOG_CHUNK_BYTES, remaining))
                if not raw:
                    break
                cursor.offset += len(raw)
                remaining -= len(raw)
                decoded = cursor.decoder.decode(raw, final=False)
                if decoded:
                    on_chunk(decoded)
    except OSError:
        return False
    return False


def _validate_positive_finite(value: float, label: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise VmError(f"{label} must be a finite number > 0, got {value!r}")
    return float(value)


def _validate_positive_int(value: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise VmError(f"{label} must be an integer >= 1, got {value!r}")
    return value


def _snapshot_exists(vm_manager: VmManager, name: str, snap_name: str) -> bool:
    raw = vm_manager.snapshot_list(name)
    return any(snap.name == snap_name for snap in parse_snapshot_list(raw))


def _stop_after_reset(
    vm_manager: VmManager,
    name: str,
    reason: str,
    vm_dir: Path | None = None,
) -> None:
    try:
        vm_manager.stop_vm(name, force=True)
    except VmError as exc:
        already_gone = reason == "vm_exited" or (
            vm_dir is not None and not is_vm_process_running(vm_dir)
        )
        if already_gone:
            lowered = exc.message.lower()
            if any(hint in lowered for hint in _ALREADY_STOPPED_HINTS):
                return
        raise


def orchestrate_eacs_first_boot(
    vm_manager: VmManager,
    name: str,
    *,
    max_attempts: int = 3,
    timeout_seconds: float = 1800.0,
    poll_interval: float = 5.0,
    take_snapshots: bool = True,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
) -> EacsMonitorResult:
    """Automate ARM64 macOS 27 EACS first-boot monitoring, reset detection, and finish-eacs."""
    clean_name = validate_vm_name(name)
    clean_attempts = _validate_positive_int(max_attempts, "max_attempts")
    clean_timeout = _validate_positive_finite(timeout_seconds, "timeout_seconds")
    clean_poll = _validate_positive_finite(poll_interval, "poll_interval")
    if not isinstance(take_snapshots, bool):
        raise VmError(f"take_snapshots must be a boolean, got {take_snapshots!r}")

    vm_dir = vm_manager.vm_dir(clean_name)
    if not vm_dir.is_dir():
        raise VmError(
            f"VM directory not found for {clean_name!r}: {vm_dir}",
            hint="Create the ARM64 macOS 27 VM before running wait-eacs.",
        )

    start_clock = clock_fn()
    deadline = start_clock + clean_timeout

    vm_manager.set_logs(clean_name, enabled=True)

    if take_snapshots and not _snapshot_exists(vm_manager, clean_name, "post-restore"):
        vm_manager.snapshot_take(clean_name, "post-restore")

    serial_log_path = vm_dir / "logs" / "serial.log"
    qemu_log_path = vm_dir / "logs" / "qemu.log"
    last_serial_tail = ""

    for attempt in range(1, clean_attempts + 1):
        if clock_fn() >= deadline:
            raise VmError(
                f"Timed out after {clean_timeout:.0f}s before starting EACS attempt "
                f"{attempt}/{clean_attempts} for VM '{clean_name}'",
                hint="Increase --timeout or inspect VM serial.log and qemu.log.",
            )

        attempt_state = _AttemptLogState.from_paths(serial_log_path, qemu_log_path)
        was_already_running = is_vm_process_running(vm_dir)
        vm_started = False
        reset_reason = ""
        try:
            vm_manager.start_vm(clean_name, headless=True)
            vm_started = True

            while True:
                poll_timed_out = attempt_state.poll(
                    serial_log_path,
                    qemu_log_path,
                    deadline=deadline,
                    clock_fn=clock_fn,
                )
                last_serial_tail = attempt_state.serial_tail
                if poll_timed_out or clock_fn() >= deadline:
                    raise VmError(
                        f"Timed out after {clean_timeout:.0f}s waiting for EACS first-boot reset "
                        f"on VM '{clean_name}' (attempt {attempt}/{clean_attempts})",
                        hint="Inspect logs/serial.log and logs/qemu.log or increase --timeout.",
                    )

                running = is_vm_process_running(vm_dir)

                detected, reason = detect_eacs_reset(
                    "",
                    "",
                    running,
                    ambrosia_early_console_count=attempt_state.ambrosia_early_console_count,
                    eacs_marker_seen=attempt_state.eacs_marker_seen,
                    shutdown_trace_seen=attempt_state.shutdown_trace_seen,
                )
                if detected:
                    if clock_fn() >= deadline:
                        raise VmError(
                            f"Timed out after {clean_timeout:.0f}s waiting for EACS first-boot "
                            f"reset on VM '{clean_name}' (attempt {attempt}/{clean_attempts})",
                            hint="Inspect logs/serial.log and logs/qemu.log or increase --timeout.",
                        )
                    reset_reason = reason
                    break

                now = clock_fn()
                remaining = deadline - now
                if remaining <= 0:
                    raise VmError(
                        f"Timed out after {clean_timeout:.0f}s waiting for EACS first-boot reset "
                        f"on VM '{clean_name}' (attempt {attempt}/{clean_attempts})",
                        hint="Inspect logs/serial.log and logs/qemu.log or increase --timeout.",
                    )

                sleep_fn(min(clean_poll, remaining))
        except BaseException:
            if vm_started or (not was_already_running and vm_manager.last_start_invoked):
                with contextlib.suppress(VmError):
                    vm_manager.stop_vm(clean_name, force=True)
            raise

        _stop_after_reset(vm_manager, clean_name, reset_reason, vm_dir)

        if clock_fn() >= deadline:
            raise VmError(
                f"Timed out after {clean_timeout:.0f}s before finishing EACS on VM '{clean_name}' "
                f"(attempt {attempt}/{clean_attempts})",
                hint="Increase --timeout or run 'simbox vm finish-eacs' manually.",
            )

        eacs_res = vm_manager.finish_eacs(clean_name)
        if eacs_res.completed:
            snapshot_taken = False
            if take_snapshots and not _snapshot_exists(vm_manager, clean_name, "post-eacs"):
                vm_manager.snapshot_take(clean_name, "post-eacs")
                snapshot_taken = True

            elapsed = round(max(0.0, clock_fn() - start_clock), 3)
            snap_note = " (snapshot 'post-eacs' ready)" if snapshot_taken else ""
            return EacsMonitorResult(
                vm_name=clean_name,
                attempts=attempt,
                completed=True,
                snapshot_taken=snapshot_taken,
                elapsed_seconds=elapsed,
                serial_tail=last_serial_tail,
                message=(
                    f"EACS first-boot completed for VM '{clean_name}' on attempt "
                    f"{attempt}/{clean_attempts} (reset trigger: {reset_reason}){snap_note}."
                ),
            )

        if eacs_res.needs_another_boot:
            if attempt < clean_attempts:
                continue
            raise VmError(
                f"EACS first-boot still requested another boot for VM '{clean_name}' "
                f"after {clean_attempts} attempt(s): {eacs_res.message}",
                hint="Increase --max-attempts or inspect logs/serial.log.",
            )

        raise VmError(
            f"reims-restore finish-eacs did not complete for VM '{clean_name}': {eacs_res.message}",
            hint="Inspect logs/serial.log or restore the 'post-restore' snapshot.",
        )

    raise VmError(
        f"EACS first-boot did not complete for VM '{clean_name}' after {clean_attempts} attempt(s)"
    )
