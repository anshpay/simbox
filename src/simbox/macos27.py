from __future__ import annotations

import contextlib
import math
import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from simbox.errors import VmError
from simbox.vm import VmManager, parse_snapshot_list, validate_vm_name

_AMBROSIA_EARLY_CONSOLE_RE = re.compile(r"Ambrosia\s+[^:\r\n]+:\s*early console")
_EACS_BOOT_MARKERS: tuple[str, ...] = (
    "LocalPolicy holds no single policy",
    "can't read the boot objects",
    "boot failed:",
)
_QEMU_SHUTDOWN_TRACE_RE = re.compile(r"(?:^|[\s:])qemu_system_shutdown_request\s+reason=")
_ALREADY_STOPPED_HINTS: tuple[str, ...] = (
    "not running",
    "already stopped",
    "not started",
    "no running",
)
_MAX_LOG_READ_BYTES = 2 * 1024 * 1024  # 2 MiB tail cap
_LOG_FIRST_LINE_CAP = 4096
_SERIAL_TAIL_LINES = 30
_SERIAL_TAIL_CHARS = 2000


@dataclass
class _LogSnapshot:
    inode: int | None
    size: int
    first_line: bytes
    rotated: bool = False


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
) -> tuple[bool, str]:
    """Return (True, reason) once the ARM64 macOS 27 EACS first-boot reset has occurred.

    Never counts bare 'Ambrosia <ver>', which appears twice during a single normal boot.
    """
    if not vm_running:
        return True, "vm_exited"

    if len(_AMBROSIA_EARLY_CONSOLE_RE.findall(serial_text)) >= 2:
        return True, "second_ambrosia_boot"

    for marker in _EACS_BOOT_MARKERS:
        if marker in serial_text:
            return True, "eacs_boot_marker"

    if _QEMU_SHUTDOWN_TRACE_RE.search(_qemu_log_body(qemu_log_text)):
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
        raw_pid = pid_file.read_text(encoding="utf-8").strip()
    except OSError:
        return False

    if not raw_pid:
        return False
    try:
        pid = int(raw_pid)
    except ValueError:
        return False
    if pid <= 0:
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


def _snapshot_log(path: Path) -> _LogSnapshot:
    """Record (inode, size, first_line) before starting a VM so stale logs cannot false-trigger."""
    try:
        with path.open("rb") as fh:
            st = os.fstat(fh.fileno())
            first_line = fh.readline(_LOG_FIRST_LINE_CAP)
        return _LogSnapshot(inode=st.st_ino, size=int(st.st_size), first_line=first_line)
    except OSError:
        return _LogSnapshot(inode=None, size=0, first_line=b"")


def _read_log_since(path: Path, snap: _LogSnapshot) -> str:
    """Read new bytes appended since snap, or from byte 0 if rotated or truncated."""
    try:
        with path.open("rb") as fh:
            st = os.fstat(fh.fileno())
            size = int(st.st_size)
            start_offset = 0
            if not snap.rotated and snap.inode is not None:
                if st.st_ino == snap.inode and size >= snap.size:
                    first_line = fh.readline(_LOG_FIRST_LINE_CAP)
                    if first_line == snap.first_line:
                        start_offset = snap.size
                    else:
                        snap.rotated = True
                else:
                    snap.rotated = True
            unread = size - start_offset
            if unread <= 0:
                return ""
            if unread > _MAX_LOG_READ_BYTES:
                start_offset = size - _MAX_LOG_READ_BYTES
            fh.seek(start_offset)
            data = fh.read(_MAX_LOG_READ_BYTES)
    except OSError:
        return ""
    return data.decode("utf-8", errors="replace")


def _extract_serial_tail(serial_text: str) -> str:
    lines = [line.rstrip("\r") for line in serial_text.splitlines()]
    tail = "\n".join(lines[-_SERIAL_TAIL_LINES:]).strip()
    if len(tail) > _SERIAL_TAIL_CHARS:
        tail = tail[-_SERIAL_TAIL_CHARS:]
    return tail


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
    last_serial_text = ""

    for attempt in range(1, clean_attempts + 1):
        if clock_fn() >= deadline:
            raise VmError(
                f"Timed out after {clean_timeout:.0f}s before starting EACS attempt "
                f"{attempt}/{clean_attempts} for VM '{clean_name}'",
                hint="Increase --timeout or inspect VM serial.log and qemu.log.",
            )

        serial_snap = _snapshot_log(serial_log_path)
        qemu_snap = _snapshot_log(qemu_log_path)
        vm_started = False
        reset_reason = ""
        try:
            vm_manager.start_vm(clean_name, headless=True)
            vm_started = True

            while True:
                last_serial_text = _read_log_since(serial_log_path, serial_snap)
                qemu_text = _read_log_since(qemu_log_path, qemu_snap)
                running = is_vm_process_running(vm_dir)

                detected, reason = detect_eacs_reset(last_serial_text, qemu_text, running)
                if detected:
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
            if vm_started:
                with contextlib.suppress(VmError):
                    vm_manager.stop_vm(clean_name, force=True)
            raise

        _stop_after_reset(vm_manager, clean_name, reset_reason, vm_dir)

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
                serial_tail=_extract_serial_tail(last_serial_text),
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
