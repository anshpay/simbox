"""Host CPU topology discovery, QEMU PID verification, and 1:1 vCPU thread pinning."""

from __future__ import annotations

import contextlib
import errno
import os
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.core.fs import read_bounded_proc_bytes, read_bounded_regular_bytes
from simbox.core.validate import validate_positive_timeout, validate_vm_name
from simbox.errors import VmError
from simbox.optimize.lock import PinResult, VmManagerProtocol

if TYPE_CHECKING:
    from simbox.qmp import QmpClient

_MAX_PID_FILE_BYTES = 64
_MAX_PROC_STAT_BYTES = 64 * 1024
_MAX_CMDLINE_BYTES = 1024 * 1024
_MAX_SYSFS_BYTES = 64
_read_bounded_proc_bytes = read_bounded_proc_bytes
_read_bounded_regular_bytes = read_bounded_regular_bytes
_validate_positive_timeout = validate_positive_timeout


def discover_physical_core_cpus(
    allowed_cpus: set[int] | None = None,
    *,
    sysfs_cpu_root: Path = Path("/sys/devices/system/cpu"),
) -> tuple[list[int], list[int]]:
    """Split allowed logical CPUs into primary physical cores and SMT sibling CPUs."""
    if allowed_cpus is None:
        try:
            allowed: set[int] = set(os.sched_getaffinity(0))
        except (AttributeError, OSError):
            allowed = set(range(os.cpu_count() or 1))
    else:
        allowed = set()
        for cpu in allowed_cpus:
            if isinstance(cpu, bool) or not isinstance(cpu, int) or cpu < 0:
                raise VmError(f"allowed_cpus entries must be integers >= 0, got {cpu!r}")
            allowed.add(cpu)

    sorted_allowed = sorted(allowed)
    if not sorted_allowed:
        return [], []

    groups: dict[tuple[int, int, int], list[int]] = {}
    for cpu_id in sorted_allowed:
        topo_dir = sysfs_cpu_root / f"cpu{cpu_id}" / "topology"
        try:
            pkg_raw = (
                _read_bounded_proc_bytes(topo_dir / "physical_package_id", _MAX_SYSFS_BYTES)
                .decode("utf-8")
                .strip()
            )
            core_raw = (
                _read_bounded_proc_bytes(topo_dir / "core_id", _MAX_SYSFS_BYTES)
                .decode("utf-8")
                .strip()
            )
            pkg_id = int(pkg_raw)
            core_id = int(core_raw)
        except (OSError, UnicodeDecodeError, ValueError):
            return sorted_allowed, []

        die_id = 0
        try:
            die_raw = (
                _read_bounded_proc_bytes(topo_dir / "die_id", _MAX_SYSFS_BYTES)
                .decode("utf-8")
                .strip()
            )
            if die_raw:
                die_id = int(die_raw)
        except (OSError, UnicodeDecodeError, ValueError):
            die_id = 0

        groups.setdefault((pkg_id, die_id, core_id), []).append(cpu_id)

    primary: list[int] = []
    secondary: list[int] = []
    sorted_groups = sorted(
        groups.items(),
        key=lambda item: (item[0][0], item[0][1], item[0][2], item[1][0]),
    )
    for _key, members in sorted_groups:
        members.sort()
        primary.append(members[0])
        secondary.extend(members[1:])
    return primary, secondary


def _arg_references_pidfile(arg: str, pid_strs: set[str]) -> bool:
    for pid_str in pid_strs:
        if (
            arg == pid_str
            or arg.endswith(f"={pid_str}")
            or arg.startswith(f"{pid_str},")
            or f"={pid_str}," in arg
        ):
            return True
    return False


def resolve_live_vm_pid(vm_dir: Path, *, proc_root: Path = Path("/proc")) -> int | None:
    """Return the live QEMU PID for vm_dir if qemu.pid points to a verified live QEMU process."""
    pid_file = vm_dir / "qemu.pid"
    try:
        raw_bytes = _read_bounded_regular_bytes(pid_file, _MAX_PID_FILE_BYTES)
        raw_pid = raw_bytes.decode("ascii").strip()
    except (OSError, UnicodeDecodeError):
        return None

    if not raw_pid or not raw_pid.isdigit():
        return None
    pid = int(raw_pid)
    if not 0 < pid <= 2**31 - 1:
        return None

    if proc_root == Path("/proc"):
        try:
            os.kill(pid, 0)
        except (ProcessLookupError, PermissionError, OSError):
            return None

    stat_path = proc_root / str(pid) / "stat"
    try:
        stat_text = _read_bounded_proc_bytes(stat_path, _MAX_PROC_STAT_BYTES).decode(
            "utf-8", errors="replace"
        )
    except OSError:
        return None
    rparen = stat_text.rfind(")")
    if rparen == -1:
        return None
    after = stat_text[rparen + 1 :].lstrip()
    if not after or after[0] in ("Z", "X"):
        return None

    cmdline_path = proc_root / str(pid) / "cmdline"
    try:
        raw_cmdline = _read_bounded_proc_bytes(cmdline_path, _MAX_CMDLINE_BYTES)
    except OSError:
        return None
    if not raw_cmdline:
        return None

    argv = [part.decode("utf-8", errors="replace") for part in raw_cmdline.split(b"\x00") if part]
    if not argv or "qemu" not in Path(argv[0]).name.lower():
        return None

    pid_strs = {str(pid_file)}
    with contextlib.suppress(OSError, RuntimeError):
        pid_strs.add(str(pid_file.resolve()))
    with contextlib.suppress(OSError, RuntimeError):
        pid_strs.add(str(vm_dir.resolve() / "qemu.pid"))

    if any(_arg_references_pidfile(arg, pid_strs) for arg in argv):
        return pid
    return None


def pin_vm_threads(
    vm_manager: VmManagerProtocol,
    name: str,
    *,
    sysfs_cpu_root: Path = Path("/sys/devices/system/cpu"),
    proc_root: Path = Path("/proc"),
    qmp: QmpClient | None = None,
    qmp_timeout: float | None = None,
) -> PinResult:
    """Pin guest vCPU threads 1:1 to physical host cores and isolate helper threads."""
    clean_name = validate_vm_name(name)
    clean_qmp_timeout = (
        _validate_positive_timeout(qmp_timeout, "qmp_timeout") if qmp_timeout is not None else None
    )
    deadline = time.monotonic() + clean_qmp_timeout if clean_qmp_timeout is not None else None

    def remaining(end: float) -> float:
        budget = end - time.monotonic()
        if budget <= 0:
            raise VmError(f"QMP pinning timed out for VM {clean_name!r}")
        return budget

    vm_dir = vm_manager.vm_dir(clean_name)
    pid = resolve_live_vm_pid(vm_dir, proc_root=proc_root)
    if pid is None:
        raise VmError(
            f"VM {clean_name!r} is not running",
            hint=f"Start the VM first ('simbox vm start {clean_name}') before pinning threads.",
        )

    if qmp is not None:
        prev_timeout = getattr(qmp, "timeout", None)
        restore_timeout = False
        if (
            deadline is not None
            and isinstance(prev_timeout, (int, float))
            and not isinstance(prev_timeout, bool)
        ):
            qmp.timeout = min(float(prev_timeout), remaining(deadline))
            restore_timeout = True
        try:
            cpus_info = qmp.query_cpus()
        finally:
            if restore_timeout and isinstance(prev_timeout, (int, float)):
                qmp.timeout = prev_timeout
    else:
        session_kwargs: dict[str, Any] = {}
        if deadline is not None:
            session_kwargs["timeout"] = remaining(deadline)
        with vm_manager.qmp_session(clean_name, **session_kwargs) as session:
            if deadline is not None:
                session.timeout = min(session.timeout, remaining(deadline))
            cpus_info = session.query_cpus()

    if not cpus_info:
        raise VmError(f"QMP query-cpus-fast returned no guest vCPUs for VM {clean_name!r}")

    sorted_vcpus = sorted(cpus_info, key=lambda entry: int(entry["cpu-index"]))
    vcpu_pairs: list[tuple[int, int]] = []
    for entry in sorted_vcpus:
        cpu_idx = int(entry["cpu-index"])
        tid = entry.get("thread-id")
        if tid is None:
            raise VmError(
                f"QMP query-cpus-fast did not report a thread-id for vCPU {cpu_idx} "
                f"of VM {clean_name!r}"
            )
        vcpu_pairs.append((cpu_idx, int(tid)))

    task_dir = proc_root / str(pid) / "task"
    try:
        task_entries = list(task_dir.iterdir())
    except OSError as exc:
        raise VmError(f"Failed to enumerate QEMU threads under {task_dir}: {exc}") from exc

    # Re-verify PID ownership after QMP query and task enumeration to close TOCTOU windows.
    if resolve_live_vm_pid(vm_dir, proc_root=proc_root) != pid:
        raise VmError(
            f"VM {clean_name!r} PID {pid} exited or changed while preparing vCPU pinning",
            hint=f"Retry 'simbox vm pin {clean_name}' once the VM is stably running.",
        )

    task_tids: set[int] = set()
    for task_entry in task_entries:
        if task_entry.name.isascii() and task_entry.name.isdigit():
            task_tids.add(int(task_entry.name))

    for cpu_idx, tid in vcpu_pairs:
        if tid not in task_tids:
            raise VmError(
                f"QMP reported vCPU {cpu_idx} thread-id {tid} does not belong to "
                f"QEMU PID {pid} of VM {clean_name!r}"
            )

    primary_phys_cpus, secondary_cpus = discover_physical_core_cpus(sysfs_cpu_root=sysfs_cpu_root)
    all_ordered = primary_phys_cpus + secondary_cpus
    if not all_ordered:
        raise VmError("No allowed host CPUs available for thread pinning")

    unique_vcpu_tids = list(dict.fromkeys(tid for _, tid in vcpu_pairs))
    dedicated_pool = (
        primary_phys_cpus if len(unique_vcpu_tids) <= len(primary_phys_cpus) else all_ordered
    )

    vcpu_pin_map: dict[int, int] = {}
    tid_to_cpu: dict[int, int] = {}
    used_vcpu_cpus: set[int] = set()
    next_pool_idx = 0

    for cpu_idx, tid in vcpu_pairs:
        if tid in tid_to_cpu:
            vcpu_pin_map[cpu_idx] = tid_to_cpu[tid]
            continue
        target_cpu = dedicated_pool[next_pool_idx % len(dedicated_pool)]
        next_pool_idx += 1
        try:
            os.sched_setaffinity(tid, {target_cpu})
        except (AttributeError, OSError) as exc:
            raise VmError(
                f"Failed to pin guest vCPU {cpu_idx} (tid={tid}) of VM {clean_name!r} "
                f"to CPU {target_cpu}: {exc}"
            ) from exc
        tid_to_cpu[tid] = target_cpu
        vcpu_pin_map[cpu_idx] = target_cpu
        used_vcpu_cpus.add(target_cpu)

    vcpu_tids = set(tid_to_cpu)
    io_cpus = [c for c in primary_phys_cpus if c not in used_vcpu_cpus]
    if not io_cpus:
        io_cpus = [c for c in all_ordered if c not in used_vcpu_cpus]
    if not io_cpus:
        io_cpus = list(all_ordered)

    io_cpu_set = set(io_cpus)
    other_threads_pinned = 0
    for tid in sorted(task_tids):
        if tid in vcpu_tids:
            continue
        try:
            os.sched_setaffinity(tid, io_cpu_set)
            other_threads_pinned += 1
        except ProcessLookupError:
            continue
        except (AttributeError, OSError) as exc:
            if isinstance(exc, OSError) and exc.errno == errno.ESRCH:
                continue
            raise VmError(
                f"Failed to pin QEMU helper thread tid={tid} of VM {clean_name!r}: {exc}"
            ) from exc

    return PinResult(
        vm_name=clean_name,
        pid=pid,
        vcpu_pin_map=vcpu_pin_map,
        other_threads_pinned=other_threads_pinned,
        io_cpus=tuple(io_cpus),
    )
