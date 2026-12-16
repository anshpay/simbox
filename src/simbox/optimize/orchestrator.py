"""Discrete host & guest VM optimization pipeline orchestrated by optimize_vm."""

from __future__ import annotations

import os
import platform
import shutil
import stat
import subprocess
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.core.fs import (
    MAX_TOML_BYTES,
    read_bounded_regular_bytes,
    vm_config_lock,
    vm_lifecycle_lock,
)
from simbox.core.host import detect_btrfs_nocomp, read_host_cpuinfo_flags
from simbox.core.validate import (
    MAX_VM_CPUS,
    MAX_VM_MEMORY_GB,
    VALID_DISK_CONTROLLERS,
    validate_bounded_int,
    validate_vm_name,
)
from simbox.errors import DiskSpaceError, VmError
from simbox.iphone import IphoneBridge
from simbox.optimize.guest import parse_guest_optimize_summary, resolve_debloat_script
from simbox.optimize.jemalloc import (
    detect_host_gpu_vendors,
    detect_host_jemalloc,
    is_jemalloc_preload,
)
from simbox.optimize.lock import (
    OPTIMAL_REIMS_VGPU_LOG_LEVEL,
    RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE,
    RECOMMENDED_NVIDIA_SHADER_CACHE_SIZE,
    SAFE_X86_EXTRA_CPU_FLAGS,
    OptimizeReport,
    OptimizeStep,
    PinResult,
    VmManagerProtocol,
)
from simbox.optimize.pinning import pin_vm_threads, resolve_live_vm_pid
from simbox.optimize.storage import (
    detect_path_fstype,
    has_external_disk_snapshots,
    resolve_vm_toml_file_path,
    set_btrfs_compression_none,
)
from simbox.optimize.toml_config import update_vm_toml_cpu_flags, update_vm_toml_extra_env
from simbox.ssh import GuestSshClient

if TYPE_CHECKING:
    from simbox.ssh import SshConfig

_BYTES_PER_GIB = 1024**3


@dataclass(frozen=True)
class _VmOptimizeContext:
    clean_name: str
    vm_dir: Path
    resolved_vm_dir: Path
    toml_path: Path
    doc: dict[str, Any]
    profile: str
    disk_path: Path | None
    aux_path: Path | None
    aux_is_relative: bool
    cur_log_level: Any
    extra_env_tbl: dict[str, Any]
    cur_shader_cache: Any
    running: bool


def _validate_optimize_args(
    name: str,
    *,
    cpus: int | None,
    memory_gb: int | None,
    disk_controller: str | None,
    enable_jemalloc: bool,
    disable_legacy_hda: bool,
    guest: bool,
    minimal_ui: bool,
    sim_tune: bool,
) -> str:
    clean_name = validate_vm_name(name)
    if not isinstance(enable_jemalloc, bool):
        raise VmError(f"enable_jemalloc must be a bool, got {type(enable_jemalloc).__name__}")
    if not isinstance(disable_legacy_hda, bool):
        raise VmError(f"disable_legacy_hda must be a bool, got {type(disable_legacy_hda).__name__}")
    if cpus is not None:
        validate_bounded_int(cpus, "cpus", minimum=1, maximum=MAX_VM_CPUS)
    if memory_gb is not None:
        validate_bounded_int(memory_gb, "memory_gb", minimum=1, maximum=MAX_VM_MEMORY_GB)
    if disk_controller is not None and (
        not isinstance(disk_controller, str) or disk_controller not in VALID_DISK_CONTROLLERS
    ):
        raise VmError(
            f"Invalid disk_controller {disk_controller!r}; "
            f"expected one of {sorted(VALID_DISK_CONTROLLERS)}"
        )
    if not guest:
        guest_only_opts: list[str] = []
        if minimal_ui:
            guest_only_opts.append("--minimal-ui")
        if not sim_tune:
            guest_only_opts.append("--no-sim-tune")
        if guest_only_opts:
            raise VmError(
                f"{', '.join(guest_only_opts)} can only be used with --guest",
                hint="Pass --guest to apply macOS guest optimization options.",
            )
    return clean_name


def _load_vm_optimize_context(
    vm_manager: VmManagerProtocol,
    clean_name: str,
    *,
    cpus: int | None,
    memory_gb: int | None,
    disk_controller: str | None,
    defrag: bool,
    live_only: bool,
    guest: bool,
    ssh_config: SshConfig | None,
    proc_root: Path,
) -> _VmOptimizeContext:
    vm_dir = vm_manager.vm_dir(clean_name)
    toml_path = vm_dir / "vm.toml"
    if not vm_dir.is_dir() or not toml_path.is_file():
        raise VmError(
            f"VM directory or vm.toml not found for {clean_name!r}: {vm_dir}",
            hint=f"Verify VM {clean_name!r} exists with 'simbox vm list'.",
        )

    try:
        raw_toml = read_bounded_regular_bytes(toml_path, MAX_TOML_BYTES).decode("utf-8")
        doc = tomllib.loads(raw_toml)
    except (
        OSError,
        tomllib.TOMLDecodeError,
        UnicodeDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        raise VmError(f"Failed to read or parse {toml_path}: {exc}") from exc

    profile = str(doc.get("profile") or "unknown")
    try:
        resolved_vm_dir = vm_dir.resolve()
    except (OSError, RuntimeError) as exc:
        raise VmError(f"Cannot resolve VM directory {vm_dir}: {exc}") from exc
    disk_path, _ = resolve_vm_toml_file_path(
        doc.get("disk"), vm_dir, resolved_vm_dir, toml_path, "disk"
    )

    aux_path: Path | None = None
    aux_is_relative = False
    if profile == "vmapple-arm64":
        raw_vmapple = doc.get("vmapple")
        vmapple_tbl: dict[str, Any] = raw_vmapple if isinstance(raw_vmapple, dict) else {}
        aux_path, aux_is_relative = resolve_vm_toml_file_path(
            vmapple_tbl.get("aux"), vm_dir, resolved_vm_dir, toml_path, "aux"
        )

    raw_logs = doc.get("logs")
    logs_tbl: dict[str, Any] = raw_logs if isinstance(raw_logs, dict) else {}
    cur_log_level = logs_tbl.get("level")
    raw_extra_env = doc.get("extra_env")
    extra_env_tbl: dict[str, Any] = raw_extra_env if isinstance(raw_extra_env, dict) else {}
    cur_shader_cache = extra_env_tbl.get("MESA_SHADER_CACHE_MAX_SIZE")

    running = resolve_live_vm_pid(vm_dir, proc_root=proc_root) is not None

    offline_flags: list[str] = []
    if defrag:
        offline_flags.append("--defrag")
    if cpus is not None:
        offline_flags.append("--cpus")
    if memory_gb is not None:
        offline_flags.append("--memory")
    if disk_controller is not None:
        offline_flags.append("--disk-controller")

    if offline_flags and live_only:
        raise VmError(
            f"Cannot combine {', '.join(offline_flags)} with --live-only",
            hint="Omit --live-only while the VM is stopped to apply offline configuration changes.",
        )
    if disk_controller is not None and profile != "q35-x86_64":
        raise VmError(
            f"--disk-controller is only supported for q35-x86_64 VMs "
            f"(VM {clean_name!r} uses profile {profile!r})"
        )
    if offline_flags and running:
        raise VmError(
            f"Cannot apply {', '.join(offline_flags)} while VM {clean_name!r} is running",
            hint=(
                f"Stop the VM first ('simbox vm stop {clean_name}') or run with "
                "--live-only for live-safe optimizations."
            ),
        )
    if guest:
        if not running:
            raise VmError(
                f"--guest optimization requires VM {clean_name!r} to be running",
                hint=(
                    f"Start the VM first ('simbox vm start {clean_name}') and re-run with --guest."
                ),
            )
        if ssh_config is None:
            raise VmError("--guest optimization requires an SshConfig")

    return _VmOptimizeContext(
        clean_name=clean_name,
        vm_dir=vm_dir,
        resolved_vm_dir=resolved_vm_dir,
        toml_path=toml_path,
        doc=doc,
        profile=profile,
        disk_path=disk_path,
        aux_path=aux_path,
        aux_is_relative=aux_is_relative,
        cur_log_level=cur_log_level,
        extra_env_tbl=extra_env_tbl,
        cur_shader_cache=cur_shader_cache,
        running=running,
    )


def _step_btrfs_disk_compression(
    ctx: _VmOptimizeContext,
    mounts_path: Path,
    steps: list[OptimizeStep],
) -> str | None:
    """Step 1: Disable transparent btrfs compression on the main VM disk image."""
    disk_path = ctx.disk_path
    if disk_path is None or not os.path.lexists(disk_path):
        steps.append(
            OptimizeStep(
                name="btrfs_compression",
                status="skipped",
                detail="VM disk image path not found",
            )
        )
        return None

    fstype = detect_path_fstype(disk_path, mounts_path)
    if fstype != "btrfs":
        steps.append(
            OptimizeStep(
                name="btrfs_compression",
                status="skipped",
                detail=f"Filesystem is {fstype or 'unknown'} (not btrfs)",
            )
        )
        return fstype

    nocomp = detect_btrfs_nocomp(disk_path)
    if nocomp is True:
        steps.append(
            OptimizeStep(
                name="btrfs_compression",
                status="already_optimal",
                detail=f"{disk_path.name} already has btrfs compression=none",
            )
        )
    elif nocomp is False:
        set_btrfs_compression_none(disk_path)
        steps.append(
            OptimizeStep(
                name="btrfs_compression",
                status="applied",
                detail=f"Set btrfs compression=none on {disk_path.name}",
            )
        )
    else:
        steps.append(
            OptimizeStep(
                name="btrfs_compression",
                status="skipped",
                detail=f"Could not query btrfs inode flags on {disk_path.name}",
            )
        )
    return fstype


def _step_btrfs_aux_compression(
    ctx: _VmOptimizeContext,
    mounts_path: Path,
    steps: list[OptimizeStep],
    notes: list[str],
) -> None:
    """Step 1b: Disable transparent btrfs compression on vmapple-arm64 aux image(s)."""
    if ctx.profile != "vmapple-arm64" or ctx.aux_path is None:
        return

    aux_path = ctx.aux_path
    aux_applied: list[str] = []
    aux_optimal: list[str] = []
    aux_unverified: list[str] = []
    aux_failed: list[str] = []
    trimmed_deferred: str | None = None

    def _tune_regular_aux(aux_file: Path) -> None:
        if detect_path_fstype(aux_file, mounts_path) != "btrfs":
            return
        aux_nocomp = detect_btrfs_nocomp(aux_file)
        if aux_nocomp is True:
            aux_optimal.append(aux_file.name)
        elif aux_nocomp is False:
            try:
                set_btrfs_compression_none(aux_file)
            except (VmError, OSError) as exc:
                aux_failed.append(f"{aux_file.name} ({exc})")
            else:
                aux_applied.append(aux_file.name)
        else:
            aux_unverified.append(aux_file.name)

    try:
        aux_st = os.lstat(aux_path)
    except OSError:
        aux_st = None
    aux_is_regular = (
        aux_st is not None and not stat.S_ISLNK(aux_st.st_mode) and stat.S_ISREG(aux_st.st_mode)
    )
    if aux_is_regular:
        _tune_regular_aux(aux_path)

    trimmed_candidate = aux_path.with_name(f"{aux_path.name}.trimmed")
    try:
        trimmed_st = os.lstat(trimmed_candidate)
    except FileNotFoundError:
        trimmed_st = None
        aux_backs_regular = aux_is_regular
        if not aux_backs_regular and aux_st is not None and stat.S_ISLNK(aux_st.st_mode):
            try:
                aux_target_st = os.stat(aux_path)
            except OSError:
                aux_target_st = None
            aux_backs_regular = aux_target_st is not None and stat.S_ISREG(aux_target_st.st_mode)
        if (
            aux_backs_regular
            and detect_path_fstype(trimmed_candidate.parent, mounts_path) == "btrfs"
        ):
            trimmed_deferred = trimmed_candidate.name
    except OSError as exc:
        trimmed_st = None
        aux_failed.append(f"{trimmed_candidate.name} ({exc})")

    if trimmed_st is not None:
        _tune_trimmed_aux_candidate(
            ctx=ctx,
            trimmed_candidate=trimmed_candidate,
            trimmed_st=trimmed_st,
            tune_fn=_tune_regular_aux,
            aux_failed=aux_failed,
        )

    deferred_suffix = (
        f" ({trimmed_deferred} not yet created; rerun after first start)"
        if trimmed_deferred is not None
        else ""
    )

    if aux_failed:
        detail_parts = [f"Failed to set btrfs compression=none on {', '.join(aux_failed)}"]
        if aux_applied:
            detail_parts.append(f"applied: {', '.join(aux_applied)}")
        if aux_optimal:
            detail_parts.append(f"already optimal: {', '.join(aux_optimal)}")
        if aux_unverified:
            detail_parts.append(f"unverified: {', '.join(aux_unverified)}")
        steps.append(
            OptimizeStep(
                name="btrfs_aux_compression",
                status="failed",
                detail="; ".join(detail_parts) + deferred_suffix,
            )
        )
        notes.append(
            f"Failed to disable btrfs compression on auxiliary image(s): {', '.join(aux_failed)}"
        )
    elif aux_applied:
        detail_parts = [f"Set btrfs compression=none on {', '.join(aux_applied)}"]
        if aux_optimal:
            detail_parts.append(f"already optimal: {', '.join(aux_optimal)}")
        if aux_unverified:
            detail_parts.append(f"unverified: {', '.join(aux_unverified)}")
        steps.append(
            OptimizeStep(
                name="btrfs_aux_compression",
                status="applied",
                detail="; ".join(detail_parts) + deferred_suffix,
            )
        )
    elif aux_optimal and not aux_unverified:
        steps.append(
            OptimizeStep(
                name="btrfs_aux_compression",
                status="already_optimal",
                detail=(
                    f"{', '.join(aux_optimal)} already has btrfs compression=none" + deferred_suffix
                ),
            )
        )
    elif aux_optimal or aux_unverified:
        detail_parts = []
        if aux_optimal:
            detail_parts.append(f"{', '.join(aux_optimal)} already has btrfs compression=none")
        if aux_unverified:
            detail_parts.append(f"could not query btrfs inode flags on {', '.join(aux_unverified)}")
        steps.append(
            OptimizeStep(
                name="btrfs_aux_compression",
                status="skipped",
                detail="; ".join(detail_parts) + deferred_suffix,
            )
        )
    elif trimmed_deferred is not None:
        steps.append(
            OptimizeStep(
                name="btrfs_aux_compression",
                status="skipped",
                detail=f"{trimmed_deferred} not yet created; rerun after first start",
            )
        )

    if trimmed_deferred is not None:
        notes.append(
            f"{trimmed_deferred} does not exist yet; run 'simbox vm optimize {ctx.clean_name}' "
            "after first start to apply btrfs compression=none once created."
        )


def _tune_trimmed_aux_candidate(
    *,
    ctx: _VmOptimizeContext,
    trimmed_candidate: Path,
    trimmed_st: os.stat_result,
    tune_fn: Any,
    aux_failed: list[str],
) -> None:
    ancestor_escaped_reason: str | None = None
    if ctx.aux_is_relative:
        try:
            rel_parent_parts = trimmed_candidate.relative_to(ctx.resolved_vm_dir).parent.parts
            cur_ancestor = ctx.resolved_vm_dir
            for part in rel_parent_parts:
                cur_ancestor = cur_ancestor / part
                if not cur_ancestor.resolve(strict=True).is_relative_to(ctx.resolved_vm_dir):
                    ancestor_escaped_reason = (
                        "refusing relative trimmed aux path with ancestor escaping "
                        f"VM directory {ctx.resolved_vm_dir}"
                    )
                    break
        except (OSError, RuntimeError, ValueError) as exc:
            ancestor_escaped_reason = f"cannot resolve path: {exc}"

    if ancestor_escaped_reason is not None:
        aux_failed.append(f"{trimmed_candidate.name} ({ancestor_escaped_reason})")
    elif stat.S_ISLNK(trimmed_st.st_mode):
        if ctx.aux_is_relative:
            try:
                try:
                    resolved_trimmed = trimmed_candidate.resolve(strict=True)
                except FileNotFoundError:
                    resolved_trimmed = trimmed_candidate.resolve(strict=False)
            except (OSError, RuntimeError) as exc:
                aux_failed.append(f"{trimmed_candidate.name} (cannot resolve symlink: {exc})")
            else:
                if (
                    not resolved_trimmed.is_relative_to(ctx.resolved_vm_dir)
                    or resolved_trimmed == ctx.resolved_vm_dir
                ):
                    aux_failed.append(
                        f"{trimmed_candidate.name} "
                        f"(refusing relative trimmed aux path escaping VM directory "
                        f"{ctx.resolved_vm_dir})"
                    )
    elif stat.S_ISREG(trimmed_st.st_mode):
        if ctx.aux_is_relative:
            escaped_reason: str | None = None
            resolved_trimmed_reg: Path | None = None
            try:
                resolved_trimmed_reg = trimmed_candidate.resolve(strict=True)
                if (
                    not resolved_trimmed_reg.is_relative_to(ctx.resolved_vm_dir)
                    or resolved_trimmed_reg == ctx.resolved_vm_dir
                ):
                    escaped_reason = (
                        f"refusing relative trimmed aux path escaping VM directory "
                        f"{ctx.resolved_vm_dir}"
                    )
            except (OSError, RuntimeError, ValueError) as exc:
                escaped_reason = f"cannot resolve path: {exc}"

            if escaped_reason is not None or resolved_trimmed_reg is None:
                aux_failed.append(f"{trimmed_candidate.name} ({escaped_reason or 'invalid path'})")
            else:
                try:
                    final_st = os.lstat(resolved_trimmed_reg)
                except OSError as exc:
                    aux_failed.append(f"{trimmed_candidate.name} ({exc})")
                else:
                    if not stat.S_ISLNK(final_st.st_mode) and stat.S_ISREG(final_st.st_mode):
                        tune_fn(resolved_trimmed_reg)
        else:
            tune_fn(trimmed_candidate)


def _defrag_btrfs_disk(vm_dir: Path, vm_name: str, disk_path: Path, fstype: str | None) -> None:
    """Defragment a stopped VM's btrfs raw disk (caller must hold vm_lifecycle_lock)."""
    if fstype != "btrfs":
        raise VmError(
            f"--defrag is only supported on btrfs filesystems (detected {fstype or 'unknown'})",
            hint="Omit --defrag on non-btrfs volumes.",
        )

    try:
        st = os.lstat(disk_path)
    except OSError as exc:
        raise VmError(f"Cannot inspect disk image {disk_path} for defragmentation: {exc}") from exc

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise VmError(f"Refusing to defragment symlink or non-regular file: {disk_path}")

    try:
        resolved_vm_dir = vm_dir.resolve()
        resolved_disk = disk_path.resolve()
    except (OSError, RuntimeError) as exc:
        raise VmError(f"Cannot resolve disk image {disk_path} for defragmentation: {exc}") from exc

    if not resolved_disk.is_relative_to(resolved_vm_dir):
        raise VmError(
            f"Refusing to defragment disk image outside VM directory {resolved_vm_dir}: "
            f"{disk_path}",
            hint=(
                "Cannot guard external btrfs reflink snapshots for disk images stored outside "
                "the VM directory."
            ),
        )

    if has_external_disk_snapshots(vm_dir):
        raise VmError(
            f"Refusing to defragment {disk_path.name}: VM {vm_name!r} has external btrfs "
            f"reflink snapshots under {vm_dir / 'snapshots'}",
            hint=(
                "Defragmenting a raw disk with btrfs reflink snapshots would unshare extents "
                "and duplicate disk space. Delete external snapshots first or omit --defrag."
            ),
        )

    allocated_size = max(0, int(st.st_blocks) * 512)
    required_bytes = max(2 * _BYTES_PER_GIB, allocated_size + 2 * _BYTES_PER_GIB)
    try:
        usage = shutil.disk_usage(disk_path.parent)
    except OSError as exc:
        raise VmError(
            f"Unable to check free disk space before defragmenting {disk_path}: {exc}"
        ) from exc

    if usage.free < required_bytes:
        avail_gib = usage.free / _BYTES_PER_GIB
        req_gib = required_bytes / _BYTES_PER_GIB
        raise DiskSpaceError(
            f"Insufficient free disk space to defragment {disk_path.name}: "
            f"{avail_gib:.1f} GiB available, need at least {req_gib:.1f} GiB",
            path=disk_path.parent,
            required_bytes=required_bytes,
            available_bytes=usage.free,
            hint="Free up disk space on the btrfs volume before running --defrag.",
        )

    btrfs_bin = shutil.which("btrfs")
    if not btrfs_bin:
        raise VmError(
            "btrfs command not found in PATH",
            hint="Install btrfs-progs (e.g. Arch: sudo pacman -S btrfs-progs).",
        )

    try:
        proc = subprocess.run(
            [btrfs_bin, "filesystem", "defragment", "--", str(disk_path)],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            timeout=600.0,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise VmError(
            f"Timed out defragmenting {disk_path} after 600s",
            hint="Check host storage I/O load and retry.",
        ) from exc
    except OSError as exc:
        raise VmError(f"Failed to execute btrfs defragment for {disk_path}: {exc}") from exc

    if proc.returncode != 0:
        detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise VmError(f"btrfs filesystem defragment failed for {disk_path}: {detail}")


def _step_btrfs_defrag(
    ctx: _VmOptimizeContext,
    *,
    defrag: bool,
    fstype: str | None,
    proc_root: Path,
    steps: list[OptimizeStep],
) -> None:
    """Step 2: Optional stopped-only btrfs defragmentation."""
    if not defrag:
        return
    if ctx.disk_path is None or not os.path.lexists(ctx.disk_path):
        raise VmError(f"Cannot defragment: disk image not found for VM {ctx.clean_name!r}")
    with vm_lifecycle_lock(ctx.vm_dir, action=f"defragment VM {ctx.clean_name!r}"):
        if resolve_live_vm_pid(ctx.vm_dir, proc_root=proc_root) is not None:
            raise VmError(
                f"Refusing to defragment {ctx.disk_path.name}: VM {ctx.clean_name!r} is running",
                hint=(
                    f"Stop the VM first ('simbox vm stop {ctx.clean_name}') "
                    "before running --defrag."
                ),
            )
        _defrag_btrfs_disk(ctx.vm_dir, ctx.clean_name, ctx.disk_path, fstype)
    steps.append(
        OptimizeStep(
            name="btrfs_defrag",
            status="applied",
            detail=f"Defragmented {ctx.disk_path.name} on btrfs",
        )
    )


def _step_stopped_vm_config(
    vm_manager: VmManagerProtocol,
    ctx: _VmOptimizeContext,
    *,
    cpus: int | None,
    memory_gb: int | None,
    disk_controller: str | None,
    live_only: bool,
    cpuid: bool,
    tune_log_level: bool,
    shader_cache: bool,
    enable_jemalloc: bool,
    disable_legacy_hda: bool,
    proc_root: Path,
    cpuinfo_path: Path,
    steps: list[OptimizeStep],
    notes: list[str],
) -> None:
    """Step 3: Stopped-VM reims-ctl settings, x86_64 CPUID flags, jemalloc, and legacy HDA."""
    if ctx.running or live_only:
        reason = "VM is running" if ctx.running else "--live-only requested"
        steps.append(
            OptimizeStep(
                name="vm_settings",
                status="skipped",
                detail=f"Skipped offline reims-ctl settings ({reason})",
            )
        )
        steps.append(
            OptimizeStep(
                name="cpuid_flags",
                status="skipped",
                detail=(
                    f"Skipped offline vm.toml CPUID flag tuning ({reason})"
                    if ctx.profile == "q35-x86_64"
                    else f"x86_64 CPUID flags do not apply to profile {ctx.profile!r}"
                ),
            )
        )
        steps.append(
            OptimizeStep(
                name="jemalloc",
                status="skipped",
                detail=f"Skipped offline vm.toml jemalloc allocator tuning ({reason})",
            )
        )
        steps.append(
            OptimizeStep(
                name="legacy_hda",
                status="skipped",
                detail=(
                    f"Skipped offline vm.toml legacy HDA tuning ({reason})"
                    if ctx.profile == "q35-x86_64"
                    else (
                        f"Legacy HDA opt-out only applies to q35-x86_64 VMs "
                        f"(profile={ctx.profile!r})"
                    )
                ),
            )
        )
        if ctx.running:
            if ctx.profile == "q35-x86_64":
                notes.append(
                    f"Run 'simbox vm optimize {ctx.clean_name}' while stopped to apply offline "
                    "log-level, shader-cache, jemalloc, legacy HDA, and CPUID tuning."
                )
            else:
                notes.append(
                    f"Run 'simbox vm optimize {ctx.clean_name}' while stopped to apply offline "
                    "log-level, shader-cache, and jemalloc tuning."
                )
        return

    with vm_config_lock(ctx.vm_dir, action=f"optimize VM {ctx.clean_name!r}"):
        if resolve_live_vm_pid(ctx.vm_dir, proc_root=proc_root) is not None:
            raise VmError(f"Refusing offline configuration: VM {ctx.clean_name!r} is running")
        _apply_reims_ctl_settings(
            vm_manager,
            ctx,
            cpus=cpus,
            memory_gb=memory_gb,
            disk_controller=disk_controller,
            tune_log_level=tune_log_level,
            shader_cache=shader_cache,
            steps=steps,
        )
        _apply_cpuid_flags_step(ctx, cpuid=cpuid, cpuinfo_path=cpuinfo_path, steps=steps)
        _apply_extra_env_tuning_step(
            ctx,
            enable_jemalloc=enable_jemalloc,
            disable_legacy_hda=disable_legacy_hda,
            steps=steps,
        )


def _apply_reims_ctl_settings(
    vm_manager: VmManagerProtocol,
    ctx: _VmOptimizeContext,
    *,
    cpus: int | None,
    memory_gb: int | None,
    disk_controller: str | None,
    tune_log_level: bool,
    shader_cache: bool,
    steps: list[OptimizeStep],
) -> None:
    cur_log_level = ctx.cur_log_level
    cur_extra_env: dict[str, Any] = ctx.extra_env_tbl
    cur_shader_cache = ctx.cur_shader_cache
    try:
        fresh_toml = read_bounded_regular_bytes(ctx.toml_path, MAX_TOML_BYTES).decode("utf-8")
        fresh_doc = tomllib.loads(fresh_toml)
    except (
        OSError,
        tomllib.TOMLDecodeError,
        UnicodeDecodeError,
        ValueError,
        RecursionError,
    ):
        pass
    else:
        raw_logs = fresh_doc.get("logs")
        logs_tbl: dict[str, Any] = raw_logs if isinstance(raw_logs, dict) else {}
        cur_log_level = logs_tbl.get("level")
        raw_extra_env = fresh_doc.get("extra_env")
        cur_extra_env = raw_extra_env if isinstance(raw_extra_env, dict) else {}
        cur_shader_cache = cur_extra_env.get("MESA_SHADER_CACHE_MAX_SIZE")

    req_log_level = (
        OPTIMAL_REIMS_VGPU_LOG_LEVEL
        if (tune_log_level and cur_log_level != OPTIMAL_REIMS_VGPU_LOG_LEVEL)
        else None
    )
    req_env: dict[str, str] | None = None
    if shader_cache:
        env_updates: dict[str, str] = {}
        if cur_shader_cache != RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE:
            env_updates["MESA_SHADER_CACHE_MAX_SIZE"] = RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE
        if "nvidia" in detect_host_gpu_vendors():
            if cur_extra_env.get("__GL_SHADER_DISK_CACHE") != "1":
                env_updates["__GL_SHADER_DISK_CACHE"] = "1"
            if (
                cur_extra_env.get("__GL_SHADER_DISK_CACHE_SIZE")
                != RECOMMENDED_NVIDIA_SHADER_CACHE_SIZE
            ):
                env_updates["__GL_SHADER_DISK_CACHE_SIZE"] = RECOMMENDED_NVIDIA_SHADER_CACHE_SIZE
        if env_updates:
            req_env = env_updates

    if any(x is not None for x in (cpus, memory_gb, disk_controller, req_log_level, req_env)):
        vm_manager.set_vm_options(
            ctx.clean_name,
            cpus=cpus,
            memory_gb=memory_gb,
            disk_controller=disk_controller,
            log_level=req_log_level,
            env_vars=req_env,
        )
        applied_parts: list[str] = []
        if cpus is not None:
            applied_parts.append(f"cpus={cpus}")
        if memory_gb is not None:
            applied_parts.append(f"memory={memory_gb}G")
        if disk_controller is not None:
            applied_parts.append(f"disk_controller={disk_controller}")
        if req_log_level is not None:
            applied_parts.append("log_level=optimal")
        if req_env is not None:
            applied_parts.extend(f"{k}={v}" for k, v in req_env.items())
        steps.append(
            OptimizeStep(
                name="vm_settings",
                status="applied",
                detail="Applied " + ", ".join(applied_parts),
            )
        )
    elif not tune_log_level and not shader_cache:
        steps.append(
            OptimizeStep(
                name="vm_settings",
                status="skipped",
                detail="No reims-ctl settings requested",
            )
        )
    else:
        optimal_parts: list[str] = []
        if tune_log_level:
            optimal_parts.append("log level")
        if shader_cache:
            optimal_parts.append("shader cache environment")
        detail_subject = " and ".join(optimal_parts).capitalize()
        steps.append(
            OptimizeStep(
                name="vm_settings",
                status="already_optimal",
                detail=f"{detail_subject} already optimal",
            )
        )


def _apply_cpuid_flags_step(
    ctx: _VmOptimizeContext,
    *,
    cpuid: bool,
    cpuinfo_path: Path,
    steps: list[OptimizeStep],
) -> None:
    if not cpuid:
        steps.append(
            OptimizeStep(name="cpuid_flags", status="skipped", detail="Disabled via --no-cpuid")
        )
    elif ctx.profile != "q35-x86_64":
        steps.append(
            OptimizeStep(
                name="cpuid_flags",
                status="skipped",
                detail=f"x86_64 CPUID flags do not apply to profile {ctx.profile!r}",
            )
        )
    elif not isinstance(ctx.doc.get("q35"), dict):
        steps.append(
            OptimizeStep(
                name="cpuid_flags",
                status="skipped",
                detail="No [q35] table found in vm.toml",
            )
        )
    else:
        host_flags = read_host_cpuinfo_flags(cpuinfo_path)
        candidates = [
            qemu_flag
            for host_feat, qemu_flag in SAFE_X86_EXTRA_CPU_FLAGS
            if host_feat in host_flags
        ]
        if not candidates:
            steps.append(
                OptimizeStep(
                    name="cpuid_flags",
                    status="skipped",
                    detail="Host CPU does not advertise additional safe x86_64 flags",
                )
            )
        else:
            changed, added = update_vm_toml_cpu_flags(ctx.vm_dir, candidates)
            if changed:
                steps.append(
                    OptimizeStep(
                        name="cpuid_flags",
                        status="applied",
                        detail=f"Added safe CPUID flags: {', '.join(added)}",
                    )
                )
            else:
                steps.append(
                    OptimizeStep(
                        name="cpuid_flags",
                        status="already_optimal",
                        detail="All host-supported safe x86_64 CPUID flags already present",
                    )
                )


def _apply_extra_env_tuning_step(
    ctx: _VmOptimizeContext,
    *,
    enable_jemalloc: bool,
    disable_legacy_hda: bool,
    steps: list[OptimizeStep],
) -> None:
    jemalloc_path = detect_host_jemalloc() if enable_jemalloc else None
    # The caller holds the lifecycle lock across all offline edits.
    cur_extra_env: dict[str, Any] = ctx.extra_env_tbl
    try:
        fresh_toml = read_bounded_regular_bytes(ctx.toml_path, MAX_TOML_BYTES).decode("utf-8")
        fresh_doc = tomllib.loads(fresh_toml)
        if isinstance(fresh_doc.get("extra_env"), dict):
            cur_extra_env = fresh_doc["extra_env"]
    except (
        OSError,
        tomllib.TOMLDecodeError,
        UnicodeDecodeError,
        ValueError,
        RecursionError,
    ):
        pass

    batched_extra_env: dict[str, str] = {}
    pending_env_steps: list[OptimizeStep] = []

    if not enable_jemalloc:
        pending_env_steps.append(
            OptimizeStep(name="jemalloc", status="skipped", detail="Disabled via --no-jemalloc")
        )
    elif jemalloc_path is None:
        pending_env_steps.append(
            OptimizeStep(
                name="jemalloc",
                status="skipped",
                detail="Host libjemalloc.so.2 not found in trusted system library paths",
            )
        )
    else:
        jemalloc_str = str(jemalloc_path)
        cur_ld_preload = cur_extra_env.get("LD_PRELOAD")
        if cur_ld_preload == jemalloc_str:
            pending_env_steps.append(
                OptimizeStep(
                    name="jemalloc",
                    status="already_optimal",
                    detail=f"LD_PRELOAD already set to {jemalloc_str}",
                )
            )
        elif cur_ld_preload is not None and not is_jemalloc_preload(cur_ld_preload):
            pending_env_steps.append(
                OptimizeStep(
                    name="jemalloc",
                    status="skipped",
                    detail=f"Preserved existing non-jemalloc LD_PRELOAD={cur_ld_preload!r}",
                )
            )
        else:
            batched_extra_env["LD_PRELOAD"] = jemalloc_str
            pending_env_steps.append(
                OptimizeStep(
                    name="jemalloc",
                    status="applied",
                    detail=f"Set LD_PRELOAD={jemalloc_str} in [extra_env]",
                )
            )

    if not disable_legacy_hda:
        pending_env_steps.append(
            OptimizeStep(
                name="legacy_hda",
                status="skipped",
                detail="Preserved via --keep-legacy-hda",
            )
        )
    elif ctx.profile != "q35-x86_64":
        pending_env_steps.append(
            OptimizeStep(
                name="legacy_hda",
                status="skipped",
                detail=(
                    f"Legacy HDA opt-out only applies to q35-x86_64 VMs (profile={ctx.profile!r})"
                ),
            )
        )
    elif cur_extra_env.get("REIMS_NO_LEGACY_HDA") == "1":
        pending_env_steps.append(
            OptimizeStep(
                name="legacy_hda",
                status="already_optimal",
                detail="REIMS_NO_LEGACY_HDA=1 already set (virtio-sound-pci active)",
            )
        )
    else:
        batched_extra_env["REIMS_NO_LEGACY_HDA"] = "1"
        pending_env_steps.append(
            OptimizeStep(
                name="legacy_hda",
                status="applied",
                detail=("Set REIMS_NO_LEGACY_HDA=1 in [extra_env] (virtio-sound-pci preserved)"),
            )
        )

    if batched_extra_env:
        update_vm_toml_extra_env(ctx.vm_dir, batched_extra_env)

    steps.extend(pending_env_steps)


def _step_vcpu_pinning(
    vm_manager: VmManagerProtocol,
    ctx: _VmOptimizeContext,
    *,
    pin: bool,
    sysfs_cpu_root: Path,
    proc_root: Path,
    steps: list[OptimizeStep],
) -> PinResult | None:
    """Step 4: Live 1:1 physical-core vCPU pinning."""
    if ctx.running and pin:
        pin_result = pin_vm_threads(
            vm_manager,
            ctx.clean_name,
            sysfs_cpu_root=sysfs_cpu_root,
            proc_root=proc_root,
        )
        steps.append(
            OptimizeStep(
                name="vcpu_pinning",
                status="applied",
                detail=(
                    f"Pinned {len(pin_result.vcpu_pin_map)} vCPU(s) 1:1 and "
                    f"{pin_result.other_threads_pinned} helper thread(s) to CPUs "
                    f"{list(pin_result.io_cpus)}"
                ),
            )
        )
        return pin_result
    if not pin:
        steps.append(
            OptimizeStep(name="vcpu_pinning", status="skipped", detail="Disabled via --no-pin")
        )
        return None
    steps.append(
        OptimizeStep(
            name="vcpu_pinning",
            status="skipped",
            detail=(
                f"VM is stopped (use 'simbox vm start {ctx.clean_name} --pin' or "
                f"'simbox vm pin {ctx.clean_name}' when running)"
            ),
        )
    )
    return None


def _step_guest_optimize(
    vm_manager: VmManagerProtocol,
    *,
    guest: bool,
    minimal_ui: bool,
    sim_tune: bool,
    ssh_config: SshConfig | None,
    steps: list[OptimizeStep],
) -> None:
    """Step 5: Optional guest macOS + iOS Simulator lossless optimization."""
    if not guest:
        return
    if ssh_config is None:
        raise VmError("--guest optimization requires an SshConfig")
    script_args: list[str] = []
    if minimal_ui:
        script_args.append("--minimal-ui")
    if not sim_tune:
        script_args.append("--no-sim-tune")
    bridge = IphoneBridge(GuestSshClient(ssh_config))
    with resolve_debloat_script(vm_manager) as script_path:
        guest_out = bridge.run_guest_script(script_path, args=script_args)
    guest_status, summary_line = parse_guest_optimize_summary(guest_out)
    steps.append(
        OptimizeStep(
            name="guest_optimize",
            status=guest_status,
            detail=summary_line,
        )
    )


def _step_arm64_tcg_advisory(
    ctx: _VmOptimizeContext,
    *,
    cpus: int | None,
    notes: list[str],
) -> None:
    """Advisory note for ARM64 TCG vCPU over-allocation on non-ARM64 hosts."""
    host_arch = platform.machine().lower()
    if ctx.profile != "vmapple-arm64" or host_arch in {"aarch64", "arm64"}:
        return
    if cpus is not None:
        effective_cpus: int | None = cpus
    else:
        raw_cpus = ctx.doc.get("cpus")
        effective_cpus = (
            raw_cpus if (isinstance(raw_cpus, int) and not isinstance(raw_cpus, bool)) else None
        )
    if effective_cpus is None:
        return
    arch_label = host_arch or "non-arm64"
    if effective_cpus <= 0 or effective_cpus > MAX_VM_CPUS:
        notes.append(
            f"ARM64 TCG on {arch_label} has an out-of-range vCPU count in vm.toml "
            f"(valid range 1..{MAX_VM_CPUS}; run "
            f"'simbox vm optimize {ctx.clean_name} --cpus 4' while stopped)."
        )
    elif effective_cpus > 4:
        notes.append(
            f"ARM64 TCG on {arch_label} is configured with {effective_cpus} vCPUs; "
            ">4 vCPUs causes host APU all-core downclocking and MTTCG contention "
            f"(run 'simbox vm optimize {ctx.clean_name} --cpus 4' while stopped)."
        )


def optimize_vm(
    vm_manager: VmManagerProtocol,
    name: str,
    *,
    cpus: int | None = None,
    memory_gb: int | None = None,
    disk_controller: str | None = None,
    defrag: bool = False,
    live_only: bool = False,
    pin: bool = True,
    cpuid: bool = True,
    tune_log_level: bool = True,
    shader_cache: bool = True,
    enable_jemalloc: bool = True,
    disable_legacy_hda: bool = True,
    guest: bool = False,
    minimal_ui: bool = False,
    sim_tune: bool = True,
    ssh_config: SshConfig | None = None,
    mounts_path: Path = Path("/proc/mounts"),
    cpuinfo_path: Path = Path("/proc/cpuinfo"),
    sysfs_cpu_root: Path = Path("/sys/devices/system/cpu"),
    proc_root: Path = Path("/proc"),
) -> OptimizeReport:
    """Apply lossless host, storage, config, pinning, and optional guest optimizations to a VM."""
    clean_name = _validate_optimize_args(
        name,
        cpus=cpus,
        memory_gb=memory_gb,
        disk_controller=disk_controller,
        enable_jemalloc=enable_jemalloc,
        disable_legacy_hda=disable_legacy_hda,
        guest=guest,
        minimal_ui=minimal_ui,
        sim_tune=sim_tune,
    )
    ctx = _load_vm_optimize_context(
        vm_manager,
        clean_name,
        cpus=cpus,
        memory_gb=memory_gb,
        disk_controller=disk_controller,
        defrag=defrag,
        live_only=live_only,
        guest=guest,
        ssh_config=ssh_config,
        proc_root=proc_root,
    )

    steps: list[OptimizeStep] = []
    notes: list[str] = []

    fstype = _step_btrfs_disk_compression(ctx, mounts_path, steps)
    _step_btrfs_aux_compression(ctx, mounts_path, steps, notes)
    _step_btrfs_defrag(ctx, defrag=defrag, fstype=fstype, proc_root=proc_root, steps=steps)
    _step_stopped_vm_config(
        vm_manager,
        ctx,
        cpus=cpus,
        memory_gb=memory_gb,
        disk_controller=disk_controller,
        live_only=live_only,
        cpuid=cpuid,
        tune_log_level=tune_log_level,
        shader_cache=shader_cache,
        enable_jemalloc=enable_jemalloc,
        disable_legacy_hda=disable_legacy_hda,
        proc_root=proc_root,
        cpuinfo_path=cpuinfo_path,
        steps=steps,
        notes=notes,
    )
    pin_result = _step_vcpu_pinning(
        vm_manager,
        ctx,
        pin=pin,
        sysfs_cpu_root=sysfs_cpu_root,
        proc_root=proc_root,
        steps=steps,
    )
    _step_guest_optimize(
        vm_manager,
        guest=guest,
        minimal_ui=minimal_ui,
        sim_tune=sim_tune,
        ssh_config=ssh_config,
        steps=steps,
    )
    _step_arm64_tcg_advisory(ctx, cpus=cpus, notes=notes)

    return OptimizeReport(
        vm_name=ctx.clean_name,
        vm_dir=ctx.vm_dir,
        profile=ctx.profile,
        running=ctx.running,
        steps=tuple(steps),
        pin_result=pin_result,
        notes=tuple(notes),
    )
