"""Discrete host & guest VM optimization pipeline orchestrated by optimize_vm."""

from __future__ import annotations

import os
import platform
import shutil
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.core.fs import vm_config_lock, vm_lifecycle_lock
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
    run_btrfs,
    set_btrfs_compression_none,
)
from simbox.optimize.toml_config import (
    read_vm_toml,
    update_vm_toml_cpu_flags,
    update_vm_toml_extra_env,
)
from simbox.ssh import GuestSshClient

if TYPE_CHECKING:
    from simbox.ssh import SshConfig

_BYTES_PER_GIB = 1024**3
_Q35 = "q35-x86_64"
_VMAPPLE = "vmapple-arm64"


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
    running: bool


def _table(doc: Mapping[str, Any], key: str) -> dict[str, Any]:
    value = doc.get(key)
    return value if isinstance(value, dict) else {}


def _validate_optimize_args(
    *,
    cpus: int | None,
    memory_gb: int | None,
    disk_controller: str | None,
    enable_jemalloc: bool,
    disable_legacy_hda: bool,
    guest: bool,
    guest_args: list[str],
) -> None:
    for label, flag in (
        ("enable_jemalloc", enable_jemalloc),
        ("disable_legacy_hda", disable_legacy_hda),
    ):
        if not isinstance(flag, bool):
            raise VmError(f"{label} must be a bool, got {type(flag).__name__}")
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
    if guest_args and not guest:
        raise VmError(
            f"{', '.join(guest_args)} can only be used with --guest",
            hint="Pass --guest to apply macOS guest optimization options.",
        )


def _load_vm_optimize_context(
    vm_manager: VmManagerProtocol, clean_name: str, proc_root: Path
) -> _VmOptimizeContext:
    vm_dir = vm_manager.vm_dir(clean_name)
    toml_path = vm_dir / "vm.toml"
    if not vm_dir.is_dir() or not toml_path.is_file():
        raise VmError(
            f"VM directory or vm.toml not found for {clean_name!r}: {vm_dir}",
            hint=f"Verify VM {clean_name!r} exists with 'simbox vm list'.",
        )
    _, _, doc = read_vm_toml(toml_path)
    profile = str(doc.get("profile") or "unknown")
    try:
        resolved_vm_dir = vm_dir.resolve()
    except (OSError, RuntimeError) as exc:
        raise VmError(f"Cannot resolve VM directory {vm_dir}: {exc}") from exc
    disk_path, _ = resolve_vm_toml_file_path(
        doc.get("disk"), vm_dir, resolved_vm_dir, toml_path, "disk"
    )
    raw_aux = _table(doc, "vmapple").get("aux") if profile == _VMAPPLE else None
    aux_path, aux_is_relative = resolve_vm_toml_file_path(
        raw_aux, vm_dir, resolved_vm_dir, toml_path, "aux"
    )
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
        running=resolve_live_vm_pid(vm_dir, proc_root=proc_root) is not None,
    )


def _check_vm_state(
    ctx: _VmOptimizeContext,
    *,
    offline_flags: list[str],
    disk_controller: str | None,
    live_only: bool,
    guest: bool,
    ssh_config: SshConfig | None,
) -> None:
    """Refuse options that the VM's profile or running state cannot honour."""
    name = ctx.clean_name
    if offline_flags and live_only:
        raise VmError(
            f"Cannot combine {', '.join(offline_flags)} with --live-only",
            hint="Omit --live-only while the VM is stopped to apply offline configuration changes.",
        )
    if disk_controller is not None and ctx.profile != _Q35:
        raise VmError(
            f"--disk-controller is only supported for q35-x86_64 VMs "
            f"(VM {name!r} uses profile {ctx.profile!r})"
        )
    if offline_flags and ctx.running:
        raise VmError(
            f"Cannot apply {', '.join(offline_flags)} while VM {name!r} is running",
            hint=(
                f"Stop the VM first ('simbox vm stop {name}') or run with "
                "--live-only for live-safe optimizations."
            ),
        )
    if guest and not ctx.running:
        raise VmError(
            f"--guest optimization requires VM {name!r} to be running",
            hint=f"Start the VM first ('simbox vm start {name}') and re-run with --guest.",
        )
    if guest and ssh_config is None:
        raise VmError("--guest optimization requires an SshConfig")


def _disk_compression_step(ctx: _VmOptimizeContext, fstype: str | None) -> OptimizeStep:
    """Step 1: Disable transparent btrfs compression on the main VM disk image."""
    disk_path = ctx.disk_path
    if disk_path is None or not os.path.lexists(disk_path):
        status, detail = "skipped", "VM disk image path not found"
    elif fstype != "btrfs":
        status, detail = "skipped", f"Filesystem is {fstype or 'unknown'} (not btrfs)"
    else:
        nocomp = detect_btrfs_nocomp(disk_path)
        if nocomp is True:
            status = "already_optimal"
            detail = f"{disk_path.name} already has btrfs compression=none"
        elif nocomp is False:
            set_btrfs_compression_none(disk_path)
            status, detail = "applied", f"Set btrfs compression=none on {disk_path.name}"
        else:
            status = "skipped"
            detail = f"Could not query btrfs inode flags on {disk_path.name}"
    return OptimizeStep("btrfs_compression", status, detail)


def _mode(path: Path, *, follow_symlinks: bool) -> int:
    try:
        return os.stat(path, follow_symlinks=follow_symlinks).st_mode
    except OSError:
        return 0


def _trimmed_aux_target(ctx: _VmOptimizeContext, trimmed: Path, mode: int) -> Path | None:
    """Return the regular trimmed aux image to tune, refusing a relative one outside the VM."""
    is_link = stat.S_ISLNK(mode)
    if not ctx.aux_is_relative:
        return trimmed if stat.S_ISREG(mode) else None
    root = ctx.resolved_vm_dir
    try:
        ancestor = root
        for part in trimmed.relative_to(root).parent.parts:
            ancestor /= part
            if not ancestor.resolve(strict=True).is_relative_to(root):
                raise VmError(
                    f"refusing relative trimmed aux path with ancestor escaping VM directory {root}"
                )
    except (OSError, RuntimeError, ValueError) as exc:
        raise VmError(f"cannot resolve path: {exc}") from exc
    if not is_link and not stat.S_ISREG(mode):
        return None
    try:
        try:
            resolved = trimmed.resolve(strict=True)
        except FileNotFoundError:
            if not is_link:
                raise
            resolved = trimmed.resolve(strict=False)
    except (OSError, RuntimeError, ValueError) as exc:
        raise VmError(f"cannot resolve {'symlink' if is_link else 'path'}: {exc}") from exc
    if not resolved.is_relative_to(root) or resolved == root:
        raise VmError(f"refusing relative trimmed aux path escaping VM directory {root}")
    return resolved if not is_link and stat.S_ISREG(os.lstat(resolved).st_mode) else None


def _aux_compression_step(
    ctx: _VmOptimizeContext, mounts_path: Path, notes: list[str]
) -> OptimizeStep | None:
    """Step 1b: Disable transparent btrfs compression on vmapple-arm64 aux image(s)."""
    aux_path = ctx.aux_path
    if aux_path is None:
        return None
    applied: list[str] = []
    optimal: list[str] = []
    unverified: list[str] = []
    failed: list[str] = []

    def tune(aux_file: Path) -> None:
        if detect_path_fstype(aux_file, mounts_path) != "btrfs":
            return
        nocomp = detect_btrfs_nocomp(aux_file)
        if nocomp is False:
            try:
                set_btrfs_compression_none(aux_file)
            except (VmError, OSError) as exc:
                failed.append(f"{aux_file.name} ({exc})")
            else:
                applied.append(aux_file.name)
        else:
            (optimal if nocomp is True else unverified).append(aux_file.name)

    if stat.S_ISREG(_mode(aux_path, follow_symlinks=False)):
        tune(aux_path)

    trimmed = aux_path.with_name(f"{aux_path.name}.trimmed")
    deferred = ""
    trimmed_mode = 0
    try:
        trimmed_mode = os.lstat(trimmed).st_mode
    except FileNotFoundError:
        if (
            stat.S_ISREG(_mode(aux_path, follow_symlinks=True))
            and detect_path_fstype(trimmed.parent, mounts_path) == "btrfs"
        ):
            deferred = f"{trimmed.name} not yet created; rerun after first start"
            notes.append(
                f"{trimmed.name} does not exist yet; run 'simbox vm optimize {ctx.clean_name}' "
                "after first start to apply btrfs compression=none once created."
            )
    except OSError as exc:
        failed.append(f"{trimmed.name} ({exc})")
    if trimmed_mode:
        try:
            target = _trimmed_aux_target(ctx, trimmed, trimmed_mode)
        except (VmError, OSError) as exc:
            failed.append(f"{trimmed.name} ({exc})")
        else:
            if target is not None:
                tune(target)

    others = [
        f"{label}: {', '.join(names)}"
        for label, names in (("already optimal", optimal), ("unverified", unverified))
        if names
    ]
    if failed:
        status = "failed"
        if applied:
            others.insert(0, f"applied: {', '.join(applied)}")
        parts = [f"Failed to set btrfs compression=none on {', '.join(failed)}", *others]
        notes.insert(
            0, f"Failed to disable btrfs compression on auxiliary image(s): {', '.join(failed)}"
        )
    elif applied:
        status = "applied"
        parts = [f"Set btrfs compression=none on {', '.join(applied)}", *others]
    else:
        status = "already_optimal" if optimal and not unverified else "skipped"
        parts = []
        if optimal:
            parts.append(f"{', '.join(optimal)} already has btrfs compression=none")
        if unverified:
            parts.append(f"could not query btrfs inode flags on {', '.join(unverified)}")
        if not parts:
            return OptimizeStep("btrfs_aux_compression", status, deferred) if deferred else None
    suffix = f" ({deferred})" if deferred else ""
    return OptimizeStep("btrfs_aux_compression", status, "; ".join(parts) + suffix)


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
    if not stat.S_ISREG(st.st_mode):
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

    required_bytes = st.st_blocks * 512 + 2 * _BYTES_PER_GIB
    try:
        free_bytes = shutil.disk_usage(disk_path.parent).free
    except OSError as exc:
        raise VmError(
            f"Unable to check free disk space before defragmenting {disk_path}: {exc}"
        ) from exc
    if free_bytes < required_bytes:
        raise DiskSpaceError(
            f"Insufficient free disk space to defragment {disk_path.name}: "
            f"{free_bytes / _BYTES_PER_GIB:.1f} GiB available, need at least "
            f"{required_bytes / _BYTES_PER_GIB:.1f} GiB",
            path=disk_path.parent,
            required_bytes=required_bytes,
            available_bytes=free_bytes,
            hint="Free up disk space on the btrfs volume before running --defrag.",
        )
    run_btrfs(
        "filesystem",
        "defragment",
        disk_path,
        timeout=600.0,
        what="btrfs defragment",
        timed_out=f"Timed out defragmenting {disk_path} after 600s",
    )


def _defrag_step(ctx: _VmOptimizeContext, fstype: str | None, proc_root: Path) -> OptimizeStep:
    """Step 2: Optional stopped-only btrfs defragmentation."""
    name, disk_path = ctx.clean_name, ctx.disk_path
    if disk_path is None or not os.path.lexists(disk_path):
        raise VmError(f"Cannot defragment: disk image not found for VM {name!r}")
    with vm_lifecycle_lock(ctx.vm_dir, action=f"defragment VM {name!r}"):
        if resolve_live_vm_pid(ctx.vm_dir, proc_root=proc_root) is not None:
            raise VmError(
                f"Refusing to defragment {disk_path.name}: VM {name!r} is running",
                hint=f"Stop the VM first ('simbox vm stop {name}') before running --defrag.",
            )
        _defrag_btrfs_disk(ctx.vm_dir, name, disk_path, fstype)
    return OptimizeStep("btrfs_defrag", "applied", f"Defragmented {disk_path.name} on btrfs")


def _q35_only_step(ctx: _VmOptimizeContext, name: str) -> OptimizeStep | None:
    """Return the skipped step for a q35-only setting on another profile."""
    if ctx.profile == _Q35:
        return None
    detail = {
        "cpuid_flags": f"x86_64 CPUID flags do not apply to profile {ctx.profile!r}",
        "legacy_hda": (
            f"Legacy HDA opt-out only applies to q35-x86_64 VMs (profile={ctx.profile!r})"
        ),
    }[name]
    return OptimizeStep(name, "skipped", detail)


def _offline_skipped_steps(ctx: _VmOptimizeContext, notes: list[str]) -> list[OptimizeStep]:
    reason = "VM is running" if ctx.running else "--live-only requested"
    if ctx.running:
        tuning = "jemalloc, legacy HDA, and CPUID" if ctx.profile == _Q35 else "and jemalloc"
        notes.append(
            f"Run 'simbox vm optimize {ctx.clean_name}' while stopped to apply offline "
            f"log-level, shader-cache, {tuning} tuning."
        )

    def skipped(name: str, what: str) -> OptimizeStep:
        return OptimizeStep(name, "skipped", f"Skipped offline {what} ({reason})")

    return [
        skipped("vm_settings", "reims-ctl settings"),
        _q35_only_step(ctx, "cpuid_flags") or skipped("cpuid_flags", "vm.toml CPUID flag tuning"),
        skipped("jemalloc", "vm.toml jemalloc allocator tuning"),
        _q35_only_step(ctx, "legacy_hda") or skipped("legacy_hda", "vm.toml legacy HDA tuning"),
    ]


def _current_doc(ctx: _VmOptimizeContext) -> dict[str, Any]:
    """Read vm.toml again under the lock, keeping the first reading if that fails."""
    try:
        return read_vm_toml(ctx.toml_path)[2]
    except VmError:
        return ctx.doc


def _vm_settings_step(
    vm_manager: VmManagerProtocol,
    ctx: _VmOptimizeContext,
    *,
    cpus: int | None,
    memory_gb: int | None,
    disk_controller: str | None,
    tune_log_level: bool,
    shader_cache: bool,
) -> OptimizeStep:
    doc = _current_doc(ctx)
    log_level: str | None = None
    if tune_log_level and _table(doc, "logs").get("level") != OPTIMAL_REIMS_VGPU_LOG_LEVEL:
        log_level = OPTIMAL_REIMS_VGPU_LOG_LEVEL
    env: dict[str, str] = {}
    if shader_cache:
        env["MESA_SHADER_CACHE_MAX_SIZE"] = RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE
        if "nvidia" in detect_host_gpu_vendors():
            env["__GL_SHADER_DISK_CACHE"] = "1"
            env["__GL_SHADER_DISK_CACHE_SIZE"] = RECOMMENDED_NVIDIA_SHADER_CACHE_SIZE
        current = _table(doc, "extra_env")
        env = {key: val for key, val in env.items() if current.get(key) != val}

    changes = [f"{key}={val}" for key, val in env.items()]
    if log_level is not None:
        changes.insert(0, "log_level=optimal")
    if disk_controller is not None:
        changes.insert(0, f"disk_controller={disk_controller}")
    if memory_gb is not None:
        changes.insert(0, f"memory={memory_gb}G")
    if cpus is not None:
        changes.insert(0, f"cpus={cpus}")
    if changes:
        vm_manager.set_vm_options(
            ctx.clean_name,
            cpus=cpus,
            memory_gb=memory_gb,
            disk_controller=disk_controller,
            log_level=log_level,
            env_vars=env or None,
        )
        return OptimizeStep("vm_settings", "applied", "Applied " + ", ".join(changes))
    checked = [
        subject
        for subject, wanted in (
            ("log level", tune_log_level),
            ("shader cache environment", shader_cache),
        )
        if wanted
    ]
    if not checked:
        return OptimizeStep("vm_settings", "skipped", "No reims-ctl settings requested")
    subject = " and ".join(checked).capitalize()
    return OptimizeStep("vm_settings", "already_optimal", f"{subject} already optimal")


def _cpuid_flags_step(ctx: _VmOptimizeContext, cpuid: bool, cpuinfo_path: Path) -> OptimizeStep:
    name = "cpuid_flags"
    if not cpuid:
        return OptimizeStep(name, "skipped", "Disabled via --no-cpuid")
    if not_q35 := _q35_only_step(ctx, name):
        return not_q35
    if not isinstance(ctx.doc.get("q35"), dict):
        return OptimizeStep(name, "skipped", "No [q35] table found in vm.toml")
    host_flags = read_host_cpuinfo_flags(cpuinfo_path)
    candidates = [flag for feature, flag in SAFE_X86_EXTRA_CPU_FLAGS if feature in host_flags]
    if not candidates:
        return OptimizeStep(
            name, "skipped", "Host CPU does not advertise additional safe x86_64 flags"
        )
    changed, added = update_vm_toml_cpu_flags(ctx.vm_dir, candidates)
    if changed:
        return OptimizeStep(name, "applied", f"Added safe CPUID flags: {', '.join(added)}")
    return OptimizeStep(
        name, "already_optimal", "All host-supported safe x86_64 CPUID flags already present"
    )


def _jemalloc_step(enable: bool, env: Mapping[str, Any], updates: dict[str, str]) -> OptimizeStep:
    if not enable:
        return OptimizeStep("jemalloc", "skipped", "Disabled via --no-jemalloc")
    library = detect_host_jemalloc()
    if library is None:
        return OptimizeStep(
            "jemalloc", "skipped", "Host libjemalloc.so.2 not found in trusted system library paths"
        )
    current = env.get("LD_PRELOAD")
    if current == str(library):
        return OptimizeStep("jemalloc", "already_optimal", f"LD_PRELOAD already set to {library}")
    if current is not None and not is_jemalloc_preload(current):
        return OptimizeStep(
            "jemalloc", "skipped", f"Preserved existing non-jemalloc LD_PRELOAD={current!r}"
        )
    updates["LD_PRELOAD"] = str(library)
    return OptimizeStep("jemalloc", "applied", f"Set LD_PRELOAD={library} in [extra_env]")


def _legacy_hda_step(
    ctx: _VmOptimizeContext, disable: bool, env: Mapping[str, Any], updates: dict[str, str]
) -> OptimizeStep:
    name = "legacy_hda"
    if not disable:
        return OptimizeStep(name, "skipped", "Preserved via --keep-legacy-hda")
    if not_q35 := _q35_only_step(ctx, name):
        return not_q35
    if env.get("REIMS_NO_LEGACY_HDA") == "1":
        return OptimizeStep(
            name,
            "already_optimal",
            "REIMS_NO_LEGACY_HDA=1 already set (virtio-sound-pci active)",
        )
    updates["REIMS_NO_LEGACY_HDA"] = "1"
    return OptimizeStep(
        name, "applied", "Set REIMS_NO_LEGACY_HDA=1 in [extra_env] (virtio-sound-pci preserved)"
    )


def _pinning_step(
    vm_manager: VmManagerProtocol,
    ctx: _VmOptimizeContext,
    *,
    pin: bool,
    sysfs_cpu_root: Path,
    proc_root: Path,
) -> tuple[OptimizeStep, PinResult | None]:
    """Step 4: Live 1:1 physical-core vCPU pinning."""
    if not pin:
        return OptimizeStep("vcpu_pinning", "skipped", "Disabled via --no-pin"), None
    if not ctx.running:
        detail = (
            f"VM is stopped (use 'simbox vm start {ctx.clean_name} --pin' or "
            f"'simbox vm pin {ctx.clean_name}' when running)"
        )
        return OptimizeStep("vcpu_pinning", "skipped", detail), None
    result = pin_vm_threads(
        vm_manager, ctx.clean_name, sysfs_cpu_root=sysfs_cpu_root, proc_root=proc_root
    )
    detail = (
        f"Pinned {len(result.vcpu_pin_map)} vCPU(s) 1:1 and "
        f"{result.other_threads_pinned} helper thread(s) to CPUs {list(result.io_cpus)}"
    )
    return OptimizeStep("vcpu_pinning", "applied", detail), result


def _arm64_tcg_advisory(ctx: _VmOptimizeContext, cpus: int | None) -> str | None:
    """Advisory note for ARM64 TCG vCPU over-allocation on non-ARM64 hosts."""
    host_arch = platform.machine().lower()
    if ctx.profile != _VMAPPLE or host_arch in {"aarch64", "arm64"}:
        return None
    count = ctx.doc.get("cpus") if cpus is None else cpus
    if not isinstance(count, int) or isinstance(count, bool):
        return None
    prefix = f"ARM64 TCG on {host_arch or 'non-arm64'}"
    fix = f"run 'simbox vm optimize {ctx.clean_name} --cpus 4' while stopped)."
    if not 0 < count <= MAX_VM_CPUS:
        return (
            f"{prefix} has an out-of-range vCPU count in vm.toml "
            f"(valid range 1..{MAX_VM_CPUS}; {fix}"
        )
    if count > 4:
        return (
            f"{prefix} is configured with {count} vCPUs; "
            f">4 vCPUs causes host APU all-core downclocking and MTTCG contention ({fix}"
        )
    return None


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
    clean_name = validate_vm_name(name)
    guest_args = ["--minimal-ui"] if minimal_ui else []
    if not sim_tune:
        guest_args.append("--no-sim-tune")
    _validate_optimize_args(
        cpus=cpus,
        memory_gb=memory_gb,
        disk_controller=disk_controller,
        enable_jemalloc=enable_jemalloc,
        disable_legacy_hda=disable_legacy_hda,
        guest=guest,
        guest_args=guest_args,
    )
    ctx = _load_vm_optimize_context(vm_manager, clean_name, proc_root)
    offline_flags = [
        flag
        for flag, requested in (
            ("--defrag", defrag),
            ("--cpus", cpus is not None),
            ("--memory", memory_gb is not None),
            ("--disk-controller", disk_controller is not None),
        )
        if requested
    ]
    _check_vm_state(
        ctx,
        offline_flags=offline_flags,
        disk_controller=disk_controller,
        live_only=live_only,
        guest=guest,
        ssh_config=ssh_config,
    )

    notes: list[str] = []
    fstype = None if ctx.disk_path is None else detect_path_fstype(ctx.disk_path, mounts_path)
    steps = [_disk_compression_step(ctx, fstype)]
    if aux_step := _aux_compression_step(ctx, mounts_path, notes):
        steps.append(aux_step)
    if defrag:
        steps.append(_defrag_step(ctx, fstype, proc_root))

    # Step 3: stopped-VM reims-ctl settings, x86_64 CPUID flags, jemalloc, and legacy HDA.
    if ctx.running or live_only:
        steps += _offline_skipped_steps(ctx, notes)
    else:
        with vm_config_lock(ctx.vm_dir, action=f"optimize VM {clean_name!r}"):
            if resolve_live_vm_pid(ctx.vm_dir, proc_root=proc_root) is not None:
                raise VmError(f"Refusing offline configuration: VM {clean_name!r} is running")
            settings = _vm_settings_step(
                vm_manager,
                ctx,
                cpus=cpus,
                memory_gb=memory_gb,
                disk_controller=disk_controller,
                tune_log_level=tune_log_level,
                shader_cache=shader_cache,
            )
            steps += [settings, _cpuid_flags_step(ctx, cpuid, cpuinfo_path)]
            env = _table(_current_doc(ctx), "extra_env")
            updates: dict[str, str] = {}
            steps.append(_jemalloc_step(enable_jemalloc, env, updates))
            steps.append(_legacy_hda_step(ctx, disable_legacy_hda, env, updates))
            if updates:
                update_vm_toml_extra_env(ctx.vm_dir, updates)

    pin_step, pin_result = _pinning_step(
        vm_manager, ctx, pin=pin, sysfs_cpu_root=sysfs_cpu_root, proc_root=proc_root
    )
    steps.append(pin_step)
    if guest and ssh_config is not None:
        # Step 5: optional guest macOS + iOS Simulator lossless optimization.
        bridge = IphoneBridge(GuestSshClient(ssh_config))
        with resolve_debloat_script(vm_manager) as script_path:
            guest_out = bridge.run_guest_script(script_path, args=guest_args)
        steps.append(OptimizeStep("guest_optimize", *parse_guest_optimize_summary(guest_out)))
    if advisory := _arm64_tcg_advisory(ctx, cpus):
        notes.append(advisory)

    return OptimizeReport(
        vm_name=clean_name,
        vm_dir=ctx.vm_dir,
        profile=ctx.profile,
        running=ctx.running,
        steps=tuple(steps),
        pin_result=pin_result,
        notes=tuple(notes),
    )
