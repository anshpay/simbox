"""Host and guest VM optimization pipeline: storage, pinning, TOML, jemalloc, and guest tuning."""

from __future__ import annotations

from simbox.core.host import detect_btrfs_nocomp, read_host_cpuinfo_flags
from simbox.optimize.guest import (
    parse_guest_optimize_summary,
    resolve_debloat_script,
)
from simbox.optimize.jemalloc import (
    detect_host_gpu_vendors,
    detect_host_jemalloc,
    is_jemalloc_preload,
)
from simbox.optimize.lock import (
    DEFAULT_Q35_CPU_FLAGS,
    MAX_TOML_BYTES,
    MAX_VM_CPUS,
    MAX_VM_MEMORY_GB,
    OPTIMAL_REIMS_VGPU_LOG_LEVEL,
    RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE,
    RECOMMENDED_NVIDIA_SHADER_CACHE_SIZE,
    SAFE_X86_EXTRA_CPU_FLAGS,
    VALID_DISK_CONTROLLERS,
    VM_LIFECYCLE_LOCK_NAME,
    OptimizeReport,
    OptimizeStep,
    PinResult,
    VmManagerProtocol,
    vm_lifecycle_lock,
)
from simbox.optimize.orchestrator import optimize_vm
from simbox.optimize.pinning import (
    discover_physical_core_cpus,
    pin_vm_threads,
    resolve_live_vm_pid,
)
from simbox.optimize.storage import (
    detect_path_fstype,
    has_external_disk_snapshots,
    resolve_vm_toml_file_path,
    set_btrfs_compression_none,
)
from simbox.optimize.toml_config import (
    update_vm_toml_cpu_flags,
    update_vm_toml_extra_env,
)

__all__ = [
    "DEFAULT_Q35_CPU_FLAGS",
    "MAX_TOML_BYTES",
    "MAX_VM_CPUS",
    "MAX_VM_MEMORY_GB",
    "OPTIMAL_REIMS_VGPU_LOG_LEVEL",
    "RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE",
    "RECOMMENDED_NVIDIA_SHADER_CACHE_SIZE",
    "SAFE_X86_EXTRA_CPU_FLAGS",
    "VALID_DISK_CONTROLLERS",
    "VM_LIFECYCLE_LOCK_NAME",
    "OptimizeReport",
    "OptimizeStep",
    "PinResult",
    "VmManagerProtocol",
    "detect_btrfs_nocomp",
    "detect_host_gpu_vendors",
    "detect_host_jemalloc",
    "detect_path_fstype",
    "discover_physical_core_cpus",
    "has_external_disk_snapshots",
    "is_jemalloc_preload",
    "optimize_vm",
    "parse_guest_optimize_summary",
    "pin_vm_threads",
    "read_host_cpuinfo_flags",
    "resolve_debloat_script",
    "resolve_live_vm_pid",
    "resolve_vm_toml_file_path",
    "set_btrfs_compression_none",
    "update_vm_toml_cpu_flags",
    "update_vm_toml_extra_env",
    "vm_lifecycle_lock",
]
