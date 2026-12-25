"""VM lifecycle locking, optimization models, constants, and structural protocols."""

from __future__ import annotations

from collections.abc import Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from simbox.core.fs import (
    MAX_TOML_BYTES,
    VM_LIFECYCLE_LOCK_NAME,
    vm_lifecycle_lock,
)
from simbox.core.validate import MAX_VM_CPUS, MAX_VM_MEMORY_GB, VALID_DISK_CONTROLLERS

if TYPE_CHECKING:
    from simbox.paths import SimboxPaths
    from simbox.qmp import QmpClient

OPTIMAL_REIMS_VGPU_LOG_LEVEL = (
    "warn,reims_vgpu_vulkan::rt_platform=info,reims_vgpu_vulkan::device_choice=info"
)
RECOMMENDED_MESA_SHADER_CACHE_MAX_SIZE = "4G"
RECOMMENDED_NVIDIA_SHADER_CACHE_SIZE = "4294967296"
DEFAULT_Q35_CPU_FLAGS = "+ssse3,+sse4.2,+popcnt,+avx,+aes,+xsave,+xsaveopt,check"
SAFE_X86_EXTRA_CPU_FLAGS: tuple[tuple[str, str], ...] = (
    ("clflushopt", "+clflushopt"),
    ("fsrm", "+fsrm"),
    ("rdpid", "+rdpid"),
    ("xsavec", "+xsavec"),
    ("xgetbv1", "+xgetbv1"),
)


class VmManagerProtocol(Protocol):
    """Structural interface to VmManager (avoids circular import with simbox.vm)."""

    paths: SimboxPaths

    def vm_dir(self, name: str) -> Path: ...

    def qmp_session(
        self, name: str, *, timeout: float = ...
    ) -> AbstractContextManager[QmpClient]: ...

    def set_vm_options(
        self,
        name: str,
        *,
        cpus: int | None = None,
        memory_gb: int | None = None,
        disk_controller: str | None = None,
        log_level: str | None = None,
        env_vars: Mapping[str, str] | None = None,
    ) -> Any: ...


@dataclass(frozen=True)
class PinResult:
    """Result of 1:1 physical-core pinning for a live QEMU VM."""

    vm_name: str
    pid: int
    vcpu_pin_map: dict[int, int]
    other_threads_pinned: int
    io_cpus: tuple[int, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "vm_name": self.vm_name,
            "pid": self.pid,
            "vcpu_pin_map": dict(sorted(self.vcpu_pin_map.items())),
            "other_threads_pinned": self.other_threads_pinned,
            "io_cpus": list(self.io_cpus),
        }


@dataclass(frozen=True)
class OptimizeStep:
    """Single optimization step outcome."""

    name: str
    status: str  # "applied", "already_optimal", "skipped", "failed"
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "status": self.status, "detail": self.detail}


@dataclass(frozen=True)
class OptimizeReport:
    """Structured report returned by optimize_vm."""

    vm_name: str
    vm_dir: Path
    profile: str
    running: bool
    steps: tuple[OptimizeStep, ...]
    pin_result: PinResult | None = None
    notes: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not any(step.status == "failed" for step in self.steps)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "vm_name": self.vm_name,
            "vm_dir": str(self.vm_dir),
            "profile": self.profile,
            "running": self.running,
            "steps": [step.to_dict() for step in self.steps],
            "pin_result": self.pin_result.to_dict() if self.pin_result is not None else None,
            "notes": list(self.notes),
        }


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
    "vm_lifecycle_lock",
]
