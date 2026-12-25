from __future__ import annotations

import contextlib
import os
import platform
import re
import shlex
import shutil
import stat
import subprocess
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from simbox.core.fs import MAX_TOML_BYTES, read_bounded_regular_bytes
from simbox.core.host import (
    detect_btrfs_nocomp,
    is_hardware_vulkan_gpu,
    is_software_vulkan_gpu,
    lookup_mount_fstype,
    parse_mount_fstype,
    parse_mounts_table,
    parse_vulkaninfo_summary,
    read_host_cpuinfo_flags,
)
from simbox.core.validate import MAX_VM_CPUS, validate_vm_name
from simbox.engine import EngineStatus, get_engine_status
from simbox.errors import HostCheckError, SimboxError, VmError
from simbox.paths import (
    REIMS_CTL_CONFIG_DIR_ENV,
    REIMS_CTL_DATA_DIR_ENV,
    SimboxPaths,
    find_engine_tool,
    find_qemu_binary,
    find_reims_ctl,
    reims_config_dir,
    reims_data_dir,
)
from simbox.profiles import (
    Accelerator,
    Architecture,
    VmProfile,
    get_profile,
    recommend_resources,
)

MIN_KERNEL_VERSION: tuple[int, int, int] = (7, 2, 0)
DEFAULT_MIN_FREE_GB = 80
# Checks that only matter for `simbox vm`; simulators run without any of them.
VM_ONLY_CHECKS: frozenset[str] = frozenset(
    {"kernel", "kvm", "host_libs", "engine", "kvm_tuning", "vm_storage", "arm64_tcg"}
)
COW_REFLINK_FSTYPES: frozenset[str] = frozenset({"btrfs", "xfs"})

_DEV_KVM = Path("/dev/kvm")
_DEV_UDMABUF = Path("/dev/udmabuf")
_PROC_CPUINFO = Path("/proc/cpuinfo")
_PROC_MEMINFO = Path("/proc/meminfo")
_PROC_MOUNTS = Path("/proc/mounts")
_PROC_SWAPS = Path("/proc/swaps")
_SYS_MGLRU_MIN_TTL_MS = Path("/sys/kernel/mm/lru_gen/min_ttl_ms")
_SYS_THP_ENABLED = Path("/sys/kernel/mm/transparent_hugepage/enabled")
_SYS_THP_SHMEM_ENABLED = Path("/sys/kernel/mm/transparent_hugepage/shmem_enabled")
_SYS_KVM_HALT_POLL_NS = Path("/sys/module/kvm/parameters/halt_poll_ns")
_SYS_KVM_AMD_AVIC = Path("/sys/module/kvm_amd/parameters/avic")
_SYS_KVM_INTEL_APICV = Path("/sys/module/kvm_intel/parameters/enable_apicv")
_SYS_KVM_INTEL_EPT = Path("/sys/module/kvm_intel/parameters/ept")

_LIB_PACKAGE_HINTS: dict[str, str] = {
    "libglib-2.0.so.0": "glib2",
    "libpixman-1.so.0": "pixman",
    "libSDL3.so.0": "sdl3",
    "libvulkan.so.1": "vulkan-icd-loader",
    "libgnutls.so.30": "gnutls",
    "libslirp.so.0": "libslirp",
    "libusb-1.0.so.0": "libusb",
    "libfdt.so.1": "dtc",
}

REQUIRED_HOST_LIBS: tuple[str, ...] = tuple(_LIB_PACKAGE_HINTS)
_MACHINE_ABI_QUALIFIER: dict[str, str] = {
    "x86_64": "x86-64",
    "amd64": "x86-64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
}

_KERNEL_RE = re.compile(r"^\s*(\d+)\.(\d+)(?:\.(\d+)(?=$|[.\-+_\s])|(?=$|[\-+_\s]))")
_MEMINFO_LINE_RE = re.compile(r"^([A-Za-z0-9_()]+):\s+(\d+)\s*kB\s*$")
_LDCONFIG_LEFT_RE = re.compile(r"^\s*(\S+)\s+\(([^)]*)\)\s*$")
_KIB_PER_GIB = 1024.0 * 1024.0
_BYTES_PER_GIB = 1024.0**3
_MAX_SYSFS_BYTES = 64 * 1024
_MAX_PROC_BYTES = 4 * 1024 * 1024
_REIMS_MAX_SAVE_CPUS = 256


_MAX_TOML_BYTES = MAX_TOML_BYTES
_read_bounded_regular_bytes = read_bounded_regular_bytes
_is_software_vulkan_gpu = is_software_vulkan_gpu


def _read_bounded_text(path: Path, max_bytes: int) -> str:
    with path.open("rb") as fh:
        return fh.read(max_bytes).decode("utf-8")


class Severity(StrEnum):
    OK = "ok"
    WARN = "warn"
    FAIL = "fail"


@dataclass(frozen=True)
class CheckResult:
    """Single host readiness check outcome."""

    name: str
    severity: Severity
    summary: str
    detail: str = ""
    fix_hint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "severity": self.severity.value,
            "summary": self.summary,
            "detail": self.detail,
            "fix_hint": self.fix_hint,
        }


@dataclass(frozen=True)
class HostInfo:
    """Snapshot of detected Linux host hardware and OS capabilities."""

    kernel_release: str
    kernel_version: tuple[int, int, int] | None
    arch: str
    cpu_count: int
    ram_total_gib: float
    swap_total_gib: float
    disk_free_gib: float
    disk_fstype: str | None
    gpus: tuple[dict[str, str], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "kernel_release": self.kernel_release,
            "kernel_version": list(self.kernel_version) if self.kernel_version else None,
            "arch": self.arch,
            "cpu_count": self.cpu_count,
            "ram_total_gib": round(self.ram_total_gib, 2),
            "swap_total_gib": round(self.swap_total_gib, 2),
            "disk_free_gib": round(self.disk_free_gib, 2),
            "disk_fstype": self.disk_fstype,
            "gpus": [dict(gpu) for gpu in self.gpus],
        }


@dataclass(frozen=True)
class DoctorReport:
    """Aggregated host verification report produced by simbox doctor."""

    host: HostInfo
    checks: tuple[CheckResult, ...]
    profile_name: str | None = None

    @property
    def ok(self) -> bool:
        return not any(check.severity is Severity.FAIL for check in self.checks)

    @property
    def has_warnings(self) -> bool:
        return any(check.severity is Severity.WARN for check in self.checks)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "has_warnings": self.has_warnings,
            "profile": self.profile_name,
            "host": self.host.to_dict(),
            "checks": [check.to_dict() for check in self.checks],
        }


def parse_kernel_version(release: str) -> tuple[int, int, int]:
    """Parse a Linux kernel release string (e.g. '7.2.15-4-omarchy') into (major, minor, patch)."""
    match = _KERNEL_RE.match(release)
    if not match:
        raise HostCheckError(f"Unable to parse kernel version from release string: {release!r}")
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3)) if match.group(3) is not None else 0
    return (major, minor, patch)


def parse_meminfo(content: str) -> tuple[float, float]:
    """Parse /proc/meminfo text and return (ram_total_gib, swap_total_gib)."""
    values_kib: dict[str, int] = {}
    for line in content.splitlines():
        match = _MEMINFO_LINE_RE.match(line.strip())
        if match:
            values_kib[match.group(1)] = int(match.group(2))

    if "MemTotal" not in values_kib:
        raise HostCheckError("MemTotal not found in /proc/meminfo content")

    ram_gib = values_kib["MemTotal"] / _KIB_PER_GIB
    swap_gib = values_kib.get("SwapTotal", 0) / _KIB_PER_GIB
    return (ram_gib, swap_gib)


def parse_ldconfig_libs(output: str, *, machine: str | None = None) -> set[str]:
    """Parse `ldconfig -p` output into a set of available 64-bit/native shared library sonames."""
    arch = (machine if machine is not None else platform.machine()).strip().lower()
    required_abi = _MACHINE_ABI_QUALIFIER.get(arch)

    libs: set[str] = set()
    for line in output.splitlines():
        if "=>" not in line:
            continue
        left, right = line.split("=>", 1)
        lib_path = right.strip()
        # Skip 32-bit compatibility directories as defense-in-depth.
        if "/lib32/" in lib_path or "/i386-linux-gnu/" in lib_path:
            continue

        match = _LDCONFIG_LEFT_RE.match(left)
        if match:
            soname = match.group(1)
            abi_tokens = {token.strip().lower() for token in match.group(2).split(",")}
            if required_abi is not None and required_abi not in abi_tokens:
                continue
            libs.add(soname)
            continue

        if required_abi is None:
            tokens = left.strip().split()
            if tokens:
                libs.add(tokens[0])
    return libs


def _nearest_existing_path(path: Path) -> Path:
    candidate = path.expanduser()
    while not candidate.exists() and candidate != candidate.parent:
        candidate = candidate.parent
    return candidate


def _ok(name: str, summary: str, detail: str = "", fix_hint: str = "") -> CheckResult:
    return CheckResult(name, Severity.OK, summary, detail, fix_hint)


def _warn(name: str, summary: str, detail: str = "", fix_hint: str = "") -> CheckResult:
    return CheckResult(name, Severity.WARN, summary, detail, fix_hint)


def _fail(name: str, summary: str, detail: str, fix_hint: str) -> CheckResult:
    return CheckResult(name, Severity.FAIL, summary, detail, fix_hint)


def _check_kernel(release: str) -> tuple[CheckResult, tuple[int, int, int] | None]:
    try:
        version = parse_kernel_version(release)
    except HostCheckError as exc:
        return _fail(
            "kernel",
            f"Could not parse kernel version ({release})",
            str(exc),
            "Verify uname -r reports a valid Linux 7.2+ kernel.",
        ), None

    if version >= MIN_KERNEL_VERSION:
        return _ok(
            "kernel",
            f"Linux {release} (>= 7.2.0)",
            "Meets Linux 7.2+ requirement for reims-vgpu AMD GPU guest-memory safety.",
        ), version

    return _fail(
        "kernel",
        f"Linux {release} is older than required 7.2.0",
        "reims-vgpu requires Linux 7.2+ for safe AMD GPU guest-memory mapping "
        "and udmabuf stability.",
        "Upgrade the host kernel to Linux 7.2 or newer and reboot.",
    ), version


def _check_device_rw(name: str, device_path: Path, fix_hint: str) -> CheckResult:
    if not device_path.exists():
        return _fail(
            name,
            f"{device_path} not found",
            f"Required kernel device {device_path} is missing.",
            fix_hint=fix_hint,
        )
    if not os.access(device_path, os.R_OK | os.W_OK):
        return _fail(
            name,
            f"{device_path} is not readable/writable by current user",
            f"Current user lacks R/W permissions on {device_path}.",
            fix_hint=fix_hint,
        )
    return _ok(name, f"{device_path} available (R/W)")


def check_vulkan() -> tuple[CheckResult, tuple[dict[str, str], ...]]:
    """Run vulkaninfo --summary and classify discovered Vulkan GPUs."""
    return _check_vulkan()


def _check_vulkan() -> tuple[CheckResult, tuple[dict[str, str], ...]]:
    vulkaninfo = shutil.which("vulkaninfo")
    if not vulkaninfo:
        return _fail(
            "vulkan",
            "vulkaninfo not found in PATH",
            "Cannot verify Vulkan GPU acceleration required by reims-vgpu.",
            fix_hint="Install vulkan-tools (Arch: sudo pacman -S vulkan-tools).",
        ), ()

    try:
        proc = subprocess.run(
            [vulkaninfo, "--summary"],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _fail(
            "vulkan",
            "vulkaninfo --summary failed to run",
            str(exc),
            fix_hint="Verify Vulkan ICD drivers are installed and functional.",
        ), ()

    gpus = parse_vulkaninfo_summary(proc.stdout) if proc.returncode == 0 else []
    if not gpus:
        detail = " | ".join(proc.stderr.strip().splitlines()[:3])
        if proc.returncode != 0:
            summary = f"vulkaninfo --summary failed (exit {proc.returncode})"
            fallback = f"vulkaninfo exited with status {proc.returncode}."
        else:
            summary = "No Vulkan GPUs detected"
            fallback = "vulkaninfo returned no devices."
        return _fail(
            "vulkan",
            summary,
            detail or fallback,
            "Install Vulkan GPU drivers (e.g. vulkan-radeon / vulkan-intel / nvidia).",
        ), ()

    hw_gpus = [gpu for gpu in gpus if is_hardware_vulkan_gpu(gpu)]
    if hw_gpus:
        primary = next(
            (
                gpu
                for gpu in hw_gpus
                if gpu.get("device_type") == "PHYSICAL_DEVICE_TYPE_DISCRETE_GPU"
            ),
            hw_gpus[0],
        )
        name = primary.get("device_name", "Unknown GPU")
        driver = primary.get("driver_name", "unknown")
        api = primary.get("api_version", "unknown")
        return _ok(
            "vulkan",
            f"{name} ({driver}, Vulkan {api})",
            f"Detected {len(hw_gpus)} hardware Vulkan device(s).",
        ), tuple(gpus)

    sw_gpus = [gpu for gpu in gpus if _is_software_vulkan_gpu(gpu)]
    if sw_gpus:
        names = ", ".join(gpu.get("device_name", "unknown") for gpu in sw_gpus)
        summary = f"Only software Vulkan renderer detected ({names})"
        detail = "Hardware Vulkan GPU acceleration is strongly recommended for Metal vGPU."
    else:
        names = ", ".join(gpu.get("device_name", "").strip() or "unknown" for gpu in gpus)
        summary = f"No recognized hardware Vulkan GPU detected ({names})"
        detail = "Detected Vulkan device(s) did not report a recognized hardware GPU type and name."
    return _warn(
        "vulkan",
        summary,
        detail,
        "Install hardware Vulkan ICD drivers "
        "(e.g. nvidia, vulkan-radeon / mesa-vulkan-drivers, or vulkan-intel).",
    ), tuple(gpus)


def _check_resources(
    cpu_count: int,
    ram_gib: float | None,
    swap_gib: float,
    profile: VmProfile | None,
    *,
    meminfo_error: str | None = None,
) -> CheckResult:
    if ram_gib is None or ram_gib <= 0:
        return _fail(
            "resources",
            "Unable to read host memory from /proc/meminfo",
            meminfo_error or "/proc/meminfo reported 0 GiB RAM.",
            fix_hint="Ensure /proc/meminfo is readable on this Linux host.",
        )

    detail_parts = [f"{cpu_count} vCPUs, {ram_gib:.1f} GiB RAM, {swap_gib:.1f} GiB swap"]
    if profile is not None:
        rec = recommend_resources(profile, cpu_count, ram_gib)
        detail_parts.append(
            f"Recommended for {profile.name}: {rec.cpus} vCPUs / {rec.memory_gb} GiB RAM"
        )
        if rec.notes:
            detail_parts.extend(rec.notes)

    detail = "; ".join(detail_parts)
    resources = f"{cpu_count} CPUs, {ram_gib:.1f} GiB RAM"
    if ram_gib < 6.0 or cpu_count < 2:
        return _fail(
            "resources",
            f"Insufficient host resources ({resources})",
            detail,
            "macOS VMs require at least 2 host CPUs and 8 GiB RAM (16 GiB recommended).",
        )
    if ram_gib < 12.0 or cpu_count < 4:
        return _warn(
            "resources",
            f"Limited host resources ({resources})",
            detail,
            "16 GiB+ RAM and 4+ CPUs are recommended for smooth Xcode & Simulator runs.",
        )
    return _ok("resources", f"{resources}, {swap_gib:.1f} GiB swap", detail)


def _check_disk(paths: SimboxPaths, min_free_gb: int) -> tuple[CheckResult, float, str | None]:
    target = _nearest_existing_path(paths.home)
    try:
        usage = shutil.disk_usage(target)
    except OSError as exc:
        return (
            _fail(
                "disk",
                f"Unable to query disk usage at {target}",
                str(exc),
                fix_hint="Verify SIMBOX_HOME points to an accessible mounted filesystem.",
            ),
            0.0,
            None,
        )

    free_gib = usage.free / _BYTES_PER_GIB

    fstype: str | None = None
    if _PROC_MOUNTS.is_file():
        try:
            fstype = parse_mount_fstype(
                _read_bounded_text(_PROC_MOUNTS, _MAX_PROC_BYTES),
                target.resolve(),
            )
        except (OSError, RuntimeError, UnicodeDecodeError):
            fstype = None

    cow_supported = fstype in COW_REFLINK_FSTYPES
    fs_note = (
        f"{fstype} (CoW reflink snapshots supported)"
        if cow_supported
        else f"{fstype or 'unknown'} (no CoW reflink; full disk copy snapshots)"
    )

    free = f"{free_gib:.1f} GiB free at {target}"
    need = f">= {min_free_gb} GiB"
    detail = f"Filesystem: {fs_note}"
    if free_gib >= min_free_gb:
        result = _ok("disk", f"{free} (need {need})", detail)
    elif free_gib >= min_free_gb * 0.5:
        result = _warn(
            "disk",
            f"{free} (recommended {need})",
            detail,
            f"Free up disk space or set SIMBOX_HOME on a volume with {need}.",
        )
    else:
        result = _fail(
            "disk",
            f"Only {free} (need {need})",
            detail,
            f"Free up disk space or set SIMBOX_HOME to a disk with {need} free.",
        )
    return result, free_gib, fstype


def _check_host_libs() -> CheckResult:
    ldconfig = shutil.which("ldconfig") or (
        "/sbin/ldconfig" if Path("/sbin/ldconfig").is_file() else None
    )
    if not ldconfig:
        return _warn(
            "host_libs",
            "ldconfig not found; skipped shared library cache check",
            fix_hint="Verify required QEMU/reims-vgpu shared libraries are installed.",
        )

    try:
        proc = subprocess.run(
            [ldconfig, "-p"],
            capture_output=True,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _warn("host_libs", "ldconfig -p failed", str(exc))

    if proc.returncode != 0:
        detail = (
            proc.stderr.strip()
            or proc.stdout.strip()
            or f"ldconfig -p exited with status {proc.returncode}"
        )
        return _warn(
            "host_libs",
            f"ldconfig -p failed (exit {proc.returncode})",
            detail,
            fix_hint="Verify /etc/ld.so.cache is readable or run 'sudo ldconfig'.",
        )

    available = parse_ldconfig_libs(proc.stdout)
    missing = [lib for lib in REQUIRED_HOST_LIBS if lib not in available]
    if not missing:
        return _ok(
            "host_libs", f"All {len(REQUIRED_HOST_LIBS)} required host shared libraries found"
        )

    pkg_hints = sorted({_LIB_PACKAGE_HINTS[lib] for lib in missing if lib in _LIB_PACKAGE_HINTS})
    return _warn(
        "host_libs",
        f"Missing {len(missing)} host shared lib(s): {', '.join(missing)}",
        (
            f"Found {len(REQUIRED_HOST_LIBS) - len(missing)}/{len(REQUIRED_HOST_LIBS)} "
            "QEMU/reims-vgpu runtime libraries in ldconfig cache."
        ),
        fix_hint=(
            f"Install missing distro packages (e.g. Arch: sudo pacman -S {' '.join(pkg_hints)})."
            if pkg_hints
            else "Install the missing runtime shared libraries."
        ),
    )


class _EngineStatusUnsetType:
    pass


_ENGINE_STATUS_UNSET = _EngineStatusUnsetType()


def _check_engine(
    paths: SimboxPaths,
    profile: VmProfile | None = None,
    *,
    engine_status: EngineStatus | _EngineStatusUnsetType | None = _ENGINE_STATUS_UNSET,
) -> CheckResult:
    def unavailable(detail: str) -> CheckResult:
        return _warn(
            "engine",
            "Could not inspect reims-vgpu engine installation",
            detail,
            fix_hint="Run 'simbox engine status' or check permissions under SIMBOX_HOME.",
        )

    if engine_status is None:
        return unavailable("Engine status lookup failed due to a filesystem or path error.")
    tools = ("reims-vgpu-compile", "reims-restore", "reims-util")
    if isinstance(engine_status, _EngineStatusUnsetType):
        try:
            reims_ctl = find_reims_ctl(paths)
            qemu_x64 = find_qemu_binary("x86_64", paths)
            qemu_arm64 = find_qemu_binary("aarch64", paths)
            companions = {tool: find_engine_tool(tool, paths) for tool in tools}
        except (OSError, ValueError, RuntimeError) as exc:
            return unavailable(f"Engine binary discovery failed: {exc}")
    else:
        reims_ctl = engine_status.reims_ctl
        qemu_x64 = engine_status.qemu_x86_64
        qemu_arm64 = engine_status.qemu_aarch64
        companions = {tool: engine_status.tools.get(tool) for tool in tools}

    if reims_ctl is None:
        return _warn(
            "engine",
            "reims-vgpu engine not installed yet",
            ("reims-ctl was not found in SIMBOX_HOME, ~/.cargo/bin, /opt/reims-vgpu, or PATH."),
            fix_hint=(
                "Run 'simbox engine install' to download and verify a pinned reims-vgpu release."
            ),
        )

    found_parts = [f"reims-ctl={reims_ctl}"]
    if qemu_x64:
        found_parts.append(f"qemu-x86_64={qemu_x64}")
    if qemu_arm64:
        found_parts.append(f"qemu-aarch64={qemu_arm64}")
    missing_tools = [name for name, path in companions.items() if path is None]

    detail = ", ".join(found_parts)
    missing_qemu = ""
    if profile is None:
        if not qemu_x64 and not qemu_arm64:
            missing_qemu = "no qemu-system binary detected"
    else:
        for arch, binary, suffix in (
            (Architecture.ARM64, qemu_arm64, "aarch64"),
            (Architecture.X86_64, qemu_x64, "x86_64"),
        ):
            if profile.arch is arch and binary is None:
                missing_qemu = f"qemu-system-{suffix} is missing (required for {profile.name})"
    if missing_qemu:
        return _warn(
            "engine",
            f"reims-ctl found, but {missing_qemu}",
            detail,
            "Run 'simbox engine install --force' to install bundled QEMU binaries.",
        )

    if missing_tools:
        return _warn(
            "engine",
            f"reims-vgpu installed; optional tools missing: {', '.join(missing_tools)}",
            detail,
            fix_hint=(
                "Run 'simbox engine status' or 'simbox engine check-libs' to inspect binaries."
            ),
        )

    return _ok("engine", "reims-vgpu engine and QEMU binaries ready", detail)


def _read_optional_sysfs_text(path: Path) -> str | None:
    try:
        return _read_bounded_text(path, _MAX_SYSFS_BYTES).strip()
    except (OSError, UnicodeDecodeError):
        return None


def _parse_bracketed_sysfs_choice(raw: str | None) -> str | None:
    if not raw:
        return None
    match = re.search(r"\[([^\[\]]+)\]", raw)
    if match:
        return match.group(1).strip()
    return raw.strip()


def _check_mglru() -> CheckResult:
    raw = _read_optional_sysfs_text(_SYS_MGLRU_MIN_TTL_MS)
    if raw is None:
        return _ok("mglru", "MGLRU min_ttl_ms not active/applicable")
    try:
        ttl_ms = int(raw)
    except ValueError:
        return _ok("mglru", f"MGLRU min_ttl_ms reported non-integer value ({raw})")
    if ttl_ms <= 0:
        return _ok("mglru", f"MGLRU min_ttl_ms={ttl_ms} (optimal)")
    return _warn(
        "mglru",
        f"MGLRU min_ttl_ms={ttl_ms} (non-zero can throttle VM page reclaim)",
        ("Setting min_ttl_ms=0 prevents MGLRU from stalling reclaim under VM memory pressure."),
        fix_hint="echo 0 | sudo tee /sys/kernel/mm/lru_gen/min_ttl_ms",
    )


def _check_kvm_tuning() -> CheckResult:
    thp_active = _parse_bracketed_sysfs_choice(_read_optional_sysfs_text(_SYS_THP_ENABLED))
    shmem_active = _parse_bracketed_sysfs_choice(_read_optional_sysfs_text(_SYS_THP_SHMEM_ENABLED))
    halt_poll_ns = _read_optional_sysfs_text(_SYS_KVM_HALT_POLL_NS)
    amd_avic = _read_optional_sysfs_text(_SYS_KVM_AMD_AVIC)
    intel_apicv = _read_optional_sysfs_text(_SYS_KVM_INTEL_APICV)
    intel_ept = _read_optional_sysfs_text(_SYS_KVM_INTEL_EPT)

    details: list[str] = []
    if thp_active is not None:
        details.append(f"thp={thp_active}")
    if shmem_active is not None:
        details.append(f"shmem_thp={shmem_active}")
    if halt_poll_ns is not None:
        details.append(f"halt_poll_ns={halt_poll_ns}")
    if amd_avic is not None:
        details.append(f"amd_avic={amd_avic}")
        if amd_avic.strip().upper() in {"N", "0"} and "avic" in read_host_cpuinfo_flags(
            _PROC_CPUINFO
        ):
            details.append(
                "CPU supports AMD AVIC; optional kernel param kvm_amd.avic=1 "
                "can reduce LAPIC VMEXITs"
            )
    if intel_apicv is not None:
        details.append(f"intel_apicv={intel_apicv}")
        if intel_apicv.strip().upper() in {"N", "0"}:
            details.append(
                "Intel APICv is disabled; optional kernel param kvm_intel.enable_apicv=1 "
                "reduces LAPIC VMEXITs on supported VT-x CPUs"
            )
    if intel_ept is not None:
        details.append(f"intel_ept={intel_ept}")

    has_kvm_sysfs = bool(details)

    host_arch = platform.machine().lower()
    kvm_available = halt_poll_ns is not None or _DEV_KVM.exists()
    if platform.system() == "Linux" and host_arch in {"aarch64", "arm64"} and kvm_available:
        details.append("arm64_kvm=native (macos27-arm64 runs at native KVM speed)")

    swaps_text = _read_optional_sysfs_text(_PROC_SWAPS)
    if swaps_text:
        swap_lines = [line for line in swaps_text.splitlines()[1:] if line.strip()]
        has_zram = any(line.split()[0].startswith("/dev/zram") for line in swap_lines)
        if has_zram:
            details.append("zram=active")
        elif swap_lines:
            details.append(
                "zram=inactive (enabling zram improves VM standby compression & multi-device RAM)"
            )

    if thp_active == "never":
        return _warn(
            "kvm_tuning",
            "Transparent HugePages disabled ([never]); KVM TLB performance reduced",
            ", ".join(details),
            fix_hint=(
                "Enable madvise/always THP: "
                "echo madvise | sudo tee /sys/kernel/mm/transparent_hugepage/enabled"
            ),
        )

    if not has_kvm_sysfs:
        return _ok(
            "kvm_tuning", "KVM sysfs tuning probes unavailable (not applicable)", ", ".join(details)
        )

    thp_desc = thp_active if thp_active is not None else "n/a"
    poll_desc = halt_poll_ns if halt_poll_ns is not None else "n/a"
    return _ok(
        "kvm_tuning",
        f"KVM tuning healthy (THP={thp_desc}, halt_poll_ns={poll_desc})",
        ", ".join(details),
    )


def _format_discovery_error(env_var: str, fallback_label: str, exc: Exception) -> str:
    msg = _error_text(exc)
    if os.environ.get(env_var, "").strip():
        if msg.startswith((f"{env_var}:", f"Invalid {env_var} ")):
            return msg
        return f"{env_var}: {msg}"
    return f"{fallback_label}: {msg}"


def _discovery_fix_hint(discovery_errors: list[str]) -> str:
    failed_env_vars = [
        var
        for var in (REIMS_CTL_CONFIG_DIR_ENV, REIMS_CTL_DATA_DIR_ENV)
        if any(err.startswith((f"{var}:", f"Invalid {var} ")) for err in discovery_errors)
    ]
    if len(failed_env_vars) == 1:
        return f"Fix or unset invalid {failed_env_vars[0]} environment variable"
    if len(failed_env_vars) > 1:
        return f"Fix or unset invalid {' and '.join(failed_env_vars)} environment variables"
    return (
        "Verify HOME, XDG_CONFIG_HOME, XDG_DATA_HOME, vms.toml validity, "
        "vm.toml files, and reims-ctl directory permissions"
    )


def _valid_registry_name(raw_name: object) -> str | None:
    if (
        isinstance(raw_name, str)
        and raw_name.strip()
        and not any(ord(ch) in _CONTROL_ESCAPES for ch in raw_name)
    ):
        return raw_name
    return None


def _error_text(exc: Exception) -> str:
    return _escape_control_chars(str(exc)) or type(exc).__name__


def _registry_entries(
    vms: list[Any],
    candidates: list[tuple[Path, str | None, str | None]],
    report: Callable[[str], None],
) -> None:
    seen: set[str] = set()
    duplicates: set[str] = set()
    for item in vms:
        if not isinstance(item, dict):
            continue
        name = _valid_registry_name(item.get("name"))
        if name is None:
            continue
        if name in seen and name not in duplicates:
            report(f"reims-ctl registry entry '{name}': duplicate VM name")
            duplicates.add(name)
        seen.add(name)

    for index, item in enumerate(vms, 1):
        prefix = f"reims-ctl registry entry #{index}"
        if not isinstance(item, dict):
            report(f"{prefix}: invalid VM table")
            continue
        raw = item.get("name")
        name = _valid_registry_name(raw)
        if name is None:
            report(f"{prefix}: missing or invalid name")
        label = _safe_display_label(raw if isinstance(raw, str) else "", f"entry #{index}")
        prefix = f"reims-ctl registry entry '{label}'"
        directory = item.get("dir")
        if not isinstance(directory, str) or not directory.strip():
            report(f"{prefix}: missing or non-string dir")
            continue
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in directory):
            report(
                f"{prefix} ({_escape_control_chars(directory)}): invalid control character in dir"
            )
            continue
        try:
            path = Path(directory).expanduser()
        except (RuntimeError, ValueError, OSError) as exc:
            report(f"{prefix} ({_escape_control_chars(directory)}): {_error_text(exc)}")
            continue
        candidates.append((path, None if name in duplicates else name, label))


def _collect_reims_vm_dirs(
    errors: list[str] | None = None,
    registered_labels: dict[Path, str] | None = None,
) -> list[tuple[Path, str | None]]:
    """Collect deduplicated reims-ctl VM directories from vms.toml and <reims_data_dir>/vms."""
    candidates: list[tuple[Path, str | None, str | None]] = []

    def report(message: str) -> None:
        if errors is not None:
            errors.append(message)

    try:
        registry_path = reims_config_dir() / "vms.toml"
        if "\x00" in str(registry_path):
            raise ValueError("embedded null byte in path")
    except (ValueError, RuntimeError, OSError) as exc:
        report(_format_discovery_error(REIMS_CTL_CONFIG_DIR_ENV, "reims-ctl config directory", exc))
    else:
        try:
            raw = _read_bounded_regular_bytes(registry_path, _MAX_TOML_BYTES)
            vms = tomllib.loads(raw.decode("utf-8")).get("vm", [])
            if isinstance(vms, list):
                _registry_entries(vms, candidates, report)
            else:
                report(
                    f"reims-ctl registry ({_escape_control_chars(str(registry_path))}): "
                    "invalid 'vm' section (expected list)"
                )
        except FileNotFoundError:
            pass
        except (OSError, ValueError, RecursionError) as exc:
            report(
                f"reims-ctl registry ({_escape_control_chars(str(registry_path))}): "
                f"{_error_text(exc)}"
            )

    try:
        vms_root = reims_data_dir() / "vms"
        if "\x00" in str(vms_root):
            raise ValueError("embedded null byte in path")
        with contextlib.suppress(FileNotFoundError):
            candidates.extend((entry, None, None) for entry in sorted(vms_root.iterdir()))
    except (ValueError, RuntimeError, OSError) as exc:
        report(_format_discovery_error(REIMS_CTL_DATA_DIR_ENV, "reims-ctl data directory", exc))

    deduped: list[tuple[Path, str | None]] = []
    seen_resolved: set[Path] = set()
    for cand_dir, reg_name, reg_label in candidates:
        try:
            resolved = cand_dir.resolve(strict=True)
            st = os.stat(resolved)
        except (OSError, RuntimeError) as exc:
            if reg_label is not None or not isinstance(exc, FileNotFoundError):
                label = f"registry entry '{reg_label}'" if reg_label is not None else "VM directory"
                report(
                    f"reims-ctl {label} ({_escape_control_chars(str(cand_dir))}): "
                    f"{_error_text(exc)}"
                )
            continue
        if not stat.S_ISDIR(st.st_mode):
            if reg_label is not None:
                report(
                    f"reims-ctl registry entry '{reg_label}' "
                    f"({_escape_control_chars(str(cand_dir))}): not a directory"
                )
            continue
        if resolved in seen_resolved:
            continue
        seen_resolved.add(resolved)
        if registered_labels is not None and reg_label is not None:
            registered_labels[resolved] = reg_label
        deduped.append((resolved, reg_name))
    return deduped


def _load_vm_toml_for_doctor(
    entry: Path,
    reg_name: str | None,
    discovery_errors: list[str],
    *,
    reg_label: str | None = None,
) -> dict[str, Any] | None:
    """Read and parse ``<entry>/vm.toml``, recording failed inspections in ``discovery_errors``."""
    vm_toml = entry / "vm.toml"
    fallback_raw = reg_name if reg_name else (reg_label or "")
    try:
        raw_toml = _read_bounded_regular_bytes(vm_toml, _MAX_TOML_BYTES)
        return tomllib.loads(raw_toml.decode("utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        if reg_name is not None or reg_label is not None or not isinstance(exc, FileNotFoundError):
            vm_label = _safe_display_label(fallback_raw, entry.name)
            discovery_errors.append(
                f"VM '{vm_label}' ({_escape_control_chars(str(vm_toml))}): {_error_text(exc)}"
            )
        return None


def _check_vm_storage() -> CheckResult:
    discovery_errors: list[str] = []
    registered_labels: dict[Path, str] = {}
    vm_dirs = _collect_reims_vm_dirs(discovery_errors, registered_labels)
    if not vm_dirs:
        if discovery_errors:
            return _warn(
                "vm_storage",
                f"VM discovery failed ({'; '.join(discovery_errors)})",
                (
                    "Could not inspect one or more reims-ctl VM locations; "
                    "VM disk inventory may be incomplete."
                ),
                fix_hint=_discovery_fix_hint(discovery_errors),
            )
        return _ok("vm_storage", "No reims-ctl VM disks found yet")

    mounts_text: str | None = None
    if _PROC_MOUNTS.is_file():
        try:
            mounts_text = _read_bounded_text(_PROC_MOUNTS, _MAX_PROC_BYTES)
        except (OSError, UnicodeDecodeError):
            mounts_text = None

    if not mounts_text:
        if discovery_errors:
            return _warn(
                "vm_storage",
                (
                    "Mount table unavailable; VM discovery incomplete "
                    f"({'; '.join(discovery_errors)})"
                ),
                (
                    "Skipped btrfs VM disk compression check and could not inspect "
                    "all reims-ctl VM locations."
                ),
                fix_hint=_discovery_fix_hint(discovery_errors),
            )
        return _ok("vm_storage", "Mount table unavailable; skipped btrfs VM disk compression check")

    mounts_table = parse_mounts_table(mounts_text)
    unoptimized: list[tuple[str, str | None]] = []
    unverified_btrfs: list[tuple[str, str | None]] = []
    confirmed_nocomp = 0

    for entry, reg_name in vm_dirs:
        doc = _load_vm_toml_for_doctor(
            entry, reg_name, discovery_errors, reg_label=registered_labels.get(entry)
        )
        if doc is None:
            continue

        raw_disk = doc.get("disk")
        if not isinstance(raw_disk, str) or not raw_disk.strip():
            continue
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_disk):
            continue
        disk_p = Path(raw_disk)
        if not disk_p.is_absolute() and ".." in disk_p.parts:
            continue
        disk_path = disk_p if disk_p.is_absolute() else (entry / disk_p)
        try:
            disk_st = os.lstat(disk_path)
        except OSError:
            continue
        if stat.S_ISLNK(disk_st.st_mode) or not stat.S_ISREG(disk_st.st_mode):
            continue

        try:
            resolved_disk = disk_path.resolve()
        except (OSError, RuntimeError):
            continue
        if not disk_p.is_absolute() and not resolved_disk.is_relative_to(entry):
            continue

        fstype = lookup_mount_fstype(mounts_table, resolved_disk)
        if fstype != "btrfs":
            continue

        nocomp = detect_btrfs_nocomp(disk_path)
        if nocomp is True:
            confirmed_nocomp += 1
        else:
            vm_name = doc.get("name")
            fallback_label = reg_name if reg_name else entry.name
            vm_label = _safe_display_label(
                vm_name if isinstance(vm_name, str) else "",
                fallback_label,
            )
            if nocomp is False:
                unoptimized.append((vm_label, reg_name))
            else:
                unverified_btrfs.append((vm_label, reg_name))

    if unoptimized or unverified_btrfs:
        unknown = ", ".join(label for label, _ in unverified_btrfs)
        if unoptimized:
            names = ", ".join(label for label, _ in unoptimized)
            summary = f"btrfs compression still enabled on {len(unoptimized)} VM disk(s): {names}"
            detail = (
                "Transparent btrfs compression adds CPU overhead and extent fragmentation to "
                "VM disk images while CoW reflinks remain intact with compression=none."
            )
            if unverified_btrfs:
                detail += (
                    " Additionally, compression flags could not be verified on "
                    f"{len(unverified_btrfs)} btrfs VM disk(s): {unknown}."
                )
            hint = (
                "Run 'simbox vm optimize <registered-vm-name>' or "
                "'btrfs property set -- <disk-image> compression none'"
            )
        else:
            count = len(unverified_btrfs)
            if confirmed_nocomp:
                summary = (
                    f"Confirmed compression=none on {confirmed_nocomp} btrfs VM disk(s); "
                    f"{count} could not be verified"
                )
            else:
                summary = f"Could not verify btrfs compression flags on {count} VM disk(s)"
            detail = (
                f"Unable to read btrfs inode compression flags for: {unknown}. "
                "Check disk file permissions or kernel FS_IOC_GETFLAGS support."
            )
            hint = (
                "Check disk permissions or run 'simbox vm optimize <registered-vm-name>' "
                "/ 'btrfs property set -- <disk-image> compression none'"
            )
        target = _valid_optimize_vm_name((unoptimized or unverified_btrfs)[0][1])
        if target is not None:
            hint = f"simbox vm optimize {shlex.quote(target)}"
        if discovery_errors:
            detail += f" VM discovery was incomplete ({'; '.join(discovery_errors)})."
            hint += f"; {_discovery_fix_hint(discovery_errors)}"
        return _warn("vm_storage", summary, detail, hint)

    if confirmed_nocomp > 0:
        if discovery_errors:
            return _warn(
                "vm_storage",
                (
                    f"Confirmed compression=none on {confirmed_nocomp} btrfs VM disk(s), "
                    "but VM discovery was incomplete"
                ),
                f"VM discovery failed for: {'; '.join(discovery_errors)}.",
                fix_hint=_discovery_fix_hint(discovery_errors),
            )
        return _ok("vm_storage", f"All {confirmed_nocomp} btrfs VM disk(s) have compression=none")

    if discovery_errors:
        return _warn(
            "vm_storage",
            f"VM discovery incomplete ({'; '.join(discovery_errors)})",
            (
                "No btrfs VM disks requiring compression tuning found in accessible "
                "locations, but VM discovery was incomplete."
            ),
            fix_hint=_discovery_fix_hint(discovery_errors),
        )

    return _ok("vm_storage", "No btrfs VM disks requiring compression tuning")


def _read_source_manifest_tb_size(
    paths: SimboxPaths,
    engine_status: EngineStatus | _EngineStatusUnsetType | None = _ENGINE_STATUS_UNSET,
) -> int | None:
    if isinstance(engine_status, _EngineStatusUnsetType):
        try:
            status: EngineStatus | None = get_engine_status(paths)
        except (OSError, ValueError, RuntimeError):
            return None
    else:
        status = engine_status
    if status is None or not status.installed or status.source != "source":
        return None
    tb_size = status.tcg_tb_size_mb
    if isinstance(tb_size, int) and not isinstance(tb_size, bool) and 0 < tb_size <= 1_048_576:
        return tb_size
    return None


def _escape_control_chars(text: str) -> str:
    return text.translate(_CONTROL_ESCAPES)


_CONTROL_ESCAPES = {
    **{i: f"\\x{i:02x}" for i in (*range(32), *range(127, 160))},
    9: "\\t",
    10: "\\n",
    13: "\\r",
    0x2028: "\\u2028",
    0x2029: "\\u2029",
}


def _safe_display_label(raw_label: str, fallback: str) -> str:
    return _escape_control_chars(raw_label.strip() or fallback.strip() or "<unnamed>")


def _valid_optimize_vm_name(reg_name: str | None) -> str | None:
    """Return reg_name if it is a registered name accepted by validate_vm_name(), else None."""
    if reg_name is None:
        return None
    try:
        return validate_vm_name(reg_name)
    except VmError:
        return None


def _check_arm64_tcg(
    paths: SimboxPaths,
    engine_status: EngineStatus | _EngineStatusUnsetType | None = _ENGINE_STATUS_UNSET,
) -> CheckResult:
    discovery_errors: list[str] = []
    registered_labels: dict[Path, str] = {}
    vm_dirs = _collect_reims_vm_dirs(discovery_errors, registered_labels)
    arm64_vms: list[tuple[str, str | None, dict[str, Any]]] = []
    for entry, reg_name in vm_dirs:
        doc = _load_vm_toml_for_doctor(
            entry, reg_name, discovery_errors, reg_label=registered_labels.get(entry)
        )
        if doc is None or doc.get("profile") != "vmapple-arm64":
            continue
        vm_name = doc.get("name")
        fallback_label = reg_name if reg_name else entry.name
        vm_label = _safe_display_label(
            vm_name if isinstance(vm_name, str) else "",
            fallback_label,
        )
        arm64_vms.append((vm_label, reg_name, doc))

    if not arm64_vms:
        if discovery_errors:
            return _warn(
                "arm64_tcg",
                f"VM discovery failed ({'; '.join(discovery_errors)})",
                (
                    "Could not inspect one or more reims-ctl VM locations; "
                    "arm64 vmapple VM inventory may be incomplete."
                ),
                fix_hint=_discovery_fix_hint(discovery_errors),
            )
        return _ok("arm64_tcg", "No arm64 vmapple VMs configured")

    is_arm64 = platform.machine().lower() in {"aarch64", "arm64"}
    resolved_status: EngineStatus | _EngineStatusUnsetType | None = engine_status
    if not is_arm64 and isinstance(resolved_status, _EngineStatusUnsetType):
        try:
            resolved_status = get_engine_status(paths)
        except (OSError, ValueError, RuntimeError):
            resolved_status = None
    tb_size_mb = (
        _read_source_manifest_tb_size(paths, engine_status=resolved_status)
        if not is_arm64
        else None
    )

    disabled: list[str] = []
    bad_table: list[str] = []
    bad_enabled: list[str] = []
    bad_port: list[str] = []
    high: list[str] = []
    outside: list[str] = []
    malformed: list[str] = []
    missing: list[str] = []
    net_target = cpu_target = None
    invalid_net_config = over_save_limit = manual_net = manual_cpu = False
    for label, reg, doc in arm64_vms:
        cpus = doc.get("cpus")
        if "cpus" not in doc:
            missing.append(label)
        elif isinstance(cpus, bool) or not isinstance(cpus, int):
            malformed.append(label)
            cpus = None
        elif not 1 <= cpus <= MAX_VM_CPUS:
            outside.append(f"{label} (out-of-range vCPU count)")
            cpus = None

        network = doc.get("network", {})
        network_valid = isinstance(network, dict)
        if not isinstance(network, dict):
            bad_table.append(label)
        else:
            enabled = network.get("enabled", True)
            port = network.get("ssh_port", 0)
            if not isinstance(enabled, bool):
                network_valid = False
                bad_enabled.append(label)
            if isinstance(port, bool) or not isinstance(port, int) or not 0 <= port <= 65535:
                network_valid = False
                bad_port.append(label)
            if enabled is False:
                disabled.append(label)
                if cpus is None or not network_valid:
                    invalid_net_config = True
                elif cpus > _REIMS_MAX_SAVE_CPUS:
                    over_save_limit = True
                elif reg is None or reg.startswith("-"):
                    manual_net = True
                elif net_target is None:
                    net_target = reg

        if not is_arm64 and cpus is not None and cpus > 4:
            high.append(f"{label} ({cpus} vCPUs)")
            valid_name = _valid_optimize_vm_name(reg) if network_valid else None
            if valid_name is None:
                manual_cpu = True
            elif cpu_target is None:
                cpu_target = valid_name

    summaries = [
        f"{issue} on {', '.join(labels)}"
        for issue, labels in (
            ("network.enabled=false", disabled),
            ("malformed [network] table", bad_table),
            ("malformed network.enabled setting", bad_enabled),
            ("malformed network.ssh_port setting", bad_port),
            ("cpus > 4", high),
            ("invalid cpus", outside),
            ("malformed cpus setting", malformed),
            ("missing cpus setting", missing),
        )
        if labels
    ]
    if summaries:
        details: list[str] = []
        hints: list[str] = []
        net_setting = "[network] enabled = true in the VM's vm.toml"
        if disabled:
            if isinstance(resolved_status, _EngineStatusUnsetType):
                try:
                    ctl = find_reims_ctl(paths)
                except (OSError, ValueError, RuntimeError):
                    ctl = None
            else:
                ctl = resolved_status.reims_ctl if resolved_status is not None else None
            details.append(
                "Disabling networking on vmapple-arm64 shifts reims-graphics-pci from "
                "PCI slot 00:05.0 to 00:04.0 and can hang macOS 27 boot at 50%."
            )
            if ctl is not None and net_target is not None:
                command = f"{shlex.quote(str(ctl))} set {shlex.quote(net_target)} --network true"
                hints.append(f"Run `{command}` or set [network] enabled = true in vm.toml")
            if invalid_net_config:
                hints.append(f"Fix invalid/missing fields and set {net_setting}")
            if over_save_limit:
                limit = (
                    str(_REIMS_MAX_SAVE_CPUS)
                    if is_arm64
                    else f"4 (max {_REIMS_MAX_SAVE_CPUS} for reims-ctl)"
                )
                hints.append(f"Set cpus <= {limit} and {net_setting}")
            elif not invalid_net_config:
                if ctl is None:
                    hints.append(
                        f"Install the engine ('simbox engine install') or set {net_setting}"
                    )
                elif manual_net:
                    hints.append(f"Set {net_setting}")
        if bad_table or bad_enabled:
            details.append("Configured [network] must be a table with boolean enabled = true.")
            hints.append(f"Set {net_setting}")
        if bad_port:
            details.append("Configured network.ssh_port must be an integer between 0 and 65535.")
            hints.append(
                "Fix invalid network.ssh_port (0-65535) in the VM's vm.toml "
                "before running reims-ctl"
            )
        if high:
            details.append(
                ">4 vCPUs under ARM64 TCG causes >2x slower boot due to host APU "
                "all-core downclocking and MTTCG contention."
            )
            if cpu_target is not None:
                command = f"simbox vm optimize {shlex.quote(cpu_target)} --cpus 4"
                hints.append(f"Run `{command}` or set cpus = 4 in vm.toml")
        if outside:
            details.append(f"Configured vCPU count must be between 1 and {MAX_VM_CPUS}.")
        if malformed:
            details.append(f"Configured cpus must be an integer between 1 and {MAX_VM_CPUS}.")
        if missing:
            details.append(
                f"reims-ctl requires an explicit cpus setting between 1 and {MAX_VM_CPUS}."
            )
        if manual_cpu or outside or malformed or missing:
            hints.append("Set cpus = 4 in the VM's vm.toml")
        if tb_size_mb is not None:
            details.append(f"Source build configured with tb-size={tb_size_mb}.")
        if discovery_errors:
            details.append(f"VM discovery was incomplete ({'; '.join(discovery_errors)}).")
            hints.append(_discovery_fix_hint(discovery_errors))
        mode = "vmapple" if is_arm64 else "TCG"
        return _warn(
            "arm64_tcg",
            f"ARM64 {mode} issue(s): {'; '.join(summaries)}",
            " ".join(details),
            fix_hint="; ".join(dict.fromkeys(hints)),
        )

    tb_suffix = f", source build tb-size={tb_size_mb}" if tb_size_mb is not None else ""
    if discovery_errors:
        return _warn(
            "arm64_tcg",
            (
                f"{len(arm64_vms)} discovered arm64 vmapple VM(s) healthy{tb_suffix}, "
                "but VM discovery was incomplete"
            ),
            f"VM discovery failed for: {'; '.join(discovery_errors)}.",
            fix_hint=_discovery_fix_hint(discovery_errors),
        )

    if not is_arm64:
        return _ok(
            "arm64_tcg",
            (
                f"{len(arm64_vms)} arm64 vmapple VM(s) healthy "
                f"(<=4 vCPUs, network enabled{tb_suffix})"
            ),
        )
    return _ok("arm64_tcg", f"{len(arm64_vms)} arm64 vmapple VM(s) configured (native host)")


def _check_native_ios(
    paths: SimboxPaths,
    gpus: tuple[dict[str, str], ...],
    *,
    udmabuf_ok: bool,
    probe_live: bool = False,
) -> CheckResult:
    """Inspect Linux-native x86sim iOS 27.2 Simulator backend readiness across Intel/AMD/NVIDIA."""
    from simbox.native.installer import get_x86sim_status
    from simbox.native.models import (
        check_x86sim_host_supported,
        classify_gpu_vendor,
        describe_gpu_transport,
    )
    from simbox.native.parsers import probe_x86sim_readiness

    supported, host_note, host_hint = check_x86sim_host_supported()
    if not supported:
        return _ok("native_ios", f"Not applicable on this host ({host_note})", host_hint)

    hw_gpus = [gpu for gpu in gpus if not _is_software_vulkan_gpu(gpu)]
    if hw_gpus:
        primary = hw_gpus[0]
        vid = primary.get("vendor_id", "").strip().lower().removeprefix("0x").lstrip("0")
        pci_arg = f"{vid}:0000" if vid else ""
        gpu_type_arg = (
            "virtual" if primary.get("device_type") == "PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU" else ""
        )
        vendor = classify_gpu_vendor(
            pci=pci_arg,
            name=primary.get("device_name", ""),
            driver=primary.get("driver_name", ""),
            gpu_type=gpu_type_arg,
        )
    else:
        vendor = "cpu"
    transport_note = describe_gpu_transport(vendor, udmabuf_shared=udmabuf_ok)

    try:
        status = get_x86sim_status(paths)
    except (OSError, ValueError, RuntimeError) as exc:
        return _warn(
            "native_ios",
            "Failed to inspect x86sim installation status",
            f"{exc} | Detected GPU transport: {transport_note}",
            fix_hint=(
                "Verify SIMBOX_HOME permissions and run 'simbox engine status --backend x86sim'."
            ),
        )
    if not status.installed or status.binary_path is None:
        return _ok(
            "native_ios",
            "x86sim not installed (optional VM-free Linux-native iOS 27.2 backend)",
            f"Detected GPU transport: {transport_note}.",
            fix_hint=(
                "Run 'simbox engine install --backend x86sim' for fast Linux-native "
                "iOS 27.2 Simulator execution."
            ),
        )

    if not probe_live:
        ver_label = f" {status.version}" if status.version else ""
        return _ok(
            "native_ios",
            f"x86sim{ver_label} installed ({status.binary_path})",
            f"Detected GPU transport: {transport_note}. Passive check (no AppImage launch).",
            fix_hint="Run 'simbox native status' to run active Darling/runtime readiness checks.",
        )

    try:
        readiness = probe_x86sim_readiness(
            binary_path=status.binary_path,
            no_aot=True,
            timeout=15.0,
        )
    except (SimboxError, OSError) as exc:
        return _warn(
            "native_ios",
            f"x86sim installed ({status.binary_path}) but readiness probe failed",
            str(exc),
            fix_hint="Run 'simbox native status' to inspect x86sim diagnostics.",
        )

    gpu_part = readiness.gpu_summary or transport_note
    if readiness.ready:
        if not readiness.can_boot_now:
            blocker = (
                "; ".join(readiness.boot_blockers)
                if readiness.boot_blockers
                else "host limits currently block boot"
            )
            return _warn(
                "native_ios",
                (f"x86sim prerequisites ready ({readiness.darling_mode}), boot blocked: {blocker}"),
                (f"Binary: {status.binary_path} | GPU: {gpu_part} | Transport: {transport_note}"),
                fix_hint=(
                    "Free memory or adjust host limits, then re-check with 'simbox native status'."
                ),
            )
        return _ok(
            "native_ios",
            f"x86sim ready ({readiness.darling_mode}, {gpu_part})",
            f"Binary: {status.binary_path} | Transport: {transport_note}",
        )

    if readiness.host_capable and readiness.missing_assets:
        missing = ", ".join(readiness.missing_assets)
        hints: list[str] = []
        if "Apple's simulator parts" in readiness.missing_assets:
            hints.append(
                "Run 'simbox native setup-xcode --xip <Xcode.xip>' (or '--from-vm <vm-name>')"
            )
        if "Runtimes" in readiness.missing_assets:
            hints.append("Run 'simbox native runtime fetch 24B8117'")
        return _warn(
            "native_ios",
            f"x86sim host ready ({readiness.darling_mode}), missing: {missing}",
            f"GPU: {gpu_part} | Transport: {transport_note}",
            fix_hint="; ".join(hints),
        )

    failed = [c.name for c in readiness.checks if c.level == "fail"]
    return _warn(
        "native_ios",
        f"x86sim host check reported issues: {', '.join(failed) or 'not ready'}",
        f"GPU: {gpu_part} | Transport: {transport_note}",
        fix_hint="Run 'simbox native status' for detailed host requirements.",
    )


def run_doctor(paths: SimboxPaths, profile_name: str | None = None) -> DoctorReport:
    """Run all host readiness checks and return a structured DoctorReport."""
    profile: VmProfile | None = None
    min_free_gb = DEFAULT_MIN_FREE_GB
    if profile_name is not None:
        profile = get_profile(profile_name)
        min_free_gb = profile.min_free_gb

    kernel_release = platform.release()
    kernel_check, kernel_version = _check_kernel(kernel_release)

    kvm_check = _check_device_rw(
        "kvm",
        _DEV_KVM,
        "Enable SVM/VT-x in BIOS and add your user to the 'kvm' group "
        "(sudo usermod -aG kvm $USER).",
    )
    if (
        profile is not None
        and profile.accelerator is Accelerator.TCG
        and kvm_check.severity is Severity.FAIL
    ):
        kvm_check = _warn(
            kvm_check.name,
            f"{kvm_check.summary} (not required for TCG profile {profile.name})",
            (
                f"Profile {profile.name!r} uses TCG emulation and does not require {_DEV_KVM}. "
                f"{kvm_check.detail}"
            ).strip(),
            fix_hint=kvm_check.fix_hint,
        )
    udmabuf_check = _check_device_rw(
        "udmabuf",
        _DEV_UDMABUF,
        "Ensure CONFIG_UDMABUF is enabled and udev grants your user/kvm group "
        "R/W access to /dev/udmabuf.",
    )

    vulkan_check, gpus = _check_vulkan()

    cpu_count = os.cpu_count() or 1
    ram_gib: float | None
    meminfo_error: str | None = None
    try:
        ram_gib, swap_gib = parse_meminfo(_read_bounded_text(_PROC_MEMINFO, _MAX_PROC_BYTES))
    except (OSError, UnicodeDecodeError, HostCheckError) as exc:
        ram_gib = None
        swap_gib = 0.0
        meminfo_error = str(exc)

    resources_check = _check_resources(
        cpu_count,
        ram_gib,
        swap_gib,
        profile,
        meminfo_error=meminfo_error,
    )

    disk_check, disk_free_gib, disk_fstype = _check_disk(paths, min_free_gb)
    host_libs_check = _check_host_libs()
    engine_status: EngineStatus | None
    try:
        engine_status = get_engine_status(paths)
    except (OSError, ValueError, RuntimeError):
        engine_status = None
    checks = (
        kernel_check,
        kvm_check,
        udmabuf_check,
        vulkan_check,
        resources_check,
        disk_check,
        host_libs_check,
        _check_engine(paths, profile=profile, engine_status=engine_status),
        _check_mglru(),
        _check_kvm_tuning(),
        _check_vm_storage(),
        _check_arm64_tcg(paths, engine_status=engine_status),
        _check_native_ios(
            paths, gpus, udmabuf_ok=udmabuf_check.severity is Severity.OK, probe_live=False
        ),
    )
    host_info = HostInfo(
        kernel_release=kernel_release,
        kernel_version=kernel_version,
        arch=platform.machine(),
        cpu_count=cpu_count,
        ram_total_gib=ram_gib if ram_gib is not None else 0.0,
        swap_total_gib=swap_gib,
        disk_free_gib=disk_free_gib,
        disk_fstype=disk_fstype,
        gpus=gpus,
    )

    return DoctorReport(host=host_info, checks=checks, profile_name=profile_name)


def format_doctor_report(report: DoctorReport) -> str:
    """Format a DoctorReport into crisp, human-readable terminal output."""
    lines: list[str] = ["simbox doctor — Linux Host Readiness"]
    if report.profile_name:
        lines.append(f"Profile: {report.profile_name}")
    lines.append(
        f"Host: Linux {report.host.kernel_release} ({report.host.arch}) | "
        f"{report.host.cpu_count} CPUs | {report.host.ram_total_gib:.1f} GiB RAM | "
        f"{report.host.disk_free_gib:.1f} GiB free ({report.host.disk_fstype or 'unknown'})"
    )
    lines.append("")

    badges = {
        Severity.OK: "[OK]  ",
        Severity.WARN: "[WARN]",
        Severity.FAIL: "[FAIL]",
    }
    for check in report.checks:
        lines.append(f"{badges[check.severity]} {check.name:<10} {check.summary}")
        if check.detail:
            lines.append(f"                  {check.detail}")
        if check.fix_hint and check.severity is not Severity.OK:
            lines.append(f"                  Hint: {check.fix_hint}")

    lines.append("")
    if not report.ok:
        fail_count = sum(1 for c in report.checks if c.severity is Severity.FAIL)
        lines.append(f"Result: FAILED ({fail_count} blocking check(s))")
        if all(c.name in VM_ONLY_CHECKS for c in report.checks if c.severity is Severity.FAIL):
            lines.append(
                "Only macOS VMs (simbox vm) are affected. Run 'simbox status' to check simulators."
            )
    elif report.has_warnings:
        warn_count = sum(1 for c in report.checks if c.severity is Severity.WARN)
        lines.append(f"Result: READY WITH WARNINGS ({warn_count} warning(s))")
    else:
        lines.append("Result: ALL CHECKS PASSED")

    return "\n".join(lines)
