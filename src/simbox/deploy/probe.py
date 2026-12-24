"""Read-only host and container capability probes for ``simbox serve``."""

from __future__ import annotations

import fcntl
import os
import platform
import shutil
import stat
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

from simbox.core.fs import read_bounded_proc_bytes
from simbox.core.subproc import run_argv
from simbox.deploy.models import HostCapabilityReport
from simbox.errors import SubprocessError
from simbox.native.models import (
    DEFAULT_X86SIM_MIN_RUNTIME_FREE_GB,
    has_usable_fuse,
    has_usable_udmabuf,
)
from simbox.paths import SimboxPaths

_KVM_GET_API_VERSION = 0xAE00
_KVM_API_VERSION = 12
_DEV_KVM = Path("/dev/kvm")
_DEV_DRI = Path("/dev/dri")
_DEV_NVIDIA0 = Path("/dev/nvidia0")
_DOCKERENV = Path("/.dockerenv")
_CGROUP = Path("/sys/fs/cgroup")
_PROC_MEMINFO = Path("/proc/meminfo")
_USERNS_SYSCTL = Path("/proc/sys/kernel/unprivileged_userns_clone")
_MAX_PROC_MEMINFO_BYTES = 64 * 1024
_MAX_USERNS_SYSCTL_BYTES = 256
_MIN_NATIVE_MEM_MB = 8192
_MIN_NATIVE_DISK_GB = DEFAULT_X86SIM_MIN_RUNTIME_FREE_GB


def detect_platform_hint(env: Mapping[str, str] | None = None) -> str:
    """Identify the likely hosting platform from standard runtime environment variables."""
    source = os.environ if env is None else env
    if source.get("FLY_APP_NAME") or source.get("FLY_MACHINE_ID"):
        return "fly"
    if source.get("RAILWAY_ENVIRONMENT") or source.get("RAILWAY_PROJECT_ID"):
        return "railway"
    if source.get("RENDER") or source.get("RENDER_SERVICE_ID"):
        return "render"
    if source.get("RUNPOD_POD_ID"):
        return "runpod"
    if source.get("COOLIFY_APP_ID") or source.get("COOLIFY_URL"):
        return "coolify"
    if source.get("KUBERNETES_SERVICE_HOST"):
        return "kubernetes"
    if source.get("container") == "podman":
        return "podman"
    if _DOCKERENV.exists():
        return "docker"
    return "linux-vm"


def probe_darling_namespaces() -> tuple[bool, str]:
    """Check whether this host/container allows the namespaces Darling needs.

    Returns ``(available, detail)``. Never raises raw ``OSError``.
    """
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        # Even as root inside a hardened container, seccomp may still block mount()/unshare().
        unshare_bin = shutil.which("unshare")
        if unshare_bin is None:
            return False, "unshare binary not found in PATH (cannot verify mount namespaces)"
        try:
            proc = run_argv(
                [unshare_bin, "--mount", "--", "true"],
                timeout=5.0,
                c_locale=True,
            )
        except SubprocessError as exc:
            return False, f"mount namespace probe failed: {exc.message}"
        if proc.returncode == 0:
            return True, "root with mount namespaces available"
        detail = (proc.stderr or proc.stdout).strip().splitlines()[:1]
        reason = detail[0] if detail else f"exit {proc.returncode}"
        return False, f"container seccomp/capabilities blocked mount namespace ({reason})"

    try:
        raw_bytes = read_bounded_proc_bytes(_USERNS_SYSCTL, _MAX_USERNS_SYSCTL_BYTES)
        if raw_bytes.decode("utf-8", errors="replace").strip() == "0":
            return False, "kernel.unprivileged_userns_clone=0 disables rootless Darling"
    except OSError:
        pass

    unshare_bin = shutil.which("unshare")
    if unshare_bin is None:
        return False, "unshare binary not found in PATH (install util-linux)"

    try:
        proc = run_argv(
            [unshare_bin, "--user", "--map-root-user", "--mount", "--", "true"],
            timeout=5.0,
            c_locale=True,
        )
    except SubprocessError as exc:
        return False, f"user/mount namespace probe failed: {exc.message}"

    if proc.returncode == 0:
        return True, "unprivileged user+mount namespaces available (rootless Darling ready)"
    detail = (proc.stderr or proc.stdout).strip().splitlines()[:1]
    reason = detail[0] if detail else f"exit {proc.returncode}"
    return False, f"unprivileged user+mount namespaces blocked ({reason})"


def _has_usable_kvm() -> bool:
    """Check actual access under container device policies without creating a VM."""
    try:
        fd = os.open(_DEV_KVM, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            return (
                stat.S_ISCHR(os.fstat(fd).st_mode)
                and fcntl.ioctl(fd, _KVM_GET_API_VERSION) == _KVM_API_VERSION
            )
        finally:
            os.close(fd)
    except OSError:
        return False


def _read_proc_meminfo_mb() -> tuple[int | None, int | None]:
    """Return ``(mem_total_mb, mem_available_mb)`` from bounded ``/proc/meminfo`` read."""
    try:
        raw = read_bounded_proc_bytes(_PROC_MEMINFO, _MAX_PROC_MEMINFO_BYTES)
    except OSError:
        return None, None
    text = raw.decode("utf-8", errors="replace")
    total_kb: int | None = None
    avail_kb: int | None = None
    for line in text.splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isascii() and parts[1].isdigit():
                total_kb = int(parts[1])
        elif line.startswith("MemAvailable:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isascii() and parts[1].isdigit():
                avail_kb = int(parts[1])
    # Containers often see the host's entire RAM in /proc/meminfo.
    limit = _cgroup_bytes("memory.max")
    if limit is not None:
        total_kb = min(total_kb, limit // 1024) if total_kb is not None else limit // 1024
        usage = _cgroup_bytes("memory.current")
        remaining = max(0, limit - usage) // 1024 if usage is not None else total_kb
        avail_kb = min(avail_kb, remaining) if avail_kb is not None else None
    return (
        total_kb // 1024 if total_kb is not None else None,
        avail_kb // 1024 if avail_kb is not None else None,
    )


def _cgroup_bytes(name: str) -> int | None:
    try:
        value = read_bounded_proc_bytes(_CGROUP / name, 64).strip()
    except OSError:
        return None
    return int(value) if value.isdigit() else None


def _probe_disk_free_gb(directory: Path) -> float | None:
    probe = directory.absolute()
    while not probe.exists():
        parent = probe.parent
        if parent == probe:
            break
        probe = parent
    try:
        usage = shutil.disk_usage(probe)
    except OSError:
        return None
    return round(usage.free / (1024**3), 2)


def _probe_gpu_hint(*, udmabuf_available: bool) -> tuple[str, str]:
    """Fast, read-only GPU hardware hint without requiring vulkaninfo."""
    if _DEV_NVIDIA0.exists():
        return (
            "nvidia",
            "NVIDIA device detected. Vulkan support is unverified.",
        )
    if _DEV_DRI.is_dir():
        try:
            render_nodes = sorted(p.name for p in _DEV_DRI.glob("renderD*"))
        except OSError:
            render_nodes = []
        if render_nodes:
            transport = (
                "with /dev/udmabuf zero-copy"
                if udmabuf_available
                else "without /dev/udmabuf (copy fallback)"
            )
            return "drm", f"DRM render node detected ({', '.join(render_nodes)}, {transport})"
    return "cpu", "No hardware GPU device detected (lavapipe software Vulkan CPU fallback)"


def can_check_nonroot_darling(caps: HostCapabilityReport) -> bool:
    """Only an ordinary Linux x86-64 user can use the AppImage copy mode."""
    return (
        caps.mode == "dev-only"
        and not caps.userns_available
        and caps.arch.lower() in {"x86_64", "amd64"}
        and platform.system() == "Linux"
        and os.geteuid() != 0
    )


def _resource_warnings(
    paths: SimboxPaths,
    mem_total_mb: int | None,
    disk_free_gb: float | None,
) -> list[str]:
    warnings: list[str] = []
    if mem_total_mb is not None and mem_total_mb < _MIN_NATIVE_MEM_MB:
        warnings.append(
            f"Host reports {mem_total_mb} MiB RAM (< {_MIN_NATIVE_MEM_MB} MiB recommended "
            "for booting iOS 27.2 simulators)."
        )
    if disk_free_gb is not None and disk_free_gb < _MIN_NATIVE_DISK_GB:
        warnings.append(
            f"Only {disk_free_gb:.1f} GiB free at {paths.home} "
            f"(>= {_MIN_NATIVE_DISK_GB:.0f} GiB recommended for initial iOS setup)."
        )
    return warnings


def refresh_host_resources(
    paths: SimboxPaths, report: HostCapabilityReport
) -> HostCapabilityReport:
    """Resample volatile limits without repeating namespace and device probes."""
    mem_total_mb, mem_avail_mb = _read_proc_meminfo_mb()
    disk_free_gb = _probe_disk_free_gb(paths.home)
    previous = _resource_warnings(paths, report.mem_total_mb, report.disk_free_gb)
    warnings = _resource_warnings(paths, mem_total_mb, disk_free_gb)
    return replace(
        report,
        mem_total_mb=mem_total_mb,
        mem_available_mb=mem_avail_mb,
        disk_free_gb=disk_free_gb,
        warnings=(*warnings, *(w for w in report.warnings if w not in previous)),
    )


def probe_host_capabilities(
    paths: SimboxPaths,
    *,
    env: Mapping[str, str] | None = None,
) -> HostCapabilityReport:
    """Probe the current host/container and classify supported simbox deployment modes."""
    platform_hint = detect_platform_hint(env)
    sys_name = platform.system() or "unknown"
    machine = platform.machine().lower() or "unknown"
    arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(machine, machine)
    is_linux = sys_name.lower() == "linux"
    supports_x86sim = is_linux and arch == "x86_64"
    userns_ok, userns_detail = probe_darling_namespaces()
    kvm_ok = is_linux and _has_usable_kvm()
    fuse_ok = has_usable_fuse()
    udmabuf_ok = has_usable_udmabuf()
    gpu_vendor, gpu_summary = _probe_gpu_hint(udmabuf_available=udmabuf_ok)
    warnings: list[str] = []
    if not kvm_ok:
        warnings.append("/dev/kvm unavailable. Local KVM acceleration is disabled.")
    if not fuse_ok and supports_x86sim:
        warnings.append(
            "/dev/fuse or libfuse.so.2 unavailable; APPIMAGE_EXTRACT_AND_RUN=1 will be used "
            "automatically for x86sim."
        )

    if supports_x86sim and userns_ok and kvm_ok:
        mode = "full"
        mode_reason = "Namespace and KVM checks passed. Simulator and VM boot are unverified."
    elif supports_x86sim and userns_ok:
        mode = "native"
        mode_reason = "Namespace check passed. Simulator boot is unverified. KVM is unavailable."
    else:
        mode = "dev-only"
        if not supports_x86sim:
            mode_reason = (
                f"x86sim requires Linux x86_64. This host runs {sys_name} {arch}. "
                "The console supports outbound mesh workers with authentication enabled."
            )
            if arch == "aarch64" and kvm_ok:
                mode_reason += (
                    " KVM is accessible for native ARM64 macOS VMs. VM boot is unverified."
                )
        else:
            mode_reason = (
                f"Container runtime blocked Darling namespaces ({userns_detail}). "
                "Local simulators are unavailable. Try a Linux host that allows mount namespaces."
            )

    report = HostCapabilityReport(
        platform_hint=platform_hint,
        arch=arch,
        userns_available=userns_ok,
        userns_detail=userns_detail,
        kvm_available=kvm_ok,
        fuse_available=fuse_ok,
        udmabuf_available=udmabuf_ok,
        gpu_vendor=gpu_vendor,
        gpu_summary=gpu_summary,
        mem_total_mb=None,
        mem_available_mb=None,
        disk_free_gb=None,
        data_dir=str(paths.home),
        mode=mode,
        mode_reason=mode_reason,
        warnings=tuple(warnings),
    )
    report = refresh_host_resources(paths, report)
    if can_check_nonroot_darling(report):
        return replace(
            report,
            mode_reason=(
                f"Namespaces unavailable ({userns_detail}). Install x86sim and check the "
                "console for Darling nonroot mode. Simulator boot is unverified."
            ),
        )
    return report
