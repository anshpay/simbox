"""Pure Linux host probe helpers shared by doctor, optimize, and turbo."""

from __future__ import annotations

import ctypes
import fcntl
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from simbox.core.fs import read_bounded_proc_bytes
from simbox.core.validate import has_control_chars

_KVM_GET_API_VERSION = 0xAE00
_KVM_API_VERSION = 12
_OCTAL_ESCAPE_RE = re.compile(r"\\([0-7]{3})")
_GPU_HEADER_RE = re.compile(r"^(GPU\d+)\s*:\s*$")
_KV_RE = re.compile(r"^\s*([A-Za-z0-9_]+)\s*=\s*(.+?)\s*$")
_HARDWARE_VULKAN_DEVICE_TYPES: frozenset[str] = frozenset(
    {
        "PHYSICAL_DEVICE_TYPE_DISCRETE_GPU",
        "PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU",
        "PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU",
    }
)
_MAX_CPUINFO_BYTES = 4 * 1024 * 1024  # 4 MiB cap for /proc/cpuinfo

# Linux ext2/btrfs file-attribute ioctl constants (FS_IOC_GETFLAGS / FS_NOCOMP_FL).
_IOC_SIZEBITS = 14
_IOC_NRSHIFT = 0
_IOC_TYPESHIFT = _IOC_NRSHIFT + 8
_IOC_SIZESHIFT = _IOC_TYPESHIFT + 8
_IOC_DIRSHIFT = _IOC_SIZESHIFT + _IOC_SIZEBITS
_IOC_READ = 2
_IOC_WRITE = 1
_ULONG_SIZE = ctypes.sizeof(ctypes.c_long)

FS_IOC_GETFLAGS = (
    (_IOC_READ << _IOC_DIRSHIFT)
    | (ord("f") << _IOC_TYPESHIFT)
    | (1 << _IOC_NRSHIFT)
    | (_ULONG_SIZE << _IOC_SIZESHIFT)
)
FS_IOC_SETFLAGS = (
    (_IOC_WRITE << _IOC_DIRSHIFT)
    | (ord("f") << _IOC_TYPESHIFT)
    | (2 << _IOC_NRSHIFT)
    | (_ULONG_SIZE << _IOC_SIZESHIFT)
)
FS_COMPR_FL = 0x00000004
FS_NOCOMP_FL = 0x00000400

SW_RENDERER_MARKERS: tuple[str, ...] = ("llvmpipe", "lavapipe", "swiftshader")


def _unescape_mount_path(raw: str) -> str:
    return _OCTAL_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), raw)


def _normalize_posix_parts(path: Path | str) -> tuple[str, ...]:
    raw = str(path)
    if not raw.startswith("/"):
        raw = str(Path.cwd() / raw)
    parts: list[str] = ["/"]
    for part in raw.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if len(parts) > 1:
                parts.pop()
            continue
        parts.append(part)
    return tuple(parts)


MountTableEntry = tuple[tuple[str, ...], str]


def parse_mounts_table(mounts_content: str) -> tuple[MountTableEntry, ...]:
    """Parse /proc/mounts content once into normalized (mount_parts, fstype) entries."""
    entries: list[MountTableEntry] = []
    for line in mounts_content.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        fields = stripped.split()
        if len(fields) < 3:
            continue
        mountpoint = _unescape_mount_path(fields[1])
        fstype = fields[2]
        entries.append((_normalize_posix_parts(mountpoint), fstype))
    return tuple(entries)


def lookup_mount_fstype(mounts_table: Sequence[MountTableEntry], target_path: Path) -> str | None:
    """Find the filesystem type for target_path from a pre-parsed mounts table."""
    target_parts = _normalize_posix_parts(target_path)
    best_len = -1
    best_fstype: str | None = None

    for mount_parts, fstype in mounts_table:
        if len(mount_parts) > len(target_parts):
            continue
        if target_parts[: len(mount_parts)] != mount_parts:
            continue

        if len(mount_parts) >= best_len:
            best_len = len(mount_parts)
            best_fstype = fstype

    return best_fstype


def parse_mount_fstype(mounts_content: str, target_path: Path) -> str | None:
    """Find the filesystem type for target_path via longest mountpoint prefix match."""
    return lookup_mount_fstype(parse_mounts_table(mounts_content), target_path)


def detect_btrfs_nocomp(path: Path) -> bool | None:
    """Return True if FS_NOCOMP_FL is set on regular file ``path``, False if unset, None if N/A."""
    if not sys.platform.startswith("linux"):
        return None
    raw = str(path)
    if not raw or has_control_chars(raw):
        return None

    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except (OSError, ValueError):
        return None

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        buf = bytearray(max(ctypes.sizeof(ctypes.c_long), 4))
        fcntl.ioctl(fd, FS_IOC_GETFLAGS, buf, True)
        flags_val = struct.unpack_from("@I", buf, 0)[0]
        return bool(flags_val & FS_NOCOMP_FL)
    except OSError:
        return None
    finally:
        os.close(fd)


def read_host_cpuinfo_flags(cpuinfo_path: Path = Path("/proc/cpuinfo")) -> set[str]:
    """Parse the first `flags` line from /proc/cpuinfo into a lowercase set of CPU features."""
    try:
        raw = read_bounded_proc_bytes(cpuinfo_path, _MAX_CPUINFO_BYTES).decode(
            "utf-8", errors="replace"
        )
    except OSError:
        return set()

    for line in raw.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        if key.strip().lower() == "flags":
            return {token.strip().lower() for token in value.split() if token.strip()}
    return set()


def is_software_vulkan_gpu(gpu: Mapping[str, str]) -> bool:
    """Return True if a parsed vulkaninfo GPU entry is a software/CPU renderer."""
    if gpu.get("device_type") == "PHYSICAL_DEVICE_TYPE_CPU":
        return True
    name_lower = gpu.get("device_name", "").lower()
    driver_lower = gpu.get("driver_name", "").lower()
    return any(marker in name_lower or marker in driver_lower for marker in SW_RENDERER_MARKERS)


def _append_valid_gpu(gpus: list[dict[str, str]], candidate: dict[str, str] | None) -> None:
    if candidate is not None and ("device_name" in candidate or "api_version" in candidate):
        gpus.append(candidate)


def parse_vulkaninfo_summary(output: str) -> list[dict[str, str]]:
    """Extract GPU device summaries from ``vulkaninfo --summary`` output."""
    gpus: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    in_devices = False

    key_map = {
        "deviceName": "device_name",
        "driverName": "driver_name",
        "driverInfo": "driver_info",
        "apiVersion": "api_version",
        "driverVersion": "driver_version",
        "deviceType": "device_type",
        "vendorID": "vendor_id",
        "deviceID": "device_id",
    }

    for raw_line in output.splitlines():
        stripped = raw_line.strip()
        is_indented = bool(raw_line) and raw_line[0].isspace()

        if not in_devices:
            if not is_indented and stripped == "Devices:":
                in_devices = True
            continue

        if not stripped:
            continue

        if not is_indented:
            # Skip underline separator lines like "========" or "--------".
            if set(stripped) <= {"=", "-"}:
                continue
            header_match = _GPU_HEADER_RE.match(stripped)
            if header_match:
                _append_valid_gpu(gpus, current)
                current = {"id": header_match.group(1)}
                continue
            # Any other non-indented section header ends the Devices: section.
            if stripped.endswith(":"):
                _append_valid_gpu(gpus, current)
                current = None
                break
            continue

        if current is None:
            continue

        kv_match = _KV_RE.match(raw_line)
        if kv_match:
            raw_key, value = kv_match.group(1), kv_match.group(2)
            mapped = key_map.get(raw_key)
            if mapped is not None:
                current[mapped] = value

    _append_valid_gpu(gpus, current)
    return gpus


def is_hardware_vulkan_gpu(gpu: Mapping[str, str]) -> bool:
    """Return True if a parsed vulkaninfo GPU entry is a recognized hardware GPU."""
    return (
        not is_software_vulkan_gpu(gpu)
        and bool(gpu.get("device_name", "").strip())
        and gpu.get("device_type") in _HARDWARE_VULKAN_DEVICE_TYPES
    )


@dataclass(frozen=True)
class HostVulkanGpuProbe:
    """Outcome of probing the host Vulkan GPU stack via ``vulkaninfo --summary``."""

    gpu_available: bool
    gpu_name: str | None
    state: Literal["hardware", "software", "unavailable", "unknown"]
    gpus: tuple[dict[str, str], ...] = ()
    warning: str | None = None


def has_usable_kvm(device: Path) -> bool:
    """Check actual access under container device policies without creating a VM."""
    try:
        fd = os.open(device, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            return (
                stat.S_ISCHR(os.fstat(fd).st_mode)
                and fcntl.ioctl(fd, _KVM_GET_API_VERSION) == _KVM_API_VERSION
            )
        finally:
            os.close(fd)
    except OSError:
        return False


def probe_host_vulkan_gpu(*, timeout: float = 5.0) -> HostVulkanGpuProbe:
    """Probe the Linux host's usable Vulkan GPUs via ``vulkaninfo --summary``.

    Distinguishes hardware Vulkan GPUs (discrete/integrated/virtual) from CPU
    software renderers (``lavapipe``/``llvmpipe``/``swiftshader``), unavailable
    stacks, and missing/failing probes. Always runs with ``LC_ALL=C`` and a
    bounded timeout and never raises on missing tools or subprocess failure.
    """
    vulkaninfo = shutil.which("vulkaninfo")
    if not vulkaninfo:
        return HostVulkanGpuProbe(
            gpu_available=False,
            gpu_name=None,
            state="unknown",
            gpus=(),
            warning="vulkaninfo not found in PATH; unable to verify hardware Vulkan GPU.",
        )

    try:
        proc = subprocess.run(
            [vulkaninfo, "--summary"],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            env={**os.environ, "LC_ALL": "C"},
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return HostVulkanGpuProbe(
            gpu_available=False,
            gpu_name=None,
            state="unknown",
            gpus=(),
            warning=f"vulkaninfo --summary failed to run: {exc}",
        )

    if proc.returncode != 0:
        stderr_snippet = " | ".join(proc.stderr.strip().splitlines()[:2])
        detail = f" ({stderr_snippet})" if stderr_snippet else ""
        return HostVulkanGpuProbe(
            gpu_available=False,
            gpu_name=None,
            state="unknown",
            gpus=(),
            warning=f"vulkaninfo --summary exited with status {proc.returncode}{detail}.",
        )

    gpus = parse_vulkaninfo_summary(proc.stdout)
    if not gpus:
        return HostVulkanGpuProbe(
            gpu_available=False,
            gpu_name=None,
            state="unavailable",
            gpus=(),
            warning="No Vulkan GPUs detected by vulkaninfo --summary.",
        )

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
        name = primary.get("device_name", "").strip() or None
        return HostVulkanGpuProbe(
            gpu_available=True,
            gpu_name=name,
            state="hardware",
            gpus=tuple(gpus),
            warning=None,
        )

    sw_gpus = [gpu for gpu in gpus if is_software_vulkan_gpu(gpu)]
    if sw_gpus:
        sw_primary = sw_gpus[0]
        sw_name = sw_primary.get("device_name", "").strip() or None
        return HostVulkanGpuProbe(
            gpu_available=False,
            gpu_name=sw_name,
            state="software",
            gpus=tuple(gpus),
            warning=(
                f"Only software Vulkan renderer detected ({sw_name or 'unknown'}); "
                "hardware Vulkan GPU unavailable."
            ),
        )

    return HostVulkanGpuProbe(
        gpu_available=False,
        gpu_name=None,
        state="unknown",
        gpus=tuple(gpus),
        warning=(
            "vulkaninfo --summary returned incomplete GPU metadata; "
            "unable to verify hardware Vulkan GPU."
        ),
    )
