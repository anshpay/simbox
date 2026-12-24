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

_OCTAL_ESCAPE_RE = re.compile(r"\\([0-7]{3})")
_GPU_HEADER_RE = re.compile(r"^(GPU\d+)\s*:\s*$")
_KV_RE = re.compile(r"^\s*([A-Za-z0-9_]+)\s*=\s*(.+?)\s*$")
_DISCRETE_GPU = "PHYSICAL_DEVICE_TYPE_DISCRETE_GPU"
_HARDWARE_VULKAN_DEVICE_TYPES: frozenset[str] = frozenset(
    {
        _DISCRETE_GPU,
        "PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU",
        "PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU",
    }
)
_MAX_CPUINFO_BYTES = 4 * 1024 * 1024  # 4 MiB cap for /proc/cpuinfo

# Linux ext2/btrfs file attributes: _IOR('f', 1, long), and the "do not compress" flag.
_LONG_SIZE = ctypes.sizeof(ctypes.c_long)
FS_IOC_GETFLAGS = 2 << 30 | _LONG_SIZE << 16 | ord("f") << 8 | 1
FS_NOCOMP_FL = 0x00000400

SW_RENDERER_MARKERS: tuple[str, ...] = ("llvmpipe", "lavapipe", "swiftshader")


def _unescape_mount_path(raw: str) -> str:
    return _OCTAL_ESCAPE_RE.sub(lambda m: chr(int(m.group(1), 8)), raw)


def _normalize_posix_parts(path: Path | str) -> tuple[str, ...]:
    raw = str(path)
    if not raw.startswith("/"):
        raw = str(Path.cwd() / raw)
    parts: list[str] = []
    for part in raw.split("/"):
        if part == "..":
            del parts[-1:]
        elif part not in ("", "."):
            parts.append(part)
    return ("/", *parts)


MountTableEntry = tuple[tuple[str, ...], str]


def parse_mounts_table(mounts_content: str) -> tuple[MountTableEntry, ...]:
    """Parse /proc/mounts content once into normalized (mount_parts, fstype) entries."""
    entries: list[MountTableEntry] = []
    for line in mounts_content.splitlines():
        fields = line.split()
        if len(fields) >= 3 and not fields[0].startswith("#"):
            entries.append((_normalize_posix_parts(_unescape_mount_path(fields[1])), fields[2]))
    return tuple(entries)


def lookup_mount_fstype(mounts_table: Sequence[MountTableEntry], target_path: Path) -> str | None:
    """Find the filesystem type for target_path from a pre-parsed mounts table."""
    target_parts = _normalize_posix_parts(target_path)
    best: MountTableEntry = ((), "")
    for entry in mounts_table:
        mount = entry[0]
        # On a tie the later line wins: it is mounted over the earlier one.
        if len(mount) >= len(best[0]) and target_parts[: len(mount)] == mount:
            best = entry
    return best[1] if best[0] else None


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

    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except (OSError, ValueError):
        return None

    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        buf = bytearray(_LONG_SIZE)
        fcntl.ioctl(fd, FS_IOC_GETFLAGS, buf, True)
        return bool(struct.unpack_from("@I", buf)[0] & FS_NOCOMP_FL)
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
        key, found, value = line.partition(":")
        if found and key.strip().lower() == "flags":
            return set(value.lower().split())
    return set()


def is_software_vulkan_gpu(gpu: Mapping[str, str]) -> bool:
    """Return True if a parsed vulkaninfo GPU entry is a software/CPU renderer."""
    if gpu.get("device_type") == "PHYSICAL_DEVICE_TYPE_CPU":
        return True
    names = (gpu.get("device_name", "").lower(), gpu.get("driver_name", "").lower())
    return any(marker in name for marker in SW_RENDERER_MARKERS for name in names)


_VULKANINFO_KEYS = {
    "deviceName": "device_name",
    "driverName": "driver_name",
    "driverInfo": "driver_info",
    "apiVersion": "api_version",
    "driverVersion": "driver_version",
    "deviceType": "device_type",
    "vendorID": "vendor_id",
    "deviceID": "device_id",
}


def parse_vulkaninfo_summary(output: str) -> list[dict[str, str]]:
    """Extract GPU device summaries from ``vulkaninfo --summary`` output."""
    gpus: list[dict[str, str]] = []
    in_devices = False
    for raw_line in output.splitlines():
        stripped = raw_line.strip()
        if raw_line[:1].isspace():
            kv_match = _KV_RE.match(raw_line)
            if gpus and kv_match and kv_match[1] in _VULKANINFO_KEYS:
                gpus[-1][_VULKANINFO_KEYS[kv_match[1]]] = kv_match[2]
        elif not in_devices:
            in_devices = stripped == "Devices:"
        elif header := _GPU_HEADER_RE.match(stripped):
            gpus.append({"id": header[1]})
        elif stripped.endswith(":"):
            break  # the next section
    return [gpu for gpu in gpus if "device_name" in gpu or "api_version" in gpu]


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


def probe_host_vulkan_gpu(*, timeout: float = 5.0) -> HostVulkanGpuProbe:
    """Probe the Linux host's usable Vulkan GPUs via ``vulkaninfo --summary``.

    Distinguishes hardware Vulkan GPUs (discrete/integrated/virtual) from CPU
    software renderers (``lavapipe``/``llvmpipe``/``swiftshader``), unavailable
    stacks, and missing/failing probes. Always runs with ``LC_ALL=C`` and a
    bounded timeout and never raises on missing tools or subprocess failure.
    """
    vulkaninfo = shutil.which("vulkaninfo")
    if not vulkaninfo:
        warning = "vulkaninfo not found in PATH; unable to verify hardware Vulkan GPU."
        return HostVulkanGpuProbe(False, None, "unknown", warning=warning)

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
        warning = f"vulkaninfo --summary failed to run: {exc}"
        return HostVulkanGpuProbe(False, None, "unknown", warning=warning)

    if proc.returncode != 0:
        stderr_snippet = " | ".join(proc.stderr.strip().splitlines()[:2])
        detail = f" ({stderr_snippet})" if stderr_snippet else ""
        warning = f"vulkaninfo --summary exited with status {proc.returncode}{detail}."
        return HostVulkanGpuProbe(False, None, "unknown", warning=warning)

    gpus = tuple(parse_vulkaninfo_summary(proc.stdout))
    if not gpus:
        warning = "No Vulkan GPUs detected by vulkaninfo --summary."
        return HostVulkanGpuProbe(False, None, "unavailable", warning=warning)

    hardware = [gpu for gpu in gpus if is_hardware_vulkan_gpu(gpu)]
    if hardware:
        # min() keeps the first of equals, so without a discrete GPU the first one wins.
        primary = min(hardware, key=lambda gpu: gpu["device_type"] != _DISCRETE_GPU)
        return HostVulkanGpuProbe(True, primary["device_name"].strip(), "hardware", gpus)

    software = [gpu for gpu in gpus if is_software_vulkan_gpu(gpu)]
    if software:
        name = software[0].get("device_name", "").strip() or None
        warning = (
            f"Only software Vulkan renderer detected ({name or 'unknown'}); "
            "hardware Vulkan GPU unavailable."
        )
        return HostVulkanGpuProbe(False, name, "software", gpus, warning)

    warning = (
        "vulkaninfo --summary returned incomplete GPU metadata; "
        "unable to verify hardware Vulkan GPU."
    )
    return HostVulkanGpuProbe(False, None, "unknown", gpus, warning)
