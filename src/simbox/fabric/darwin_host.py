"""Public Darwin hardware provenance and memory verification helpers.

Shared by the ``mac-native`` and ``physical-ios`` drivers so both
Darwin-hosted Apple backends enforce identical, fail-closed genuine Apple
hardware checks without cross-module private imports.
"""

from __future__ import annotations

import platform
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from simbox.core.subproc import c_locale_env, run_bounded
from simbox.core.validate import has_control_chars, has_surrogates
from simbox.errors import FabricError, SimboxError
from simbox.fabric.models import HardwareProvenance
from simbox.fabric.protocol import sanitize_single_line

_DEFAULT_SYSCTL_TIMEOUT_SECONDS = 5.0
_MAX_SYSCTL_OUTPUT_BYTES = 256 * 1024
_MEMSIZE_RE = re.compile(r"[0-9]{1,20}\Z")

_APPLE_SILICON_ARCHES: frozenset[str] = frozenset({"arm64", "aarch64"})
_INTEL_MAC_ARCHES: frozenset[str] = frozenset({"x86_64", "amd64"})
_APPLE_BARE_METAL_MODEL_RE = re.compile(
    r"^(?:Mac(?:Book(?:Air|Pro)?|mini|Pro|Studio)?|iMac(?:Pro)?|Xserve)(?:[0-9]+,[0-9]+)?\Z",
    re.ASCII,
)
_APPLE_VIRTUAL_MAC_MODEL_RE = re.compile(
    r"^VirtualMac(?:[0-9]+,[0-9]+)?\Z",
    re.ASCII,
)
# What a marker proves, the provenance it implies and the text that gives it away, in check order.
_NON_APPLE_MARKERS: tuple[tuple[str, HardwareProvenance, tuple[str, ...]], ...] = (
    (
        "Linux/KVM/QEMU hypervisor",
        HardwareProvenance.LINUX_KVM,
        ("common kvm", "qemu", "kvm", "bochs", "reims"),
    ),
    (
        "non-Apple hypervisor",
        HardwareProvenance.EXTERNAL_PROVIDER,
        ("vmware", "virtualbox", "vbox", "parallels", "xen", "hyper-v", "hyperv", "bhyve"),
    ),
    (
        "non-Apple CPU vendor",
        HardwareProvenance.EXTERNAL_PROVIDER,
        (
            *("amd", "ryzen", "epyc", "athlon", "threadripper", "cyrix", "via"),
            *("centaur", "hygon", "zhaoxin", "virtual cpu"),
        ),
    ),
)
# Short markers that also occur inside ordinary words.
_WORD_MARKER_RES = {
    "xen": re.compile(r"(?<![a-z])xen", re.ASCII),
    "via": re.compile(r"(?<![a-z])via(?![a-z])", re.ASCII),
}

ToolRunner = Callable[[Sequence[str], float, int], subprocess.CompletedProcess[str]]


@dataclass(frozen=True)
class DarwinHardwareCheck:
    """Structured result of verifying genuine Apple hardware on a host."""

    is_darwin: bool
    host_arch: str
    provenance: HardwareProvenance
    is_genuine_apple_hardware: bool
    is_bare_metal_apple: bool
    is_apple_silicon: bool
    is_apple_virtual_mac: bool
    hv_vmm_present: str | None = None
    hw_model: str | None = None
    cpu_brand: str | None = None
    warning: str | None = None


def _default_run_sysctl(
    argv: Sequence[str],
    timeout: float,
    max_bytes: int,
) -> subprocess.CompletedProcess[str]:
    try:
        return run_bounded(
            list(argv),
            env=c_locale_env(),
            cwd=None,
            timeout=timeout,
            max_bytes=max_bytes,
        )
    except (SimboxError, OSError, subprocess.TimeoutExpired, ValueError) as exc:
        raise FabricError(f"Darwin sysctl probe failed: {exc}") from exc


def _read_sysctl(
    sysctl_bin: str,
    key: str,
    run_tool: ToolRunner | None,
    timeout: float,
    deadline: float | None,
) -> tuple[str | None, str | None]:
    """Return ``(value, None)`` or ``(None, reason)``."""
    try:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise FabricError("Darwin sysctl probe timed out before starting")
            timeout = min(timeout, remaining)
        argv = [sysctl_bin, "-n", key]
        proc = (run_tool or _default_run_sysctl)(argv, timeout, _MAX_SYSCTL_OUTPUT_BYTES)
    except (SimboxError, OSError, subprocess.TimeoutExpired, ValueError) as exc:
        return None, sanitize_single_line(f"sysctl -n {key} failed: {exc}")
    if proc.returncode != 0:
        detail = sanitize_single_line(proc.stderr or proc.stdout)
        suffix = f": {detail}" if detail else ""
        return None, f"sysctl -n {key} exited with status {proc.returncode}{suffix}"
    if getattr(proc, "stdout_truncated", False):
        return None, f"sysctl -n {key} output was truncated"
    value = proc.stdout.strip()
    if not value:
        return None, f"sysctl -n {key} returned empty output"
    if has_control_chars(value) or has_surrogates(value):
        return None, f"sysctl -n {key} returned disallowed control characters"
    return value, None


def _marker_in(marker: str, text: str) -> bool:
    word = _WORD_MARKER_RES.get(marker)
    return marker in text if word is None else word.search(text) is not None


def _judge(
    arch: str,
    hv_vmm_present: str | None,
    hw_model: str | None,
    cpu_brand: str | None,
    probe_errors: list[str],
) -> tuple[HardwareProvenance, str]:
    """Return the provenance and, unless it is genuine Apple hardware, why not."""
    seen = f"{hw_model or ''} {cpu_brand or ''}".lower()
    for kind, provenance, markers in _NON_APPLE_MARKERS:
        for marker in markers:
            if _marker_in(marker, seen):
                return provenance, (
                    f": detected {kind} marker {marker!r} (hv_vmm_present={hv_vmm_present!r}, "
                    f"hw.model={hw_model!r}, cpu={cpu_brand!r})"
                )

    external = HardwareProvenance.EXTERNAL_PROVIDER
    if hv_vmm_present is None or hw_model is None or cpu_brand is None:
        return external, f" (sysctl probe failed: {'; '.join(probe_errors)})"

    brand = cpu_brand.lower()
    apple_cpu = "apple" in brand and "intel" not in brand
    intel_cpu = "intel" in brand and "apple" not in brand
    apple_silicon = arch in _APPLE_SILICON_ARCHES
    evidence = f"(hw.model={hw_model!r}, arch={arch!r}, cpu={cpu_brand!r})"
    if hv_vmm_present == "1":
        if _APPLE_VIRTUAL_MAC_MODEL_RE.match(hw_model) and apple_silicon and apple_cpu:
            return HardwareProvenance.APPLE_HARDWARE, ""
        return external, (
            ": virtualized macOS host is not a verified Apple Virtualization.framework "
            f"Apple Silicon VM {evidence}"
        )
    if hv_vmm_present != "0":
        return external, (
            f": unexpected kern.hv_vmm_present={hv_vmm_present!r} (hw.model={hw_model!r})"
        )
    if not _APPLE_BARE_METAL_MODEL_RE.match(hw_model):
        return external, (
            f": unrecognized bare-metal hw.model={hw_model!r} (arch={arch!r}, cpu={cpu_brand!r})"
        )
    if not apple_silicon and arch not in _INTEL_MAC_ARCHES:
        return external, (
            f": unsupported bare-metal architecture arch={arch!r} "
            f"(hw.model={hw_model!r}, cpu={cpu_brand!r})"
        )
    if apple_cpu if apple_silicon else intel_cpu:
        return HardwareProvenance.APPLE_HARDWARE, ""
    need = (
        "Apple Silicon host requires an Apple" if apple_silicon else "x86_64 Mac requires an Intel"
    )
    return external, f": bare-metal {need} CPU brand {evidence}"


def probe_darwin_hardware_provenance(
    *,
    host_os: str | None = None,
    host_arch: str | None = None,
    run_tool: ToolRunner | None = None,
    timeout: float = _DEFAULT_SYSCTL_TIMEOUT_SECONDS,
    deadline: float | None = None,
) -> DarwinHardwareCheck:
    """Verify genuine Apple hardware on Darwin hosts, failing closed on incomplete evidence.

    Distinguishes:
    - bare-metal Apple Silicon Macs,
    - bare-metal Intel Macs, and
    - verified Apple Virtualization.framework Apple Silicon VMs
      (``VirtualMac*`` on ``arm64``).
    """
    resolved_os = (host_os if host_os is not None else sys.platform).strip().lower()
    arch = (
        (host_arch if host_arch is not None else (platform.machine() or "unknown")).strip().lower()
    )
    hv_vmm_present = hw_model = cpu_brand = None
    provenance = HardwareProvenance.EXTERNAL_PROVIDER
    if resolved_os != "darwin":
        doubt = f" on non-Darwin host OS {resolved_os!r}"
    elif not (sysctl_bin := shutil.which("sysctl")):
        doubt = ": 'sysctl' not found on PATH"
    else:
        (hv_vmm_present, hv_err), (hw_model, model_err), (cpu_brand, cpu_err) = (
            _read_sysctl(sysctl_bin, key, run_tool, timeout, deadline)
            for key in ("kern.hv_vmm_present", "hw.model", "machdep.cpu.brand_string")
        )
        errors = [err for err in (hv_err, model_err, cpu_err) if err is not None]
        provenance, doubt = _judge(arch, hv_vmm_present, hw_model, cpu_brand, errors)

    genuine = provenance is HardwareProvenance.APPLE_HARDWARE
    return DarwinHardwareCheck(
        is_darwin=resolved_os == "darwin",
        host_arch=arch,
        provenance=provenance,
        is_genuine_apple_hardware=genuine,
        is_bare_metal_apple=genuine and hv_vmm_present == "0",
        is_apple_silicon=genuine and arch in _APPLE_SILICON_ARCHES,
        is_apple_virtual_mac=genuine and hv_vmm_present == "1",
        hv_vmm_present=hv_vmm_present,
        hw_model=hw_model,
        cpu_brand=cpu_brand,
        warning=None
        if genuine
        else sanitize_single_line(
            f"Genuine Apple hardware could not be verified{doubt}; failing closed"
        ),
    )


def probe_darwin_memory_gb_checked(
    *,
    run_tool: ToolRunner | None = None,
    timeout: float = _DEFAULT_SYSCTL_TIMEOUT_SECONDS,
    deadline: float | None = None,
) -> tuple[float, bool]:
    """Return ``(memory_gb, measured_ok)`` via ``sysctl -n hw.memsize``.

    When ``hw.memsize`` fails, is missing, or exceeds the 64-bit byte-count range,
    returns ``(0.0, False)`` so callers can warn and report unknown memory instead of
    confusing a failed probe with a real 1.0 GiB host.
    """
    sysctl_bin = shutil.which("sysctl")
    if not sysctl_bin:
        return 0.0, False
    raw_bytes, _ = _read_sysctl(sysctl_bin, "hw.memsize", run_tool, timeout, deadline)
    if raw_bytes is None or not _MEMSIZE_RE.match(raw_bytes):
        return 0.0, False
    mem_bytes = int(raw_bytes)
    if not 0 < mem_bytes < 1 << 64:
        return 0.0, False
    return max(0.01, round(mem_bytes / (1024.0**3), 2)), True


def probe_darwin_memory_gb(
    *,
    run_tool: ToolRunner | None = None,
    timeout: float = _DEFAULT_SYSCTL_TIMEOUT_SECONDS,
    deadline: float | None = None,
) -> float:
    """Return macOS physical memory in GiB via ``sysctl -n hw.memsize``, falling back to ``1.0``."""
    gb, measured_ok = probe_darwin_memory_gb_checked(
        run_tool=run_tool, timeout=timeout, deadline=deadline
    )
    return gb if measured_ok else 1.0


__all__ = [
    "DarwinHardwareCheck",
    "probe_darwin_hardware_provenance",
    "probe_darwin_memory_gb",
    "probe_darwin_memory_gb_checked",
]
