"""Public Darwin hardware provenance and memory verification helpers.

Shared by ``mac-native``, ``physical-ios``, and ``mac-tart-vm`` drivers so all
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
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z", re.ASCII)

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
_LINUX_KVM_HYPERVISOR_MARKERS: tuple[str, ...] = (
    "common kvm",
    "qemu",
    "kvm",
    "bochs",
    "reims",
)
_OTHER_NON_APPLE_HYPERVISOR_MARKERS: tuple[str, ...] = (
    "vmware",
    "virtualbox",
    "vbox",
    "parallels",
    "xen",
    "hyper-v",
    "hyperv",
    "bhyve",
)
_NON_APPLE_CPU_VENDOR_MARKERS: tuple[str, ...] = (
    "amd",
    "ryzen",
    "epyc",
    "athlon",
    "threadripper",
    "cyrix",
    "via",
    "centaur",
    "hygon",
    "zhaoxin",
    "virtual cpu",
)
_XEN_MARKER_RE = re.compile(r"(?<![a-z])xen", re.ASCII)
_VIA_MARKER_RE = re.compile(r"(?<![a-z])via(?![a-z])", re.ASCII)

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
    is_bare_metal_apple_silicon: bool
    is_apple_virtual_mac: bool
    hv_vmm_present: str | None = None
    hw_model: str | None = None
    cpu_brand: str | None = None
    warning: str | None = None


def _is_stdout_truncated(proc: subprocess.CompletedProcess[str]) -> bool:
    return bool(getattr(proc, "stdout_truncated", False))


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


def _remaining_timeout(default_timeout: float, deadline: float | None) -> float:
    if deadline is None:
        return default_timeout
    rem = deadline - time.monotonic()
    if rem <= 0.0:
        raise FabricError("Darwin sysctl probe timed out before starting")
    return min(default_timeout, rem)


def _read_sysctl(
    sysctl_bin: str,
    key: str,
    *,
    run_tool: ToolRunner,
    timeout: float,
    deadline: float | None,
) -> tuple[str | None, str | None]:
    try:
        effective_timeout = _remaining_timeout(timeout, deadline)
        proc = run_tool([sysctl_bin, "-n", key], effective_timeout, _MAX_SYSCTL_OUTPUT_BYTES)
    except (FabricError, SimboxError, OSError, subprocess.TimeoutExpired, ValueError) as exc:
        return None, sanitize_single_line(f"sysctl -n {key} failed: {exc}")
    if proc.returncode != 0:
        detail = sanitize_single_line(proc.stderr or proc.stdout)
        msg = f"sysctl -n {key} exited with status {proc.returncode}"
        if detail:
            msg = f"{msg}: {detail}"
        return None, msg
    if _is_stdout_truncated(proc):
        return None, f"sysctl -n {key} output was truncated"
    value = proc.stdout.strip()
    if not value:
        return None, f"sysctl -n {key} returned empty output"
    if "\x00" in value or has_control_chars(value) or has_surrogates(value):
        return None, f"sysctl -n {key} returned disallowed control characters"
    return value, None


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
    - bare-metal Apple Silicon Macs (required for ``mac-tart-vm``),
    - bare-metal Intel Macs (accepted by ``mac-native`` and ``physical-ios``), and
    - verified Apple Virtualization.framework / Tart Apple Silicon VMs
      (``VirtualMac*`` on ``arm64``, accepted by ``mac-native`` / ``physical-ios``
      but NOT by nested ``mac-tart-vm``).
    """
    resolved_os = (host_os if host_os is not None else sys.platform).strip().lower()
    normalized_arch = (
        (host_arch if host_arch is not None else (platform.machine() or "unknown")).strip().lower()
    )

    if resolved_os != "darwin":
        return DarwinHardwareCheck(
            is_darwin=False,
            host_arch=normalized_arch,
            provenance=HardwareProvenance.EXTERNAL_PROVIDER,
            is_genuine_apple_hardware=False,
            is_bare_metal_apple=False,
            is_apple_silicon=False,
            is_bare_metal_apple_silicon=False,
            is_apple_virtual_mac=False,
            warning=sanitize_single_line(
                f"Genuine Apple hardware could not be verified on non-Darwin host OS "
                f"{resolved_os!r}; failing closed"
            ),
        )

    sysctl_bin = shutil.which("sysctl")
    if not sysctl_bin:
        return DarwinHardwareCheck(
            is_darwin=True,
            host_arch=normalized_arch,
            provenance=HardwareProvenance.EXTERNAL_PROVIDER,
            is_genuine_apple_hardware=False,
            is_bare_metal_apple=False,
            is_apple_silicon=False,
            is_bare_metal_apple_silicon=False,
            is_apple_virtual_mac=False,
            warning=(
                "Genuine Apple hardware could not be verified: 'sysctl' not found on PATH; "
                "failing closed"
            ),
        )

    runner = run_tool if run_tool is not None else _default_run_sysctl
    hv_vmm_present, hv_err = _read_sysctl(
        sysctl_bin, "kern.hv_vmm_present", run_tool=runner, timeout=timeout, deadline=deadline
    )
    hw_model, model_err = _read_sysctl(
        sysctl_bin, "hw.model", run_tool=runner, timeout=timeout, deadline=deadline
    )
    cpu_brand, cpu_err = _read_sysctl(
        sysctl_bin, "machdep.cpu.brand_string", run_tool=runner, timeout=timeout, deadline=deadline
    )

    def _fail(provenance: HardwareProvenance, warning: str) -> DarwinHardwareCheck:
        return DarwinHardwareCheck(
            is_darwin=True,
            host_arch=normalized_arch,
            provenance=provenance,
            is_genuine_apple_hardware=False,
            is_bare_metal_apple=False,
            is_apple_silicon=False,
            is_bare_metal_apple_silicon=False,
            is_apple_virtual_mac=False,
            hv_vmm_present=hv_vmm_present,
            hw_model=hw_model,
            cpu_brand=cpu_brand,
            warning=sanitize_single_line(warning),
        )

    combined_lower = f"{hw_model or ''} {cpu_brand or ''}".lower()
    for marker in _LINUX_KVM_HYPERVISOR_MARKERS:
        if marker in combined_lower:
            return _fail(
                HardwareProvenance.LINUX_KVM,
                "Genuine Apple hardware could not be verified: detected Linux/KVM/QEMU "
                f"hypervisor marker {marker!r} (hv_vmm_present={hv_vmm_present!r}, "
                f"hw.model={hw_model!r}, cpu={cpu_brand!r}); failing closed",
            )
    for marker in _OTHER_NON_APPLE_HYPERVISOR_MARKERS:
        matched = (
            _XEN_MARKER_RE.search(combined_lower) is not None
            if marker == "xen"
            else marker in combined_lower
        )
        if matched:
            return _fail(
                HardwareProvenance.EXTERNAL_PROVIDER,
                "Genuine Apple hardware could not be verified: detected non-Apple "
                f"hypervisor marker {marker!r} (hv_vmm_present={hv_vmm_present!r}, "
                f"hw.model={hw_model!r}, cpu={cpu_brand!r}); failing closed",
            )
    for marker in _NON_APPLE_CPU_VENDOR_MARKERS:
        matched = (
            _VIA_MARKER_RE.search(combined_lower) is not None
            if marker == "via"
            else marker in combined_lower
        )
        if matched:
            return _fail(
                HardwareProvenance.EXTERNAL_PROVIDER,
                "Genuine Apple hardware could not be verified: detected non-Apple "
                f"CPU vendor marker {marker!r} (hv_vmm_present={hv_vmm_present!r}, "
                f"hw.model={hw_model!r}, cpu={cpu_brand!r}); failing closed",
            )

    probe_errors = [err for err in (hv_err, model_err, cpu_err) if err is not None]
    if probe_errors or hv_vmm_present is None or hw_model is None or cpu_brand is None:
        detail = "; ".join(probe_errors) if probe_errors else "incomplete sysctl output"
        return _fail(
            HardwareProvenance.EXTERNAL_PROVIDER,
            f"Genuine Apple hardware could not be verified (sysctl probe failed: {detail}); "
            "failing closed",
        )

    cpu_brand_lower = cpu_brand.lower()
    is_arm64 = normalized_arch in _APPLE_SILICON_ARCHES
    is_x86_64 = normalized_arch in _INTEL_MAC_ARCHES
    cpu_mentions_apple = "apple" in cpu_brand_lower
    cpu_mentions_intel = "intel" in cpu_brand_lower

    if hv_vmm_present == "0":
        if not _APPLE_BARE_METAL_MODEL_RE.match(hw_model):
            return _fail(
                HardwareProvenance.EXTERNAL_PROVIDER,
                "Genuine Apple hardware could not be verified: unrecognized bare-metal "
                f"hw.model={hw_model!r} (arch={normalized_arch!r}, cpu={cpu_brand!r}); "
                "failing closed",
            )
        if is_arm64:
            if cpu_mentions_apple and not cpu_mentions_intel:
                return DarwinHardwareCheck(
                    is_darwin=True,
                    host_arch=normalized_arch,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                    is_genuine_apple_hardware=True,
                    is_bare_metal_apple=True,
                    is_apple_silicon=True,
                    is_bare_metal_apple_silicon=True,
                    is_apple_virtual_mac=False,
                    hv_vmm_present=hv_vmm_present,
                    hw_model=hw_model,
                    cpu_brand=cpu_brand,
                    warning=None,
                )
            return _fail(
                HardwareProvenance.EXTERNAL_PROVIDER,
                "Genuine Apple hardware could not be verified: bare-metal Apple Silicon "
                f"host requires an Apple CPU brand (hw.model={hw_model!r}, "
                f"arch={normalized_arch!r}, cpu={cpu_brand!r}); failing closed",
            )
        if is_x86_64:
            if cpu_mentions_intel and not cpu_mentions_apple:
                return DarwinHardwareCheck(
                    is_darwin=True,
                    host_arch=normalized_arch,
                    provenance=HardwareProvenance.APPLE_HARDWARE,
                    is_genuine_apple_hardware=True,
                    is_bare_metal_apple=True,
                    is_apple_silicon=False,
                    is_bare_metal_apple_silicon=False,
                    is_apple_virtual_mac=False,
                    hv_vmm_present=hv_vmm_present,
                    hw_model=hw_model,
                    cpu_brand=cpu_brand,
                    warning=None,
                )
            return _fail(
                HardwareProvenance.EXTERNAL_PROVIDER,
                "Genuine Apple hardware could not be verified: bare-metal x86_64 Mac "
                f"requires an Intel CPU brand (hw.model={hw_model!r}, "
                f"arch={normalized_arch!r}, cpu={cpu_brand!r}); failing closed",
            )
        return _fail(
            HardwareProvenance.EXTERNAL_PROVIDER,
            "Genuine Apple hardware could not be verified: unsupported bare-metal "
            f"architecture arch={normalized_arch!r} (hw.model={hw_model!r}, "
            f"cpu={cpu_brand!r}); failing closed",
        )

    if hv_vmm_present == "1":
        if (
            _APPLE_VIRTUAL_MAC_MODEL_RE.match(hw_model)
            and is_arm64
            and cpu_mentions_apple
            and not cpu_mentions_intel
        ):
            return DarwinHardwareCheck(
                is_darwin=True,
                host_arch=normalized_arch,
                provenance=HardwareProvenance.APPLE_HARDWARE,
                is_genuine_apple_hardware=True,
                is_bare_metal_apple=False,
                is_apple_silicon=True,
                is_bare_metal_apple_silicon=False,
                is_apple_virtual_mac=True,
                hv_vmm_present=hv_vmm_present,
                hw_model=hw_model,
                cpu_brand=cpu_brand,
                warning=None,
            )
        return _fail(
            HardwareProvenance.EXTERNAL_PROVIDER,
            "Genuine Apple hardware could not be verified: virtualized macOS host is not "
            "a verified Apple Virtualization.framework / Tart Apple Silicon VM "
            f"(hw.model={hw_model!r}, arch={normalized_arch!r}, cpu={cpu_brand!r}); "
            "failing closed",
        )

    return _fail(
        HardwareProvenance.EXTERNAL_PROVIDER,
        "Genuine Apple hardware could not be verified: unexpected "
        f"kern.hv_vmm_present={hv_vmm_present!r} (hw.model={hw_model!r}); failing closed",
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
    runner = run_tool if run_tool is not None else _default_run_sysctl
    raw_bytes, err = _read_sysctl(
        sysctl_bin, "hw.memsize", run_tool=runner, timeout=timeout, deadline=deadline
    )
    if err is not None or raw_bytes is None or not _ASCII_DIGITS_RE.match(raw_bytes):
        return 0.0, False
    if len(raw_bytes) > 20:
        return 0.0, False
    mem_bytes = int(raw_bytes)
    if mem_bytes <= 0 or mem_bytes > (1 << 64) - 1:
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
        run_tool=run_tool,
        timeout=timeout,
        deadline=deadline,
    )
    return gb if measured_ok else 1.0


__all__ = [
    "DarwinHardwareCheck",
    "probe_darwin_hardware_provenance",
    "probe_darwin_memory_gb",
    "probe_darwin_memory_gb_checked",
]
