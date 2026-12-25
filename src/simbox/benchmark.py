from __future__ import annotations

import contextlib
import math
import os
import re
import statistics
import tempfile
import time
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from simbox.errors import QmpError, SshError, VmError
from simbox.ssh import GuestSshClient, SshConfig
from simbox.vm import VmManager, get_vm_record, validate_vm_name

_RT_PLATFORM_DEVICE_RE = re.compile(
    r"the rt platform's device:[^\S\r\n]*+([^\r\n]+?)\([0-9a-fA-F]{4}:[0-9a-fA-F]{4}\)"
)
_LIBRARY_GPU_TYPED_RE = re.compile(
    r"the library's GPU is Vulkan device [0-9]++,[^\S\r\n]*+([^\r\n]+?)"
    r"\((?:integrated|discrete|virtual|cpu|other)\b"
)
_LIBRARY_GPU_FALLBACK_RE = re.compile(
    r"the library's GPU is Vulkan device [0-9]++,[^\S\r\n]*+([^\r\n:]+)"
)
_VULKAN_DEVICE_TYPED_RE = re.compile(
    r"Vulkan device [0-9]++:[^\S\r\n]*+([^\r\n]+?)"
    r"\((?:integrated|discrete|virtual|cpu|other)\b"
)
_VULKAN_DEVICE_FALLBACK_RE = re.compile(r"Vulkan device [0-9]++:[^\S\r\n]*+([^\r\n(]+)")
_RT_PLATFORM_DRIVER_RE = re.compile(
    r"the rt platform's device:[^\r\n]*?,[^\S\r\n]*+driver[^\S\r\n]++([^,\r\n;]+)"
)
_VULKAN_DEVICE_DRIVER_RE = re.compile(
    r"Vulkan device [0-9]++:[^\r\n]*?,[^\S\r\n]*+driver[^\S\r\n]++([^,\r\n;)]+)"
)

_GPU_NAME_RULES = (
    ("the rt platform's device:", _RT_PLATFORM_DEVICE_RE),
    ("the library's GPU is Vulkan device ", _LIBRARY_GPU_TYPED_RE),
    ("the library's GPU is Vulkan device ", _LIBRARY_GPU_FALLBACK_RE),
    ("Vulkan device ", _VULKAN_DEVICE_TYPED_RE),
    ("Vulkan device ", _VULKAN_DEVICE_FALLBACK_RE),
)
_DRIVER_RULES = (
    ("the rt platform's device:", _RT_PLATFORM_DRIVER_RE),
    ("Vulkan device ", _VULKAN_DEVICE_DRIVER_RE),
)

_QEMU_LOG_HEADER_SEP_RE = re.compile(r"^[ \t]*----[ \t]*\r?$", flags=re.MULTILINE)

_RT_METRICS_RE = re.compile(
    r"rt-(?:"
    r"pipelines-created\s+(?P<metal_pipelines_created>[0-9]+)|"
    r"finished-pipelines\s+(?P<metal_pipelines_finished>[0-9]+)|"
    r"dispatches-direct\s+(?P<direct_dispatches>[0-9]+)|"
    r"over-copies\s+(?P<over_copies>[0-9]+)|"
    r"imports-scanout\s+(?P<scanout_imports>[0-9]+)"
    r")\b"
)
_SURFACE_ORDER_RE = re.compile(r"surface order:\s*([0-9]+)\s+command buffers\b")

_REIMS_ERROR_LINE_RE = re.compile(r"(?:^|\s)(?:FATAL\b|reims-vgpu[^\S\r\n]++(?:ERROR|FATAL)\b)")
_VK_SWAP_ERROR_RE = re.compile(
    r"(?:VK_ERROR_DEVICE_LOST|VK_ERROR_OUT_OF_DATE|ERROR_DEVICE_LOST|ERROR_OUT_OF_DATE)",
    flags=re.IGNORECASE,
)
_SWAPCHAIN_PREFIX_RE = re.compile(r"swapchain[^\S\r\n]", flags=re.IGNORECASE)
_SWAP_PREFIX_RE = re.compile(r"swap[^\S\r\n]", flags=re.IGNORECASE)
_ERR_FAIL_LOST_RE = re.compile(r"(?:error|fail|lost)", flags=re.IGNORECASE)
_ERR_FAIL_RE = re.compile(r"(?:error|fail)", flags=re.IGNORECASE)
_VALID_BENCHMARK_FORMATS = frozenset({"ppm", "png"})

_QEMU_ACCEL_TCG_RE = re.compile(r"(?:-accel(?:=|\s+)['\"]?tcg\b|accel=tcg\b)")
_QEMU_ACCEL_KVM_RE = re.compile(
    r"(?:-accel(?:=|\s+)['\"]?kvm\b|accel=kvm\b|(?:^|\s)['\"]?-enable-kvm['\"]?(?=\s|$))"
)

_QEMU_LOG_HEAD_BYTES = 64 * 1024  # 64 KiB startup header cap
_MAX_QEMU_LOG_BYTES = 8 * 1024 * 1024  # 8 MiB tail read cap
_MAX_BENCHMARK_SAMPLES = 100
_BENCHMARK_SIMCTL_TIMEOUT = 60.0  # Allow cold-boot simdiskimaged runtime mount


@dataclass(frozen=True)
class GpuTelemetry:
    """Parsed Vulkan / Metal vGPU telemetry from reims-vgpu's qemu.log."""

    gpu_name: str | None = None
    driver: str | None = None
    metal_pipelines_created: int = 0
    metal_pipelines_finished: int = 0
    direct_dispatches: int = 0
    command_buffers: int = 0
    over_copies: int = 0
    scanout_imports: int = 0
    swap_errors: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class BenchmarkReport:
    """Objective VM responsiveness and GPU pipeline benchmark report."""

    vm_name: str
    profile: str
    arch: str
    qmp_screendump_ms: float | None
    screendump_bytes: int
    ssh_rtt_ms: float | None
    simctl_list_ms: float | None
    gpu_telemetry: GpuTelemetry
    smooth_verdict: str
    notes: list[str]
    screendump_format: str = "ppm"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _is_swap_error_line(line: str) -> bool:
    folded = line.casefold()
    if "error" not in folded and "swap" not in folded and "FATAL" not in line:
        return False
    if _REIMS_ERROR_LINE_RE.search(line):
        return True
    if "reims-vgpu INFO" in line and "ERROR_INVALID_EXTERNAL_HANDLE" in line:
        # Benign dma-buf fallback informational note from reims_vgpu_vulkan::rt_platform.
        return False
    if _VK_SWAP_ERROR_RE.search(line):
        return True
    # Two linear searches per rule: one combined pattern would backtrack quadratically.
    for prefix, failure in (
        (_SWAPCHAIN_PREFIX_RE, _ERR_FAIL_LOST_RE),
        (_SWAP_PREFIX_RE, _ERR_FAIL_RE),
    ):
        start = prefix.search(line)
        if start is not None and failure.search(line, start.end()):
            return True
    return False


def _split_qemu_log_header(log_text: str) -> tuple[str, str]:
    """Split reims-ctl command header and runtime body around the '----' separator."""
    match = _QEMU_LOG_HEADER_SEP_RE.search(log_text)
    if match is None:
        return "", log_text
    header = log_text[: match.start()].removesuffix("\n").removesuffix("\r")
    return header, log_text[match.end() :].removeprefix("\n")


def _detect_arch_and_accel_from_qemu_log(log_text: str) -> tuple[str | None, str | None]:
    """Infer QEMU guest architecture and accelerator from qemu.log startup header."""
    header, _ = _split_qemu_log_header(log_text)
    probe = header or log_text[:_QEMU_LOG_HEAD_BYTES]

    arch: str | None = None
    if "qemu-system-aarch64" in probe:
        arch = "arm64"
    elif "qemu-system-x86_64" in probe:
        arch = "x86_64"

    accel: str | None = None
    if _QEMU_ACCEL_TCG_RE.search(probe):
        accel = "tcg"
    elif _QEMU_ACCEL_KVM_RE.search(probe):
        accel = "kvm"

    return arch, accel


def _first_capture(text: str, rules: Sequence[tuple[str, re.Pattern[str]]]) -> str | None:
    """Return group 1 of the first rule matching at its prefix on some line (O(N) per rule)."""
    for prefix, regex in rules:
        idx = text.find(prefix)
        while idx != -1:
            line_end = text.find("\n", idx)
            if line_end == -1:
                line_end = len(text)
            match = regex.match(text, idx, line_end)
            if match is not None:
                if captured := match.group(1).strip():
                    return captured
                break
            idx = text.find(prefix, line_end)
    return None


def parse_reims_qemu_log(log_text: str) -> GpuTelemetry:
    """Parse real reims-vgpu GPU device, pipeline, dispatch, and error lines from qemu.log."""
    if not isinstance(log_text, str) or not log_text:
        return GpuTelemetry()

    _, body = _split_qemu_log_header(log_text)
    counters: dict[str, int] = {}
    for match in _RT_METRICS_RE.finditer(body):
        before = body[match.start() - 1 : match.start()]
        key = match.lastgroup
        if key is not None and not (before.isalnum() or before == "_"):
            counters[key] = max(counters.get(key, 0), int(match.group(key)))

    return GpuTelemetry(
        gpu_name=_first_capture(body, _GPU_NAME_RULES),
        driver=_first_capture(body, _DRIVER_RULES),
        command_buffers=max((int(n) for n in _SURFACE_ORDER_RE.findall(body)), default=0),
        swap_errors=sum(_is_swap_error_line(line) for line in body.split("\n")),
        **counters,
    )


def _validate_optional_latency_ms(value: float | None, label: str) -> float | None:
    if value is None:
        return None
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0
    ):
        raise VmError(f"{label} must be a finite number >= 0, got {value!r}")
    return float(value)


def classify_smooth_verdict(
    arch: str,
    qmp_screendump_ms: float | None,
    ssh_rtt_ms: float | None,
    gpu_telemetry: GpuTelemetry,
    *,
    accel: str | None = None,
    ssh_failed: bool = False,
    ssh_partial_failure: bool = False,
    qmp_partial_failure: bool = False,
) -> tuple[str, list[str]]:
    """Classify VM smoothness into 'smooth' | 'degraded' | 'slow_tcg' | 'not_booted'."""
    qmp_ms = _validate_optional_latency_ms(qmp_screendump_ms, "qmp_screendump_ms")
    ssh_ms = _validate_optional_latency_ms(ssh_rtt_ms, "ssh_rtt_ms")
    notes: list[str] = []

    if qmp_ms is None:
        notes.append("QMP screendump unavailable; VM appears stopped or not booted.")
        return "not_booted", notes

    if gpu_telemetry.gpu_name:
        driver_desc = f" ({gpu_telemetry.driver})" if gpu_telemetry.driver else ""
        notes.append(f"Vulkan vGPU active: {gpu_telemetry.gpu_name}{driver_desc}.")
    else:
        notes.append("No reims-vgpu Vulkan device line found in logs/qemu.log.")

    if gpu_telemetry.swap_errors > 0:
        notes.append(
            f"Detected {gpu_telemetry.swap_errors} reims-vgpu fatal/swap error(s) in qemu.log."
        )
        return "degraded", notes

    if qmp_ms > 1500.0:
        notes.append(f"High QMP screendump latency ({qmp_ms:.1f} ms > 1500 ms).")
        return "degraded", notes

    if ssh_ms is not None and ssh_ms > 3000.0:
        notes.append(f"High guest SSH RTT ({ssh_ms:.1f} ms > 3000 ms).")
        return "degraded", notes

    normalized_arch = arch.strip().lower()
    is_tcg = (accel is None and normalized_arch in ("arm64", "aarch64")) or (
        accel is not None and accel.strip().lower() == "tcg"
    )
    arch_label = {
        "arm64": "ARM64",
        "aarch64": "ARM64",
        "x86_64": "x86_64",
        "amd64": "x86_64",
        "x64": "x86_64",
    }.get(normalized_arch, "Guest")
    if is_tcg and (qmp_ms > 200.0 or (ssh_ms is not None and ssh_ms > 500.0)):
        notes.append(
            f"{arch_label} multi-threaded TCG emulation latency observed; prefer x86_64 KVM "
            "for fastest interactive throughput."
        )
        return "slow_tcg", notes

    for failed, problem in (
        (qmp_partial_failure, "QMP screendump sampling stopped early on error"),
        (ssh_failed, "Requested guest SSH probe failed"),
        (ssh_partial_failure, "Guest SSH RTT sampling stopped early on error"),
    ):
        if failed:
            notes.append(f"{problem}; cannot classify VM as smooth.")
            return "degraded", notes

    if gpu_telemetry.gpu_name is None:
        return "degraded", notes

    if is_tcg:
        notes.append(f"{arch_label} TCG VM responding smoothly with Vulkan vGPU.")
        return "smooth", notes

    if qmp_ms <= 250.0 and (ssh_ms is None or ssh_ms <= 500.0):
        notes.append("KVM VM framebuffer and control plane responding smoothly.")
        return "smooth", notes

    notes.append(
        f"Elevated latency on {arch or 'unknown'} VM "
        f"(screendump={qmp_ms:.1f} ms"
        + (f", ssh_rtt={ssh_ms:.1f} ms" if ssh_ms is not None else "")
        + ")."
    )
    return "degraded", notes


def _read_qemu_log(vm_dir: Path) -> str:
    """Read both startup head (64 KiB) and tail (8 MiB) of qemu.log so GPU info isn't lost."""
    log_path = vm_dir / "logs" / "qemu.log"
    try:
        with log_path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            if size <= _QEMU_LOG_HEAD_BYTES + _MAX_QEMU_LOG_BYTES:
                fh.seek(0)
                return fh.read().decode("utf-8", errors="replace")
            fh.seek(0)
            head_bytes = fh.read(_QEMU_LOG_HEAD_BYTES)
            fh.seek(size - _MAX_QEMU_LOG_BYTES)
            tail_bytes = fh.read(_MAX_QEMU_LOG_BYTES)
    except OSError:
        return ""

    # Drop the line each cut went through.
    head_text = head_bytes.decode("utf-8", errors="replace").rsplit("\n", 1)[0]
    tail_text = tail_bytes.decode("utf-8", errors="replace").split("\n", 1)[-1]
    return f"{head_text}\n{tail_text}"


def _sample_screendumps(
    vm_manager: VmManager, name: str, samples: int, fmt: str, notes: list[str]
) -> tuple[list[float], list[int]]:
    """Time QMP screendumps until one fails, returning latencies (ms) and frame sizes."""
    latencies_ms: list[float] = []
    byte_sizes: list[int] = []
    try:
        workspace = tempfile.TemporaryDirectory(prefix="simbox-bench-", ignore_cleanup_errors=True)
    except OSError as exc:
        raise VmError(f"Failed to create temporary benchmark directory: {exc}") from exc
    with workspace as temp_dir:
        try:
            with vm_manager.qmp_session(name) as qmp:
                for idx in range(samples):
                    started = time.perf_counter()
                    saved = qmp.screendump(Path(temp_dir) / f"frame-{idx}.{fmt}", fmt=fmt)
                    latencies_ms.append((time.perf_counter() - started) * 1000.0)
                    try:
                        byte_sizes.append(saved.stat().st_size)
                    except OSError:
                        byte_sizes.append(0)
                    with contextlib.suppress(OSError):
                        for frame in Path(temp_dir).iterdir():
                            frame.unlink()
        except QmpError as exc:
            notes.append(f"QMP screendump sample {len(latencies_ms) + 1} failed: {exc.message}")
    if 0 < len(latencies_ms) < samples:
        notes.append(
            f"Screendump median computed from {len(latencies_ms)}/{samples} samples "
            "(stopped early on QMP error)."
        )
    return latencies_ms, byte_sizes


def _sample_ssh(
    client: GuestSshClient, samples: int, notes: list[str]
) -> tuple[list[float], float | None]:
    """Time guest SSH round trips until one fails, then `simctl list` if none did."""

    def timed(command: str, timeout: float) -> float:
        started = time.perf_counter()
        client.run(command, timeout=timeout, retry_on_stale_mux=True)
        return (time.perf_counter() - started) * 1000.0

    rtts_ms: list[float] = []
    try:
        for _ in range(samples):
            rtts_ms.append(timed("true", 10.0))
    except SshError as exc:
        if not rtts_ms:
            notes.append(f"Guest SSH probe unreachable: {exc.message}")
        else:
            notes.append(f"Guest SSH probe sample {len(rtts_ms) + 1} failed: {exc.message}")
            notes.append(
                f"SSH RTT median computed from {len(rtts_ms)}/{samples} samples "
                "(stopped early on SSH error)."
            )
        return rtts_ms, None

    try:
        return rtts_ms, round(
            timed("xcrun simctl list devices --json", _BENCHMARK_SIMCTL_TIMEOUT), 2
        )
    except SshError as exc:
        notes.append(f"simctl probe failed (Xcode/simctl may not be ready): {exc.message}")
        return rtts_ms, None


def _median_ms(latencies_ms: list[float]) -> float | None:
    return round(float(statistics.median(latencies_ms)), 2) if latencies_ms else None


def run_vm_benchmark(
    vm_manager: VmManager,
    name: str,
    *,
    ssh_config: SshConfig | None = None,
    samples: int = 3,
    screendump_format: str = "ppm",
) -> BenchmarkReport:
    """Measure QMP screendump latency, parse reims-vgpu GPU telemetry, and probe SSH/simctl RTT."""
    clean_name = validate_vm_name(name)
    if (
        isinstance(samples, bool)
        or not isinstance(samples, int)
        or not (1 <= samples <= _MAX_BENCHMARK_SAMPLES)
    ):
        raise VmError(
            f"samples must be an integer between 1 and {_MAX_BENCHMARK_SAMPLES}, got {samples!r}"
        )
    if not isinstance(screendump_format, str) or screendump_format not in _VALID_BENCHMARK_FORMATS:
        raise VmError(
            f"screendump_format must be one of {sorted(_VALID_BENCHMARK_FORMATS)}, "
            f"got {screendump_format!r}"
        )

    qemu_log_text = _read_qemu_log(vm_manager.vm_dir(clean_name))
    gpu_telemetry = parse_reims_qemu_log(qemu_log_text)
    record = get_vm_record(vm_manager.paths, clean_name)
    detected_arch, accel = _detect_arch_and_accel_from_qemu_log(qemu_log_text)
    arch = record.arch if record else (detected_arch or "unknown")

    notes: list[str] = []
    latencies_ms, byte_sizes = _sample_screendumps(
        vm_manager, clean_name, samples, screendump_format, notes
    )
    qmp_screendump_ms = _median_ms(latencies_ms)

    rtts_ms: list[float] = []
    simctl_list_ms: float | None = None
    if ssh_config is not None:
        rtts_ms, simctl_list_ms = _sample_ssh(GuestSshClient(ssh_config), samples, notes)
    ssh_rtt_ms = _median_ms(rtts_ms)

    verdict, verdict_notes = classify_smooth_verdict(
        arch=arch,
        qmp_screendump_ms=qmp_screendump_ms,
        ssh_rtt_ms=ssh_rtt_ms,
        gpu_telemetry=gpu_telemetry,
        accel=accel,
        ssh_failed=ssh_config is not None and not rtts_ms,
        ssh_partial_failure=0 < len(rtts_ms) < samples,
        qmp_partial_failure=0 < len(latencies_ms) < samples,
    )
    return BenchmarkReport(
        vm_name=clean_name,
        profile=record.profile if record else "unknown",
        arch=arch,
        qmp_screendump_ms=qmp_screendump_ms,
        screendump_bytes=int(statistics.median(byte_sizes)) if byte_sizes else 0,
        ssh_rtt_ms=ssh_rtt_ms,
        simctl_list_ms=simctl_list_ms,
        gpu_telemetry=gpu_telemetry,
        smooth_verdict=verdict,
        notes=notes + verdict_notes,
        screendump_format=screendump_format,
    )
