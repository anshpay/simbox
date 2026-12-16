from __future__ import annotations

import contextlib
import math
import os
import re
import shutil
import statistics
import tempfile
import time
from dataclasses import dataclass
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
_ERROR_CANDIDATE_RE = re.compile(
    r"FATAL\b|reims-vgpu[^\S\r\n]++(?:ERROR|FATAL)\b|"
    r"(?i:vk_error_device_lost|vk_error_out_of_date|error_device_lost|error_out_of_date|"
    r"swapchain[^\S\r\n]|swap[^\S\r\n])"
)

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
        return {
            "gpu_name": self.gpu_name,
            "driver": self.driver,
            "metal_pipelines_created": self.metal_pipelines_created,
            "metal_pipelines_finished": self.metal_pipelines_finished,
            "direct_dispatches": self.direct_dispatches,
            "command_buffers": self.command_buffers,
            "over_copies": self.over_copies,
            "scanout_imports": self.scanout_imports,
            "swap_errors": self.swap_errors,
        }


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
        return {
            "vm_name": self.vm_name,
            "profile": self.profile,
            "arch": self.arch,
            "qmp_screendump_ms": self.qmp_screendump_ms,
            "screendump_bytes": self.screendump_bytes,
            "screendump_format": self.screendump_format,
            "ssh_rtt_ms": self.ssh_rtt_ms,
            "simctl_list_ms": self.simctl_list_ms,
            "gpu_telemetry": self.gpu_telemetry.to_dict(),
            "smooth_verdict": self.smooth_verdict,
            "notes": list(self.notes),
        }


def _line_has_swap_error(line: str) -> bool:
    if _VK_SWAP_ERROR_RE.search(line):
        return True
    sc_match = _SWAPCHAIN_PREFIX_RE.search(line)
    if sc_match is not None and _ERR_FAIL_LOST_RE.search(line, sc_match.end()):
        return True
    sw_match = _SWAP_PREFIX_RE.search(line)
    return sw_match is not None and _ERR_FAIL_RE.search(line, sw_match.end()) is not None


def _collect_candidate_line_starts(haystack: str, needle: str, out: set[int]) -> None:
    """Record the start index of every line in haystack containing needle (C-speed str.find)."""
    pos = 0
    text_len = len(haystack)
    while pos < text_len:
        idx = haystack.find(needle, pos)
        if idx == -1:
            break
        nl = haystack.rfind("\n", pos, idx)
        out.add(nl + 1 if nl != -1 else pos)
        line_end = haystack.find("\n", idx)
        if line_end == -1:
            break
        pos = line_end + 1


def _is_swap_error_line(line: str) -> bool:
    if ("FATAL" in line or "ERROR" in line) and _REIMS_ERROR_LINE_RE.search(line):
        return True
    if "reims-vgpu INFO" in line and "ERROR_INVALID_EXTERNAL_HANDLE" in line:
        # Benign dma-buf fallback informational note from reims_vgpu_vulkan::rt_platform.
        return False
    return _line_has_swap_error(line)


def _split_qemu_log_header(log_text: str) -> tuple[str, str]:
    """Split reims-ctl command header and runtime body around the '----' separator."""
    match = _QEMU_LOG_HEADER_SEP_RE.search(log_text)
    if match is None:
        return "", log_text
    header_end = match.start()
    if header_end > 0 and log_text[header_end - 1] == "\n":
        header_end -= 1
        if header_end > 0 and log_text[header_end - 1] == "\r":
            header_end -= 1
    body_start = match.end()
    if body_start < len(log_text) and log_text[body_start] == "\n":
        body_start += 1
    return log_text[:header_end], log_text[body_start:]


def _detect_arch_and_accel_from_qemu_log(log_text: str) -> tuple[str | None, str | None]:
    """Infer QEMU guest architecture and accelerator from qemu.log startup header."""
    if not log_text:
        return None, None
    header, _ = _split_qemu_log_header(log_text)
    probe = header if header else log_text[:_QEMU_LOG_HEAD_BYTES]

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


def _search_lines_with_prefix(
    text: str, prefix: str, regex: re.Pattern[str]
) -> re.Match[str] | None:
    """Match regex anchored at the first occurrence of prefix on each matching line (O(N))."""
    pos = 0
    text_len = len(text)
    while pos < text_len:
        idx = text.find(prefix, pos)
        if idx == -1:
            return None
        line_end = text.find("\n", idx)
        if line_end == -1:
            line_end = text_len
        match = regex.match(text, idx, line_end)
        if match is not None:
            return match
        pos = line_end + 1
    return None


def parse_reims_qemu_log(log_text: str) -> GpuTelemetry:
    """Parse real reims-vgpu GPU device, pipeline, dispatch, and error lines from qemu.log."""
    if not isinstance(log_text, str) or not log_text:
        return GpuTelemetry()

    _, body_text = _split_qemu_log_header(log_text)

    gpu_name: str | None = None
    for prefix, regex in (
        ("the rt platform's device:", _RT_PLATFORM_DEVICE_RE),
        ("the library's GPU is Vulkan device ", _LIBRARY_GPU_TYPED_RE),
        ("the library's GPU is Vulkan device ", _LIBRARY_GPU_FALLBACK_RE),
        ("Vulkan device ", _VULKAN_DEVICE_TYPED_RE),
        ("Vulkan device ", _VULKAN_DEVICE_FALLBACK_RE),
    ):
        if prefix not in body_text:
            continue
        match = _search_lines_with_prefix(body_text, prefix, regex)
        if match:
            candidate = match.group(1).strip()
            if candidate:
                gpu_name = candidate
                break

    driver: str | None = None
    for prefix, driver_regex in (
        ("the rt platform's device:", _RT_PLATFORM_DRIVER_RE),
        ("Vulkan device ", _VULKAN_DEVICE_DRIVER_RE),
    ):
        if prefix not in body_text:
            continue
        dmatch = _search_lines_with_prefix(body_text, prefix, driver_regex)
        if dmatch:
            driver = dmatch.group(1).strip() or None
            if driver:
                break

    metrics: dict[str, int] = {
        "metal_pipelines_created": 0,
        "metal_pipelines_finished": 0,
        "direct_dispatches": 0,
        "command_buffers": 0,
        "over_copies": 0,
        "scanout_imports": 0,
    }
    if "rt-" in body_text:
        for match in _RT_METRICS_RE.finditer(body_text):
            start = match.start()
            if start > 0:
                prev_ch = body_text[start - 1]
                if prev_ch.isalnum() or prev_ch == "_":
                    continue
            key = match.lastgroup
            if key is not None:
                value = int(match.group(key))
                if value > metrics[key]:
                    metrics[key] = value
    if "surface order:" in body_text:
        best_cb = 0
        for match in _SURFACE_ORDER_RE.finditer(body_text):
            value = int(match.group(1))
            if value > best_cb:
                best_cb = value
        metrics["command_buffers"] = best_cb

    swap_errors = 0
    text_len = len(body_text)
    if body_text.isascii():
        candidate_starts: set[int] = set()
        for needle in ("FATAL", "ERROR"):
            if needle in body_text:
                _collect_candidate_line_starts(body_text, needle, candidate_starts)
        body_lower = body_text.lower()
        for lower_needle in ("error_device_lost", "error_out_of_date", "swap"):
            if lower_needle in body_lower:
                _collect_candidate_line_starts(body_lower, lower_needle, candidate_starts)
        for line_start in candidate_starts:
            line_end = body_text.find("\n", line_start)
            if line_end == -1:
                line_end = text_len
            eff_end = (
                line_end - 1
                if (line_end > line_start and body_text[line_end - 1] == "\r")
                else line_end
            )
            if _is_swap_error_line(body_text[line_start:eff_end]):
                swap_errors += 1
    else:
        search_pos = 0
        while search_pos < text_len:
            match = _ERROR_CANDIDATE_RE.search(body_text, search_pos)
            if match is None:
                break
            pos = match.start()
            nl = body_text.rfind("\n", search_pos, pos)
            line_start = nl + 1 if nl != -1 else search_pos
            line_end = body_text.find("\n", pos)
            if line_end == -1:
                line_end = text_len
            search_pos = line_end + 1
            eff_end = (
                line_end - 1
                if (line_end > line_start and body_text[line_end - 1] == "\r")
                else line_end
            )
            if _is_swap_error_line(body_text[line_start:eff_end]):
                swap_errors += 1

    return GpuTelemetry(
        gpu_name=gpu_name,
        driver=driver,
        metal_pipelines_created=metrics["metal_pipelines_created"],
        metal_pipelines_finished=metrics["metal_pipelines_finished"],
        direct_dispatches=metrics["direct_dispatches"],
        command_buffers=metrics["command_buffers"],
        over_copies=metrics["over_copies"],
        scanout_imports=metrics["scanout_imports"],
        swap_errors=swap_errors,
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
    if is_tcg:
        if normalized_arch in ("arm64", "aarch64"):
            arch_label = "ARM64"
        elif normalized_arch in ("x86_64", "amd64", "x64"):
            arch_label = "x86_64"
        else:
            arch_label = "Guest"
        if qmp_ms > 200.0 or (ssh_ms is not None and ssh_ms > 500.0):
            notes.append(
                f"{arch_label} multi-threaded TCG emulation latency observed; prefer x86_64 KVM "
                "for fastest interactive throughput."
            )
            return "slow_tcg", notes
        if qmp_partial_failure:
            notes.append(
                "QMP screendump sampling stopped early on error; cannot classify VM as smooth."
            )
            return "degraded", notes
        if ssh_failed:
            notes.append("Requested guest SSH probe failed; cannot classify VM as smooth.")
            return "degraded", notes
        if ssh_partial_failure:
            notes.append(
                "Guest SSH RTT sampling stopped early on error; cannot classify VM as smooth."
            )
            return "degraded", notes
        if gpu_telemetry.gpu_name is None:
            return "degraded", notes
        notes.append(f"{arch_label} TCG VM responding smoothly with Vulkan vGPU.")
        return "smooth", notes

    if qmp_partial_failure:
        notes.append(
            "QMP screendump sampling stopped early on error; cannot classify VM as smooth."
        )
        return "degraded", notes

    if ssh_failed:
        notes.append("Requested guest SSH probe failed; cannot classify VM as smooth.")
        return "degraded", notes

    if ssh_partial_failure:
        notes.append("Guest SSH RTT sampling stopped early on error; cannot classify VM as smooth.")
        return "degraded", notes

    if gpu_telemetry.gpu_name is None:
        return "degraded", notes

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

    head_text = head_bytes.decode("utf-8", errors="replace")
    tail_text = tail_bytes.decode("utf-8", errors="replace")
    if "\n" in head_text:
        head_text = head_text.rsplit("\n", 1)[0]
    if "\n" in tail_text:
        tail_text = tail_text.split("\n", 1)[1]
    return f"{head_text}\n{tail_text}"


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

    vm_dir = vm_manager.vm_dir(clean_name)
    qemu_log_text = _read_qemu_log(vm_dir)
    gpu_telemetry = parse_reims_qemu_log(qemu_log_text)

    record = get_vm_record(vm_manager.paths, clean_name)
    detected_arch, detected_accel = _detect_arch_and_accel_from_qemu_log(qemu_log_text)
    profile = record.profile if record else "unknown"
    arch = record.arch if record else (detected_arch or "unknown")
    accel = detected_accel

    notes: list[str] = []
    latencies_ms: list[float] = []
    byte_sizes: list[int] = []

    try:
        temp_dir = Path(tempfile.mkdtemp(prefix="simbox-bench-"))
    except OSError as exc:
        raise VmError(f"Failed to create temporary benchmark directory: {exc}") from exc

    try:
        try:
            with vm_manager.qmp_session(clean_name) as qmp:
                for idx in range(samples):
                    frame_path = temp_dir / f"frame-{idx}.{screendump_format}"
                    saved: Path | None = None
                    t0 = time.perf_counter()
                    try:
                        try:
                            saved = qmp.screendump(frame_path, fmt=screendump_format)
                        except QmpError as exc:
                            notes.append(f"QMP screendump sample {idx + 1} failed: {exc.message}")
                            break
                        elapsed_ms = (time.perf_counter() - t0) * 1000.0
                        latencies_ms.append(elapsed_ms)
                        try:
                            byte_sizes.append(saved.stat().st_size)
                        except OSError:
                            byte_sizes.append(0)
                    finally:
                        with contextlib.suppress(OSError):
                            frame_path.unlink(missing_ok=True)
                        if saved is not None and saved != frame_path and saved.parent == temp_dir:
                            with contextlib.suppress(OSError):
                                saved.unlink(missing_ok=True)
        except QmpError as exc:
            notes.append(f"QMP screendump sample {len(latencies_ms) + 1} failed: {exc.message}")
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)

    if 0 < len(latencies_ms) < samples:
        notes.append(
            f"Screendump median computed from {len(latencies_ms)}/{samples} samples "
            "(stopped early on QMP error)."
        )

    qmp_screendump_ms: float | None = (
        round(float(statistics.median(latencies_ms)), 2) if latencies_ms else None
    )
    screendump_bytes = int(statistics.median(byte_sizes)) if byte_sizes else 0

    ssh_rtt_ms: float | None = None
    simctl_list_ms: float | None = None
    ssh_failed = False
    ssh_partial_failure = False
    if ssh_config is not None:
        ssh_client = GuestSshClient(ssh_config)
        ssh_samples_ms: list[float] = []
        for idx in range(samples):
            t_ssh = time.perf_counter()
            try:
                ssh_client.run("true", timeout=10.0, retry_on_stale_mux=True)
                ssh_samples_ms.append((time.perf_counter() - t_ssh) * 1000.0)
            except SshError as exc:
                if idx == 0:
                    ssh_failed = True
                    notes.append(f"Guest SSH probe unreachable: {exc.message}")
                else:
                    ssh_partial_failure = True
                    notes.append(f"Guest SSH probe sample {idx + 1} failed: {exc.message}")
                break

        if 0 < len(ssh_samples_ms) < samples:
            ssh_partial_failure = True
            notes.append(
                f"SSH RTT median computed from {len(ssh_samples_ms)}/{samples} samples "
                "(stopped early on SSH error)."
            )

        if ssh_samples_ms:
            ssh_rtt_ms = round(float(statistics.median(ssh_samples_ms)), 2)
            if not ssh_partial_failure:
                t_sim = time.perf_counter()
                try:
                    ssh_client.run(
                        "xcrun simctl list devices --json",
                        timeout=_BENCHMARK_SIMCTL_TIMEOUT,
                        retry_on_stale_mux=True,
                    )
                    simctl_list_ms = round((time.perf_counter() - t_sim) * 1000.0, 2)
                except SshError as exc:
                    notes.append(
                        f"simctl probe failed (Xcode/simctl may not be ready): {exc.message}"
                    )

    verdict, verdict_notes = classify_smooth_verdict(
        arch=arch,
        qmp_screendump_ms=qmp_screendump_ms,
        ssh_rtt_ms=ssh_rtt_ms,
        gpu_telemetry=gpu_telemetry,
        accel=accel,
        ssh_failed=ssh_failed,
        ssh_partial_failure=ssh_partial_failure,
        qmp_partial_failure=0 < len(latencies_ms) < samples,
    )
    notes.extend(verdict_notes)

    return BenchmarkReport(
        vm_name=clean_name,
        profile=profile,
        arch=arch,
        qmp_screendump_ms=qmp_screendump_ms,
        screendump_bytes=screendump_bytes,
        ssh_rtt_ms=ssh_rtt_ms,
        simctl_list_ms=simctl_list_ms,
        gpu_telemetry=gpu_telemetry,
        smooth_verdict=verdict,
        notes=notes,
        screendump_format=screendump_format,
    )
