from __future__ import annotations

import argparse
import contextlib
import importlib
import json
import math
import os
import re
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox import __version__
from simbox.errors import DriverError, IphoneBridgeError, SimboxError, SshError, VmError
from simbox.paths import SimboxPaths

if TYPE_CHECKING:
    from simbox.benchmark import BenchmarkReport
    from simbox.drivers import DriverArtifact, DriverBundleManifest
    from simbox.engine import EngineStatus, LibCheckResult
    from simbox.iphone import (
        GuestEnvironmentInfo,
        SimulatorDevice,
        SimulatorDisplay,
        SshConfig,
        UnwedgeResult,
    )
    from simbox.macos27 import EacsMonitorResult
    from simbox.optimize import OptimizeReport, PinResult
    from simbox.profiles import MacDisplayPreset, VmProfile
    from simbox.smoke import SmokeTestResult
    from simbox.vm import VmStandbyBenchmarkResult, VmWakeResult
    from simbox.x86sim import (
        DarlingCliSummary,
        NativeBenchmarkResult,
        NativeBootResult,
        NativeDevicePreset,
        NativeDuoReadiness,
        X86SimDevice,
        X86SimDeviceModel,
        X86SimGpuReport,
        X86SimInstallStatus,
        X86SimPair,
        X86SimReadiness,
        X86SimRuntime,
        X86SimRuntimeDeleteResult,
    )

_DISK_CONTROLLER_CHOICES: tuple[str, ...] = ("ahci", "nvme", "virtio")

_LAZY_ATTRS: dict[str, tuple[str, str]] = {
    "BenchmarkReport": ("simbox.benchmark", "BenchmarkReport"),
    "run_vm_benchmark": ("simbox.benchmark", "run_vm_benchmark"),
    "format_doctor_report": ("simbox.doctor", "format_doctor_report"),
    "run_doctor": ("simbox.doctor", "run_doctor"),
    "DriverArtifact": ("simbox.drivers", "DriverArtifact"),
    "DriverBundleManifest": ("simbox.drivers", "DriverBundleManifest"),
    "inspect_reims_guest_drivers": ("simbox.drivers", "inspect_reims_guest_drivers"),
    "resolve_reims_source_dir": ("simbox.drivers", "resolve_reims_source_dir"),
    "stage_hybrid_driver_overlay": ("simbox.drivers", "stage_hybrid_driver_overlay"),
    "EngineStatus": ("simbox.engine", "EngineStatus"),
    "LibCheckResult": ("simbox.engine", "LibCheckResult"),
    "check_engine_libs": ("simbox.engine", "check_engine_libs"),
    "get_engine_status": ("simbox.engine", "get_engine_status"),
    "install_engine_from_source": ("simbox.engine", "install_engine_from_source"),
    "install_prebuilt_engine": ("simbox.engine", "install_prebuilt_engine"),
    "GuestEnvironmentInfo": ("simbox.iphone", "GuestEnvironmentInfo"),
    "GuestSshClient": ("simbox.iphone", "GuestSshClient"),
    "IphoneBridge": ("simbox.iphone", "IphoneBridge"),
    "SimulatorDevice": ("simbox.iphone", "SimulatorDevice"),
    "SimulatorDisplay": ("simbox.iphone", "SimulatorDisplay"),
    "SshConfig": ("simbox.iphone", "SshConfig"),
    "UnwedgeResult": ("simbox.iphone", "UnwedgeResult"),
    "render_ssh_config_entry": ("simbox.iphone", "render_ssh_config_entry"),
    "EacsMonitorResult": ("simbox.macos27", "EacsMonitorResult"),
    "orchestrate_eacs_first_boot": ("simbox.macos27", "orchestrate_eacs_first_boot"),
    "VALID_DISK_CONTROLLERS": ("simbox.optimize", "VALID_DISK_CONTROLLERS"),
    "OptimizeReport": ("simbox.optimize", "OptimizeReport"),
    "PinResult": ("simbox.optimize", "PinResult"),
    "optimize_vm": ("simbox.optimize", "optimize_vm"),
    "pin_vm_threads": ("simbox.optimize", "pin_vm_threads"),
    "MacDisplayPreset": ("simbox.profiles", "MacDisplayPreset"),
    "VmProfile": ("simbox.profiles", "VmProfile"),
    "effective_accelerator": ("simbox.profiles", "effective_accelerator"),
    "get_profile": ("simbox.profiles", "get_profile"),
    "list_mac_display_presets": ("simbox.profiles", "list_mac_display_presets"),
    "list_profiles": ("simbox.profiles", "list_profiles"),
    "SmokeTestResult": ("simbox.smoke", "SmokeTestResult"),
    "run_iphone_smoke_test": ("simbox.smoke", "run_iphone_smoke_test"),
    "VmManager": ("simbox.vm", "VmManager"),
    "VmStandbyBenchmarkResult": ("simbox.vm", "VmStandbyBenchmarkResult"),
    "VmWakeResult": ("simbox.vm", "VmWakeResult"),
    "get_vm_record": ("simbox.vm", "get_vm_record"),
    "parse_snapshot_list": ("simbox.vm", "parse_snapshot_list"),
    "validate_vm_name": ("simbox.vm", "validate_vm_name"),
    "NativeSimulatorClient": ("simbox.x86sim", "NativeSimulatorClient"),
    "describe_gpu_transport": ("simbox.x86sim", "describe_gpu_transport"),
    "get_x86sim_status": ("simbox.x86sim", "get_x86sim_status"),
    "has_usable_udmabuf": ("simbox.x86sim", "has_usable_udmabuf"),
    "install_x86sim": ("simbox.x86sim", "install_x86sim"),
    "list_native_device_presets": ("simbox.x86sim", "list_native_device_presets"),
    "setup_x86sim_xcode_parts": ("simbox.x86sim", "setup_x86sim_xcode_parts"),
    "setup_x86sim_xcode_parts_from_vm": ("simbox.x86sim", "setup_x86sim_xcode_parts_from_vm"),
    "register_turbo_parsers": ("simbox._turbo_cli", "register_turbo_parsers"),
    "handle_host_command": ("simbox._turbo_cli", "handle_host_command"),
    "handle_turbo_command": ("simbox._turbo_cli", "handle_turbo_command"),
    "handle_dev_command": ("simbox._turbo_cli", "handle_dev_command"),
    "NativeTurboClient": ("simbox.turbo", "NativeTurboClient"),
    "audit_host_turbo": ("simbox.turbo", "audit_host_turbo"),
}


def _resolve_attr(name: str) -> Any:
    g = globals()
    if name in g:
        return g[name]
    target = _LAZY_ATTRS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    module = importlib.import_module(module_name)
    return getattr(module, attr_name)


def __getattr__(name: str) -> Any:
    return _resolve_attr(name)


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_LAZY_ATTRS))


_SIM_UDID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\Z"
)


def _print_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _print_output(text: str) -> None:
    if text:
        print(text, end="" if text.endswith("\n") else "\n")


def _format_profile_table(profiles: Sequence[VmProfile]) -> str:
    lines = [
        f"{'NAME':<20} {'MACOS':<10} {'ARCH':<8} {'ACCEL':<6} {'RES':<10} {'MIN FREE':<10} STATUS",
        "-" * 82,
    ]
    for profile in profiles:
        status = "experimental" if profile.experimental else "stable"
        lines.append(
            f"{profile.name:<20} {profile.macos_version:<10} {profile.arch.value:<8} "
            f"{profile.accelerator.value:<6} {profile.resolution:<10} "
            f"{profile.min_free_gb:>4} GiB   {status}"
        )
    return "\n".join(lines)


def _format_profile_detail(profile: VmProfile) -> str:
    eff_accel = _resolve_attr("effective_accelerator")(profile)
    accel_str = (
        f"{eff_accel.value} (expected on this host; profile default: {profile.accelerator.value})"
        if eff_accel is not profile.accelerator
        else f"{profile.accelerator.value} (expected)"
    )
    lines = [
        f"{profile.name} — {profile.title}",
        f"  macOS:         {profile.macos_version} (build {profile.macos_build})",
        f"  iOS SDK:       {profile.ios_sdk_target}",
        f"  Arch / Accel:  {profile.arch.value} / {accel_str}",
        f"  vGPU Driver:   {profile.vgpu_driver}",
        f"  Resources:     {profile.cpus} vCPUs, {profile.memory_gb} GiB RAM, "
        f"{profile.disk_gb} GiB disk",
        f"  Display:       {profile.resolution}",
        f"  Min Free Disk: {profile.min_free_gb} GiB",
        f"  SSH Port:      127.0.0.1:{profile.ssh_port}",
        f"  Experimental:  {'yes' if profile.experimental else 'no'}",
        "  Port Forwards:",
    ]
    for fwd in profile.forwards:
        label = f" ({fwd.label})" if fwd.label else ""
        lines.append(f"    - {fwd.to_reims_spec()}{label}")
    if profile.notes:
        lines.append(f"  Notes:         {profile.notes}")
    return "\n".join(lines)


def _format_mac_display_presets(presets: Sequence[MacDisplayPreset]) -> str:
    lines = [
        f"{'PRESET':<18} {'RESOLUTION':<12} {'REC SPEC':<14} TITLE",
        "-" * 86,
    ]
    for preset in presets:
        spec = f"{preset.recommended_cpus}c / {preset.recommended_memory_gb}G"
        lines.append(f"{preset.name:<18} {preset.resolution:<12} {spec:<14} {preset.title}")
    return "\n".join(lines)


def _format_standby_benchmark(result: VmStandbyBenchmarkResult) -> str:
    cpu_str = f"{result.standby_cpu_pct:.2f}%" if result.standby_cpu_pct is not None else "n/a"
    rss_str = f"{result.standby_rss_mib:.1f} MiB" if result.standby_rss_mib is not None else "n/a"
    lines = [
        f"macOS Instant Standby/Wake Benchmark — {result.vm_name}",
        f"  Standby Operation:  {result.standby_ms:.2f} ms",
        f"  Standby Host CPU:   {cpu_str}",
        f"  Standby Host RSS:   {rss_str}",
        f"  Wake ({result.wake_action}):  {result.wake_ms:.2f} ms",
        f"  vCPU Pinning:       {'applied' if result.pinned else 'skipped'}",
    ]
    if result.ssh_ready_ms is not None:
        lines.append(f"  SSH Ready:          {result.ssh_ready_ms:.2f} ms")
    return "\n".join(lines)


def _format_native_presets(presets: Sequence[NativeDevicePreset]) -> str:
    if not presets:
        return "No native device presets found."
    lines = [
        f"{'PRESET':<20} {'PLATFORM':<9} {'RUNTIME':<10} {'RES':<11} {'MODEL':<34} NOTES",
        "-" * 112,
    ]
    for p in presets:
        lines.append(
            f"{p.alias:<20} {p.platform:<9} {p.recommended_runtime:<10} "
            f"{p.resolution:<11} {p.model:<34} {p.notes}"
        )
    return "\n".join(lines)


def _format_native_pairs(pairs: Sequence[X86SimPair]) -> str:
    if not pairs:
        return "No Apple Watch / iPhone simulator pairs configured."
    lines = [
        f"{'PAIR ID':<38} {'WATCH':<16} {'PHONE':<16} {'ACTIVE':<7} TOGETHER",
        "-" * 92,
    ]
    for pair in pairs:
        lines.append(
            f"{pair.pair_id:<38} {pair.watch_name or pair.watch_udid:<16} "
            f"{pair.phone_name or pair.phone_udid:<16} "
            f"{'yes' if pair.active else 'no':<7} {'on' if pair.together else 'off'}"
        )
    return "\n".join(lines)


def _format_native_runtime_delete(result: X86SimRuntimeDeleteResult) -> str:
    mode = "DRY RUN" if result.dry_run else ("DELETED" if result.deleted else "BLOCKED")
    lines = [f"Native runtime {result.build} ({result.label or result.dir_name}) — {mode}"]
    if result.freed_bytes is not None and not result.dry_run:
        freed_gb = result.freed_bytes / (1024**3)
        lines.append(f"  Freed space:   {freed_gb:.2f} GiB")
    else:
        rt_gb = result.runtime_bytes / (1024**3)
        cache_gb = result.caches_bytes / (1024**3)
        lines.append(f"  Runtime files: {rt_gb:.2f} GiB")
        lines.append(f"  AOT/JIT cache: {cache_gb:.2f} GiB")
    lines.append(f"  Devices on it: {len(result.devices)}")
    if result.blocker:
        lines.append(f"  Blocker:       {result.blocker}")
    return "\n".join(lines)


def _format_native_duo_readiness(report: NativeDuoReadiness) -> str:
    state = "READY" if report.ready_to_create else "NEEDS SETUP"
    free_str = f"{report.free_disk_gb:.1f} GiB" if report.free_disk_gb is not None else "unknown"
    lines = [
        f"iPhone Duo (iPhone19,4 / {report.runtime_build}) — {state}",
        f"  3D Hinge Model (V68.usdz): {'present' if report.v68_usdz_present else 'missing'} "
        f"({report.v68_usdz_path})",
        f"  Runtime {report.runtime_build}:       "
        f"{'installed' if report.runtime_installed else 'not downloaded'}",
        f"  Free Disk Space:           {free_str} (need >= {report.required_peak_gb:.1f} GiB peak)",
    ]
    if report.runtime_url:
        lines.append(f"  Apple CDN URL:             {report.runtime_url}")
    for note in report.notes:
        lines.append(f"  Note:                      {note}")
    return "\n".join(lines)


def _format_darling_cli_summary(summary: DarlingCliSummary) -> str:
    state = "AVAILABLE" if summary.available else "UNAVAILABLE"
    tools_str = ", ".join(summary.sample_tools) if summary.sample_tools else "none"
    lines = [
        f"Linux-Native macOS / Darling Dev Environment — {state}",
        f"  Darling Binary:   {summary.darling_bin or 'not found'}",
        f"  macOS CLI Tools:  {tools_str}",
        f"  Swift Toolchain:  {'ready' if summary.swift_ready else 'not installed'}",
        f"  xtool Builder:    {'ready' if summary.xtool_ready else 'not installed'}",
        f"  iOS/macOS SDK:    {'ready' if summary.sdk_ready else 'not built'}",
        f"  xcresulttool:     {'ready' if summary.xcresulttool_ready else 'not installed'}",
    ]
    return "\n".join(lines)


def _format_engine_status(status: EngineStatus) -> str:
    state = "installed" if status.installed else "not installed"
    rows: list[tuple[str, str]] = [
        ("Version", status.version or "-"),
        ("Tag", status.tag or "-"),
        ("Source", status.source or "-"),
        ("Engine Root", str(status.engine_root) if status.engine_root else "-"),
        ("reims-ctl", str(status.reims_ctl) if status.reims_ctl else "not found"),
        ("qemu-x86_64", str(status.qemu_x86_64) if status.qemu_x86_64 else "not found"),
        ("qemu-aarch64", str(status.qemu_aarch64) if status.qemu_aarch64 else "not found"),
    ]
    for tool_name, tool_path in status.tools.items():
        rows.append((tool_name, str(tool_path) if tool_path else "not found"))
    if status.sha256:
        rows.append(("SHA-256", status.sha256))
    if status.installed_at:
        rows.append(("Installed At", status.installed_at))
    if status.tcg_tb_size_mb is not None:
        rows.append(("TCG TB Cache", f"{status.tcg_tb_size_mb} MiB"))
    if status.qemu_native_march is not None or status.rust_native_cpu is not None:
        if status.qemu_native_march is True and status.rust_native_cpu is True:
            native_str = "yes"
        elif status.qemu_native_march is False and status.rust_native_cpu is False:
            native_str = "no"
        else:
            qemu_label = (
                "native"
                if status.qemu_native_march is True
                else ("non-native" if status.qemu_native_march is False else "unknown")
            )
            rust_label = (
                "native"
                if status.rust_native_cpu is True
                else ("non-native" if status.rust_native_cpu is False else "unknown")
            )
            prefix = (
                "partial"
                if (status.qemu_native_march is True or status.rust_native_cpu is True)
                else "no"
            )
            native_str = f"{prefix} (QEMU: {qemu_label}, Rust: {rust_label})"
        rows.append(("Native CPU", native_str))
    elif status.native_cpu is not None:
        rows.append(("Native CPU", "yes" if status.native_cpu else "no"))
    if status.qom_cast_debug_disabled is not None:
        rows.append(("QOM Cast Debug", "disabled" if status.qom_cast_debug_disabled else "enabled"))
    if status.io_uring_enabled is not None:
        rows.append(("Linux io_uring", "enabled" if status.io_uring_enabled else "disabled"))
    elif status.io_uring_state == "auto":
        rows.append(("Linux io_uring", "auto"))
    if status.qemu_storage_tuned is not None:
        if status.qemu_storage_tuned:
            storage_parts = ["virtio num-queues=4"]
            if status.vmapple_iothread_patched:
                storage_parts.append("vmapple iothread")
            if status.virtio_io_uring_patched:
                storage_parts.append("io_uring")
            rows.append(("QEMU Storage", f"tuned ({', '.join(storage_parts)})"))
        else:
            rows.append(("QEMU Storage", "default"))
    if status.legacy_hda_gated is not None:
        rows.append(
            (
                "Legacy HDA Gate",
                "enabled (REIMS_NO_LEGACY_HDA)" if status.legacy_hda_gated else "disabled",
            )
        )

    width = max(len(label) for label, _ in rows) + 1
    lines = [f"reims-vgpu engine: {state}"]
    for label, value in rows:
        lines.append(f"  {f'{label}:':<{width}} {value}")
    if status.warnings:
        lines.append("  Warnings:")
        for warning in status.warnings:
            lines.append(f"    - {warning}")
    return "\n".join(lines)


def _format_x86sim_install_status(status: X86SimInstallStatus) -> str:
    state = "installed" if status.installed else "not installed"
    rows: list[tuple[str, str]] = [
        ("Binary", str(status.binary_path) if status.binary_path else "not found"),
        ("Version", status.version or "-"),
        ("Tag", status.tag or "-"),
        ("Source", status.source or "-"),
        ("Host", status.host_note or ("supported" if status.host_supported else "unsupported")),
    ]
    if status.sha256:
        rows.append(("SHA-256", status.sha256))
    if status.installed_at:
        rows.append(("Installed At", status.installed_at))
    width = max(len(label) for label, _ in rows) + 1
    lines = [f"x86sim native engine: {state}"]
    for label, value in rows:
        lines.append(f"  {f'{label}:':<{width}} {value}")
    return "\n".join(lines)


def _format_native_readiness(report: X86SimReadiness) -> str:
    state = (
        "READY"
        if report.ready
        else (
            "HOST READY (missing assets)"
            if (report.host_capable and report.missing_assets)
            else "NOT READY"
        )
    )
    lines = [
        f"simbox native (x86sim) — {state}",
        f"  Binary:      {report.binary_path or '-'}",
        f"  Darling:     {report.darling_mode}",
        f"  GPU:         {report.gpu_summary or '-'}",
        f"  AOT:         {'available' if report.aot_available else 'unavailable'}",
        f"  Can Boot:    {'yes' if report.can_boot_now else 'no'}",
        "",
    ]
    badges = {"ok": "[OK]  ", "warn": "[WARN]", "fail": "[FAIL]"}
    for item in report.checks:
        lines.append(f"{badges.get(item.level, '[INFO]')} {item.name:<24} {item.detail}")
        if item.fix and item.level != "ok":
            lines.append(f"       Hint: {item.fix}")
    if report.boot_blockers:
        lines.append("")
        lines.append("Boot blockers:")
        for blocker in report.boot_blockers:
            lines.append(f"  - {blocker}")
    return "\n".join(lines)


def _format_native_gpu_report(report: X86SimGpuReport) -> str:
    describe_fn = _resolve_attr("describe_gpu_transport")
    lines: list[str] = []
    if report.phone:
        cfg_label = report.configured_label or report.configured_gpu or "auto"
        renders_suffix = f" (rendering on {report.renders_on})" if report.renders_on else ""
        lines.append(f"Device {report.phone}: configured={cfg_label}{renders_suffix}")
        if report.needs_restart:
            lines.append("  Note: restart the device to apply the new GPU selection.")
    if not report.gpus:
        lines.append("No Vulkan GPUs detected.")
        return "\n".join(lines)
    lines.append(f"{'#':<3} {'VENDOR':<8} {'TYPE':<11} {'AUTO':<6} {'NAME':<36} DRIVER")
    lines.append("-" * 92)
    for gpu in report.gpus:
        auto_str = "yes" if gpu.is_auto else "-"
        lines.append(
            f"{gpu.index:<3} {gpu.vendor:<8} {gpu.gpu_type:<11} {auto_str:<6} "
            f"{gpu.name:<36} {gpu.driver}"
        )
    auto = report.auto_gpu
    if auto is not None:
        udmabuf_ok = _resolve_attr("has_usable_udmabuf")()
        transport = describe_fn(auto.vendor, udmabuf_shared=udmabuf_ok)
        lines.append("")
        lines.append(f"Default transport ({auto.vendor}): {transport}")
    if report.cpu_missing:
        lines.append(f"Note: {report.cpu_missing}")
    return "\n".join(lines)


def _format_native_devices(devices: Sequence[X86SimDevice]) -> str:
    if not devices:
        return "No Linux-native iOS Simulator devices created yet."
    lines = [
        f"{'NAME':<20} {'STATE':<10} {'MODEL':<26} {'OS':<8} {'RAM MB':<8} GPU",
        "-" * 92,
    ]
    for dev in devices:
        ram_str = f"{dev.memory_mb:.0f}" if dev.memory_mb > 0 else "-"
        gpu_str = dev.gpu_name or "-"
        lines.append(
            f"{dev.name:<20} {dev.state:<10} {dev.model:<26} {dev.os_version:<8} "
            f"{ram_str:<8} {gpu_str}"
        )
    return "\n".join(lines)


def _format_native_models(models: Sequence[X86SimDeviceModel]) -> str:
    if not models:
        return "No simulator device models found."
    lines = [
        f"{'MODEL':<34} {'IDENTIFIER':<16} {'RESOLUTION':<12} {'SCALE':<6} PLATFORM",
        "-" * 82,
    ]
    for model in models:
        lines.append(
            f"{model.name:<34} {model.identifier:<16} {model.resolution:<12} "
            f"@{model.scale}x    {model.platform}"
        )
    return "\n".join(lines)


def _format_native_runtimes(runtimes: Sequence[X86SimRuntime]) -> str:
    if not runtimes:
        return "No Apple simulator runtimes found."
    lines = [
        f"{'BUILD':<12} {'VERSION':<8} {'PLAT':<8} {'SIZE':<9} {'LOCAL':<7} NAME",
        "-" * 88,
    ]
    for rt in runtimes:
        local_str = "yes" if rt.downloaded else "no"
        alt_suffix = f" [alt of {rt.alt_of}]" if rt.alt_of else ""
        lines.append(
            f"{rt.build:<12} {rt.version or '-':<8} {rt.platform:<8} "
            f"{rt.size_gb:>5.1f} GB  {local_str:<7} {rt.name}{alt_suffix}"
        )
    return "\n".join(lines)


def _format_native_boot(result: NativeBootResult) -> str:
    parts = [
        f"Native simulator {result.device}: {result.state} in {result.elapsed_seconds:.2f}s",
    ]
    if result.reached_home:
        parts.append("home screen ready")
    if result.memory_mb is not None and result.memory_mb > 0:
        parts.append(f"{result.memory_mb:.0f} MiB RAM")
    if result.gpu_name:
        parts.append(f"GPU: {result.gpu_name}")
    return " | ".join(parts)


def _format_native_benchmark(result: NativeBenchmarkResult) -> str:
    fps_str = f"{result.fps:.1f} fps" if result.fps is not None else "unavailable"
    os_raw = result.os_version.strip()
    if not os_raw:
        os_label = "unknown OS"
    elif " " in os_raw or any(
        os_raw.lower().startswith(p) for p in ("ios", "ipados", "watchos", "tvos", "visionos")
    ):
        os_label = os_raw
    else:
        os_label = f"iOS {os_raw}"
    lines = [
        f"Native Simulator Benchmark — {result.device} ({result.model}, {os_label})",
        f"  GPU:               {result.gpu_name or 'unknown'} ({result.gpu_vendor})",
        f"  GPU Buffers:       {result.gpu_buffers or 'unknown'}",
        f"  Memory (RSS):      {result.memory_mb:.1f} MiB ({result.processes} processes)",
        f"  GPU Memory:        {result.gpu_memory_mb:.1f} MiB",
        f"  Screenshot Median: {result.screenshot_median_ms:.1f} ms "
        f"(samples: {', '.join(f'{s:.1f}ms' for s in result.screenshot_samples_ms)})",
        f"  Peak 1s FPS:       {fps_str}",
    ]
    return "\n".join(lines)


def _format_lib_checks(results: Sequence[LibCheckResult]) -> str:
    lines = ["Engine shared library checks (ldd):"]
    for item in results:
        if not item.present:
            lines.append(f"  [MISS] {item.binary_name:<20} not installed")
        elif item.error:
            lines.append(f"  [FAIL] {item.binary_name:<20} {item.error}")
        elif item.missing_libs:
            missing_str = ", ".join(item.missing_libs)
            lines.append(f"  [FAIL] {item.binary_name:<20} missing: {missing_str}")
        else:
            lines.append(f"  [OK]   {item.binary_name:<20} {item.binary_path}")
    if not any(r.binary_name.startswith("qemu-system-") and r.present for r in results):
        lines.append(
            "  [FAIL] qemu-system          no QEMU binary installed (run 'simbox engine install')"
        )
    return "\n".join(lines)


def _format_vm_list(vms: Sequence[dict[str, Any]]) -> str:
    if not vms:
        return "No VMs found."
    lines = [
        f"{'NAME':<20} {'STATE':<10} {'PROFILE':<20} {'ARCH':<8} {'SSH PORT':<10} SOURCE",
        "-" * 82,
    ]
    for vm in vms:
        if not vm.get("present_in_reims", True):
            state = "missing"
            source = "simbox-only"
        else:
            raw_state = vm.get("state")
            if isinstance(raw_state, str) and raw_state.strip():
                state = raw_state.strip()
            else:
                state = "running" if vm.get("running") else "stopped"
            source = "simbox+reims" if vm.get("registered") else "reims-only"
        profile = str(vm.get("profile") or "-")
        arch = str(vm.get("arch") or "-")
        ssh_port = str(vm.get("ssh_port") or "-")
        lines.append(
            f"{vm['name']!s:<20} {state:<10} {profile:<20} {arch:<8} {ssh_port:<10} {source}"
        )
    return "\n".join(lines)


def _format_guest_env(env: GuestEnvironmentInfo) -> str:
    runtimes_str = ", ".join(env.runtimes) if env.runtimes else "none"
    lines = [
        (
            f"macOS Guest:  {env.macos_version or '-'} "
            f"(build {env.macos_build or '-'}) [{env.arch or '-'}]"
        ),
        f"Xcode:        {env.xcode_version or 'not installed'}",
        f"simctl:       {'available' if env.simctl_available else 'unavailable'}",
        f"Runtimes:     {runtimes_str}",
    ]
    return "\n".join(lines)


def _format_simulator_list(devices: Sequence[SimulatorDevice]) -> str:
    if not devices:
        return "No iOS Simulator devices found."
    lines = [
        f"{'NAME':<24} {'STATE':<10} {'AVAIL':<6} {'UDID':<38} RUNTIME",
        "-" * 100,
    ]
    for dev in devices:
        avail = "yes" if dev.is_available else "no"
        lines.append(f"{dev.name:<24} {dev.state:<10} {avail:<6} {dev.udid:<38} {dev.runtime}")
    return "\n".join(lines)


def _format_unwedge_result(result: UnwedgeResult) -> str:
    if result.skipped_reason:
        return (
            f"Skipped unwedge on {result.target}: {result.skipped_reason} "
            f"(scanned {result.scanned} launcher(s))."
        )
    if not result.killed_pids:
        return (
            f"No wedged xpcproxy_sim launchers found on {result.target} "
            f"(scanned {result.scanned} launcher(s))."
        )
    lines = [
        f"Cleared {len(result.killed_pids)} wedged xpcproxy_sim launcher(s) on {result.target} "
        f"(scanned {result.scanned}):",
    ]
    for pid, label in zip(result.killed_pids, result.killed_labels, strict=False):
        suffix = f" ({label})" if label else ""
        lines.append(f"  - pid {pid}{suffix}")
    return "\n".join(lines)


def _format_simulator_displays(displays: Sequence[SimulatorDisplay]) -> str:
    if not displays:
        return "No connected simulator displays found."
    lines = [
        f"{'ID':<6} {'NAME':<12} {'DEVICE':<12} {'TYPE':<12} {'RESOLUTION':<13} "
        f"{'SCALE':<6} {'ROLE':<8} UNIQUE ID",
        "-" * 100,
    ]
    for disp in displays:
        res = f"{disp.width}x{disp.height}" if disp.width and disp.height else "-"
        scale = f"@{disp.scale}x" if disp.scale is not None else "-"
        role = disp.role or "-"
        uid = disp.unique_id or "-"
        lines.append(
            f"{disp.screen_id:<6} {disp.name:<12} {disp.device_name or '-':<12} "
            f"{disp.screen_type:<12} {res:<13} {scale:<6} {role:<8} {uid}"
        )
    return "\n".join(lines)


def _format_eacs_monitor(result: EacsMonitorResult) -> str:
    status = "COMPLETED" if result.completed else "INCOMPLETE"
    lines = [
        f"EACS first-boot [{status}] for VM '{result.vm_name}'",
        f"  Attempts:  {result.attempts}",
        f"  Elapsed:   {result.elapsed_seconds:.1f}s",
        f"  Snapshot:  {'post-eacs ready' if result.snapshot_taken else 'skipped'}",
        f"  Detail:    {result.message}",
    ]
    return "\n".join(lines)


def _format_benchmark_report(report: BenchmarkReport) -> str:
    gpu = report.gpu_telemetry
    qmp_str = f"{report.qmp_screendump_ms:.2f} ms" if report.qmp_screendump_ms is not None else "-"
    ssh_str = f"{report.ssh_rtt_ms:.2f} ms" if report.ssh_rtt_ms is not None else "-"
    sim_str = f"{report.simctl_list_ms:.2f} ms" if report.simctl_list_ms is not None else "-"
    lines = [
        f"Benchmark Report for VM '{report.vm_name}' ({report.profile} / {report.arch})",
        f"  Verdict:          {report.smooth_verdict}",
        (
            f"  QMP Screendump:   {qmp_str} "
            f"({report.screendump_bytes} bytes, {report.screendump_format})"
        ),
        f"  SSH RTT:          {ssh_str}",
        f"  simctl list RTT:  {sim_str}",
        f"  Vulkan GPU:       {gpu.gpu_name or 'none detected'}",
        f"  GPU Driver:       {gpu.driver or '-'}",
        (
            f"  Metal Pipelines:  created={gpu.metal_pipelines_created}, "
            f"finished={gpu.metal_pipelines_finished}, "
            f"direct_dispatches={gpu.direct_dispatches}"
        ),
        (
            f"  Surface / Swap:   command_buffers={gpu.command_buffers}, "
            f"over_copies={gpu.over_copies}, "
            f"scanout_imports={gpu.scanout_imports}, "
            f"swap_errors={gpu.swap_errors}"
        ),
    ]
    if report.notes:
        lines.append("  Notes:")
        for note in report.notes:
            lines.append(f"    - {note}")
    return "\n".join(lines)


def _format_driver_artifacts(src_dir: Path, artifacts: Sequence[DriverArtifact]) -> str:
    if not artifacts:
        return f"No reims-vgpu guest driver artifacts found under {src_dir}."
    lines = [
        f"reims-vgpu guest drivers under {src_dir}:",
        f"{'NAME':<24} {'ARCH':<8} {'BYTES':>10}  SHA-256",
        "-" * 96,
    ]
    for art in artifacts:
        lines.append(f"{art.name:<24} {art.arch:<8} {art.size_bytes:>10}  {art.sha256}")
    return "\n".join(lines)


def _format_driver_manifest(out_dir: Path, manifest: DriverBundleManifest) -> str:
    kext_names = ", ".join(e["BundlePath"] for e in manifest.opencore_kext_entries)
    lines = [
        f"Staged {manifest.profile} ({manifest.arch}) driver overlay in {out_dir}",
        f"  reims-vgpu commit: {manifest.reims_commit or 'unknown'}",
        f"  Artifacts staged:  {len(manifest.artifacts)}",
        f"  OpenCore kexts:    {kext_names}",
        f"  Installer script:  {out_dir / 'install-reims-overlay.sh'}",
    ]
    return "\n".join(lines)


def _format_smoke_result(result: SmokeTestResult) -> str:
    verdict = "PASS" if result.passed else "FAIL"
    lines = [
        f"Virtual iPhone Smoke Test [{verdict}] for VM '{result.vm_name}'",
        f"  Device:      {result.device_name or '-'} ({result.device_udid or '-'})",
        f"  Runtime:     {result.runtime or '-'}",
        f"  URL Opened:  {result.url_opened or '-'}",
        (
            f"  Screenshot:  {result.screenshot_path or '-'} "
            f"({result.screenshot_bytes} bytes, non_blank={result.non_blank})"
        ),
        f"  Elapsed:     {result.elapsed_seconds:.2f}s",
    ]
    if result.error:
        lines.append(f"  Error:       {result.error}")
    for step in result.steps:
        mark = "OK" if step.get("ok") else "FAIL"
        lines.append(f"  [{mark:<4}] {step.get('step')}: {step.get('detail')}")
    return "\n".join(lines)


def _format_pin_result(result: PinResult) -> str:
    pin_pairs = ", ".join(f"vCPU{k}->CPU{v}" for k, v in sorted(result.vcpu_pin_map.items()))
    io_str = ",".join(str(c) for c in result.io_cpus)
    return "\n".join(
        [
            f"Pinned VM '{result.vm_name}' (pid={result.pid})",
            f"  vCPUs:          {pin_pairs or '-'}",
            f"  Helper threads: {result.other_threads_pinned} pinned to CPUs [{io_str}]",
        ]
    )


def _format_wake_result(result: VmWakeResult) -> str:
    lines = [
        f"Woke VM '{result.vm_name}' (action={result.action}, "
        f"status={result.status.get('status', 'running')}, elapsed={result.elapsed_ms:.1f} ms)",
    ]
    if result.pinned:
        lines.append("  Pinning:  1:1 physical-core vCPU pinning applied")
    if result.ssh_ready_ms is not None:
        lines.append(f"  SSH:      ready in {result.ssh_ready_ms:.1f} ms")
    return "\n".join(lines)


def _format_optimize_report(report: OptimizeReport) -> str:
    state = "running" if report.running else "stopped"
    lines = [
        f"Optimization Report for VM '{report.vm_name}' ({report.profile}, {state})",
    ]
    badges = {
        "applied": "[DONE]",
        "already_optimal": "[OK]  ",
        "skipped": "[SKIP]",
        "failed": "[FAIL]",
    }
    for step in report.steps:
        badge = badges.get(step.status, f"[{step.status.upper()}]")
        lines.append(f"  {badge} {step.name:<22} {step.detail}")
    if report.notes:
        lines.append("  Notes:")
        for note in report.notes:
            lines.append(f"    - {note}")
    return "\n".join(lines)


def _format_jit_stats(vm_name: str, stats: dict[str, Any]) -> str:
    if not stats.get("tcg_active"):
        detail = stats.get("message") or "JIT information is only available with accel=tcg"
        return f"TCG JIT Stats for VM '{vm_name}': inactive ({detail})"

    gen_bytes = stats.get("gen_code_bytes")
    cap_bytes = stats.get("tb_capacity_bytes")
    util = stats.get("utilization_pct")
    if (
        isinstance(gen_bytes, int)
        and not isinstance(gen_bytes, bool)
        and isinstance(cap_bytes, int)
        and not isinstance(cap_bytes, bool)
    ):
        try:
            gen_mib = gen_bytes / (1024 * 1024)
            cap_mib = cap_bytes / (1024 * 1024)
        except OverflowError:
            code_line = "-"
        else:
            if math.isfinite(gen_mib) and math.isfinite(cap_mib):
                util_str = ""
                if isinstance(util, (int, float)) and not isinstance(util, bool):
                    try:
                        if math.isfinite(util):
                            util_str = f" ({util:.2f}%)"
                    except OverflowError:
                        util_str = ""
                code_line = (
                    f"{gen_mib:.1f} / {cap_mib:.1f} MiB ({gen_bytes}/{cap_bytes} bytes){util_str}"
                )
            else:
                code_line = "-"
    else:
        code_line = "-"

    def _fmt_int(val: Any) -> str:
        return f"{val:,}" if isinstance(val, int) and not isinstance(val, bool) else "-"

    return "\n".join(
        [
            f"TCG JIT Stats for VM '{vm_name}' (active)",
            f"  TB Cache:       {code_line}",
            f"  TB Count:       {_fmt_int(stats.get('tb_count'))}",
            f"  TB Flushes:     {_fmt_int(stats.get('tb_flush_count'))}",
            f"  TB Invalidates: {_fmt_int(stats.get('tb_invalidate_count'))}",
            (
                f"  TLB Flushes:    full={_fmt_int(stats.get('tlb_full_flushes'))}, "
                f"partial={_fmt_int(stats.get('tlb_partial_flushes'))}, "
                f"elided={_fmt_int(stats.get('tlb_elided_flushes'))}"
            ),
        ]
    )


def _add_ssh_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--user", default=None, help="Guest SSH username (default from VM state).")
    parser.add_argument("--port", type=int, default=None, help="Guest SSH forwarded port.")
    parser.add_argument("--identity", default=None, help="Path to SSH private key file.")


def _optional_cli_path(
    raw: str | None,
    flag: str,
    *,
    err_cls: type[SimboxError] = VmError,
) -> Path | None:
    if raw is None:
        return None
    if not raw or not raw.strip():
        raise err_cls(f"Invalid {flag} path: cannot be empty")
    return Path(raw)


def _require_cli_path(
    raw: str,
    flag: str,
    *,
    err_cls: type[SimboxError] = SimboxError,
) -> Path:
    if not raw or not raw.strip():
        raise err_cls(f"Invalid {flag} path: cannot be empty")
    return Path(raw)


def _build_ssh_config(
    paths: SimboxPaths,
    vm_name: str,
    args: argparse.Namespace,
) -> SshConfig:
    clean_name = _resolve_attr("validate_vm_name")(vm_name)
    record = _resolve_attr("get_vm_record")(paths, clean_name)
    user = args.user if args.user is not None else (record.ssh_user if record else "simbox")
    if args.port is not None:
        port = args.port
    else:
        resolution = _resolve_attr("VmManager")(paths)._resolve_vm_toml_ssh_port(clean_name)
        if resolution.network_disabled:
            raise SshError(
                f"VM {clean_name!r} has networking disabled in vm.toml (network.enabled = false)",
                hint="Enable networking on the VM or pass an explicit --port <PORT>.",
            )
        if record is not None:
            port = record.ssh_port
        elif resolution.port is not None:
            port = resolution.port
        else:
            port = 2222
    identity = _optional_cli_path(args.identity, "--identity", err_cls=SshError)
    if identity is None and record is not None and record.ssh_identity is not None:
        identity = Path(record.ssh_identity)
    return _resolve_attr("SshConfig")(
        host="127.0.0.1",
        port=port,
        user=user,
        identity_file=identity,
        known_hosts_file=paths.home / "known_hosts",
    )


@contextlib.contextmanager
def _resolve_guest_script(script_name: str, paths: SimboxPaths) -> Iterator[Path]:
    import importlib.resources

    override = paths.home / "guest" / script_name
    if override.is_file():
        yield override
        return
    resource = importlib.resources.files("simbox.guest").joinpath(script_name)
    if not resource.is_file():
        raise SimboxError(
            f"Guest script {script_name!r} not found",
            hint=f"Reinstall simbox or provide an override at {override}.",
        )
    with importlib.resources.as_file(resource) as resolved:
        yield resolved


def _register_vm_parsers(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    vm_parser = subparsers.add_parser("vm", help="Create and control macOS VMs.")
    vm_sub = vm_parser.add_subparsers(dest="vm_cmd", required=True)

    vm_list = vm_sub.add_parser("list", help="List VMs and simbox metadata.")
    vm_list.add_argument("--json", action="store_true", help="Output JSON.")

    vm_show = vm_sub.add_parser("show", help="Show a VM's settings and state.")
    vm_show.add_argument("name", help="VM name.")

    vm_create = vm_sub.add_parser("create", help="Create and register a macOS VM.")
    vm_create.add_argument("name", help="VM name.")
    vm_create.add_argument("--profile", required=True, help="Built-in VM profile name.")
    vm_create.add_argument("--ipsw", default=None, help="IPSW path or 'latest' (ARM64 profiles).")
    vm_create.add_argument("--macos", default=None, help="macOS version/name (x86_64 profiles).")
    vm_create.add_argument("--disk", default=None, help="Existing disk image path.")
    vm_create.add_argument("--opencore", default=None, help="Custom OpenCore image path (x86_64).")
    vm_create.add_argument("--offline", action="store_true", help="Use offline macOS installer.")
    vm_create.add_argument(
        "--no-network",
        action="store_true",
        help="Create VM with networking disabled (--network false).",
    )
    vm_create.add_argument("--cpus", type=int, default=None, help="Override vCPU count.")
    vm_create.add_argument("--memory", type=int, default=None, help="Override RAM in GiB.")
    vm_create.add_argument(
        "--resolution",
        default=None,
        help=(
            "Override display WxH resolution or Mac preset "
            "(e.g. 1280x800, macbook-pro-14, macbook-pro-16, mac-studio, studio-display, 4k)."
        ),
    )
    vm_create.add_argument(
        "--ssh-port",
        type=int,
        default=None,
        help="Override host SSH port forwarded to guest port 22.",
    )
    vm_create.add_argument(
        "--ssh-user",
        default="simbox",
        help="Guest SSH username to record in simbox state (default: simbox).",
    )
    vm_create.add_argument(
        "--identity",
        default=None,
        help="Optional SSH private key path to persist for this VM.",
    )
    vm_create.add_argument(
        "--start",
        action="store_true",
        help="Start VM immediately after create.",
    )
    vm_create.add_argument("--json", action="store_true", help="Output JSON.")

    vm_register = vm_sub.add_parser(
        "register",
        help="Adopt or update an existing reims-ctl VM in simbox state (reads vm.toml defaults).",
    )
    vm_register.add_argument("name", help="VM name.")
    vm_register.add_argument(
        "--profile",
        default=None,
        help="Optional built-in VM profile name (auto-detected from vm.toml if omitted).",
    )
    vm_register.add_argument(
        "--ssh-port",
        type=int,
        default=None,
        help="Override host SSH port recorded in simbox state.",
    )
    vm_register.add_argument(
        "--ssh-user",
        default=None,
        help="Guest SSH username to record in simbox state (default: existing or 'simbox').",
    )
    vm_register.add_argument(
        "--identity",
        default=None,
        help="SSH private key path to persist for this VM.",
    )
    vm_register.add_argument(
        "--notes",
        default=None,
        help="Optional notes to record for this VM.",
    )
    vm_register.add_argument("--json", action="store_true", help="Output JSON.")

    vm_start = vm_sub.add_parser("start", help="Start a VM.")
    vm_start.add_argument("name", help="VM name.")
    vm_start.add_argument("--headless", action="store_true", help="Start without display window.")
    vm_start.add_argument(
        "--pin",
        action="store_true",
        help="Pin guest vCPUs 1:1 to physical host cores after start.",
    )

    vm_stop = vm_sub.add_parser("stop", help="Stop or power off a VM.")
    vm_stop.add_argument("name", help="VM name.")
    vm_stop.add_argument("--force", action="store_true", help="Power off immediately.")
    vm_stop.add_argument("--timeout", type=int, default=None, help="Graceful shutdown timeout (s).")

    vm_resume = vm_sub.add_parser("resume", help="Resume a VM via reims-ctl.")
    vm_resume.add_argument("name", help="VM name.")

    vm_pause = vm_sub.add_parser("pause", help="Pause a running VM via QMP (0%% host CPU).")
    vm_pause.add_argument("name", help="VM name.")
    vm_pause.add_argument("--json", action="store_true", help="Output JSON.")

    vm_unpause = vm_sub.add_parser("unpause", help="Resume a QMP-paused VM via QMP.")
    vm_unpause.add_argument("name", help="VM name.")
    vm_unpause.add_argument("--json", action="store_true", help="Output JSON.")

    vm_standby = vm_sub.add_parser(
        "standby",
        help="Pause a running VM into 0%% CPU standby via QMP.",
    )
    vm_standby.add_argument("name", help="VM name.")
    vm_standby.add_argument("--json", action="store_true", help="Output JSON.")

    vm_wake = vm_sub.add_parser(
        "wake",
        help="Resume a QMP-paused VM or start a stopped VM (defaults to headless start).",
    )
    vm_wake.add_argument("name", help="VM name.")
    vm_wake.add_argument(
        "--headless",
        action="store_true",
        help="Start without display window if stopped (default).",
    )
    vm_wake.add_argument(
        "--windowed",
        action="store_true",
        help="Start with display window if stopped.",
    )
    vm_wake.add_argument(
        "--wait-ssh",
        action="store_true",
        help="Wait until guest SSH is reachable before returning.",
    )
    vm_wake.add_argument(
        "--pin",
        action="store_true",
        help="Pin guest vCPUs 1:1 to physical host cores after waking.",
    )
    vm_wake.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="Total timeout in seconds for wake/SSH readiness (default: 120).",
    )
    _add_ssh_options(vm_wake)
    vm_wake.add_argument("--json", action="store_true", help="Output JSON.")

    vm_pin = vm_sub.add_parser(
        "pin",
        help="Pin a running VM's guest vCPU threads 1:1 to physical host cores.",
    )
    vm_pin.add_argument("name", help="VM name.")
    vm_pin.add_argument("--json", action="store_true", help="Output JSON.")

    vm_standby_bench = vm_sub.add_parser(
        "standby-bench",
        help="Measure live QMP standby (0%% CPU) and instant wake (+ optional SSH) latency.",
    )
    vm_standby_bench.add_argument("name", help="Running VM name.")
    vm_standby_bench.add_argument(
        "--no-pin",
        action="store_true",
        help="Skip 1:1 physical-core vCPU pinning on wake.",
    )
    vm_standby_bench.add_argument(
        "--wait-ssh",
        action="store_true",
        help="Also measure SSH readiness latency after wake.",
    )
    vm_standby_bench.add_argument(
        "--settle",
        type=float,
        default=1.0,
        help="Seconds to sample host CPU while in standby (0..30, default: 1.0).",
    )
    vm_standby_bench.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Wake + SSH timeout in seconds (default: 60).",
    )
    _add_ssh_options(vm_standby_bench)
    vm_standby_bench.add_argument("--json", action="store_true", help="Output JSON.")

    vm_optimize = vm_sub.add_parser(
        "optimize",
        help="Apply lossless host, storage, CPUID, pinning, and optional guest optimizations.",
    )
    vm_optimize.add_argument("name", help="VM name.")
    vm_optimize.add_argument("--cpus", type=int, default=None, help="Set vCPU count (stopped VM).")
    vm_optimize.add_argument(
        "--memory",
        type=int,
        default=None,
        help="Set VM RAM in GiB (stopped VM).",
    )
    vm_optimize.add_argument(
        "--disk-controller",
        choices=_DISK_CONTROLLER_CHOICES,
        default=None,
        help="Set x86_64 disk controller (stopped VM).",
    )
    vm_optimize.add_argument(
        "--defrag",
        action="store_true",
        help="Defragment btrfs VM disk (stopped VM without reflink snapshots only).",
    )
    vm_optimize.add_argument(
        "--live-only",
        action="store_true",
        help="Apply only live-safe optimizations (skip offline reims-ctl/vm.toml changes).",
    )
    vm_optimize.add_argument(
        "--no-pin",
        action="store_true",
        help="Skip live 1:1 vCPU thread pinning.",
    )
    vm_optimize.add_argument(
        "--no-cpuid",
        action="store_true",
        help="Skip safe x86_64 CPUID flag additions in vm.toml.",
    )
    vm_optimize.add_argument(
        "--keep-log-level",
        action="store_true",
        help="Keep current REIMS_VGPU_LOG level instead of tuning it.",
    )
    vm_optimize.add_argument(
        "--no-shader-cache",
        action="store_true",
        help="Skip setting MESA_SHADER_CACHE_MAX_SIZE=4G.",
    )
    vm_optimize.add_argument(
        "--no-jemalloc",
        action="store_true",
        help="Skip configuring host libjemalloc.so.2 LD_PRELOAD in [extra_env].",
    )
    vm_optimize.add_argument(
        "--keep-legacy-hda",
        action="store_true",
        help="Keep legacy ICH9 HDA audio enabled on q35-x86_64 (skip REIMS_NO_LEGACY_HDA=1).",
    )
    vm_optimize.add_argument(
        "--guest",
        action="store_true",
        help="Also run lossless macOS & iOS Simulator guest optimization over SSH.",
    )
    vm_optimize.add_argument(
        "--minimal-ui",
        action="store_true",
        help="With --guest, also opt in to disabling macOS transparency/motion/animations.",
    )
    vm_optimize.add_argument(
        "--no-sim-tune",
        action="store_true",
        help="With --guest, skip iOS Simulator background daemon throttling.",
    )
    _add_ssh_options(vm_optimize)
    vm_optimize.add_argument("--json", action="store_true", help="Output JSON.")

    vm_screendump = vm_sub.add_parser("screendump", help="Capture VM framebuffer via QMP.")
    vm_screendump.add_argument("name", help="VM name.")
    vm_screendump.add_argument("--out", required=True, help="Output image file path.")
    vm_screendump.add_argument(
        "--format",
        choices=("png", "ppm"),
        default="png",
        help="Image format (default: png).",
    )
    vm_screendump.add_argument("--json", action="store_true", help="Output JSON.")

    vm_jit_stats = vm_sub.add_parser(
        "jit-stats",
        help="Query QEMU TCG JIT cache utilization and TLB flush statistics via QMP.",
    )
    vm_jit_stats.add_argument("name", help="VM name.")
    vm_jit_stats.add_argument("--json", action="store_true", help="Output JSON.")

    vm_delete = vm_sub.add_parser("delete", help="Delete a VM and unregister it from simbox.")
    vm_delete.add_argument("name", help="VM name.")
    vm_delete.add_argument(
        "--keep-files",
        action="store_true",
        help="Keep the VM directory on disk.",
    )

    vm_eject = vm_sub.add_parser("eject", help="Eject installer media from a VM.")
    vm_eject.add_argument("name", help="VM name.")

    vm_command = vm_sub.add_parser("command", help="Print or export the VM's QEMU launch script.")
    vm_command.add_argument("name", help="VM name.")
    vm_command.add_argument("--output", default=None, help="Write executable script to path.")

    vm_finish_eacs = vm_sub.add_parser(
        "finish-eacs",
        help="Run reims-restore finish-eacs after ARM64 macOS 27 first boot.",
    )
    vm_finish_eacs.add_argument("name", help="VM name.")
    vm_finish_eacs.add_argument("--json", action="store_true", help="Output JSON.")

    vm_wait_eacs = vm_sub.add_parser(
        "wait-eacs",
        help="Automate ARM64 macOS 27 EACS first-boot monitoring, reset detection, and finish.",
    )
    vm_wait_eacs.add_argument("name", help="VM name.")
    vm_wait_eacs.add_argument(
        "--max-attempts",
        type=int,
        default=3,
        help="Maximum EACS boot attempts (default: 3).",
    )
    vm_wait_eacs.add_argument(
        "--timeout",
        type=float,
        default=1800.0,
        help=(
            "Total timeout in seconds checked between operations and during polling "
            "(not enforced inside blocking reims-ctl calls; default: 1800)."
        ),
    )
    vm_wait_eacs.add_argument(
        "--no-snapshots",
        action="store_true",
        help="Skip automatic post-restore and post-eacs snapshots.",
    )
    vm_wait_eacs.add_argument("--json", action="store_true", help="Output JSON.")

    vm_benchmark = vm_sub.add_parser(
        "benchmark",
        help="Measure QMP framebuffer latency, GPU telemetry, and guest SSH/simctl RTT.",
    )
    vm_benchmark.add_argument("name", help="VM name.")
    vm_benchmark.add_argument(
        "--samples",
        type=int,
        default=3,
        help="Number of QMP screendump samples for median latency (default: 3).",
    )
    vm_benchmark.add_argument(
        "--format",
        choices=("ppm", "png"),
        default="ppm",
        help="QMP screendump image format (default: ppm for fast uncompressed capture).",
    )
    _add_ssh_options(vm_benchmark)
    vm_benchmark.add_argument("--json", action="store_true", help="Output JSON.")

    vm_debloat = vm_sub.add_parser(
        "debloat",
        help="Run packaged debloat-macos.sh inside the VM over SSH.",
    )
    vm_debloat.add_argument("name", help="VM name.")
    vm_debloat.add_argument(
        "--minimal-ui",
        action="store_true",
        help="Also disable macOS transparency, motion, and window animations.",
    )
    vm_debloat.add_argument(
        "--restore-ui",
        action="store_true",
        help="Explicitly reset macOS transparency, motion, and window animations to defaults.",
    )
    vm_debloat.add_argument(
        "--no-sim-tune",
        action="store_true",
        help="Skip iOS Simulator zero-feature-loss daemon throttling.",
    )
    vm_debloat.add_argument(
        "--sim-udid",
        default=None,
        help="Target a specific iOS Simulator UDID for daemon throttling.",
    )
    _add_ssh_options(vm_debloat)

    vm_bootstrap = vm_sub.add_parser(
        "bootstrap",
        help="Run packaged bootstrap-simulator.sh inside the VM over SSH.",
    )
    vm_bootstrap.add_argument("name", help="VM name.")
    vm_bootstrap.add_argument("--boot", action="store_true", help="Boot the default simulator.")
    _add_ssh_options(vm_bootstrap)


def _register_snapshot_parsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    snap_parser = subparsers.add_parser("snapshot", help="Manage VM disk/firmware snapshots.")
    snap_sub = snap_parser.add_subparsers(dest="snapshot_cmd", required=True)

    snap_list = snap_sub.add_parser("list", help="List snapshots for a VM.")
    snap_list.add_argument("name", help="VM name.")
    snap_list.add_argument("--json", action="store_true", help="Output JSON.")

    snap_take = snap_sub.add_parser("take", help="Take a named snapshot of a shut-down VM.")
    snap_take.add_argument("name", help="VM name.")
    snap_take.add_argument("snapshot", help="Snapshot name.")

    snap_restore = snap_sub.add_parser("restore", help="Restore a shut-down VM to a snapshot.")
    snap_restore.add_argument("name", help="VM name.")
    snap_restore.add_argument("snapshot", help="Snapshot name.")

    snap_delete = snap_sub.add_parser("delete", help="Delete a snapshot.")
    snap_delete.add_argument("name", help="VM name.")
    snap_delete.add_argument("snapshot", help="Snapshot name.")


def _register_iphone_parsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    iphone_parser = subparsers.add_parser(
        "iphone",
        help="Control Virtual iPhone (iOS Simulator) inside a macOS VM over SSH.",
    )
    iphone_sub = iphone_parser.add_subparsers(dest="iphone_cmd", required=True)

    iphone_status = iphone_sub.add_parser("status", help="Inspect guest macOS/Xcode/simctl.")
    iphone_status.add_argument("name", help="VM name.")
    _add_ssh_options(iphone_status)
    iphone_status.add_argument("--json", action="store_true", help="Output JSON.")

    iphone_list = iphone_sub.add_parser("list", help="List iOS Simulators on the guest.")
    iphone_list.add_argument("name", help="VM name.")
    iphone_list.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest simctl list timeout in seconds (default: 90).",
    )
    _add_ssh_options(iphone_list)
    iphone_list.add_argument("--json", action="store_true", help="Output JSON.")

    iphone_boot = iphone_sub.add_parser("boot", help="Boot an iOS Simulator.")
    iphone_boot.add_argument("name", help="VM name.")
    iphone_boot.add_argument("device", help="Simulator UDID or exact device name.")
    iphone_boot.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest simctl boot timeout in seconds (default: 180).",
    )
    _add_ssh_options(iphone_boot)

    iphone_shutdown = iphone_sub.add_parser("shutdown", help="Shut down an iOS Simulator.")
    iphone_shutdown.add_argument("name", help="VM name.")
    iphone_shutdown.add_argument("device", help="Simulator UDID, 'booted', or device name.")
    iphone_shutdown.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest simctl shutdown timeout in seconds (default: 60).",
    )
    _add_ssh_options(iphone_shutdown)

    iphone_install = iphone_sub.add_parser(
        "install",
        help="Install a simulator-built .app bundle directory on simulator.",
    )
    iphone_install.add_argument("name", help="VM name.")
    iphone_install.add_argument("device", help="Simulator UDID, 'booted', or device name.")
    iphone_install.add_argument("app_path", help="Local path to simulator-built .app directory.")
    iphone_install.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest simctl install timeout in seconds (default: 300).",
    )
    _add_ssh_options(iphone_install)

    iphone_launch = iphone_sub.add_parser("launch", help="Launch an installed app by bundle ID.")
    iphone_launch.add_argument("name", help="VM name.")
    iphone_launch.add_argument("device", help="Simulator UDID, 'booted', or device name/alias.")
    iphone_launch.add_argument("bundle_id", help="App bundle identifier.")
    iphone_launch.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest simctl launch timeout in seconds (default: 60).",
    )
    iphone_launch.add_argument(
        "--no-auto-unwedge",
        action="store_true",
        help="Disable automatic wedged xpcproxy_sim pre-exec launcher recovery.",
    )
    _add_ssh_options(iphone_launch)

    iphone_open_url = iphone_sub.add_parser("open-url", help="Open a URL/deep link on simulator.")
    iphone_open_url.add_argument("name", help="VM name.")
    iphone_open_url.add_argument("device", help="Simulator UDID, 'booted', or device name/alias.")
    iphone_open_url.add_argument("url", help="URL or custom scheme deep link.")
    iphone_open_url.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest simctl openurl timeout in seconds (default: 60).",
    )
    iphone_open_url.add_argument(
        "--no-auto-unwedge",
        action="store_true",
        help="Disable automatic wedged xpcproxy_sim pre-exec launcher recovery.",
    )
    _add_ssh_options(iphone_open_url)

    iphone_unwedge = iphone_sub.add_parser(
        "unwedge",
        help="Detect and reap wedged iOS Simulator xpcproxy_sim pre-exec launchers.",
    )
    iphone_unwedge.add_argument("name", help="VM name.")
    iphone_unwedge.add_argument(
        "device",
        nargs="?",
        default="booted",
        help="Simulator UDID, 'booted', or device name/alias (default: booted).",
    )
    iphone_unwedge.add_argument(
        "--min-age",
        type=int,
        default=15,
        help="Minimum process age in seconds to consider wedged (default: 15).",
    )
    iphone_unwedge.add_argument(
        "--max-rss-kb",
        type=int,
        default=4096,
        help="Maximum RSS in KiB for pre-exec xpcproxy_sim processes (default: 4096).",
    )
    iphone_unwedge.add_argument(
        "--all-daemons",
        action="store_true",
        help="Also reap wedged non-UIKitApplication xpcproxy_sim daemon launchers.",
    )
    iphone_unwedge.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest unwedge timeout in seconds (default: 30).",
    )
    _add_ssh_options(iphone_unwedge)
    iphone_unwedge.add_argument("--json", action="store_true", help="Output JSON.")

    iphone_tunnel = iphone_sub.add_parser(
        "tunnel",
        help=(
            "Run or print a dual-stack (127.0.0.1 + [::1]) reverse SSH tunnel for host "
            "dev servers (Metro/FastAPI)."
        ),
    )
    iphone_tunnel.add_argument("name", help="VM name.")
    iphone_tunnel.add_argument(
        "--port-forward",
        dest="port_forwards",
        action="append",
        required=True,
        help="Port spec 'PORT' or 'HOST_PORT:GUEST_PORT' (repeatable, e.g. 8081, 8000).",
    )
    iphone_tunnel.add_argument(
        "--ipv4-only",
        action="store_true",
        help="Bind only 127.0.0.1 on the macOS guest (skip [::1] IPv6 loopback).",
    )
    iphone_tunnel.add_argument(
        "--print-cmd",
        action="store_true",
        help="Print the SSH reverse-tunnel command without executing it.",
    )
    _add_ssh_options(iphone_tunnel)
    iphone_tunnel.add_argument("--json", action="store_true", help="Output JSON.")

    iphone_screenshot = iphone_sub.add_parser(
        "screenshot",
        help="Capture an iOS Simulator screenshot to a local file.",
    )
    iphone_screenshot.add_argument("name", help="VM name.")
    iphone_screenshot.add_argument("device", help="Simulator UDID, 'booted', or device name.")
    iphone_screenshot.add_argument("--out", required=True, help="Local output PNG path.")
    iphone_screenshot.add_argument(
        "--display",
        default=None,
        help=(
            "Target display selector (<id|cover|inner|internal|external|all>); "
            "'all' captures all integrated displays."
        ),
    )
    iphone_screenshot.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Screenshot timeout in seconds per guest command (default: 60).",
    )
    _add_ssh_options(iphone_screenshot)
    iphone_screenshot.add_argument("--json", action="store_true", help="Output JSON.")

    iphone_displays = iphone_sub.add_parser(
        "displays",
        help="List connected screens for an iOS Simulator (including iPhone Duo cover/inner).",
    )
    iphone_displays.add_argument("name", help="VM name.")
    iphone_displays.add_argument("device", help="Simulator UDID, 'booted', or device name.")
    iphone_displays.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest simctl display enumeration timeout in seconds (default: 60).",
    )
    _add_ssh_options(iphone_displays)
    iphone_displays.add_argument("--json", action="store_true", help="Output JSON.")

    iphone_display = iphone_sub.add_parser(
        "display",
        help="Control simulator display power or foldable posture (folded/unfolded/both).",
    )
    iphone_display.add_argument("name", help="VM name.")
    iphone_display.add_argument("device", help="Simulator UDID, 'booted', or device name.")
    iphone_display.add_argument(
        "--posture",
        choices=("folded", "unfolded", "both"),
        default=None,
        help="Set dual-display foldable posture (folded, unfolded, or both).",
    )
    iphone_display.add_argument(
        "--display",
        default=None,
        help="Target single display selector (ID, UUID, cover, inner, internal, external).",
    )
    iphone_display.add_argument(
        "--power",
        choices=("on", "off"),
        default=None,
        help="Power state for --display (on or off).",
    )
    iphone_display.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest simctl display command timeout in seconds per step (default: 60).",
    )
    iphone_display.add_argument(
        "--no-wait-boot",
        action="store_true",
        help="With --posture, skip waiting for simctl bootstatus before toggling displays.",
    )
    iphone_display.add_argument(
        "--settle",
        type=float,
        default=None,
        help=(
            "With --posture, seconds to wait between power-on and power-off (0..30, default: 1.0)."
        ),
    )
    _add_ssh_options(iphone_display)
    iphone_display.add_argument("--json", action="store_true", help="Output JSON.")

    iphone_open_ui = iphone_sub.add_parser(
        "open-ui",
        help="Open Xcode DeviceHub.app (27.2+) or Simulator.app inside the macOS guest.",
    )
    iphone_open_ui.add_argument("name", help="VM name.")
    iphone_open_ui.add_argument(
        "device",
        nargs="?",
        default=None,
        help="Optional simulator UDID, 'booted', or device name to focus.",
    )
    iphone_open_ui.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Guest UI launch timeout in seconds (default: 30).",
    )
    _add_ssh_options(iphone_open_ui)
    iphone_open_ui.add_argument("--json", action="store_true", help="Output JSON.")

    iphone_ssh_config = iphone_sub.add_parser(
        "ssh-config",
        help="Print a ~/.ssh/config stanza for this VM (T3 Code SSH host compatible).",
    )
    iphone_ssh_config.add_argument("name", help="VM name.")
    _add_ssh_options(iphone_ssh_config)

    iphone_smoke = iphone_sub.add_parser(
        "smoke-test",
        help="Run an end-to-end Virtual iPhone Simulator smoke test and verify non-blank PNG.",
    )
    iphone_smoke.add_argument("name", help="VM name.")
    iphone_smoke.add_argument(
        "--device",
        default=None,
        help="Simulator UDID, 'booted', or exact device name (auto-selects if omitted).",
    )
    iphone_smoke.add_argument(
        "--url",
        default=None,
        help=(
            "URL or deep link to open during smoke test "
            "(defaults to https://example.com unless --app or --bundle-id is given)."
        ),
    )
    iphone_smoke.add_argument(
        "--app",
        default=None,
        help="Optional local simulator-built .app bundle directory to install.",
    )
    iphone_smoke.add_argument(
        "--bundle-id",
        default=None,
        help="Optional bundle identifier to launch before opening URL.",
    )
    iphone_smoke.add_argument(
        "--out",
        default=None,
        help="Optional local output path for captured simulator PNG.",
    )
    iphone_smoke.add_argument(
        "--settle",
        type=float,
        default=2.0,
        help=(
            "Seconds to wait after launching app/URL before capturing screenshot "
            "(0..60, default: 2.0)."
        ),
    )
    iphone_smoke.add_argument(
        "--display",
        default=None,
        help="Optional target display selector (e.g. cover, inner, 1, 3) for screenshot.",
    )
    iphone_smoke.add_argument(
        "--boot-timeout",
        type=float,
        default=None,
        help="Optional timeout in seconds for simulator boot / bootstatus.",
    )
    iphone_smoke.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Optional timeout in seconds for install / launch / open-url / screenshot.",
    )
    _add_ssh_options(iphone_smoke)
    iphone_smoke.add_argument("--json", action="store_true", help="Output JSON.")


def _register_drivers_parsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    drivers_parser = subparsers.add_parser(
        "drivers",
        help="Inspect and stage reims-vgpu macOS 27 hybrid guest driver overlays.",
    )
    drivers_sub = drivers_parser.add_subparsers(dest="drivers_cmd", required=True)

    drivers_inspect = drivers_sub.add_parser(
        "inspect",
        help="Inspect and hash prebuilt reims-vgpu x86_64/arm64e guest drivers and ROM.",
    )
    drivers_inspect.add_argument(
        "--reims-src",
        default=None,
        help="Path to local reims-vgpu checkout (defaults to SIMBOX_HOME engine source).",
    )
    drivers_inspect.add_argument("--json", action="store_true", help="Output JSON.")

    drivers_stage = drivers_sub.add_parser(
        "stage",
        help="Stage validated x86_64 reims-vgpu OpenCore driver overlay and installer script.",
    )
    drivers_stage.add_argument("--out", required=True, help="Output directory for staged overlay.")
    drivers_stage.add_argument(
        "--reims-src",
        default=None,
        help="Path to local reims-vgpu checkout (defaults to SIMBOX_HOME engine source).",
    )
    drivers_stage.add_argument("--json", action="store_true", help="Output JSON.")


def _register_native_parsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
) -> None:
    native_parser = subparsers.add_parser(
        "native",
        help=(
            "Fast Linux-native Apple Simulator backend via x86sim "
            "(iOS, iPadOS, watchOS, tvOS, visionOS, iPhone Duo; Intel/AMD/NVIDIA/CPU Vulkan)."
        ),
    )
    native_sub = native_parser.add_subparsers(dest="native_cmd", required=True)

    native_presets = native_sub.add_parser(
        "presets",
        help="List device presets across iPhone, iPhone Duo, iPad, Watch, TV, and Vision Pro.",
    )
    native_presets.add_argument(
        "--platform",
        default=None,
        choices=("ios", "ipados", "watchos", "tvos", "visionos", "xros", "all"),
        help="Optional platform filter.",
    )
    native_presets.add_argument("--json", action="store_true", help="Output JSON.")

    native_duo = native_sub.add_parser(
        "duo-status",
        help="Check dual-display iPhone Duo (24B91016s + V68.usdz hinge) readiness & disk guard.",
    )
    native_duo.add_argument(
        "--no-url",
        action="store_true",
        help="Skip live Apple CDN URL resolution.",
    )
    native_duo.add_argument("--json", action="store_true", help="Output JSON.")

    native_dev = native_sub.add_parser(
        "dev-status",
        help="Check Linux-native Darling macOS userland CLI and x86sim Swift/xtool dev toolchain.",
    )
    native_dev.add_argument("--json", action="store_true", help="Output JSON.")

    native_status = native_sub.add_parser(
        "status",
        help="Check Linux-native x86sim host readiness, GPU transport, Darling mode, and runtimes.",
    )
    native_status.add_argument(
        "--no-aot",
        action="store_true",
        help="Skip scanning runtime AOT image status for a faster check.",
    )
    native_status.add_argument("--json", action="store_true", help="Output JSON.")

    native_gpus = native_sub.add_parser(
        "gpus",
        help="List host Vulkan GPUs (Intel/AMD/NVIDIA/CPU) or configure a device's GPU.",
    )
    native_gpus.add_argument("--device", default=None, help="Target native device name.")
    native_gpus.add_argument(
        "--set",
        dest="gpu_selector",
        default=None,
        help="Assign GPU for --device (auto, cpu, nvidia, amd, intel, or GPU id).",
    )
    native_gpus.add_argument("--json", action="store_true", help="Output JSON.")

    native_setup = native_sub.add_parser(
        "setup-xcode",
        help=(
            "Extract Apple's SimulatorHID & CoreSimulatorBridge from user-supplied Xcode "
            "(.xip, .app, .pkg, or an existing simbox macOS VM)."
        ),
    )
    native_setup.add_argument("--xip", default=None, help="Path to local Xcode.xip.")
    native_setup.add_argument("--pkg", default=None, help="Path to local XcodeSystemResources.pkg.")
    native_setup.add_argument("--xcode-app", default=None, help="Path to local Xcode.app.")
    native_setup.add_argument(
        "--from-vm",
        default=None,
        help="Copy XcodeSystemResources.pkg read-only over SSH from a running simbox macOS VM.",
    )
    native_setup.add_argument(
        "--no-3d-models",
        action="store_true",
        help="Skip optional 3D device model extraction (e.g. iPhone Duo V68.usdz).",
    )
    native_setup.add_argument(
        "--timeout",
        type=float,
        default=600.0,
        help="Extraction timeout in seconds (default: 600).",
    )
    _add_ssh_options(native_setup)
    native_setup.add_argument("--json", action="store_true", help="Output JSON.")

    native_rt = native_sub.add_parser("runtime", help="List or fetch Apple 27.x runtimes.")
    native_rt_sub = native_rt.add_subparsers(dest="native_runtime_cmd", required=True)

    rt_list = native_rt_sub.add_parser("list", help="List Apple 27.x simulator runtimes.")
    rt_list.add_argument(
        "platform",
        nargs="?",
        default="ios",
        choices=("ios", "tvos", "watchos", "xros", "visionos", "all"),
        help="Platform filter (default: ios).",
    )
    rt_list.add_argument("--json", action="store_true", help="Output JSON.")

    rt_fetch = native_rt_sub.add_parser(
        "fetch",
        help="Download and unpack an Apple simulator runtime build (no Apple ID required).",
    )
    rt_fetch.add_argument("build", help="Apple runtime build ID (e.g. 24B8117, 24S118, 24K150).")
    rt_fetch.add_argument(
        "--min-free-gb",
        type=float,
        default=None,
        help=(
            "Override peak free GiB guard before download "
            "(defaults per platform: ~13-14 GiB watchOS/tvOS, ~34 GiB visionOS, ~38 GiB iOS)."
        ),
    )
    rt_fetch.add_argument(
        "--timeout",
        type=float,
        default=3600.0,
        help="Download + unpack timeout in seconds (default: 3600).",
    )
    rt_fetch.add_argument("--json", action="store_true", help="Output JSON.")

    rt_url = native_rt_sub.add_parser(
        "url",
        help="Resolve Apple's direct CDN download URL for a runtime build.",
    )
    rt_url.add_argument("build", help="Apple runtime build ID (e.g. 24B91016s, 24S118, 24K150).")
    rt_url.add_argument("--json", action="store_true", help="Output JSON.")

    rt_delete = native_rt_sub.add_parser(
        "delete",
        help="Delete an installed Apple simulator runtime (and optionally its AOT/JIT caches).",
    )
    rt_delete.add_argument("build", help="Installed runtime build ID (e.g. 24S118, 24K150).")
    rt_delete.add_argument(
        "--all",
        dest="delete_all",
        action="store_true",
        help="Also delete pre-translated AOT/JIT caches for this build.",
    )
    rt_delete.add_argument(
        "--stop",
        action="store_true",
        help="Stop running devices using this runtime before deleting.",
    )
    rt_delete.add_argument(
        "--yes",
        action="store_true",
        help="Confirm non-interactive deletion (required unless --dry-run is passed).",
    )
    rt_delete.add_argument(
        "--dry-run",
        action="store_true",
        help="Preview sizes and affected devices without deleting anything.",
    )
    rt_delete.add_argument("--json", action="store_true", help="Output JSON.")

    native_models = native_sub.add_parser(
        "models",
        help="List 85+ supported native simulator models (iPhone, iPad, Watch, TV, Vision Pro).",
    )
    native_models.add_argument(
        "--platform",
        default=None,
        choices=("ios", "iphone", "ipados", "ipad", "tvos", "watchos", "visionos", "xros", "all"),
        help="Optional platform filter.",
    )
    native_models.add_argument("--json", action="store_true", help="Output JSON.")

    native_devices = native_sub.add_parser("devices", help="List created native simulator devices.")
    native_devices.add_argument("--json", action="store_true", help="Output JSON.")

    native_create = native_sub.add_parser("create", help="Create a new native simulator device.")
    native_create.add_argument("name", help="Device name (e.g. iphone18, ipad13, watch4, tv4k).")
    native_create.add_argument(
        "--model",
        default=None,
        help="Device model name or preset alias (e.g. 'iPhone 18 Pro Max', 'ipad-pro-13').",
    )
    native_create.add_argument(
        "--preset",
        default=None,
        help="First-class preset alias (run 'simbox native presets' to list all).",
    )
    native_create.add_argument(
        "--gpu",
        default=None,
        help="Optional GPU selector (auto, cpu, nvidia, amd, intel, or GPU id).",
    )
    native_create.add_argument("--json", action="store_true", help="Output JSON.")

    native_delete = native_sub.add_parser("delete", help="Delete a native simulator device.")
    native_delete.add_argument("name", help="Device name.")
    native_delete.add_argument(
        "--stop",
        action="store_true",
        help="Stop the device first if it is currently running.",
    )
    native_delete.add_argument("--json", action="store_true", help="Output JSON.")

    native_boot = native_sub.add_parser("boot", help="Boot a native simulator device.")
    native_boot.add_argument("name", help="Device name.")
    native_boot.add_argument(
        "--no-wait-home",
        action="store_true",
        help="Return immediately after starting without waiting for Home Screen.",
    )
    native_boot.add_argument(
        "--wait-slot",
        type=int,
        default=0,
        help="Seconds to wait for a host memory/limit slot before refusing boot (default: 0).",
    )
    native_boot.add_argument(
        "--timeout",
        type=float,
        default=180.0,
        help="Seconds to wait for Home Screen readiness (default: 180).",
    )
    native_boot.add_argument(
        "--gpu",
        default=None,
        help="Optional GPU selector to set before booting (auto, cpu, nvidia, amd, intel, id).",
    )
    native_boot.add_argument("--json", action="store_true", help="Output JSON.")

    native_stop = native_sub.add_parser("stop", help="Stop a running native simulator device.")
    native_stop.add_argument("name", help="Device name.")
    native_stop.add_argument("--json", action="store_true", help="Output JSON.")

    native_install = native_sub.add_parser(
        "install",
        help="Install a simulator .app, .ipa, .xcarchive, or archive onto a native device.",
    )
    native_install.add_argument("name", help="Device name.")
    native_install.add_argument("app_path", help="Local path to .app / .ipa / .xcarchive / zip.")
    native_install.add_argument(
        "--timeout",
        type=float,
        default=300.0,
        help="Install timeout in seconds (default: 300).",
    )
    native_install.add_argument("--json", action="store_true", help="Output JSON.")

    native_launch = native_sub.add_parser("launch", help="Launch an installed app by bundle ID.")
    native_launch.add_argument("name", help="Device name.")
    native_launch.add_argument("bundle_id", help="App bundle identifier.")
    native_launch.add_argument(
        "--terminate",
        action="store_true",
        help="Terminate an already running instance before launching.",
    )
    native_launch.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Launch timeout in seconds (default: 60).",
    )
    native_launch.add_argument("--json", action="store_true", help="Output JSON.")

    native_open_url = native_sub.add_parser("open-url", help="Open a URL or deep link on a device.")
    native_open_url.add_argument("name", help="Device name.")
    native_open_url.add_argument("url", help="URL or custom scheme deep link.")
    native_open_url.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="Timeout in seconds (default: 60).",
    )
    native_open_url.add_argument("--json", action="store_true", help="Output JSON.")

    native_shot = native_sub.add_parser(
        "screenshot",
        help="Capture and RFC 2083-validate a PNG screenshot from a native device.",
    )
    native_shot.add_argument("name", help="Device name.")
    native_shot.add_argument("--out", required=True, help="Local output PNG path.")
    native_shot.add_argument(
        "--scale",
        type=int,
        default=None,
        help="Optional integer scale divisor (1..8).",
    )
    native_shot.add_argument(
        "--dual",
        action="store_true",
        help="Capture both folded (cover) and unfolded (inner) postures on iPhone Duo.",
    )
    native_shot.add_argument(
        "--settle",
        type=float,
        default=None,
        help="Seconds to settle after each hinge fold with --dual (default: 2.5).",
    )
    native_shot.add_argument(
        "--timeout",
        type=float,
        default=30.0,
        help="Capture timeout in seconds (default: 30).",
    )
    native_shot.add_argument("--json", action="store_true", help="Output JSON.")

    native_fold = native_sub.add_parser(
        "fold",
        help="Control iPhone Duo hinge posture or angle (0=folded .. 180=unfolded).",
    )
    native_fold.add_argument("name", help="Device name.")
    native_fold.add_argument(
        "--posture",
        choices=("folded", "unfolded", "half", "half-portrait", "half-landscape", "closed", "open"),
        default=None,
        help="Named foldable hinge posture.",
    )
    native_fold.add_argument(
        "--angle",
        type=float,
        default=None,
        help="Explicit hinge angle in degrees (0..180).",
    )
    native_fold.add_argument(
        "--ms",
        type=int,
        default=600,
        help="Hinge transition duration in milliseconds (default: 600).",
    )
    native_fold.add_argument("--json", action="store_true", help="Output JSON.")

    native_aot = native_sub.add_parser(
        "aot", help="Inspect or update shared AOT translation image."
    )
    native_aot_sub = native_aot.add_subparsers(dest="native_aot_cmd", required=True)
    aot_status_p = native_aot_sub.add_parser("status", help="Show AOT image status.")
    aot_status_p.add_argument("--json", action="store_true", help="Output JSON.")
    aot_update_p = native_aot_sub.add_parser("update", help="Build or refresh AOT image.")
    aot_update_p.add_argument(
        "--timeout",
        type=float,
        default=1800.0,
        help="AOT build timeout in seconds (default: 1800).",
    )
    aot_update_p.add_argument("--json", action="store_true", help="Output JSON.")

    native_bench = native_sub.add_parser(
        "benchmark",
        help="Measure live screenshot latency, FPS, GPU backend, and RAM footprint.",
    )
    native_bench.add_argument("name", help="Booted device name.")
    native_bench.add_argument(
        "--samples",
        type=int,
        default=3,
        help="Number of screenshot samples for median latency (default: 3).",
    )
    native_bench.add_argument(
        "--fps-seconds",
        type=int,
        default=3,
        help="Seconds to sample delivered FPS (default: 3).",
    )
    native_bench.add_argument("--json", action="store_true", help="Output JSON.")

    native_pointer = native_sub.add_parser(
        "pointer",
        help="Drive iPadOS / visionOS pointer capture (move, at, click, down, up, scroll, remove).",
    )
    native_pointer.add_argument("name", help="Device name.")
    native_pointer.add_argument(
        "action",
        choices=("move", "at", "click", "down", "up", "scroll", "remove"),
        help="Pointer action.",
    )
    native_pointer.add_argument(
        "--dx", type=float, default=None, help="Horizontal delta (move/scroll)."
    )
    native_pointer.add_argument(
        "--dy", type=float, default=None, help="Vertical delta (move/scroll)."
    )
    native_pointer.add_argument("--nx", type=float, default=None, help="Normalized X 0..1 (at).")
    native_pointer.add_argument("--ny", type=float, default=None, help="Normalized Y 0..1 (at).")
    native_pointer.add_argument("--json", action="store_true", help="Output JSON.")

    native_trackpad = native_sub.add_parser(
        "trackpad",
        help="Enable or disable iPadOS simulated trackpad.",
    )
    native_trackpad.add_argument("name", help="Device name.")
    native_trackpad.add_argument("state", choices=("on", "off"), help="Trackpad state.")
    native_trackpad.add_argument("--json", action="store_true", help="Output JSON.")

    native_rotate = native_sub.add_parser(
        "rotate",
        help="Rotate an iOS / iPadOS simulator left or right.",
    )
    native_rotate.add_argument("name", help="Device name.")
    native_rotate.add_argument("direction", choices=("left", "right"), help="Rotation direction.")
    native_rotate.add_argument("--json", action="store_true", help="Output JSON.")

    native_orient = native_sub.add_parser(
        "orientation",
        help="Query or set device orientation.",
    )
    native_orient.add_argument("name", help="Device name.")
    native_orient.add_argument(
        "value",
        nargs="?",
        default=None,
        choices=(
            "portrait",
            "portraitUpsideDown",
            "landscapeLeft",
            "landscapeRight",
            "faceUp",
            "faceDown",
        ),
        help="Target orientation (omit to query current orientation).",
    )
    native_orient.add_argument("--json", action="store_true", help="Output JSON.")

    native_pair = native_sub.add_parser(
        "pair",
        help="Pair an Apple Watch simulator with an iPhone simulator.",
    )
    native_pair.add_argument("watch", help="Apple Watch device name.")
    native_pair.add_argument("phone", help="iPhone device name.")
    native_pair.add_argument("--json", action="store_true", help="Output JSON.")

    native_unpair = native_sub.add_parser(
        "unpair",
        help="Unpair a watch-phone simulator pair by UUID.",
    )
    native_unpair.add_argument("pair_id", help="Pair UUID from 'simbox native pairs'.")
    native_unpair.add_argument("--json", action="store_true", help="Output JSON.")

    native_pairs = native_sub.add_parser(
        "pairs",
        help="List watch-phone pairs, activate a pair, or toggle start/stop-together.",
    )
    native_pairs.add_argument(
        "--activate",
        default=None,
        metavar="PAIR_ID",
        help="Set the specified pair UUID as the phone's active pair.",
    )
    native_pairs.add_argument(
        "--set-together",
        nargs=2,
        metavar=("PAIR_ID", "ON_OFF"),
        default=None,
        help="Configure whether a pair's watch and iPhone boot/stop together (on|off).",
    )
    native_pairs.add_argument("--json", action="store_true", help="Output JSON.")

    native_crown = native_sub.add_parser(
        "crown",
        help="Turn the Digital Crown on Apple Watch or Apple Vision Pro.",
    )
    native_crown.add_argument("name", help="Device name.")
    native_crown.add_argument(
        "delta", type=float, help="Crown rotation delta (positive or negative)."
    )
    native_crown.add_argument("--steps", type=int, default=None, help="Optional step count.")
    native_crown.add_argument("--json", action="store_true", help="Output JSON.")

    native_gesture = native_sub.add_parser(
        "gesture",
        help="Trigger an Apple Watch hand gesture (doubletap or wristflick).",
    )
    native_gesture.add_argument("name", help="Apple Watch device name.")
    native_gesture.add_argument(
        "gesture_name",
        choices=("doubletap", "wristflick"),
        help="Watch hand gesture.",
    )
    native_gesture.add_argument("--json", action="store_true", help="Output JSON.")

    native_button = native_sub.add_parser(
        "button",
        help="Press a Siri Remote or hardware button (select, menu, tv, playpause, siri, ...).",
    )
    native_button.add_argument("name", help="Device name.")
    native_button.add_argument(
        "button_name",
        choices=(
            "select",
            "menu",
            "tv",
            "playpause",
            "siri",
            "home",
            "lock",
            "side",
            "volup",
            "voldown",
            "action",
            "wallet",
            "back",
            "mute",
        ),
        help="Hardware or Siri Remote button name.",
    )
    native_button.add_argument(
        "--ms",
        type=int,
        default=None,
        help="Optional hold duration in milliseconds.",
    )
    native_button.add_argument("--json", action="store_true", help="Output JSON.")

    native_snapshot = native_sub.add_parser(
        "snapshot",
        help="Capture fast (10-35 ms) accessibility tree snapshot of the front screen.",
    )
    native_snapshot.add_argument("name", help="Device name.")
    native_snapshot.add_argument(
        "--diff", action="store_true", help="Only changes since last snapshot."
    )
    native_snapshot.add_argument(
        "--all", dest="all_elements", action="store_true", help="All elements."
    )
    native_snapshot.add_argument("--compact", action="store_true", help="Compact single-line JSON.")
    native_snapshot.add_argument("--ocr", action="store_true", help="Include OCR text from pixels.")
    native_snapshot.add_argument(
        "--text", action="store_true", help="Return human text instead of JSON."
    )
    native_snapshot.add_argument("--json", action="store_true", help="Output structured JSON.")

    native_tap = native_sub.add_parser(
        "tap",
        help="Tap an accessibility target (@e3, button:Save) or pixel coordinates (--x --y).",
    )
    native_tap.add_argument("name", help="Device name.")
    native_tap.add_argument("target", nargs="?", default=None, help="Accessibility target.")
    native_tap.add_argument("--x", type=int, default=None, help="Device pixel X coordinate.")
    native_tap.add_argument("--y", type=int, default=None, help="Device pixel Y coordinate.")
    native_tap.add_argument(
        "--long-press-ms",
        type=int,
        default=None,
        help="Perform a long-press for N milliseconds (requires target).",
    )
    native_tap.add_argument("--json", action="store_true", help="Output JSON.")

    native_type = native_sub.add_parser(
        "type",
        help="Type text into the focused field or a specific accessibility target.",
    )
    native_type.add_argument("name", help="Device name.")
    native_type.add_argument("text", help="Text to enter.")
    native_type.add_argument(
        "--into", default=None, help="Focus accessibility target before typing."
    )
    native_type.add_argument("--clear", action="store_true", help="Clear field before typing.")
    native_type.add_argument("--submit", action="store_true", help="Press Return after typing.")
    native_type.add_argument("--keys", action="store_true", help="Send as hardware key presses.")
    native_type.add_argument("--json", action="store_true", help="Output JSON.")

    native_swipe = native_sub.add_parser(
        "swipe",
        help="Swipe directionally (up/down/left/right/home/back) or between pixel coordinates.",
    )
    native_swipe.add_argument("name", help="Device name.")
    native_swipe.add_argument(
        "direction",
        nargs="?",
        default=None,
        choices=("up", "down", "left", "right", "home", "back"),
        help="Directional swipe.",
    )
    native_swipe.add_argument(
        "--coords",
        nargs=4,
        type=int,
        metavar=("X1", "Y1", "X2", "Y2"),
        default=None,
        help="Explicit pixel coordinates X1 Y1 X2 Y2.",
    )
    native_swipe.add_argument("--ms", type=int, default=None, help="Swipe duration in ms.")
    native_swipe.add_argument("--json", action="store_true", help="Output JSON.")

    native_bio = native_sub.add_parser(
        "biometric",
        help="Simulate Face ID, Touch ID, or Optic ID enrollment / match / nomatch.",
    )
    native_bio.add_argument("name", help="Device name.")
    native_bio.add_argument(
        "action",
        choices=("enroll", "unenroll", "match", "nomatch"),
        help="Biometric action.",
    )
    native_bio.add_argument(
        "--kind",
        choices=("face", "touch", "optic"),
        default=None,
        help="Optional biometric sensor type (face, touch, optic).",
    )
    native_bio.add_argument("--json", action="store_true", help="Output JSON.")

    native_fid = native_sub.add_parser(
        "fidelity",
        help="Query or switch device fidelity (fast=2x + reduced effects, high=native).",
    )
    native_fid.add_argument("name", help="Device name.")
    native_fid.add_argument(
        "mode",
        nargs="?",
        default=None,
        choices=("fast", "high"),
        help="Fidelity mode (omit to query current setting).",
    )
    native_fid.add_argument("--json", action="store_true", help="Output JSON.")

    native_open = native_sub.add_parser(
        "open",
        help="Open the x86sim desktop hub GUI window (optionally for a device or page).",
    )
    native_open.add_argument(
        "target",
        nargs="?",
        default=None,
        help="Optional device name or hub page (devices, versions, aot, settings, setup, develop).",
    )
    native_open.add_argument("--json", action="store_true", help="Output JSON.")

    native_serve = native_sub.add_parser(
        "serve",
        help="Control the live H.264/JPEG browser viewer for all simulated Apple devices.",
    )
    native_serve.add_argument(
        "action",
        nargs="?",
        default="status",
        choices=("status", "start", "stop", "link"),
        help="Server action (default: status).",
    )
    native_serve.add_argument(
        "--listen", default=None, help="Bind address (default 127.0.0.1:7380)."
    )
    native_serve.add_argument("--phone", default=None, help="Optional single device name.")
    native_serve.add_argument(
        "--foreground",
        action="store_true",
        help="Run server in foreground instead of --bg.",
    )
    native_serve.add_argument("--ttl", default=None, help="Link/server TTL (e.g. 1h, 2h, 1d).")
    native_serve.add_argument(
        "--control", action="store_true", help="Include interactive control link."
    )
    native_serve.add_argument(
        "--open", dest="open_browser", action="store_true", help="Open in browser."
    )
    native_serve.add_argument(
        "--tunnel",
        choices=("tailscale", "funnel", "cloudflared"),
        default=None,
        help="Optional HTTPS tunnel backend.",
    )
    native_serve.add_argument("--json", action="store_true", help="Output JSON.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="simbox",
        description="Linux-native Virtual iPhone & macOS 27 Simulator engine.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"simbox {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    subparsers.add_parser("version", help="Print simbox version.")

    doctor_parser = subparsers.add_parser("doctor", help="Check Linux host readiness for simbox.")
    doctor_parser.add_argument("--json", action="store_true", help="Output JSON.")
    doctor_parser.add_argument(
        "--profile",
        metavar="NAME",
        default=None,
        help="Validate disk space and resources against a specific VM profile.",
    )

    profiles_parser = subparsers.add_parser("profiles", help="Inspect built-in VM profiles.")
    profiles_sub = profiles_parser.add_subparsers(dest="profiles_cmd", required=True)

    profiles_list = profiles_sub.add_parser("list", help="List available VM profiles.")
    profiles_list.add_argument("--json", action="store_true", help="Output JSON.")

    profiles_show = profiles_sub.add_parser("show", help="Show details of a VM profile.")
    profiles_show.add_argument("name", help="Profile name.")
    profiles_show.add_argument("--json", action="store_true", help="Output JSON.")

    profiles_presets = profiles_sub.add_parser(
        "presets",
        help="List modern Mac Retina/desktop display presets for macOS 26 & macOS 27 VMs.",
    )
    profiles_presets.add_argument("--json", action="store_true", help="Output JSON.")

    engine_parser = subparsers.add_parser(
        "engine",
        help="Manage reims-vgpu (macOS VM) and x86sim (Linux-native iOS 27.2) engines.",
    )
    engine_sub = engine_parser.add_subparsers(dest="engine_cmd", required=True)

    engine_status = engine_sub.add_parser("status", help="Show installed engine status.")
    engine_status.add_argument(
        "--backend",
        choices=("reims", "x86sim", "all"),
        default="reims",
        help="Which engine backend to inspect (default: reims).",
    )
    engine_status.add_argument("--json", action="store_true", help="Output JSON.")

    engine_install = engine_sub.add_parser("install", help="Install or update an engine backend.")
    engine_install.add_argument(
        "--backend",
        choices=("reims", "x86sim"),
        default="reims",
        help="Engine backend to install: reims (macOS VMs) or x86sim (native iOS 27.2).",
    )
    engine_install.add_argument("--tag", default=None, help="Specific GitHub release tag.")
    engine_install.add_argument(
        "--from-source",
        action="store_true",
        help="Shallow-clone steelbrain/reims-vgpu and run scripts/install-ctl.sh --yes.",
    )
    engine_install.add_argument(
        "--ref",
        default=None,
        help="Git branch/tag/SHA to build when using --from-source (default: master).",
    )
    engine_install.add_argument(
        "--disable-spice",
        action="store_true",
        help="Patch scripts/install-ctl.sh to disable SPICE server (for Arch/OpenSSL-3 hosts).",
    )
    engine_install.add_argument(
        "--native",
        action="store_true",
        help=(
            "Build QEMU and reims-ctl with host-native CPU targeting (-march=native / "
            "-C target-cpu=native; requires --from-source)."
        ),
    )
    engine_install.add_argument(
        "--no-optimize-tcg",
        action="store_true",
        help=(
            "Disable automatic TCG/QEMU source build optimizations "
            "(--disable-qom-cast-debug, liburing, 2 GiB TB cache; requires --from-source)."
        ),
    )
    engine_install.add_argument(
        "--force",
        action="store_true",
        help="Reinstall even if the target release is already present.",
    )
    engine_install.add_argument(
        "--prerelease",
        action="store_true",
        help="Allow pre-release GitHub builds when installing prebuilt engine.",
    )
    engine_install.add_argument("--json", action="store_true", help="Output JSON.")

    engine_libs = engine_sub.add_parser(
        "check-libs",
        help="Run ldd on discovered engine binaries to check shared libraries.",
    )
    engine_libs.add_argument("--json", action="store_true", help="Output JSON.")

    _register_vm_parsers(subparsers)
    _register_snapshot_parsers(subparsers)
    _register_iphone_parsers(subparsers)
    _register_native_parsers(subparsers)
    _resolve_attr("register_turbo_parsers")(subparsers)
    _register_drivers_parsers(subparsers)

    return parser


def _handle_vm_command(paths: SimboxPaths, args: argparse.Namespace) -> int:
    mgr = _resolve_attr("VmManager")(paths)

    if args.vm_cmd == "list":
        vms = mgr.list_vms()
        if args.json:
            _print_json(vms)
        else:
            print(_format_vm_list(vms))
        return 0

    if args.vm_cmd == "show":
        _print_output(mgr.show_vm(args.name))
        return 0

    if args.vm_cmd == "create":
        create_kwargs: dict[str, Any] = {
            "ipsw": args.ipsw,
            "macos": args.macos,
            "disk": _optional_cli_path(args.disk, "--disk"),
            "opencore": _optional_cli_path(args.opencore, "--opencore"),
            "offline": args.offline,
            "network": not args.no_network,
            "cpus": args.cpus,
            "memory_gb": args.memory,
            "resolution": args.resolution,
            "ssh_port": args.ssh_port,
            "ssh_user": args.ssh_user,
            "start": args.start,
        }
        if args.identity is not None:
            create_kwargs["ssh_identity"] = str(_optional_cli_path(args.identity, "--identity"))
        record = mgr.create_vm(
            args.name,
            args.profile,
            **create_kwargs,
        )
        if args.json:
            _print_json(record.to_dict())
        else:
            print(
                f"Created VM '{record.name}' (profile={record.profile}, "
                f"arch={record.arch}, ssh=127.0.0.1:{record.ssh_port})"
            )
        return 0

    if args.vm_cmd == "register":
        reg_identity = (
            str(_optional_cli_path(args.identity, "--identity"))
            if args.identity is not None
            else None
        )
        record = mgr.register_existing_vm(
            args.name,
            profile_name=args.profile,
            ssh_port=args.ssh_port,
            ssh_user=args.ssh_user,
            ssh_identity=reg_identity,
            notes=args.notes,
        )
        if args.json:
            _print_json({"ok": True, **record.to_dict()})
        else:
            id_note = f", identity={record.ssh_identity}" if record.ssh_identity else ""
            print(
                f"Registered VM '{record.name}' (profile={record.profile}, "
                f"arch={record.arch}, ssh={record.ssh_user}@127.0.0.1:{record.ssh_port}{id_note})"
            )
        return 0

    if args.vm_cmd == "start":
        _print_output(mgr.start_vm(args.name, headless=args.headless, pin=args.pin))
        return 0

    if args.vm_cmd == "stop":
        _print_output(mgr.stop_vm(args.name, force=args.force, timeout=args.timeout))
        return 0

    if args.vm_cmd == "resume":
        _print_output(mgr.resume_vm(args.name))
        return 0

    if args.vm_cmd == "pause":
        status = mgr.pause_vm_qmp(args.name)
        if args.json:
            _print_json(status)
        else:
            print(f"Paused VM '{args.name}' via QMP (status={status.get('status', 'paused')})")
        return 0

    if args.vm_cmd == "unpause":
        status = mgr.resume_vm_qmp(args.name)
        if args.json:
            _print_json(status)
        else:
            print(f"Resumed VM '{args.name}' via QMP (status={status.get('status', 'running')})")
        return 0

    if args.vm_cmd == "standby":
        standby_res = mgr.standby_vm(args.name)
        if args.json:
            _print_json({"ok": True, **standby_res})
        else:
            print(
                f"Placed VM '{standby_res['vm_name']}' into standby "
                f"(status={standby_res['status']}, elapsed={standby_res['elapsed_ms']:.1f} ms)"
            )
        return 0

    if args.vm_cmd == "wake":
        if args.headless and args.windowed:
            raise VmError(
                "Cannot combine --headless with --windowed",
                hint="Pass either --headless (default) or --windowed.",
            )
        if not args.wait_ssh:
            ssh_only: list[str] = []
            if args.user is not None:
                ssh_only.append("--user")
            if args.port is not None:
                ssh_only.append("--port")
            if args.identity is not None:
                ssh_only.append("--identity")
            if ssh_only:
                raise VmError(
                    f"{', '.join(ssh_only)} can only be used with --wait-ssh",
                    hint="Pass --wait-ssh when specifying SSH options for 'simbox vm wake'.",
                )
        ssh_cfg = _build_ssh_config(paths, args.name, args) if args.wait_ssh else None
        wake_res = mgr.wake_vm(
            args.name,
            headless=not args.windowed,
            wait_ssh=args.wait_ssh,
            ssh_config=ssh_cfg,
            timeout=args.timeout,
            pin=args.pin,
        )
        if args.json:
            _print_json({"ok": True, **wake_res.to_dict()})
        else:
            print(_format_wake_result(wake_res))
        return 0

    if args.vm_cmd == "pin":
        pin_res = _resolve_attr("pin_vm_threads")(mgr, args.name)
        if args.json:
            _print_json({"ok": True, **pin_res.to_dict()})
        else:
            print(_format_pin_result(pin_res))
        return 0

    if args.vm_cmd == "standby-bench":
        if not args.wait_ssh:
            ssh_only = [
                flag
                for flag, val in (
                    ("--user", args.user),
                    ("--port", args.port),
                    ("--identity", args.identity),
                )
                if val is not None
            ]
            if ssh_only:
                raise VmError(
                    f"{', '.join(ssh_only)} can only be used with --wait-ssh",
                    hint=(
                        "Pass --wait-ssh when specifying SSH options for 'simbox vm standby-bench'."
                    ),
                )
        ssh_cfg = _build_ssh_config(paths, args.name, args) if args.wait_ssh else None
        sb_res = mgr.standby_wake_benchmark(
            args.name,
            ssh_config=ssh_cfg,
            pin=not args.no_pin,
            settle_seconds=args.settle,
            timeout=args.timeout,
        )
        if args.json:
            _print_json({"ok": True, **sb_res.to_dict()})
        else:
            print(_format_standby_benchmark(sb_res))
        return 0

    if args.vm_cmd == "optimize":
        if not args.guest:
            guest_only: list[str] = []
            if args.minimal_ui:
                guest_only.append("--minimal-ui")
            if args.no_sim_tune:
                guest_only.append("--no-sim-tune")
            if args.user is not None:
                guest_only.append("--user")
            if args.port is not None:
                guest_only.append("--port")
            if args.identity is not None:
                guest_only.append("--identity")
            if guest_only:
                raise VmError(
                    f"{', '.join(guest_only)} can only be used with --guest",
                    hint="Pass --guest to apply guest optimization or SSH connection flags.",
                )
        ssh_cfg = _build_ssh_config(paths, args.name, args) if args.guest else None
        opt_report = _resolve_attr("optimize_vm")(
            mgr,
            args.name,
            cpus=args.cpus,
            memory_gb=args.memory,
            disk_controller=args.disk_controller,
            defrag=args.defrag,
            live_only=args.live_only,
            pin=not args.no_pin,
            cpuid=not args.no_cpuid,
            tune_log_level=not args.keep_log_level,
            shader_cache=not args.no_shader_cache,
            enable_jemalloc=not args.no_jemalloc,
            disable_legacy_hda=not args.keep_legacy_hda,
            guest=args.guest,
            minimal_ui=args.minimal_ui,
            sim_tune=not args.no_sim_tune,
            ssh_config=ssh_cfg,
        )
        if args.json:
            _print_json(opt_report.to_dict())
        else:
            print(_format_optimize_report(opt_report))
        return 0 if opt_report.ok else 1

    if args.vm_cmd == "screendump":
        saved = mgr.screendump_vm(args.name, _require_cli_path(args.out, "--out"), fmt=args.format)
        if args.json:
            _print_json({"ok": True, "path": str(saved), "format": args.format})
        else:
            print(f"Saved screendump to {saved}")
        return 0

    if args.vm_cmd == "jit-stats":
        clean_name = _resolve_attr("validate_vm_name")(args.name)
        with mgr.qmp_session(clean_name) as qmp:
            stats = qmp.query_jit_stats()
        if args.json:
            _print_json({"ok": True, "vm_name": clean_name, **stats})
        else:
            print(_format_jit_stats(clean_name, stats))
        return 0

    if args.vm_cmd == "delete":
        _print_output(mgr.delete_vm(args.name, keep_files=args.keep_files))
        return 0

    if args.vm_cmd == "eject":
        _print_output(mgr.eject_installer(args.name))
        return 0

    if args.vm_cmd == "command":
        out = _optional_cli_path(args.output, "--output")
        _print_output(mgr.dump_command(args.name, output=out))
        return 0

    if args.vm_cmd == "finish-eacs":
        result = mgr.finish_eacs(args.name)
        if args.json:
            _print_json(result.to_dict())
        else:
            _print_output(result.message)
        return 0

    if args.vm_cmd == "wait-eacs":
        mon_result = _resolve_attr("orchestrate_eacs_first_boot")(
            mgr,
            args.name,
            max_attempts=args.max_attempts,
            timeout_seconds=args.timeout,
            take_snapshots=not args.no_snapshots,
        )
        if args.json:
            _print_json(mon_result.to_dict())
        else:
            print(_format_eacs_monitor(mon_result))
        return 0 if mon_result.completed else 1

    if args.vm_cmd == "benchmark":
        ssh_cfg = _build_ssh_config(paths, args.name, args)
        report = _resolve_attr("run_vm_benchmark")(
            mgr,
            args.name,
            ssh_config=ssh_cfg,
            samples=args.samples,
            screendump_format=args.format,
        )
        if args.json:
            _print_json(report.to_dict())
        else:
            print(_format_benchmark_report(report))
        return 0

    if args.vm_cmd == "debloat":
        if args.minimal_ui and args.restore_ui:
            raise VmError(
                "Cannot combine --minimal-ui with --restore-ui",
                hint=(
                    "Pass either --minimal-ui or --restore-ui, or omit both for lossless defaults."
                ),
            )
        ssh_cfg = _build_ssh_config(paths, args.name, args)
        script_args: list[str] = []
        if args.minimal_ui:
            script_args.append("--minimal-ui")
        if args.restore_ui:
            script_args.append("--restore-ui")
        if args.no_sim_tune:
            script_args.append("--no-sim-tune")
        if args.sim_udid is not None:
            if not _SIM_UDID_RE.match(args.sim_udid):
                raise IphoneBridgeError(
                    f"Invalid --sim-udid value: {args.sim_udid!r}",
                    hint="Provide a hexadecimal iOS Simulator UDID (e.g. A1B2C3D4-...).",
                )
            script_args.extend(["--sim-udid", args.sim_udid])
        bridge = _resolve_attr("IphoneBridge")(_resolve_attr("GuestSshClient")(ssh_cfg))
        with _resolve_guest_script("debloat-macos.sh", paths) as script:
            _print_output(bridge.run_guest_script(script, args=script_args))
        return 0

    if args.vm_cmd == "bootstrap":
        ssh_cfg = _build_ssh_config(paths, args.name, args)
        script_args = ["--boot"] if args.boot else []
        bridge = _resolve_attr("IphoneBridge")(_resolve_attr("GuestSshClient")(ssh_cfg))
        with _resolve_guest_script("bootstrap-simulator.sh", paths) as script:
            _print_output(bridge.run_guest_script(script, args=script_args))
        return 0

    raise SimboxError(f"Unhandled vm subcommand: {args.vm_cmd!r}")


def _handle_snapshot_command(paths: SimboxPaths, args: argparse.Namespace) -> int:
    mgr = _resolve_attr("VmManager")(paths)

    if args.snapshot_cmd == "list":
        raw = mgr.snapshot_list(args.name)
        if args.json:
            _print_json([snap.to_dict() for snap in _resolve_attr("parse_snapshot_list")(raw)])
        else:
            _print_output(raw)
        return 0

    if args.snapshot_cmd == "take":
        _print_output(mgr.snapshot_take(args.name, args.snapshot))
        return 0

    if args.snapshot_cmd == "restore":
        _print_output(mgr.snapshot_restore(args.name, args.snapshot))
        return 0

    if args.snapshot_cmd == "delete":
        _print_output(mgr.snapshot_delete(args.name, args.snapshot))
        return 0

    raise SimboxError(f"Unhandled snapshot subcommand: {args.snapshot_cmd!r}")


def _handle_iphone_command(paths: SimboxPaths, args: argparse.Namespace) -> int:
    ssh_cfg = _build_ssh_config(paths, args.name, args)

    if args.iphone_cmd == "ssh-config":
        _print_output(_resolve_attr("render_ssh_config_entry")(args.name, ssh_cfg))
        return 0

    bridge = _resolve_attr("IphoneBridge")(_resolve_attr("GuestSshClient")(ssh_cfg))

    if args.iphone_cmd == "status":
        env = bridge.check_environment()
        if args.json:
            _print_json(env.to_dict())
        else:
            print(_format_guest_env(env))
        return 0

    if args.iphone_cmd == "list":
        devices = (
            bridge.list_devices(timeout=args.timeout)
            if args.timeout is not None
            else bridge.list_devices()
        )
        if args.json:
            _print_json([dev.to_dict() for dev in devices])
        else:
            print(_format_simulator_list(devices))
        return 0

    if args.iphone_cmd == "boot":
        if args.timeout is not None:
            _print_output(bridge.boot(args.device, timeout=args.timeout))
        else:
            _print_output(bridge.boot(args.device))
        return 0

    if args.iphone_cmd == "shutdown":
        if args.timeout is not None:
            _print_output(bridge.shutdown(args.device, timeout=args.timeout))
        else:
            _print_output(bridge.shutdown(args.device))
        return 0

    if args.iphone_cmd == "install":
        app_path = _require_cli_path(args.app_path, "app_path")
        if args.timeout is not None:
            _print_output(bridge.install_app(args.device, app_path, timeout=args.timeout))
        else:
            _print_output(bridge.install_app(args.device, app_path))
        return 0

    if args.iphone_cmd == "launch":
        launch_kwargs: dict[str, Any] = {}
        if args.timeout is not None:
            launch_kwargs["timeout"] = args.timeout
        if args.no_auto_unwedge:
            launch_kwargs["auto_unwedge"] = False
        _print_output(bridge.launch_app(args.device, args.bundle_id, **launch_kwargs))
        return 0

    if args.iphone_cmd == "open-url":
        open_kwargs: dict[str, Any] = {}
        if args.timeout is not None:
            open_kwargs["timeout"] = args.timeout
        if args.no_auto_unwedge:
            open_kwargs["auto_unwedge"] = False
        _print_output(bridge.open_url(args.device, args.url, **open_kwargs))
        return 0

    if args.iphone_cmd == "unwedge":
        unwedge_kwargs: dict[str, Any] = {
            "min_age_seconds": args.min_age,
            "max_rss_kb": args.max_rss_kb,
            "include_daemons": args.all_daemons,
        }
        if args.timeout is not None:
            unwedge_kwargs["timeout"] = args.timeout
        res = bridge.unwedge_launchers(args.device, **unwedge_kwargs)
        if args.json:
            _print_json({"ok": True, **res.to_dict()})
        else:
            print(_format_unwedge_result(res))
        return 0

    if args.iphone_cmd == "tunnel":
        import shlex
        import shutil
        import subprocess

        client = bridge.ssh
        argv = client.build_reverse_tunnel_argv(
            args.port_forwards,
            dual_stack=not args.ipv4_only,
        )
        cmd_str = shlex.join(argv)
        if args.json:
            _print_json(
                {
                    "ok": True,
                    "argv": argv,
                    "command": cmd_str,
                    "dual_stack": not args.ipv4_only,
                }
            )
            return 0
        if args.print_cmd:
            print(cmd_str)
            return 0
        client._ensure_known_hosts_dir()
        if not shutil.which("ssh"):
            raise SshError(
                "OpenSSH client ('ssh') not found in PATH",
                hint="Install the OpenSSH client package on the host.",
            )
        try:
            proc = subprocess.run(argv, check=False)
        except OSError as exc:
            raise SshError(f"Failed to start SSH reverse tunnel: {exc}") from exc
        return proc.returncode

    if args.iphone_cmd == "screenshot":
        out_path = _require_cli_path(args.out, "--out")
        if args.display is not None and args.display.lower() == "all":
            captures = bridge.screenshot_all(args.device, out_path, timeout=args.timeout)
            if args.json:
                _print_json(
                    {
                        "ok": True,
                        "captures": [
                            {"display": disp.to_dict(), "path": str(saved_path)}
                            for disp, saved_path in captures
                        ],
                    }
                )
            else:
                for disp, saved_path in captures:
                    label = disp.role or disp.screen_id
                    print(f"Saved iOS Simulator screenshot ({label}) to {saved_path}")
            return 0

        shot_kwargs: dict[str, Any] = {}
        if args.display is not None:
            shot_kwargs["display"] = args.display
        if args.timeout != 60.0:
            shot_kwargs["timeout"] = args.timeout
        saved = bridge.screenshot(args.device, out_path, **shot_kwargs)
        if args.json:
            payload: dict[str, Any] = {"ok": True, "path": str(saved)}
            if args.display is not None:
                payload["display"] = args.display
            _print_json(payload)
        else:
            print(f"Saved iOS Simulator screenshot to {saved}")
        return 0

    if args.iphone_cmd == "displays":
        displays = (
            bridge.list_displays(args.device, timeout=args.timeout)
            if args.timeout is not None
            else bridge.list_displays(args.device)
        )
        if args.json:
            _print_json([disp.to_dict() for disp in displays])
        else:
            print(_format_simulator_displays(displays))
        return 0

    if args.iphone_cmd == "display":
        has_posture = args.posture is not None
        has_display_or_power = args.display is not None or args.power is not None
        if has_posture and has_display_or_power:
            raise IphoneBridgeError(
                "Cannot combine --posture with --display/--power",
                hint=(
                    "Use either --posture <folded|unfolded|both> OR "
                    "--display <SEL> --power <on|off>."
                ),
            )
        if has_posture:
            posture_kwargs: dict[str, Any] = {}
            if args.timeout is not None:
                posture_kwargs["timeout"] = args.timeout
            if args.no_wait_boot:
                posture_kwargs["wait_booted"] = False
            if args.settle is not None:
                posture_kwargs["settle_seconds"] = args.settle
            msg = bridge.set_posture(args.device, args.posture, **posture_kwargs)
            if args.json:
                _print_json({"ok": True, "posture": args.posture, "message": msg})
            else:
                _print_output(msg)
            return 0
        if args.no_wait_boot or args.settle is not None:
            raise IphoneBridgeError(
                "--no-wait-boot and --settle can only be used with --posture",
                hint="Pass --posture <folded|unfolded|both> when using posture safety options.",
            )
        if args.display is None or args.power is None:
            raise IphoneBridgeError(
                "Must specify either --posture <folded|unfolded|both> or both "
                "--display <SEL> and --power <on|off>",
                hint="Example: simbox iphone display ios27 booted --posture unfolded",
            )
        power_on = args.power == "on"
        msg = (
            bridge.set_display_power(args.device, args.display, power_on, timeout=args.timeout)
            if args.timeout is not None
            else bridge.set_display_power(args.device, args.display, power_on)
        )
        if args.json:
            _print_json(
                {
                    "ok": True,
                    "display": args.display,
                    "power": args.power,
                    "message": msg,
                }
            )
        else:
            _print_output(msg)
        return 0

    if args.iphone_cmd == "open-ui":
        msg = (
            bridge.open_ui(args.device, timeout=args.timeout)
            if args.timeout is not None
            else bridge.open_ui(args.device)
        )
        if args.json:
            _print_json({"ok": True, "message": msg})
        else:
            _print_output(msg)
        return 0

    if args.iphone_cmd == "smoke-test":
        app_path = _optional_cli_path(args.app, "--app", err_cls=IphoneBridgeError)
        out_path = _optional_cli_path(args.out, "--out", err_cls=IphoneBridgeError)
        smoke_kwargs: dict[str, Any] = {
            "device": args.device,
            "test_url": args.url,
            "screenshot_out": out_path,
            "app_bundle": app_path,
            "bundle_id": args.bundle_id,
            "settle_seconds": args.settle,
        }
        if args.display is not None:
            smoke_kwargs["display"] = args.display
        if args.boot_timeout is not None:
            smoke_kwargs["boot_timeout"] = args.boot_timeout
        if args.timeout is not None:
            smoke_kwargs["action_timeout"] = args.timeout
        smoke_res = _resolve_attr("run_iphone_smoke_test")(bridge, args.name, **smoke_kwargs)
        if args.json:
            _print_json(smoke_res.to_dict())
        else:
            print(_format_smoke_result(smoke_res))
        return 0 if smoke_res.passed else 1

    raise SimboxError(f"Unhandled iphone subcommand: {args.iphone_cmd!r}")


def _handle_drivers_command(paths: SimboxPaths, args: argparse.Namespace) -> int:
    if args.drivers_cmd == "inspect":
        reims_src = _optional_cli_path(args.reims_src, "--reims-src", err_cls=DriverError)
        src_dir = _resolve_attr("resolve_reims_source_dir")(paths, reims_src)
        artifacts = _resolve_attr("inspect_reims_guest_drivers")(src_dir)
        if args.json:
            _print_json(
                {
                    "reims_src_dir": str(src_dir),
                    "artifacts": [art.to_dict() for art in artifacts],
                }
            )
        else:
            print(_format_driver_artifacts(src_dir, artifacts))
        return 0

    if args.drivers_cmd == "stage":
        out_dir = _require_cli_path(args.out, "--out", err_cls=DriverError)
        reims_src = _optional_cli_path(args.reims_src, "--reims-src", err_cls=DriverError)
        manifest = _resolve_attr("stage_hybrid_driver_overlay")(
            paths, out_dir, reims_src_dir=reims_src
        )
        if args.json:
            _print_json(manifest.to_dict())
        else:
            print(_format_driver_manifest(out_dir.expanduser().resolve(), manifest))
        return 0

    raise SimboxError(f"Unhandled drivers subcommand: {args.drivers_cmd!r}")


def _handle_native_command(paths: SimboxPaths, args: argparse.Namespace) -> int:
    if args.native_cmd == "presets":
        presets = _resolve_attr("list_native_device_presets")(platform_filter=args.platform)
        if args.json:
            _print_json([p.to_dict() for p in presets])
        else:
            print(_format_native_presets(presets))
        return 0

    client = _resolve_attr("NativeSimulatorClient")(paths=paths)

    if args.native_cmd == "duo-status":
        duo_rep = client.duo_readiness(resolve_url=not args.no_url)
        if args.json:
            _print_json({"ok": duo_rep.ready_to_create, **duo_rep.to_dict()})
        else:
            print(_format_native_duo_readiness(duo_rep))
        return 0 if duo_rep.ready_to_create else 1

    if args.native_cmd == "dev-status":
        dev_rep = client.dev_status()
        if args.json:
            _print_json({"ok": dev_rep.available, **dev_rep.to_dict()})
        else:
            print(_format_darling_cli_summary(dev_rep))
        return 0 if dev_rep.available else 1

    if args.native_cmd == "status":
        report = client.status(no_aot=args.no_aot)
        if args.json:
            _print_json({"ok": report.ready, **report.to_dict()})
        else:
            print(_format_native_readiness(report))
        return 0 if report.ready else 1

    if args.native_cmd == "gpus":
        if args.gpu_selector is not None:
            if not args.device:
                raise SimboxError(
                    "--set requires --device <NAME>",
                    hint="Example: simbox native gpus --device iphone18 --set auto",
                )
            gpu_report = client.set_gpu(args.device, args.gpu_selector)
        else:
            gpu_report = client.list_gpus(device=args.device)
        if args.json:
            _print_json({"ok": True, **gpu_report.to_dict()})
        else:
            print(_format_native_gpu_report(gpu_report))
        return 0

    if args.native_cmd == "setup-xcode":
        sources = [
            label
            for label, val in (
                ("--xip", args.xip),
                ("--pkg", args.pkg),
                ("--xcode-app", args.xcode_app),
                ("--from-vm", args.from_vm),
            )
            if val is not None
        ]
        if len(sources) != 1:
            raise SimboxError(
                "Specify exactly one Xcode source: --xip, --pkg, --xcode-app, or --from-vm",
                hint=(
                    "Examples: 'simbox native setup-xcode --xip /path/to/Xcode.xip' or "
                    "'simbox native setup-xcode --from-vm macos27'."
                ),
            )
        include_3d = not args.no_3d_models
        if args.from_vm is not None:
            ssh_cfg = _build_ssh_config(paths, args.from_vm, args)
            ssh_client = _resolve_attr("GuestSshClient")(ssh_cfg)
            res = _resolve_attr("setup_x86sim_xcode_parts_from_vm")(
                ssh_client,
                include_3d_models=include_3d,
                paths=paths,
                timeout=args.timeout,
            )
        else:
            if args.user is not None or args.port is not None or args.identity is not None:
                raise SimboxError(
                    "SSH options (--user, --port, --identity) are only valid with --from-vm",
                    hint="Remove SSH flags when extracting from --xip, --pkg, or --xcode-app.",
                )
            raw_src = next(val for val in (args.xip, args.pkg, args.xcode_app) if val is not None)
            flag_name = sources[0]
            src_path = _require_cli_path(raw_src, flag_name, err_cls=IphoneBridgeError)
            res = _resolve_attr("setup_x86sim_xcode_parts")(
                src_path,
                include_3d_models=include_3d,
                paths=paths,
                timeout=args.timeout,
            )
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("applesim_output") or "Apple simulator parts extracted.")
            for model_path in res.get("models_extracted", ()):
                print(f"Extracted 3D model: {model_path}")
            if res.get("models_warning"):
                print(f"Note: {res['models_warning']}")
        return 0

    if args.native_cmd == "runtime":
        if args.native_runtime_cmd == "list":
            runtimes = client.list_runtimes(args.platform)
            if args.json:
                _print_json([rt.to_dict() for rt in runtimes])
            else:
                print(_format_native_runtimes(runtimes))
            return 0
        if args.native_runtime_cmd == "fetch":
            dest = client.fetch_runtime(
                args.build,
                min_free_gb=args.min_free_gb,
                timeout=args.timeout,
            )
            if args.json:
                _print_json({"ok": True, "build": args.build, "path": str(dest)})
            else:
                print(f"Fetched Apple Simulator runtime {args.build} into {dest}")
            return 0
        if args.native_runtime_cmd == "url":
            url = client.runtime_url(args.build)
            if args.json:
                _print_json({"ok": True, "build": args.build, "url": url})
            else:
                print(url)
            return 0
        if args.native_runtime_cmd == "delete":
            del_res = client.delete_runtime(
                args.build,
                delete_all=args.delete_all,
                stop=args.stop,
                yes=args.yes,
                dry_run=args.dry_run,
            )
            if args.json:
                _print_json({"ok": del_res.blocker is None, **del_res.to_dict()})
            else:
                print(_format_native_runtime_delete(del_res))
            return 0 if del_res.blocker is None else 1

    if args.native_cmd == "models":
        models = client.list_models(platform_filter=args.platform)
        if args.json:
            _print_json([m.to_dict() for m in models])
        else:
            print(_format_native_models(models))
        return 0

    if args.native_cmd == "devices":
        devices = client.list_devices()
        if args.json:
            _print_json([d.to_dict() for d in devices])
        else:
            print(_format_native_devices(devices))
        return 0

    if args.native_cmd == "create":
        if (args.model is None) == (args.preset is None):
            raise SimboxError(
                "Specify exactly one of --model or --preset",
                hint=(
                    "Examples: 'simbox native create iphone18max --preset iphone-18-pro-max' or "
                    "'simbox native create ipad13 --model \"iPad Pro 13-inch (M5)\"'."
                ),
            )
        chosen = args.preset if args.preset is not None else args.model
        created = client.create_device(
            args.name,
            chosen,
            gpu=args.gpu,
            strict_preset=(args.preset is not None),
        )
        if args.json:
            _print_json({"ok": True, **created})
        else:
            print(
                f"Created native simulator {created['name']} "
                f"({created['model']}): {created['path']}"
            )
        return 0

    if args.native_cmd == "delete":
        deleted = client.delete_device(args.name, stop=args.stop)
        if args.json:
            _print_json({**deleted, "ok": True})
        else:
            print(f"Deleted native simulator {args.name}")
        return 0

    if args.native_cmd == "boot":
        boot_res = client.start_device(
            args.name,
            wait_home=not args.no_wait_home,
            wait_slot_seconds=args.wait_slot,
            home_timeout=args.timeout,
            gpu=args.gpu,
        )
        if args.json:
            _print_json({"ok": True, **boot_res.to_dict()})
        else:
            print(_format_native_boot(boot_res))
        return 0

    if args.native_cmd == "stop":
        msg = client.stop_device(args.name)
        if args.json:
            _print_json({"ok": True, "device": args.name, "message": msg})
        else:
            _print_output(msg or f"Stopped native simulator {args.name}")
        return 0

    if args.native_cmd == "install":
        app_path = _require_cli_path(args.app_path, "app_path", err_cls=IphoneBridgeError)
        msg = client.install_app(args.name, app_path, timeout=args.timeout)
        if args.json:
            _print_json(
                {"ok": True, "device": args.name, "app_path": str(app_path), "message": msg}
            )
        else:
            _print_output(msg or f"Installed {app_path} on {args.name}")
        return 0

    if args.native_cmd == "launch":
        msg = client.launch_app(
            args.name,
            args.bundle_id,
            terminate_existing=args.terminate,
            timeout=args.timeout,
        )
        if args.json:
            _print_json(
                {"ok": True, "device": args.name, "bundle_id": args.bundle_id, "message": msg}
            )
        else:
            _print_output(msg or f"Launched {args.bundle_id} on {args.name}")
        return 0

    if args.native_cmd == "open-url":
        msg = client.open_url(args.name, args.url, timeout=args.timeout)
        if args.json:
            _print_json({"ok": True, "device": args.name, "url": args.url, "message": msg})
        else:
            _print_output(msg or f"Opened {args.url} on {args.name}")
        return 0

    if args.native_cmd == "screenshot":
        out_path = _require_cli_path(args.out, "--out", err_cls=IphoneBridgeError)
        if not args.dual and args.settle is not None:
            raise SimboxError(
                "--settle can only be used with --dual",
                hint="Pass --dual when specifying --settle for dual-posture screenshots.",
            )
        if args.dual:
            dual_res = client.screenshot_dual(
                args.name,
                out_path,
                settle_seconds=2.5 if args.settle is None else args.settle,
                scale=args.scale,
                timeout=args.timeout,
            )
            if args.json:
                _print_json({"ok": True, **dual_res})
            else:
                for cap in dual_res["captures"]:
                    print(f"Saved native {cap['posture']} screenshot to {cap['path']}")
            return 0
        saved = client.screenshot(
            args.name,
            out_path,
            scale=args.scale,
            timeout=args.timeout,
        )
        if args.json:
            _print_json({"ok": True, "device": args.name, "path": str(saved)})
        else:
            print(f"Saved native simulator screenshot to {saved}")
        return 0

    if args.native_cmd == "fold":
        fold_res = client.fold(
            args.name,
            posture=args.posture,
            angle=args.angle,
            ms=args.ms,
        )
        if args.json:
            _print_json({"ok": True, **fold_res})
        else:
            print(
                f"Set {args.name} hinge angle to {fold_res['angle']:g} deg over {fold_res['ms']}ms"
            )
        return 0

    if args.native_cmd == "aot":
        if args.native_aot_cmd == "status":
            aot_doc = client.aot_status()
            if args.json:
                _print_json({**aot_doc, "ok": True})
            else:
                _print_json(aot_doc)
            return 0
        if args.native_aot_cmd == "update":
            msg = client.aot_update(timeout=args.timeout)
            if args.json:
                _print_json({"ok": True, "message": msg})
            else:
                _print_output(msg or "AOT image updated.")
            return 0

    if args.native_cmd == "benchmark":
        bench = client.benchmark(
            args.name,
            samples=args.samples,
            fps_seconds=args.fps_seconds,
        )
        if args.json:
            _print_json({"ok": True, **bench.to_dict()})
        else:
            print(_format_native_benchmark(bench))
        return 0

    if args.native_cmd == "pointer":
        res = client.pointer(
            args.name,
            args.action,
            dx=args.dx,
            dy=args.dy,
            nx=args.nx,
            ny=args.ny,
        )
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Pointer {args.action} sent to {args.name}")
        return 0

    if args.native_cmd == "trackpad":
        res = client.trackpad(args.name, enabled=(args.state == "on"))
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Trackpad {args.state} on {args.name}")
        return 0

    if args.native_cmd == "rotate":
        res = client.rotate(args.name, args.direction)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Rotated {args.name} {args.direction}")
        return 0

    if args.native_cmd == "orientation":
        res = client.orientation(args.name, args.value)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"{args.name} orientation: {res['orientation']}")
        return 0

    if args.native_cmd == "pair":
        res = client.pair_devices(args.watch, args.phone)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            print(f"Paired {args.watch} <-> {args.phone}: {res['pair_id']}")
        return 0

    if args.native_cmd == "unpair":
        res = client.unpair_devices(args.pair_id)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            print(f"Unpaired {args.pair_id}")
        return 0

    if args.native_cmd == "pairs":
        if args.activate is not None and args.set_together is not None:
            raise SimboxError("Cannot combine --activate with --set-together")
        if args.activate is not None:
            res = client.activate_pair(args.activate)
            if args.json:
                _print_json({"ok": True, **res})
            else:
                print(f"Activated pair {args.activate}")
            return 0
        if args.set_together is not None:
            pair_id, raw_mode = args.set_together
            mode_low = raw_mode.strip().lower()
            if mode_low not in {"on", "off"}:
                raise IphoneBridgeError(
                    f"Invalid --set-together value {raw_mode!r}; expected 'on' or 'off'"
                )
            res = client.set_pair_together(pair_id, together=(mode_low == "on"))
            if args.json:
                _print_json({"ok": True, **res})
            else:
                print(f"Set pair {pair_id} together={mode_low}")
            return 0
        pairs = client.list_pairs()
        if args.json:
            _print_json([p.to_dict() for p in pairs])
        else:
            print(_format_native_pairs(pairs))
        return 0

    if args.native_cmd == "crown":
        res = client.crown(args.name, args.delta, steps=args.steps)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(
                res.get("output") or f"Turned Digital Crown on {args.name} by {args.delta:g}"
            )
        return 0

    if args.native_cmd == "gesture":
        res = client.gesture(args.name, args.gesture_name)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Sent {args.gesture_name} gesture to {args.name}")
        return 0

    if args.native_cmd == "button":
        res = client.button(args.name, args.button_name, ms=args.ms)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Pressed {args.button_name} on {args.name}")
        return 0

    if args.native_cmd == "snapshot":
        if args.text and args.json:
            raise SimboxError(
                "Cannot combine --text with --json",
                hint="Pass either --text for plain-text output or --json/--compact for JSON.",
            )
        if args.text and args.compact:
            raise SimboxError(
                "Cannot combine --text with --compact",
                hint="--compact emits compact JSON; omit --text or omit --compact.",
            )
        snap_res = client.snapshot(
            args.name,
            diff=args.diff,
            all_elements=args.all_elements,
            as_json=not args.text,
            compact=args.compact,
            ocr=args.ocr,
        )
        if args.json or not args.text:
            payload = {"ok": True, **snap_res}
            if args.compact:
                _print_output(json.dumps(payload, separators=(",", ":"), allow_nan=False))
            else:
                _print_json(payload)
        else:
            _print_output(snap_res.get("text", ""))
        return 0

    if args.native_cmd == "tap":
        res = client.tap(
            args.name,
            args.target,
            x=args.x,
            y=args.y,
            long_press_ms=args.long_press_ms,
        )
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Tapped {args.name}")
        return 0

    if args.native_cmd == "type":
        res = client.type_text(
            args.name,
            args.text,
            into=args.into,
            clear=args.clear,
            submit=args.submit,
            keys=args.keys,
        )
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Typed {res['length']} char(s) on {args.name}")
        return 0

    if args.native_cmd == "swipe":
        if args.coords is not None:
            x1, y1, x2, y2 = args.coords
            res = client.swipe(
                args.name,
                direction=args.direction,
                x1=x1,
                y1=y1,
                x2=x2,
                y2=y2,
                ms=args.ms,
            )
        else:
            res = client.swipe(args.name, direction=args.direction, ms=args.ms)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Swiped on {args.name}")
        return 0

    if args.native_cmd == "biometric":
        res = client.biometric(args.name, args.action, kind=args.kind)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Biometric {args.action} on {args.name}")
        return 0

    if args.native_cmd == "fidelity":
        res = client.fidelity(args.name, args.mode)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"{args.name} fidelity: {res['mode']}")
        return 0

    if args.native_cmd == "open":
        res = client.open_hub(args.target)
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"Opened x86sim hub ({res['target']})")
        return 0

    if args.native_cmd == "serve":
        if args.foreground and args.json:
            raise SimboxError(
                "Cannot combine --foreground with --json",
                hint="Omit --foreground for JSON mode or omit --json for foreground mode.",
            )
        res = client.serve(
            args.action,
            listen=args.listen,
            phone=args.phone,
            background=not args.foreground,
            ttl=args.ttl,
            control=args.control,
            open_browser=args.open_browser,
            tunnel=args.tunnel,
        )
        if args.json:
            _print_json({"ok": True, **res})
        else:
            _print_output(res.get("output") or f"serve {args.action}: ok")
        return 0

    raise SimboxError(f"Unhandled native subcommand: {args.native_cmd!r}")


def _handle_command(args: argparse.Namespace) -> int:
    paths = SimboxPaths()

    if args.command == "version":
        print(f"simbox {__version__}")
        return 0

    if args.command == "doctor":
        report = _resolve_attr("run_doctor")(paths, profile_name=args.profile)
        if args.json:
            _print_json(report.to_dict())
        else:
            print(_resolve_attr("format_doctor_report")(report))
        return 0 if report.ok else 1

    if args.command == "profiles":
        if args.profiles_cmd == "list":
            profiles = _resolve_attr("list_profiles")()
            if args.json:
                _print_json([p.to_dict() for p in profiles])
            else:
                print(_format_profile_table(profiles))
            return 0
        if args.profiles_cmd == "show":
            profile = _resolve_attr("get_profile")(args.name)
            if args.json:
                _print_json(profile.to_dict())
            else:
                print(_format_profile_detail(profile))
            return 0
        if args.profiles_cmd == "presets":
            mac_presets = _resolve_attr("list_mac_display_presets")()
            if args.json:
                _print_json([p.to_dict() for p in mac_presets])
            else:
                print(_format_mac_display_presets(mac_presets))
            return 0

    if args.command == "engine":
        if args.engine_cmd == "status":
            if args.backend == "x86sim":
                x_status = _resolve_attr("get_x86sim_status")(paths)
                if args.json:
                    _print_json(x_status.to_dict())
                else:
                    print(_format_x86sim_install_status(x_status))
                return 0
            if args.backend == "all":
                reims_status = _resolve_attr("get_engine_status")(paths)
                x_status = _resolve_attr("get_x86sim_status")(paths)
                if args.json:
                    _print_json(
                        {
                            "reims": reims_status.to_dict(),
                            "x86sim": x_status.to_dict(),
                        }
                    )
                else:
                    print(_format_engine_status(reims_status))
                    print("")
                    print(_format_x86sim_install_status(x_status))
                return 0
            status = _resolve_attr("get_engine_status")(paths)
            if args.json:
                _print_json(status.to_dict())
            else:
                print(_format_engine_status(status))
            return 0

        if args.engine_cmd == "install":
            if args.backend == "x86sim":
                unsupported_flags: list[str] = []
                if args.from_source:
                    unsupported_flags.append("--from-source")
                if args.ref is not None:
                    unsupported_flags.append("--ref")
                if args.disable_spice:
                    unsupported_flags.append("--disable-spice")
                if args.native:
                    unsupported_flags.append("--native")
                if args.no_optimize_tcg:
                    unsupported_flags.append("--no-optimize-tcg")
                if unsupported_flags:
                    raise SimboxError(
                        f"{', '.join(unsupported_flags)} cannot be used with --backend x86sim",
                        hint="Use 'simbox engine install --backend x86sim [--tag TAG] [--force]'.",
                    )
                x_status = _resolve_attr("install_x86sim")(
                    paths,
                    tag=args.tag,
                    force=args.force,
                    include_prerelease=args.prerelease,
                )
                if args.json:
                    _print_json(x_status.to_dict())
                else:
                    print(_format_x86sim_install_status(x_status))
                return 0

            if args.from_source:
                conflicts: list[str] = []
                if args.tag is not None:
                    conflicts.append("--tag")
                if args.force:
                    conflicts.append("--force")
                if args.prerelease:
                    conflicts.append("--prerelease")
                if conflicts:
                    raise SimboxError(
                        f"Cannot combine {', '.join(conflicts)} with --from-source",
                        hint=(
                            "Use --ref <BRANCH|TAG|SHA> with --from-source, or omit "
                            "--from-source for prebuilt releases."
                        ),
                    )
                src_kwargs: dict[str, Any] = {"ref": "master" if args.ref is None else args.ref}
                if args.disable_spice:
                    src_kwargs["disable_spice"] = True
                if args.native:
                    src_kwargs["native_cpu"] = True
                if args.no_optimize_tcg:
                    src_kwargs["optimize_tcg"] = False
                status = _resolve_attr("install_engine_from_source")(paths, **src_kwargs)
            else:
                src_only: list[str] = []
                if args.ref is not None:
                    src_only.append("--ref")
                if args.disable_spice:
                    src_only.append("--disable-spice")
                if args.native:
                    src_only.append("--native")
                if args.no_optimize_tcg:
                    src_only.append("--no-optimize-tcg")
                if src_only:
                    raise SimboxError(
                        f"{', '.join(src_only)} can only be used with --from-source",
                        hint=(
                            "Pass --from-source with --ref / --disable-spice / --native / "
                            "--no-optimize-tcg, or use --tag <TAG> for a prebuilt release."
                        ),
                    )
                status = _resolve_attr("install_prebuilt_engine")(
                    paths,
                    tag=args.tag,
                    force=args.force,
                    include_prerelease=args.prerelease,
                )
            if args.json:
                _print_json(status.to_dict())
            else:
                print(_format_engine_status(status))
            return 0

        if args.engine_cmd == "check-libs":
            results = _resolve_attr("check_engine_libs")(paths)
            reims_present = any(r.binary_name == "reims-ctl" and r.present for r in results)
            qemu_present = any(
                r.binary_name.startswith("qemu-system-") and r.present for r in results
            )
            all_present_ok = all(r.ok for r in results if r.present)
            overall_ok = reims_present and qemu_present and all_present_ok
            if args.json:
                _print_json(
                    {
                        "ok": overall_ok,
                        "results": [r.to_dict() for r in results],
                    }
                )
            else:
                print(_format_lib_checks(results))
            return 0 if overall_ok else 1

    if args.command == "vm":
        return _handle_vm_command(paths, args)

    if args.command == "snapshot":
        return _handle_snapshot_command(paths, args)

    if args.command == "iphone":
        return _handle_iphone_command(paths, args)

    if args.command == "native":
        return _handle_native_command(paths, args)

    if args.command == "host":
        return _resolve_attr("handle_host_command")(paths, args)

    if args.command == "turbo":
        return _resolve_attr("handle_turbo_command")(paths, args)

    if args.command == "dev":
        return _resolve_attr("handle_dev_command")(paths, args)

    if args.command == "drivers":
        return _handle_drivers_command(paths, args)

    raise SimboxError(f"Unhandled command: {args.command!r}")


def _silence_broken_stdout() -> None:
    """Redirect stdout fd to /dev/null so interpreter shutdown flush never exits 120."""
    try:
        devnull = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(devnull, sys.stdout.fileno())
        finally:
            os.close(devnull)
    except (OSError, ValueError):
        pass


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    want_json = bool(getattr(args, "json", False))

    try:
        try:
            rc = _handle_command(args)
        except SimboxError as exc:
            if want_json:
                payload: dict[str, Any] = {
                    "ok": False,
                    "error": exc.message,
                    "type": type(exc).__name__,
                }
                if exc.hint:
                    payload["hint"] = exc.hint
                _print_json(payload)
            else:
                print(f"error: {exc.message}", file=sys.stderr)
                if exc.hint:
                    print(f"hint: {exc.hint}", file=sys.stderr)
            rc = 1
        except BrokenPipeError:
            raise
        except OSError as exc:
            if want_json:
                _print_json(
                    {
                        "ok": False,
                        "error": str(exc),
                        "type": type(exc).__name__,
                    }
                )
            else:
                print(f"error: {exc}", file=sys.stderr)
            rc = 1
        sys.stdout.flush()
        return rc
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        _silence_broken_stdout()
        return 141
