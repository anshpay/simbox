"""Human-readable CLI output formatters across all simbox domains."""

from __future__ import annotations

import math
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.cli.common import resolve_attr

if TYPE_CHECKING:
    from simbox.benchmark import BenchmarkReport
    from simbox.drivers import DriverArtifact, DriverBundleManifest
    from simbox.engine import EngineStatus, LibCheckResult
    from simbox.iphone import (
        GuestEnvironmentInfo,
        SimulatorDevice,
        SimulatorDisplay,
        UnwedgeResult,
    )
    from simbox.macos27 import EacsMonitorResult
    from simbox.native.models import (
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
    from simbox.optimize import OptimizeReport, PinResult
    from simbox.profiles import MacDisplayPreset, VmProfile
    from simbox.quickstart import SetupPlan
    from simbox.smoke import SmokeTestResult
    from simbox.turbo.freeze import FrozenDeviceRecord
    from simbox.turbo.host_tune import HostTurboReport
    from simbox.turbo.macho import AppBundleFingerprint, AppCacheDiff
    from simbox.vm import VmStandbyBenchmarkResult, VmWakeResult

_resolve_attr = resolve_attr


def format_profile_table(profiles: Sequence[VmProfile]) -> str:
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


def format_profile_detail(profile: VmProfile) -> str:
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


def format_mac_display_presets(presets: Sequence[MacDisplayPreset]) -> str:
    lines = [
        f"{'PRESET':<18} {'RESOLUTION':<12} {'REC SPEC':<14} TITLE",
        "-" * 86,
    ]
    for preset in presets:
        spec = f"{preset.recommended_cpus}c / {preset.recommended_memory_gb}G"
        lines.append(f"{preset.name:<18} {preset.resolution:<12} {spec:<14} {preset.title}")
    return "\n".join(lines)


def format_standby_benchmark(result: VmStandbyBenchmarkResult) -> str:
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


def format_native_presets(presets: Sequence[NativeDevicePreset]) -> str:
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


def format_native_pairs(pairs: Sequence[X86SimPair]) -> str:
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


def format_native_runtime_delete(result: X86SimRuntimeDeleteResult) -> str:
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


def format_native_duo_readiness(report: NativeDuoReadiness) -> str:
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


def format_darling_cli_summary(summary: DarlingCliSummary) -> str:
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


def format_engine_status(status: EngineStatus) -> str:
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


def format_x86sim_install_status(status: X86SimInstallStatus) -> str:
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


_UPSTREAM_DEV_SETUP_RE = re.compile(r"\bx86sim dev setup\b")


def localize_engine_hint(text: str) -> str:
    """Rewrite ``x86sim dev setup ...`` advice as the equivalent ``simbox`` command."""
    return _UPSTREAM_DEV_SETUP_RE.sub("simbox dev setup", text)


def format_setup_plan(plan: SetupPlan) -> str:
    badges = {"done": "[OK]  ", "todo": "[TODO]", "blocked": "[NEED]", "pending": "[ -- ]"}
    lines = [f"Simulator setup: {plan.target.name} ({plan.target.model})", ""]
    for step in plan.steps:
        lines.append(f"  {badges[step.state.value]} {step.title:<22} {step.detail}")
        if step.fix and step.state.value == "blocked":
            lines.append(f"         {step.fix}")
    return "\n".join(lines)


def format_setup_disclosure(plan: SetupPlan) -> str:
    """Render a setup plan with upfront download sizes, reasons, and Apple licensing notice."""
    from simbox.quickstart import APPLE_LICENSING_SUMMARY, APPLE_LICENSING_URL, plan_downloads

    lines = [format_setup_plan(plan)]
    downloads = plan_downloads(plan)
    if downloads:
        lines.extend(["", "Downloads required:"])
        for item in downloads:
            lines.append(f"  - {item.component} ({item.size}): {item.reason}")
        if any(item.involves_apple for item in downloads):
            lines.extend(
                [
                    "",
                    f"Apple licensing: {APPLE_LICENSING_SUMMARY}",
                    f"Details: {APPLE_LICENSING_URL}",
                ]
            )
    return "\n".join(lines)


def format_dev_status(doc: Mapping[str, Any]) -> str:
    """Render the engine's ``dev status`` document as a checklist."""
    badges = {"ok": "[OK]  ", "warn": "[WARN]", "missing": "[MISS]"}
    ready = "ready" if doc.get("ready_sim") is True else "not ready"
    lines = [f"App build tools: {ready}", ""]
    pieces = doc.get("pieces")
    for piece in pieces if isinstance(pieces, list) else []:
        if not isinstance(piece, dict):
            continue
        state = str(piece.get("state", ""))
        detail = localize_engine_hint(str(piece.get("detail", "")))
        lines.append(f"{badges.get(state, '[INFO]')} {piece.get('title', '?')!s:<16} {detail}")
        fix = piece.get("fix")
        if fix and state != "ok":
            lines.append(f"       Fix: {localize_engine_hint(str(fix))}")
    if doc.get("ready_sim") is not True:
        lines.extend(["", "Next: simbox setup --dev"])
    return "\n".join(lines)


def format_native_readiness(report: X86SimReadiness) -> str:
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
        detail = localize_engine_hint(item.detail)
        lines.append(f"{badges.get(item.level, '[INFO]')} {item.name:<24} {detail}")
        if item.fix and item.level != "ok":
            lines.append(f"       Hint: {localize_engine_hint(item.fix)}")
    if report.boot_blockers:
        lines.append("")
        lines.append("Boot blockers:")
        for blocker in report.boot_blockers:
            lines.append(f"  - {blocker}")
    return "\n".join(lines)


def format_native_gpu_report(report: X86SimGpuReport) -> str:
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


def format_native_devices(devices: Sequence[X86SimDevice]) -> str:
    if not devices:
        return "No simulators yet. Run 'simbox setup' to create one."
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


def format_native_models(models: Sequence[X86SimDeviceModel]) -> str:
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


def format_native_runtimes(runtimes: Sequence[X86SimRuntime]) -> str:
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


def format_native_boot(result: NativeBootResult) -> str:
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


def format_native_benchmark(result: NativeBenchmarkResult) -> str:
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


def format_lib_checks(results: Sequence[LibCheckResult]) -> str:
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


def format_vm_list(vms: Sequence[dict[str, Any]]) -> str:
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


def format_guest_env(env: GuestEnvironmentInfo) -> str:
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


def format_simulator_list(devices: Sequence[SimulatorDevice]) -> str:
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


def format_unwedge_result(result: UnwedgeResult) -> str:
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


def format_simulator_displays(displays: Sequence[SimulatorDisplay]) -> str:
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


def format_eacs_monitor(result: EacsMonitorResult) -> str:
    status = "COMPLETED" if result.completed else "INCOMPLETE"
    lines = [
        f"EACS first-boot [{status}] for VM '{result.vm_name}'",
        f"  Attempts:  {result.attempts}",
        f"  Elapsed:   {result.elapsed_seconds:.1f}s",
        f"  Snapshot:  {'post-eacs ready' if result.snapshot_taken else 'skipped'}",
        f"  Detail:    {result.message}",
    ]
    return "\n".join(lines)


def format_benchmark_report(report: BenchmarkReport) -> str:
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


def format_driver_artifacts(src_dir: Path, artifacts: Sequence[DriverArtifact]) -> str:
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


def format_driver_manifest(out_dir: Path, manifest: DriverBundleManifest) -> str:
    kext_names = ", ".join(e["BundlePath"] for e in manifest.opencore_kext_entries)
    lines = [
        f"Staged {manifest.profile} ({manifest.arch}) driver overlay in {out_dir}",
        f"  reims-vgpu commit: {manifest.reims_commit or 'unknown'}",
        f"  Artifacts staged:  {len(manifest.artifacts)}",
        f"  OpenCore kexts:    {kext_names}",
        f"  Installer script:  {out_dir / 'install-reims-overlay.sh'}",
    ]
    return "\n".join(lines)


def format_smoke_result(result: SmokeTestResult) -> str:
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


def format_pin_result(result: PinResult) -> str:
    pin_pairs = ", ".join(f"vCPU{k}->CPU{v}" for k, v in sorted(result.vcpu_pin_map.items()))
    io_str = ",".join(str(c) for c in result.io_cpus)
    return "\n".join(
        [
            f"Pinned VM '{result.vm_name}' (pid={result.pid})",
            f"  vCPUs:          {pin_pairs or '-'}",
            f"  Helper threads: {result.other_threads_pinned} pinned to CPUs [{io_str}]",
        ]
    )


def format_wake_result(result: VmWakeResult) -> str:
    lines = [
        f"Woke VM '{result.vm_name}' (action={result.action}, "
        f"status={result.status.get('status', 'running')}, elapsed={result.elapsed_ms:.1f} ms)",
    ]
    if result.pinned:
        lines.append("  Pinning:  1:1 physical-core vCPU pinning applied")
    if result.ssh_ready_ms is not None:
        lines.append(f"  SSH:      ready in {result.ssh_ready_ms:.1f} ms")
    return "\n".join(lines)


def format_optimize_report(report: OptimizeReport) -> str:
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


def format_jit_stats(vm_name: str, stats: dict[str, Any]) -> str:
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


def format_dev_projects(doc: dict[str, Any]) -> str:
    projects = doc.get("projects")
    if not isinstance(projects, list) or not projects:
        return "No recent dev projects."
    lines = ["Recent simbox dev projects:"]
    for item in projects:
        if isinstance(item, dict):
            name = str(item.get("name") or item.get("path") or "(unnamed)")
            path = str(item.get("path") or "")
            kind = str(item.get("kind") or item.get("type") or "")
            detail = f" [{kind}]" if kind else ""
            suffix = f" — {path}" if path and path != name else ""
            lines.append(f"  - {name}{detail}{suffix}")
        else:
            lines.append(f"  - {item}")
    return "\n".join(lines)


def format_host_turbo_report(report: HostTurboReport) -> str:
    """Format a human-readable Linux host turbo audit across Intel/AMD/NVIDIA/ARM64."""
    lines = [
        f"simbox host turbo — Score: {report.score}/{report.max_score} ({report.score_pct}%)",
        f"  Host:  {report.arch} | CPU: {report.cpu_vendor.upper()} | "
        f"GPU: {report.gpu_vendor.upper()}",
        "",
    ]
    badges = {"optimal": "[OPT] ", "tunable": "[TUNE]", "info": "[INFO]"}
    for item in report.items:
        lines.append(f"{badges.get(item.status, '[INFO]')} {item.title}")
        lines.append(f"       State:  {item.summary}")
        lines.append(f"       Impact: {item.impact}")
        if item.remediation:
            lines.append(f"       Fix:    {item.remediation}")
    if report.applied_actions:
        lines.append("")
        lines.append("Applied user-space optimizations:")
        for act in report.applied_actions:
            lines.append(f"  - {act}")
    return "\n".join(lines)


def format_frozen_devices(records: Sequence[FrozenDeviceRecord]) -> str:
    if not records:
        return "No frozen native simulator devices."
    lines = [
        f"{'DEVICE':<20} {'METHOD':<12} {'PIDS':<6} FROZEN AT",
        "-" * 72,
    ]
    for rec in records:
        suffix = " [thaw recovery needed]" if rec.thaw_recovery_needed else ""
        lines.append(
            f"{rec.device:<20} {rec.method:<12} {len(rec.pids):<6} {rec.frozen_at}{suffix}"
        )
    return "\n".join(lines)


def format_app_fingerprint(fp: AppBundleFingerprint) -> str:
    mb = fp.total_macho_bytes / (1024 * 1024)
    lines = [
        f"App Bundle: {fp.bundle_name} ({len(fp.slices)} Mach-O slices, {mb:.2f} MiB)",
        f"  Bundle SHA-256: {fp.bundle_sha256}",
    ]
    for sl in fp.slices:
        uuids_str = ", ".join(sl.uuids) if sl.uuids else "-"
        lines.append(
            f"  [{sl.kind:<9}] {sl.rel_path} ({sl.size_bytes / (1024 * 1024):.2f} MiB, "
            f"UUID: {uuids_str})"
        )
    return "\n".join(lines)


def format_app_cache_diff(diff: AppCacheDiff) -> str:
    status = "IDENTICAL (safe to skip full reinstall)" if diff.identical else "CHANGED"
    lines = [
        f"App AOT Cache Diff — {diff.bundle_name} on {diff.device}: {status}",
        f"  Unchanged: {len(diff.unchanged_slices)} slices "
        f"({diff.unchanged_bytes / (1024 * 1024):.2f} MiB, {diff.reuse_ratio * 100:.1f}% reusable)",
        f"  Changed:   {len(diff.changed_slices)} slices "
        f"({diff.changed_bytes / (1024 * 1024):.2f} MiB)",
        f"  Added:     {len(diff.added_slices)} | Removed: {len(diff.removed_slices)}",
    ]
    for name in diff.changed_slices:
        lines.append(f"    ~ {name}")
    for name in diff.added_slices:
        lines.append(f"    + {name}")
    for name in diff.removed_slices:
        lines.append(f"    - {name}")
    return "\n".join(lines)
