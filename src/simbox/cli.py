from __future__ import annotations

import argparse
import contextlib
import importlib.resources
import json
import sys
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from simbox import __version__
from simbox.benchmark import BenchmarkReport, run_vm_benchmark
from simbox.doctor import format_doctor_report, run_doctor
from simbox.drivers import (
    DriverArtifact,
    DriverBundleManifest,
    inspect_reims_guest_drivers,
    resolve_reims_source_dir,
    stage_hybrid_driver_overlay,
)
from simbox.engine import (
    EngineStatus,
    LibCheckResult,
    check_engine_libs,
    get_engine_status,
    install_engine_from_source,
    install_prebuilt_engine,
)
from simbox.errors import DriverError, IphoneBridgeError, SimboxError, SshError, VmError
from simbox.iphone import (
    GuestEnvironmentInfo,
    GuestSshClient,
    IphoneBridge,
    SimulatorDevice,
    SshConfig,
    render_ssh_config_entry,
)
from simbox.macos27 import EacsMonitorResult, orchestrate_eacs_first_boot
from simbox.paths import SimboxPaths
from simbox.profiles import VmProfile, get_profile, list_profiles
from simbox.smoke import SmokeTestResult, run_iphone_smoke_test
from simbox.vm import VmManager, get_vm_record, parse_snapshot_list, validate_vm_name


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
    lines = [
        f"{profile.name} — {profile.title}",
        f"  macOS:         {profile.macos_version} (build {profile.macos_build})",
        f"  iOS SDK:       {profile.ios_sdk_target}",
        f"  Arch / Accel:  {profile.arch.value} / {profile.accelerator.value}",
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

    width = max(len(label) for label, _ in rows) + 1
    lines = [f"reims-vgpu engine: {state}"]
    for label, value in rows:
        lines.append(f"  {f'{label}:':<{width}} {value}")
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
        f"  QMP Screendump:   {qmp_str} ({report.screendump_bytes} bytes)",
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
    clean_name = validate_vm_name(vm_name)
    record = get_vm_record(paths, clean_name)
    user = args.user if args.user is not None else (record.ssh_user if record else "simbox")
    port = args.port if args.port is not None else (record.ssh_port if record else 2222)
    identity = _optional_cli_path(args.identity, "--identity", err_cls=SshError)
    return SshConfig(
        host="127.0.0.1",
        port=port,
        user=user,
        identity_file=identity,
        known_hosts_file=paths.home / "known_hosts",
    )


@contextlib.contextmanager
def _resolve_guest_script(script_name: str, paths: SimboxPaths) -> Iterator[Path]:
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
    vm_create.add_argument("--resolution", default=None, help="Override display WxH resolution.")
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
        "--start",
        action="store_true",
        help="Start VM immediately after create.",
    )
    vm_create.add_argument("--json", action="store_true", help="Output JSON.")

    vm_start = vm_sub.add_parser("start", help="Start a VM.")
    vm_start.add_argument("name", help="VM name.")
    vm_start.add_argument("--headless", action="store_true", help="Start without display window.")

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
    _add_ssh_options(vm_benchmark)
    vm_benchmark.add_argument("--json", action="store_true", help="Output JSON.")

    vm_debloat = vm_sub.add_parser(
        "debloat",
        help="Run packaged debloat-macos.sh inside the VM over SSH.",
    )
    vm_debloat.add_argument("name", help="VM name.")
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
    _add_ssh_options(iphone_list)
    iphone_list.add_argument("--json", action="store_true", help="Output JSON.")

    iphone_boot = iphone_sub.add_parser("boot", help="Boot an iOS Simulator.")
    iphone_boot.add_argument("name", help="VM name.")
    iphone_boot.add_argument("device", help="Simulator UDID or exact device name.")
    _add_ssh_options(iphone_boot)

    iphone_shutdown = iphone_sub.add_parser("shutdown", help="Shut down an iOS Simulator.")
    iphone_shutdown.add_argument("name", help="VM name.")
    iphone_shutdown.add_argument("device", help="Simulator UDID, 'booted', or device name.")
    _add_ssh_options(iphone_shutdown)

    iphone_install = iphone_sub.add_parser(
        "install",
        help="Install a simulator-built .app bundle directory on simulator.",
    )
    iphone_install.add_argument("name", help="VM name.")
    iphone_install.add_argument("device", help="Simulator UDID, 'booted', or device name.")
    iphone_install.add_argument("app_path", help="Local path to simulator-built .app directory.")
    _add_ssh_options(iphone_install)

    iphone_launch = iphone_sub.add_parser("launch", help="Launch an installed app by bundle ID.")
    iphone_launch.add_argument("name", help="VM name.")
    iphone_launch.add_argument("device", help="Simulator UDID, 'booted', or device name.")
    iphone_launch.add_argument("bundle_id", help="App bundle identifier.")
    _add_ssh_options(iphone_launch)

    iphone_open_url = iphone_sub.add_parser("open-url", help="Open a URL/deep link on simulator.")
    iphone_open_url.add_argument("name", help="VM name.")
    iphone_open_url.add_argument("device", help="Simulator UDID, 'booted', or device name.")
    iphone_open_url.add_argument("url", help="URL or custom scheme deep link.")
    _add_ssh_options(iphone_open_url)

    iphone_screenshot = iphone_sub.add_parser(
        "screenshot",
        help="Capture an iOS Simulator screenshot to a local file.",
    )
    iphone_screenshot.add_argument("name", help="VM name.")
    iphone_screenshot.add_argument("device", help="Simulator UDID, 'booted', or device name.")
    iphone_screenshot.add_argument("--out", required=True, help="Local output PNG path.")
    _add_ssh_options(iphone_screenshot)
    iphone_screenshot.add_argument("--json", action="store_true", help="Output JSON.")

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

    engine_parser = subparsers.add_parser("engine", help="Manage the reims-vgpu engine.")
    engine_sub = engine_parser.add_subparsers(dest="engine_cmd", required=True)

    engine_status = engine_sub.add_parser("status", help="Show installed reims-vgpu engine status.")
    engine_status.add_argument("--json", action="store_true", help="Output JSON.")

    engine_install = engine_sub.add_parser("install", help="Install or update reims-vgpu engine.")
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
    _register_drivers_parsers(subparsers)

    return parser


def _handle_vm_command(paths: SimboxPaths, args: argparse.Namespace) -> int:
    mgr = VmManager(paths)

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
        record = mgr.create_vm(
            args.name,
            args.profile,
            ipsw=args.ipsw,
            macos=args.macos,
            disk=_optional_cli_path(args.disk, "--disk"),
            opencore=_optional_cli_path(args.opencore, "--opencore"),
            offline=args.offline,
            network=not args.no_network,
            cpus=args.cpus,
            memory_gb=args.memory,
            resolution=args.resolution,
            ssh_port=args.ssh_port,
            ssh_user=args.ssh_user,
            start=args.start,
        )
        if args.json:
            _print_json(record.to_dict())
        else:
            print(
                f"Created VM '{record.name}' (profile={record.profile}, "
                f"arch={record.arch}, ssh=127.0.0.1:{record.ssh_port})"
            )
        return 0

    if args.vm_cmd == "start":
        _print_output(mgr.start_vm(args.name, headless=args.headless))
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

    if args.vm_cmd == "screendump":
        saved = mgr.screendump_vm(args.name, _require_cli_path(args.out, "--out"), fmt=args.format)
        if args.json:
            _print_json({"ok": True, "path": str(saved), "format": args.format})
        else:
            print(f"Saved screendump to {saved}")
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
        mon_result = orchestrate_eacs_first_boot(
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
        report = run_vm_benchmark(
            mgr,
            args.name,
            ssh_config=ssh_cfg,
            samples=args.samples,
        )
        if args.json:
            _print_json(report.to_dict())
        else:
            print(_format_benchmark_report(report))
        return 0

    if args.vm_cmd == "debloat":
        ssh_cfg = _build_ssh_config(paths, args.name, args)
        bridge = IphoneBridge(GuestSshClient(ssh_cfg))
        with _resolve_guest_script("debloat-macos.sh", paths) as script:
            _print_output(bridge.run_guest_script(script))
        return 0

    if args.vm_cmd == "bootstrap":
        ssh_cfg = _build_ssh_config(paths, args.name, args)
        script_args = ["--boot"] if args.boot else []
        bridge = IphoneBridge(GuestSshClient(ssh_cfg))
        with _resolve_guest_script("bootstrap-simulator.sh", paths) as script:
            _print_output(bridge.run_guest_script(script, args=script_args))
        return 0

    raise SimboxError(f"Unhandled vm subcommand: {args.vm_cmd!r}")


def _handle_snapshot_command(paths: SimboxPaths, args: argparse.Namespace) -> int:
    mgr = VmManager(paths)

    if args.snapshot_cmd == "list":
        raw = mgr.snapshot_list(args.name)
        if args.json:
            _print_json([snap.to_dict() for snap in parse_snapshot_list(raw)])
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
        _print_output(render_ssh_config_entry(args.name, ssh_cfg))
        return 0

    bridge = IphoneBridge(GuestSshClient(ssh_cfg))

    if args.iphone_cmd == "status":
        env = bridge.check_environment()
        if args.json:
            _print_json(env.to_dict())
        else:
            print(_format_guest_env(env))
        return 0

    if args.iphone_cmd == "list":
        devices = bridge.list_devices()
        if args.json:
            _print_json([dev.to_dict() for dev in devices])
        else:
            print(_format_simulator_list(devices))
        return 0

    if args.iphone_cmd == "boot":
        _print_output(bridge.boot(args.device))
        return 0

    if args.iphone_cmd == "shutdown":
        _print_output(bridge.shutdown(args.device))
        return 0

    if args.iphone_cmd == "install":
        _print_output(bridge.install_app(args.device, _require_cli_path(args.app_path, "app_path")))
        return 0

    if args.iphone_cmd == "launch":
        _print_output(bridge.launch_app(args.device, args.bundle_id))
        return 0

    if args.iphone_cmd == "open-url":
        _print_output(bridge.open_url(args.device, args.url))
        return 0

    if args.iphone_cmd == "screenshot":
        saved = bridge.screenshot(args.device, _require_cli_path(args.out, "--out"))
        if args.json:
            _print_json({"ok": True, "path": str(saved)})
        else:
            print(f"Saved iOS Simulator screenshot to {saved}")
        return 0

    if args.iphone_cmd == "smoke-test":
        app_path = _optional_cli_path(args.app, "--app", err_cls=IphoneBridgeError)
        out_path = _optional_cli_path(args.out, "--out", err_cls=IphoneBridgeError)
        smoke_res = run_iphone_smoke_test(
            bridge,
            args.name,
            device=args.device,
            test_url=args.url,
            screenshot_out=out_path,
            app_bundle=app_path,
            bundle_id=args.bundle_id,
            settle_seconds=args.settle,
        )
        if args.json:
            _print_json(smoke_res.to_dict())
        else:
            print(_format_smoke_result(smoke_res))
        return 0 if smoke_res.passed else 1

    raise SimboxError(f"Unhandled iphone subcommand: {args.iphone_cmd!r}")


def _handle_drivers_command(paths: SimboxPaths, args: argparse.Namespace) -> int:
    if args.drivers_cmd == "inspect":
        reims_src = _optional_cli_path(args.reims_src, "--reims-src", err_cls=DriverError)
        src_dir = resolve_reims_source_dir(paths, reims_src)
        artifacts = inspect_reims_guest_drivers(src_dir)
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
        manifest = stage_hybrid_driver_overlay(paths, out_dir, reims_src_dir=reims_src)
        if args.json:
            _print_json(manifest.to_dict())
        else:
            print(_format_driver_manifest(out_dir.expanduser().resolve(), manifest))
        return 0

    raise SimboxError(f"Unhandled drivers subcommand: {args.drivers_cmd!r}")


def _handle_command(args: argparse.Namespace) -> int:
    paths = SimboxPaths()

    if args.command == "version":
        print(f"simbox {__version__}")
        return 0

    if args.command == "doctor":
        report = run_doctor(paths, profile_name=args.profile)
        if args.json:
            _print_json(report.to_dict())
        else:
            print(format_doctor_report(report))
        return 0 if report.ok else 1

    if args.command == "profiles":
        if args.profiles_cmd == "list":
            profiles = list_profiles()
            if args.json:
                _print_json([p.to_dict() for p in profiles])
            else:
                print(_format_profile_table(profiles))
            return 0
        if args.profiles_cmd == "show":
            profile = get_profile(args.name)
            if args.json:
                _print_json(profile.to_dict())
            else:
                print(_format_profile_detail(profile))
            return 0

    if args.command == "engine":
        if args.engine_cmd == "status":
            status = get_engine_status(paths)
            if args.json:
                _print_json(status.to_dict())
            else:
                print(_format_engine_status(status))
            return 0

        if args.engine_cmd == "install":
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
                status = install_engine_from_source(paths, **src_kwargs)
            else:
                src_only: list[str] = []
                if args.ref is not None:
                    src_only.append("--ref")
                if args.disable_spice:
                    src_only.append("--disable-spice")
                if src_only:
                    raise SimboxError(
                        f"{', '.join(src_only)} can only be used with --from-source",
                        hint=(
                            "Pass --from-source with --ref / --disable-spice, or use --tag <TAG> "
                            "for a prebuilt release."
                        ),
                    )
                status = install_prebuilt_engine(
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
            results = check_engine_libs(paths)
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

    if args.command == "drivers":
        return _handle_drivers_command(paths, args)

    raise SimboxError(f"Unhandled command: {args.command!r}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    want_json = bool(getattr(args, "json", False))

    try:
        return _handle_command(args)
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
        return 1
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
        return 1
