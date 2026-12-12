"""CLI registration and handlers for ``simbox vm`` and ``simbox snapshot``."""

from __future__ import annotations

import argparse
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.cli.common import (
    DISK_CONTROLLER_CHOICES,
    add_ssh_options,
    build_ssh_config,
    optional_cli_path,
    print_json,
    print_output,
    require_cli_path,
    resolve_attr,
    resolve_guest_script,
)
from simbox.cli.formatting import (
    format_benchmark_report,
    format_eacs_monitor,
    format_jit_stats,
    format_optimize_report,
    format_pin_result,
    format_standby_benchmark,
    format_vm_list,
    format_wake_result,
)
from simbox.errors import IphoneBridgeError, SimboxError, VmError
from simbox.paths import SimboxPaths

if TYPE_CHECKING:
    from simbox.config import SimboxConfig

_SIM_UDID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\Z"
)
_DISK_CONTROLLER_CHOICES = DISK_CONTROLLER_CHOICES
_add_ssh_options = add_ssh_options
_build_ssh_config = build_ssh_config


def _optional_cli_path(raw: str | None, flag: str) -> Path | None:
    return optional_cli_path(raw, flag, err_cls=VmError)


_require_cli_path = require_cli_path
_print_json = print_json
_print_output = print_output
_resolve_attr = resolve_attr
_resolve_guest_script = resolve_guest_script
_format_benchmark_report = format_benchmark_report
_format_eacs_monitor = format_eacs_monitor
_format_jit_stats = format_jit_stats
_format_optimize_report = format_optimize_report
_format_pin_result = format_pin_result
_format_standby_benchmark = format_standby_benchmark
_format_vm_list = format_vm_list
_format_wake_result = format_wake_result


def register_vm_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    vm_parser = subparsers.add_parser("vm", help="Create and control macOS VMs.")
    vm_sub = vm_parser.add_subparsers(dest="vm_cmd", required=True)

    vm_sub.add_parser("list", parents=[json_parent], help="List VMs and simbox metadata.")

    vm_show = vm_sub.add_parser("show", help="Show a VM's settings and state.")
    vm_show.add_argument(
        "name",
        nargs="?",
        default=None,
        help="VM name (defaults to SIMBOX_VM_NAME / config.toml vm_name).",
    )

    vm_create = vm_sub.add_parser(
        "create", parents=[json_parent], help="Create and register a macOS VM."
    )
    vm_create.set_defaults(apple_notice=True)
    vm_create.add_argument("name", help="VM name.")
    vm_create.add_argument(
        "--profile",
        default=None,
        help="Built-in VM profile name (falls back to SIMBOX_PROFILE / config.toml).",
    )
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
        default=None,
        help=(
            "Guest SSH username to record in simbox state "
            "(default: SIMBOX_SSH_USER / config.toml / simbox)."
        ),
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

    vm_register = vm_sub.add_parser(
        "register",
        parents=[json_parent],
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

    vm_pause = vm_sub.add_parser(
        "pause", parents=[json_parent], help="Pause a running VM via QMP (0%% host CPU)."
    )
    vm_pause.add_argument("name", help="VM name.")

    vm_unpause = vm_sub.add_parser(
        "unpause", parents=[json_parent], help="Resume a QMP-paused VM via QMP."
    )
    vm_unpause.add_argument("name", help="VM name.")

    vm_standby = vm_sub.add_parser(
        "standby",
        parents=[json_parent],
        help="Pause a running VM into 0%% CPU standby via QMP.",
    )
    vm_standby.add_argument("name", help="VM name.")

    vm_wake = vm_sub.add_parser(
        "wake",
        parents=[json_parent],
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

    vm_pin = vm_sub.add_parser(
        "pin",
        parents=[json_parent],
        help="Pin a running VM's guest vCPU threads 1:1 to physical host cores.",
    )
    vm_pin.add_argument("name", help="VM name.")

    vm_standby_bench = vm_sub.add_parser(
        "standby-bench",
        parents=[json_parent],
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

    vm_optimize = vm_sub.add_parser(
        "optimize",
        parents=[json_parent],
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

    vm_screendump = vm_sub.add_parser(
        "screendump", parents=[json_parent], help="Capture VM framebuffer via QMP."
    )
    vm_screendump.add_argument("name", help="VM name.")
    vm_screendump.add_argument("--out", required=True, help="Output image file path.")
    vm_screendump.add_argument(
        "--format",
        choices=("png", "ppm"),
        default="png",
        help="Image format (default: png).",
    )

    vm_jit_stats = vm_sub.add_parser(
        "jit-stats",
        parents=[json_parent],
        help="Query QEMU TCG JIT cache utilization and TLB flush statistics via QMP.",
    )
    vm_jit_stats.add_argument("name", help="VM name.")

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
        parents=[json_parent],
        help="Run reims-restore finish-eacs after ARM64 macOS 27 first boot.",
    )
    vm_finish_eacs.add_argument("name", help="VM name.")

    vm_wait_eacs = vm_sub.add_parser(
        "wait-eacs",
        parents=[json_parent],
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

    vm_benchmark = vm_sub.add_parser(
        "benchmark",
        parents=[json_parent],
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
    vm_bootstrap.set_defaults(apple_notice=True)
    vm_bootstrap.add_argument("name", help="VM name.")
    vm_bootstrap.add_argument("--boot", action="store_true", help="Boot the default simulator.")
    _add_ssh_options(vm_bootstrap)


def register_snapshot_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    snap_parser = subparsers.add_parser("snapshot", help="Manage VM disk/firmware snapshots.")
    snap_sub = snap_parser.add_subparsers(dest="snapshot_cmd", required=True)

    snap_list = snap_sub.add_parser("list", parents=[json_parent], help="List snapshots for a VM.")
    snap_list.add_argument(
        "name",
        nargs="?",
        default=None,
        help="VM name (defaults to SIMBOX_VM_NAME / config.toml vm_name).",
    )

    snap_take = snap_sub.add_parser("take", help="Take a named snapshot of a shut-down VM.")
    snap_take.add_argument("name", help="VM name.")
    snap_take.add_argument("snapshot", help="Snapshot name.")

    snap_restore = snap_sub.add_parser("restore", help="Restore a shut-down VM to a snapshot.")
    snap_restore.add_argument("name", help="VM name.")
    snap_restore.add_argument("snapshot", help="Snapshot name.")

    snap_delete = snap_sub.add_parser("delete", help="Delete a snapshot.")
    snap_delete.add_argument("name", help="VM name.")
    snap_delete.add_argument("snapshot", help="Snapshot name.")


def handle_vm_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    mgr = _resolve_attr("VmManager")(paths)

    if args.vm_cmd == "list":
        vms = mgr.list_vms()
        if args.json:
            _print_json(vms)
        else:
            print(_format_vm_list(vms))
        return 0

    if args.vm_cmd == "show":
        from simbox.cli.common import resolve_vm_name_arg

        _print_output(mgr.show_vm(resolve_vm_name_arg(args.name, config=config)))
        return 0

    if args.vm_cmd == "create":
        from simbox.config import resolve_option

        effective_profile = resolve_option(
            args.profile,
            env_var="SIMBOX_PROFILE",
            config_value=config.profile if config is not None else None,
            default=None,
        )
        if effective_profile is None:
            raise VmError(
                "--profile is required for 'simbox vm create'",
                hint="Pass --profile <NAME>, set SIMBOX_PROFILE, or set profile in config.toml.",
            )
        effective_ssh_user = resolve_option(
            args.ssh_user,
            env_var="SIMBOX_SSH_USER",
            config_value=config.ssh_user if config is not None else None,
            default="simbox",
        )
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
            "ssh_user": effective_ssh_user,
            "start": args.start,
        }
        if args.identity is not None:
            create_kwargs["ssh_identity"] = str(_optional_cli_path(args.identity, "--identity"))
        record = mgr.create_vm(
            args.name,
            effective_profile,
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
        from simbox.config import resolve_option

        reg_identity = (
            str(_optional_cli_path(args.identity, "--identity"))
            if args.identity is not None
            else None
        )
        # Keep configured SSH user fallback separate from explicit --ssh-user so
        # register_existing_vm() resolves precedence atomically under the state lock.
        fallback_ssh_user = resolve_option(
            None,
            env_var="SIMBOX_SSH_USER",
            config_value=config.ssh_user if config is not None else None,
            default=None,
        )
        reg_kwargs: dict[str, Any] = {
            "profile_name": args.profile,
            "ssh_port": args.ssh_port,
            "ssh_user": args.ssh_user,
            "ssh_identity": reg_identity,
            "notes": args.notes,
        }
        if fallback_ssh_user is not None:
            reg_kwargs["default_ssh_user"] = fallback_ssh_user
        record = mgr.register_existing_vm(args.name, **reg_kwargs)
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
            if args.host is not None:
                ssh_only.append("--host")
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
        ssh_cfg = (
            _build_ssh_config(args.name, args, paths, config=config) if args.wait_ssh else None
        )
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
                    ("--host", args.host),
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
        ssh_cfg = (
            _build_ssh_config(args.name, args, paths, config=config) if args.wait_ssh else None
        )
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
            if args.host is not None:
                guest_only.append("--host")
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
        ssh_cfg = _build_ssh_config(args.name, args, paths, config=config) if args.guest else None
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
        ssh_cfg = _build_ssh_config(args.name, args, paths, config=config)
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
        ssh_cfg = _build_ssh_config(args.name, args, paths, config=config)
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
        with _resolve_guest_script(paths, "debloat-macos.sh") as script:
            _print_output(bridge.run_guest_script(script, args=script_args))
        return 0

    if args.vm_cmd == "bootstrap":
        ssh_cfg = _build_ssh_config(args.name, args, paths, config=config)
        script_args = ["--boot"] if args.boot else []
        bridge = _resolve_attr("IphoneBridge")(_resolve_attr("GuestSshClient")(ssh_cfg))
        with _resolve_guest_script(paths, "bootstrap-simulator.sh") as script:
            _print_output(bridge.run_guest_script(script, args=script_args))
        return 0

    raise SimboxError(f"Unhandled vm subcommand: {args.vm_cmd!r}")


def handle_snapshot_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    from simbox.cli.common import resolve_vm_name_arg

    mgr = _resolve_attr("VmManager")(paths)
    vm_name = resolve_vm_name_arg(args.name, config=config)

    if args.snapshot_cmd == "list":
        raw = mgr.snapshot_list(vm_name)
        if args.json:
            _print_json([snap.to_dict() for snap in _resolve_attr("parse_snapshot_list")(raw)])
        else:
            _print_output(raw)
        return 0

    if args.snapshot_cmd == "take":
        _print_output(mgr.snapshot_take(vm_name, args.snapshot))
        return 0

    if args.snapshot_cmd == "restore":
        _print_output(mgr.snapshot_restore(vm_name, args.snapshot))
        return 0

    if args.snapshot_cmd == "delete":
        _print_output(mgr.snapshot_delete(vm_name, args.snapshot))
        return 0

    raise SimboxError(f"Unhandled snapshot subcommand: {args.snapshot_cmd!r}")
