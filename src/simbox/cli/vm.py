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
    emit_model,
    emit_result,
    optional_cli_path,
    present_ssh_flags,
    print_output,
    require_cli_path,
    resolve_attr,
    resolve_guest_script,
    resolve_vm_name_arg,
)
from simbox.cli.table import build_table
from simbox.errors import IphoneBridgeError, SimboxError, VmError

if TYPE_CHECKING:
    from simbox.config import SimboxConfig
    from simbox.paths import SimboxPaths

_SIM_UDID_RE = re.compile(
    r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\Z"
)


def _optional_cli_path(raw: str | None, flag: str) -> Path | None:
    return optional_cli_path(raw, flag, err_cls=VmError)


_VM_TABLE = """
vm >vm_cmd | $top
vm list +json | List VMs and simbox metadata.
vm show | Show a VM's settings and state.
  name? | VM name (defaults to SIMBOX_VM_NAME / config.toml vm_name).
vm create +json apple_notice! | Create and register a macOS VM.
  name | VM name.
  --profile | Built-in VM profile name (falls back to SIMBOX_PROFILE / config.toml).
  --ipsw | IPSW path or 'latest' (ARM64 profiles).
  --macos | macOS version/name (x86_64 profiles).
  --disk | Existing disk image path.
  --opencore | Custom OpenCore image path (x86_64).
  --offline! | Use offline macOS installer.
  --no-network! | Create VM with networking disabled (--network false).
  --cpus:int | Override vCPU count.
  --memory:int | Override RAM in GiB.
  --resolution | Override display WxH resolution or Mac preset
    | (e.g. 1280x800, macbook-pro-14, macbook-pro-16, mac-studio, studio-display, 4k).
  --ssh-port:int | Override host SSH port forwarded to guest port 22.
  --ssh-user | Guest SSH username to record in simbox state
    | (default: SIMBOX_SSH_USER / config.toml / simbox).
  --identity | Optional SSH private key path to persist for this VM.
  --start! | Start VM immediately after create.
vm register +json | Adopt or update an existing reims-ctl VM in simbox state
    | (reads vm.toml defaults).
  name | VM name.
  --profile | Optional built-in VM profile name (auto-detected from vm.toml if omitted).
  --ssh-port:int | Override host SSH port recorded in simbox state.
  --ssh-user | Guest SSH username to record in simbox state (default: existing or 'simbox').
  --identity | SSH private key path to persist for this VM.
  --notes | Optional notes to record for this VM.
vm start | Start a VM.
  name | VM name.
  --headless! | Start without display window.
  --pin! | Pin guest vCPUs 1:1 to physical host cores after start.
vm stop | Stop or power off a VM.
  name | VM name.
  --force! | Power off immediately.
  --timeout:int | Graceful shutdown timeout (s).
vm resume | Resume a VM via reims-ctl.
  name | VM name.
vm pause +json | Pause a running VM via QMP (0%% host CPU).
  name | VM name.
vm unpause +json | Resume a QMP-paused VM via QMP.
  name | VM name.
vm standby +json | Pause a running VM into 0%% CPU standby via QMP.
  name | VM name.
vm wake +json | Resume a QMP-paused VM or start a stopped VM (defaults to headless start).
  name | VM name.
  --headless! | Start without display window if stopped (default).
  --windowed! | Start with display window if stopped.
  --wait-ssh! | Wait until guest SSH is reachable before returning.
  --pin! | Pin guest vCPUs 1:1 to physical host cores after waking.
  --timeout:float=120.0 | Total timeout in seconds for wake/SSH readiness (default: 120).
  +ssh
vm pin +json | Pin a running VM's guest vCPU threads 1:1 to physical host cores.
  name | VM name.
vm standby-bench +json | Measure live QMP standby (0%% CPU) and instant wake
    | (+ optional SSH) latency.
  name | Running VM name.
  --no-pin! | Skip 1:1 physical-core vCPU pinning on wake.
  --wait-ssh! | Also measure SSH readiness latency after wake.
  --settle:float=1.0 | Seconds to sample host CPU while in standby (0..30, default: 1.0).
  --timeout:float=60.0 | Wake + SSH timeout in seconds (default: 60).
  +ssh
vm optimize +json | Apply lossless host, storage, CPUID, pinning, and optional guest optimizations.
  name | VM name.
  --cpus:int | Set vCPU count (stopped VM).
  --memory:int | Set VM RAM in GiB (stopped VM).
  --disk-controller={$disk_controller} | Set x86_64 disk controller (stopped VM).
  --defrag! | Defragment btrfs VM disk (stopped VM without reflink snapshots only).
  --live-only! | Apply only live-safe optimizations (skip offline reims-ctl/vm.toml changes).
  --no-pin! | Skip live 1:1 vCPU thread pinning.
  --no-cpuid! | Skip safe x86_64 CPUID flag additions in vm.toml.
  --keep-log-level! | Keep current REIMS_VGPU_LOG level instead of tuning it.
  --no-shader-cache! | Skip setting MESA_SHADER_CACHE_MAX_SIZE=4G.
  --no-jemalloc! | Skip configuring host libjemalloc.so.2 LD_PRELOAD in [extra_env].
  --keep-legacy-hda! | Keep legacy ICH9 HDA audio enabled on q35-x86_64
    | (skip REIMS_NO_LEGACY_HDA=1).
  --guest! | Also run lossless macOS & iOS Simulator guest optimization over SSH.
  --minimal-ui! | With --guest, also opt in to disabling macOS transparency/motion/animations.
  --no-sim-tune! | With --guest, skip iOS Simulator background daemon throttling.
  +ssh
vm screendump +json | Capture VM framebuffer via QMP.
  name | VM name.
  --out* | Output image file path.
  --format={png|ppm}=png | Image format (default: png).
vm jit-stats +json | Query QEMU TCG JIT cache utilization and TLB flush statistics via QMP.
  name | VM name.
vm delete | Delete a VM and unregister it from simbox.
  name | VM name.
  --keep-files! | Keep the VM directory on disk.
vm eject | Eject installer media from a VM.
  name | VM name.
vm command | Print or export the VM's QEMU launch script.
  name | VM name.
  --output | Write executable script to path.
vm finish-eacs +json | Run reims-restore finish-eacs after ARM64 macOS 27 first boot.
  name | VM name.
vm wait-eacs +json | Automate ARM64 macOS 27 EACS first-boot monitoring, reset detection,
    | and finish.
  name | VM name.
  --max-attempts:int=3 | Maximum EACS boot attempts (default: 3).
  --timeout:float=1800.0 | Total timeout in seconds checked between operations and during polling
    | (not enforced inside blocking reims-ctl calls; default: 1800).
  --no-snapshots! | Skip automatic post-restore and post-eacs snapshots.
vm benchmark +json | Measure QMP framebuffer latency, GPU telemetry, and guest SSH/simctl RTT.
  name | VM name.
  --samples:int=3 | Number of QMP screendump samples for median latency (default: 3).
  --format={ppm|png}=ppm | QMP screendump image format
    | (default: ppm for fast uncompressed capture).
  +ssh
vm debloat | Run packaged debloat-macos.sh inside the VM over SSH.
  name | VM name.
  --minimal-ui! | Also disable macOS transparency, motion, and window animations.
  --restore-ui! | Explicitly reset macOS transparency, motion, and window animations to defaults.
  --no-sim-tune! | Skip iOS Simulator zero-feature-loss daemon throttling.
  --sim-udid | Target a specific iOS Simulator UDID for daemon throttling.
  +ssh
vm bootstrap apple_notice! | Run packaged bootstrap-simulator.sh inside the VM over SSH.
  name | VM name.
  --boot! | Boot the default simulator.
  +ssh
"""

_SNAPSHOT_TABLE = """
snapshot >snapshot_cmd | $top
snapshot list +json | List snapshots for a VM.
  name? | VM name (defaults to SIMBOX_VM_NAME / config.toml vm_name).
snapshot take | Take a named snapshot of a shut-down VM.
  name | VM name.
  snapshot | Snapshot name.
snapshot restore | Restore a shut-down VM to a snapshot.
  name | VM name.
  snapshot | Snapshot name.
snapshot delete | Delete a snapshot.
  name | VM name.
  snapshot | Snapshot name.
"""


def register_vm_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    build_table(
        subparsers,
        _VM_TABLE,
        parents={"json": json_parent},
        snippets={"ssh": add_ssh_options},
        choices={"disk_controller": DISK_CONTROLLER_CHOICES},
    )


def register_snapshot_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    build_table(subparsers, _SNAPSHOT_TABLE, parents={"json": json_parent})


def _optional_gated_ssh(
    paths: SimboxPaths,
    args: argparse.Namespace,
    config: SimboxConfig | None,
    *,
    enabled: bool,
    gate_flag: str,
    hint: str,
    extra_flags: tuple[str, ...] = (),
) -> Any:
    if not enabled:
        bad = [*extra_flags, *present_ssh_flags(args)]
        if bad:
            raise VmError(f"{', '.join(bad)} can only be used with {gate_flag}", hint=hint)
        return None
    return build_ssh_config(args.name, args, paths, config=config)


def _run_guest_script(
    paths: SimboxPaths,
    ssh_cfg: Any,
    script_name: str,
    script_args: list[str],
    *,
    timeout: float | None = None,
) -> int:
    bridge = resolve_attr("IphoneBridge")(resolve_attr("GuestSshClient")(ssh_cfg))
    with resolve_guest_script(paths, script_name) as script:
        kw: dict[str, Any] = {"args": script_args}
        if timeout is not None:
            kw["timeout"] = timeout
        print_output(bridge.run_guest_script(script, **kw))
    return 0


def handle_vm_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    from simbox.cli import formatting

    mgr = resolve_attr("VmManager")(paths)
    cmd = args.vm_cmd

    if cmd == "list":
        vms = mgr.list_vms()
        emit_result(args.json, vms, lambda: formatting.format_vm_list(vms))
        return 0

    if cmd == "show":
        print_output(mgr.show_vm(resolve_vm_name_arg(args.name, config=config)))
        return 0

    if cmd == "create":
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
        record = mgr.create_vm(args.name, effective_profile, **create_kwargs)
        return emit_model(
            args.json,
            record,
            lambda r: (
                f"Created VM '{r.name}' (profile={r.profile}, "
                f"arch={r.arch}, ssh=127.0.0.1:{r.ssh_port})"
            ),
            ok=None,
        )

    if cmd == "register":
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
        return emit_model(
            args.json,
            record,
            lambda r: (
                f"Registered VM '{r.name}' (profile={r.profile}, arch={r.arch}, "
                f"ssh={r.ssh_user}@127.0.0.1:{r.ssh_port}"
                f"{f', identity={r.ssh_identity}' if r.ssh_identity else ''})"
            ),
        )

    if cmd == "start":
        print_output(mgr.start_vm(args.name, headless=args.headless, pin=args.pin))
        return 0
    if cmd == "stop":
        print_output(mgr.stop_vm(args.name, force=args.force, timeout=args.timeout))
        return 0
    if cmd == "resume":
        print_output(mgr.resume_vm(args.name))
        return 0
    if cmd == "delete":
        print_output(mgr.delete_vm(args.name, keep_files=args.keep_files))
        return 0
    if cmd == "eject":
        print_output(mgr.eject_installer(args.name))
        return 0
    if cmd == "command":
        print_output(
            mgr.dump_command(args.name, output=_optional_cli_path(args.output, "--output"))
        )
        return 0

    if cmd == "pause":
        status = mgr.pause_vm_qmp(args.name)
        emit_result(
            args.json,
            status,
            lambda: f"Paused VM '{args.name}' via QMP (status={status.get('status', 'paused')})",
        )
        return 0
    if cmd == "unpause":
        status = mgr.resume_vm_qmp(args.name)
        emit_result(
            args.json,
            status,
            lambda: f"Resumed VM '{args.name}' via QMP (status={status.get('status', 'running')})",
        )
        return 0
    if cmd == "standby":
        sb = mgr.standby_vm(args.name)
        emit_result(
            args.json,
            {"ok": True, **sb},
            lambda: (
                f"Placed VM '{sb['vm_name']}' into standby "
                f"(status={sb['status']}, elapsed={sb['elapsed_ms']:.1f} ms)"
            ),
        )
        return 0

    if cmd == "wake":
        if args.headless and args.windowed:
            raise VmError(
                "Cannot combine --headless with --windowed",
                hint="Pass either --headless (default) or --windowed.",
            )
        ssh_cfg = _optional_gated_ssh(
            paths,
            args,
            config,
            enabled=args.wait_ssh,
            gate_flag="--wait-ssh",
            hint="Pass --wait-ssh when specifying SSH options for 'simbox vm wake'.",
        )
        wake_res = mgr.wake_vm(
            args.name,
            headless=not args.windowed,
            wait_ssh=args.wait_ssh,
            ssh_config=ssh_cfg,
            timeout=args.timeout,
            pin=args.pin,
        )
        return emit_model(args.json, wake_res, formatting.format_wake_result)

    if cmd == "pin":
        return emit_model(
            args.json, resolve_attr("pin_vm_threads")(mgr, args.name), formatting.format_pin_result
        )

    if cmd == "standby-bench":
        ssh_cfg = _optional_gated_ssh(
            paths,
            args,
            config,
            enabled=args.wait_ssh,
            gate_flag="--wait-ssh",
            hint="Pass --wait-ssh when specifying SSH options for 'simbox vm standby-bench'.",
        )
        sb_res = mgr.standby_wake_benchmark(
            args.name,
            ssh_config=ssh_cfg,
            pin=not args.no_pin,
            settle_seconds=args.settle,
            timeout=args.timeout,
        )
        return emit_model(args.json, sb_res, formatting.format_standby_benchmark)

    if cmd == "optimize":
        extra = tuple(
            flag
            for flag, active in (
                ("--minimal-ui", args.minimal_ui),
                ("--no-sim-tune", args.no_sim_tune),
            )
            if active
        )
        ssh_cfg = _optional_gated_ssh(
            paths,
            args,
            config,
            enabled=args.guest,
            gate_flag="--guest",
            hint="Pass --guest to apply guest optimization or SSH connection flags.",
            extra_flags=extra,
        )
        opt_report = resolve_attr("optimize_vm")(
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
        emit_result(
            args.json, opt_report.to_dict, lambda: formatting.format_optimize_report(opt_report)
        )
        return 0 if opt_report.ok else 1

    if cmd == "screendump":
        saved = mgr.screendump_vm(args.name, require_cli_path(args.out, "--out"), fmt=args.format)
        emit_result(
            args.json,
            {"ok": True, "path": str(saved), "format": args.format},
            f"Saved screendump to {saved}",
        )
        return 0

    if cmd == "jit-stats":
        clean_name = resolve_attr("validate_vm_name")(args.name)
        with mgr.qmp_session(clean_name) as qmp:
            stats = qmp.query_jit_stats()
        emit_result(
            args.json,
            {"ok": True, "vm_name": clean_name, **stats},
            lambda: formatting.format_jit_stats(clean_name, stats),
        )
        return 0

    if cmd == "finish-eacs":
        result = mgr.finish_eacs(args.name)
        emit_result(args.json, result.to_dict, lambda: result.message, output=True)
        return 0

    if cmd == "wait-eacs":
        mon_result = resolve_attr("orchestrate_eacs_first_boot")(
            mgr,
            args.name,
            max_attempts=args.max_attempts,
            timeout_seconds=args.timeout,
            take_snapshots=not args.no_snapshots,
        )
        emit_result(
            args.json, mon_result.to_dict, lambda: formatting.format_eacs_monitor(mon_result)
        )
        return 0 if mon_result.completed else 1

    if cmd == "benchmark":
        ssh_cfg = build_ssh_config(args.name, args, paths, config=config)
        report = resolve_attr("run_vm_benchmark")(
            mgr,
            args.name,
            ssh_config=ssh_cfg,
            samples=args.samples,
            screendump_format=args.format,
        )
        emit_result(args.json, report.to_dict, lambda: formatting.format_benchmark_report(report))
        return 0

    if cmd == "debloat":
        if args.minimal_ui and args.restore_ui:
            raise VmError(
                "Cannot combine --minimal-ui with --restore-ui",
                hint=(
                    "Pass either --minimal-ui or --restore-ui, or omit both for lossless defaults."
                ),
            )
        ssh_cfg = build_ssh_config(args.name, args, paths, config=config)
        script_args = [
            flag
            for flag, on in (
                ("--minimal-ui", args.minimal_ui),
                ("--restore-ui", args.restore_ui),
                ("--no-sim-tune", args.no_sim_tune),
            )
            if on
        ]
        if args.sim_udid is not None:
            if not _SIM_UDID_RE.match(args.sim_udid):
                raise IphoneBridgeError(
                    f"Invalid --sim-udid value: {args.sim_udid!r}",
                    hint="Provide a hexadecimal iOS Simulator UDID (e.g. A1B2C3D4-...).",
                )
            script_args.extend(["--sim-udid", args.sim_udid])
        return _run_guest_script(paths, ssh_cfg, "debloat-macos.sh", script_args)

    if cmd == "bootstrap":
        ssh_cfg = build_ssh_config(args.name, args, paths, config=config)
        # Allow five 120 s simctl calls, up to 600 s for bootstatus and SSH overhead.
        return _run_guest_script(
            paths,
            ssh_cfg,
            "bootstrap-simulator.sh",
            ["--boot"] if args.boot else [],
            timeout=1260.0 if args.boot else 300.0,
        )

    raise SimboxError(f"Unhandled vm subcommand: {cmd!r}")


def handle_snapshot_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    mgr = resolve_attr("VmManager")(paths)
    vm_name = resolve_vm_name_arg(args.name, config=config)
    cmd = args.snapshot_cmd

    if cmd == "list":
        raw = mgr.snapshot_list(vm_name)
        emit_result(
            args.json,
            lambda: [snap.to_dict() for snap in resolve_attr("parse_snapshot_list")(raw)],
            raw,
            output=True,
        )
        return 0

    methods = {"take": "snapshot_take", "restore": "snapshot_restore", "delete": "snapshot_delete"}
    method = methods.get(cmd)
    if method is None:
        raise SimboxError(f"Unhandled snapshot subcommand: {cmd!r}")
    print_output(getattr(mgr, method)(vm_name, args.snapshot))
    return 0
