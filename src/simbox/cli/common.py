"""Shared CLI helpers, parent parsers, lazy attribute resolution, and argument validators."""

from __future__ import annotations

import argparse
import contextlib
import importlib
import re
import sys
from collections.abc import Callable, Iterator, Sequence
from typing import TYPE_CHECKING, Any, overload

from simbox.errors import HostCheckError, SimboxError, SshError, VmError

if TYPE_CHECKING:
    from pathlib import Path

    from simbox.config import SimboxConfig
    from simbox.paths import SimboxPaths
    from simbox.ssh import SshConfig

DISK_CONTROLLER_CHOICES: tuple[str, ...] = ("ahci", "nvme", "virtio")

EVERYDAY_COMMANDS: tuple[str, ...] = (
    "setup",
    "status",
    "start",
    "stop",
    "open",
    "screenshot",
    "new",
    "run",
)

# Single source of truth for top-level command help strings so ``simbox --help``
# renders without importing every command submodule.
TOP_HELP: dict[str, str] = {
    "setup": "Install everything a simulator needs. Safe to run again at any time.",
    "status": "Show setup progress, your simulators, and what to do next.",
    "start": "Start a simulator and wait for its home screen.",
    "stop": "Stop a running simulator.",
    "open": "Open the simulator window.",
    "screenshot": "Save a PNG of a running simulator.",
    "new": "Create a SwiftUI app project in the current directory.",
    "run": "Build an app, install it on a simulator, and launch it.",
    "version": "Print simbox version.",
    "completion": "Generate shell completion scripts (bash, zsh, fish).",
    "doctor": "Check this machine for problems, mostly for macOS VMs.",
    "profiles": "List built-in VM configurations.",
    "engine": "Install or inspect the simulator and VM engines.",
    "vm": "Create and control macOS VMs.",
    "snapshot": "Save and restore VM snapshots.",
    "iphone": "Control the iOS Simulator inside a macOS VM.",
    "physical-ios": "Check a USB iPhone on Linux or export a signed IPA on an authorized Mac.",
    "acceptance": "Run one approved SimboxProbe target or summarize trusted receipts offline.",
    "native": "Create and control simulators (every option).",
    "carplay": "Start isolated CarPlay sessions, inspect backends, and serve the agent HTTP API.",
    "host": "Check and tune Linux performance settings.",
    "turbo": "Freeze, pool, automate, record, and profile simulators.",
    "dev": "Build, test, debug, and ship Apple apps.",
    "drivers": "Prepare guest graphics drivers for macOS 27 VMs.",
    "serve": "Run the clean-room web console, BYO onboarding gateway, and simulator proxy.",
    "fabric": (
        "Manage declarative simbox.toml specs, fabric nodes, policy routing, and artifacts."
    ),
    "up": "Plan and apply declarative device topology from simbox.toml.",
    "down": "Tear down active topology devices declared in simbox.toml.",
    "join": "Enroll or resume this host as an outbound mesh worker for a Simbox console.",
    "mesh": "Manage remote outbound mesh worker enrollment and nodes on a Simbox console.",
    "workflow": "List or run named workflows from simbox.toml.",
    "build": "Route and execute a hybrid local/remote build, link, sign, or archive step.",
    "test": "Route and execute a hybrid local/remote test or XCTest step.",
    "verify": "Run cross-backend differential verification and capture .simtrace on divergence.",
    "replay": "Verify, inspect, extract, or safely re-run a tamper-evident .simtrace bundle.",
    "sweep": "Run a visual, foldable, Liquid-Glass, and accessibility matrix sweep.",
    "state": (
        "Pack, verify, extract, fork, checkpoint, diff, capture, and restore "
        "portable .simstate fixtures."
    ),
    "interop": "Ecosystem interop adapters (simlock, agent-device, Maestro, xtool 2.0).",
}

# Verbs the native v2 frontend handles before Python sees argv. A Python-only
# install has no parser for them, so help, completion and usage errors name
# them from this one list.
NATIVE_VERBS: tuple[str, ...] = (
    "snap",
    "fork",
    "recover-staging",
    "chaos",
    "diff",
    "equiv",
    "shrink",
    "bisect",
    "mcp",
    "driver",
    "play",
    "init-spec",
)

LAZY_ATTRS: dict[str, tuple[str, str]] = {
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
    "GuestSshClient": ("simbox.ssh", "GuestSshClient"),
    "IphoneBridge": ("simbox.iphone", "IphoneBridge"),
    "SimulatorDevice": ("simbox.iphone", "SimulatorDevice"),
    "SimulatorDisplay": ("simbox.iphone", "SimulatorDisplay"),
    "SshConfig": ("simbox.ssh", "SshConfig"),
    "UnwedgeResult": ("simbox.iphone", "UnwedgeResult"),
    "render_ssh_config_entry": ("simbox.ssh", "render_ssh_config_entry"),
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
    "validate_vm_name": ("simbox.core.validate", "validate_vm_name"),
    "NativeSimulatorClient": ("simbox.native.client", "NativeSimulatorClient"),
    "describe_gpu_transport": ("simbox.native.models", "describe_gpu_transport"),
    "get_x86sim_status": ("simbox.native.installer", "get_x86sim_status"),
    "has_usable_udmabuf": ("simbox.native.models", "has_usable_udmabuf"),
    "install_x86sim": ("simbox.native.installer", "install_x86sim"),
    "list_native_device_presets": ("simbox.native.presets", "list_native_device_presets"),
    "setup_x86sim_xcode_parts": ("simbox.native.xcode", "setup_x86sim_xcode_parts"),
    "setup_x86sim_xcode_parts_from_vm": ("simbox.native.xcode", "setup_x86sim_xcode_parts_from_vm"),
    "NativeTurboClient": ("simbox.turbo.client", "NativeTurboClient"),
    "audit_host_turbo": ("simbox.turbo.host_tune", "audit_host_turbo"),
    "DeployConfig": ("simbox.deploy", "DeployConfig"),
    "MeshBroker": ("simbox.deploy.mesh", "MeshBroker"),
    "MeshWorkerConfig": ("simbox.deploy.mesh_worker", "MeshWorkerConfig"),
    "probe_host_capabilities": ("simbox.deploy", "probe_host_capabilities"),
    "run_deploy_server": ("simbox.deploy", "run_deploy_server"),
    "serve_carplay_http": ("simbox.carplay.http", "serve_carplay_http"),
    "serve_carplay_mcp": ("simbox.carplay.mcp", "serve_carplay_mcp"),
    "run_mesh_worker": ("simbox.deploy.mesh_worker", "run_mesh_worker"),
    "RemoteMeshClient": ("simbox.fabric.drivers.remote_mesh", "RemoteMeshClient"),
    "build_remote_mesh_executors": (
        "simbox.fabric.drivers.remote_mesh",
        "build_remote_mesh_executors",
    ),
    "collect_remote_mesh_manifests": (
        "simbox.fabric.drivers.remote_mesh",
        "collect_remote_mesh_manifests",
    ),
    "ExecutionReceipt": ("simbox.fabric.runner", "ExecutionReceipt"),
    "FabricStepRequest": ("simbox.fabric.runner", "FabricStepRequest"),
    "plan_fabric_step": ("simbox.fabric.runner", "plan_fabric_step"),
    "run_fabric_step": ("simbox.fabric.runner", "run_fabric_step"),
    "VerifyPlan": ("simbox.fabric.verify", "VerifyPlan"),
    "VerifyResult": ("simbox.fabric.verify", "VerifyResult"),
    "replay_simtrace": ("simbox.fabric.verify", "replay_simtrace"),
    "run_differential_verify": ("simbox.fabric.verify", "run_differential_verify"),
    "load_simtrace": ("simbox.fabric.simtrace", "load_simtrace"),
    "extract_simtrace": ("simbox.fabric.simtrace", "extract_simtrace"),
    "SweepPlan": ("simbox.fabric.sweep", "SweepPlan"),
    "SweepReport": ("simbox.fabric.sweep", "SweepReport"),
    "audit_accessibility_tree": ("simbox.fabric.sweep", "audit_accessibility_tree"),
    "expand_sweep_matrix": ("simbox.fabric.sweep", "expand_sweep_matrix"),
    "run_visual_sweep": ("simbox.fabric.sweep", "run_visual_sweep"),
    "sweep_plan_from_spec": ("simbox.fabric.sweep", "sweep_plan_from_spec"),
    "SimstateDiff": ("simbox.fabric.simstate", "SimstateDiff"),
    "SimstateFixture": ("simbox.fabric.simstate", "SimstateFixture"),
    "SimstateTransferResult": ("simbox.fabric.simstate", "SimstateTransferResult"),
    "capture_device_state": ("simbox.fabric.simstate", "capture_device_state"),
    "create_simstate": ("simbox.fabric.simstate", "create_simstate"),
    "diff_simstates": ("simbox.fabric.simstate", "diff_simstates"),
    "checkpoint_simstate": ("simbox.fabric.state_fork", "checkpoint_simstate"),
    "fork_simstate": ("simbox.fabric.state_fork", "fork_simstate"),
    "extract_simstate": ("simbox.fabric.simstate", "extract_simstate"),
    "load_simstate": ("simbox.fabric.simstate", "load_simstate"),
    "restore_device_state": ("simbox.fabric.simstate", "restore_device_state"),
    "acquire_simlock_lease": ("simbox.fabric.interop", "acquire_simlock_lease"),
    "bind_agent_device_session": ("simbox.fabric.interop", "bind_agent_device_session"),
    "build_agent_device_command": ("simbox.fabric.interop", "build_agent_device_command"),
    "inspect_xtool_workspace": ("simbox.fabric.interop", "inspect_xtool_workspace"),
    "list_simlock_leases": ("simbox.fabric.interop", "list_simlock_leases"),
    "load_maestro_flow": ("simbox.fabric.interop", "load_maestro_flow"),
    "parse_maestro_flow": ("simbox.fabric.interop", "parse_maestro_flow"),
    "probe_interop_status": ("simbox.fabric.interop", "probe_interop_status"),
    "probe_xtool_status": ("simbox.fabric.interop", "probe_xtool_status"),
    "release_simlock_lease": ("simbox.fabric.interop", "release_simlock_lease"),
    "run_agent_device_command": ("simbox.fabric.interop", "run_agent_device_command"),
    "run_maestro_flow": ("simbox.fabric.interop", "run_maestro_flow"),
    "run_xtool_command": ("simbox.fabric.interop", "run_xtool_command"),
    "acquire_warm_slot": ("simbox.fabric.warm_pool", "acquire_warm_slot"),
    "cool_pool_device": ("simbox.fabric.warm_pool", "cool_pool_device"),
    "get_warm_pool_status": ("simbox.fabric.warm_pool", "get_warm_pool_status"),
    "reconcile_warm_pool": ("simbox.fabric.warm_pool", "reconcile_warm_pool"),
    "release_warm_slot": ("simbox.fabric.warm_pool", "release_warm_slot"),
    "warm_pool_device": ("simbox.fabric.warm_pool", "warm_pool_device"),
    "ArtifactStore": ("simbox.fabric.artifacts", "ArtifactStore"),
    "BackendKind": ("simbox.fabric.models", "BackendKind"),
    "PolicyConfig": ("simbox.fabric.models", "PolicyConfig"),
    "PolicyRouter": ("simbox.fabric.router", "PolicyRouter"),
    "RouteRequirements": ("simbox.fabric.models", "RouteRequirements"),
    "SimboxProjectSpec": ("simbox.fabric.models", "SimboxProjectSpec"),
    "StepKind": ("simbox.fabric.models", "StepKind"),
    "apply_topology": ("simbox.fabric.topology", "apply_topology"),
    "build_default_registry": ("simbox.fabric.drivers.registry", "build_default_registry"),
    "collect_node_manifests": ("simbox.fabric.topology", "collect_node_manifests"),
    "discover_project_spec": ("simbox.fabric.spec", "discover_project_spec"),
    "fingerprint_artifact": ("simbox.fabric.artifacts", "fingerprint_artifact"),
    "init_project_spec": ("simbox.fabric.spec", "init_project_spec"),
    "load_project_spec": ("simbox.fabric.spec", "load_project_spec"),
    "load_topology_state": ("simbox.fabric.topology", "load_topology_state"),
    "plan_topology": ("simbox.fabric.topology", "plan_topology"),
    "teardown_topology": ("simbox.fabric.topology", "teardown_topology"),
    "validate_project_spec": ("simbox.fabric.spec", "validate_project_spec"),
    "_format_engine_status": ("simbox.cli.formatting", "format_engine_status"),
    "_format_jit_stats": ("simbox.cli.formatting", "format_jit_stats"),
    "_format_native_benchmark": ("simbox.cli.formatting", "format_native_benchmark"),
    "_format_native_readiness": ("simbox.cli.formatting", "format_native_readiness"),
}


def resolve_attr(name: str, *, if_unloaded: Callable[..., Any] | None = None) -> Any:
    """Resolve a lazy CLI dependency, honoring monkeypatches on ``simbox.cli`` first."""
    cli_pkg = sys.modules.get("simbox.cli")
    if cli_pkg is not None and name in cli_pkg.__dict__:
        return cli_pkg.__dict__[name]
    target = LAZY_ATTRS.get(name)
    if target is None:
        raise AttributeError(f"module 'simbox.cli' has no attribute {name!r}")
    module_name, attr_name = target
    if if_unloaded is not None and module_name not in sys.modules:
        return if_unloaded
    module = importlib.import_module(module_name)
    return getattr(module, attr_name)


def make_json_parent() -> argparse.ArgumentParser:
    """Shared parent parser providing ``--json`` to subcommands without repetition."""
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument("--json", action="store_true", help="Output JSON.")
    return parent


def add_verbosity_flags(parser: argparse.ArgumentParser) -> None:
    """Register global logging verbosity flags on the root parser."""
    verbosity = parser.add_mutually_exclusive_group()
    verbosity.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="Increase log verbosity (-v for INFO, -vv for DEBUG).",
    )
    verbosity.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress non-error log messages.",
    )
    verbosity.add_argument(
        "--debug",
        action="store_true",
        help="Enable DEBUG logging output on stderr.",
    )


def print_json(payload: Any) -> None:
    import json

    try:
        rendered = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False)
    except (ValueError, TypeError) as exc:
        raise SimboxError(f"Failed to serialize output as JSON: {exc}") from exc
    print(rendered)


def print_output(text: str) -> None:
    if text:
        print(text, end="" if text.endswith("\n") else "\n")


def emit_result(
    use_json: bool,
    json_payload: Any,
    text: str | Callable[[], str],
    *,
    output: bool = False,
    json_emitter: Callable[[Any], None] = print_json,
) -> None:
    """Emit either JSON or formatted text, evaluating callables only for the chosen mode."""
    if use_json:
        json_emitter(json_payload() if callable(json_payload) else json_payload)
        return
    rendered = text() if callable(text) else text
    if output:
        print_output(rendered)
    else:
        print(rendered)


def emit_list(
    use_json: bool,
    items: Sequence[Any],
    formatter: Callable[[Any], str],
    *,
    output: bool = False,
    json_emitter: Callable[[Any], None] = print_json,
) -> int:
    """Emit a list of ``to_dict()`` items as JSON or via ``formatter``."""
    emit_result(
        use_json,
        lambda: [item.to_dict() for item in items],
        lambda: formatter(items),
        output=output,
        json_emitter=json_emitter,
    )
    return 0


def emit_model(
    use_json: bool,
    obj: Any,
    formatter: Callable[[Any], str],
    *,
    ok: bool | None = True,
    output: bool = False,
    json_emitter: Callable[[Any], None] = print_json,
) -> int:
    """Emit a ``to_dict()`` model as JSON (optionally with ``ok``) or via ``formatter``."""
    emit_result(
        use_json,
        lambda: obj.to_dict() if ok is None else {"ok": ok, **obj.to_dict()},
        lambda: formatter(obj),
        output=output,
        json_emitter=json_emitter,
    )
    return 0 if ok is not False else 1


def present_ssh_flags(args: argparse.Namespace) -> list[str]:
    """Return SSH override flag names set on ``args`` in canonical order."""
    return [
        flag
        for flag, attr in (
            ("--host", "host"),
            ("--user", "user"),
            ("--port", "port"),
            ("--identity", "identity"),
        )
        if getattr(args, attr, None) is not None
    ]


def format_columns(headers: Sequence[str], rows: Sequence[Sequence[str]]) -> list[str]:
    """Render an aligned plain-text table with a dashed header rule."""
    widths = [max(len(headers[i]), *(len(row[i]) for row in rows)) for i in range(len(headers))]
    lines = [
        "  ".join(headers[i].ljust(widths[i]) for i in range(len(headers))).rstrip(),
        "  ".join("-" * widths[i] for i in range(len(headers))).rstrip(),
    ]
    lines.extend(
        "  ".join(row[i].ljust(widths[i]) for i in range(len(headers))).rstrip() for row in rows
    )
    return lines


def add_ssh_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--host", default=None, help="Guest SSH host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=None, help="Guest SSH port override.")
    parser.add_argument("--user", default=None, help="Guest SSH username override.")
    parser.add_argument("--identity", default=None, help="Path to SSH private key file.")


def optional_cli_path(
    raw: str | None,
    flag_name: str,
    *,
    err_cls: type[SimboxError] = SimboxError,
) -> Path | None:
    if raw is None:
        return None
    if not raw or not raw.strip():
        raise err_cls(f"Invalid {flag_name} path: cannot be empty")
    from pathlib import Path

    return Path(raw)


def require_cli_path(
    raw: str,
    flag_name: str,
    *,
    err_cls: type[SimboxError] = SimboxError,
) -> Path:
    if not raw or not raw.strip():
        raise err_cls(f"Invalid {flag_name} path: cannot be empty")
    from pathlib import Path

    return Path(raw)


def strip_leading_double_dash(items: list[str] | None) -> list[str]:
    out = list(items or [])
    if out and out[0] == "--":
        out = out[1:]
    return out


def parse_int_arg(raw: str, label: str) -> int:
    try:
        return int(raw)
    except ValueError as exc:
        raise HostCheckError(f"{label} must be an integer, got {raw!r}") from exc


def parse_kv_pairs(pairs: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in pairs:
        if "=" not in item:
            raise SimboxError(f"Expected KEY=VALUE, got {item!r}")
        k, v = item.split("=", 1)
        key = k.strip()
        if not key:
            raise SimboxError(f"Expected non-empty KEY in KEY=VALUE, got {item!r}")
        out[key] = v.strip()
    return out


_NATIVE_DEVICE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def resolve_native_device_arg(
    cli_device: str | None,
    *,
    config: SimboxConfig | None = None,
) -> str | None:
    """Resolve an optional native x86sim device slug via CLI > SIMBOX_DEVICE > config.toml.

    Non-native config.toml device names (such as macOS simctl display names like
    ``"iPhone 17 Pro"``) are not forwarded implicitly to native commands, while
    explicit ``--device`` flags and ``SIMBOX_DEVICE`` values are still passed
    through unchanged so invalid overrides fail loudly.
    """
    from simbox.config import resolve_option

    cfg_device = (
        config.device
        if config is not None
        and config.device is not None
        and _NATIVE_DEVICE_SLUG_RE.fullmatch(config.device)
        else None
    )
    return resolve_option(
        cli_device,
        env_var="SIMBOX_DEVICE",
        config_value=cfg_device,
        default=None,
    )


def resolve_vm_name_arg(
    cli_name: str | None,
    *,
    config: SimboxConfig | None = None,
) -> str:
    """Resolve a VM name via CLI > SIMBOX_VM_NAME > config.toml."""
    from simbox.config import resolve_option

    resolved = resolve_option(
        cli_name,
        env_var="SIMBOX_VM_NAME",
        config_value=config.vm_name if config is not None else None,
        default=None,
    )
    if resolved is None:
        raise VmError(
            "VM name is required",
            hint="Pass <name>, set SIMBOX_VM_NAME, or set vm_name in config.toml.",
        )
    return resolved


@overload
def resolve_timeout_arg(
    cli_timeout: float | None,
    *,
    config: SimboxConfig | None = None,
    default: float,
) -> float: ...


@overload
def resolve_timeout_arg(
    cli_timeout: float | None,
    *,
    config: SimboxConfig | None = None,
    default: None = None,
) -> float | None: ...


def resolve_timeout_arg(
    cli_timeout: float | None,
    *,
    config: SimboxConfig | None = None,
    default: float | None = None,
) -> float | None:
    """Resolve a timeout via CLI > SIMBOX_TIMEOUT > config.toml > default."""
    from simbox.config import parse_timeout_env, resolve_option
    from simbox.core.validate import validate_positive_timeout

    if cli_timeout is not None:
        return validate_positive_timeout(cli_timeout, "--timeout", error_cls=SimboxError)

    return resolve_option(
        None,
        env_var="SIMBOX_TIMEOUT",
        config_value=config.timeout if config is not None else None,
        default=default,
        parser=parse_timeout_env,
    )


def build_ssh_config(
    vm_name: str,
    args: argparse.Namespace,
    paths: SimboxPaths,
    *,
    config: SimboxConfig | None = None,
) -> SshConfig:
    from simbox.config import resolve_option

    clean_name = resolve_attr("validate_vm_name")(vm_name)
    record = resolve_attr("get_vm_record")(paths, clean_name)
    resolved_user = resolve_option(
        args.user,
        env_var="SIMBOX_SSH_USER",
        config_value=None if record is not None else (config.ssh_user if config else None),
        default=record.ssh_user if record is not None else "simbox",
    )
    if args.port is not None:
        resolved_port = args.port
    else:
        resolution = resolve_attr("VmManager")(paths).resolve_vm_toml_ssh_port(clean_name)
        if resolution.network_disabled:
            raise SshError(
                f"VM {clean_name!r} has networking disabled in vm.toml (network.enabled = false)",
                hint="Enable networking on the VM or pass an explicit --port <PORT>.",
            )
        if record is not None:
            resolved_port = record.ssh_port
        elif resolution.port is not None:
            resolved_port = resolution.port
        else:
            resolved_port = 2222
    resolved_identity = optional_cli_path(args.identity, "--identity", err_cls=SshError)
    if resolved_identity is None and record is not None and record.ssh_identity is not None:
        from pathlib import Path

        resolved_identity = Path(record.ssh_identity)
    raw_host = getattr(args, "host", None)
    if raw_host is None:
        host = "127.0.0.1"
    else:
        if not raw_host.strip():
            raise SshError("Invalid --host value: cannot be empty")
        host = raw_host
    return resolve_attr("SshConfig")(
        host=host,
        port=resolved_port,
        user=resolved_user,
        identity_file=resolved_identity,
        known_hosts_file=paths.home / "known_hosts",
    )


@contextlib.contextmanager
def resolve_guest_script(paths: SimboxPaths, script_name: str) -> Iterator[Path]:
    """Yield local SIMBOX_HOME override if present, else packaged simbox.guest script."""
    override = paths.home / "guest" / script_name
    if override.is_file():
        yield override
        return
    import importlib.resources

    resource = importlib.resources.files("simbox.guest").joinpath(script_name)
    if not resource.is_file():
        raise SimboxError(
            f"Packaged guest script {script_name!r} not found",
            hint=f"Reinstall simbox or provide a script at {override}.",
        )
    with importlib.resources.as_file(resource) as packaged_path:
        yield packaged_path
