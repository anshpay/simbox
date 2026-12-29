"""PEP 562 lazy CLI registration and handlers for ``simbox interop``."""

from __future__ import annotations

import argparse
from typing import TYPE_CHECKING

from simbox.cli.common import (
    optional_cli_path,
    print_output,
    require_cli_path,
    resolve_attr,
)
from simbox.cli.fabric_common import (
    add_remote_mesh_flags,
    build_optional_remote_client,
    emit_fabric_json,
    load_optional_spec,
    make_child_json_parent,
)
from simbox.cli.table import build_table
from simbox.errors import FabricError

if TYPE_CHECKING:
    from simbox.config import SimboxConfig
    from simbox.paths import SimboxPaths


def _add_remote_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--spec", default=None, metavar="PATH", help="Path to simbox.toml.")
    parser.add_argument("--target-node", default=None, help="Pin execution to a specific node_id.")
    add_remote_mesh_flags(parser)


_INTEROP_TABLE = """
interop +json >interop_cmd | $top
interop status +child_json | Probe host availability of simlock, agent-device, Maestro,
    | and xtool.
interop simlock +child_json >simlock_cmd | Manage exclusive simulator/device leases via simlock
    | or built-in flock.
interop simlock acquire +child_json | Acquire an exclusive lease.
  resource | Resource/device slug to lock.
  --owner | Lease owner slug.
  --ttl:int=300 | Lease TTL in seconds (default: 300).
  --reentrant! | Refresh an existing lease owned by --owner.
  --process-scoped+- | Expire lease automatically if --owner-pid (or current PID) exits.
  --owner-pid:int | Explicit long-lived process PID to bind when --process-scoped is set.
  --platform | Optional explicit Callstack simlock platform (ios or android).
  --device-model | Optional explicit exact simulator/device model name for external Callstack
    | simlock.
  --builtin! | Force built-in flock lease manager.
interop simlock release +child_json | Release an exclusive lease.
  resource | Resource/device slug to unlock.
  --lease-id | Expected lease ID.
  --owner | Expected lease owner.
  --force! | Force release regardless of owner.
  --builtin! | Force built-in flock lease manager.
interop simlock list +child_json | List active leases.
  --include-expired! | Include expired/stale leases.
interop agent-device +child_json >ad_cmd | Bind fabric devices and run allowlisted agent-device
    | commands.
interop agent-device bind +child_json | Resolve a fabric device into an agent-device session
    | binding.
  device | Target device name.
  --platform=ios | Target platform (default: ios).
  --preset=iphone-18-pro | Target preset (default: iphone-18-pro).
  --udid | Optional explicit simulator/device UDID.
  +remote
interop agent-device run +child_json >>extra_args | Run (or dry-run) an allowlisted agent-device
    | action.
  device | Target device name.
  action | Allowlisted agent-device action (e.g. open, snapshot).
  --platform=ios | Target platform (default: ios).
  --udid | Optional explicit simulator/device UDID.
  --app | Optional bundle identifier.
  --dry-run! | Build and validate argv only.
  --timeout:float=60.0 | Command timeout in seconds.
  +remote
  extra_args* | Forwarded args (pass after '--').
interop maestro +child_json >maestro_cmd | Validate and run Maestro YAML flows via Maestro CLI
    | or built-in native runner.
interop maestro validate +child_json | Parse and security-validate a Maestro YAML flow.
  flow_file | Path to Maestro YAML flow file.
  --allow-run-script! | Permit runScript commands in trusted flows.
interop maestro run +child_json | Run (or dry-run) a Maestro YAML flow against a fabric
    | simulator/device.
  flow_file | Path to Maestro YAML flow file.
  --device* | Target simulator/device name.
  --bundle-id | Override flow appId.
  --platform=ios | Target platform (default: ios). External Maestro on Android requires a local
    | Android host with dev-run capability and permission for both test and dev-run.
  --allow-run-script! | Permit runScript commands in trusted flows.
  --native! | Force the built-in subset runner. With external Maestro, steps_executed
    | counts planned top-level steps even on failure. Simbox has no per-step results
    | for external runs. Dry runs report zero.
  --dry-run! | Validate flow and routing without checking for a running device.
  --screenshot-dir <DIR> | Directory for takeScreenshot outputs in native mode.
  --timeout:float=120.0 | Run timeout in seconds.
  +remote
interop xtool +child_json >xtool_cmd | Probe xtool 2.0+, inspect workspaces, and run
    | policy-enforced xtool commands.
interop xtool status +child_json | Probe xtool (v1 vs v2+), Swift, and XCTest platform readiness.
interop xtool inspect +child_json | Inspect xtool.yml / Package.swift workspace metadata safely.
  workspace?=. | Workspace directory.
interop xtool run +child_json >>extra_args | Run an allowlisted xtool subcommand with policy &
    | Apple-hardware checks.
  subcommand | xtool subcommand (dev, build, test, sign, release...).
  --workspace=. <DIR> | Workspace directory.
  --dry-run! | Route and validate argv only.
  --timeout:float=300.0 | Command timeout in seconds.
  +remote
  extra_args* | Forwarded args (pass after '--').
"""


def register_interop_parsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
    json_parent: argparse.ArgumentParser,
) -> None:
    """Register ``simbox interop`` subcommands."""
    build_table(
        subparsers,
        _INTEROP_TABLE,
        parents={"json": json_parent, "child_json": make_child_json_parent()},
        snippets={"remote": _add_remote_flags},
        allow_abbrev=False,
    )


def _handle_simlock(paths: SimboxPaths, args: argparse.Namespace) -> int:
    sub = args.simlock_cmd
    want_json = bool(getattr(args, "json", False))
    if sub == "acquire":
        if bool(args.builtin) and (args.platform is not None or args.device_model is not None):
            raise FabricError(
                "Explicit --platform / --device-model targets require a supported external "
                "Callstack simlock CLI and cannot be satisfied by the built-in slug lock",
                hint=(
                    "Omit --builtin to delegate to external Callstack simlock, or omit "
                    "--platform and --device-model for a built-in slug lock."
                ),
            )
        process_scoped_arg: bool | None = args.process_scoped
        if process_scoped_arg is None and args.owner_pid is not None:
            process_scoped_arg = True
        lease = resolve_attr("acquire_simlock_lease")(
            paths,
            args.resource,
            owner=args.owner,
            ttl_seconds=int(args.ttl),
            reentrant=bool(args.reentrant),
            process_scoped=process_scoped_arg,
            owner_pid=args.owner_pid,
            prefer_builtin=bool(args.builtin),
            platform=args.platform,
            device_model=args.device_model,
        )
        if want_json:
            emit_fabric_json({"ok": True, "lease": lease.to_dict()}, domain="interop")
        else:
            print_output(lease.detail)
        return 0
    if sub == "release":
        res = resolve_attr("release_simlock_lease")(
            paths,
            args.resource,
            lease_id=args.lease_id,
            owner=args.owner,
            force=bool(args.force),
            prefer_builtin=bool(args.builtin),
        )
        if want_json:
            emit_fabric_json(res, domain="interop")
        else:
            print_output(res["detail"])
        return 0
    if sub == "list":
        leases = resolve_attr("list_simlock_leases")(
            paths, include_expired=bool(args.include_expired)
        )
        if want_json:
            emit_fabric_json(
                {"ok": True, "leases": [item.to_dict() for item in leases]}, domain="interop"
            )
        else:
            if not leases:
                print_output("No simlock leases.")
            else:
                lines = [
                    f"  {item.resource}: lease_id={item.lease_id} owner={item.owner} "
                    f"active={item.active} expires={item.expires_at}"
                    for item in leases
                ]
                print_output("\n".join(lines))
        return 0
    raise FabricError(f"Unknown simlock subcommand: {sub!r}")


def _handle_agent_device(paths: SimboxPaths, args: argparse.Namespace) -> int:
    sub = args.ad_cmd
    want_json = bool(getattr(args, "json", False))
    spec, _ = load_optional_spec(getattr(args, "spec", None))
    remote_client = build_optional_remote_client(args)
    binding = resolve_attr("bind_agent_device_session")(
        paths,
        device_name=args.device,
        platform=args.platform,
        preset=getattr(args, "preset", "iphone-18-pro"),
        udid=args.udid,
        spec=spec,
        remote_client=remote_client,
        target_node_id=args.target_node,
    )
    if sub == "bind":
        if want_json:
            emit_fabric_json({"ok": True, "binding": binding.to_dict()}, domain="interop")
        else:
            print_output(binding.detail)
        return 0
    if sub == "run":
        extra = tuple(args.extra_args or ())
        res = resolve_attr("run_agent_device_command")(
            binding,
            args.action,
            app=args.app,
            args=extra,
            dry_run=bool(args.dry_run),
            timeout_seconds=float(args.timeout),
        )
        if want_json:
            emit_fabric_json(res.to_dict(), domain="interop")
        else:
            print_output(res.detail)
        return 0 if res.ok else 1
    raise FabricError(f"Unknown agent-device subcommand: {sub!r}")


def _handle_maestro(paths: SimboxPaths, args: argparse.Namespace) -> int:
    sub = args.maestro_cmd
    want_json = bool(getattr(args, "json", False))
    flow_path = require_cli_path(args.flow_file, "flow_file", err_cls=FabricError)
    if sub == "validate":
        flow = resolve_attr("load_maestro_flow")(
            flow_path, allow_run_script=bool(args.allow_run_script)
        )
        if want_json:
            emit_fabric_json({"ok": True, "flow": flow.to_dict()}, domain="interop")
        else:
            print_output(
                f"Valid Maestro flow ({len(flow.steps)} step(s), appId={flow.app_id or '-'}): "
                f"{flow_path}"
            )
        return 0
    if sub == "run":
        spec, _ = load_optional_spec(getattr(args, "spec", None))
        remote_client = build_optional_remote_client(args)
        shot_dir = optional_cli_path(args.screenshot_dir, "--screenshot-dir", err_cls=FabricError)
        res = resolve_attr("run_maestro_flow")(
            paths,
            flow_path,
            device_name=args.device,
            bundle_id=args.bundle_id,
            platform=args.platform,
            allow_run_script=bool(args.allow_run_script),
            prefer_native=bool(args.native),
            dry_run=bool(args.dry_run),
            screenshot_dir=shot_dir,
            spec=spec,
            remote_client=remote_client,
            target_node_id=args.target_node,
            timeout_seconds=float(args.timeout),
        )
        if want_json:
            emit_fabric_json(res.to_dict(), domain="interop")
        else:
            print_output(res.detail)
        return 0 if res.ok else 1
    raise FabricError(f"Unknown maestro subcommand: {sub!r}")


def _handle_xtool(paths: SimboxPaths, args: argparse.Namespace) -> int:
    sub = args.xtool_cmd
    want_json = bool(getattr(args, "json", False))
    if sub == "status":
        probe = resolve_attr("probe_xtool_status")(paths)
        if want_json:
            emit_fabric_json({"ok": True, "xtool": probe.to_dict()}, domain="interop")
        else:
            print_output(probe.detail)
        return 0
    if sub == "inspect":
        ws = resolve_attr("inspect_xtool_workspace")(
            require_cli_path(args.workspace, "workspace", err_cls=FabricError)
        )
        if want_json:
            emit_fabric_json({"ok": True, "workspace": ws.to_dict()}, domain="interop")
        else:
            print_output(
                f"Workspace {ws.root}: format={ws.format_kind} "
                f"product={ws.product_name or '-'} bundle_id={ws.bundle_id or '-'}"
            )
        return 0
    if sub == "run":
        spec, _ = load_optional_spec(getattr(args, "spec", None))
        remote_client = build_optional_remote_client(args)
        extra = tuple(args.extra_args or ())
        res = resolve_attr("run_xtool_command")(
            paths,
            args.subcommand,
            workspace_dir=require_cli_path(args.workspace, "--workspace", err_cls=FabricError),
            extra_args=extra,
            spec=spec,
            remote_client=remote_client,
            target_node_id=args.target_node,
            dry_run=bool(args.dry_run),
            timeout_seconds=float(args.timeout),
        )
        if want_json:
            emit_fabric_json(res.to_dict(), domain="interop")
        else:
            print_output(res.detail)
        return 0 if res.ok else 1
    raise FabricError(f"Unknown xtool subcommand: {sub!r}")


def handle_interop_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    """Handle ``simbox interop`` subcommands."""
    _ = config
    cmd = args.interop_cmd
    want_json = bool(getattr(args, "json", False))
    if cmd == "status":
        report = resolve_attr("probe_interop_status")(paths)
        if want_json:
            emit_fabric_json({"ok": True, **report.to_dict()}, domain="interop")
        else:
            lines = [report.summary]
            for name, status in sorted(report.tools.items()):
                tag = (
                    "READY"
                    if status.available
                    else ("FALLBACK" if status.fallback_available else "MISSING")
                )
                lines.append(f"  [{tag}] {name}: {status.detail}")
            print_output("\n".join(lines))
        return 0
    if cmd == "simlock":
        return _handle_simlock(paths, args)
    if cmd == "agent-device":
        return _handle_agent_device(paths, args)
    if cmd == "maestro":
        return _handle_maestro(paths, args)
    if cmd == "xtool":
        return _handle_xtool(paths, args)
    raise FabricError(f"Unknown interop subcommand: {cmd!r}")


__all__ = [
    "handle_interop_command",
    "register_interop_parsers",
]
