"""PEP 562 lazy CLI registration and handlers for ``simbox interop``."""

from __future__ import annotations

import argparse
from typing import TYPE_CHECKING, Any, cast

from simbox.cli.common import (
    optional_cli_path,
    print_output,
    require_cli_path,
    resolve_attr,
    strip_leading_double_dash,
)
from simbox.cli.fabric_common import (
    add_remote_mesh_flags,
    build_optional_remote_client,
    emit_fabric_json,
    load_optional_spec,
    make_child_json_parent,
)
from simbox.errors import FabricError
from simbox.paths import SimboxPaths

if TYPE_CHECKING:
    from simbox.config import SimboxConfig


def _add_remote_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--spec", default=None, metavar="PATH", help="Path to simbox.toml.")
    parser.add_argument("--target-node", default=None, help="Pin execution to a specific node_id.")
    add_remote_mesh_flags(parser)


def register_interop_parsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
    json_parent: argparse.ArgumentParser,
) -> None:
    """Register ``simbox interop`` subcommands."""
    child_json = make_child_json_parent()
    interop_p = subparsers.add_parser(
        "interop",
        parents=[json_parent],
        allow_abbrev=False,
        help="Ecosystem interop adapters (simlock, agent-device, Maestro, xtool 2.0).",
    )
    interop_sub = interop_p.add_subparsers(dest="interop_cmd", required=True)

    interop_sub.add_parser(
        "status",
        parents=[child_json],
        allow_abbrev=False,
        help="Probe host availability of simlock, agent-device, Maestro, and xtool.",
    )

    # simlock
    sl_p = interop_sub.add_parser(
        "simlock",
        parents=[child_json],
        allow_abbrev=False,
        help="Manage exclusive simulator/device leases via simlock or built-in flock.",
    )
    sl_sub = sl_p.add_subparsers(dest="simlock_cmd", required=True)
    sl_acq = sl_sub.add_parser(
        "acquire", parents=[child_json], allow_abbrev=False, help="Acquire an exclusive lease."
    )
    sl_acq.add_argument("resource", help="Resource/device slug to lock.")
    sl_acq.add_argument("--owner", default=None, help="Lease owner slug.")
    sl_acq.add_argument("--ttl", type=int, default=300, help="Lease TTL in seconds (default: 300).")
    sl_acq.add_argument(
        "--reentrant", action="store_true", help="Refresh an existing lease owned by --owner."
    )
    sl_acq.add_argument(
        "--process-scoped",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Expire lease automatically if --owner-pid (or current PID) exits.",
    )
    sl_acq.add_argument(
        "--owner-pid",
        type=int,
        default=None,
        help="Explicit long-lived process PID to bind when --process-scoped is set.",
    )
    sl_acq.add_argument(
        "--platform",
        default=None,
        help="Optional explicit Callstack simlock platform (ios or android).",
    )
    sl_acq.add_argument(
        "--device-model",
        default=None,
        help="Optional explicit exact simulator/device model name for external Callstack simlock.",
    )
    sl_acq.add_argument(
        "--builtin", action="store_true", help="Force built-in flock lease manager."
    )

    sl_rel = sl_sub.add_parser(
        "release", parents=[child_json], allow_abbrev=False, help="Release an exclusive lease."
    )
    sl_rel.add_argument("resource", help="Resource/device slug to unlock.")
    sl_rel.add_argument("--lease-id", default=None, help="Expected lease ID.")
    sl_rel.add_argument("--owner", default=None, help="Expected lease owner.")
    sl_rel.add_argument("--force", action="store_true", help="Force release regardless of owner.")
    sl_rel.add_argument(
        "--builtin", action="store_true", help="Force built-in flock lease manager."
    )

    sl_lst = sl_sub.add_parser(
        "list", parents=[child_json], allow_abbrev=False, help="List active leases."
    )
    sl_lst.add_argument(
        "--include-expired", action="store_true", help="Include expired/stale leases."
    )

    # agent-device
    ad_p = interop_sub.add_parser(
        "agent-device",
        parents=[child_json],
        allow_abbrev=False,
        help="Bind fabric devices and run allowlisted agent-device commands.",
    )
    ad_sub = ad_p.add_subparsers(dest="ad_cmd", required=True)
    ad_bind = ad_sub.add_parser(
        "bind",
        parents=[child_json],
        allow_abbrev=False,
        help="Resolve a fabric device into an agent-device session binding.",
    )
    ad_bind.add_argument("device", help="Target device name.")
    ad_bind.add_argument("--platform", default="ios", help="Target platform (default: ios).")
    ad_bind.add_argument(
        "--preset", default="iphone-18-pro", help="Target preset (default: iphone-18-pro)."
    )
    ad_bind.add_argument("--udid", default=None, help="Optional explicit simulator/device UDID.")
    _add_remote_flags(ad_bind)

    ad_run = ad_sub.add_parser(
        "run",
        parents=[child_json],
        allow_abbrev=False,
        help="Run (or dry-run) an allowlisted agent-device action.",
    )
    ad_run.add_argument("device", help="Target device name.")
    ad_run.add_argument("action", help="Allowlisted agent-device action (e.g. open, snapshot).")
    ad_run.add_argument("--platform", default="ios", help="Target platform (default: ios).")
    ad_run.add_argument("--udid", default=None, help="Optional explicit simulator/device UDID.")
    ad_run.add_argument("--app", default=None, help="Optional bundle identifier.")
    ad_run.add_argument("--dry-run", action="store_true", help="Build and validate argv only.")
    ad_run.add_argument("--timeout", type=float, default=60.0, help="Command timeout in seconds.")
    _add_remote_flags(ad_run)
    ad_run.add_argument("extra_args", nargs="*", help="Forwarded args (pass after '--').")
    cast(Any, ad_run).double_dash_tail_dest = "extra_args"

    # maestro
    m_p = interop_sub.add_parser(
        "maestro",
        parents=[child_json],
        allow_abbrev=False,
        help="Validate and run Maestro YAML flows via Maestro CLI or built-in native runner.",
    )
    m_sub = m_p.add_subparsers(dest="maestro_cmd", required=True)
    m_val = m_sub.add_parser(
        "validate",
        parents=[child_json],
        allow_abbrev=False,
        help="Parse and security-validate a Maestro YAML flow.",
    )
    m_val.add_argument("flow_file", help="Path to Maestro YAML flow file.")
    m_val.add_argument(
        "--allow-run-script",
        action="store_true",
        help="Permit runScript commands in trusted flows.",
    )

    m_run = m_sub.add_parser(
        "run",
        parents=[child_json],
        allow_abbrev=False,
        help="Run (or dry-run) a Maestro YAML flow against a fabric simulator/device.",
    )
    m_run.add_argument("flow_file", help="Path to Maestro YAML flow file.")
    m_run.add_argument("--device", required=True, help="Target simulator/device name.")
    m_run.add_argument("--bundle-id", default=None, help="Override flow appId.")
    m_run.add_argument("--platform", default="ios", help="Target platform (default: ios).")
    m_run.add_argument(
        "--allow-run-script",
        action="store_true",
        help="Permit runScript commands in trusted flows.",
    )
    m_run.add_argument(
        "--native",
        action="store_true",
        help="Force built-in portable subset runner even if Maestro CLI is installed.",
    )
    m_run.add_argument("--dry-run", action="store_true", help="Validate flow and routing only.")
    m_run.add_argument(
        "--screenshot-dir",
        default=None,
        metavar="DIR",
        help="Directory for takeScreenshot outputs in native mode.",
    )
    m_run.add_argument("--timeout", type=float, default=120.0, help="Run timeout in seconds.")
    _add_remote_flags(m_run)

    # xtool
    xt_p = interop_sub.add_parser(
        "xtool",
        parents=[child_json],
        allow_abbrev=False,
        help="Probe xtool 2.0+, inspect workspaces, and run policy-enforced xtool commands.",
    )
    xt_sub = xt_p.add_subparsers(dest="xtool_cmd", required=True)
    xt_sub.add_parser(
        "status",
        parents=[child_json],
        allow_abbrev=False,
        help="Probe xtool (v1 vs v2+), Swift, and XCTest platform readiness.",
    )
    xt_insp = xt_sub.add_parser(
        "inspect",
        parents=[child_json],
        allow_abbrev=False,
        help="Inspect xtool.yml / Package.swift workspace metadata safely.",
    )
    xt_insp.add_argument("workspace", nargs="?", default=".", help="Workspace directory.")

    xt_run = xt_sub.add_parser(
        "run",
        parents=[child_json],
        allow_abbrev=False,
        help="Run an allowlisted xtool subcommand with policy & Apple-hardware checks.",
    )
    xt_run.add_argument("subcommand", help="xtool subcommand (dev, build, test, sign, release...).")
    xt_run.add_argument("--workspace", default=".", metavar="DIR", help="Workspace directory.")
    xt_run.add_argument("--dry-run", action="store_true", help="Route and validate argv only.")
    xt_run.add_argument("--timeout", type=float, default=300.0, help="Command timeout in seconds.")
    _add_remote_flags(xt_run)
    xt_run.add_argument("extra_args", nargs="*", help="Forwarded args (pass after '--').")
    cast(Any, xt_run).double_dash_tail_dest = "extra_args"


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
        extra = tuple(strip_leading_double_dash(args.extra_args))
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
        extra = tuple(strip_leading_double_dash(args.extra_args))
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
