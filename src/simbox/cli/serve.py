"""CLI registration and handler for ``simbox serve`` (clean-room cloud deployment gateway)."""

from __future__ import annotations

import argparse
from typing import TYPE_CHECKING, Any

from simbox.cli.common import print_json, print_output, resolve_attr
from simbox.errors import SimboxError
from simbox.paths import SimboxPaths

if TYPE_CHECKING:
    from simbox.config import SimboxConfig
    from simbox.deploy.models import HostCapabilityReport


def _format_capability_report(report: HostCapabilityReport) -> str:
    lines = [
        f"Platform:    {report.platform_hint} ({report.arch})",
        f"Mode:        {report.mode}",
        f"Reason:      {report.mode_reason}",
        f"Namespaces:  {'ok' if report.userns_available else 'blocked'} ({report.userns_detail})",
        f"KVM:         {'available' if report.kvm_available else 'unavailable'}",
        f"FUSE:        {'available' if report.fuse_available else 'unavailable (extract-and-run)'}",
        f"GPU/Vulkan:  {report.gpu_vendor} — {report.gpu_summary}",
        f"Data dir:    {report.data_dir}",
    ]
    if report.mem_total_mb is not None:
        lines.append(
            f"Memory:      {report.mem_available_mb} MiB available / "
            f"{report.mem_total_mb} MiB total"
        )
    if report.disk_free_gb is not None:
        lines.append(f"Disk free:   {report.disk_free_gb:.2f} GiB")
    for warn in report.warnings:
        lines.append(f"Warning:     {warn}")
    return "\n".join(lines)


def register_serve_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    serve_p = subparsers.add_parser(
        "serve",
        help="Run the clean-room web console, BYO onboarding gateway, and simulator proxy.",
    )
    serve_sub = serve_p.add_subparsers(dest="serve_cmd", required=True)

    worker = serve_sub.add_parser(
        "worker", help="Connect this simulator host to an authenticated console."
    )
    worker.add_argument(
        "--pair",
        metavar="CONSOLE_URL",
        help="Pair with an HTTPS console using a prompted one-time code.",
    )

    check = serve_sub.add_parser(
        "check",
        parents=[json_parent],
        help="Probe host/container capabilities (namespaces, GPU, KVM, RAM, disk) and deploy mode.",
    )

    check.add_argument(
        "--export-report",
        action="store_true",
        help="Print a minimal JSON report for voluntary deployment feedback.",
    )

    st = serve_sub.add_parser(
        "start",
        parents=[json_parent],
        help="Start the authenticated HTTP gateway and onboarding console.",
    )
    st.add_argument(
        "--host",
        default=None,
        help="Bind host (default: 0.0.0.0 when $PORT is set, otherwise 127.0.0.1).",
    )
    st.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind port (default: $PORT or $SIMBOX_PORT or 8080).",
    )
    st.add_argument(
        "--upstream-port",
        type=int,
        default=None,
        help="Loopback port for x86sim serve (default: 8081, or 8082 on conflict).",
    )
    st.add_argument(
        "--token",
        default=None,
        help="Authentication token (overrides SIMBOX_AUTH_TOKEN).",
    )
    st.add_argument(
        "--auto-token",
        action="store_true",
        default=None,
        help="Persist an auto-generated 0o600 token under SIMBOX_HOME/deploy-token if unset.",
    )
    st.add_argument(
        "--allow-unauthenticated",
        action="store_true",
        help="Explicitly allow unauthenticated non-loopback bind (trusted private networks only).",
    )
    st.add_argument(
        "--auto-bootstrap",
        action="store_true",
        default=None,
        help="Automatically run configured first-boot installation/runtime fetch asynchronously.",
    )
    st.add_argument(
        "--auto-fetch-runtime",
        default=None,
        help="Optional Apple Simulator runtime build ID to fetch on bootstrap (e.g. 24B8117).",
    )
    st.add_argument(
        "--dev-mode",
        choices=("no-xcode",),
        default=None,
        help="Optional Mac-free simbox dev bootstrap mode.",
    )
    st.add_argument(
        "--xcode-url",
        default=None,
        help="Optional private HTTPS URL to your XcodeSystemResources.pkg or Xcode.xip.",
    )
    st.add_argument(
        "--default-device",
        default=None,
        help="Default simulator device slug (default: iphone18).",
    )
    st.add_argument(
        "--default-preset",
        default=None,
        help="Default simulator device preset (default: iphone-18-pro).",
    )
    st.add_argument(
        "--gpu",
        default=None,
        help="GPU selector for created simulators (default: auto).",
    )
    st.add_argument(
        "--trusted-proxies",
        default=None,
        help="Comma-separated trusted proxy IPs/CIDRs for X-Forwarded-For rate limiting.",
    )
    st.add_argument(
        "--max-upload-mb",
        type=int,
        default=None,
        help="Max BYO Xcode archive upload size in MiB (default: 640).",
    )


def handle_serve_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    _ = config
    if args.serve_cmd == "worker":
        from simbox.deploy.worker import run_worker

        return run_worker(paths, args.pair)
    if args.serve_cmd == "check":
        report = resolve_attr("probe_host_capabilities")(paths)
        if args.export_report:
            print_json(report.feedback_report())
        elif args.json:
            print_json({"ok": True, **report.to_dict()})
        else:
            print_output(_format_capability_report(report))
        return 0

    if args.serve_cmd == "start":
        deploy_config_cls = resolve_attr("DeployConfig")
        cfg = deploy_config_cls.from_env_and_args(
            host=args.host,
            port=args.port,
            upstream_port=args.upstream_port,
            auth_token=args.token,
            auto_token=args.auto_token,
            allow_unauthenticated=bool(args.allow_unauthenticated),
            trusted_proxies=args.trusted_proxies,
            auto_bootstrap=args.auto_bootstrap,
            auto_fetch_runtime=args.auto_fetch_runtime,
            auto_dev_mode=args.dev_mode,
            xcode_url=args.xcode_url,
            default_device=args.default_device,
            default_preset=args.default_preset,
            gpu=args.gpu,
            max_upload_mb=args.max_upload_mb,
        )
        return int(resolve_attr("run_deploy_server")(paths, cfg))

    raise SimboxError(f"Unhandled serve subcommand: {args.serve_cmd!r}")
