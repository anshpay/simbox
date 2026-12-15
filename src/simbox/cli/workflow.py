"""PEP 562 lazy CLI registration and handlers for ``build``, ``test``, ``verify``, and ``replay``."""  # noqa: E501

from __future__ import annotations

import argparse
import os
import re
import sys
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from simbox.cli.common import (
    optional_cli_path,
    parse_kv_pairs,
    print_json,
    print_output,
    require_cli_path,
    resolve_attr,
    strip_leading_double_dash,
)
from simbox.errors import FabricError, SimboxError
from simbox.paths import SimboxPaths

if TYPE_CHECKING:
    from simbox.config import SimboxConfig
    from simbox.fabric.drivers.remote_mesh import RemoteMeshClient
    from simbox.fabric.models import SimboxProjectSpec

_AUTH_ENV_VAR = "SIMBOX_AUTH_TOKEN"
_CONSOLE_ENV_VAR = "SIMBOX_CONSOLE_URL"
_ENV_VAR_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}\Z", re.ASCII)
_BUILD_BACKENDS = ("linux-x86sim", "mac-native")
_TEST_BACKENDS = ("linux-x86sim", "mac-native")
_VERIFY_BACKENDS = ("linux-x86sim", "mac-native")
_SIMULATOR_PLATFORMS = ("ios", "ipados", "watchos", "tvos", "visionos")
_BUILD_STEP_CHOICES: tuple[str, ...] = (
    "build",
    "kmp-link",
    "xcode-asset",
    "sign",
    "archive",
    "release",
)
_TEST_STEP_CHOICES: tuple[str, ...] = ("test", "xctest")


def _emit_json(payload: Any) -> None:
    try:
        print_json(payload)
    except (ValueError, TypeError) as exc:
        raise FabricError(f"Failed to serialize workflow output as JSON: {exc}") from exc


def _validate_env_name(raw: str | None, flag: str, *, allow_dash: bool = False) -> str:
    if raw is None or not raw.strip():
        raise FabricError(f"Invalid {flag}: cannot be empty")
    value = raw.strip()
    if allow_dash and value == "-":
        return value
    if not _ENV_VAR_RE.match(value):
        raise FabricError(
            f"Invalid {flag} environment variable name",
            hint=f"Pass a valid POSIX env var name to {flag} (e.g. SIMBOX_AUTH_TOKEN).",
        )
    return value


def _build_optional_remote_client(args: argparse.Namespace) -> RemoteMeshClient | None:
    raw_console = getattr(args, "console", None)
    console_url = (
        raw_console.strip()
        if isinstance(raw_console, str) and raw_console.strip()
        else os.environ.get(_CONSOLE_ENV_VAR, "").strip()
    )
    if not console_url:
        return None
    env_name = _validate_env_name(
        getattr(args, "token_env", _AUTH_ENV_VAR), "--token-env", allow_dash=True
    )
    if env_name == "-":
        if sys.stdin is None:
            raise FabricError("Cannot read bearer token from stdin: stdin is unavailable")
        token = sys.stdin.readline(512).strip()
        if not token:
            raise FabricError("Console bearer token from stdin cannot be empty")
    else:
        token = os.environ.get(env_name, "").strip()
        if not token:
            raise FabricError(
                f"Console bearer token is not set in environment variable {env_name!r}",
                hint=f"Export {env_name}=<token> or pass --token-env - to read from stdin.",
            )
    client: RemoteMeshClient = resolve_attr("RemoteMeshClient")(console_url, token)
    return client


def _load_optional_spec(raw_spec: str | None) -> tuple[SimboxProjectSpec | None, str | None]:
    if raw_spec is not None:
        spec_path = require_cli_path(raw_spec, "--spec", err_cls=FabricError)
        spec = resolve_attr("load_project_spec")(spec_path)
        try:
            spec_text = spec_path.read_text(encoding="utf-8")
        except OSError:
            spec_text = None
        return spec, spec_text
    discovered = resolve_attr("discover_project_spec")()
    if discovered is None:
        return None, None
    spec = resolve_attr("load_project_spec")(discovered)
    try:
        spec_text = discovered.read_text(encoding="utf-8")
    except OSError:
        spec_text = None
    return spec, spec_text


def _add_remote_mesh_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--console",
        default=None,
        metavar="URL",
        help=f"Optional remote mesh console URL (or set ${_CONSOLE_ENV_VAR}).",
    )
    parser.add_argument(
        "--token-env",
        default=_AUTH_ENV_VAR,
        metavar="VAR",
        help=f"Env var holding console bearer token (default: {_AUTH_ENV_VAR}; '-' for stdin).",
    )


def _add_step_runner_flags(
    parser: argparse.ArgumentParser,
    *,
    backend_choices: tuple[str, ...],
    step_choices: tuple[str, ...],
    default_step: str,
) -> None:
    parser.add_argument(
        "--step",
        choices=step_choices,
        default=default_step,
        help=f"Fabric workflow step kind (default: {default_step}).",
    )
    parser.add_argument(
        "--workspace",
        default=None,
        metavar="DIR",
        help="Local workspace root directory (default: current working directory).",
    )
    parser.add_argument(
        "--cwd",
        default=".",
        metavar="REL",
        help="Relative working directory inside workspace / worker exec_root (default: '.').",
    )
    parser.add_argument(
        "--output",
        default=None,
        metavar="REL",
        help="Relative output artifact path to store/sync via CAS after exit 0.",
    )
    parser.add_argument(
        "--output-kind",
        default=None,
        metavar="KIND",
        help=(
            "Optional explicit CAS artifact kind "
            "(app-bundle, xctestrun, apk, ipa, file, directory)."
        ),
    )
    parser.add_argument(
        "--source-rev",
        default=None,
        metavar="SHA",
        help="Expected git HEAD commit SHA prefix (7-40 hex chars) verified before execution.",
    )
    parser.add_argument(
        "--allow-dirty",
        action="store_true",
        help="Allow dirty git working tree when verifying --source-rev.",
    )
    parser.add_argument(
        "--env",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Safe build env override (repeatable; loader/proxy/secret vars rejected).",
    )
    parser.add_argument("--platform", default=None, help="Target platform constraint (e.g. ios).")
    parser.add_argument("--runtime", default=None, help="Target runtime constraint.")
    parser.add_argument("--arch", default=None, help="Required host architecture (e.g. arm64).")
    parser.add_argument("--gpu", action="store_true", help="Require GPU-capable node.")
    parser.add_argument(
        "--backend",
        action="append",
        choices=backend_choices,
        default=[],
        help=(
            "Prefer eligible backends in order (repeatable). Policy and step capabilities "
            "can select another backend. Use --node to pin placement."
        ),
    )
    parser.add_argument(
        "--label",
        action="append",
        default=[],
        metavar="LABEL",
        help="Required node label (repeatable).",
    )
    parser.add_argument("--node", default=None, metavar="ID", help="Pin a specific target node_id.")
    parser.add_argument(
        "--op-id",
        default=None,
        metavar="OP_ID",
        help="Reuse a stable remote operation ID to reattach without duplicating execution.",
    )
    parser.add_argument(
        "--enrollment-id",
        default=None,
        metavar="ID",
        help="Expected remote mesh enrollment ID when reattaching to a pinned node.",
    )
    parser.add_argument("--spec", default=None, metavar="FILE", help="Path to simbox.toml spec.")
    parser.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        metavar="SECS",
        help="Remote waiter HTTP timeout in seconds (1..300; default: 120).",
    )
    parser.add_argument(
        "--exec-timeout",
        type=float,
        default=600.0,
        metavar="SECS",
        help="Step execution timeout in seconds (1..1800; default: 600).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show policy-enforced routing plan without executing the command.",
    )
    _add_remote_mesh_flags(parser)
    parser.add_argument(
        "cmd",
        nargs=argparse.REMAINDER,
        help="Allowlisted build/test command (pass after '--', e.g. -- swift build).",
    )


def register_workflow_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    """Register top-level ``build``, ``test``, ``verify``, and ``replay`` commands."""
    build_p = subparsers.add_parser(
        "build",
        parents=[json_parent],
        allow_abbrev=False,
        help="Route and execute a hybrid local/remote build, link, sign, or archive step.",
    )
    _add_step_runner_flags(
        build_p,
        backend_choices=_BUILD_BACKENDS,
        step_choices=_BUILD_STEP_CHOICES,
        default_step="build",
    )

    test_p = subparsers.add_parser(
        "test",
        parents=[json_parent],
        allow_abbrev=False,
        help="Route and execute a hybrid local/remote test or XCTest step.",
    )
    _add_step_runner_flags(
        test_p, backend_choices=_TEST_BACKENDS, step_choices=_TEST_STEP_CHOICES, default_step="test"
    )

    verify_p = subparsers.add_parser(
        "verify",
        parents=[json_parent],
        allow_abbrev=False,
        help="Run cross-backend differential verification and capture .simtrace on divergence.",
    )
    verify_p.add_argument("--bundle-id", required=True, help="App bundle identifier to launch.")
    verify_p.add_argument(
        "--app", default=None, metavar="PATH", help="Local app bundle to install via CAS."
    )
    verify_p.add_argument(
        "--artifact-id",
        default=None,
        metavar="SHA256",
        help="Pre-stored CAS artifact_id to install instead of --app.",
    )
    verify_p.add_argument("--device", default="simbox-verify", help="Target simulator device name.")
    verify_p.add_argument(
        "--platform", default="ios", help="Apple simulator platform (default: ios)."
    )
    verify_p.add_argument(
        "--preset", default="iphone-17-pro", help="Target device preset (default: iphone-17-pro)."
    )
    verify_p.add_argument("--runtime", default=None, help="Optional target OS runtime selector.")
    verify_p.add_argument(
        "--arg",
        action="append",
        default=[],
        metavar="ARG",
        help="App launch argument (repeatable).",
    )
    verify_p.add_argument(
        "--settle",
        type=float,
        default=0.0,
        metavar="SECS",
        help="Seconds to wait after launch before screenshot (0..30; default: 0).",
    )
    verify_p.add_argument(
        "--max-diff",
        type=float,
        default=0.02,
        metavar="RATIO",
        help="Maximum allowed pixel diff ratio (0.0..1.0; default: 0.02).",
    )
    verify_p.add_argument(
        "--tolerance",
        type=int,
        default=2,
        metavar="DELTA",
        help="Per-channel 8-bit tolerance 0..255 (default: 2).",
    )
    verify_p.add_argument(
        "--baseline", default=None, metavar="NODE_ID", help="Explicit baseline node_id."
    )
    verify_p.add_argument(
        "--node",
        action="append",
        default=[],
        metavar="NODE_ID",
        help="Target node_id to include (repeatable).",
    )
    verify_p.add_argument(
        "--backend",
        action="append",
        choices=_VERIFY_BACKENDS,
        default=[],
        help=(
            "Only verify on the listed simulator backends (repeatable). "
            "Use --node to select individual nodes."
        ),
    )
    verify_p.add_argument(
        "--keep-running",
        action="store_true",
        help="Do not stop devices started during verification.",
    )
    verify_p.add_argument(
        "--trace-out",
        default=None,
        metavar="FILE",
        help="Explicit output path for the .simtrace bundle.",
    )
    verify_p.add_argument(
        "--always-trace",
        action="store_true",
        help="Write a .simtrace bundle even when differential verification passes.",
    )
    verify_p.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        metavar="SECS",
        help="Per-action timeout in seconds (1..300; default: 120).",
    )
    verify_p.add_argument("--spec", default=None, metavar="FILE", help="Path to simbox.toml spec.")
    _add_remote_mesh_flags(verify_p)

    replay_p = subparsers.add_parser(
        "replay",
        parents=[json_parent],
        allow_abbrev=False,
        help="Verify, inspect, extract, or safely re-run a tamper-evident .simtrace bundle.",
    )
    replay_p.add_argument("bundle", help="Path to the .simtrace bundle.")
    replay_p.add_argument(
        "--extract",
        default=None,
        metavar="DIR",
        help="Extract verified .simtrace contents atomically into DIR.",
    )
    replay_p.add_argument(
        "--force",
        action="store_true",
        help="Allow replacing a non-empty --extract target directory.",
    )
    replay_p.add_argument(
        "--re-run",
        action="store_true",
        help="Re-run declarative verification from verified replay metadata against live nodes.",
    )
    replay_p.add_argument(
        "--trace-out",
        default=None,
        metavar="FILE",
        help="Output path for a new .simtrace bundle if --re-run diverges.",
    )
    replay_p.add_argument(
        "--spec",
        default=None,
        metavar="FILE",
        help="Optional simbox.toml policy/node spec applied during --re-run.",
    )
    _add_remote_mesh_flags(replay_p)


def _format_step_receipt(receipt: Mapping[str, Any]) -> str:
    mode = "dry-run" if receipt.get("dry_run") else ("remote" if receipt.get("remote") else "local")
    lines = [
        f"Step:        {receipt.get('step', '-')} ({mode})",
        f"Node:        {receipt.get('node_id', '-')} ({receipt.get('backend', '-')}, "
        f"provenance={receipt.get('provenance', '-')})",
        f"Policy:      {receipt.get('policy_rule', '-')}",
        f"Status:      {'OK' if receipt.get('ok') else 'FAILED'}"
        + (f" (exit={receipt['exit_code']})" if receipt.get("exit_code") is not None else ""),
        f"Detail:      {receipt.get('detail', '-')}",
    ]
    if receipt.get("artifact_id"):
        lines.append(
            f"Artifact:    {receipt['artifact_id']} ({receipt.get('artifact_kind') or '-'})"
        )
    if receipt.get("source_rev"):
        lines.append(f"Source Rev:  {receipt['source_rev']}")
    if receipt.get("op_id"):
        lines.append(f"Op ID:       {receipt['op_id']}")
    if receipt.get("enrollment_id"):
        lines.append(f"Enrollment:  {receipt['enrollment_id']}")
    return "\n".join(lines)


def _format_verify_result(result: Mapping[str, Any]) -> str:
    lines = [
        f"Verify:      {'PASS' if result.get('ok') else 'FAIL'} "
        f"({result.get('classification', '-')})",
        f"Baseline:    {result.get('baseline_node_id') or '-'}",
        f"Summary:     {result.get('summary', '-')}",
    ]
    if result.get("artifact_id"):
        lines.append(f"Artifact:    {result['artifact_id']}")
    for run in result.get("runs") or ():
        lines.append(
            f"  - {run['node_id']} [{run['backend']}/{run['provenance']}]: "
            f"{run['status']} (stage={run['stage']}, cleanup={run['cleanup_action']})"
        )
    for diff in result.get("diffs") or ():
        rep = diff["report"]
        lines.append(
            f"  * diff {diff['pair_id']}: ratio={rep['diff_ratio']:.4f} "
            f"max_delta={rep['max_channel_delta_8bit']:.2f} passed={rep['passed']}"
        )
    if result.get("trace_path"):
        lines.append(f"Trace:       {result['trace_path']}")
    if result.get("trace_error"):
        lines.append(f"Trace Error: {result['trace_error']}")
    return "\n".join(lines)


def _format_replay_result(result: Mapping[str, Any]) -> str:
    lines = [
        f"Trace ID:       {result.get('trace_id', '-')}",
        f"Classification: {result.get('classification', '-')}",
        f"Summary:        {result.get('summary', '-')}",
        f"Runs:           {len(result.get('runs') or ())}",
        f"Diffs:          {len(result.get('diffs') or ())}",
    ]
    if result.get("extracted_to"):
        lines.append(f"Extracted to:   {result['extracted_to']}")
    for warn in result.get("warnings") or ():
        lines.append(f"Warning:        {warn}")
    if isinstance(result.get("re_run"), Mapping):
        lines.append("")
        lines.append(_format_verify_result(result["re_run"]))
    return "\n".join(lines)


def _handle_build_or_test(paths: SimboxPaths, args: argparse.Namespace) -> int:
    cmd = strip_leading_double_dash(args.cmd)
    if not cmd:
        raise FabricError(
            f"'simbox {args.command}' requires a command after '--' (e.g. -- swift build)",
            hint="Pass an allowlisted build/test command after '--'.",
        )
    env_map = parse_kv_pairs(list(args.env or ()))
    spec, _ = _load_optional_spec(args.spec)
    remote_client = _build_optional_remote_client(args)

    step_enum = resolve_attr("StepKind")(args.step)
    backend_enum = resolve_attr("BackendKind")
    preferred_backends = tuple(backend_enum(b) for b in (args.backend or ()))
    ws_root = optional_cli_path(args.workspace, "--workspace", err_cls=FabricError)

    req = resolve_attr("FabricStepRequest")(
        step=step_enum,
        command=tuple(cmd),
        cwd=args.cwd,
        workspace_root=ws_root,
        output_artifact=args.output,
        output_kind=args.output_kind,
        expected_source_rev=args.source_rev,
        allow_dirty=bool(args.allow_dirty),
        env=env_map,
        platform=args.platform,
        runtime=args.runtime,
        required_arch=args.arch,
        require_gpu=bool(args.gpu),
        preferred_backends=preferred_backends,
        required_labels=tuple(args.label or ()),
        target_node_id=args.node,
        op_id=args.op_id,
        expected_enrollment_id=args.enrollment_id,
        timeout_seconds=args.timeout,
        exec_timeout_seconds=args.exec_timeout,
        dry_run=bool(args.dry_run),
    )
    receipt = resolve_attr("run_fabric_step")(
        paths,
        req,
        spec=spec,
        remote_client=remote_client,
    )
    payload = receipt.to_dict()
    if args.json:
        _emit_json(payload)
    else:
        print_output(_format_step_receipt(payload))
    return 0 if receipt.ok else 1


def _handle_verify(paths: SimboxPaths, args: argparse.Namespace) -> int:
    spec, spec_text = _load_optional_spec(args.spec)
    remote_client = _build_optional_remote_client(args)
    backend_enum = resolve_attr("BackendKind")
    target_backends = tuple(backend_enum(b) for b in (args.backend or ()))

    plan = resolve_attr("VerifyPlan")(
        device_name=args.device,
        bundle_id=args.bundle_id,
        platform=args.platform,
        preset=args.preset,
        runtime=args.runtime,
        app_path=optional_cli_path(args.app, "--app", err_cls=FabricError),
        artifact_id=args.artifact_id,
        launch_args=tuple(args.arg or ()),
        settle_seconds=args.settle,
        max_diff_ratio=args.max_diff,
        channel_tolerance=args.tolerance,
        baseline_node_id=args.baseline,
        target_node_ids=tuple(args.node or ()),
        target_backends=target_backends,
        keep_running=bool(args.keep_running),
        trace_out=optional_cli_path(args.trace_out, "--trace-out", err_cls=FabricError),
        always_write_trace=bool(args.always_trace),
        spec_toml_text=spec_text,
        timeout_seconds=args.timeout,
    )
    result = resolve_attr("run_differential_verify")(
        paths,
        plan,
        spec=spec,
        remote_client=remote_client,
    )
    payload = result.to_dict()
    if args.json:
        _emit_json(payload)
    else:
        print_output(_format_verify_result(payload))
    return 0 if result.ok else 1


def _handle_replay(paths: SimboxPaths, args: argparse.Namespace) -> int:
    bundle_path = require_cli_path(args.bundle, "bundle", err_cls=FabricError)
    extract_dir = optional_cli_path(args.extract, "--extract", err_cls=FabricError)
    trace_out = optional_cli_path(args.trace_out, "--trace-out", err_cls=FabricError)
    remote_client = _build_optional_remote_client(args) if args.re_run else None
    spec, _ = _load_optional_spec(args.spec) if args.re_run else (None, None)
    result = resolve_attr("replay_simtrace")(
        paths,
        bundle_path,
        extract_to=extract_dir,
        force_extract=bool(args.force),
        re_run=bool(args.re_run),
        spec=spec,
        remote_client=remote_client,
        trace_out=trace_out,
    )
    if args.json:
        _emit_json(result)
    else:
        print_output(_format_replay_result(result))
    return 0 if result.get("ok") is True else 1


def _check_platform(args: argparse.Namespace) -> None:
    if args.platform is None or (args.command != "verify" and not args.backend):
        return
    platforms: tuple[str, ...] = _SIMULATOR_PLATFORMS
    if args.command != "verify" and ("mac-native" in args.backend or getattr(args, "node", None)):
        platforms += ("macos",)
    if args.platform not in platforms:
        backends = ", ".join(args.backend or _VERIFY_BACKENDS)
        hint = f"Choose a supported --platform from {', '.join(platforms)}."
        if args.command != "verify" and args.platform == "macos":
            hint = (
                "Use --backend mac-native, pin a Mac with --node, "
                "or omit --backend to allow automatic routing."
            )
        raise FabricError(
            f"Cannot {args.command} with --platform {args.platform!r} on {backends}",
            hint=hint,
        )


def handle_workflow_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    """Dispatch ``build``, ``test``, ``verify``, and ``replay`` commands."""
    _ = config
    if args.command in {"build", "test", "verify"}:
        _check_platform(args)
    if args.command in {"build", "test"}:
        return _handle_build_or_test(paths, args)
    if args.command == "verify":
        return _handle_verify(paths, args)
    if args.command == "replay":
        return _handle_replay(paths, args)
    raise SimboxError(f"Unhandled workflow command: {args.command!r}")


__all__ = ["handle_workflow_command", "register_workflow_parsers"]
