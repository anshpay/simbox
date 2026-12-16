"""PEP 562 lazy CLI registration and handler for ``simbox sweep``."""

from __future__ import annotations

import argparse
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from simbox.cli.common import (
    optional_cli_path,
    print_output,
    resolve_attr,
)
from simbox.cli.fabric_common import (
    add_remote_mesh_flags,
    build_optional_remote_client,
    emit_fabric_json,
    load_optional_spec,
)
from simbox.errors import FabricError
from simbox.paths import SimboxPaths

if TYPE_CHECKING:
    from simbox.config import SimboxConfig
    from simbox.fabric.models import SimboxProjectSpec

_BACKEND_CHOICES: tuple[str, ...] = ("mac-native", "linux-x86sim", "android")


def _sweep_backend(value: str) -> str:
    if value not in _BACKEND_CHOICES:
        raise argparse.ArgumentTypeError(
            f"{value!r} cannot run sweeps. Choose one of {', '.join(_BACKEND_CHOICES)}. "
            "UI configuration and accessibility tree capture depend on the backend."
        )
    return value


def register_sweep_parsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
    json_parent: argparse.ArgumentParser,
) -> None:
    """Register ``simbox sweep``."""
    p = subparsers.add_parser(
        "sweep",
        parents=[json_parent],
        allow_abbrev=False,
        help="Run a visual, foldable, Liquid-Glass, and accessibility matrix sweep.",
    )
    p.add_argument("--spec", default=None, metavar="PATH", help="Path to simbox.toml.")
    p.add_argument(
        "--name",
        default=None,
        help="Named [sweeps.<name>] table from simbox.toml (or custom sweep name).",
    )
    p.add_argument("--bundle-id", default=None, help="Target app bundle identifier.")
    p.add_argument(
        "--app", default=None, metavar="PATH", help="Optional local .app or Android APK path."
    )
    p.add_argument("--artifact-id", default=None, help="Optional CAS artifact ID.")
    p.add_argument(
        "--device",
        action="append",
        default=None,
        help="Device name to include in matrix (repeatable; overrides spec sweep devices).",
    )
    p.add_argument(
        "--platform",
        default=None,
        help="Fallback platform for devices not declared in simbox.toml (default: ios).",
    )
    p.add_argument(
        "--preset",
        default=None,
        help="Fallback preset for undeclared devices (Android uses the default AVD profile).",
    )
    p.add_argument(
        "--runtime",
        default=None,
        help=(
            "Optional target runtime selector "
            "(overrides spec-declared device runtimes when passed)."
        ),
    )
    p.add_argument(
        "--posture",
        action="append",
        default=None,
        help=(
            "Posture axis value: default, folded, unfolded, both, "
            "half-portrait, half-landscape, 0, 90, 180."
        ),
    )
    p.add_argument(
        "--appearance",
        action="append",
        default=None,
        help="Appearance axis value: light, dark, liquid-glass.",
    )
    p.add_argument(
        "--dynamic-type",
        action="append",
        default=None,
        help="Dynamic Type axis value (XS..XXXL, AX1..AX5).",
    )
    p.add_argument(
        "--locale",
        action="append",
        default=None,
        help="Locale axis value (e.g. en_US, ar_SA, ja_JP).",
    )
    p.add_argument(
        "--baselines-dir",
        default=None,
        metavar="DIR",
        help="Directory holding visual baseline PNGs (<cell_id>.png).",
    )
    p.add_argument(
        "--diff-out",
        default=None,
        metavar="DIR",
        help="Directory where diff PNGs are written on visual regressions.",
    )
    p.add_argument(
        "--update-baselines",
        action="store_true",
        help="Atomically record/update visual (and a11y) baselines instead of diffing.",
    )
    p.add_argument(
        "--allow-degraded-baselines",
        action="store_true",
        help=(
            "Permit publishing or verifying baselines even when the backend skipped "
            "unsupported UI axes."
        ),
    )
    p.add_argument(
        "--max-diff",
        type=float,
        default=None,
        help="Maximum allowed pixel diff ratio (0.0..1.0; overrides spec).",
    )
    p.add_argument(
        "--channel-tolerance",
        type=int,
        default=2,
        help="Per-channel 8-bit pixel tolerance (0..255, default: 2).",
    )
    p.add_argument(
        "--launch-budget-ms",
        type=int,
        default=None,
        help="Optional launch latency budget in milliseconds (overrides spec).",
    )
    p.add_argument(
        "--memory-budget-mb",
        type=int,
        default=None,
        help="Optional memory footprint budget in megabytes (overrides spec).",
    )
    p.add_argument(
        "--a11y",
        action="store_true",
        help="Capture and audit the accessibility tree for each matrix cell.",
    )
    p.add_argument(
        "--a11y-baselines-dir",
        default=None,
        metavar="DIR",
        help="Directory holding accessibility baseline JSON files (implies --a11y).",
    )
    p.add_argument(
        "--min-touch-target",
        type=float,
        default=44.0,
        help="Minimum interactive touch-target size in pt (default: 44.0).",
    )
    p.add_argument(
        "--strict-axes",
        action="store_true",
        help="Fail closed when a backend does not support a requested UI axis or a11y capture.",
    )
    p.add_argument(
        "--settle",
        type=float,
        default=0.0,
        help="Seconds to settle between app launch and screenshot capture (default: 0.0).",
    )
    p.add_argument(
        "--keep-running",
        action="store_true",
        help="Keep simulators booted after the sweep completes.",
    )
    p.add_argument(
        "--dry-run",
        action="store_true",
        help="Expand matrix and route cells under policy without booting or modifying devices.",
    )
    p.add_argument("--target-node", default=None, help="Pin sweep execution to a specific node_id.")
    p.add_argument(
        "--backend",
        action="append",
        type=_sweep_backend,
        choices=_BACKEND_CHOICES,
        default=[],
        help=(
            "Prefer a simulator backend (repeatable). Android lacks UI configuration "
            "and accessibility capture. Use --target-node to pin placement."
        ),
    )
    p.add_argument(
        "--label",
        action="append",
        default=[],
        help="Required node label (repeatable; e.g. gpu:amd).",
    )
    p.add_argument(
        "--html-report",
        metavar="PATH",
        help="Write an offline HTML matrix with embedded PNGs (except on dry runs).",
    )
    p.add_argument(
        "--trace-out",
        default=None,
        metavar="PATH",
        help="Write a tamper-evident .simtrace diagnostic bundle on sweep failure (or always).",
    )
    p.add_argument(
        "--always-write-trace",
        action="store_true",
        help="Write --trace-out even when all sweep cells pass.",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="Per-operation timeout in seconds (default: 120.0).",
    )
    add_remote_mesh_flags(p)
    p.add_argument(
        "launch_args",
        nargs="*",
        help="Optional app launch arguments (pass after '--').",
    )
    cast(Any, p).double_dash_tail_dest = "launch_args"


def _validate_html_report_not_input(
    html_out: Path,
    *,
    app_path: Path | None,
    spec: SimboxProjectSpec | None,
    raw_spec: str | None,
) -> None:
    try:
        target = html_out.expanduser().resolve()
    except (OSError, RuntimeError) as exc:
        raise FabricError(f"Cannot access --html-report {html_out}: {exc}") from exc

    if app_path is not None:
        try:
            resolved_app = app_path.expanduser().resolve()
        except (OSError, RuntimeError) as exc:
            raise FabricError(f"Cannot resolve --app path {app_path}: {exc}") from exc
        if target == resolved_app or target.is_relative_to(resolved_app):
            raise FabricError(
                f"--html-report cannot target or write inside --app input: {html_out}"
            )

    spec_candidates: list[Path] = []
    if spec is not None and spec.source_path:
        spec_candidates.append(Path(spec.source_path))
    if raw_spec is not None and raw_spec.strip():
        spec_candidates.append(Path(raw_spec))
    for candidate in spec_candidates:
        try:
            resolved_spec = candidate.expanduser().resolve()
        except (OSError, RuntimeError):
            continue
        if target == resolved_spec:
            raise FabricError(f"--html-report cannot overwrite --spec input: {html_out}")


def handle_sweep_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    """Handle ``simbox sweep``."""
    _ = config
    spec, spec_text = load_optional_spec(getattr(args, "spec", None), include_text=True)
    remote_client = build_optional_remote_client(args)
    backend_enum = resolve_attr("BackendKind")
    preferred_backends = tuple(backend_enum(b) for b in (args.backend or []))
    launch_args = tuple(args.launch_args or ())
    app_path = optional_cli_path(args.app, "--app", err_cls=FabricError)
    baselines_dir = optional_cli_path(args.baselines_dir, "--baselines-dir", err_cls=FabricError)
    diff_out_dir = optional_cli_path(args.diff_out, "--diff-out", err_cls=FabricError)
    a11y_baselines_dir = optional_cli_path(
        args.a11y_baselines_dir, "--a11y-baselines-dir", err_cls=FabricError
    )
    trace_out = optional_cli_path(args.trace_out, "--trace-out", err_cls=FabricError)

    cli_devices = tuple(args.device) if args.device is not None else None
    cli_postures = tuple(args.posture) if args.posture is not None else None
    cli_appearances = tuple(args.appearance) if args.appearance is not None else None
    cli_dts = tuple(args.dynamic_type) if args.dynamic_type is not None else None
    cli_locales = tuple(args.locale) if args.locale is not None else None

    cli_requested_axes: set[str] = set()
    if cli_postures is not None:
        cli_requested_axes.add("posture")
    if cli_appearances is not None:
        cli_requested_axes.add("appearance")
    if cli_dts is not None:
        cli_requested_axes.add("dynamic_type")
    if cli_locales is not None:
        cli_requested_axes.add("locale")

    use_spec_sweep = bool(
        spec is not None
        and spec.sweeps
        and (
            args.name is None
            or any(s.name == args.name for s in spec.sweeps)
            or not any((cli_devices, cli_postures, cli_appearances, cli_dts, cli_locales))
        )
    )

    if use_spec_sweep and spec is not None:
        plan = resolve_attr("sweep_plan_from_spec")(
            spec,
            args.name,
            bundle_id=args.bundle_id,
            app_path=app_path,
            artifact_id=args.artifact_id,
            devices=cli_devices,
            default_platform=args.platform,
            default_preset=args.preset,
            runtime_override=args.runtime,
            postures=cli_postures,
            appearances=cli_appearances,
            dynamic_types=cli_dts,
            locales=cli_locales,
            requested_axes=frozenset(cli_requested_axes),
            launch_args=launch_args,
            baselines_dir=baselines_dir,
            diff_out_dir=diff_out_dir,
            update_baselines=bool(args.update_baselines),
            max_diff_ratio=args.max_diff,
            channel_tolerance=int(args.channel_tolerance),
            launch_budget_ms=args.launch_budget_ms,
            memory_budget_mb=args.memory_budget_mb,
            audit_accessibility=bool(args.a11y),
            a11y_baselines_dir=a11y_baselines_dir,
            min_touch_target_pt=float(args.min_touch_target),
            strict_axes=bool(args.strict_axes),
            allow_degraded_baselines=bool(args.allow_degraded_baselines),
            settle_seconds=float(args.settle),
            keep_running=bool(args.keep_running),
            dry_run=bool(args.dry_run),
            target_node_id=args.target_node,
            preferred_backends=preferred_backends,
            required_labels=tuple(args.label or []),
            trace_out=trace_out,
            always_write_trace=bool(args.always_write_trace),
            spec_toml_text=spec_text,
            timeout_seconds=float(args.timeout),
        )
    else:
        default_platform = "ios" if args.platform is None else args.platform
        default_preset = (
            ("default" if default_platform == "android" else "iphone-18-pro")
            if args.preset is None
            else args.preset
        )
        plan = resolve_attr("SweepPlan")(
            name="default" if args.name is None else args.name,
            bundle_id=args.bundle_id,
            app_path=app_path,
            artifact_id=args.artifact_id,
            devices=() if cli_devices is None else cli_devices,
            platform=default_platform,
            preset=default_preset,
            runtime=args.runtime,
            runtime_override=args.runtime,
            postures=("default",) if cli_postures is None else cli_postures,
            appearances=("light",) if cli_appearances is None else cli_appearances,
            dynamic_types=("L",) if cli_dts is None else cli_dts,
            locales=("en_US",) if cli_locales is None else cli_locales,
            requested_axes=frozenset(cli_requested_axes),
            launch_args=launch_args,
            baselines_dir=baselines_dir,
            diff_out_dir=diff_out_dir,
            update_baselines=bool(args.update_baselines),
            max_diff_ratio=0.02 if args.max_diff is None else float(args.max_diff),
            channel_tolerance=int(args.channel_tolerance),
            launch_budget_ms=args.launch_budget_ms,
            memory_budget_mb=args.memory_budget_mb,
            audit_accessibility=bool(args.a11y),
            a11y_baselines_dir=a11y_baselines_dir,
            min_touch_target_pt=float(args.min_touch_target),
            strict_axes=bool(args.strict_axes),
            allow_degraded_baselines=bool(args.allow_degraded_baselines),
            settle_seconds=float(args.settle),
            keep_running=bool(args.keep_running),
            dry_run=bool(args.dry_run),
            target_node_id=args.target_node,
            preferred_backends=preferred_backends,
            required_labels=tuple(args.label or []),
            trace_out=trace_out,
            always_write_trace=bool(args.always_write_trace),
            spec_toml_text=spec_text,
            timeout_seconds=float(args.timeout),
        )

    if args.backend:
        from simbox.fabric.sweep import expand_sweep_matrix

        resolved_platforms = tuple(
            dict.fromkeys(cell.platform for cell in expand_sweep_matrix(plan, spec=spec))
        )
        incompatible = [
            platform
            for platform in resolved_platforms
            if not any(
                (backend == "android") == (platform == "android") for backend in args.backend
            )
        ]
        if incompatible:
            raise FabricError(
                f"Cannot sweep platform(s) {', '.join(repr(p) for p in incompatible)} "
                f"on {', '.join(args.backend)}"
            )
    html_out = optional_cli_path(args.html_report, "--html-report", err_cls=FabricError)
    if html_out is not None:
        from simbox.fabric.sweep_report import validate_sweep_html_path

        html_out = validate_sweep_html_path(html_out, plan=plan, spec=spec)
        _validate_html_report_not_input(
            html_out,
            app_path=app_path,
            spec=spec,
            raw_spec=getattr(args, "spec", None),
        )
        plan = replace(plan, include_report_images=True)

    report = resolve_attr("run_visual_sweep")(
        paths,
        plan,
        spec=spec,
        remote_client=remote_client,
    )
    if html_out is not None and not report.dry_run:
        from simbox.fabric.sweep_report import write_sweep_html_report

        try:
            written = write_sweep_html_report(report, html_out)
        except FabricError as exc:
            report = replace(report, warnings=(*report.warnings, exc.message))
        else:
            report = replace(report, html_report_path=str(written))
    if args.json:
        emit_fabric_json(report.to_dict(), domain="sweep")
    else:
        lines = [report.summary]
        for cell_res in report.cells:
            tag = "OK" if cell_res.ok else "FAIL"
            lines.append(
                f"  [{tag}] {cell_res.cell.cell_id} ({cell_res.status}) "
                f"node={cell_res.node_id or '-'} {cell_res.detail}"
            )
            if cell_res.unsupported_axes:
                lines.append(f"    unsupported_axes: {', '.join(cell_res.unsupported_axes)}")
            for warn in cell_res.warnings:
                lines.append(f"    warning: {warn}")
        for warn in report.warnings:
            lines.append(f"  warning: {warn}")
        for warn in report.cleanup_warnings:
            lines.append(f"  cleanup_warning: {warn}")
        if report.html_report_path:
            lines.append(f"  html_report_path: {report.html_report_path}")
        if report.trace_path:
            lines.append(f"  trace: {report.trace_path}")
        if report.trace_error:
            lines.append(f"  trace_error: {report.trace_error}")
        print_output("\n".join(lines))
    return 0 if report.ok else 1


__all__ = [
    "handle_sweep_command",
    "register_sweep_parsers",
]
