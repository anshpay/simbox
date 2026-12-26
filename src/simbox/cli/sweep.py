"""PEP 562 lazy CLI registration and handler for ``simbox sweep``."""

from __future__ import annotations

import argparse
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox.cli.common import emit_result, optional_cli_path, resolve_attr
from simbox.cli.fabric_common import (
    add_remote_mesh_flags,
    build_optional_remote_client,
    emit_fabric_json,
    load_optional_spec,
)
from simbox.cli.table import build_table
from simbox.errors import FabricError

if TYPE_CHECKING:
    from simbox.config import SimboxConfig
    from simbox.fabric.models import SimboxProjectSpec
    from simbox.paths import SimboxPaths

_BACKEND_CHOICES: tuple[str, ...] = ("mac-native", "linux-x86sim", "android")


def _sweep_backend(value: str) -> str:
    if value not in _BACKEND_CHOICES:
        raise argparse.ArgumentTypeError(
            f"{value!r} cannot run sweeps. Choose one of {', '.join(_BACKEND_CHOICES)}. "
            "UI configuration and accessibility tree capture depend on the backend."
        )
    return value


_SWEEP_TABLE = """
sweep +json >>launch_args | $top
  --spec <PATH> | Path to simbox.toml.
  --name | Named [sweeps.<name>] table from simbox.toml (or custom sweep name).
  --bundle-id | Target app bundle identifier.
  --app <PATH> | Optional local .app or Android APK path.
  --artifact-id | Optional CAS artifact ID.
  --device[]? | Device name to include in matrix (repeatable; overrides spec sweep devices).
  --platform | Fallback platform for devices not declared in simbox.toml (default: ios).
  --preset | Fallback preset for undeclared devices (Android uses the default AVD profile).
  --runtime | Optional target runtime selector
    | (overrides spec-declared device runtimes when passed).
  --posture[]? | Posture axis value: default, folded, unfolded, both,
    | half-portrait, half-landscape, 0, 90, 180.
  --appearance[]? | Appearance axis value: light, dark, liquid-glass.
  --dynamic-type[]? | Dynamic Type axis value (XS..XXXL, AX1..AX5).
  --locale[]? | Locale axis value (e.g. en_US, ar_SA, ja_JP).
  --baselines-dir <DIR> | Directory holding visual baseline PNGs (<cell_id>.png).
  --diff-out <DIR> | Directory where diff PNGs are written on visual regressions.
  --update-baselines! | Atomically record/update visual (and a11y) baselines instead of diffing.
  --allow-degraded-baselines! | Permit publishing or verifying baselines even when the backend
    | skipped unsupported UI axes.
  --max-diff:float | Maximum allowed pixel diff ratio (0.0..1.0; overrides spec).
  --channel-tolerance:int=2 | Per-channel 8-bit pixel tolerance (0..255, default: 2).
  --launch-budget-ms:int | Optional launch latency budget in milliseconds (overrides spec).
  --memory-budget-mb:int | Optional memory footprint budget in megabytes (overrides spec).
  --a11y! | Capture and audit the accessibility tree for each matrix cell.
  --a11y-baselines-dir <DIR> | Directory holding accessibility baseline JSON files
    | (implies --a11y).
  --min-touch-target:float=44.0 | Minimum interactive touch-target size in pt (default: 44.0).
  --strict-axes! | Fail closed when a backend does not support a requested UI axis or a11y capture.
  --settle:float=0.0 | Seconds to settle between app launch and screenshot capture (default: 0.0).
  --keep-running! | Keep simulators booted after the sweep completes.
  --dry-run! | Expand matrix and route cells under policy without booting or modifying devices.
  --target-node | Pin sweep execution to a specific node_id.
  --backend[]:backend={$backends} | Prefer a simulator backend (repeatable). Android lacks UI
    | configuration and accessibility capture. Use --target-node to pin placement.
  --label[] | Required node label (repeatable; e.g. gpu:amd).
  --html-report <PATH> | Write an offline HTML matrix with embedded PNGs (except on dry runs).
  --trace-out <PATH> | Write a tamper-evident .simtrace diagnostic bundle on sweep failure
    | (or always).
  --always-write-trace! | Write --trace-out even when all sweep cells pass.
  --timeout:float=120.0 | Per-operation timeout in seconds (default: 120.0).
  +mesh
  launch_args* | Optional app launch arguments (pass after '--').
"""


def register_sweep_parsers(
    subparsers: argparse._SubParsersAction[argparse.ArgumentParser],
    json_parent: argparse.ArgumentParser,
) -> None:
    """Register ``simbox sweep``."""
    build_table(
        subparsers,
        _SWEEP_TABLE,
        parents={"json": json_parent},
        snippets={"mesh": add_remote_mesh_flags},
        types={"backend": _sweep_backend},
        choices={"backends": _BACKEND_CHOICES},
        allow_abbrev=False,
    )


def _opt_path(raw: str | None, flag: str) -> Path | None:
    return optional_cli_path(raw, flag, err_cls=FabricError)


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

    spec_candidates = [
        *([] if spec is None or not spec.source_path else [Path(spec.source_path)]),
        *([] if raw_spec is None or not raw_spec.strip() else [Path(raw_spec)]),
    ]
    for candidate in spec_candidates:
        try:
            resolved_spec = candidate.expanduser().resolve()
        except (OSError, RuntimeError):
            continue
        if target == resolved_spec:
            raise FabricError(f"--html-report cannot overwrite --spec input: {html_out}")


def _format_sweep_report(report: Any) -> str:
    lines = [report.summary]
    for cell_res in report.cells:
        tag = "OK" if cell_res.ok else "FAIL"
        lines.append(
            f"  [{tag}] {cell_res.cell.cell_id} ({cell_res.status}) "
            f"node={cell_res.node_id or '-'} {cell_res.detail}"
        )
        if cell_res.unsupported_axes:
            lines.append(f"    unsupported_axes: {', '.join(cell_res.unsupported_axes)}")
        lines.extend(f"    warning: {warn}" for warn in cell_res.warnings)
    lines.extend(f"  warning: {warn}" for warn in report.warnings)
    lines.extend(f"  cleanup_warning: {warn}" for warn in report.cleanup_warnings)
    for label, val in (
        ("html_report_path", report.html_report_path),
        ("trace", report.trace_path),
        ("trace_error", report.trace_error),
    ):
        if val:
            lines.append(f"  {label}: {val}")
    return "\n".join(lines)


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
    preferred_backends = tuple(resolve_attr("BackendKind")(b) for b in (args.backend or []))
    app_path = _opt_path(args.app, "--app")
    baselines_dir = _opt_path(args.baselines_dir, "--baselines-dir")
    diff_out_dir = _opt_path(args.diff_out, "--diff-out")
    a11y_baselines_dir = _opt_path(args.a11y_baselines_dir, "--a11y-baselines-dir")
    trace_out = _opt_path(args.trace_out, "--trace-out")

    axes = {
        k: tuple(v) if v is not None else None
        for k, v in (
            ("device", args.device),
            ("posture", args.posture),
            ("appearance", args.appearance),
            ("dynamic_type", args.dynamic_type),
            ("locale", args.locale),
        )
    }
    requested_axes = frozenset(
        k for k in ("posture", "appearance", "dynamic_type", "locale") if axes[k] is not None
    )
    common_kw: dict[str, Any] = {
        "bundle_id": args.bundle_id,
        "app_path": app_path,
        "artifact_id": args.artifact_id,
        "runtime_override": args.runtime,
        "requested_axes": requested_axes,
        "launch_args": tuple(args.launch_args or ()),
        "baselines_dir": baselines_dir,
        "diff_out_dir": diff_out_dir,
        "update_baselines": bool(args.update_baselines),
        "channel_tolerance": int(args.channel_tolerance),
        "launch_budget_ms": args.launch_budget_ms,
        "memory_budget_mb": args.memory_budget_mb,
        "audit_accessibility": bool(args.a11y),
        "a11y_baselines_dir": a11y_baselines_dir,
        "min_touch_target_pt": float(args.min_touch_target),
        "strict_axes": bool(args.strict_axes),
        "allow_degraded_baselines": bool(args.allow_degraded_baselines),
        "settle_seconds": float(args.settle),
        "keep_running": bool(args.keep_running),
        "dry_run": bool(args.dry_run),
        "target_node_id": args.target_node,
        "preferred_backends": preferred_backends,
        "required_labels": tuple(args.label or []),
        "trace_out": trace_out,
        "always_write_trace": bool(args.always_write_trace),
        "spec_toml_text": spec_text,
        "timeout_seconds": float(args.timeout),
    }

    use_spec_sweep = bool(
        spec is not None
        and spec.sweeps
        and (
            args.name is None
            or any(s.name == args.name for s in spec.sweeps)
            or not any(axes.values())
        )
    )
    if use_spec_sweep and spec is not None:
        plan = resolve_attr("sweep_plan_from_spec")(
            spec,
            args.name,
            devices=axes["device"],
            default_platform=args.platform,
            default_preset=args.preset,
            postures=axes["posture"],
            appearances=axes["appearance"],
            dynamic_types=axes["dynamic_type"],
            locales=axes["locale"],
            max_diff_ratio=args.max_diff,
            **common_kw,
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
            devices=() if axes["device"] is None else axes["device"],
            platform=default_platform,
            preset=default_preset,
            runtime=args.runtime,
            postures=("default",) if axes["posture"] is None else axes["posture"],
            appearances=("light",) if axes["appearance"] is None else axes["appearance"],
            dynamic_types=("L",) if axes["dynamic_type"] is None else axes["dynamic_type"],
            locales=("en_US",) if axes["locale"] is None else axes["locale"],
            max_diff_ratio=0.02 if args.max_diff is None else float(args.max_diff),
            **common_kw,
        )

    if args.backend:
        from simbox.fabric.sweep import expand_sweep_matrix

        resolved_platforms = tuple(
            dict.fromkeys(cell.platform for cell in expand_sweep_matrix(plan, spec=spec))
        )
        incompatible = [
            p
            for p in resolved_platforms
            if not any((b == "android") == (p == "android") for b in args.backend)
        ]
        if incompatible:
            raise FabricError(
                f"Cannot sweep platform(s) {', '.join(repr(p) for p in incompatible)} "
                f"on {', '.join(args.backend)}"
            )
    html_out = _opt_path(args.html_report, "--html-report")
    if html_out is not None:
        from simbox.fabric.sweep_report import validate_sweep_html_path

        html_out = validate_sweep_html_path(html_out, plan=plan, spec=spec)
        _validate_html_report_not_input(
            html_out, app_path=app_path, spec=spec, raw_spec=getattr(args, "spec", None)
        )
        plan = replace(plan, include_report_images=True)

    report = resolve_attr("run_visual_sweep")(paths, plan, spec=spec, remote_client=remote_client)
    if html_out is not None and not report.dry_run:
        from simbox.fabric.sweep_report import write_sweep_html_report

        try:
            written = write_sweep_html_report(report, html_out)
        except FabricError as exc:
            report = replace(report, warnings=(*report.warnings, exc.message))
        else:
            report = replace(report, html_report_path=str(written))
    emit_result(
        args.json,
        report.to_dict,
        lambda: _format_sweep_report(report),
        output=True,
        json_emitter=lambda p: emit_fabric_json(p, domain="sweep"),
    )
    return 0 if report.ok else 1


__all__ = ["handle_sweep_command", "register_sweep_parsers"]
