"""Visual, foldable, Liquid-Glass, and accessibility matrix sweep runner for Simbox Fabric."""

from __future__ import annotations

import contextlib
import hashlib
import inspect
import json
import math
import os
import re
import tempfile
import time
import tomllib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from simbox._png import parse_and_validate_png_bytes
from simbox.core.fs import (
    MAX_PNG_FILE_BYTES,
    atomic_write_bytes,
    read_bounded_regular_bytes,
    remove_path_force,
)
from simbox.core.validate import (
    has_control_chars,
    has_surrogates,
    strict_json_loads,
    validate_finite_float,
    validate_int_range,
)
from simbox.errors import FabricError, PolicyViolationError, SimboxError
from simbox.fabric.artifacts import ArtifactStore
from simbox.fabric.cas_transfer import (
    materialize_artifact_for_install,
    resolve_app_artifact,
    validate_app_platform,
    validate_cas_artifact_id,
)
from simbox.fabric.drivers.remote_mesh import RemoteMeshClient, RemoteMeshDriver
from simbox.fabric.mesh_protocol import MeshOperationError, validate_mesh_timeout
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DivergenceKind,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    PolicyConfig,
    RouteRequirements,
    SimboxProjectSpec,
    StepKind,
    SweepAxisSpec,
    is_uuid_identifier,
    validate_fabric_slug,
)
from simbox.fabric.protocol import (
    AppTerminateCapableDriver,
    DriverRegistry,
    SimboxDriver,
    SweepCapableDriver,
    call_driver_boot_device,
    call_driver_stop_device,
    extract_verified_result_device_path,
    extract_verified_result_uuid,
    reconcile_boot_cleanup,
    reconcile_boot_ownership,
    resolve_boot_evidence,
    sanitize_detail,
    sanitize_json_data,
    sanitize_warning,
    validate_driver_bundle_id,
    validate_driver_device_name,
    validate_driver_label,
    validate_driver_launch_args,
    validate_driver_path,
    validate_driver_preset,
    validate_dynamic_type,
    validate_ui_appearance,
    validate_ui_locale,
    validate_ui_posture,
)
from simbox.fabric.router import PolicyRouter, parse_runtime_token
from simbox.fabric.runner import (
    apply_spec_policies_to_manifests,
    discover_fabric_executors,
    validate_executor_binding,
)
from simbox.fabric.simtrace import (
    SimtraceDiff,
    SimtraceReplayMetadata,
    SimtraceRun,
    create_simtrace,
    redact_sensitive_text,
)
from simbox.fabric.visual_diff import (
    DEFAULT_CHANNEL_TOLERANCE,
    DEFAULT_MAX_DIFF_RATIO,
    MAX_DIFF_PIXELS,
    VisualDiffReport,
    compare_png_bytes,
    decode_png_rgba16,
)
from simbox.native.presets import resolve_native_device_preset
from simbox.paths import SimboxPaths

MAX_SWEEP_CELLS = 64
DEFAULT_TOUCH_TARGET_MIN_PT = 44.0
DEFAULT_SWEEP_TIMEOUT_SECONDS = 120.0
MAX_A11Y_BASELINE_BYTES = 4 * 1024 * 1024  # 4 MiB
_MAX_A11Y_DEPTH = 64
_MAX_A11Y_ELEMENTS = 10_000
_MAX_A11Y_VISITS = _MAX_A11Y_ELEMENTS * 4
_A11Y_CHILD_KEYS: tuple[str, ...] = ("children", "elements", "subviews")

VALID_SWEEP_AXES: frozenset[str] = frozenset({"posture", "appearance", "dynamic_type", "locale"})

# Match topology's strict device backend pins without cross-module private imports.
_STRICT_SWEEP_BACKENDS: frozenset[BackendKind] = frozenset(
    {
        BackendKind.PHYSICAL_IOS,
        BackendKind.MAC_TART_VM,
        BackendKind.ANDROID,
    }
)
_UUID_ADDRESSED_CLEANUP_BACKENDS: frozenset[BackendKind] = frozenset(
    {
        BackendKind.LINUX_X86SIM,
        BackendKind.MAC_NATIVE,
    }
)

VALID_A11Y_VIOLATION_KINDS: frozenset[str] = frozenset(
    {
        "missing_label",
        "duplicate_label",
        "small_touch_target",
        "zero_or_clipped_frame",
        "malformed_geometry",
        "missing_baseline_element",
        "a11y_tree_truncated",
    }
)

_INTERACTIVE_ROLE_MARKERS: frozenset[str] = frozenset(
    {
        "button",
        "link",
        "textfield",
        "securetextfield",
        "searchfield",
        "switch",
        "toggle",
        "slider",
        "tab",
        "checkbox",
        "radio",
        "radiobutton",
        "menuitem",
        "stepper",
        "picker",
        "segmentedcontrol",
        "popupbutton",
        "combobox",
    }
)

_SLUG_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")
_DOUBLE_DOT_RE = re.compile(r"\.\.+")


def _slug_component(value: str) -> str:
    cleaned = _SLUG_SAFE_RE.sub("-", value.strip())
    cleaned = _DOUBLE_DOT_RE.sub(".", cleaned).lstrip("._-")
    return cleaned or "item"


def _dedupe_tuple(values: Sequence[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    out: list[str] = []
    for item in values:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return tuple(out)


def _err_text(exc: BaseException) -> str:
    if isinstance(exc, SimboxError):
        return exc.message
    return str(exc) or type(exc).__name__


def _validate_target_file_not_symlink(path: Path, label: str) -> None:
    if os.path.lexists(path):
        if path.is_symlink():
            raise FabricError(f"Refusing to access symlink for {label}: {path}")
        if path.is_dir():
            raise FabricError(f"Expected a regular file for {label}, found directory: {path}")


def _validate_dir_no_symlink(path: Path, label: str) -> None:
    if os.path.lexists(path):
        if path.is_symlink():
            raise FabricError(f"Refusing to use symlink directory for {label}: {path}")
        if not path.is_dir():
            raise FabricError(f"Expected directory for {label}, found file: {path}")


@dataclass(frozen=True)
class SweepCell:
    """Single resolved point in a visual/accessibility matrix sweep."""

    cell_id: str
    device: str
    platform: str
    preset: str
    runtime: str | None = None
    posture: str = "default"
    appearance: str = "light"
    dynamic_type: str = "L"
    locale: str = "en_US"
    preferred_backend: BackendKind | None = None

    def __post_init__(self) -> None:
        clean_id = validate_fabric_slug(self.cell_id, "SweepCell.cell_id")
        clean_dev = validate_driver_device_name(self.device)
        clean_plat = validate_fabric_slug(self.platform, "SweepCell.platform")
        if self.preferred_backend is not None and not isinstance(
            self.preferred_backend, BackendKind
        ):
            raise FabricError(
                "SweepCell.preferred_backend must be BackendKind or None, "
                f"got {type(self.preferred_backend).__name__}"
            )
        clean_preset = validate_driver_preset(
            self.preset,
            allow_oci_ref=self.preferred_backend is BackendKind.MAC_TART_VM,
        )
        clean_posture = validate_ui_posture(self.posture)
        if clean_posture == "both":
            raise FabricError(
                "SweepCell.posture must be expanded ('folded' or 'unfolded'), not 'both'"
            )
        clean_appearance = validate_ui_appearance(self.appearance)
        clean_dt = validate_dynamic_type(self.dynamic_type)
        clean_locale = validate_ui_locale(self.locale)
        object.__setattr__(self, "cell_id", clean_id)
        object.__setattr__(self, "device", clean_dev)
        object.__setattr__(self, "platform", clean_plat)
        object.__setattr__(self, "preset", clean_preset)
        object.__setattr__(self, "posture", clean_posture)
        object.__setattr__(self, "appearance", clean_appearance)
        object.__setattr__(self, "dynamic_type", clean_dt)
        object.__setattr__(self, "locale", clean_locale)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cell_id": self.cell_id,
            "device": self.device,
            "platform": self.platform,
            "preset": self.preset,
            "runtime": self.runtime,
            "posture": self.posture,
            "appearance": self.appearance,
            "dynamic_type": self.dynamic_type,
            "locale": self.locale,
            "preferred_backend": (
                self.preferred_backend.value if self.preferred_backend is not None else None
            ),
        }


@dataclass(frozen=True)
class SweepPlan:
    """Declarative visual, foldable, Liquid-Glass, and accessibility sweep plan."""

    name: str = "default"
    bundle_id: str | None = None
    app_path: Path | None = None
    artifact_id: str | None = None
    devices: tuple[str, ...] = ()
    platform: str = "ios"
    preset: str | None = None
    runtime: str | None = None
    runtime_override: str | None = None
    postures: tuple[str, ...] = ("default",)
    appearances: tuple[str, ...] = ("light",)
    dynamic_types: tuple[str, ...] = ("L",)
    locales: tuple[str, ...] = ("en_US",)
    requested_axes: frozenset[str] | None = None
    launch_args: tuple[str, ...] = ()
    baselines_dir: Path | None = None
    diff_out_dir: Path | None = None
    update_baselines: bool = False
    max_diff_ratio: float = DEFAULT_MAX_DIFF_RATIO
    channel_tolerance: int = DEFAULT_CHANNEL_TOLERANCE
    launch_budget_ms: int | None = None
    memory_budget_mb: int | None = None
    audit_accessibility: bool = False
    a11y_baselines_dir: Path | None = None
    min_touch_target_pt: float = DEFAULT_TOUCH_TARGET_MIN_PT
    strict_axes: bool = False
    allow_degraded_baselines: bool = False
    settle_seconds: float = 0.0
    keep_running: bool = False
    dry_run: bool = False
    target_node_id: str | None = None
    preferred_backends: tuple[BackendKind, ...] = ()
    required_labels: tuple[str, ...] = ()
    trace_out: Path | None = None
    always_write_trace: bool = False
    spec_toml_text: str | None = None
    timeout_seconds: float = DEFAULT_SWEEP_TIMEOUT_SECONDS
    preset_backend: BackendKind | None = field(default=None, kw_only=True)
    include_report_images: bool = field(default=False, kw_only=True)

    def __post_init__(self) -> None:
        clean_name = validate_fabric_slug(self.name, "SweepPlan.name")
        clean_bundle = (
            validate_driver_bundle_id(self.bundle_id) if self.bundle_id is not None else None
        )
        if self.app_path is not None and self.artifact_id is not None:
            raise FabricError("Specify either app_path or artifact_id for sweep, not both")
        clean_app = (
            validate_driver_path(self.app_path, "app_path") if self.app_path is not None else None
        )
        clean_aid = (
            validate_cas_artifact_id(self.artifact_id) if self.artifact_id is not None else None
        )
        clean_devices = _dedupe_tuple(tuple(validate_driver_device_name(d) for d in self.devices))
        clean_plat = validate_fabric_slug(self.platform, "SweepPlan.platform")
        clean_preset_backend: BackendKind | None = None
        if self.preset_backend is not None:
            if not isinstance(self.preset_backend, BackendKind):
                raise FabricError(
                    "SweepPlan.preset_backend must be a BackendKind or None, "
                    f"got {type(self.preset_backend).__name__}"
                )
            clean_preset_backend = self.preset_backend
        allow_plan_oci_preset = clean_preset_backend is BackendKind.MAC_TART_VM or (
            bool(self.preferred_backends)
            and all(b is BackendKind.MAC_TART_VM for b in self.preferred_backends)
        )
        fallback = "default" if clean_plat == "android" else "iphone-18-pro"
        clean_preset = validate_driver_preset(
            self.preset if self.preset is not None else fallback,
            allow_oci_ref=allow_plan_oci_preset,
        )
        clean_runtime: str | None = None
        if self.runtime is not None:
            if (
                not isinstance(self.runtime, str)
                or not self.runtime.strip()
                or has_control_chars(self.runtime)
                or has_surrogates(self.runtime)
            ):
                raise FabricError(f"Invalid SweepPlan.runtime {self.runtime!r}")
            clean_runtime = self.runtime.strip()
        clean_runtime_override: str | None = None
        if self.runtime_override is not None:
            if (
                not isinstance(self.runtime_override, str)
                or not self.runtime_override.strip()
                or has_control_chars(self.runtime_override)
                or has_surrogates(self.runtime_override)
            ):
                raise FabricError(f"Invalid SweepPlan.runtime_override {self.runtime_override!r}")
            clean_runtime_override = self.runtime_override.strip()
        if not self.postures:
            raise FabricError("SweepPlan.postures must not be empty")
        clean_postures = _dedupe_tuple(tuple(validate_ui_posture(p) for p in self.postures))
        if not self.appearances:
            raise FabricError("SweepPlan.appearances must not be empty")
        clean_appearances = _dedupe_tuple(
            tuple(validate_ui_appearance(a) for a in self.appearances)
        )
        if not self.dynamic_types:
            raise FabricError("SweepPlan.dynamic_types must not be empty")
        clean_dts = _dedupe_tuple(tuple(validate_dynamic_type(d) for d in self.dynamic_types))
        if not self.locales:
            raise FabricError("SweepPlan.locales must not be empty")
        clean_locales = _dedupe_tuple(tuple(validate_ui_locale(loc) for loc in self.locales))

        inferred_axes: set[str] = set()
        if clean_postures != ("default",):
            inferred_axes.add("posture")
        if clean_appearances != ("light",):
            inferred_axes.add("appearance")
        if clean_dts != ("L",):
            inferred_axes.add("dynamic_type")
        if clean_locales != ("en_US",):
            inferred_axes.add("locale")

        if self.requested_axes is None:
            clean_requested_axes = frozenset(inferred_axes)
        else:
            if not isinstance(self.requested_axes, (frozenset, set, tuple, list)):
                raise FabricError(
                    "SweepPlan.requested_axes must be a frozenset of axis names or None, "
                    f"got {type(self.requested_axes).__name__}"
                )
            parsed_axes: set[str] = set()
            for axis_item in self.requested_axes:
                if not isinstance(axis_item, str) or axis_item not in VALID_SWEEP_AXES:
                    allowed_axes = ", ".join(sorted(VALID_SWEEP_AXES))
                    raise FabricError(
                        f"Invalid SweepPlan.requested_axes entry {axis_item!r}; "
                        f"expected one of: {allowed_axes}"
                    )
                parsed_axes.add(axis_item)
            clean_requested_axes = frozenset(parsed_axes | inferred_axes)

        clean_args = validate_driver_launch_args(self.launch_args)
        clean_baselines = (
            validate_driver_path(self.baselines_dir, "baselines_dir")
            if self.baselines_dir is not None
            else None
        )
        clean_diff_out = (
            validate_driver_path(self.diff_out_dir, "diff_out_dir")
            if self.diff_out_dir is not None
            else None
        )
        clean_a11y_baselines = (
            validate_driver_path(self.a11y_baselines_dir, "a11y_baselines_dir")
            if self.a11y_baselines_dir is not None
            else None
        )
        clean_trace = (
            validate_driver_path(self.trace_out, "trace_out")
            if self.trace_out is not None
            else None
        )
        clean_max_diff = validate_finite_float(
            self.max_diff_ratio,
            label="SweepPlan.max_diff_ratio",
            minimum=0.0,
            maximum=1.0,
            error_cls=FabricError,
        )
        clean_tol = validate_int_range(
            self.channel_tolerance,
            label="SweepPlan.channel_tolerance",
            minimum=0,
            maximum=255,
            error_cls=FabricError,
        )
        clean_launch_budget = (
            validate_int_range(
                self.launch_budget_ms,
                label="SweepPlan.launch_budget_ms",
                minimum=1,
                error_cls=FabricError,
            )
            if self.launch_budget_ms is not None
            else None
        )
        clean_mem_budget = (
            validate_int_range(
                self.memory_budget_mb,
                label="SweepPlan.memory_budget_mb",
                minimum=1,
                error_cls=FabricError,
            )
            if self.memory_budget_mb is not None
            else None
        )
        clean_touch_min = validate_finite_float(
            self.min_touch_target_pt,
            label="SweepPlan.min_touch_target_pt",
            minimum=1.0,
            maximum=512.0,
            error_cls=FabricError,
        )
        clean_settle = validate_finite_float(
            self.settle_seconds,
            label="SweepPlan.settle_seconds",
            minimum=0.0,
            maximum=30.0,
            error_cls=FabricError,
        )
        for flag_name, flag_val in (
            ("update_baselines", self.update_baselines),
            ("audit_accessibility", self.audit_accessibility),
            ("strict_axes", self.strict_axes),
            ("allow_degraded_baselines", self.allow_degraded_baselines),
            ("keep_running", self.keep_running),
            ("dry_run", self.dry_run),
            ("always_write_trace", self.always_write_trace),
            ("include_report_images", self.include_report_images),
        ):
            if not isinstance(flag_val, bool):
                raise FabricError(f"SweepPlan.{flag_name} must be a bool")
        clean_target = (
            validate_fabric_slug(self.target_node_id, "SweepPlan.target_node_id")
            if self.target_node_id is not None
            else None
        )
        for backend in self.preferred_backends:
            if not isinstance(backend, BackendKind):
                raise FabricError(
                    f"SweepPlan.preferred_backends entries must be BackendKind, got {backend!r}"
                )
        clean_labels = tuple(validate_driver_label(lbl) for lbl in self.required_labels)
        clean_timeout = validate_mesh_timeout(
            self.timeout_seconds, field_name="SweepPlan.timeout_seconds"
        )
        if self.update_baselines and clean_baselines is None and clean_a11y_baselines is None:
            raise FabricError(
                "update_baselines=True requires baselines_dir or a11y_baselines_dir",
                hint=(
                    "Pass --baselines-dir <dir> (or --a11y-baselines-dir <dir>) "
                    "with --update-baselines."
                ),
            )
        effective_a11y = self.audit_accessibility or (clean_a11y_baselines is not None)

        object.__setattr__(self, "name", clean_name)
        object.__setattr__(self, "bundle_id", clean_bundle)
        object.__setattr__(self, "app_path", clean_app)
        object.__setattr__(self, "artifact_id", clean_aid)
        object.__setattr__(self, "devices", clean_devices)
        object.__setattr__(self, "platform", clean_plat)
        object.__setattr__(self, "preset", clean_preset)
        object.__setattr__(self, "runtime", clean_runtime)
        object.__setattr__(self, "runtime_override", clean_runtime_override)
        object.__setattr__(self, "postures", clean_postures)
        object.__setattr__(self, "appearances", clean_appearances)
        object.__setattr__(self, "dynamic_types", clean_dts)
        object.__setattr__(self, "locales", clean_locales)
        object.__setattr__(self, "requested_axes", clean_requested_axes)
        object.__setattr__(self, "launch_args", clean_args)
        object.__setattr__(self, "baselines_dir", clean_baselines)
        object.__setattr__(self, "diff_out_dir", clean_diff_out)
        object.__setattr__(self, "a11y_baselines_dir", clean_a11y_baselines)
        object.__setattr__(self, "trace_out", clean_trace)
        object.__setattr__(self, "max_diff_ratio", clean_max_diff)
        object.__setattr__(self, "channel_tolerance", clean_tol)
        object.__setattr__(self, "launch_budget_ms", clean_launch_budget)
        object.__setattr__(self, "memory_budget_mb", clean_mem_budget)
        object.__setattr__(self, "audit_accessibility", effective_a11y)
        object.__setattr__(self, "min_touch_target_pt", clean_touch_min)
        object.__setattr__(self, "settle_seconds", clean_settle)
        object.__setattr__(self, "target_node_id", clean_target)
        object.__setattr__(self, "preset_backend", clean_preset_backend)
        object.__setattr__(self, "required_labels", clean_labels)
        object.__setattr__(self, "timeout_seconds", clean_timeout)


@dataclass(frozen=True)
class A11yViolation:
    """Single accessibility audit finding on a captured element tree."""

    kind: str
    severity: str
    detail: str
    element_id: str | None = None
    role: str | None = None
    label: str | None = None
    frame: dict[str, float] | None = None

    def __post_init__(self) -> None:
        if self.kind not in VALID_A11Y_VIOLATION_KINDS:
            raise FabricError(f"Unsupported A11yViolation.kind {self.kind!r}")
        if self.severity not in ("error", "warning"):
            raise FabricError(f"Unsupported A11yViolation.severity {self.severity!r}")
        object.__setattr__(self, "detail", sanitize_detail(self.detail))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "detail": self.detail,
            "element_id": self.element_id,
            "role": self.role,
            "label": self.label,
            "frame": dict(self.frame) if self.frame is not None else None,
        }


@dataclass(frozen=True)
class A11yAuditReport:
    """Structured accessibility audit result for a single sweep cell."""

    supported: bool
    passed: bool
    element_count: int
    interactive_count: int
    violations: tuple[A11yViolation, ...] = ()
    missing_baseline_labels: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "supported": self.supported,
            "passed": self.passed,
            "element_count": self.element_count,
            "interactive_count": self.interactive_count,
            "violation_count": len(self.violations),
            "violations": [v.to_dict() for v in self.violations],
            "missing_baseline_labels": list(self.missing_baseline_labels),
            "warnings": list(self.warnings),
            "detail": self.detail,
        }


@dataclass(frozen=True)
class SweepCellResult:
    """Execution result for one cell in a visual/accessibility matrix sweep."""

    cell: SweepCell
    node_id: str | None
    backend: BackendKind | None
    provenance: HardwareProvenance | None
    ok: bool
    status: str
    duration_ms: float
    launch_ms: float | None = None
    memory_mb: float | None = None
    applied_axes: dict[str, str] = field(default_factory=dict)
    unsupported_axes: tuple[str, ...] = ()
    screenshot_sha256: str | None = None
    screenshot_png: bytes | None = field(default=None, repr=False, kw_only=True)
    baseline_png: bytes | None = field(default=None, repr=False, kw_only=True)
    baseline_path: str | None = None
    diff_png_path: str | None = None
    visual_diff: VisualDiffReport | None = None
    a11y_report: A11yAuditReport | None = None
    visual_baseline_written: bool = False
    a11y_baseline_written: bool = False
    warnings: tuple[str, ...] = ()
    detail: str = ""
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cell": self.cell.to_dict(),
            "node_id": self.node_id,
            "backend": self.backend.value if self.backend is not None else None,
            "provenance": self.provenance.value if self.provenance is not None else None,
            "ok": self.ok,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 3),
            "launch_ms": round(self.launch_ms, 3) if self.launch_ms is not None else None,
            "memory_mb": round(self.memory_mb, 3) if self.memory_mb is not None else None,
            "applied_axes": dict(self.applied_axes),
            "unsupported_axes": list(self.unsupported_axes),
            "screenshot_sha256": self.screenshot_sha256,
            "baseline_path": self.baseline_path,
            "diff_png_path": self.diff_png_path,
            "visual_diff": self.visual_diff.to_dict() if self.visual_diff is not None else None,
            "a11y_report": self.a11y_report.to_dict() if self.a11y_report is not None else None,
            "visual_baseline_written": self.visual_baseline_written,
            "a11y_baseline_written": self.a11y_baseline_written,
            "warnings": list(self.warnings),
            "detail": self.detail,
            "data": sanitize_json_data(self.data),
        }


@dataclass(frozen=True)
class SweepReport:
    """Aggregate report for a full visual/foldable/accessibility sweep run."""

    sweep_name: str
    ok: bool
    dry_run: bool
    total_cells: int
    passed_cells: int
    failed_cells: int
    planned_cells: int
    baselines_updated: int
    cells: tuple[SweepCellResult, ...]
    warnings: tuple[str, ...] = ()
    summary: str = ""
    trace_path: str | None = None
    trace_error: str | None = None
    cleanup_warnings: tuple[str, ...] = ()
    html_report_path: str | None = None
    bundle_id: str | None = None
    duration_ms: float | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "sweep_name": self.sweep_name,
            "ok": self.ok,
            "dry_run": self.dry_run,
            "total_cells": self.total_cells,
            "passed_cells": self.passed_cells,
            "failed_cells": self.failed_cells,
            "planned_cells": self.planned_cells,
            "baselines_updated": self.baselines_updated,
            "cells": [cell.to_dict() for cell in self.cells],
            "warnings": list(self.warnings),
            "summary": self.summary,
            "trace_path": self.trace_path,
            "trace_error": self.trace_error,
            "html_report_path": self.html_report_path,
            "cleanup_warnings": list(self.cleanup_warnings),
        }


def _toml_declared_sweep_axes(spec_toml_text: str | None, sweep_name: str) -> frozenset[str]:
    if not isinstance(spec_toml_text, str) or not spec_toml_text.strip():
        return frozenset()
    try:
        doc = tomllib.loads(spec_toml_text)
    except (tomllib.TOMLDecodeError, ValueError, TypeError):
        return frozenset()
    sweeps_tbl = doc.get("sweeps")
    if not isinstance(sweeps_tbl, Mapping):
        return frozenset()
    entry = sweeps_tbl.get(sweep_name)
    if not isinstance(entry, Mapping):
        return frozenset()
    declared: set[str] = set()
    if "postures" in entry:
        declared.add("posture")
    if "appearances" in entry:
        declared.add("appearance")
    if "dynamic_types" in entry:
        declared.add("dynamic_type")
    if "locales" in entry:
        declared.add("locale")
    return frozenset(declared)


def sweep_plan_from_spec(
    spec: SimboxProjectSpec,
    sweep_name: str | None = None,
    *,
    bundle_id: str | None = None,
    app_path: Path | None = None,
    artifact_id: str | None = None,
    devices: tuple[str, ...] | None = None,
    default_platform: str | None = None,
    default_preset: str | None = None,
    default_runtime: str | None = None,
    runtime_override: str | None = None,
    postures: tuple[str, ...] | None = None,
    appearances: tuple[str, ...] | None = None,
    dynamic_types: tuple[str, ...] | None = None,
    locales: tuple[str, ...] | None = None,
    requested_axes: frozenset[str] | None = None,
    launch_args: tuple[str, ...] = (),
    baselines_dir: Path | None = None,
    diff_out_dir: Path | None = None,
    update_baselines: bool = False,
    max_diff_ratio: float | None = None,
    channel_tolerance: int = DEFAULT_CHANNEL_TOLERANCE,
    launch_budget_ms: int | None = None,
    memory_budget_mb: int | None = None,
    audit_accessibility: bool = False,
    a11y_baselines_dir: Path | None = None,
    min_touch_target_pt: float = DEFAULT_TOUCH_TARGET_MIN_PT,
    strict_axes: bool = False,
    allow_degraded_baselines: bool = False,
    settle_seconds: float = 0.0,
    keep_running: bool = False,
    dry_run: bool = False,
    target_node_id: str | None = None,
    preferred_backends: tuple[BackendKind, ...] = (),
    required_labels: tuple[str, ...] = (),
    trace_out: Path | None = None,
    always_write_trace: bool = False,
    spec_toml_text: str | None = None,
    timeout_seconds: float = DEFAULT_SWEEP_TIMEOUT_SECONDS,
) -> SweepPlan:
    """Build a :class:`SweepPlan` from a ``[sweeps.<name>]`` table with optional CLI overrides.

    ``default_platform``, ``default_preset``, and ``default_runtime`` provide fallback values
    for devices not declared under ``[devices.<name>]`` in ``spec``. When ``runtime_override``
    is provided, it overrides the runtime for both spec-declared and undeclared devices.
    """
    if not isinstance(spec, SimboxProjectSpec):
        raise FabricError(f"spec must be a SimboxProjectSpec, got {type(spec).__name__}")
    if not spec.sweeps:
        raise FabricError(
            "simbox.toml does not define any [sweeps.<name>] sections",
            hint="Add a [sweeps.default] section or pass explicit --device / axis flags.",
        )

    axis_spec: SweepAxisSpec | None = None
    if sweep_name is None:
        axis_spec = spec.sweeps[0]
    else:
        clean_target = validate_fabric_slug(sweep_name, "sweep_name")
        for candidate in spec.sweeps:
            if candidate.name == clean_target:
                axis_spec = candidate
                break
        if axis_spec is None:
            known = ", ".join(s.name for s in spec.sweeps)
            raise FabricError(
                f"Sweep {clean_target!r} not found in simbox.toml",
                hint=f"Available sweeps: {known}.",
            )

    effective_devices = devices if devices else axis_spec.devices
    if not effective_devices and spec.devices:
        effective_devices = tuple(d.name for d in spec.devices)
    if not effective_devices:
        raise FabricError(
            f"Sweep {axis_spec.name!r} specifies no devices and simbox.toml defines no [devices]",
            hint="Define at least one [devices.<name>] table or list devices in the sweep.",
        )

    first_dev = next((d for d in spec.devices if d.name == effective_devices[0]), None)
    effective_platform = (
        default_platform
        if default_platform is not None
        else (first_dev.platform if first_dev is not None else "ios")
    )
    effective_preset = (
        default_preset
        if default_preset is not None
        else (first_dev.preset if first_dev is not None else None)
    )
    effective_runtime = (
        runtime_override
        if runtime_override is not None
        else (
            default_runtime
            if default_runtime is not None
            else (first_dev.runtime if first_dev is not None else None)
        )
    )

    declared_axes: set[str] = set(_toml_declared_sweep_axes(spec_toml_text, axis_spec.name))
    if postures is not None:
        declared_axes.add("posture")
    if appearances is not None:
        declared_axes.add("appearance")
    if dynamic_types is not None:
        declared_axes.add("dynamic_type")
    if locales is not None:
        declared_axes.add("locale")
    effective_requested_axes = (
        frozenset(declared_axes)
        if requested_axes is None
        else frozenset(requested_axes) | frozenset(declared_axes)
    )

    return SweepPlan(
        name=axis_spec.name,
        bundle_id=bundle_id,
        app_path=app_path,
        artifact_id=artifact_id,
        devices=effective_devices,
        platform=effective_platform,
        preset=effective_preset,
        runtime=effective_runtime,
        runtime_override=runtime_override,
        postures=axis_spec.postures if postures is None else postures,
        appearances=axis_spec.appearances if appearances is None else appearances,
        dynamic_types=axis_spec.dynamic_types if dynamic_types is None else dynamic_types,
        locales=axis_spec.locales if locales is None else locales,
        requested_axes=effective_requested_axes,
        launch_args=launch_args,
        baselines_dir=baselines_dir,
        diff_out_dir=diff_out_dir,
        update_baselines=update_baselines,
        max_diff_ratio=(axis_spec.max_diff_ratio if max_diff_ratio is None else max_diff_ratio),
        channel_tolerance=channel_tolerance,
        launch_budget_ms=(
            axis_spec.launch_budget_ms if launch_budget_ms is None else launch_budget_ms
        ),
        memory_budget_mb=(
            axis_spec.memory_budget_mb if memory_budget_mb is None else memory_budget_mb
        ),
        audit_accessibility=audit_accessibility,
        a11y_baselines_dir=a11y_baselines_dir,
        min_touch_target_pt=min_touch_target_pt,
        strict_axes=strict_axes,
        allow_degraded_baselines=allow_degraded_baselines,
        settle_seconds=settle_seconds,
        keep_running=keep_running,
        dry_run=dry_run,
        target_node_id=target_node_id,
        preferred_backends=preferred_backends,
        preset_backend=(
            first_dev.backend if default_preset is None and first_dev is not None else None
        ),
        required_labels=required_labels,
        trace_out=trace_out,
        always_write_trace=always_write_trace,
        spec_toml_text=spec_toml_text,
        timeout_seconds=timeout_seconds,
    )


def _expand_postures(postures: Sequence[str]) -> tuple[str, ...]:
    expanded: list[str] = []
    for raw in postures:
        clean = validate_ui_posture(raw)
        if clean == "both":
            for sub in ("folded", "unfolded"):
                if sub not in expanded:
                    expanded.append(sub)
        elif clean not in expanded:
            expanded.append(clean)
    return tuple(expanded)


def expand_sweep_matrix(
    plan: SweepPlan,
    *,
    spec: SimboxProjectSpec | None = None,
    max_cells: int = MAX_SWEEP_CELLS,
) -> tuple[SweepCell, ...]:
    """Deterministically expand a :class:`SweepPlan` into bounded :class:`SweepCell` entries."""
    if not isinstance(plan, SweepPlan):
        raise FabricError(f"plan must be a SweepPlan, got {type(plan).__name__}")
    cap = validate_int_range(
        max_cells,
        label="max_cells",
        minimum=1,
        maximum=MAX_SWEEP_CELLS,
        error_cls=FabricError,
    )

    device_specs: dict[str, DeviceSpec] = (
        {d.name: d for d in spec.devices} if spec is not None else {}
    )
    if plan.preset is None:
        raise FabricError("Missing resolved sweep preset")
    device_names: tuple[str, ...]
    if plan.devices:
        device_names = plan.devices
    elif spec is not None and spec.devices:
        device_names = tuple(d.name for d in spec.devices)
    else:
        device_names = ("sweep-sim",)

    postures = _expand_postures(plan.postures)
    appearances = plan.appearances
    dynamic_types = plan.dynamic_types
    locales = plan.locales

    total = len(device_names) * len(postures) * len(appearances) * len(dynamic_types) * len(locales)
    if total > cap:
        raise FabricError(
            f"Sweep matrix expands to {total} cells, exceeding the limit of {cap}",
            hint="Narrow --devices, --postures, --appearances, --dynamic-types, or --locales.",
        )

    cells: list[SweepCell] = []
    used_ids: set[str] = set()
    used_ids_ci: set[str] = set()
    for dev_name in device_names:
        dspec = device_specs.get(dev_name)
        platform = dspec.platform if dspec is not None else plan.platform
        preset = dspec.preset if dspec is not None else plan.preset
        runtime: str | None
        if plan.runtime_override is not None:
            runtime = plan.runtime_override
        elif dspec is not None:
            runtime = dspec.runtime
        else:
            runtime = plan.runtime
        tart_only_plan = bool(plan.preferred_backends) and all(
            b is BackendKind.MAC_TART_VM for b in plan.preferred_backends
        )
        preset_is_oci_source = isinstance(preset, str) and "/" in preset
        preferred_backend = (
            dspec.backend
            if dspec is not None
            else (
                BackendKind.MAC_TART_VM
                if (
                    plan.preset_backend is BackendKind.MAC_TART_VM
                    or (tart_only_plan and preset_is_oci_source)
                )
                else None
            )
        )
        for posture in postures:
            for appearance in appearances:
                for dynamic_type in dynamic_types:
                    for locale in locales:
                        base_id = (
                            f"{_slug_component(dev_name)}__{_slug_component(posture)}"
                            f"__{_slug_component(appearance)}__{_slug_component(dynamic_type)}"
                            f"__{_slug_component(locale)}"
                        )
                        if len(base_id) > 120:
                            digest = hashlib.sha256(base_id.encode("utf-8")).hexdigest()[:12]
                            base_id = f"{base_id[:106]}-{digest}"
                        cell_id = base_id
                        cell_id_ci = cell_id.casefold()
                        if cell_id in used_ids or cell_id_ci in used_ids_ci:
                            raise FabricError(
                                f"Sweep matrix produced colliding cell_id {cell_id!r} "
                                f"for device {dev_name!r}",
                                hint=(
                                    "Use distinct device names and axis values that do not "
                                    "collide when formatted as baseline cell IDs."
                                ),
                            )
                        used_ids.add(cell_id)
                        used_ids_ci.add(cell_id_ci)
                        cells.append(
                            SweepCell(
                                cell_id=cell_id,
                                device=dev_name,
                                platform=platform,
                                preset=preset,
                                runtime=runtime,
                                posture=posture,
                                appearance=appearance,
                                dynamic_type=dynamic_type,
                                locale=locale,
                                preferred_backend=preferred_backend,
                            )
                        )
    return tuple(cells)


def _normalize_role(raw_role: Any) -> str:
    if not isinstance(raw_role, str):
        return ""
    lower = raw_role.strip().lower()
    for prefix in ("xcuielementtype", "ax", "ui"):
        if lower.startswith(prefix) and len(lower) > len(prefix):
            lower = lower[len(prefix) :]
            break
    return re.sub(r"[^a-z0-9]+", "", lower)


def _as_finite_float(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        parsed = float(value)
    except OverflowError:
        return None
    if not math.isfinite(parsed):
        return None
    return parsed


def _describe_invalid_coord(value: Any) -> str:
    """Return a bounded diagnostic reason for an invalid coordinate without calling repr(value)."""
    if value is None:
        return "null value"
    if isinstance(value, bool):
        return "boolean value"
    if isinstance(value, float):
        if math.isnan(value):
            return "NaN float"
        if math.isinf(value):
            return "infinite float"
        return "invalid float"
    if isinstance(value, int):
        return "overflowing integer"
    return f"unsupported {type(value).__name__}"


def _parse_element_frame(
    raw: Mapping[str, Any], *, scale: float | None = None
) -> tuple[dict[str, float] | None, str | None]:
    """Parse element frame geometry, flagging invalid supplied coordinates as malformed.

    Supports both object frames (``{"x", "y", "width", "height"}``) and 4-element sequence
    frames (``[x, y, width, height]``, as emitted by ``x86sim snapshot --json --all``).
    Only absent ``x``/``y`` keys in object/top-level frames default to ``0.0`` when valid
    ``width`` and ``height`` are provided; any present coordinate whose value is ``None``,
    ``bool``, non-numeric, non-finite (such as ``inf`` or ``nan``), or an overflowing integer
    returns a safe error reason without formatting the raw value.
    """
    coords: dict[str, float] | None = None
    frame_obj = raw.get("frame")
    if frame_obj is not None:
        if isinstance(frame_obj, Mapping):
            parsed_coords: dict[str, float] = {}
            for k in ("x", "y", "width", "height"):
                if k in frame_obj:
                    val = frame_obj[k]
                    parsed = _as_finite_float(val)
                    if parsed is None:
                        return (
                            None,
                            f"invalid frame.{k} coordinate ({_describe_invalid_coord(val)})",
                        )
                    parsed_coords[k] = parsed
            if "width" in parsed_coords and "height" in parsed_coords:
                parsed_coords.setdefault("x", 0.0)
                parsed_coords.setdefault("y", 0.0)
                coords = parsed_coords
            elif parsed_coords:
                missing = [k for k in ("width", "height") if k not in parsed_coords]
                return None, f"incomplete frame geometry (missing {', '.join(missing)})"
        elif isinstance(frame_obj, Sequence) and not isinstance(frame_obj, (str, bytes, bytearray)):
            if len(frame_obj) != 4:
                return (
                    None,
                    "frame list must contain 4 coordinates [x, y, width, height], "
                    f"got {len(frame_obj)}",
                )
            seq_coords: dict[str, float] = {}
            for idx, k in enumerate(("x", "y", "width", "height")):
                val = frame_obj[idx]
                parsed = _as_finite_float(val)
                if parsed is None:
                    return (
                        None,
                        f"invalid frame[{idx}] ({k}) coordinate ({_describe_invalid_coord(val)})",
                    )
                seq_coords[k] = parsed
            coords = seq_coords
        else:
            return (
                None,
                f"frame must be an object or 4-element list, got {type(frame_obj).__name__}",
            )
    if coords is None:
        top_coords: dict[str, float] = {}
        for k in ("x", "y", "width", "height"):
            if k in raw:
                val = raw[k]
                parsed = _as_finite_float(val)
                if parsed is None:
                    return None, f"invalid {k} coordinate ({_describe_invalid_coord(val)})"
                top_coords[k] = parsed
        if "width" in top_coords and "height" in top_coords:
            top_coords.setdefault("x", 0.0)
            top_coords.setdefault("y", 0.0)
            coords = top_coords
        elif top_coords:
            missing = [k for k in ("width", "height") if k not in top_coords]
            return None, f"incomplete frame geometry (missing {', '.join(missing)})"
    if coords is None:
        return None, None
    if scale is not None:
        scaled = {k: v / scale for k, v in coords.items()}
        if not all(math.isfinite(v) for v in scaled.values()):
            return None, "scaled frame coordinates are non-finite"
        return scaled, None
    return coords, None


def _extract_frame(
    raw: Mapping[str, Any], *, scale: float | None = None
) -> dict[str, float] | None:
    coords, _err = _parse_element_frame(raw, scale=scale)
    return coords


def _flatten_a11y_elements(raw_tree: Any) -> tuple[list[dict[str, Any]], bool]:
    """Flatten either a list of elements or a nested UI tree with strict depth/count caps.

    Strips nested child container links (``children``, ``elements``, ``subviews``) from every
    emitted element dict so re-loading and flattening a saved baseline visits each element once.
    Returns ``(elements, truncated)`` where ``truncated`` is ``True`` only when the tree
    contains strictly more than ``_MAX_A11Y_ELEMENTS`` elements (or exceeds the node visit cap).
    """
    out: list[dict[str, Any]] = []
    truncated = False
    visits = 0

    def _visit(node: Any, depth: int) -> None:
        nonlocal truncated, visits
        if truncated:
            return
        if depth > _MAX_A11Y_DEPTH:
            raise FabricError(
                f"Accessibility tree exceeds maximum nesting depth of {_MAX_A11Y_DEPTH}"
            )
        visits += 1
        if visits > _MAX_A11Y_VISITS:
            truncated = True
            return
        if isinstance(node, Mapping):
            is_container_only = "elements" in node and not any(
                k in node for k in ("role", "type", "label", "title", "identifier")
            )
            if not is_container_only:
                if len(out) >= _MAX_A11Y_ELEMENTS:
                    truncated = True
                    return
                out.append({k: v for k, v in node.items() if k not in _A11Y_CHILD_KEYS})
            for child_key in _A11Y_CHILD_KEYS:
                children = node.get(child_key)
                if isinstance(children, Sequence) and not isinstance(children, (str, bytes)):
                    for child in children:
                        _visit(child, depth + 1)
                        if truncated:
                            return
        elif isinstance(node, Sequence) and not isinstance(node, (str, bytes)):
            for item in node:
                _visit(item, depth + 1)
                if truncated:
                    return

    _visit(raw_tree, 0)
    return out, truncated


def _element_label(elem: Mapping[str, Any]) -> str:
    for key in ("label", "accessibilityLabel", "title", "text", "name"):
        val = elem.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _element_identifier(elem: Mapping[str, Any]) -> str | None:
    for key in ("identifier", "accessibilityIdentifier", "id", "uid"):
        val = elem.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _is_interactive_element(elem: Mapping[str, Any], norm_role: str) -> bool:
    if elem.get("interactive") is True or elem.get("clickable") is True:
        return True
    if elem.get("interactive") is False:
        return False
    return norm_role in _INTERACTIVE_ROLE_MARKERS


def audit_accessibility_tree(
    elements: Any,
    *,
    baseline_elements: Any = None,
    min_touch_target_pt: float = DEFAULT_TOUCH_TARGET_MIN_PT,
    viewport: tuple[float, float] | None = None,
    frame_units: str = "points",
    pixel_scale: float | None = None,
) -> A11yAuditReport:
    """Audit a captured accessibility tree for labels, touch targets, clipping, and regressions.

    When ``frame_units == "pixels"`` and ``pixel_scale`` is given, element frames are normalized
    into points (divided by ``pixel_scale``) before comparing against a point-space ``viewport``
    and ``min_touch_target_pt``. When ``frame_units == "pixels"`` and ``pixel_scale`` is ``None``,
    frames and ``viewport`` are compared in raw pixels and the point-based touch-target size check
    is skipped with a warning. When ``frame_units == "points"`` (default), frames remain unscaled.
    """
    min_pt = validate_finite_float(
        min_touch_target_pt,
        label="min_touch_target_pt",
        minimum=1.0,
        maximum=512.0,
        error_cls=FabricError,
    )
    if not isinstance(frame_units, str) or frame_units.strip().lower() not in ("points", "pixels"):
        raise FabricError(f"Invalid frame_units {frame_units!r}; expected 'points' or 'pixels'")
    clean_units = frame_units.strip().lower()
    clean_scale: float | None = None
    if pixel_scale is not None:
        clean_scale = validate_finite_float(
            pixel_scale,
            label="pixel_scale",
            minimum=1e-6,
            error_cls=FabricError,
        )
    frame_scale = clean_scale if clean_units == "pixels" else None
    check_touch_targets = not (clean_units == "pixels" and clean_scale is None)
    audit_warnings: list[str] = []
    if not check_touch_targets:
        audit_warnings.append(
            sanitize_warning(
                f"Skipped minimum touch-target size check ({min_pt:.1f} pt): "
                "accessibility frames are reported in pixels without a pixel scale."
            )
        )
    vp: tuple[float, float] | None = None
    if viewport is not None:
        vw = validate_finite_float(
            viewport[0], label="viewport.width", minimum=1.0, error_cls=FabricError
        )
        vh = validate_finite_float(
            viewport[1], label="viewport.height", minimum=1.0, error_cls=FabricError
        )
        vp = (vw, vh)

    flat, tree_truncated = _flatten_a11y_elements(elements)
    violations: list[A11yViolation] = []
    if tree_truncated:
        violations.append(
            A11yViolation(
                kind="a11y_tree_truncated",
                severity="error",
                element_id=None,
                role=None,
                label=None,
                detail=(
                    f"Accessibility tree exceeded maximum element limit of {_MAX_A11Y_ELEMENTS} "
                    "and was truncated."
                ),
            )
        )
    interactive_count = 0
    seen_interactive_labels: dict[tuple[str, str], list[str | None]] = {}
    current_interactive_keys: set[str] = set()

    for idx, elem in enumerate(flat):
        hidden = elem.get("hidden") is True or elem.get("visible") is False
        enabled = elem.get("enabled") is not False
        raw_role = elem.get("role") or elem.get("type") or ""
        role_str = str(raw_role).strip() if isinstance(raw_role, str) else ""
        norm_role = _normalize_role(role_str)
        label = _element_label(elem)
        elem_id = _element_identifier(elem)
        frame, frame_error = _parse_element_frame(elem, scale=frame_scale)

        if hidden:
            continue

        interactive = _is_interactive_element(elem, norm_role)
        if not interactive:
            continue

        interactive_count += 1
        if label:
            current_interactive_keys.add(f"{norm_role or 'interactive'}:{label}")
        elif elem_id:
            current_interactive_keys.add(f"{norm_role or 'interactive'}#{elem_id}")

        if enabled and not label:
            violations.append(
                A11yViolation(
                    kind="missing_label",
                    severity="error",
                    element_id=elem_id or f"element[{idx}]",
                    role=role_str or norm_role or "interactive",
                    label=None,
                    frame=frame,
                    detail=(
                        f"Interactive element {elem_id or f'element[{idx}]'} "
                        f"(role={role_str or norm_role or 'unknown'}) "
                        "has no spoken accessibility label."
                    ),
                )
            )
        elif enabled and label:
            seen_interactive_labels.setdefault((norm_role or "interactive", label), []).append(
                elem_id
            )

        if enabled and frame_error is not None:
            tag = label or elem_id or f"#{idx}"
            violations.append(
                A11yViolation(
                    kind="malformed_geometry",
                    severity="error",
                    element_id=elem_id or f"element[{idx}]",
                    role=role_str or norm_role or "interactive",
                    label=label or None,
                    frame=None,
                    detail=f"Interactive element {tag} has malformed geometry: {frame_error}.",
                )
            )
        elif enabled and frame is not None:
            w, h, x, y = frame["width"], frame["height"], frame["x"], frame["y"]
            tag = label or elem_id or f"#{idx}"
            if w <= 0.0 or h <= 0.0:
                violations.append(
                    A11yViolation(
                        kind="zero_or_clipped_frame",
                        severity="error",
                        element_id=elem_id or f"element[{idx}]",
                        role=role_str or norm_role or "interactive",
                        label=label or None,
                        frame=frame,
                        detail=(
                            f"Interactive element {tag} has non-positive frame ({w:.1f}x{h:.1f})."
                        ),
                    )
                )
            else:
                if vp is not None:
                    vw, vh = vp
                    if x + w <= 0.0 or y + h <= 0.0 or x >= vw or y >= vh:
                        violations.append(
                            A11yViolation(
                                kind="zero_or_clipped_frame",
                                severity="error",
                                element_id=elem_id or f"element[{idx}]",
                                role=role_str or norm_role or "interactive",
                                label=label or None,
                                frame=frame,
                                detail=(
                                    f"Interactive element {tag} at ({x:.1f},{y:.1f} "
                                    f"{w:.1f}x{h:.1f}) is clipped outside viewport "
                                    f"({vw:.1f}x{vh:.1f})."
                                ),
                            )
                        )
                if check_touch_targets and (w < min_pt or h < min_pt):
                    violations.append(
                        A11yViolation(
                            kind="small_touch_target",
                            severity="error",
                            element_id=elem_id or f"element[{idx}]",
                            role=role_str or norm_role or "interactive",
                            label=label or None,
                            frame=frame,
                            detail=(
                                f"Interactive element {tag} touch target {w:.1f}x{h:.1f} pt "
                                f"is smaller than minimum {min_pt:.1f}x{min_pt:.1f} pt."
                            ),
                        )
                    )

    for (role_key, label_key), ids in sorted(seen_interactive_labels.items()):
        if len(ids) > 1 and (any(item is None for item in ids) or len(set(ids)) < len(ids)):
            violations.append(
                A11yViolation(
                    kind="duplicate_label",
                    severity="warning",
                    element_id=None,
                    role=role_key,
                    label=label_key,
                    detail=(
                        f"{len(ids)} interactive {role_key!r} elements share label {label_key!r} "
                        "without distinct accessibility identifiers."
                    ),
                )
            )

    missing_baseline: list[str] = []
    base_truncated = False
    if baseline_elements is not None:
        base_flat, base_truncated = _flatten_a11y_elements(baseline_elements)
        if base_truncated:
            violations.append(
                A11yViolation(
                    kind="a11y_tree_truncated",
                    severity="error",
                    element_id=None,
                    role=None,
                    label=None,
                    detail=(
                        "Baseline accessibility tree exceeded maximum element limit of "
                        f"{_MAX_A11Y_ELEMENTS} and was truncated."
                    ),
                )
            )
        baseline_keys: set[str] = set()
        for elem in base_flat:
            if elem.get("hidden") is True or elem.get("visible") is False:
                continue
            raw_role = elem.get("role") or elem.get("type") or ""
            norm_role = _normalize_role(raw_role if isinstance(raw_role, str) else "")
            if not _is_interactive_element(elem, norm_role):
                continue
            label = _element_label(elem)
            elem_id = _element_identifier(elem)
            if label:
                baseline_keys.add(f"{norm_role or 'interactive'}:{label}")
            elif elem_id:
                baseline_keys.add(f"{norm_role or 'interactive'}#{elem_id}")
        for key in sorted(baseline_keys - current_interactive_keys):
            missing_baseline.append(key)
            violations.append(
                A11yViolation(
                    kind="missing_baseline_element",
                    severity="error",
                    element_id=None,
                    role=None,
                    label=key,
                    detail=f"Baseline interactive element {key!r} is missing from current tree.",
                )
            )

    error_count = sum(1 for v in violations if v.severity == "error")
    passed = error_count == 0
    trunc_note = " (truncated)" if (tree_truncated or base_truncated) else ""
    detail = (
        f"Audited {len(flat)} elements ({interactive_count} interactive){trunc_note}: "
        f"{error_count} error(s), {len(violations) - error_count} warning(s)."
    )
    return A11yAuditReport(
        supported=True,
        passed=passed,
        element_count=len(flat),
        interactive_count=interactive_count,
        violations=tuple(violations),
        missing_baseline_labels=tuple(missing_baseline),
        warnings=tuple(audit_warnings),
        detail=detail,
    )


def _reconcile_sweep_boot_ownership(
    driver: SimboxDriver,
    *,
    boot_res: DriverActionResult | None,
    boot_exc: BaseException | None,
    created_by_ensure: bool,
) -> tuple[bool, bool, bool, bool]:
    """Reconcile boot ownership using the shared authoritative driver transition ledger."""
    return reconcile_boot_ownership(
        driver,
        boot_res=boot_res,
        boot_exc=boot_exc,
        created_by_ensure=created_by_ensure,
    )


def _effective_requested_axes(plan: SweepPlan) -> frozenset[str]:
    return plan.requested_axes if plan.requested_axes is not None else frozenset()


def _requested_axis_names(cell: SweepCell, requested_axes: frozenset[str]) -> tuple[str, ...]:
    names: list[str] = []
    if "posture" in requested_axes:
        names.append(f"posture={cell.posture}")
    if "appearance" in requested_axes:
        names.append(f"appearance={cell.appearance}")
    if "dynamic_type" in requested_axes:
        names.append(f"dynamic_type={cell.dynamic_type}")
    if "locale" in requested_axes:
        names.append(f"locale={cell.locale}")
    return tuple(names)


def _parse_positive_finite_float(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        parsed = float(value)
    except OverflowError:
        return None
    if not math.isfinite(parsed) or parsed <= 0.0:
        return None
    return parsed


def _extract_viewport_points(data: Mapping[str, Any]) -> tuple[float, float] | None:
    raw = data.get("viewport_points")
    if isinstance(raw, Mapping):
        w = _parse_positive_finite_float(raw.get("width"))
        h = _parse_positive_finite_float(raw.get("height"))
        if w is not None and h is not None and w >= 1.0 and h >= 1.0:
            return (w, h)
    elif isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)) and len(raw) == 2:
        w = _parse_positive_finite_float(raw[0])
        h = _parse_positive_finite_float(raw[1])
        if w is not None and h is not None and w >= 1.0 and h >= 1.0:
            return (w, h)
    return None


def _extract_pixel_scale(data: Mapping[str, Any]) -> float | None:
    for key in ("scale", "pixel_scale"):
        scale = _parse_positive_finite_float(data.get(key))
        if scale is not None and scale >= 1e-6:
            return scale
    return None


def _parse_resolution_dims(resolution: str) -> tuple[int, int] | None:
    parts = resolution.lower().split("x", 1)
    if len(parts) != 2:
        return None
    try:
        w = int(parts[0].strip())
        h = int(parts[1].strip())
    except ValueError:
        return None
    if w > 0 and h > 0:
        return (w, h)
    return None


def _resolve_a11y_viewport(
    *,
    cell: SweepCell,
    shot_dims: tuple[int, int],
    shot_data: Mapping[str, Any],
    a11y_data: Mapping[str, Any],
) -> tuple[tuple[float, float] | None, str, float | None]:
    """Resolve ``(viewport, frame_units, pixel_scale)`` in one consistent coordinate space.

    - ``frame_units == "pixels"`` with explicit ``scale``/``pixel_scale``: normalize both frames
      and PNG viewport into points via ``scale``.
    - ``frame_units == "pixels"`` without ``scale``: compare frames against raw PNG pixel
      dimensions and leave ``pixel_scale=None`` so point-based touch-target checks are skipped.
    - Default (``"points"``): keep frames unscaled in points and resolve the point-space viewport
      from ``viewport_points``, ``scale``/``pixel_scale``, or an exact preset resolution match.
    """
    shot_w, shot_h = shot_dims
    raw_units = a11y_data.get("frame_units")
    is_pixel_frames = isinstance(raw_units, str) and raw_units.strip().lower() == "pixels"

    explicit_scale: float | None = None
    for source in (a11y_data, shot_data):
        explicit_scale = _extract_pixel_scale(source)
        if explicit_scale is not None:
            break

    explicit_vp_points: tuple[float, float] | None = None
    for source in (a11y_data, shot_data):
        explicit_vp_points = _extract_viewport_points(source)
        if explicit_vp_points is not None:
            break

    if is_pixel_frames:
        if explicit_scale is not None:
            if explicit_vp_points is not None:
                return (explicit_vp_points, "pixels", explicit_scale)
            vw = shot_w / explicit_scale
            vh = shot_h / explicit_scale
            if math.isfinite(vw) and math.isfinite(vh) and vw >= 1.0 and vh >= 1.0:
                return ((vw, vh), "pixels", explicit_scale)
            return (None, "pixels", explicit_scale)
        return ((float(shot_w), float(shot_h)), "pixels", None)

    if explicit_vp_points is not None:
        return (explicit_vp_points, "points", None)

    if explicit_scale is not None:
        vw = shot_w / explicit_scale
        vh = shot_h / explicit_scale
        if math.isfinite(vw) and math.isfinite(vh) and vw >= 1.0 and vh >= 1.0:
            return ((vw, vh), "points", None)

    preset = resolve_native_device_preset(cell.preset)
    if preset is not None and preset.scale >= 1:
        preset_dims = _parse_resolution_dims(preset.resolution)
        if preset_dims is not None and (
            shot_dims == preset_dims or shot_dims == (preset_dims[1], preset_dims[0])
        ):
            return ((shot_w / float(preset.scale), shot_h / float(preset.scale)), "points", None)

    return (None, "points", None)


def _extract_optional_memory_mb(data: Mapping[str, Any]) -> float | None:
    raw = data.get("memory_mb")
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        val = float(raw)
        if val >= 0.0:
            return val
    return None


def _elapsed_ms(start_monotonic: float) -> float:
    return max(0.0, (time.monotonic() - start_monotonic) * 1000.0)


def _extract_android_boot_serial(
    boot_res: DriverActionResult | None,
    boot_exc: BaseException | None = None,
) -> str | None:
    candidates: list[Mapping[str, Any]] = []
    if boot_res is not None:
        candidates.append(boot_res.data)
        nested = boot_res.data.get("boot_transition")
        if isinstance(nested, Mapping):
            candidates.append(nested)
    if boot_exc is not None:
        exc_trans = getattr(boot_exc, "boot_transition", None)
        if isinstance(exc_trans, Mapping):
            candidates.append(exc_trans)
    for rec in candidates:
        raw = rec.get("serial")
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return None


def _setup_device_group(
    *,
    plan: SweepPlan,
    manifest: NodeCapabilityManifest,
    driver: SimboxDriver,
    first_cell: SweepCell,
    resolved_artifact_id: str | None,
    store: ArtifactStore,
    tmp_root: Path,
    booted_by_sweep: dict[tuple[str, str], tuple[SimboxDriver, str, bool, str | None]],
    workload_targets: dict[tuple[str, str], str] | None = None,
) -> str | None:
    """Ensure, boot, and optionally install the app once for a ``(node_id, device)`` group."""
    node_id = manifest.node_id
    dev_name = first_cell.device
    dev_spec = DeviceSpec(
        name=dev_name,
        platform=first_cell.platform,
        preset=first_cell.preset,
        runtime=first_cell.runtime,
        backend=manifest.backend,
    )

    # 1. Ensure device
    created_by_ensure = False
    ensured_uuid: str | None = None
    ensured_device_path: str | None = None
    try:
        ens_res = driver.ensure_device(dev_spec)
        if not ens_res.ok:
            return ens_res.detail or f"ensure_device failed for {dev_name!r} on {node_id}"
        created_by_ensure = ens_res.data.get("created") is True
        ensured_uuid = extract_verified_result_uuid(ens_res)
        ensured_device_path = extract_verified_result_device_path(ens_res)
    except (SimboxError, OSError, ValueError) as exc:
        return _err_text(exc)

    # 2. Boot device and record cleanup ownership
    if hasattr(driver, "last_boot_transition"):
        driver_any: Any = driver
        with contextlib.suppress(AttributeError, TypeError):
            driver_any.last_boot_transition = None
    try:
        boot_res = call_driver_boot_device(
            driver,
            dev_name,
            preset=first_cell.preset,
            timeout=plan.timeout_seconds if isinstance(driver, RemoteMeshDriver) else None,
            expected_uuid=ensured_uuid,
            expected_device_path=ensured_device_path,
        )
    except BaseException as boot_exc:
        started, _, _, _, verified_uuid = reconcile_boot_cleanup(
            driver,
            ensure_res=ens_res,
            boot_res=None,
            boot_exc=boot_exc,
            created_by_ensure=created_by_ensure,
        )
        if started:
            stop_target = verified_uuid or dev_name
            boot_serial = _extract_android_boot_serial(None, boot_exc)
            booted_by_sweep[(node_id, dev_name)] = (
                driver,
                stop_target,
                verified_uuid is not None,
                boot_serial,
            )
        if isinstance(boot_exc, (SimboxError, OSError, ValueError)):
            return _err_text(boot_exc)
        raise

    evidence = resolve_boot_evidence(
        driver,
        boot_res=boot_res,
        ensure_res=ens_res,
        created_by_ensure=created_by_ensure,
        expected_uuid=ensured_uuid,
    )
    started, _, boot_uncertain, _ = evidence.ownership
    verified_uuid = evidence.verified_uuid
    if boot_uncertain:
        extra_detail = f" ({boot_res.detail})" if (not boot_res.ok and boot_res.detail) else ""
        return (
            f"boot_device reported uncertain or conflicting identity for "
            f"{dev_name!r} on {node_id}{extra_detail}"
        )
    if started:
        stop_target = verified_uuid or dev_name
        boot_serial = _extract_android_boot_serial(boot_res)
        booted_by_sweep[(node_id, dev_name)] = (
            driver,
            stop_target,
            verified_uuid is not None,
            boot_serial,
        )
    if evidence.unready:
        return "The simulator did not reach home."
    if not boot_res.ok:
        return boot_res.detail or f"boot_device failed for {dev_name!r} on {node_id}"

    workload_uuid = verified_uuid or ensured_uuid
    workload_target = (
        workload_uuid
        if manifest.backend is BackendKind.MAC_NATIVE and workload_uuid is not None
        else dev_name
    )
    if workload_targets is not None:
        workload_targets[(node_id, dev_name)] = workload_target

    # 3. Install app if provided
    if resolved_artifact_id is None:
        return None
    try:
        if isinstance(driver, RemoteMeshDriver):
            inst_res = driver.install_artifact(
                workload_target,
                resolved_artifact_id,
                store=store,
                timeout=plan.timeout_seconds,
            )
        else:
            slug = f"install-{_slug_component(node_id)}-{_slug_component(dev_name)}"
            inst_dir = tmp_root / slug
            inst_dir.mkdir(parents=True, exist_ok=True)
            materialized = materialize_artifact_for_install(store, resolved_artifact_id, inst_dir)
            try:
                inst_res = driver.install_app(
                    workload_target, materialized, timeout=plan.timeout_seconds
                )
            finally:
                with contextlib.suppress(OSError):
                    remove_path_force(materialized)
        if not inst_res.ok:
            return inst_res.detail or f"install_app failed for {dev_name!r} on {node_id}"
    except (SimboxError, OSError, ValueError) as exc:
        return _err_text(exc)
    return None


def _evaluate_cell_accessibility(
    *,
    plan: SweepPlan,
    cell: SweepCell,
    manifest: NodeCapabilityManifest,
    driver: SimboxDriver,
    shot_dims: tuple[int, int],
    shot_data: Mapping[str, Any],
    cell_warnings: list[str],
    device_target: str | None = None,
) -> tuple[A11yAuditReport, str | None, tuple[Path, list[dict[str, Any]]] | None]:
    """Capture and audit the accessibility tree for one cell without mutating baselines on disk.

    Returns ``(report, failure_msg, pending_a11y_baseline)``.
    """
    effective_target = device_target or cell.device
    if isinstance(driver, SweepCapableDriver):
        try:
            a11y_res = driver.capture_accessibility_tree(
                effective_target, timeout=plan.timeout_seconds
            )
        except (SimboxError, OSError, ValueError) as exc:
            a11y_res = DriverActionResult(
                ok=False,
                action="capture_accessibility_tree",
                node_id=manifest.node_id,
                backend=manifest.backend,
                device=cell.device,
                detail=_err_text(exc),
            )
    else:
        a11y_res = DriverActionResult(
            ok=False,
            action="capture_accessibility_tree",
            node_id=manifest.node_id,
            backend=manifest.backend,
            device=cell.device,
            detail=(
                f"Driver {manifest.backend.value} does not implement capture_accessibility_tree."
            ),
            data={"supported": False},
        )

    if a11y_res.data.get("supported") is False or a11y_res.data.get("unsupported") is True:
        warn_msg = sanitize_warning(
            a11y_res.detail or "Accessibility tree capture unsupported on backend"
        )
        cell_warnings.append(warn_msg)
        must_fail = plan.strict_axes or (plan.a11y_baselines_dir is not None)
        report = A11yAuditReport(
            supported=False,
            passed=not must_fail,
            element_count=0,
            interactive_count=0,
            warnings=(warn_msg,),
            detail=warn_msg,
        )
        return (report, warn_msg if must_fail else None, None)

    if not a11y_res.ok or a11y_res.data.get("parse_failed") is True:
        err_msg = sanitize_detail(a11y_res.detail or "capture_accessibility_tree failed")
        report = A11yAuditReport(
            supported=True,
            passed=False,
            element_count=0,
            interactive_count=0,
            detail=err_msg,
        )
        return (report, err_msg, None)

    raw_elements = a11y_res.data.get("elements")
    if raw_elements is None:
        raw_elements = a11y_res.data.get("tree", [])
    a11y_base_elements: Any = None
    a11y_base_file: Path | None = None
    if plan.a11y_baselines_dir is not None:
        a11y_base_file = plan.a11y_baselines_dir / f"{cell.cell_id}.a11y.json"
        _validate_target_file_not_symlink(a11y_base_file, "accessibility baseline")
        if not plan.update_baselines:
            if not a11y_base_file.is_file():
                flat_preview, _ = _flatten_a11y_elements(raw_elements)
                err_msg = (
                    f"Missing accessibility baseline {a11y_base_file} "
                    "(run with --update-baselines to record it)."
                )
                report = A11yAuditReport(
                    supported=True,
                    passed=False,
                    element_count=len(flat_preview),
                    interactive_count=0,
                    detail=err_msg,
                )
                return (report, err_msg, None)
            raw_base_bytes = read_bounded_regular_bytes(a11y_base_file, MAX_A11Y_BASELINE_BYTES)
            try:
                parsed_base = strict_json_loads(raw_base_bytes.decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise FabricError(
                    f"Invalid JSON in a11y baseline {a11y_base_file.name}: {exc}"
                ) from exc
            a11y_base_elements = (
                parsed_base.get("elements", parsed_base)
                if isinstance(parsed_base, Mapping)
                else parsed_base
            )

    viewport, frame_units, pixel_scale = _resolve_a11y_viewport(
        cell=cell,
        shot_dims=shot_dims,
        shot_data=shot_data,
        a11y_data=a11y_res.data,
    )
    report = audit_accessibility_tree(
        raw_elements,
        baseline_elements=a11y_base_elements,
        min_touch_target_pt=plan.min_touch_target_pt,
        viewport=viewport,
        frame_units=frame_units,
        pixel_scale=pixel_scale,
    )
    for warn in report.warnings:
        if warn not in cell_warnings:
            cell_warnings.append(warn)
    if not report.passed:
        return (report, report.detail, None)

    pending_baseline: tuple[Path, list[dict[str, Any]]] | None = None
    if plan.update_baselines and a11y_base_file is not None:
        flat_elements, truncated = _flatten_a11y_elements(raw_elements)
        if not truncated:
            pending_baseline = (a11y_base_file, flat_elements)
    return (report, None, pending_baseline)


def _publish_staged_baselines(
    *,
    plan: SweepPlan,
    cell: SweepCell,
    pending_visual_baseline: tuple[Path, bytes] | None,
    pending_a11y_baseline: tuple[Path, list[dict[str, Any]]] | None,
    log_lines: list[str],
) -> tuple[bool, bool, str | None]:
    """Validate and atomically publish staged baselines.

    Returns ``(visual_written, a11y_written, error_message)`` so partial write failures preserve
    accurate baseline write accounting without escaping per-cell execution.
    """
    encoded_a11y: bytes | None = None
    try:
        if pending_visual_baseline is not None:
            _validate_target_file_not_symlink(pending_visual_baseline[0], "baseline screenshot")
        if pending_a11y_baseline is not None:
            _validate_target_file_not_symlink(pending_a11y_baseline[0], "accessibility baseline")
            # Serialize and enforce the exact read byte cap BEFORE mutating any baseline.
            try:
                serialized_a11y = (
                    json.dumps(
                        {"elements": pending_a11y_baseline[1]},
                        indent=2,
                        sort_keys=True,
                        allow_nan=False,
                    )
                    + "\n"
                )
                encoded_a11y = serialized_a11y.encode("utf-8")
            except (TypeError, ValueError, UnicodeEncodeError) as exc:
                raise FabricError(
                    f"Accessibility baseline for {cell.cell_id!r} is not JSON-serializable: {exc}"
                ) from exc
            if len(encoded_a11y) > MAX_A11Y_BASELINE_BYTES:
                raise FabricError(
                    f"Accessibility baseline for {cell.cell_id!r} exceeds maximum size "
                    f"of {MAX_A11Y_BASELINE_BYTES} bytes ({len(encoded_a11y)} bytes)."
                )
    except (SimboxError, OSError, ValueError) as exc:
        return (False, False, _err_text(exc))

    visual_written = False
    a11y_written = False
    try:
        if pending_visual_baseline is not None and plan.baselines_dir is not None:
            vis_file, vis_bytes = pending_visual_baseline
            plan.baselines_dir.mkdir(parents=True, exist_ok=True)
            atomic_write_bytes(vis_file, vis_bytes)
            visual_written = True
            log_lines.append(f"updated visual baseline {vis_file}")
        if (
            pending_a11y_baseline is not None
            and plan.a11y_baselines_dir is not None
            and encoded_a11y is not None
        ):
            a11y_file, _ = pending_a11y_baseline
            plan.a11y_baselines_dir.mkdir(parents=True, exist_ok=True)
            atomic_write_bytes(a11y_file, encoded_a11y)
            a11y_written = True
            log_lines.append(f"updated accessibility baseline {a11y_file}")
    except (SimboxError, OSError, ValueError) as exc:
        return (visual_written, a11y_written, _err_text(exc))
    return (visual_written, a11y_written, None)


def _execute_sweep_cell(
    *,
    plan: SweepPlan,
    cell: SweepCell,
    manifest: NodeCapabilityManifest,
    driver: SimboxDriver,
    bundle_id: str,
    tmp_root: Path,
    screenshots_by_cell_id: dict[str, bytes],
    baseline_shots_by_cell_id: dict[str, bytes],
    diff_pngs_by_cell_id: dict[str, bytes],
    logs_by_cell_id: dict[str, str],
    device_target: str | None = None,
) -> SweepCellResult:
    """Configure UI axes, launch, capture screenshot/a11y, and diff one sweep cell."""
    effective_target = device_target or cell.device
    cell_t0 = time.monotonic()
    cell_warnings: list[str] = []
    applied_axes: dict[str, str] = {}
    unsupported_axes: list[str] = []
    log_lines: list[str] = [
        f"cell={cell.cell_id} node={manifest.node_id} backend={manifest.backend.value}"
    ]

    # 1. Configure UI axes (strictly limited to axes explicitly requested by the plan)
    axis_failed = False
    axis_err = ""
    effective_requested_axes = _effective_requested_axes(plan)
    if effective_requested_axes:
        if isinstance(driver, SweepCapableDriver):
            try:
                ui_res = driver.configure_ui(
                    effective_target,
                    posture=cell.posture if "posture" in effective_requested_axes else None,
                    appearance=(
                        cell.appearance if "appearance" in effective_requested_axes else None
                    ),
                    dynamic_type=(
                        cell.dynamic_type if "dynamic_type" in effective_requested_axes else None
                    ),
                    locale=cell.locale if "locale" in effective_requested_axes else None,
                    timeout=plan.timeout_seconds,
                )
                raw_applied = ui_res.data.get("applied")
                if isinstance(raw_applied, Mapping):
                    for k, v in raw_applied.items():
                        applied_axes[str(k)] = str(v)
                raw_unsup = ui_res.data.get("unsupported_axes")
                if isinstance(raw_unsup, Mapping):
                    unsupported_axes.extend(f"{k}: {v}" for k, v in sorted(raw_unsup.items()))
                elif isinstance(raw_unsup, Sequence) and not isinstance(raw_unsup, (str, bytes)):
                    unsupported_axes.extend(str(item) for item in raw_unsup)
                if not ui_res.ok:
                    axis_failed = True
                    axis_err = ui_res.detail or "configure_ui failed"
                elif unsupported_axes:
                    warn_msg = sanitize_warning(
                        f"Backend {manifest.backend.value} does not support UI axes: "
                        + ", ".join(unsupported_axes)
                    )
                    cell_warnings.append(warn_msg)
                    log_lines.append(warn_msg)
            except (SimboxError, OSError, ValueError) as exc:
                axis_failed = True
                axis_err = _err_text(exc)
        else:
            unsupported_axes.extend(_requested_axis_names(cell, effective_requested_axes))
            warn_msg = sanitize_warning(
                f"Driver {manifest.backend.value} does not implement configure_ui; "
                f"unsupported axes: {', '.join(unsupported_axes)}"
            )
            cell_warnings.append(warn_msg)
            log_lines.append(warn_msg)

    has_baseline_workflow = plan.baselines_dir is not None or plan.a11y_baselines_dir is not None
    degraded_baseline_blocked = (
        bool(unsupported_axes)
        and (plan.update_baselines or has_baseline_workflow)
        and not plan.allow_degraded_baselines
    )
    if axis_failed or (unsupported_axes and plan.strict_axes) or degraded_baseline_blocked:
        if axis_failed:
            detail_msg = sanitize_detail(axis_err)
        elif plan.strict_axes:
            detail_msg = sanitize_detail(
                f"Strict mode rejected unsupported UI axes: {', '.join(unsupported_axes)}"
            )
        elif plan.update_baselines:
            detail_msg = sanitize_detail(
                "Refusing to publish baseline with unapplied UI axes: "
                + ", ".join(unsupported_axes)
                + " (pass --allow-degraded-baselines to override)"
            )
        else:
            detail_msg = sanitize_detail(
                "Refusing to verify baseline with unapplied UI axes: "
                + ", ".join(unsupported_axes)
                + " (pass --allow-degraded-baselines to override)"
            )
        log_lines.append(detail_msg)
        logs_by_cell_id[cell.cell_id] = "\n".join(log_lines)
        return SweepCellResult(
            cell=cell,
            node_id=manifest.node_id,
            backend=manifest.backend,
            provenance=manifest.provenance,
            ok=False,
            status="axis_unsupported" if not axis_failed else "failed",
            duration_ms=_elapsed_ms(cell_t0),
            applied_axes=applied_axes,
            unsupported_axes=tuple(unsupported_axes),
            warnings=tuple(cell_warnings),
            detail=detail_msg,
        )

    # 2. Terminate prior app instance when supported so each cell starts cleanly, then launch
    launch_mode = "warm"
    if isinstance(driver, AppTerminateCapableDriver):
        with contextlib.suppress(SimboxError, OSError, ValueError):
            term_res = driver.terminate_app(
                effective_target, bundle_id, timeout=min(plan.timeout_seconds, 30.0)
            )
            if term_res.ok:
                launch_mode = "cold"

    launch_ms: float | None = None
    try:
        l_t0 = time.monotonic()
        launch_res = driver.launch_app(
            effective_target,
            bundle_id,
            args=plan.launch_args,
            timeout=plan.timeout_seconds,
        )
        launch_ms = _elapsed_ms(l_t0)
    except (MeshOperationError, SimboxError, OSError, ValueError) as exc:
        detail_msg = sanitize_detail(_err_text(exc))
        log_lines.append(f"launch failed: {detail_msg}")
        logs_by_cell_id[cell.cell_id] = "\n".join(log_lines)
        return SweepCellResult(
            cell=cell,
            node_id=manifest.node_id,
            backend=manifest.backend,
            provenance=manifest.provenance,
            ok=False,
            status="failed",
            duration_ms=_elapsed_ms(cell_t0),
            applied_axes=applied_axes,
            unsupported_axes=tuple(unsupported_axes),
            warnings=tuple(cell_warnings),
            detail=detail_msg,
        )

    if not launch_res.ok:
        detail_msg = sanitize_detail(launch_res.detail or "launch_app failed")
        log_lines.append(f"launch failed: {detail_msg}")
        logs_by_cell_id[cell.cell_id] = "\n".join(log_lines)
        return SweepCellResult(
            cell=cell,
            node_id=manifest.node_id,
            backend=manifest.backend,
            provenance=manifest.provenance,
            ok=False,
            status="failed",
            duration_ms=_elapsed_ms(cell_t0),
            launch_ms=launch_ms,
            applied_axes=applied_axes,
            unsupported_axes=tuple(unsupported_axes),
            warnings=tuple(cell_warnings),
            detail=detail_msg,
        )

    memory_mb = _extract_optional_memory_mb(launch_res.data)
    if plan.settle_seconds > 0.0:
        time.sleep(plan.settle_seconds)

    # 3. Capture & decode-validate screenshot PNG
    shot_path = tmp_root / f"{cell.cell_id}.png"
    try:
        shot_res = driver.screenshot(effective_target, shot_path, timeout=plan.timeout_seconds)
        if not shot_res.ok:
            raise FabricError(shot_res.detail or "screenshot failed")
        png_bytes = read_bounded_regular_bytes(shot_path, MAX_PNG_FILE_BYTES)
        parsed_png, png_err = parse_and_validate_png_bytes(png_bytes, max_pixels=MAX_DIFF_PIXELS)
        if parsed_png is None:
            raise FabricError(
                f"Driver returned invalid PNG screenshot: {png_err or 'malformed PNG'}"
            )
        decode_png_rgba16(png_bytes, max_pixels=MAX_DIFF_PIXELS)
    except (SimboxError, OSError, ValueError) as exc:
        detail_msg = sanitize_detail(_err_text(exc))
        log_lines.append(f"screenshot failed: {detail_msg}")
        logs_by_cell_id[cell.cell_id] = "\n".join(log_lines)
        return SweepCellResult(
            cell=cell,
            node_id=manifest.node_id,
            backend=manifest.backend,
            provenance=manifest.provenance,
            ok=False,
            status="failed",
            duration_ms=_elapsed_ms(cell_t0),
            launch_ms=launch_ms,
            memory_mb=memory_mb,
            applied_axes=applied_axes,
            unsupported_axes=tuple(unsupported_axes),
            warnings=tuple(cell_warnings),
            detail=detail_msg,
        )

    shot_sha = hashlib.sha256(png_bytes).hexdigest()
    retain_images = plan.trace_out is not None or plan.include_report_images
    if retain_images:
        screenshots_by_cell_id[cell.cell_id] = png_bytes

    # 4. Compare against visual baseline or stage candidate PNG (publish deferred until step 7)
    cell_ok = True
    cell_status = "passed"
    reasons: list[str] = []
    visual_diff: VisualDiffReport | None = None
    baseline_path_str: str | None = None
    diff_png_path_str: str | None = None
    pending_visual_baseline: tuple[Path, bytes] | None = None

    if plan.baselines_dir is not None:
        baseline_file = plan.baselines_dir / f"{cell.cell_id}.png"
        baseline_path_str = str(baseline_file)
        _validate_target_file_not_symlink(baseline_file, "baseline screenshot")
        if plan.update_baselines:
            pending_visual_baseline = (baseline_file, png_bytes)
        elif not baseline_file.is_file():
            cell_ok = False
            cell_status = "failed"
            reasons.append(
                f"Missing visual baseline {baseline_file} "
                "(run with --update-baselines to record it)."
            )
        else:
            try:
                base_bytes = read_bounded_regular_bytes(baseline_file, MAX_PNG_FILE_BYTES)
                want_diff_png = (
                    plan.diff_out_dir is not None
                    or plan.trace_out is not None
                    or plan.include_report_images
                )
                visual_diff = compare_png_bytes(
                    base_bytes,
                    png_bytes,
                    max_diff_ratio=plan.max_diff_ratio,
                    channel_tolerance=plan.channel_tolerance,
                    include_diff_png=want_diff_png,
                )
            except (SimboxError, OSError, ValueError) as exc:
                cell_ok = False
                cell_status = "failed"
                reasons.append(_err_text(exc))
            else:
                if retain_images:
                    baseline_shots_by_cell_id[cell.cell_id] = base_bytes
                if visual_diff.diff_png is not None:
                    if retain_images:
                        diff_pngs_by_cell_id[cell.cell_id] = visual_diff.diff_png
                    if plan.diff_out_dir is not None and not visual_diff.passed:
                        plan.diff_out_dir.mkdir(parents=True, exist_ok=True)
                        diff_file = plan.diff_out_dir / f"{cell.cell_id}.diff.png"
                        _validate_target_file_not_symlink(diff_file, "diff PNG")
                        atomic_write_bytes(diff_file, visual_diff.diff_png)
                        diff_png_path_str = str(diff_file)
                    if not retain_images:
                        visual_diff = replace(visual_diff, diff_png=None)
                if not visual_diff.passed:
                    cell_ok = False
                    cell_status = "visual_regression"
                    reasons.append(visual_diff.reason)

    # 5. Optional accessibility tree audit (publish deferred until step 7)
    a11y_report: A11yAuditReport | None = None
    pending_a11y_baseline: tuple[Path, list[dict[str, Any]]] | None = None
    if plan.audit_accessibility:
        a11y_report, a11y_failure, pending_a11y_baseline = _evaluate_cell_accessibility(
            plan=plan,
            cell=cell,
            manifest=manifest,
            driver=driver,
            shot_dims=(parsed_png.width, parsed_png.height),
            shot_data=shot_res.data,
            cell_warnings=cell_warnings,
            device_target=effective_target,
        )
        if a11y_failure is not None:
            cell_ok = False
            if cell_status == "passed":
                cell_status = "a11y_regression"
            reasons.append(a11y_failure)

    # 6. Launch & memory budgets
    if (
        plan.launch_budget_ms is not None
        and launch_ms is not None
        and launch_ms > float(plan.launch_budget_ms)
    ):
        cell_ok = False
        if cell_status == "passed":
            cell_status = "budget_exceeded"
        reasons.append(
            f"Launch time {launch_ms:.1f} ms exceeded budget {plan.launch_budget_ms} ms."
        )
    if plan.memory_budget_mb is not None:
        if memory_mb is None:
            cell_ok = False
            if cell_status == "passed":
                cell_status = "budget_unavailable"
            reasons.append(
                f"Memory budget ({plan.memory_budget_mb} MB) requested, but backend "
                f"{manifest.backend.value!r} did not report a memory measurement."
            )
        elif memory_mb > float(plan.memory_budget_mb):
            cell_ok = False
            if cell_status == "passed":
                cell_status = "budget_exceeded"
            reasons.append(
                f"Memory footprint {memory_mb:.1f} MB exceeded budget {plan.memory_budget_mb} MB."
            )

    # 7. Publish staged baselines ONLY after every cell check has passed
    visual_baseline_written = False
    a11y_baseline_written = False
    if cell_ok and plan.update_baselines:
        visual_baseline_written, a11y_baseline_written, publish_err = _publish_staged_baselines(
            plan=plan,
            cell=cell,
            pending_visual_baseline=pending_visual_baseline,
            pending_a11y_baseline=pending_a11y_baseline,
            log_lines=log_lines,
        )
        if publish_err is not None:
            cell_ok = False
            cell_status = "failed"
            reasons.append(publish_err)
        elif visual_baseline_written or a11y_baseline_written:
            cell_status = "baseline_updated"

    if cell_ok and unsupported_axes and cell_status == "passed":
        cell_status = "degraded"

    detail_str = (
        sanitize_detail("; ".join(reasons))
        if reasons
        else (
            f"Updated baseline for {cell.cell_id}."
            if cell_status == "baseline_updated"
            else (
                f"Sweep cell {cell.cell_id} completed with unsupported axes: "
                + ", ".join(unsupported_axes)
                if cell_status == "degraded"
                else f"Sweep cell {cell.cell_id} passed."
            )
        )
    )
    log_lines.append(detail_str)
    logs_by_cell_id[cell.cell_id] = "\n".join(log_lines)
    return SweepCellResult(
        cell=cell,
        node_id=manifest.node_id,
        backend=manifest.backend,
        provenance=manifest.provenance,
        ok=cell_ok,
        status=cell_status,
        duration_ms=_elapsed_ms(cell_t0),
        launch_ms=launch_ms,
        memory_mb=memory_mb,
        applied_axes=applied_axes,
        unsupported_axes=tuple(unsupported_axes),
        screenshot_sha256=shot_sha,
        screenshot_png=png_bytes if plan.include_report_images else None,
        baseline_png=baseline_shots_by_cell_id.get(cell.cell_id)
        if plan.include_report_images
        else None,
        baseline_path=baseline_path_str,
        diff_png_path=diff_png_path_str,
        visual_diff=visual_diff,
        a11y_report=a11y_report,
        visual_baseline_written=visual_baseline_written,
        a11y_baseline_written=a11y_baseline_written,
        warnings=tuple(cell_warnings),
        detail=detail_str,
        data={
            "launch_mode": launch_mode,
            "visual_baseline_written": visual_baseline_written,
            "a11y_baseline_updated": a11y_baseline_written,
        },
    )


def _cleanup_booted_devices(
    booted_by_sweep: Mapping[
        tuple[str, str],
        tuple[SimboxDriver, str, bool, str | None]
        | tuple[SimboxDriver, str, bool]
        | tuple[SimboxDriver, str],
    ],
) -> tuple[str, ...]:
    warnings: list[str] = []
    for (node_id, dev_name), entry in booted_by_sweep.items():
        android_serial: str | None = None
        if len(entry) == 4:
            driver, target_name, stop_by_uuid, android_serial = entry
        elif len(entry) == 3:
            driver, target_name, stop_by_uuid = entry
        else:
            driver, target_name = entry
            stop_by_uuid = is_uuid_identifier(target_name) and target_name != dev_name
        driver_backend = getattr(driver, "backend", None)
        if not stop_by_uuid and driver_backend in _UUID_ADDRESSED_CLEANUP_BACKENDS:
            warnings.append(
                sanitize_warning(
                    f"Skipping cleanup stop for {dev_name!r} on {node_id}: boot did not "
                    "confirm a verified simulator UUID; stop the device manually if still running."
                )
            )
            continue
        try:
            if driver_backend is BackendKind.ANDROID:
                stop_params: Mapping[str, Any]
                try:
                    stop_params = inspect.signature(driver.stop_device).parameters
                except (TypeError, ValueError):
                    stop_params = {}
                if "expected_serials" in stop_params:
                    expected = (android_serial,) if android_serial is not None else ()
                    stop_res = driver.stop_device(target_name, expected_serials=expected)  # type: ignore[call-arg]
                else:
                    stop_res = call_driver_stop_device(
                        driver, target_name, by_uuid=stop_by_uuid, allow_ambiguous_cli=False
                    )
            else:
                stop_res = call_driver_stop_device(
                    driver, target_name, by_uuid=stop_by_uuid, allow_ambiguous_cli=False
                )
            if not stop_res.ok:
                warnings.append(
                    sanitize_warning(f"Failed to stop {dev_name!r} on {node_id}: {stop_res.detail}")
                )
        except (SimboxError, OSError, ValueError) as exc:
            warnings.append(
                sanitize_warning(
                    f"Cleanup error stopping {dev_name!r} on {node_id}: {_err_text(exc)}"
                )
            )
    return tuple(warnings)


def classify_sweep(ok: bool, cells: Sequence[SweepCellResult]) -> DivergenceKind:
    """Use the same divergence classification for traces and offline reports."""
    if ok:
        return DivergenceKind.PASS
    if any(cell.status == "visual_regression" for cell in cells):
        return DivergenceKind.RUNTIME_DIVERGENCE
    return DivergenceKind.APP_FAILURE


def _write_sweep_trace(
    *,
    plan: SweepPlan,
    cells: tuple[SweepCell, ...],
    ordered_results: tuple[SweepCellResult, ...],
    overall_ok: bool,
    summary: str,
    bundle_id: str,
    artifact_id: str | None,
    screenshots_by_cell_id: Mapping[str, bytes],
    baseline_shots_by_cell_id: Mapping[str, bytes],
    diff_pngs_by_cell_id: Mapping[str, bytes],
    logs_by_cell_id: Mapping[str, str],
) -> tuple[str | None, str | None]:
    """Write an optional ``.simtrace`` bundle, returning ``(trace_path, trace_error)``."""
    if plan.trace_out is None:
        return (None, None)
    try:
        trace_runs: list[SimtraceRun] = []
        trace_diffs: list[SimtraceDiff] = []
        run_logs: dict[str, str] = {}
        run_shots: dict[str, bytes] = {}
        diff_pngs: dict[str, bytes] = {}

        for res in ordered_results:
            if res.node_id is None or res.backend is None or res.provenance is None:
                continue
            run_id = res.cell.cell_id
            shot_bytes = screenshots_by_cell_id.get(run_id)
            trace_runs.append(
                SimtraceRun(
                    run_id=run_id,
                    node_id=res.node_id,
                    backend=res.backend,
                    provenance=res.provenance,
                    ok=res.ok,
                    status=res.status,
                    exit_code=0 if res.ok else 1,
                    duration_ms=res.duration_ms,
                    device_name=res.cell.device,
                    platform=res.cell.platform,
                    preset=res.cell.preset,
                    runtime=res.cell.runtime,
                    locale=res.cell.locale,
                    appearance=res.cell.appearance,
                    warnings=res.warnings,
                    data={
                        "posture": res.cell.posture,
                        "dynamic_type": res.cell.dynamic_type,
                        "launch_ms": res.launch_ms,
                        "memory_mb": res.memory_mb,
                        "applied_axes": dict(res.applied_axes),
                        "unsupported_axes": list(res.unsupported_axes),
                        "a11y_passed": (
                            res.a11y_report.passed if res.a11y_report is not None else None
                        ),
                    },
                    screenshot_sha256=res.screenshot_sha256 if shot_bytes is not None else None,
                )
            )
            if run_id in logs_by_cell_id:
                run_logs[run_id] = redact_sensitive_text(logs_by_cell_id[run_id])
            if shot_bytes is not None:
                run_shots[run_id] = shot_bytes

            if res.visual_diff is not None:
                base_run_id = run_id
                base_bytes = baseline_shots_by_cell_id.get(run_id)
                if base_bytes is not None:
                    cand_base_id = f"base__{run_id}"
                    if len(cand_base_id) > 120:
                        cand_base_id = (
                            f"base-{hashlib.sha256(run_id.encode('utf-8')).hexdigest()[:16]}"
                        )
                    base_run_id = cand_base_id
                    trace_runs.append(
                        SimtraceRun(
                            run_id=base_run_id,
                            node_id="baseline",
                            backend=res.backend,
                            provenance=res.provenance,
                            ok=True,
                            status="baseline",
                            exit_code=0,
                            duration_ms=0.0,
                            device_name=res.cell.device,
                            platform=res.cell.platform,
                            preset=res.cell.preset,
                            runtime=res.cell.runtime,
                            locale=res.cell.locale,
                            appearance=res.cell.appearance,
                            screenshot_sha256=hashlib.sha256(base_bytes).hexdigest(),
                        )
                    )
                    run_shots[base_run_id] = base_bytes

                pair_id = f"diff__{run_id}"
                if len(pair_id) > 120:
                    pair_id = f"diff-{hashlib.sha256(run_id.encode('utf-8')).hexdigest()[:16]}"
                trace_diffs.append(
                    SimtraceDiff(
                        pair_id=pair_id,
                        baseline_run_id=base_run_id,
                        candidate_run_id=run_id,
                        comparable=res.visual_diff.comparable,
                        diff_ratio=res.visual_diff.diff_ratio,
                        max_channel_delta_8bit=res.visual_diff.max_channel_delta_8bit,
                        mean_abs_error_8bit=res.visual_diff.mean_abs_error_8bit,
                        passed=res.visual_diff.passed,
                        reason=res.visual_diff.reason,
                    )
                )
                if run_id in diff_pngs_by_cell_id:
                    diff_pngs[pair_id] = diff_pngs_by_cell_id[run_id]

        classification = classify_sweep(overall_ok, ordered_results)
        node_ids = tuple(dict.fromkeys(r.node_id for r in ordered_results if r.node_id is not None))
        backends = tuple(dict.fromkeys(r.backend for r in ordered_results if r.backend is not None))
        replay_meta = SimtraceReplayMetadata(
            device_name=cells[0].device,
            bundle_id=bundle_id,
            platform=cells[0].platform,
            preset=cells[0].preset,
            runtime=cells[0].runtime,
            artifact_id=artifact_id,
            max_diff_ratio=plan.max_diff_ratio,
            channel_tolerance=plan.channel_tolerance,
            settle_seconds=plan.settle_seconds,
            target_nodes=node_ids,
            target_backends=backends,
            launch_args_omitted=bool(plan.launch_args),
            target_scope="explicit" if plan.target_node_id is not None else "auto",
        )
        create_simtrace(
            plan.trace_out,
            classification=classification,
            summary=f"[sweep inspection bundle] {summary}",
            runs=trace_runs,
            diffs=trace_diffs,
            replay=replay_meta,
            spec_toml_text=plan.spec_toml_text,
            run_logs=run_logs,
            run_screenshots=run_shots,
            diff_pngs=diff_pngs,
        )
        return (str(plan.trace_out), None)
    except (SimboxError, OSError, ValueError) as exc:
        return (None, sanitize_detail(_err_text(exc)))


def run_visual_sweep(
    paths: SimboxPaths,
    plan: SweepPlan,
    *,
    spec: SimboxProjectSpec | None = None,
    policy: PolicyConfig | None = None,
    remote_client: RemoteMeshClient | None = None,
    registry: DriverRegistry | None = None,
    executors: Mapping[str, tuple[NodeCapabilityManifest, SimboxDriver]] | None = None,
    nodes: Sequence[NodeCapabilityManifest] | None = None,
) -> SweepReport:
    """Execute a policy-enforced visual, foldable, and accessibility sweep across fabric nodes."""
    if not isinstance(plan, SweepPlan):
        raise FabricError(f"plan must be a SweepPlan, got {type(plan).__name__}")

    started = time.monotonic()
    cells = expand_sweep_matrix(plan, spec=spec)
    if plan.baselines_dir is not None:
        _validate_dir_no_symlink(plan.baselines_dir, "baselines_dir")
    if plan.diff_out_dir is not None:
        _validate_dir_no_symlink(plan.diff_out_dir, "diff_out_dir")
    if plan.a11y_baselines_dir is not None:
        _validate_dir_no_symlink(plan.a11y_baselines_dir, "a11y_baselines_dir")

    router = PolicyRouter(
        policy if policy is not None else (spec.policy if spec is not None else None)
    )

    if executors is not None:
        executor_map: dict[str, SimboxDriver] = {nid: drv for nid, (_, drv) in executors.items()}
        raw_manifests = list(nodes) if nodes is not None else [m for m, _ in executors.values()]
        manifests = apply_spec_policies_to_manifests(spec, raw_manifests)
    else:
        executor_map, discovered_manifests = discover_fabric_executors(
            paths,
            registry=registry,
            remote_client=remote_client,
            spec=spec,
        )
        manifests = (
            apply_spec_policies_to_manifests(spec, nodes)
            if nodes is not None
            else discovered_manifests
        )
    manifests_by_id = {m.node_id: m for m in manifests}

    cell_routes: dict[str, tuple[NodeCapabilityManifest, SimboxDriver]] = {}
    planned_results: list[SweepCellResult] = []
    for cell in cells:
        preferred = (
            (cell.preferred_backend, *plan.preferred_backends)
            if cell.preferred_backend is not None
            else plan.preferred_backends
        )
        route_manifests = manifests
        if plan.target_node_id is not None:
            route_manifests = [m for m in manifests if m.node_id == plan.target_node_id]
            if not route_manifests:
                raise FabricError(
                    f"Target node {plan.target_node_id!r} not found in discovered fabric nodes",
                    hint="Inspect nodes with 'simbox fabric nodes' or 'simbox mesh nodes'.",
                )
        req_rt_parsed = parse_runtime_token(cell.runtime) if cell.runtime is not None else None
        req = RouteRequirements(
            step=StepKind.SWEEP,
            platform=cell.platform,
            runtime=cell.runtime,
            source_preset=(
                cell.preset
                if (
                    cell.preferred_backend is BackendKind.MAC_TART_VM
                    and (req_rt_parsed is None or req_rt_parsed.normalized != "macos")
                )
                else None
            ),
            preferred_backends=preferred,
            required_backends=(
                (cell.preferred_backend,)
                if cell.preferred_backend in _STRICT_SWEEP_BACKENDS
                else ()
            ),
            required_labels=plan.required_labels,
        )
        try:
            decision = router.select_node(route_manifests, req)
        except (PolicyViolationError, FabricError) as exc:
            if plan.dry_run:
                planned_results.append(
                    SweepCellResult(
                        cell=cell,
                        node_id=None,
                        backend=None,
                        provenance=None,
                        ok=False,
                        status="failed",
                        duration_ms=0.0,
                        detail=sanitize_detail(_err_text(exc)),
                    )
                )
                continue
            raise

        selected_node = decision.selected_node
        if selected_node is None or selected_node.node_id not in manifests_by_id:
            raise FabricError(
                f"Router returned no selected node for cell {cell.cell_id}",
                hint="Inspect discovered fabric nodes and policy rules.",
            )
        selected_id = selected_node.node_id
        chosen_manifest = manifests_by_id[selected_id]
        chosen_driver = validate_executor_binding(
            chosen_manifest,
            executor_map.get(selected_id),
            step=StepKind.SWEEP,
        )
        if plan.launch_args and chosen_manifest.backend in {
            BackendKind.LINUX_X86SIM,
            BackendKind.ANDROID,
            BackendKind.MAC_TART_VM,
            BackendKind.LINUX_KVM_VM,
        }:
            raise FabricError(
                f"Node {selected_id!r} ({chosen_manifest.backend.value}) "
                "does not support forwarding app launch_args",
                hint="Remove launch arguments or select a backend that supports them.",
            )
        if (
            (plan.app_path is not None or plan.artifact_id is not None)
            and isinstance(chosen_driver, RemoteMeshDriver)
            and "cas-install" not in chosen_driver.mesh_features
        ):
            raise FabricError(
                f"Remote mesh node {selected_id!r} does not advertise 'cas-install' capability "
                "required to install the sweep artifact"
            )
        cell_routes[cell.cell_id] = (chosen_manifest, chosen_driver)
        if plan.dry_run:
            planned_results.append(
                SweepCellResult(
                    cell=cell,
                    node_id=chosen_manifest.node_id,
                    backend=chosen_manifest.backend,
                    provenance=chosen_manifest.provenance,
                    ok=True,
                    status="planned",
                    duration_ms=0.0,
                    detail=(
                        f"Planned cell {cell.cell_id} on {chosen_manifest.node_id} "
                        f"({chosen_manifest.backend.value})"
                    ),
                )
            )

    store = ArtifactStore(paths)
    artifact = resolve_app_artifact(
        store,
        app_path=plan.app_path,
        artifact_id=plan.artifact_id,
        bundle_id=plan.bundle_id,
        platform=cells[0].platform,
        dry_run=plan.dry_run,
    )

    if artifact is not None:
        # Declared device platforms override the plan fallback, even within a single sweep.
        for platform in {cell.platform for cell in cells} - {cells[0].platform}:
            validate_app_platform(artifact, platform)

    if plan.dry_run:
        failed_planned = sum(1 for r in planned_results if not r.ok)
        return SweepReport(
            sweep_name=plan.name,
            ok=failed_planned == 0,
            dry_run=True,
            total_cells=len(cells),
            passed_cells=0,
            failed_cells=failed_planned,
            planned_cells=len(cells) - failed_planned,
            baselines_updated=0,
            cells=tuple(planned_results),
            summary=(
                f"Dry run planned {len(cells) - failed_planned}/{len(cells)} cells "
                f"for sweep {plan.name!r}."
            ),
        )

    resolved_bundle_id = artifact.bundle_id if artifact is not None else plan.bundle_id
    resolved_artifact_id = artifact.artifact_id if artifact is not None else None
    if resolved_bundle_id is None:
        raise FabricError(
            "Sweep execution requires bundle_id (or an .app bundle with Info.plist)",
            hint="Pass --bundle-id <com.example.app> or --app <path/to/App.app>.",
        )

    grouped: dict[tuple[str, str], list[SweepCell]] = {}
    for cell in cells:
        manifest, _ = cell_routes[cell.cell_id]
        grouped.setdefault((manifest.node_id, cell.device), []).append(cell)

    results_by_cell_id: dict[str, SweepCellResult] = {}
    screenshots_by_cell_id: dict[str, bytes] = {}
    baseline_shots_by_cell_id: dict[str, bytes] = {}
    diff_pngs_by_cell_id: dict[str, bytes] = {}
    logs_by_cell_id: dict[str, str] = {}
    booted_by_sweep: dict[tuple[str, str], tuple[SimboxDriver, str, bool, str | None]] = {}
    workload_targets: dict[tuple[str, str], str] = {}
    cleanup_warnings: tuple[str, ...] = ()

    work_root = paths.home / "sweep-work"
    work_root.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(work_root, 0o700)

    try:
        with tempfile.TemporaryDirectory(prefix="sweep-", dir=work_root) as tmp_root_str:
            tmp_root = Path(tmp_root_str)
            for group_cells in grouped.values():
                first_cell = group_cells[0]
                manifest, driver = cell_routes[first_cell.cell_id]
                setup_err = _setup_device_group(
                    plan=plan,
                    manifest=manifest,
                    driver=driver,
                    first_cell=first_cell,
                    resolved_artifact_id=resolved_artifact_id,
                    store=store,
                    tmp_root=tmp_root,
                    booted_by_sweep=booted_by_sweep,
                    workload_targets=workload_targets,
                )
                if setup_err is not None:
                    safe_err = sanitize_detail(setup_err)
                    for cell in group_cells:
                        results_by_cell_id[cell.cell_id] = SweepCellResult(
                            cell=cell,
                            node_id=manifest.node_id,
                            backend=manifest.backend,
                            provenance=manifest.provenance,
                            ok=False,
                            status="failed",
                            duration_ms=0.0,
                            detail=safe_err,
                        )
                        logs_by_cell_id[cell.cell_id] = safe_err
                    continue

                group_device_target = workload_targets.get(
                    (manifest.node_id, first_cell.device), first_cell.device
                )
                for cell in group_cells:
                    cell_start = time.monotonic()
                    try:
                        results_by_cell_id[cell.cell_id] = _execute_sweep_cell(
                            plan=plan,
                            cell=cell,
                            manifest=manifest,
                            driver=driver,
                            bundle_id=resolved_bundle_id,
                            tmp_root=tmp_root,
                            screenshots_by_cell_id=screenshots_by_cell_id,
                            baseline_shots_by_cell_id=baseline_shots_by_cell_id,
                            diff_pngs_by_cell_id=diff_pngs_by_cell_id,
                            logs_by_cell_id=logs_by_cell_id,
                            device_target=group_device_target,
                        )
                    except (SimboxError, OSError, ValueError) as exc:
                        safe_err = sanitize_detail(_err_text(exc))
                        logs_by_cell_id[cell.cell_id] = safe_err
                        results_by_cell_id[cell.cell_id] = SweepCellResult(
                            cell=cell,
                            node_id=manifest.node_id,
                            backend=manifest.backend,
                            provenance=manifest.provenance,
                            ok=False,
                            status="failed",
                            duration_ms=_elapsed_ms(cell_start),
                            detail=safe_err,
                        )
    except BaseException as exc:
        if not plan.keep_running:
            for warning in _cleanup_booted_devices(booted_by_sweep):
                exc.add_note(warning)
        raise
    else:
        if not plan.keep_running:
            cleanup_warnings = _cleanup_booted_devices(booted_by_sweep)

    ordered_results = tuple(results_by_cell_id[cell.cell_id] for cell in cells)
    passed_count = sum(1 for r in ordered_results if r.ok)
    failed_count = len(ordered_results) - passed_count
    baselines_updated = sum(
        (1 if r.visual_baseline_written else 0) + (1 if r.a11y_baseline_written else 0)
        for r in ordered_results
    )
    overall_ok = failed_count == 0
    summary = (
        f"Sweep {plan.name!r}: {passed_count}/{len(ordered_results)} cells passed"
        + (f" ({baselines_updated} baseline(s) updated)" if baselines_updated else "")
        + (f", {failed_count} failed." if failed_count else ".")
    )

    trace_path_str: str | None = None
    trace_error: str | None = None
    if plan.trace_out is not None and (not overall_ok or plan.always_write_trace):
        trace_path_str, trace_error = _write_sweep_trace(
            plan=plan,
            cells=cells,
            ordered_results=ordered_results,
            overall_ok=overall_ok,
            summary=summary,
            bundle_id=resolved_bundle_id,
            artifact_id=resolved_artifact_id,
            screenshots_by_cell_id=screenshots_by_cell_id,
            baseline_shots_by_cell_id=baseline_shots_by_cell_id,
            diff_pngs_by_cell_id=diff_pngs_by_cell_id,
            logs_by_cell_id=logs_by_cell_id,
        )

    return SweepReport(
        sweep_name=plan.name,
        bundle_id=resolved_bundle_id,
        duration_ms=_elapsed_ms(started),
        ok=overall_ok,
        dry_run=False,
        total_cells=len(ordered_results),
        passed_cells=passed_count,
        failed_cells=failed_count,
        planned_cells=0,
        baselines_updated=baselines_updated,
        cells=ordered_results,
        summary=summary,
        trace_path=trace_path_str,
        trace_error=trace_error,
        cleanup_warnings=cleanup_warnings,
    )


__all__ = [
    "DEFAULT_SWEEP_TIMEOUT_SECONDS",
    "DEFAULT_TOUCH_TARGET_MIN_PT",
    "MAX_A11Y_BASELINE_BYTES",
    "MAX_SWEEP_CELLS",
    "VALID_A11Y_VIOLATION_KINDS",
    "VALID_SWEEP_AXES",
    "A11yAuditReport",
    "A11yViolation",
    "SweepCell",
    "SweepCellResult",
    "SweepPlan",
    "SweepReport",
    "audit_accessibility_tree",
    "classify_sweep",
    "expand_sweep_matrix",
    "run_visual_sweep",
    "sweep_plan_from_spec",
]
