"""Unit and end-to-end tests for Slice 3 visual, foldable, and accessibility sweeps."""

from __future__ import annotations

import array
import json
import plistlib
import subprocess
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from apk_fixtures import apk_bytes

from simbox.cli import main as cli_main
from simbox.errors import FabricError
from simbox.fabric.artifacts import ArtifactStore
from simbox.fabric.drivers.android import AndroidDriver
from simbox.fabric.drivers.linux_kvm_vm import LinuxKvmVmDriver
from simbox.fabric.drivers.linux_x86sim import LinuxX86SimDriver
from simbox.fabric.drivers.mac_native import MacNativeDriver
from simbox.fabric.drivers.remote_mesh import RemoteMeshClient, RemoteMeshDriver
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    StepKind,
)
from simbox.fabric.protocol import (
    AppTerminateCapableDriver,
    StateCapableDriver,
    SweepCapableDriver,
    reconcile_boot_ownership,
)
from simbox.fabric.simtrace import load_simtrace
from simbox.fabric.spec import parse_project_spec_toml, render_default_simbox_toml
from simbox.fabric.sweep import (
    MAX_A11Y_BASELINE_BYTES,
    MAX_SWEEP_CELLS,
    SweepPlan,
    audit_accessibility_tree,
    expand_sweep_matrix,
    run_visual_sweep,
    sweep_plan_from_spec,
)
from simbox.fabric.visual_diff import encode_rgba8_png
from simbox.paths import SimboxPaths


def _solid_png(width: int, height: int, rgba: tuple[int, int, int, int]) -> bytes:
    r, g, b, a = rgba
    buf = array.array("B", [r, g, b, a] * (width * height))
    return encode_rgba8_png(width, height, bytes(buf))


class _FakeSweepDriver:
    """In-memory SweepCapableDriver for deterministic host-isolated sweep tests."""

    backend = BackendKind.LINUX_X86SIM
    provenance = HardwareProvenance.LINUX_EMULATED

    def __init__(
        self,
        *,
        node_id: str = "local-x86sim",
        already_booted: bool = False,
        unsupported_axes: tuple[str, ...] = (),
        a11y_supported: bool = True,
        a11y_elements: list[dict[str, Any]] | None = None,
        a11y_extra_data: dict[str, Any] | None = None,
        screenshot_by_appearance: dict[str, bytes] | None = None,
        screenshot_extra_data: dict[str, Any] | None = None,
        memory_mb: float | None = None,
        launch_delay_s: float = 0.0,
        stop_ok: bool = True,
        stop_detail: str = "",
        supported_runtimes: tuple[str, ...] = (),
        boot_udid: str | None = "11111111-aaaa-4bbb-8ccc-111111111111",
    ) -> None:
        self.node_id = node_id
        self.already_booted = already_booted
        self.unsupported_axes = unsupported_axes
        self.a11y_supported = a11y_supported
        self.a11y_extra_data = dict(a11y_extra_data or {})
        self.screenshot_extra_data = dict(screenshot_extra_data or {})
        self.stop_ok = stop_ok
        self.stop_detail = stop_detail
        self.supported_runtimes = supported_runtimes
        self.boot_udid = boot_udid
        self.a11y_elements = (
            a11y_elements
            if a11y_elements is not None
            else [
                {
                    "role": "AXButton",
                    "label": "Continue",
                    "identifier": "btn-continue",
                    "frame": {"x": 20, "y": 40, "width": 120, "height": 48},
                }
            ]
        )
        self.screenshot_by_appearance = screenshot_by_appearance or {
            "light": _solid_png(120, 120, (240, 240, 240, 255)),
            "dark": _solid_png(120, 120, (20, 20, 25, 255)),
        }
        self.memory_mb = memory_mb
        self.launch_delay_s = launch_delay_s
        self.current_appearance = "light"
        self.current_posture = "default"
        self.last_boot_transition: dict[str, Any] | None = None
        self.calls: list[tuple[str, Any]] = []
        self.stop_calls: list[tuple[str, bool | None, bool]] = []

    def probe_capabilities(self) -> NodeCapabilityManifest:
        return NodeCapabilityManifest(
            node_id=self.node_id,
            backend=self.backend,
            provenance=self.provenance,
            status=NodeStatus.READY,
            host_os="linux",
            host_arch="x86_64",
            cpu_cores=8,
            memory_gb=16.0,
            supported_platforms=("ios",),
            supported_runtimes=self.supported_runtimes,
            supported_steps=(StepKind.SWEEP, StepKind.DEV_RUN, StepKind.TEST),
            labels=("local",),
        )

    def list_devices(self) -> list[dict[str, Any]]:
        return [{"name": "duo", "state": "booted" if self.already_booted else "shutdown"}]

    def ensure_device(self, spec: DeviceSpec) -> DriverActionResult:
        self.calls.append(("ensure", spec.name))
        return DriverActionResult(
            ok=True,
            action="ensure_device",
            node_id=self.node_id,
            backend=self.backend,
            device=spec.name,
            data={"created": False},
        )

    def boot_device(self, name: str, *, preset: str | None = None) -> DriverActionResult:
        self.calls.append(("boot", name))
        self.last_boot_transition = {
            "prior_state": "running" if self.already_booted else "stopped",
            "did_transition": not self.already_booted,
            "attempted": not self.already_booted,
            "cleanup_succeeded": None,
        }
        data: dict[str, Any] = {
            "lifecycle_transition": "already_running" if self.already_booted else "started",
            "prior_state": "running" if self.already_booted else "stopped",
        }
        if self.boot_udid is not None:
            data["udid"] = self.boot_udid
        return DriverActionResult(
            ok=True,
            action="boot_device",
            node_id=self.node_id,
            backend=self.backend,
            device=name,
            data=data,
        )

    def terminate_app(
        self, name: str, bundle_id: str, *, timeout: float = 30.0
    ) -> DriverActionResult:
        self.calls.append(("terminate_app", (name, bundle_id)))
        return DriverActionResult(
            ok=True, action="terminate-app", node_id=self.node_id, backend=self.backend, device=name
        )

    def stop_device(
        self,
        name: str,
        *,
        by_uuid: bool | None = None,
        allow_ambiguous_cli: bool = True,
    ) -> DriverActionResult:
        self.calls.append(("stop", name))
        self.stop_calls.append((name, by_uuid, allow_ambiguous_cli))
        return DriverActionResult(
            ok=self.stop_ok,
            action="stop_device",
            node_id=self.node_id,
            backend=self.backend,
            device=name,
            detail=self.stop_detail,
        )

    def install_app(
        self, name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult:
        self.calls.append(("install", (name, str(app_path))))
        return DriverActionResult(
            ok=True, action="install_app", node_id=self.node_id, backend=self.backend, device=name
        )

    def launch_app(
        self,
        name: str,
        bundle_id: str,
        *,
        args: Sequence[str] = (),
        timeout: float = 60.0,
    ) -> DriverActionResult:
        import time

        if self.launch_delay_s > 0.0:
            time.sleep(self.launch_delay_s)
        self.calls.append(("launch", (name, bundle_id, tuple(args))))
        data: dict[str, Any] = {}
        if self.memory_mb is not None:
            data["memory_mb"] = self.memory_mb
        return DriverActionResult(
            ok=True,
            action="launch_app",
            node_id=self.node_id,
            backend=self.backend,
            device=name,
            data=data,
        )

    def screenshot(
        self, name: str, output_path: Path, *, timeout: float = 60.0
    ) -> DriverActionResult:
        self.calls.append(("screenshot", (name, self.current_posture, self.current_appearance)))
        payload = self.screenshot_by_appearance.get(
            self.current_appearance,
            self.screenshot_by_appearance["light"],
        )
        output_path.write_bytes(payload)
        return DriverActionResult(
            ok=True,
            action="screenshot",
            node_id=self.node_id,
            backend=self.backend,
            device=name,
            data=dict(self.screenshot_extra_data),
        )

    def configure_ui(
        self,
        name: str,
        *,
        posture: str | None = None,
        appearance: str | None = None,
        dynamic_type: str | None = None,
        locale: str | None = None,
        timeout: float = 60.0,
    ) -> DriverActionResult:
        self.calls.append(("configure_ui", (name, posture, appearance, dynamic_type, locale)))
        if posture is not None:
            self.current_posture = posture
        if appearance is not None:
            self.current_appearance = appearance
        applied: dict[str, str] = {}
        if posture is not None and f"posture={posture}" not in self.unsupported_axes:
            applied["posture"] = posture
        if appearance is not None and f"appearance={appearance}" not in self.unsupported_axes:
            applied["appearance"] = appearance
        return DriverActionResult(
            ok=True,
            action="configure_ui",
            node_id=self.node_id,
            backend=self.backend,
            device=name,
            data={"applied": applied, "unsupported_axes": list(self.unsupported_axes)},
        )

    def capture_accessibility_tree(
        self,
        name: str,
        *,
        timeout: float = 60.0,
    ) -> DriverActionResult:
        self.calls.append(("a11y", name))
        if not self.a11y_supported:
            return DriverActionResult(
                ok=False,
                action="capture_accessibility_tree",
                node_id=self.node_id,
                backend=self.backend,
                device=name,
                detail="Accessibility capture unsupported on stub backend.",
                data={"supported": False},
            )
        a11y_payload: dict[str, Any] = {"supported": True, "elements": list(self.a11y_elements)}
        a11y_payload.update(self.a11y_extra_data)
        return DriverActionResult(
            ok=True,
            action="capture_accessibility_tree",
            node_id=self.node_id,
            backend=self.backend,
            device=name,
            data=a11y_payload,
        )


def test_matrix_expansion_expands_both_posture_and_enforces_cap() -> None:
    plan = SweepPlan(
        name="duo-matrix",
        devices=("duo",),
        postures=("both",),
        appearances=("light", "dark"),
        dynamic_types=("L", "AX3"),
        locales=("en_US",),
    )
    cells = expand_sweep_matrix(plan)
    assert len(cells) == 8
    assert {c.posture for c in cells} == {"folded", "unfolded"}
    assert {c.appearance for c in cells} == {"light", "dark"}
    assert len({c.cell_id for c in cells}) == 8

    huge_plan = SweepPlan(
        name="too-big",
        devices=("d1", "d2", "d3", "d4", "d5"),
        postures=("folded", "unfolded"),
        appearances=("light", "dark"),
        dynamic_types=("XS", "L", "AX1", "AX5"),
        locales=("en_US", "ja_JP"),
    )
    with pytest.raises(FabricError, match=f"exceeding the limit of {MAX_SWEEP_CELLS}"):
        expand_sweep_matrix(huge_plan)


def test_sweep_plan_from_spec_reads_simbox_toml() -> None:
    spec = parse_project_spec_toml(
        """
schema_version = 1

[project]
name = "demo"

[devices.duo]
platform = "ios"
preset = "iphone-duo"

[sweeps.foldable]
devices = ["duo"]
postures = ["both"]
appearances = ["light", "dark"]
dynamic_types = ["L"]
locales = ["en_US"]
max_diff_ratio = 0.05
launch_budget_ms = 2500
memory_budget_mb = 512
"""
    )
    plan = sweep_plan_from_spec(spec, "foldable", bundle_id="com.example.demo", dry_run=True)
    assert plan.name == "foldable"
    assert plan.devices == ("duo",)
    assert plan.preset == "iphone-duo"
    assert plan.max_diff_ratio == 0.05
    assert plan.launch_budget_ms == 2500
    assert plan.memory_budget_mb == 512
    cells = expand_sweep_matrix(plan, spec=spec)
    assert len(cells) == 4


def test_accessibility_tree_audit_detects_all_violation_classes() -> None:
    baseline = [
        {
            "role": "AXButton",
            "label": "Checkout",
            "identifier": "btn-checkout",
            "frame": {"x": 10, "y": 10, "width": 100, "height": 48},
        },
        {
            "role": "AXButton",
            "label": "Settings",
            "identifier": "btn-settings",
            "frame": {"x": 120, "y": 10, "width": 80, "height": 48},
        },
    ]
    current = {
        "role": "AXWindow",
        "children": [
            # Missing label
            {"role": "AXButton", "frame": {"x": 10, "y": 10, "width": 50, "height": 50}},
            # Small touch target
            {
                "role": "AXButton",
                "label": "Tiny",
                "identifier": "btn-tiny",
                "frame": {"x": 10, "y": 70, "width": 24, "height": 24},
            },
            # Clipped outside viewport
            {
                "role": "AXButton",
                "label": "Offscreen",
                "identifier": "btn-off",
                "frame": {"x": 500, "y": 10, "width": 60, "height": 48},
            },
            # Duplicate label without distinct identifier (warning)
            {
                "role": "AXButton",
                "label": "Checkout",
                "frame": {"x": 10, "y": 130, "width": 100, "height": 48},
            },
            {
                "role": "AXButton",
                "label": "Checkout",
                "frame": {"x": 10, "y": 190, "width": 100, "height": 48},
            },
        ],
    }
    report = audit_accessibility_tree(
        current,
        baseline_elements=baseline,
        min_touch_target_pt=44.0,
        viewport=(390.0, 844.0),
    )
    assert report.supported is True
    assert report.passed is False
    kinds = {v.kind for v in report.violations}
    assert {
        "missing_label",
        "small_touch_target",
        "zero_or_clipped_frame",
        "duplicate_label",
        "missing_baseline_element",
    } <= kinds
    assert "button:Settings" in report.missing_baseline_labels


@pytest.mark.parametrize("dry_run", [True, False])
@pytest.mark.parametrize("via_cas", [True, False])
@pytest.mark.parametrize(
    ("identity", "error"),
    [
        ("com.ex.other", "does not match requested bundle_id"),
        (None, "authoritative CFBundleIdentifier"),
        ("apk", "Android APK"),
    ],
)
def test_sweep_rejects_unverified_identity_before_setup(
    tmp_path: Path, dry_run: bool, via_cas: bool, identity: str | None, error: str
) -> None:
    paths = SimboxPaths(home=tmp_path / "home")
    drv = _FakeSweepDriver()
    if identity == "apk":
        app = tmp_path / "Demo.apk"
        app.write_bytes(apk_bytes())
    else:
        app = tmp_path / "Demo.app"
        app.mkdir()
        metadata = {"CFBundleIdentifier": identity} if identity else {}
        (app / "Info.plist").write_bytes(plistlib.dumps(metadata))
    plan = SweepPlan(
        devices=("duo",),
        bundle_id="com.ex.demo",
        dry_run=dry_run,
        app_path=None if via_cas else app,
        artifact_id=ArtifactStore(paths).put(app).artifact_id if via_cas else None,
    )
    with pytest.raises(FabricError, match=error):
        run_visual_sweep(paths, plan, executors={drv.node_id: (drv.probe_capabilities(), drv)})
    assert drv.calls == []
    if dry_run and not via_cas:
        assert not paths.home.exists()


@pytest.mark.parametrize("via_cas", [True, False])
def test_sweep_infers_identity_from_verified_app(tmp_path: Path, via_cas: bool) -> None:
    paths = SimboxPaths(home=tmp_path / "home")
    app = tmp_path / "Demo.app"
    app.mkdir()
    (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.ex.demo"}))
    drv = _FakeSweepDriver()
    plan = SweepPlan(
        devices=("duo",),
        app_path=None if via_cas else app,
        artifact_id=ArtifactStore(paths).put(app).artifact_id if via_cas else None,
    )
    report = run_visual_sweep(paths, plan, executors={drv.node_id: (drv.probe_capabilities(), drv)})
    assert report.ok
    assert [args[1] for op, args in drv.calls if op == "launch"] == ["com.ex.demo"]
    assert [Path(args[1]).name for op, args in drv.calls if op == "install"] == ["Demo.app"]


@pytest.mark.parametrize("dry_run", [True, False])
def test_sweep_rejects_unsupported_launch_args_before_setup(tmp_path: Path, dry_run: bool) -> None:
    paths = SimboxPaths(home=tmp_path / "home")
    drv = _FakeSweepDriver()
    plan = SweepPlan(
        devices=("duo",), bundle_id="com.ex.demo", launch_args=("--debug",), dry_run=dry_run
    )
    with pytest.raises(FabricError, match=r"linux-x86sim.*launch_args"):
        run_visual_sweep(paths, plan, executors={drv.node_id: (drv.probe_capabilities(), drv)})
    assert drv.calls == []


def test_run_visual_sweep_dry_run_makes_zero_mutations(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    drv = _FakeSweepDriver()
    manifest = drv.probe_capabilities()
    plan = SweepPlan(
        name="dry",
        devices=("duo",),
        postures=("both",),
        appearances=("light", "dark"),
        dry_run=True,
    )
    report = run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, drv)})
    assert report.ok is True
    assert report.dry_run is True
    assert report.planned_cells == 4
    assert drv.calls == []


def test_run_visual_sweep_baseline_update_regression_diff_and_simtrace(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    baselines_dir = tmp_path / "baselines"
    a11y_baselines_dir = tmp_path / "a11y-baselines"
    diff_out_dir = tmp_path / "diffs"
    trace_out = tmp_path / "sweep.simtrace"

    drv = _FakeSweepDriver()
    manifest = drv.probe_capabilities()

    # 1. Record baselines cleanly
    update_plan = SweepPlan(
        name="ui",
        bundle_id="com.example.demo",
        devices=("duo",),
        postures=("folded",),
        appearances=("light", "dark"),
        baselines_dir=baselines_dir,
        a11y_baselines_dir=a11y_baselines_dir,
        update_baselines=True,
        audit_accessibility=True,
    )
    up_report = run_visual_sweep(paths, update_plan, executors={manifest.node_id: (manifest, drv)})
    assert up_report.ok is True
    assert up_report.baselines_updated == 4
    assert any(call[0] == "stop" for call in drv.calls)

    # 2. Verify matching pass without stopping an already-booted device
    drv_booted = _FakeSweepDriver(already_booted=True)
    verify_plan = SweepPlan(
        name="ui",
        bundle_id="com.example.demo",
        devices=("duo",),
        postures=("folded",),
        appearances=("light", "dark"),
        baselines_dir=baselines_dir,
        a11y_baselines_dir=a11y_baselines_dir,
        audit_accessibility=True,
    )
    pass_report = run_visual_sweep(
        paths, verify_plan, executors={manifest.node_id: (manifest, drv_booted)}
    )
    assert pass_report.ok is True
    assert pass_report.passed_cells == 2
    assert not any(call[0] == "stop" for call in drv_booted.calls)

    # 3. Introduce visual regression on dark mode -> diff PNG + verified .simtrace bundle
    drv_reg = _FakeSweepDriver(
        screenshot_by_appearance={
            "light": _solid_png(120, 120, (240, 240, 240, 255)),
            "dark": _solid_png(120, 120, (250, 10, 10, 255)),  # regressed red screen!
        }
    )
    reg_plan = SweepPlan(
        name="ui",
        bundle_id="com.example.demo",
        devices=("duo",),
        postures=("folded",),
        appearances=("light", "dark"),
        baselines_dir=baselines_dir,
        diff_out_dir=diff_out_dir,
        trace_out=trace_out,
        max_diff_ratio=0.01,
    )
    reg_report = run_visual_sweep(
        paths, reg_plan, executors={manifest.node_id: (manifest, drv_reg)}
    )
    assert reg_report.ok is False
    assert reg_report.passed_cells == 1
    assert reg_report.failed_cells == 1
    failed_cell = next(c for c in reg_report.cells if not c.ok)
    assert failed_cell.status == "visual_regression"
    assert failed_cell.diff_png_path is not None
    assert Path(failed_cell.diff_png_path).is_file()
    assert reg_report.trace_path == str(trace_out)
    assert reg_report.trace_error is None
    bundle = load_simtrace(trace_out)
    assert len(bundle.diffs) == 2
    assert any(not d.passed for d in bundle.diffs)


def test_run_visual_sweep_strict_axes_budgets_and_trace_error_resilience(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    drv = _FakeSweepDriver(unsupported_axes=("appearance=liquid-glass",), memory_mb=800.0)
    manifest = drv.probe_capabilities()

    strict_plan = SweepPlan(
        name="strict",
        bundle_id="com.example.demo",
        devices=("duo",),
        appearances=("liquid-glass",),
        strict_axes=True,
    )
    strict_res = run_visual_sweep(paths, strict_plan, executors={manifest.node_id: (manifest, drv)})
    assert strict_res.ok is False
    assert strict_res.cells[0].status == "axis_unsupported"

    # Budget exceeded + symlink trace_out records trace_error without crashing
    symlink_trace = tmp_path / "evil.simtrace"
    symlink_trace.symlink_to(tmp_path / "target.simtrace")
    budget_drv = _FakeSweepDriver(memory_mb=600.0)
    budget_plan = SweepPlan(
        name="budget",
        bundle_id="com.example.demo",
        devices=("duo",),
        memory_budget_mb=256,
        trace_out=symlink_trace,
    )
    budget_res = run_visual_sweep(
        paths, budget_plan, executors={manifest.node_id: (manifest, budget_drv)}
    )
    assert budget_res.ok is False
    assert budget_res.cells[0].status == "budget_exceeded"
    assert budget_res.trace_path is None
    assert budget_res.trace_error is not None
    assert "symlink" in budget_res.trace_error.lower()


def test_drivers_satisfy_slice3_structural_protocols_and_configure_ui(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    mac = MacNativeDriver()
    x86 = LinuxX86SimDriver(paths=paths)
    kvm = LinuxKvmVmDriver(paths=paths)

    assert isinstance(mac, SweepCapableDriver)
    assert isinstance(mac, StateCapableDriver)
    assert isinstance(x86, SweepCapableDriver)
    assert isinstance(x86, StateCapableDriver)
    assert isinstance(kvm, SweepCapableDriver)

    # MacNativeDriver.configure_ui delegates to simctl ui + flags liquid-glass honestly
    seen_cmds: list[list[str]] = []

    def _fake_mac_run(
        cmd: Sequence[str], *, timeout: float = 30.0, max_bytes: int = 1024
    ) -> subprocess.CompletedProcess[str]:
        seen_cmds.append(list(cmd))
        return subprocess.CompletedProcess(list(cmd), 0, stdout="", stderr="")

    monkeypatch.setattr(mac, "_require_binary", lambda name, hint="": "/usr/bin/xcrun")
    monkeypatch.setattr(mac, "_run_tool", _fake_mac_run)
    monkeypatch.setattr(mac, "_resolve_device_udid", lambda name: "UDID-1234")
    ui_res = mac.configure_ui(
        "iPhone18",
        posture="folded",
        appearance="liquid-glass",
        dynamic_type="AX2",
        locale="ar_SA",
    )
    assert ui_res.ok is True
    assert ui_res.data["applied"]["dynamic_type"] == "AX2"
    assert ui_res.data["applied"]["locale"] == "ar_SA"
    assert "posture" in ui_res.data["unsupported_axes"]
    assert "appearance" in ui_res.data["unsupported_axes"]
    assert any("content_size" in cmd for cmd in seen_cmds)

    # LinuxX86SimDriver.configure_ui delegates posture to client.fold() + captures snapshot
    class _StubNativeClient:
        def __init__(self) -> None:
            self.folded: list[tuple[str, str]] = []

        def fold(self, name: str, *, posture: str, timeout: float = 60.0) -> str:
            self.folded.append((name, posture))
            return "ok"

        def snapshot(
            self,
            name: str,
            *,
            as_json: bool = True,
            all_elements: bool = True,
            timeout: float = 60.0,
        ) -> dict[str, Any]:
            return {"snapshot": [{"role": "button", "label": "Go"}]}

    stub_native = _StubNativeClient()
    monkeypatch.setattr(x86, "_get_client", lambda: stub_native)
    x86_ui = x86.configure_ui("duo", posture="unfolded", appearance="dark")
    assert x86_ui.ok is True
    assert stub_native.folded == [("duo", "unfolded")]
    assert "appearance" in x86_ui.data["unsupported_axes"]
    x86_a11y = x86.capture_accessibility_tree("duo")
    assert x86_a11y.ok is True
    assert x86_a11y.data["elements"][0]["label"] == "Go"

    # LinuxKvmVmDriver.configure_ui fails closed when no guest SSH bridge is registered
    kvm_ui = kvm.configure_ui("macos27", posture="folded", guest_simulator="iPhone-Duo")
    assert kvm_ui.ok is False
    assert "guest SSH bridge" in kvm_ui.detail
    kvm_a11y = kvm.capture_accessibility_tree("macos27")
    assert kvm_a11y.ok is False
    assert kvm_a11y.data["supported"] is False


def test_cli_sweep_dry_run_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "simbox-home"))
    monkeypatch.delenv("SIMBOX_CONSOLE_URL", raising=False)
    monkeypatch.setattr("simbox.fabric.discover_project_spec", lambda *a, **kw: None)
    drv = _FakeSweepDriver()
    manifest = drv.probe_capabilities()
    monkeypatch.setattr(
        "simbox.fabric.sweep.discover_fabric_executors",
        lambda paths, **kw: ({manifest.node_id: drv}, [manifest]),
    )
    rc = cli_main(
        [
            "sweep",
            "--device",
            "duo",
            "--posture",
            "both",
            "--appearance",
            "light",
            "--appearance",
            "dark",
            "--dry-run",
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["dry_run"] is True
    assert payload["planned_cells"] == 4


def test_default_generated_simbox_toml_roundtrips_sweep_both_duo_modes() -> None:
    for include_duo in (True, False):
        toml_text = render_default_simbox_toml(project_name="acme-app", include_duo=include_duo)
        spec = parse_project_spec_toml(toml_text)
        plan = sweep_plan_from_spec(spec, bundle_id="com.example.acme", dry_run=True)
        cells = expand_sweep_matrix(plan, spec=spec)
        if include_duo:
            assert {c.posture for c in cells} == {"folded", "half-portrait", "unfolded"}
            assert len(cells) == 48
        else:
            assert {c.posture for c in cells} == {"default"}
            assert len(cells) == 8


def test_sweep_boot_ownership_reconciles_production_driver_ledgers(tmp_path: Path) -> None:
    drv = _FakeSweepDriver()

    # 1. Partial boot on stopped device -> owned by sweep (must stop!)
    drv.last_boot_transition = {
        "prior_state": "stopped",
        "did_transition": True,
        "attempted": True,
        "cleanup_succeeded": None,
    }
    res_partial = DriverActionResult(
        ok=False,
        action="boot-device",
        node_id=drv.node_id,
        backend=drv.backend,
        data={"lifecycle_transition": "partial_boot", "partial_boot": True},
    )
    assert reconcile_boot_ownership(
        drv, boot_res=res_partial, boot_exc=None, created_by_ensure=False
    ) == (True, False, False, False)

    # 2. Interrupted boot after transition -> owned by sweep
    assert reconcile_boot_ownership(
        drv, boot_res=None, boot_exc=KeyboardInterrupt(), created_by_ensure=False
    ) == (True, False, False, False)

    # 3. Driver-side cleanup already succeeded -> NOT double-stopped
    drv.last_boot_transition["cleanup_succeeded"] = True
    assert reconcile_boot_ownership(
        drv, boot_res=res_partial, boot_exc=None, created_by_ensure=False
    ) == (False, False, False, False)

    # 4. Pre-existing running device -> never stopped
    drv.last_boot_transition = {
        "prior_state": "running",
        "did_transition": False,
        "attempted": False,
        "cleanup_succeeded": None,
    }
    assert reconcile_boot_ownership(drv, boot_res=None, boot_exc=None, created_by_ensure=False) == (
        False,
        True,
        False,
        False,
    )

    # 5. Ambiguous ok=True without ledger -> ownership_unknown (does NOT blindly stop)
    drv.last_boot_transition = None
    res_ambig = DriverActionResult(
        ok=True, action="boot-device", node_id=drv.node_id, backend=drv.backend
    )
    assert reconcile_boot_ownership(
        drv, boot_res=res_ambig, boot_exc=None, created_by_ensure=False
    ) == (False, False, False, True)


def test_sweep_memory_budget_unavailable_degraded_baselines_a11y_and_labels(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")

    # P3-01: Colon capability labels like gpu:amd accepted on SweepPlan
    lbl_plan = SweepPlan(required_labels=("gpu:amd", "arch:x86_64"))
    assert lbl_plan.required_labels == ("gpu:amd", "arch:x86_64")

    # P2-01: Missing memory_mb fails with budget_unavailable instead of falsely passing
    drv_nomem = _FakeSweepDriver(memory_mb=None)
    manifest = drv_nomem.probe_capabilities()
    mem_plan = SweepPlan(
        name="memcheck",
        bundle_id="com.example.demo",
        devices=("duo",),
        memory_budget_mb=512,
    )
    mem_report = run_visual_sweep(
        paths, mem_plan, executors={manifest.node_id: (manifest, drv_nomem)}
    )
    assert mem_report.ok is False
    assert mem_report.cells[0].status == "budget_unavailable"
    assert mem_report.cells[0].data["launch_mode"] == "cold"
    assert any(c[0] == "terminate_app" for c in drv_nomem.calls)

    # P2-03: Unsupported axes refuse baseline publication unless allow_degraded_baselines=True
    drv_unsup = _FakeSweepDriver(unsupported_axes=("appearance=dark",))
    base_dir = tmp_path / "degraded-base"
    refused_plan = SweepPlan(
        name="deg",
        bundle_id="com.example.demo",
        devices=("duo",),
        appearances=("dark",),
        baselines_dir=base_dir,
        update_baselines=True,
    )
    refused_rep = run_visual_sweep(
        paths, refused_plan, executors={manifest.node_id: (manifest, drv_unsup)}
    )
    assert refused_rep.ok is False
    assert refused_rep.cells[0].status == "axis_unsupported"
    assert not list(base_dir.glob("*.png")) if base_dir.exists() else True

    # Non-strict sweep with unsupported axes marks status="degraded" (not "passed")
    deg_plan = SweepPlan(
        name="deg-run",
        bundle_id="com.example.demo",
        devices=("duo",),
        appearances=("dark",),
    )
    deg_rep = run_visual_sweep(paths, deg_plan, executors={manifest.node_id: (manifest, drv_unsup)})
    assert deg_rep.ok is True
    assert deg_rep.cells[0].status == "degraded"

    # P2-11: a11y_baselines_dir implies audit_accessibility, fails missing baseline, counts updates
    a11y_dir = tmp_path / "a11y-only"
    a11y_missing_plan = SweepPlan(
        name="a11y",
        bundle_id="com.example.demo",
        devices=("duo",),
        a11y_baselines_dir=a11y_dir,
    )
    assert a11y_missing_plan.audit_accessibility is True
    a11y_miss_rep = run_visual_sweep(
        paths, a11y_missing_plan, executors={manifest.node_id: (manifest, drv_nomem)}
    )
    assert a11y_miss_rep.ok is False
    assert a11y_miss_rep.cells[0].status == "a11y_regression"

    a11y_up_plan = SweepPlan(
        name="a11y",
        bundle_id="com.example.demo",
        devices=("duo",),
        a11y_baselines_dir=a11y_dir,
        update_baselines=True,
    )
    a11y_up_rep = run_visual_sweep(
        paths, a11y_up_plan, executors={manifest.node_id: (manifest, drv_nomem)}
    )
    assert a11y_up_rep.ok is True
    assert a11y_up_rep.baselines_updated == 1

    # Identifier-only interactive button without spoken label fails VoiceOver missing_label
    id_only_audit = audit_accessibility_tree(
        [{"role": "button", "identifier": "save-btn", "frame": {"width": 48, "height": 48}}]
    )
    assert id_only_audit.passed is False
    assert id_only_audit.violations[0].kind == "missing_label"
    assert id_only_audit.violations[0].element_id == "save-btn"

    # P2-09: LinuxX86SimDriver.capture_accessibility_tree fails closed on non-JSON text fallback
    class _TextOnlyClient:
        def snapshot(self, *a: Any, **kw: Any) -> dict[str, Any]:
            return {"text": "No structured tree available"}

    x86 = LinuxX86SimDriver(paths=paths)
    monkeypatch.setattr(x86, "_get_client", lambda: _TextOnlyClient())
    bad_snap = x86.capture_accessibility_tree("duo")
    assert bad_snap.ok is False
    assert bad_snap.data.get("parse_failed") is True

    # MacNativeDriver implements AppTerminateCapableDriver
    mac = MacNativeDriver()
    assert isinstance(mac, AppTerminateCapableDriver)


def test_cli_sweep_spec_override_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "simbox-home"))
    monkeypatch.delenv("SIMBOX_CONSOLE_URL", raising=False)
    spec_file = tmp_path / "simbox.toml"
    spec_file.write_text(render_default_simbox_toml(include_duo=False), encoding="utf-8")

    captured_plans: list[SweepPlan] = []
    drv = _FakeSweepDriver()
    manifest = drv.probe_capabilities()

    def _spy_run(paths: SimboxPaths, plan: SweepPlan, **kw: Any) -> Any:
        captured_plans.append(plan)
        return run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, drv)}, **kw)

    monkeypatch.setattr("simbox.fabric.sweep.run_visual_sweep", _spy_run)
    rc = cli_main(
        [
            "sweep",
            "--spec",
            str(spec_file),
            "--name",
            "pr-visual",
            "--appearance",
            "dark",
            "--max-diff",
            "0.0",
            "--launch-budget-ms",
            "100",
            "--memory-budget-mb",
            "256",
            "--dry-run",
            "--json",
        ]
    )
    assert rc == 0
    capsys.readouterr()
    assert len(captured_plans) == 1
    p = captured_plans[0]
    assert p.appearances == ("dark",)
    # Preserved from simbox.toml instead of being discarded!
    assert p.dynamic_types == ("L", "AX3")
    assert p.locales == ("en_US", "ar_SA")
    # Overridden by CLI flags!
    assert p.max_diff_ratio == 0.0
    assert p.launch_budget_ms == 100
    assert p.memory_budget_mb == 256


def test_a11y_non_interactive_node_cannot_satisfy_interactive_baseline() -> None:
    baseline = [
        {
            "role": "AXButton",
            "label": "Checkout",
            "identifier": "btn-checkout",
            "frame": {"x": 10, "y": 10, "width": 100, "height": 48},
        },
        {
            "role": "AXButton",
            "identifier": "btn-pay",
            "label": "Pay Now",
            "frame": {"x": 10, "y": 70, "width": 100, "height": 48},
        },
    ]
    current = [
        # Same role + label, but explicitly non-interactive!
        {
            "role": "AXButton",
            "label": "Checkout",
            "identifier": "btn-checkout",
            "interactive": False,
            "frame": {"x": 10, "y": 10, "width": 100, "height": 48},
        },
        # Still interactive -> satisfied
        {
            "role": "AXButton",
            "label": "Pay Now",
            "identifier": "btn-pay",
            "interactive": True,
            "frame": {"x": 10, "y": 70, "width": 100, "height": 48},
        },
    ]
    report = audit_accessibility_tree(current, baseline_elements=baseline)
    assert report.passed is False
    assert report.missing_baseline_labels == ("button:Checkout",)
    assert any(
        v.kind == "missing_baseline_element" and v.label == "button:Checkout"
        for v in report.violations
    )


def test_sweep_unrequested_ui_axes_omitted_vs_explicit_light_appearance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "simbox-home"))
    monkeypatch.delenv("SIMBOX_CONSOLE_URL", raising=False)
    monkeypatch.setattr("simbox.fabric.discover_project_spec", lambda *a, **kw: None)

    class _X86LikeSweepDriver(_FakeSweepDriver):
        """Mirrors LinuxX86SimDriver.configure_ui: supports posture, rejects other axes."""

        def configure_ui(
            self,
            name: str,
            *,
            posture: str | None = None,
            appearance: str | None = None,
            dynamic_type: str | None = None,
            locale: str | None = None,
            timeout: float = 60.0,
        ) -> DriverActionResult:
            self.calls.append(("configure_ui", (name, posture, appearance, dynamic_type, locale)))
            applied: dict[str, str] = {}
            unsupported: dict[str, str] = {}
            if posture is not None:
                self.current_posture = posture
                applied["posture"] = posture
            if appearance is not None:
                unsupported["appearance"] = f"x86sim does not support appearance={appearance!r}"
            if dynamic_type is not None:
                unsupported["dynamic_type"] = (
                    f"x86sim does not support dynamic_type={dynamic_type!r}"
                )
            if locale is not None:
                unsupported["locale"] = f"x86sim does not support locale={locale!r}"
            return DriverActionResult(
                ok=True,
                action="configure-ui",
                node_id=self.node_id,
                backend=self.backend,
                device=name,
                data={"applied": applied, "unsupported_axes": unsupported},
            )

    # 1. Axis-free CLI sweep skips configure_ui entirely and publishes baselines cleanly
    drv_clean = _X86LikeSweepDriver()
    manifest = drv_clean.probe_capabilities()
    monkeypatch.setattr(
        "simbox.fabric.sweep.discover_fabric_executors",
        lambda paths, **kw: ({manifest.node_id: drv_clean}, [manifest]),
    )
    base_dir_ok = tmp_path / "axis-free-baselines"
    rc_ok = cli_main(
        [
            "sweep",
            "--device",
            "duo",
            "--bundle-id",
            "com.example.demo",
            "--baselines-dir",
            str(base_dir_ok),
            "--update-baselines",
            "--json",
        ]
    )
    assert rc_ok == 0
    ok_payload = json.loads(capsys.readouterr().out)
    assert ok_payload["ok"] is True
    assert ok_payload["baselines_updated"] == 1
    assert not any(c[0] == "configure_ui" for c in drv_clean.calls)

    # 2. Explicit --appearance light sends appearance="light" and trips degraded-baseline guard
    drv_explicit = _X86LikeSweepDriver()
    monkeypatch.setattr(
        "simbox.fabric.sweep.discover_fabric_executors",
        lambda paths, **kw: ({manifest.node_id: drv_explicit}, [manifest]),
    )
    base_dir_blocked = tmp_path / "explicit-light-baselines"
    rc_blocked = cli_main(
        [
            "sweep",
            "--device",
            "duo",
            "--appearance",
            "light",
            "--bundle-id",
            "com.example.demo",
            "--baselines-dir",
            str(base_dir_blocked),
            "--update-baselines",
            "--json",
        ]
    )
    assert rc_blocked == 1
    blocked_payload = json.loads(capsys.readouterr().out)
    assert blocked_payload["ok"] is False
    assert blocked_payload["cells"][0]["status"] == "axis_unsupported"
    assert blocked_payload["baselines_updated"] == 0
    assert not base_dir_blocked.exists()
    ui_calls = [c[1] for c in drv_explicit.calls if c[0] == "configure_ui"]
    assert ui_calls == [("duo", None, "light", None, None)]

    # 3. Posture-only sweep sends only posture (not appearance/dynamic_type/locale) and passes
    drv_posture = _X86LikeSweepDriver()
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    posture_base = tmp_path / "posture-baselines"
    posture_plan = SweepPlan(
        name="fold-only",
        bundle_id="com.example.demo",
        devices=("duo",),
        postures=("folded",),
        baselines_dir=posture_base,
        update_baselines=True,
    )
    posture_rep = run_visual_sweep(
        paths, posture_plan, executors={manifest.node_id: (manifest, drv_posture)}
    )
    assert posture_rep.ok is True
    assert posture_rep.baselines_updated == 1
    assert [c[1] for c in drv_posture.calls if c[0] == "configure_ui"] == [
        ("duo", "folded", None, None, None)
    ]


def test_sweep_defers_baseline_writes_until_all_cell_checks_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    baselines_dir = tmp_path / "baselines"
    a11y_baselines_dir = tmp_path / "a11y-baselines"
    baselines_dir.mkdir()
    a11y_baselines_dir.mkdir()

    cell_id = "duo__default__light__L__en_US"
    vis_file = baselines_dir / f"{cell_id}.png"
    a11y_file = a11y_baselines_dir / f"{cell_id}.a11y.json"
    original_png = _solid_png(120, 120, (10, 20, 30, 255))
    original_a11y = json.dumps({"elements": [{"role": "AXButton", "label": "Sentinel"}]})
    vis_file.write_bytes(original_png)
    a11y_file.write_text(original_a11y, encoding="utf-8")

    # 1. Failing launch budget leaves BOTH visual PNG and a11y JSON untouched
    clock = {"now": 100.0}

    class _SlowLaunchDriver(_FakeSweepDriver):
        def launch_app(
            self,
            name: str,
            bundle_id: str,
            *,
            args: Sequence[str] = (),
            timeout: float = 60.0,
        ) -> DriverActionResult:
            clock["now"] += 0.5  # Deterministic 500 ms launch latency
            return super().launch_app(name, bundle_id, args=args, timeout=timeout)

    drv_slow = _SlowLaunchDriver(
        screenshot_by_appearance={"light": _solid_png(120, 120, (250, 250, 250, 255))}
    )
    manifest = drv_slow.probe_capabilities()
    monkeypatch.setattr("simbox.fabric.sweep.time.monotonic", lambda: clock["now"])
    launch_plan = SweepPlan(
        name="launch-fail",
        bundle_id="com.example.demo",
        devices=("duo",),
        baselines_dir=baselines_dir,
        a11y_baselines_dir=a11y_baselines_dir,
        update_baselines=True,
        launch_budget_ms=100,
    )
    launch_rep = run_visual_sweep(
        paths, launch_plan, executors={manifest.node_id: (manifest, drv_slow)}
    )
    assert launch_rep.ok is False
    assert launch_rep.cells[0].status == "budget_exceeded"
    assert launch_rep.baselines_updated == 0
    assert vis_file.read_bytes() == original_png
    assert a11y_file.read_text(encoding="utf-8") == original_a11y

    # Restore real monotonic for remaining checks
    monkeypatch.undo()

    # 2. Failing memory budget leaves BOTH visual PNG and a11y JSON untouched
    drv_mem = _FakeSweepDriver(
        memory_mb=900.0,
        screenshot_by_appearance={"light": _solid_png(120, 120, (250, 250, 250, 255))},
    )
    mem_plan = SweepPlan(
        name="mem-fail",
        bundle_id="com.example.demo",
        devices=("duo",),
        baselines_dir=baselines_dir,
        a11y_baselines_dir=a11y_baselines_dir,
        update_baselines=True,
        memory_budget_mb=256,
    )
    mem_rep = run_visual_sweep(paths, mem_plan, executors={manifest.node_id: (manifest, drv_mem)})
    assert mem_rep.ok is False
    assert mem_rep.cells[0].status == "budget_exceeded"
    assert mem_rep.baselines_updated == 0
    assert vis_file.read_bytes() == original_png
    assert a11y_file.read_text(encoding="utf-8") == original_a11y

    # 3. Failing a11y audit leaves BOTH visual PNG and a11y JSON untouched
    drv_bad_a11y = _FakeSweepDriver(
        a11y_elements=[
            {"role": "AXButton", "frame": {"x": 10, "y": 10, "width": 50, "height": 50}},
        ],
        screenshot_by_appearance={"light": _solid_png(120, 120, (250, 250, 250, 255))},
    )
    a11y_plan = SweepPlan(
        name="a11y-fail",
        bundle_id="com.example.demo",
        devices=("duo",),
        baselines_dir=baselines_dir,
        a11y_baselines_dir=a11y_baselines_dir,
        update_baselines=True,
    )
    a11y_rep = run_visual_sweep(
        paths, a11y_plan, executors={manifest.node_id: (manifest, drv_bad_a11y)}
    )
    assert a11y_rep.ok is False
    assert a11y_rep.cells[0].status == "a11y_regression"
    assert a11y_rep.baselines_updated == 0
    assert vis_file.read_bytes() == original_png
    assert a11y_file.read_text(encoding="utf-8") == original_a11y


def test_sweep_a11y_unsupported_fails_closed_with_a11y_baselines_dir(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    drv = _FakeSweepDriver(a11y_supported=False)
    manifest = drv.probe_capabilities()

    # 1. Optional --a11y without --a11y-baselines-dir stays warning-only (when not strict)
    opt_plan = SweepPlan(
        name="opt-a11y",
        bundle_id="com.example.demo",
        devices=("duo",),
        audit_accessibility=True,
    )
    opt_rep = run_visual_sweep(paths, opt_plan, executors={manifest.node_id: (manifest, drv)})
    assert opt_rep.ok is True
    assert opt_rep.cells[0].a11y_report is not None
    assert opt_rep.cells[0].a11y_report.supported is False
    assert opt_rep.cells[0].a11y_report.passed is True
    assert len(opt_rep.cells[0].warnings) >= 1

    # 2. Explicit --a11y-baselines-dir + --update-baselines MUST fail closed even without strict
    a11y_dir = tmp_path / "a11y-base"
    upd_plan = SweepPlan(
        name="a11y-upd",
        bundle_id="com.example.demo",
        devices=("duo",),
        a11y_baselines_dir=a11y_dir,
        update_baselines=True,
        strict_axes=False,
    )
    upd_rep = run_visual_sweep(paths, upd_plan, executors={manifest.node_id: (manifest, drv)})
    assert upd_rep.ok is False
    assert upd_rep.cells[0].status == "a11y_regression"
    assert upd_rep.cells[0].a11y_report is not None
    assert upd_rep.cells[0].a11y_report.supported is False
    assert upd_rep.cells[0].a11y_report.passed is False
    assert upd_rep.baselines_updated == 0
    assert not a11y_dir.exists()

    # 3. Explicit --a11y-baselines-dir in verify mode MUST also fail closed
    chk_plan = SweepPlan(
        name="a11y-chk",
        bundle_id="com.example.demo",
        devices=("duo",),
        a11y_baselines_dir=a11y_dir,
        strict_axes=False,
    )
    chk_rep = run_visual_sweep(paths, chk_plan, executors={manifest.node_id: (manifest, drv)})
    assert chk_rep.ok is False
    assert chk_rep.cells[0].status == "a11y_regression"


def test_sweep_isolates_per_cell_errors_and_still_writes_simtrace(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    a11y_dir = tmp_path / "a11y-baselines"
    a11y_dir.mkdir()
    trace_out = tmp_path / "isolated.simtrace"

    # Cell 1 has corrupt JSON; cell 2 has a valid baseline matching _FakeSweepDriver
    (a11y_dir / "duo__default__light__L__en_US.a11y.json").write_text(
        "{not valid json", encoding="utf-8"
    )
    (a11y_dir / "duo__default__dark__L__en_US.a11y.json").write_text(
        json.dumps({"elements": [{"role": "AXButton", "label": "Continue"}]}),
        encoding="utf-8",
    )

    drv = _FakeSweepDriver()
    manifest = drv.probe_capabilities()
    plan = SweepPlan(
        name="isolate",
        bundle_id="com.example.demo",
        devices=("duo",),
        appearances=("light", "dark"),
        a11y_baselines_dir=a11y_dir,
        trace_out=trace_out,
    )
    report = run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, drv)})
    assert report.ok is False
    assert report.total_cells == 2
    assert report.failed_cells == 1
    assert report.passed_cells == 1
    assert report.cells[0].ok is False
    assert report.cells[0].status == "failed"
    assert "invalid json" in report.cells[0].detail.lower()
    assert report.cells[1].ok is True
    assert report.cells[1].status == "passed"
    assert report.trace_path == str(trace_out)
    assert report.trace_error is None
    bundle = load_simtrace(trace_out)
    assert len(bundle.runs) == 2


def test_expand_sweep_matrix_deterministic_non_colliding_cell_ids() -> None:
    cells_ab = expand_sweep_matrix(SweepPlan(devices=("duo", "duo-")))
    cells_ba = expand_sweep_matrix(SweepPlan(devices=("duo-", "duo")))
    cells_only_b = expand_sweep_matrix(SweepPlan(devices=("duo-",)))

    ids_ab = {c.device: c.cell_id for c in cells_ab}
    ids_ba = {c.device: c.cell_id for c in cells_ba}
    ids_only_b = {c.device: c.cell_id for c in cells_only_b}

    assert ids_ab["duo"] != ids_ab["duo-"]
    assert ids_ab == ids_ba
    assert ids_only_b["duo-"] == ids_ab["duo-"]
    assert ids_ab["duo"] == "duo__default__light__L__en_US"
    assert ids_ab["duo-"] == "duo-__default__light__L__en_US"

    # Case-colliding device names fail closed instead of assigning order-dependent -2 suffixes
    with pytest.raises(FabricError, match="colliding cell_id"):
        expand_sweep_matrix(SweepPlan(devices=("duo", "Duo")))


def test_cli_sweep_named_spec_preserves_explicit_selectors_for_undeclared_device(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "simbox-home"))
    monkeypatch.delenv("SIMBOX_CONSOLE_URL", raising=False)
    spec_file = tmp_path / "simbox.toml"
    spec_file.write_text(render_default_simbox_toml(include_duo=True), encoding="utf-8")

    captured_plans: list[SweepPlan] = []
    drv = _FakeSweepDriver(supported_runtimes=("iOS 27.2 (24B8117)",))
    manifest = drv.probe_capabilities()

    def _spy_run(paths: SimboxPaths, plan: SweepPlan, **kw: Any) -> Any:
        captured_plans.append(plan)
        return run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, drv)}, **kw)

    monkeypatch.setattr("simbox.fabric.sweep.run_visual_sweep", _spy_run)
    rc = cli_main(
        [
            "sweep",
            "--spec",
            str(spec_file),
            "--name",
            "pr-visual",
            "--device",
            "scratch",
            "--runtime",
            "27.2",
            "--platform",
            "ios",
            "--preset",
            "iphone18",
            "--dry-run",
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert len(captured_plans) == 1
    plan = captured_plans[0]
    assert plan.devices == ("scratch",)
    assert plan.platform == "ios"
    assert plan.preset == "iphone18"
    assert plan.runtime == "27.2"
    first_cell = payload["cells"][0]["cell"]
    assert first_cell["device"] == "scratch"
    assert first_cell["platform"] == "ios"
    assert first_cell["preset"] == "iphone18"
    assert first_cell["runtime"] == "27.2"


def test_sweep_baselines_updated_counts_individual_files_written(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    drv = _FakeSweepDriver()
    manifest = drv.probe_capabilities()

    # Single cell updating both visual PNG and a11y JSON -> baselines_updated == 2
    both_plan = SweepPlan(
        name="both-files",
        bundle_id="com.example.demo",
        devices=("duo",),
        baselines_dir=tmp_path / "vis",
        a11y_baselines_dir=tmp_path / "a11y",
        update_baselines=True,
    )
    both_rep = run_visual_sweep(paths, both_plan, executors={manifest.node_id: (manifest, drv)})
    assert both_rep.ok is True
    assert both_rep.baselines_updated == 2
    assert both_rep.cells[0].visual_baseline_written is True
    assert both_rep.cells[0].a11y_baseline_written is True

    # Single cell updating only visual PNG -> baselines_updated == 1
    vis_only_plan = SweepPlan(
        name="vis-only",
        bundle_id="com.example.demo",
        devices=("duo",),
        baselines_dir=tmp_path / "vis-only",
        update_baselines=True,
    )
    vis_rep = run_visual_sweep(paths, vis_only_plan, executors={manifest.node_id: (manifest, drv)})
    assert vis_rep.ok is True
    assert vis_rep.baselines_updated == 1
    assert vis_rep.cells[0].visual_baseline_written is True
    assert vis_rep.cells[0].a11y_baseline_written is False


def test_a11y_tree_truncation_boundary_10000_vs_10001(tmp_path: Path) -> None:
    exact_10k = [{"role": "AXStaticText", "label": f"t-{i}"} for i in range(10_000)]
    rep_10k = audit_accessibility_tree(exact_10k)
    assert rep_10k.passed is True
    assert rep_10k.element_count == 10_000
    assert not any(v.kind == "a11y_tree_truncated" for v in rep_10k.violations)

    over_10k = [*exact_10k, {"role": "AXStaticText", "label": "t-10000"}]
    rep_over = audit_accessibility_tree(over_10k)
    assert rep_over.passed is False
    assert rep_over.element_count == 10_000
    assert any(v.kind == "a11y_tree_truncated" for v in rep_over.violations)

    # Update mode refuses to publish truncated baselines (neither visual PNG nor a11y JSON)
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    vis_dir = tmp_path / "vis-trunc"
    a11y_dir = tmp_path / "a11y-trunc"
    drv = _FakeSweepDriver(a11y_elements=over_10k)
    manifest = drv.probe_capabilities()
    plan = SweepPlan(
        name="trunc-update",
        bundle_id="com.example.demo",
        devices=("duo",),
        baselines_dir=vis_dir,
        a11y_baselines_dir=a11y_dir,
        update_baselines=True,
    )
    rep = run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, drv)})
    assert rep.ok is False
    assert rep.cells[0].status == "a11y_regression"
    assert rep.baselines_updated == 0
    assert not vis_dir.exists()
    assert not a11y_dir.exists()


def test_sweep_a11y_viewport_clipping_respects_pixel_scale(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    # 3x Retina width (1170 px -> 390 pt viewport width); element at x=400 pt is clipped!
    retina_png = _solid_png(1170, 300, (240, 240, 240, 255))
    clipped_elements = [
        {
            "role": "AXButton",
            "label": "OffscreenRight",
            "identifier": "btn-off",
            "frame": {"x": 400, "y": 10, "width": 60, "height": 48},
        }
    ]
    drv_scaled = _FakeSweepDriver(
        a11y_elements=clipped_elements,
        a11y_extra_data={"scale": 3.0},
        screenshot_by_appearance={"light": retina_png},
    )
    manifest = drv_scaled.probe_capabilities()
    plan = SweepPlan(
        name="scale-clip",
        bundle_id="com.example.demo",
        devices=("duo",),
        audit_accessibility=True,
    )
    rep = run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, drv_scaled)})
    assert rep.ok is False
    assert rep.cells[0].status == "a11y_regression"
    assert rep.cells[0].a11y_report is not None
    assert any(v.kind == "zero_or_clipped_frame" for v in rep.cells[0].a11y_report.violations)

    # Explicit viewport_points also enforces clipping in point space
    drv_vp = _FakeSweepDriver(
        a11y_elements=clipped_elements,
        a11y_extra_data={"viewport_points": {"width": 390.0, "height": 844.0}},
        screenshot_by_appearance={"light": _solid_png(120, 120, (240, 240, 240, 255))},
    )
    rep_vp = run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, drv_vp)})
    assert rep_vp.ok is False
    assert rep_vp.cells[0].a11y_report is not None
    assert any(v.kind == "zero_or_clipped_frame" for v in rep_vp.cells[0].a11y_report.violations)

    # When scale/viewport_points is unknown and PNG doesn't match preset resolution,
    # point frames are NOT compared against raw unscaled pixels
    drv_unknown_scale = _FakeSweepDriver(
        a11y_elements=clipped_elements,
        screenshot_by_appearance={"light": _solid_png(120, 120, (240, 240, 240, 255))},
    )
    rep_unknown = run_visual_sweep(
        paths, plan, executors={manifest.node_id: (manifest, drv_unknown_scale)}
    )
    assert rep_unknown.ok is True


def test_cli_sweep_rejects_kvm_backend_and_prints_cleanup_warnings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "simbox-home"))
    monkeypatch.delenv("SIMBOX_CONSOLE_URL", raising=False)
    monkeypatch.setattr("simbox.fabric.discover_project_spec", lambda *a, **kw: None)

    # 1. --backend linux-kvm-vm is rejected by argparse choices
    with pytest.raises(SystemExit) as exc_info:
        cli_main(["sweep", "--backend", "linux-kvm-vm", "--dry-run"])
    assert exc_info.value.code == 2
    err_text = capsys.readouterr().err
    assert "linux-kvm-vm" in err_text

    # 2. Text output surfaces report.cleanup_warnings after cell results
    drv = _FakeSweepDriver(stop_ok=False, stop_detail="simulator refused shutdown")
    manifest = drv.probe_capabilities()
    monkeypatch.setattr(
        "simbox.fabric.sweep.discover_fabric_executors",
        lambda paths, **kw: ({manifest.node_id: drv}, [manifest]),
    )
    rc = cli_main(["sweep", "--device", "duo", "--bundle-id", "com.example.demo"])
    assert rc == 0
    out_text = capsys.readouterr().out
    assert "cleanup_warning:" in out_text
    assert "simulator refused shutdown" in out_text


def test_cli_sweep_runtime_override_honored_for_spec_declared_devices(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "simbox-home"))
    monkeypatch.delenv("SIMBOX_CONSOLE_URL", raising=False)
    spec_toml = """
schema_version = 1

[project]
name = "runtime-override-demo"

[devices.duo]
platform = "ios"
preset = "iphone-duo"

[devices.legacy]
platform = "ios"
preset = "iphone-18-pro"
runtime = "26.0"

[sweeps.pr-visual]
devices = ["duo", "legacy"]
postures = ["folded"]
appearances = ["light"]
dynamic_types = ["L"]
locales = ["en_US"]
"""
    spec_file = tmp_path / "simbox.toml"
    spec_file.write_text(spec_toml, encoding="utf-8")

    drv = _FakeSweepDriver(supported_runtimes=("iOS 27.2 (24B8117)", "iOS 26.0 (23A100)"))
    manifest = drv.probe_capabilities()
    monkeypatch.setattr(
        "simbox.fabric.sweep.discover_fabric_executors",
        lambda paths, **kw: ({manifest.node_id: drv}, [manifest]),
    )

    # 1. Explicit --runtime overrides BOTH spec-declared devices (no runtime & existing runtime)
    rc_override = cli_main(
        [
            "sweep",
            "--spec",
            str(spec_file),
            "--name",
            "pr-visual",
            "--device",
            "duo",
            "--device",
            "legacy",
            "--runtime",
            "27.2",
            "--dry-run",
            "--json",
        ]
    )
    assert rc_override == 0
    override_payload = json.loads(capsys.readouterr().out)
    runtimes_override = {
        c["cell"]["device"]: c["cell"]["runtime"] for c in override_payload["cells"]
    }
    assert runtimes_override == {"duo": "27.2", "legacy": "27.2"}

    # 2. Omitting --runtime preserves each spec-declared device's configured runtime verbatim
    rc_default = cli_main(
        [
            "sweep",
            "--spec",
            str(spec_file),
            "--name",
            "pr-visual",
            "--dry-run",
            "--json",
        ]
    )
    assert rc_default == 0
    default_payload = json.loads(capsys.readouterr().out)
    runtimes_default = {c["cell"]["device"]: c["cell"]["runtime"] for c in default_payload["cells"]}
    assert runtimes_default == {"duo": None, "legacy": "26.0"}

    # 3. Direct sweep_plan_from_spec distinguishes fallback default_runtime vs runtime_override
    spec = parse_project_spec_toml(spec_toml)
    fallback_plan = sweep_plan_from_spec(
        spec,
        "pr-visual",
        devices=("duo", "legacy", "scratch"),
        default_runtime="27.2",
        dry_run=True,
    )
    fallback_cells = {c.device: c.runtime for c in expand_sweep_matrix(fallback_plan, spec=spec)}
    assert fallback_cells == {"duo": None, "legacy": "26.0", "scratch": "27.2"}

    explicit_plan = sweep_plan_from_spec(
        spec,
        "pr-visual",
        devices=("duo", "legacy", "scratch"),
        runtime_override="27.2",
        dry_run=True,
    )
    explicit_cells = {c.device: c.runtime for c in expand_sweep_matrix(explicit_plan, spec=spec)}
    assert explicit_cells == {"duo": "27.2", "legacy": "27.2", "scratch": "27.2"}


def test_sweep_a11y_pixel_frames_normalized_with_scale_and_unknown_scale_skips_pt_check(
    tmp_path: Path,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    retina_png = _solid_png(1170, 2532, (240, 240, 240, 255))
    plan = SweepPlan(
        name="px-scale",
        bundle_id="com.example.demo",
        devices=("duo",),
        audit_accessibility=True,
    )

    # 1. frame_units="pixels" + scale=3.0 on 1170x2532 PNG (390x844 pt):
    #    in-bounds button at x=600 px (200 pt), 132x132 px (44x44 pt) PASSES!
    ok_btn = [
        {
            "role": "AXButton",
            "label": "Continue",
            "identifier": "btn-ok",
            "frame": {"x": 600, "y": 100, "width": 132, "height": 132},
        }
    ]
    drv_ok = _FakeSweepDriver(
        a11y_elements=ok_btn,
        a11y_extra_data={"frame_units": "pixels", "scale": 3.0},
        screenshot_by_appearance={"light": retina_png},
    )
    manifest = drv_ok.probe_capabilities()
    rep_ok = run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, drv_ok)})
    assert rep_ok.ok is True
    assert rep_ok.cells[0].a11y_report is not None
    assert rep_ok.cells[0].a11y_report.passed is True
    assert rep_ok.cells[0].a11y_report.violations == ()

    # 2. 90x90 px at 3x == 30x30 pt -> FAILS small_touch_target!
    small_btn = [
        {
            "role": "AXButton",
            "label": "Tiny",
            "identifier": "btn-tiny",
            "frame": {"x": 600, "y": 100, "width": 90, "height": 90},
        }
    ]
    drv_small = _FakeSweepDriver(
        a11y_elements=small_btn,
        a11y_extra_data={"frame_units": "pixels", "scale": 3.0},
        screenshot_by_appearance={"light": retina_png},
    )
    rep_small = run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, drv_small)})
    assert rep_small.ok is False
    assert rep_small.cells[0].a11y_report is not None
    assert {v.kind for v in rep_small.cells[0].a11y_report.violations} == {"small_touch_target"}

    # 3. x=1200 px at 3x == 400 pt (>= 390 pt viewport) -> FAILS zero_or_clipped_frame!
    clipped_btn = [
        {
            "role": "AXButton",
            "label": "Offscreen",
            "identifier": "btn-clip",
            "frame": {"x": 1200, "y": 100, "width": 132, "height": 132},
        }
    ]
    drv_clip = _FakeSweepDriver(
        a11y_elements=clipped_btn,
        a11y_extra_data={"frame_units": "pixels", "scale": 3.0},
        screenshot_by_appearance={"light": retina_png},
    )
    rep_clip = run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, drv_clip)})
    assert rep_clip.ok is False
    assert rep_clip.cells[0].a11y_report is not None
    assert {v.kind for v in rep_clip.cells[0].a11y_report.violations} == {"zero_or_clipped_frame"}

    # 4. frame_units="pixels" WITHOUT scale: raw pixel viewport clipping applies,
    #    and 44 pt touch-target check is skipped with a clear warning
    small_px_no_scale = [
        {
            "role": "AXButton",
            "label": "UnknownScale",
            "identifier": "btn-raw-px",
            "frame": {"x": 600, "y": 100, "width": 30, "height": 30},
        }
    ]
    drv_no_scale = _FakeSweepDriver(
        a11y_elements=small_px_no_scale,
        a11y_extra_data={"frame_units": "pixels"},
        screenshot_by_appearance={"light": retina_png},
    )
    rep_no_scale = run_visual_sweep(
        paths, plan, executors={manifest.node_id: (manifest, drv_no_scale)}
    )
    assert rep_no_scale.ok is True
    assert rep_no_scale.cells[0].a11y_report is not None
    assert rep_no_scale.cells[0].a11y_report.violations == ()
    assert any("touch-target" in w.lower() for w in rep_no_scale.cells[0].a11y_report.warnings)
    assert any("touch-target" in w.lower() for w in rep_no_scale.cells[0].warnings)

    drv_no_scale_clip = _FakeSweepDriver(
        a11y_elements=clipped_btn,
        a11y_extra_data={"frame_units": "pixels"},
        screenshot_by_appearance={"light": retina_png},
    )
    rep_no_scale_clip = run_visual_sweep(
        paths, plan, executors={manifest.node_id: (manifest, drv_no_scale_clip)}
    )
    assert rep_no_scale_clip.ok is False
    assert rep_no_scale_clip.cells[0].a11y_report is not None
    assert {v.kind for v in rep_no_scale_clip.cells[0].a11y_report.violations} == {
        "zero_or_clipped_frame"
    }


def test_sweep_a11y_baseline_strips_child_links_preventing_double_count_truncation(
    tmp_path: Path,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    a11y_dir = tmp_path / "a11y-baselines"

    leaves = [{"role": "AXStaticText", "label": f"row-{i}"} for i in range(5_998)]
    nested_tree = [
        {
            "role": "AXWindow",
            "label": "MainWindow",
            "children": [
                {
                    "role": "AXGroup",
                    "label": "Content",
                    "subviews": leaves,
                    "elements": [
                        {
                            "role": "AXButton",
                            "label": "Continue",
                            "identifier": "btn-continue",
                            "frame": {"x": 20, "y": 40, "width": 120, "height": 48},
                        }
                    ],
                }
            ],
        }
    ]
    drv = _FakeSweepDriver(a11y_elements=nested_tree)
    manifest = drv.probe_capabilities()

    # 1. Update baseline -> saves flat elements with zero child container links
    update_plan = SweepPlan(
        name="nested-a11y",
        bundle_id="com.example.demo",
        devices=("duo",),
        a11y_baselines_dir=a11y_dir,
        update_baselines=True,
    )
    upd_rep = run_visual_sweep(paths, update_plan, executors={manifest.node_id: (manifest, drv)})
    assert upd_rep.ok is True
    assert upd_rep.baselines_updated == 1

    saved_path = a11y_dir / "duo__default__light__L__en_US.a11y.json"
    saved_doc = json.loads(saved_path.read_text(encoding="utf-8"))
    saved_elements = saved_doc["elements"]
    assert len(saved_elements) == 6_001
    for elem in saved_elements:
        assert "children" not in elem
        assert "elements" not in elem
        assert "subviews" not in elem

    # 2. Subsequent verification reloads baseline cleanly without double-counting/truncation
    verify_plan = SweepPlan(
        name="nested-a11y",
        bundle_id="com.example.demo",
        devices=("duo",),
        a11y_baselines_dir=a11y_dir,
    )
    ver_rep = run_visual_sweep(paths, verify_plan, executors={manifest.node_id: (manifest, drv)})
    assert ver_rep.ok is True
    assert ver_rep.cells[0].a11y_report is not None
    assert ver_rep.cells[0].a11y_report.passed is True
    assert ver_rep.cells[0].a11y_report.element_count == 6_001


def test_sweep_baseline_verification_blocks_unsupported_axes_unless_allowed(
    tmp_path: Path,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    vis_dir = tmp_path / "vis-baselines"
    a11y_dir = tmp_path / "a11y-baselines"

    # Seed valid dark-mode baselines first using a full-support driver
    drv_full = _FakeSweepDriver()
    manifest = drv_full.probe_capabilities()
    seed_plan = SweepPlan(
        name="seed",
        bundle_id="com.example.demo",
        devices=("duo",),
        appearances=("dark",),
        baselines_dir=vis_dir,
        a11y_baselines_dir=a11y_dir,
        update_baselines=True,
    )
    assert run_visual_sweep(paths, seed_plan, executors={manifest.node_id: (manifest, drv_full)}).ok

    # Driver reports appearance=dark unsupported (even if screenshot matches)
    drv_unsup = _FakeSweepDriver(unsupported_axes=("appearance=dark",))

    # 1. Visual baseline verification fails without allow_degraded_baselines
    vis_verify = SweepPlan(
        name="vis-verify",
        bundle_id="com.example.demo",
        devices=("duo",),
        appearances=("dark",),
        baselines_dir=vis_dir,
    )
    vis_rep = run_visual_sweep(
        paths, vis_verify, executors={manifest.node_id: (manifest, drv_unsup)}
    )
    assert vis_rep.ok is False
    assert vis_rep.cells[0].status == "axis_unsupported"
    assert "appearance=dark" in vis_rep.cells[0].detail
    assert "--allow-degraded-baselines" in vis_rep.cells[0].detail

    # 2. A11y baseline verification also fails without allow_degraded_baselines
    a11y_verify = SweepPlan(
        name="a11y-verify",
        bundle_id="com.example.demo",
        devices=("duo",),
        appearances=("dark",),
        a11y_baselines_dir=a11y_dir,
    )
    a11y_rep = run_visual_sweep(
        paths, a11y_verify, executors={manifest.node_id: (manifest, drv_unsup)}
    )
    assert a11y_rep.ok is False
    assert a11y_rep.cells[0].status == "axis_unsupported"
    assert "--allow-degraded-baselines" in a11y_rep.cells[0].detail

    # 3. With allow_degraded_baselines=True (strict_axes=False), matching verify passes
    allowed_verify = SweepPlan(
        name="allowed-verify",
        bundle_id="com.example.demo",
        devices=("duo",),
        appearances=("dark",),
        baselines_dir=vis_dir,
        a11y_baselines_dir=a11y_dir,
        allow_degraded_baselines=True,
    )
    allowed_rep = run_visual_sweep(
        paths, allowed_verify, executors={manifest.node_id: (manifest, drv_unsup)}
    )
    assert allowed_rep.ok is True
    assert allowed_rep.cells[0].status == "degraded"

    # 3b. Opt-in must still run the visual baseline comparison and catch regressions
    light_png = _solid_png(120, 120, (240, 240, 240, 255))
    drv_unsup_diff = _FakeSweepDriver(
        unsupported_axes=("appearance=dark",),
        screenshot_by_appearance={"light": light_png, "dark": light_png},
    )
    diff_rep = run_visual_sweep(
        paths, allowed_verify, executors={manifest.node_id: (manifest, drv_unsup_diff)}
    )
    assert diff_rep.ok is False
    assert diff_rep.cells[0].status == "visual_regression"

    # 4. strict_axes=True still fails even if allow_degraded_baselines=True
    strict_verify = SweepPlan(
        name="strict-verify",
        bundle_id="com.example.demo",
        devices=("duo",),
        appearances=("dark",),
        baselines_dir=vis_dir,
        allow_degraded_baselines=True,
        strict_axes=True,
    )
    strict_rep = run_visual_sweep(
        paths, strict_verify, executors={manifest.node_id: (manifest, drv_unsup)}
    )
    assert strict_rep.ok is False
    assert strict_rep.cells[0].status == "axis_unsupported"


def test_sweep_update_enforces_a11y_baseline_byte_cap_before_writing_either_file(
    tmp_path: Path,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    vis_dir = tmp_path / "vis-cap"
    a11y_dir = tmp_path / "a11y-cap"
    vis_dir.mkdir()
    a11y_dir.mkdir()

    cell_id = "duo__default__light__L__en_US"
    vis_file = vis_dir / f"{cell_id}.png"
    a11y_file = a11y_dir / f"{cell_id}.a11y.json"
    sentinel_png = _solid_png(120, 120, (15, 25, 35, 255))
    sentinel_a11y = json.dumps({"elements": [{"role": "AXButton", "label": "Keep"}]}) + "\n"
    vis_file.write_bytes(sentinel_png)
    a11y_file.write_text(sentinel_a11y, encoding="utf-8")

    # Craft an element whose JSON serialization without "\n" equals MAX_A11Y_BASELINE_BYTES,
    # so WITH the trailing newline it is MAX_A11Y_BASELINE_BYTES + 1 bytes!
    template_elem: dict[str, Any] = {
        "role": "AXButton",
        "label": "Save",
        "identifier": "btn-save",
        "frame": {"x": 10, "y": 10, "width": 100, "height": 48},
        "blob": "",
    }
    base_serialized = json.dumps({"elements": [template_elem]}, indent=2, sort_keys=True)
    pad_len = MAX_A11Y_BASELINE_BYTES - len(base_serialized.encode("utf-8"))
    assert pad_len > 0

    oversized_elem = dict(template_elem, blob="x" * pad_len)
    oversized_payload = (
        json.dumps({"elements": [oversized_elem]}, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    assert len(oversized_payload) == MAX_A11Y_BASELINE_BYTES + 1

    drv_over = _FakeSweepDriver(
        a11y_elements=[oversized_elem],
        screenshot_by_appearance={"light": _solid_png(120, 120, (250, 250, 250, 255))},
    )
    manifest = drv_over.probe_capabilities()
    plan = SweepPlan(
        name="cap-check",
        bundle_id="com.example.demo",
        devices=("duo",),
        baselines_dir=vis_dir,
        a11y_baselines_dir=a11y_dir,
        update_baselines=True,
    )
    rep_over = run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, drv_over)})
    assert rep_over.ok is False
    assert rep_over.cells[0].status == "failed"
    assert rep_over.baselines_updated == 0
    assert rep_over.cells[0].visual_baseline_written is False
    assert rep_over.cells[0].a11y_baseline_written is False
    assert "exceeds maximum size" in rep_over.cells[0].detail.lower()
    # Neither visual PNG nor a11y JSON on disk was modified!
    assert vis_file.read_bytes() == sentinel_png
    assert a11y_file.read_text(encoding="utf-8") == sentinel_a11y

    # Exact cap (MAX_A11Y_BASELINE_BYTES including trailing newline) succeeds AND verifies cleanly!
    exact_elem = dict(template_elem, blob="x" * (pad_len - 1))
    exact_payload = (
        json.dumps({"elements": [exact_elem]}, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    assert len(exact_payload) == MAX_A11Y_BASELINE_BYTES

    drv_exact = _FakeSweepDriver(
        a11y_elements=[exact_elem],
        screenshot_by_appearance={"light": _solid_png(120, 120, (250, 250, 250, 255))},
    )
    rep_exact = run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, drv_exact)})
    assert rep_exact.ok is True
    assert rep_exact.baselines_updated == 2
    assert a11y_file.stat().st_size == MAX_A11Y_BASELINE_BYTES

    verify_plan = SweepPlan(
        name="cap-check",
        bundle_id="com.example.demo",
        devices=("duo",),
        baselines_dir=vis_dir,
        a11y_baselines_dir=a11y_dir,
    )
    rep_ver = run_visual_sweep(
        paths, verify_plan, executors={manifest.node_id: (manifest, drv_exact)}
    )
    assert rep_ver.ok is True


def test_sweep_accounts_for_written_visual_baseline_when_a11y_write_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import simbox.fabric.sweep as sweep_mod

    paths = SimboxPaths(home=tmp_path / "simbox-home")
    vis_dir = tmp_path / "vis-partial"
    a11y_dir = tmp_path / "a11y-partial"

    real_atomic_write_bytes = sweep_mod.atomic_write_bytes

    def _flaky_atomic_write_bytes(path: Path, content: bytes, *, mode: int | None = None) -> None:
        if path.name == "duo__default__light__L__en_US.a11y.json":
            raise OSError("simulated disk full on a11y write")
        real_atomic_write_bytes(path, content, mode=mode)

    monkeypatch.setattr(sweep_mod, "atomic_write_bytes", _flaky_atomic_write_bytes)

    drv = _FakeSweepDriver()
    manifest = drv.probe_capabilities()
    plan = SweepPlan(
        name="partial-write",
        bundle_id="com.example.demo",
        devices=("duo",),
        appearances=("light", "dark"),
        baselines_dir=vis_dir,
        a11y_baselines_dir=a11y_dir,
        update_baselines=True,
    )
    report = run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, drv)})
    assert report.ok is False
    assert report.total_cells == 2
    assert report.failed_cells == 1
    assert report.passed_cells == 1

    cell_light, cell_dark = report.cells
    assert cell_light.ok is False
    assert cell_light.status == "failed"
    assert cell_light.visual_baseline_written is True
    assert cell_light.a11y_baseline_written is False
    assert "simulated disk full" in cell_light.detail.lower()
    assert (vis_dir / "duo__default__light__L__en_US.png").is_file()
    assert not (a11y_dir / "duo__default__light__L__en_US.a11y.json").exists()

    assert cell_dark.ok is True
    assert cell_dark.status == "baseline_updated"
    assert cell_dark.visual_baseline_written is True
    assert cell_dark.a11y_baseline_written is True
    assert (vis_dir / "duo__default__dark__L__en_US.png").is_file()
    assert (a11y_dir / "duo__default__dark__L__en_US.a11y.json").is_file()

    # Accurately counts 1 PNG from failed cell 1 + 2 files (PNG + a11y JSON) from cell 2
    assert report.baselines_updated == 3


def test_audit_accessibility_tree_flags_malformed_geometry_and_defaults_omitted_origin() -> None:
    # 1. Invalid supplied frame.x (inf) fails with malformed_geometry instead of defaulting to 0.0
    inf_frame_rep = audit_accessibility_tree(
        [
            {
                "role": "AXButton",
                "label": "Save",
                "identifier": "btn-save",
                "frame": {"x": float("inf"), "y": 10, "width": 50, "height": 50},
            }
        ],
        viewport=(390.0, 844.0),
    )
    assert inf_frame_rep.passed is False
    assert any(v.kind == "malformed_geometry" for v in inf_frame_rep.violations)

    # 2. Invalid top-level coordinate (nan) also fails with malformed_geometry
    nan_top_rep = audit_accessibility_tree(
        [
            {
                "role": "AXButton",
                "label": "Cancel",
                "identifier": "btn-cancel",
                "x": 10,
                "y": float("nan"),
                "width": 50,
                "height": 50,
            }
        ],
        viewport=(390.0, 844.0),
    )
    assert nan_top_rep.passed is False
    assert any(v.kind == "malformed_geometry" for v in nan_top_rep.violations)

    # 3. Explicit null coordinates (both frame and top-level) fail with malformed_geometry
    null_frame_rep = audit_accessibility_tree(
        [
            {
                "role": "AXButton",
                "label": "NullX",
                "identifier": "btn-null-x",
                "frame": {"x": None, "width": 50, "height": 50},
            }
        ],
        viewport=(390.0, 844.0),
    )
    assert null_frame_rep.passed is False
    assert any(
        v.kind == "malformed_geometry" and "null" in v.detail.lower()
        for v in null_frame_rep.violations
    )

    null_top_rep = audit_accessibility_tree(
        [
            {
                "role": "AXButton",
                "label": "NullTopY",
                "identifier": "btn-null-top-y",
                "y": None,
                "width": 50,
                "height": 50,
            }
        ],
        viewport=(390.0, 844.0),
    )
    assert null_top_rep.passed is False
    assert any(
        v.kind == "malformed_geometry" and "null" in v.detail.lower()
        for v in null_top_rep.violations
    )

    # 4. Huge overflowing int (10**5000) returns malformed_geometry without ValueError on str/repr
    huge_int_rep = audit_accessibility_tree(
        [
            {
                "role": "AXButton",
                "label": "HugeInt",
                "identifier": "btn-huge",
                "frame": {"x": 10**5000, "y": 10, "width": 50, "height": 50},
            }
        ],
        viewport=(390.0, 844.0),
    )
    assert huge_int_rep.passed is False
    assert any(
        v.kind == "malformed_geometry" and "overflowing integer" in v.detail.lower()
        for v in huge_int_rep.violations
    )

    # 5. Omitted x/y still defaults cleanly to 0.0 when width/height are valid
    omitted_origin_rep = audit_accessibility_tree(
        [
            {
                "role": "AXButton",
                "label": "Continue",
                "identifier": "btn-continue",
                "frame": {"width": 60, "height": 50},
            }
        ],
        viewport=(390.0, 844.0),
    )
    assert omitted_origin_rep.passed is True
    assert omitted_origin_rep.violations == ()


def test_audit_accessibility_tree_and_x86sim_support_4_element_list_frames(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Valid x86sim 0.12.6 4-element [x, y, width, height] list frames in logical points pass
    valid_list_rep = audit_accessibility_tree(
        [
            {
                "role": "button",
                "label": "General",
                "identifier": "com.apple.settings.general",
                "frame": [26.0, 88.0, 350.0, 48.0],
            },
            {
                "role": "button",
                "label": "Search",
                "identifier": "com.apple.settings.search",
                "frame": [26.0, 148.0, 72.0, 90.7],
            },
        ],
        viewport=(402.0, 874.0),
    )
    assert valid_list_rep.passed is True
    assert valid_list_rep.interactive_count == 2
    assert valid_list_rep.violations == ()

    # 2. List frames still enforce clipping, small touch targets, and pixel scaling
    clipped_and_small = audit_accessibility_tree(
        [
            {
                "role": "button",
                "label": "Tiny",
                "identifier": "btn-tiny",
                "frame": [10.0, 10.0, 30.0, 30.0],
            },
            {
                "role": "button",
                "label": "Offscreen",
                "identifier": "btn-off",
                "frame": [450.0, 10.0, 60.0, 60.0],
            },
        ],
        viewport=(402.0, 874.0),
    )
    assert clipped_and_small.passed is False
    kinds = {v.kind for v in clipped_and_small.violations}
    assert "small_touch_target" in kinds
    assert "zero_or_clipped_frame" in kinds

    # 3. Malformed list frames (wrong length, None, bool, inf, huge int, string) fail cleanly
    for bad_frame in (
        [10.0, 20.0, 50.0],
        [10.0, 20.0, 50.0, 50.0, 1.0],
        [None, 20.0, 50.0, 50.0],
        [True, 20.0, 50.0, 50.0],
        [float("inf"), 20.0, 50.0, 50.0],
        [10**5000, 20.0, 50.0, 50.0],
        "1234",
    ):
        bad_rep = audit_accessibility_tree(
            [{"role": "button", "label": "Bad", "identifier": "btn-bad", "frame": bad_frame}],
            viewport=(402.0, 874.0),
        )
        assert bad_rep.passed is False
        assert any(v.kind == "malformed_geometry" for v in bad_rep.violations)

    # 4. LinuxX86SimDriver.capture_accessibility_tree normalizes 4-element list frames into dicts
    #    (preserving invalid/None entries & wrong-length lists) and advertises frame_units="points"
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    x86_drv = LinuxX86SimDriver(paths=paths)

    class _ListFrameClient:
        def snapshot(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
            return {
                "snapshot": {
                    "elements": [
                        {
                            "role": "button",
                            "label": "General",
                            "identifier": "com.apple.settings.general",
                            "frame": [26.0, 88.0, 72.0, 90.7],
                            "children": [
                                {
                                    "role": "staticText",
                                    "label": "General",
                                    "frame": [30.0, 92.0, 60.0, 44.0],
                                }
                            ],
                        },
                        {
                            "role": "button",
                            "label": "BadInf",
                            "frame": [float("inf"), 10.0, 50.0, 50.0],
                        },
                        {
                            "role": "button",
                            "label": "ShortList",
                            "frame": [10.0, 20.0, 50.0],
                        },
                    ]
                }
            }

    monkeypatch.setattr(x86_drv, "_get_client", lambda: _ListFrameClient())
    cap = x86_drv.capture_accessibility_tree("iphone18")
    assert cap.ok is True
    assert cap.data["frame_units"] == "points"
    els = cap.data["elements"]
    assert els[0]["frame"] == {"x": 26.0, "y": 88.0, "width": 72.0, "height": 90.7}
    assert els[0]["children"][0]["frame"] == {"x": 30.0, "y": 92.0, "width": 60.0, "height": 44.0}
    # Sanitized inf -> None is preserved inside dict and caught by audit_accessibility_tree
    assert els[1]["frame"]["x"] is None
    # Wrong-length list stays a list and is caught by audit_accessibility_tree
    assert els[2]["frame"] == [10.0, 20.0, 50.0]

    # Auditing the valid element from x86sim passes cleanly; auditing the malformed ones fails
    assert audit_accessibility_tree([els[0]], viewport=(402.0, 874.0)).passed is True
    bad_driver_audit = audit_accessibility_tree([els[1], els[2]], viewport=(402.0, 874.0))
    assert bad_driver_audit.passed is False
    assert sum(1 for v in bad_driver_audit.violations if v.kind == "malformed_geometry") == 2


def test_round67_sweep_cleanup_forwards_uuid_and_disables_ambiguous_cli(tmp_path: Path) -> None:
    """CR R67 T19: Sweep cleanup passes the verified boot UUID with by_uuid=True and
    allow_ambiguous_cli=False to stop_device, even when device_name equals the UUID."""
    udid = "11111111-aaaa-4bbb-8ccc-111111111111"

    class _UuidSweepDriver(_FakeSweepDriver):
        def boot_device(self, name: str, *, preset: str | None = None) -> DriverActionResult:
            res = super().boot_device(name, preset=preset)
            assert self.last_boot_transition is not None
            self.last_boot_transition["udid"] = udid
            return DriverActionResult(
                ok=res.ok,
                action=res.action,
                node_id=res.node_id,
                backend=res.backend,
                device=res.device,
                data={**res.data, "udid": udid},
            )

    paths = SimboxPaths(home=tmp_path / "simbox")
    drv = _UuidSweepDriver(already_booted=False)
    manifest = drv.probe_capabilities()
    plan = SweepPlan(
        name="uuid-cleanup",
        bundle_id="com.ex.app",
        devices=(udid,),
        appearances=("light",),
        baselines_dir=tmp_path / "baselines",
        a11y_baselines_dir=tmp_path / "a11y-baselines",
        update_baselines=True,
        audit_accessibility=False,
    )
    out = run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, drv)})
    assert out.ok is True
    assert drv.stop_calls == [(udid, True, False)]


@pytest.mark.parametrize(
    "pin",
    [
        None,
        BackendKind.PHYSICAL_IOS,
        BackendKind.MAC_TART_VM,
        BackendKind.ANDROID,
        BackendKind.LINUX_X86SIM,
    ],
)
def test_round68_strict_sweep_backend_pins_and_unverified_cleanup_skip(
    tmp_path: Path, pin: BackendKind | None
) -> None:
    """CR R68 outside-diff & body c2f75fe4a0e8ed5d30bc21da: Strict backend pins (physical-ios,
    mac-tart-vm, android) are required during sweep routing rather than falling back to a Linux
    simulator, and cleanup skips name-only simulator stops when boot returned no verified UUID."""
    from simbox.errors import FabricError
    from simbox.fabric.models import DeviceSpec, SimboxProjectSpec

    paths = SimboxPaths(home=tmp_path / "simbox")
    drv = _FakeSweepDriver()
    manifest = drv.probe_capabilities()
    spec = SimboxProjectSpec(
        project_name="sweep-pin",
        devices=(DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro", backend=pin),),
    )
    plan = SweepPlan(
        name="pin-route",
        bundle_id="com.ex.app",
        devices=("phone",),
        appearances=("light",),
        baselines_dir=tmp_path / "baselines",
        a11y_baselines_dir=tmp_path / "a11y",
        update_baselines=True,
        audit_accessibility=False,
    )
    if pin in {BackendKind.PHYSICAL_IOS, BackendKind.MAC_TART_VM, BackendKind.ANDROID}:
        with pytest.raises(FabricError, match="requires one of"):
            run_visual_sweep(paths, plan, spec=spec, executors={manifest.node_id: (manifest, drv)})
        assert not any(call[0] == "boot" for call in drv.calls)
    else:
        report = run_visual_sweep(
            paths, plan, spec=spec, executors={manifest.node_id: (manifest, drv)}
        )
        assert report.ok is True
        assert any(call[0] == "boot" for call in drv.calls)

    # Unverified name-only cleanup on UUID-addressed simulator backend skips stop and warns
    # end-to-end through run_visual_sweep, while verified UUID cleanup still stops exclusively.
    if pin is None:
        unverified_drv = _FakeSweepDriver(boot_udid=None)
        unverified_manifest = unverified_drv.probe_capabilities()
        unverified_plan = SweepPlan(
            name="unverified-cleanup",
            bundle_id="com.ex.app",
            devices=("phone",),
            appearances=("light",),
            baselines_dir=tmp_path / "baselines-unv",
            a11y_baselines_dir=tmp_path / "a11y-unv",
            update_baselines=True,
            audit_accessibility=False,
        )
        unverified_report = run_visual_sweep(
            paths,
            unverified_plan,
            spec=spec,
            executors={unverified_manifest.node_id: (unverified_manifest, unverified_drv)},
        )
        assert unverified_report.ok is True
        assert unverified_drv.stop_calls == []
        assert any("verified simulator UUID" in w for w in unverified_report.cleanup_warnings)

        verified_uuid = "11111111-aaaa-4bbb-8ccc-111111111111"
        verified_drv = _FakeSweepDriver(boot_udid=verified_uuid)
        verified_manifest = verified_drv.probe_capabilities()
        verified_plan = SweepPlan(
            name="verified-cleanup",
            bundle_id="com.ex.app",
            devices=("phone",),
            appearances=("light",),
            baselines_dir=tmp_path / "baselines-ver",
            a11y_baselines_dir=tmp_path / "a11y-ver",
            update_baselines=True,
            audit_accessibility=False,
        )
        verified_report = run_visual_sweep(
            paths,
            verified_plan,
            spec=spec,
            executors={verified_manifest.node_id: (verified_manifest, verified_drv)},
        )
        assert verified_report.ok is True
        assert verified_drv.stop_calls == [(verified_uuid, True, False)]
        assert verified_report.cleanup_warnings == ()


@pytest.mark.parametrize("source", ["inventory", "folder", "created", "uninitialized", "rewritten"])
@pytest.mark.parametrize("replacement", [True, False])
def test_round69_tart_oci_preset_preserved_and_sweep_pins_ensured_target(
    tmp_path: Path, source: str, replacement: bool
) -> None:
    """CR R69 PRRT_kwDOWLcHvc7EE_E8 & ensure-to-boot pinning:
    - Tart OCI presets survive SweepCell and expand_sweep_matrix while non-Tart rejects them.
    - _setup_device_group binds expected_uuid and expected_device_path from ensure_device so
      concurrent name reassignment or sim.env rewrites refuse before start_device."""
    from unittest.mock import Mock

    from simbox.fabric.drivers import LinuxX86SimDriver
    from simbox.fabric.models import DeviceSpec, NodeCapabilityManifest, SimboxProjectSpec
    from simbox.fabric.sweep import SweepCell, _setup_device_group
    from simbox.native.client import NativeSimulatorClient
    from simbox.native.models import X86SimDevice

    if source == "inventory" and not replacement:
        oci_ref = "ghcr.io/cirruslabs/macos-sequoia-base:latest"
        tart_spec = SimboxProjectSpec(
            project_name="tart-oci",
            devices=(
                DeviceSpec(
                    name="mac-vm",
                    platform="macos",
                    preset=oci_ref,
                    backend=BackendKind.MAC_TART_VM,
                ),
            ),
        )
        tart_plan = SweepPlan(
            name="oci-sweep",
            bundle_id="com.ex.app",
            devices=("mac-vm",),
            appearances=("light",),
        )
        cells = expand_sweep_matrix(tart_plan, spec=tart_spec)
        assert len(cells) == 1
        assert cells[0].preset == oci_ref
        assert cells[0].preferred_backend is BackendKind.MAC_TART_VM
        with pytest.raises(FabricError):
            SweepCell(
                cell_id="bad",
                device="phone",
                platform="ios",
                preset=oci_ref,
                preferred_backend=BackendKind.LINUX_X86SIM,
            )

    udid_a = "aaaaaaaa-1111-2222-3333-444444444444"
    udid_b = "bbbbbbbb-1111-2222-3333-444444444444"
    paths = SimboxPaths(home=tmp_path / "home")

    def _dev(uid: str) -> X86SimDevice:
        folder = tmp_path / f"device-a64-{uid[0]}"
        folder.mkdir()
        (folder / "data").mkdir()
        (folder / "sim.env").write_text(f"SIMULATOR_UDID={uid}\n", encoding="utf-8")
        return X86SimDevice(
            id=uid if source == "inventory" else folder.name,
            name="phone",
            model="iPhone 18 Pro",
            os_version="iOS 27.2",
            installed=True,
            state="Stopped",
            home=False,
            responsive=None,
            hung=False,
            memory_mb=0,
            gpu_memory_mb=0,
            cpu_pct=0,
            processes=0,
            uptime_ms=0,
            path=str(folder),
        )

    dev_a, dev_b = _dev(udid_a), _dev(udid_b)
    if source == "uninitialized":
        (Path(dev_a.path) / "sim.env").unlink()
    client = Mock(spec=NativeSimulatorClient)
    client.create_device.return_value = {"name": "phone", "path": dev_a.path}

    def _inv() -> list[X86SimDevice]:
        if client.list_devices.call_count == 1:
            return [] if source in {"created", "uninitialized"} else [dev_a]
        if source == "rewritten" and replacement:
            (Path(dev_a.path) / "sim.env").write_text(
                f"SIMULATOR_UDID={udid_b}\n", encoding="utf-8"
            )
            return [dev_a]
        return [dev_b if replacement else dev_a]

    client.list_devices.side_effect = _inv
    client.start_device.side_effect = FabricError("start boundary")
    turbo = Mock(spec=["list_frozen_devices"])
    turbo.list_frozen_devices.return_value = []
    driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
    manifest = Mock(
        spec=NodeCapabilityManifest,
        backend=driver.backend,
        node_id=driver.node_id,
        provenance=driver.provenance,
    )
    err = _setup_device_group(
        plan=SweepPlan(devices=("phone",), bundle_id="com.ex.app"),
        manifest=manifest,
        driver=driver,
        first_cell=SweepCell("cell", "phone", "ios", "iphone-18-pro"),
        resolved_artifact_id=None,
        store=ArtifactStore(paths),
        tmp_root=tmp_path,
        booted_by_sweep={},
    )
    assert err
    assert client.start_device.call_count == (0 if replacement else 1)
    if not replacement:
        kwargs = client.start_device.call_args.kwargs
        assert kwargs["device_path"] == Path(dev_a.path)
        assert kwargs.get("expected_uuid") == (None if source == "uninitialized" else udid_a)


def test_round70_tart_oci_plan_ensure_boot_conflicts_and_mesh_pins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R70 4921609230, PRRT_kwDOWLcHvc7EGyJh, PRRT_kwDOWLcHvc7EGyJo, F1:
    - sweep_plan_from_spec preserves Tart OCI presets on fallback cells while rejecting non-Tart.
    - Conflicting ensure/boot/transition UUIDs block boot dispatch and cleanup stop.
    - RemoteMeshDriver + execute_mesh_job propagate expected_uuid and expected_device_path."""
    from dataclasses import replace

    from simbox.deploy.mesh_worker import execute_mesh_job
    from simbox.fabric.drivers.remote_mesh import RemoteMeshClient, RemoteMeshDriver
    from simbox.fabric.models import DeviceSpec, SimboxProjectSpec, SweepAxisSpec
    from simbox.fabric.sweep import expand_sweep_matrix, sweep_plan_from_spec

    oci = "ghcr.io/cirruslabs/macos-sequoia-xcode:latest"
    tart_spec = SimboxProjectSpec(
        project_name="tart-proj",
        devices=(
            DeviceSpec(
                name="mac-vm", platform="macos", preset=oci, backend=BackendKind.MAC_TART_VM
            ),
        ),
        sweeps=(SweepAxisSpec(name="smoke"),),
    )
    plan_from_spec = sweep_plan_from_spec(tart_spec, bundle_id="com.ex.app")
    assert plan_from_spec.preset == oci
    assert plan_from_spec.preset_backend is BackendKind.MAC_TART_VM
    cells = expand_sweep_matrix(
        replace(plan_from_spec, devices=("other-vm",)),
        spec=tart_spec,
    )
    assert cells[0].preset == oci
    assert cells[0].preferred_backend is BackendKind.MAC_TART_VM

    with pytest.raises(FabricError, match="Invalid preset"):
        SweepPlan(
            preset=oci, bundle_id="com.ex.app", preferred_backends=(BackendKind.LINUX_X86SIM,)
        )
    # CR R71 PRRT_kwDOWLcHvc7EHzpX: Tart-only preferred_backends without preset_backend carries
    # MAC_TART_VM into undeclared OCI cells.
    tart_only_plan = SweepPlan(
        preset=oci,
        bundle_id="com.ex.app",
        devices=("undeclared-vm",),
        preferred_backends=(BackendKind.MAC_TART_VM,),
    )
    tart_only_cells = expand_sweep_matrix(tart_only_plan)
    assert tart_only_cells[0].preset == oci
    assert tart_only_cells[0].preferred_backend is BackendKind.MAC_TART_VM

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = SimboxPaths(home=tmp_path / "box")

    # Conflicting ensure UUIDs abort before boot_device.
    drv_ens = _FakeSweepDriver(boot_udid=udid_a)
    orig_ens = drv_ens.ensure_device
    drv_ens.ensure_device = lambda spec: replace(  # type: ignore[method-assign]
        orig_ens(spec), data={"created": False, "udid": udid_a, "device_uuid": udid_b}
    )
    boot_calls: list[str] = []
    orig_boot = drv_ens.boot_device

    def _track_boot(name: str, **_kw: Any) -> DriverActionResult:
        boot_calls.append(name)
        return orig_boot(name)

    drv_ens.boot_device = _track_boot  # type: ignore[method-assign]
    res_ens = run_visual_sweep(
        paths,
        SweepPlan(
            name="ens-conflict",
            bundle_id="com.ex.app",
            devices=("phone",),
            appearances=("light",),
            baselines_dir=tmp_path / "b1",
            a11y_baselines_dir=tmp_path / "a1",
            update_baselines=True,
            audit_accessibility=False,
        ),
        executors={drv_ens.node_id: (drv_ens.probe_capabilities(), drv_ens)},
    )
    assert not res_ens.ok
    assert ("ensure", "phone") in drv_ens.calls
    assert any("conflicting" in (c.detail or "").lower() for c in res_ens.cells)
    assert boot_calls == []
    assert drv_ens.stop_calls == []

    # Conflicting boot/transition UUIDs fail sweep setup (PRRT_kwDOWLcHvc7EHzph) and veto stop.
    drv_boot = _FakeSweepDriver(boot_udid=udid_a)
    orig_boot2 = drv_boot.boot_device
    drv_boot.boot_device = lambda name, **_kw: replace(  # type: ignore[method-assign]
        orig_boot2(name),
        data={
            "did_transition": True,
            "boot_op_id": "op-1",
            "udid": udid_a,
            "boot_transition": {"op_id": "op-1", "did_transition": True, "device_uuid": udid_b},
        },
    )
    res_boot = run_visual_sweep(
        paths,
        SweepPlan(
            name="boot-conflict",
            bundle_id="com.ex.app",
            devices=("phone",),
            appearances=("light",),
            baselines_dir=tmp_path / "b2",
            a11y_baselines_dir=tmp_path / "a2",
            update_baselines=True,
            audit_accessibility=False,
        ),
        executors={drv_boot.node_id: (drv_boot.probe_capabilities(), drv_boot)},
    )
    assert not res_boot.ok
    assert ("boot", "phone") in drv_boot.calls
    assert any("uncertain or conflicting identity" in (c.detail or "") for c in res_boot.cells)
    assert drv_boot.stop_calls == []

    # RemoteMeshDriver + execute_mesh_job propagate expected_uuid, expected_device_path, and safe
    # stop options; reject sender-side '~' and relative paths without expanding home.
    seen_pins: list[tuple[str | None, str | None]] = []

    class _PinLocalDriver(_FakeSweepDriver):
        def boot_device(
            self,
            name: str,
            *,
            preset: str | None = None,
            dry_run: bool = False,
            expected_uuid: str | None = None,
            expected_device_path: str | None = None,
        ) -> DriverActionResult:
            del dry_run
            seen_pins.append((expected_uuid, expected_device_path))
            return super().boot_device(name, preset=preset)

        def stop_device(
            self,
            name: str,
            *,
            dry_run: bool = False,
            by_uuid: bool | None = None,
            allow_ambiguous_cli: bool = True,
        ) -> DriverActionResult:
            del dry_run
            return super().stop_device(
                name, by_uuid=by_uuid, allow_ambiguous_cli=allow_ambiguous_cli
            )

    local_drv = _PinLocalDriver(boot_udid=udid_a)
    folder = tmp_path / "device-a64-mesh"
    folder.mkdir()

    mesh_client = RemoteMeshClient("http://127.0.0.1:9999", "tok-r70")
    mesh_work = tmp_path / "mesh-work"
    mesh_work.mkdir()
    monkeypatch.setattr(
        mesh_client,
        "submit_job",
        lambda req: execute_mesh_job(
            local_drv, req, work_dir=mesh_work, node_id="remote-linux", paths=paths
        ),
    )
    remote = RemoteMeshDriver(
        mesh_client,
        node_id="remote-linux",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        enrollment_id="0123456789abcdef0123456789abcdef",
    )
    with pytest.raises(FabricError, match="without '~' expansion"):
        remote.boot_device("phone", expected_device_path="~/device-a64-phone")
    with pytest.raises(FabricError, match="without '~' expansion"):
        remote.boot_device("phone", expected_device_path="relative/device-a64-phone")
    remote_res = remote.boot_device("phone", expected_uuid=udid_a, expected_device_path=str(folder))
    assert remote_res.ok is True
    assert seen_pins == [(udid_a, str(folder))]
    stop_res = remote.stop_device(udid_a, by_uuid=True, allow_ambiguous_cli=False)
    assert stop_res.ok is True
    assert local_drv.stop_calls == [(udid_a, True, False)]

    # Worker driver that cannot enforce allow_ambiguous_cli=False must refuse without stopping.
    class _LegacyStopWorkerDriver(_PinLocalDriver):
        def stop_device(self, name: str, *, dry_run: bool = False) -> DriverActionResult:  # type: ignore[override]
            del dry_run
            self.stop_calls.append((name, None, True))
            return DriverActionResult(
                ok=True, action="stop-device", node_id=self.node_id, backend=self.backend
            )

    legacy_worker = _LegacyStopWorkerDriver(boot_udid=udid_a)
    monkeypatch.setattr(
        mesh_client,
        "submit_job",
        lambda req: execute_mesh_job(
            legacy_worker, req, work_dir=mesh_work, node_id="remote-linux", paths=paths
        ),
    )
    refused_stop = remote.stop_device(udid_a, by_uuid=True, allow_ambiguous_cli=False)
    assert refused_stop.ok is False
    assert legacy_worker.stop_calls == []


def test_round72_mesh_path_no_trim_tart_source_routing_and_rollback_veto_conflict(
    tmp_path: Path,
) -> None:
    """CR R72 PRRT_kwDOWLcHvc7EIoF6, PRRT_kwDOWLcHvc7EIoGS, PRRT_kwDOWLcHvc7EIoGZ:
    - validate_mesh_device_path rejects surrounding whitespace/control chars before any trimming.
    - run_visual_sweep passes source_preset for Tart cells so major-runtime Tart nodes match
      minor-runtime cells carrying an OCI source.
    - reconcile_boot_cleanup / sweep setup fail on UUID conflict even when
      rollback_unauthorized=True, while consistent boots proceed without scheduling a stop."""
    from simbox.fabric.mesh_protocol import validate_mesh_device_path
    from simbox.fabric.protocol import DriverRegistry, reconcile_boot_cleanup

    # 1. No silent trimming of worker path pins
    for bad in (
        "/worker/device-a64-phone\n",
        "/worker/device-a64-phone ",
        " /worker/device-a64-phone",
        "\t/worker/device-a64-phone",
        "/" + ("a" * 4096),
    ):
        with pytest.raises(FabricError):
            validate_mesh_device_path(bad)
    assert validate_mesh_device_path("/worker/device-a64-phone") == "/worker/device-a64-phone"

    # 2. Tart sweep routing passes source_preset to RouteRequirements
    oci_source = "registry.example/team/macos-26.2-base:stable"
    tart_manifest = NodeCapabilityManifest(
        node_id="mac-tart-1",
        backend=BackendKind.MAC_TART_VM,
        provenance=HardwareProvenance.APPLE_HARDWARE,
        status=NodeStatus.READY,
        host_os="darwin",
        host_arch="arm64",
        cpu_cores=8,
        memory_gb=16.0,
        supported_platforms=("macos",),
        supported_runtimes=("macos-26",),
        supported_steps=(StepKind.SWEEP,),
        labels=("local",),
    )

    class _DryTartDriver(_FakeSweepDriver):
        backend = BackendKind.MAC_TART_VM
        provenance = HardwareProvenance.APPLE_HARDWARE

        def __init__(self) -> None:
            super().__init__(node_id="mac-tart-1", supported_runtimes=("macos-26",))

        def probe_capabilities(self, **_kw: Any) -> NodeCapabilityManifest:
            return tart_manifest

    reg_tart = DriverRegistry()
    reg_tart.register(_DryTartDriver())
    tart_plan = SweepPlan(
        devices=("mac-vm",),
        postures=("default",),
        appearances=("light",),
        platform="macos",
        runtime="macos-26.2",
        preset=oci_source,
        preferred_backends=(BackendKind.MAC_TART_VM,),
        dry_run=True,
    )
    tart_report = run_visual_sweep(
        SimboxPaths(home=tmp_path / "tart-sweep"),
        tart_plan,
        registry=reg_tart,
    )
    assert tart_report.ok is True
    assert len(tart_report.cells) == 1
    assert tart_report.cells[0].node_id == "mac-tart-1"
    assert tart_report.cells[0].backend is BackendKind.MAC_TART_VM

    # 3. Conflicting UUIDs with rollback_unauthorized=True must still report boot_uncertain=True
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"

    class _VetoDriver:
        backend = BackendKind.LINUX_X86SIM
        node_id = "n-veto"

        def __init__(self, transition_udid: str) -> None:
            self._tr_udid = transition_udid

        def get_boot_transition(self, op_id: str) -> dict[str, Any]:
            return {"op_id": op_id, "udid": self._tr_udid, "did_transition": True}

    boot_ok_veto = DriverActionResult(
        ok=True,
        backend=BackendKind.LINUX_X86SIM,
        node_id="n-veto",
        action="boot-device",
        device="phone",
        data={"boot_op_id": "op-1", "udid": udid_a, "rollback_unauthorized": True},
    )
    started_c, _, uncertain_c, _, uuid_c = reconcile_boot_cleanup(
        _VetoDriver(udid_b),  # type: ignore[arg-type]
        boot_res=boot_ok_veto,
        boot_exc=None,
        created_by_ensure=False,
    )
    assert started_c is False
    assert uncertain_c is True
    assert uuid_c is None

    started_ok, _, uncertain_ok, _, _ = reconcile_boot_cleanup(
        _VetoDriver(udid_a),  # type: ignore[arg-type]
        boot_res=boot_ok_veto,
        boot_exc=None,
        created_by_ensure=False,
    )
    assert started_ok is False
    assert uncertain_ok is False


def test_round73_embedded_boot_uuid_conflict_and_generic_macos_tart_routing(
    tmp_path: Path,
) -> None:
    """CR R73 PRRT_kwDOWLcHvc7EJVmm & PRRT_kwDOWLcHvc7EJVmp:
    1. Embedded boot_transition UUID without transition flags still participates in cleanup
       conflict detection when ownership comes from get_boot_transition lookup.
    2. Generic runtime='macos' routes to a Tart node advertising 'macos' even when the OCI
       preset carries no version token, while version-specific requests still require
       source-version evidence."""
    from simbox.fabric.protocol import (
        DriverRegistry,
        extract_verified_boot_uuid,
        reconcile_boot_cleanup,
    )

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"

    class _LookupDriver:
        backend = BackendKind.LINUX_X86SIM
        node_id = "n-lookup"

        def get_boot_transition(self, op_id: str) -> dict[str, Any]:
            return {"op_id": op_id, "udid": udid_a, "did_transition": True}

    drv = _LookupDriver()
    # Result reports UUID A + embedded flagless transition with UUID B; lookup reports A + True.
    res_conflict = DriverActionResult(
        ok=True,
        backend=BackendKind.LINUX_X86SIM,
        node_id="n-lookup",
        action="boot-device",
        device="phone",
        data={
            "boot_op_id": "op-r73",
            "udid": udid_a,
            "boot_transition": {"op_id": "op-r73", "udid": udid_b},
        },
    )
    s_c, _, u_c, _, uid_c = reconcile_boot_cleanup(
        drv,  # type: ignore[arg-type]
        boot_res=res_conflict,
        boot_exc=None,
        created_by_ensure=False,
    )
    assert s_c is False
    assert u_c is True
    assert uid_c is None
    assert extract_verified_boot_uuid(drv, boot_res=res_conflict) is None  # type: ignore[arg-type]

    # Exception carrying flagless embedded transition with UUID B while lookup reports A + True.
    exc_conflict = RuntimeError("interrupted")
    exc_conflict.boot_op_id = "op-r73"  # type: ignore[attr-defined]
    exc_conflict.boot_transition = {"op_id": "op-r73", "udid": udid_b}  # type: ignore[attr-defined]
    s_ec, _, u_ec, _, uid_ec = reconcile_boot_cleanup(
        drv,  # type: ignore[arg-type]
        boot_res=None,
        boot_exc=exc_conflict,
        created_by_ensure=False,
    )
    assert s_ec is False
    assert u_ec is True
    assert uid_ec is None

    # Positive control: all records agree on A -> lookup establishes ownership with A.
    res_agree = DriverActionResult(
        ok=True,
        backend=BackendKind.LINUX_X86SIM,
        node_id="n-lookup",
        action="boot-device",
        device="phone",
        data={
            "boot_op_id": "op-r73",
            "udid": udid_a,
            "boot_transition": {"op_id": "op-r73", "udid": udid_a},
        },
    )
    s_ok, _, u_ok, _, uid_ok = reconcile_boot_cleanup(
        drv,  # type: ignore[arg-type]
        boot_res=res_agree,
        boot_exc=None,
        created_by_ensure=False,
    )
    assert s_ok is True
    assert u_ok is False
    assert uid_ok == udid_a
    assert extract_verified_boot_uuid(drv, boot_res=res_agree) == udid_a  # type: ignore[arg-type]

    # 2. Generic macOS runtime routing with unversioned OCI preset on Tart node.
    generic_manifest = NodeCapabilityManifest(
        node_id="mac-tart-generic",
        backend=BackendKind.MAC_TART_VM,
        provenance=HardwareProvenance.APPLE_HARDWARE,
        status=NodeStatus.READY,
        host_os="darwin",
        host_arch="arm64",
        cpu_cores=8,
        memory_gb=16.0,
        supported_platforms=("macos",),
        supported_runtimes=("macos",),
        supported_steps=(StepKind.SWEEP,),
        labels=("local",),
    )

    class _GenericTartDriver(_FakeSweepDriver):
        backend = BackendKind.MAC_TART_VM
        provenance = HardwareProvenance.APPLE_HARDWARE

        def __init__(self) -> None:
            super().__init__(node_id="mac-tart-generic", supported_runtimes=("macos",))

        def probe_capabilities(self, **_kw: Any) -> NodeCapabilityManifest:
            return generic_manifest

    reg = DriverRegistry()
    reg.register(_GenericTartDriver())
    generic_plan = SweepPlan(
        devices=("mac-vm",),
        postures=("default",),
        appearances=("light",),
        platform="macos",
        runtime="macos",
        preset="ghcr.io/acme/custom:latest",
        preferred_backends=(BackendKind.MAC_TART_VM,),
        dry_run=True,
    )
    rep_generic = run_visual_sweep(
        SimboxPaths(home=tmp_path / "generic-macos"),
        generic_plan,
        registry=reg,
    )
    assert rep_generic.ok is True
    assert len(rep_generic.cells) == 1
    assert rep_generic.cells[0].node_id == "mac-tart-generic"
    assert rep_generic.cells[0].backend is BackendKind.MAC_TART_VM

    # Version-specific request with unversioned OCI preset still fails routing.
    versioned_plan = SweepPlan(
        devices=("mac-vm",),
        postures=("default",),
        appearances=("light",),
        platform="macos",
        runtime="macos-26.2",
        preset="ghcr.io/acme/custom:latest",
        preferred_backends=(BackendKind.MAC_TART_VM,),
        dry_run=True,
    )
    rep_versioned = run_visual_sweep(
        SimboxPaths(home=tmp_path / "versioned-macos"),
        versioned_plan,
        registry=reg,
    )
    assert rep_versioned.ok is False


def test_round74_flagless_exception_veto_and_sweep_plan_positional_args() -> None:
    """CR R74 PRRT_kwDOWLcHvc7EJ384 & PRRT_kwDOWLcHvc7EJ39G:
    1. Flagless embedded exception boot_transition vetoes (rollback_unauthorized,
       published_live, preserve_saved_state, cleanup_succeeded) are honored even when
       ownership comes from get_boot_transition lookup and both agree on UDID A.
    2. SweepPlan preserves positional argument binding for required_labels while keeping
       preset_backend keyword-only."""
    from simbox.fabric.protocol import reconcile_boot_cleanup

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"

    class _LookupDriver:
        backend = BackendKind.LINUX_X86SIM
        node_id = "n-lookup"

        def get_boot_transition(self, op_id: str) -> dict[str, Any]:
            return {"op_id": op_id, "udid": udid_a, "did_transition": True}

    drv = _LookupDriver()
    for veto_key in (
        "rollback_unauthorized",
        "published_live",
        "preserve_saved_state",
        "cleanup_succeeded",
    ):
        exc = RuntimeError("interrupted")
        exc.boot_op_id = "op-r74"  # type: ignore[attr-defined]
        exc.boot_transition = {"op_id": "op-r74", "udid": udid_a, veto_key: True}  # type: ignore[attr-defined]
        started, _, uncertain, _, uid = reconcile_boot_cleanup(
            drv,  # type: ignore[arg-type]
            boot_res=None,
            boot_exc=exc,
            created_by_ensure=False,
        )
        assert started is False, f"expected veto for {veto_key}"
        assert uncertain is False
        assert uid is None

    # Positive control without any veto preserves lookup-based ownership with UDID A.
    exc_ok = RuntimeError("interrupted")
    exc_ok.boot_op_id = "op-r74"  # type: ignore[attr-defined]
    exc_ok.boot_transition = {"op_id": "op-r74", "udid": udid_a}  # type: ignore[attr-defined]
    s_ok, _, u_ok, _, uid_ok = reconcile_boot_cleanup(
        drv,  # type: ignore[arg-type]
        boot_res=None,
        boot_exc=exc_ok,
        created_by_ensure=False,
    )
    assert s_ok is True
    assert u_ok is False
    assert uid_ok == udid_a

    # 2. SweepPlan positional compatibility: required_labels sits directly after preferred_backends.
    plan_pos = SweepPlan(
        "pos-sweep",  # name
        None,  # bundle_id
        None,  # app_path
        None,  # artifact_id
        ("iphone-1",),  # devices
        "ios",  # platform
        "iphone-18-pro",  # preset
        None,  # runtime
        None,  # runtime_override
        ("default",),  # postures
        ("light",),  # appearances
        ("L",),  # dynamic_types
        ("en_US",),  # locales
        None,  # requested_axes
        (),  # launch_args
        None,  # baselines_dir
        None,  # diff_out_dir
        False,  # update_baselines
        0.005,  # max_diff_ratio
        2,  # channel_tolerance
        None,  # launch_budget_ms
        None,  # memory_budget_mb
        False,  # audit_accessibility
        None,  # a11y_baselines_dir
        44.0,  # min_touch_target_pt
        False,  # strict_axes
        False,  # allow_degraded_baselines
        0.0,  # settle_seconds
        False,  # keep_running
        True,  # dry_run
        None,  # target_node_id
        (),  # preferred_backends
        ("local",),  # required_labels
    )
    assert plan_pos.required_labels == ("local",)
    assert plan_pos.preset_backend is None

    plan_kw = SweepPlan(
        devices=("mac-vm",),
        platform="macos",
        preset="ghcr.io/acme/macos-26:latest",
        preset_backend=BackendKind.MAC_TART_VM,
    )
    assert plan_kw.preset_backend is BackendKind.MAC_TART_VM


@pytest.mark.parametrize("interrupted", [False, True])
@pytest.mark.parametrize("name", ["phone", "11111111-aaaa-4bbb-8ccc-111111111111"])
def test_sweep_retains_unverified_device_and_reports_cleanup(
    tmp_path: Path, name: str, interrupted: bool
) -> None:
    class NameOnlyDriver(_FakeSweepDriver):
        def boot_device(self, name: str, *, preset: str | None = None) -> DriverActionResult:
            result = super().boot_device(name, preset=preset)
            if interrupted:
                raise KeyboardInterrupt()
            return result

    drv = NameOnlyDriver(boot_udid=None)
    paths = SimboxPaths(home=tmp_path / "box")
    plan = SweepPlan(
        name="name-only",
        bundle_id="com.ex.app",
        devices=(name,),
        appearances=("light",),
        baselines_dir=tmp_path / "baselines",
        update_baselines=True,
        audit_accessibility=False,
    )
    nodes = {drv.node_id: (drv.probe_capabilities(), drv)}
    if interrupted:
        with pytest.raises(KeyboardInterrupt) as exc:
            run_visual_sweep(paths, plan, executors=nodes)
        warnings = exc.value.__notes__
    else:
        report = run_visual_sweep(paths, plan, executors=nodes)
        assert report.ok
        warnings = list(report.cleanup_warnings)
    assert any(name in warning and "verified simulator UUID" in warning for warning in warnings)
    assert not drv.stop_calls


@pytest.mark.parametrize(
    "backend",
    [BackendKind.PHYSICAL_IOS, BackendKind.MAC_TART_VM, BackendKind.ANDROID],
)
def test_sweep_cannot_substitute_simulator_for_strict_device_pin(
    tmp_path: Path, backend: BackendKind
) -> None:
    from dataclasses import replace

    from simbox.fabric.models import SimboxProjectSpec

    paths = SimboxPaths(home=tmp_path / "box")
    driver = _FakeSweepDriver()
    nodes = {driver.node_id: (driver.probe_capabilities(), driver)}
    spec = SimboxProjectSpec(
        project_name="strict",
        devices=(DeviceSpec("phone", "ios", "iPhone", backend=backend),),
    )
    plan = SweepPlan(
        name="pinned",
        bundle_id="com.ex.app",
        devices=("phone",),
        appearances=("light",),
        preferred_backends=(BackendKind.LINUX_X86SIM,),
        dry_run=True,
    )
    report = run_visual_sweep(paths, plan, spec=spec, executors=nodes)
    assert not report.ok and report.failed_cells == 1
    assert backend.value in report.cells[0].detail
    with pytest.raises(FabricError, match=backend.value):
        run_visual_sweep(paths, replace(plan, dry_run=False), spec=spec, executors=nodes)
    assert not driver.calls
    assert run_visual_sweep(paths, plan, executors=nodes).ok


def test_tart_clone_source_survives_plan_and_cell_validation() -> None:
    spec = parse_project_spec_toml("""
schema_version = 1
[project]
name = "tart"
[devices.vm]
platform = "macos"
backend = "mac-tart-vm"
preset = "ghcr.io/cirruslabs/macos-sequoia-base:latest"
[sweeps.desktop]
devices = ["vm"]
""")
    plan = sweep_plan_from_spec(spec, "desktop", bundle_id="com.example.demo", dry_run=True)
    cells = expand_sweep_matrix(plan, spec=spec)
    assert cells
    for cell in cells:
        assert cell.preset == plan.preset == spec.devices[0].preset
        assert cell.preferred_backend is BackendKind.MAC_TART_VM
    assert all(cell.preset == plan.preset for cell in expand_sweep_matrix(plan))


@pytest.mark.parametrize("via", ["sweep", "verify"])
@pytest.mark.parametrize(
    "mode",
    [
        "ok",
        "ensure_a_boot_b",
        "inline_foreign",
        "inline_same",
        "path_blank",
        "path_space",
        "path_newline",
        "path_ok",
    ],
)
def test_round89_sweep_and_verify_ensure_mismatch_bad_path_and_inline_op_conflict(
    tmp_path: Path, via: str, mode: str
) -> None:
    """Independent review findings #1-#3 on sweep & verify:
    1. ensure=A followed by ok boot=B + transition=B fails cleanly with ZERO stop calls.
    2. Malformed/whitespace explicit ensure device_path fails before boot instead of stripping
       or dropping the pin, while a valid absolute worker path succeeds.
    3. Direct inline did_transition with boot_op_id != op_id fails cleanly with ZERO stop calls,
       while matching inline boot_op_id == op_id succeeds and cleans up."""
    from dataclasses import replace as dc_replace

    from simbox.fabric import verify as verify_mod
    from simbox.fabric.mesh_protocol import validate_mesh_device_path
    from simbox.fabric.protocol import reconcile_boot_cleanup

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = SimboxPaths(home=tmp_path / f"{via}-{mode}")
    drv = _FakeSweepDriver(boot_udid=udid_a)
    manifest = drv.probe_capabilities()
    orig_ensure = drv.ensure_device

    def _ensure(spec: Any) -> DriverActionResult:
        data: dict[str, Any] = {"created": False, "udid": udid_a}
        if mode.startswith("path_"):
            data = {
                "created": False,
                "device_path": {
                    "path_ok": "/worker/device-a64-alpha",
                    "path_blank": "  ",
                    "path_space": "/worker/device-a64-alpha ",
                    "path_newline": "/worker/device-a64-alpha\n",
                }[mode],
            }
        return dc_replace(orig_ensure(spec), data=data)

    boot_pins: list[tuple[str | None, str | None]] = []

    def _boot(
        name: str,
        *,
        preset: str | None = None,
        dry_run: bool = False,
        expected_uuid: str | None = None,
        expected_device_path: str | None = None,
    ) -> DriverActionResult:
        del preset, dry_run
        if expected_device_path is not None:
            validate_mesh_device_path(expected_device_path)
        boot_pins.append((expected_uuid, expected_device_path))
        uid = udid_b if mode == "ensure_a_boot_b" else udid_a
        data: dict[str, Any] = {
            "udid": uid,
            "boot_op_id": "one",
            "did_transition": True,
            "prior_state": "stopped",
            "lifecycle_transition": "started",
        }
        if mode.startswith("inline_"):
            data["op_id"] = "two" if mode == "inline_foreign" else "one"
        else:
            data["boot_transition"] = {"udid": uid, "op_id": "one", "did_transition": True}
        return DriverActionResult(
            ok=True,
            action="boot-device",
            backend=BackendKind.LINUX_X86SIM,
            node_id=manifest.node_id,
            device=name,
            data=data,
        )

    drv.ensure_device = _ensure  # type: ignore[method-assign]
    drv.boot_device = _boot  # type: ignore[method-assign]

    if via == "sweep":
        plan = SweepPlan(
            name="r89-check",
            bundle_id="com.ex.app",
            devices=("phone",),
            appearances=("light",),
            baselines_dir=tmp_path / "base",
            a11y_baselines_dir=tmp_path / "a11y",
            update_baselines=True,
            audit_accessibility=False,
        )
        res: Any = run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, drv)})
    else:
        res = verify_mod._run_verify_on_node(
            drv,
            manifest,
            plan=verify_mod.VerifyPlan("phone", "com.ex.app"),
            store=ArtifactStore(paths),
            resolved_artifact_id=None,
            run_id="r89-check",
        )

    if mode in ("ok", "inline_same", "path_ok"):
        assert res.ok is True
        expected_pins = (
            [(None, "/worker/device-a64-alpha")] if mode == "path_ok" else [(udid_a, None)]
        )
        assert boot_pins == expected_pins
        assert drv.stop_calls == [(udid_a, True, False)]
    elif mode.startswith("path_"):
        assert res.ok is False
        assert boot_pins == []
        assert drv.stop_calls == []
    else:
        assert res.ok is False
        assert boot_pins == [(udid_a, None)]
        assert drv.stop_calls == []

    # Exception-path expected_uuid conflict in reconcile_boot_cleanup also fails closed.
    if via == "sweep" and mode == "ensure_a_boot_b":
        exc = RuntimeError("boot interrupted")
        object.__setattr__(
            exc,
            "boot_transition",
            {"udid": udid_b, "op_id": "one", "did_transition": True},
        )
        should_stop, _, boot_uncertain, _, target = reconcile_boot_cleanup(
            drv,
            boot_res=None,
            boot_exc=exc,
            created_by_ensure=False,
            expected_uuid=udid_a,
        )
        assert should_stop is False
        assert boot_uncertain is True
        assert target is None


@pytest.mark.parametrize("via", ["sweep", "verify"])
@pytest.mark.parametrize("inline_op_id", ["two", "one"])
def test_round90_inline_op_id_conflict_beats_matching_embedded_transition(
    tmp_path: Path, via: str, inline_op_id: str
) -> None:
    """CR R90 PRRT_kwDOWLcHvc7EPNzE: An inline transition with conflicting op_id is rejected
    before embedded/lookup evidence is selected, suppressing workload calls and cleanup stops."""
    from simbox.fabric import verify as verify_mod

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    paths = SimboxPaths(home=tmp_path / "box")
    drv = _FakeSweepDriver()
    manifest = drv.probe_capabilities()
    workload_calls: list[str] = []

    def _ensure(spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        del dry_run
        return DriverActionResult(
            ok=True,
            action="ensure-device",
            backend=BackendKind.LINUX_X86SIM,
            node_id=manifest.node_id,
            device=spec.name,
            data={"udid": udid_a},
        )

    def _boot(
        name: str,
        *,
        preset: str | None = None,
        dry_run: bool = False,
        expected_uuid: str | None = None,
    ) -> DriverActionResult:
        del preset, dry_run, expected_uuid
        return DriverActionResult(
            ok=True,
            action="boot-device",
            backend=BackendKind.LINUX_X86SIM,
            node_id=manifest.node_id,
            device=name,
            data={
                "udid": udid_a,
                "boot_op_id": "one",
                "op_id": inline_op_id,
                "did_transition": True,
                "boot_transition": {"op_id": "one", "udid": udid_a, "did_transition": True},
            },
        )

    orig_launch = drv.launch_app

    def _launch(
        device_name: str, bundle_id: str, *, args: tuple[str, ...] = (), timeout: float = 60.0
    ) -> DriverActionResult:
        workload_calls.append(device_name)
        return orig_launch(device_name, bundle_id, args=args, timeout=timeout)

    drv.ensure_device = _ensure  # type: ignore[method-assign]
    drv.boot_device = _boot  # type: ignore[method-assign]
    drv.launch_app = _launch  # type: ignore[method-assign]

    if via == "sweep":
        plan = SweepPlan(
            name="r90-inline-op",
            bundle_id="com.ex.app",
            devices=("phone",),
            appearances=("light",),
            baselines_dir=tmp_path / "base",
            a11y_baselines_dir=tmp_path / "a11y",
            update_baselines=True,
            audit_accessibility=False,
        )
        res: Any = run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, drv)})
    else:
        res = verify_mod._run_verify_on_node(
            drv,
            manifest,
            plan=verify_mod.VerifyPlan("phone", "com.ex.app"),
            store=ArtifactStore(paths),
            resolved_artifact_id=None,
            run_id="r90-inline-op",
        )

    if inline_op_id == "two":
        assert res.ok is False
        assert workload_calls == []
        assert drv.stop_calls == []
    else:
        assert res.ok is True
        assert workload_calls == ["phone"]
        assert drv.stop_calls == [(udid_a, True, False)]


def test_round90_advisory_tart_preference_preserves_x86sim_for_non_oci_presets(
    tmp_path: Path,
) -> None:
    """CR R90 PRRT_kwDOWLcHvc7EPNzQ: preferred_backends=(MAC_TART_VM,) remains advisory for
    undeclared cells with non-OCI presets while still inferring MAC_TART_VM for OCI presets."""
    paths = SimboxPaths(home=tmp_path / "box")
    drv = _FakeSweepDriver()
    manifest = drv.probe_capabilities()
    ios_plan = SweepPlan(
        name="r90-advisory-tart",
        bundle_id="com.ex.app",
        devices=("phone",),
        platform="ios",
        preset="iphone-18-pro",
        preferred_backends=(BackendKind.MAC_TART_VM,),
        dry_run=True,
    )
    cells = expand_sweep_matrix(ios_plan)
    assert cells[0].preferred_backend is None
    report = run_visual_sweep(paths, ios_plan, executors={manifest.node_id: (manifest, drv)})
    assert report.ok is True
    assert report.cells[0].backend is BackendKind.LINUX_X86SIM

    oci_plan = SweepPlan(
        name="r90-oci-tart",
        bundle_id="com.ex.app",
        devices=("ci-mac",),
        platform="macos",
        preset="registry.example/team/macos-26.2-base:stable",
        preferred_backends=(BackendKind.MAC_TART_VM,),
        dry_run=True,
    )
    assert expand_sweep_matrix(oci_plan)[0].preferred_backend is BackendKind.MAC_TART_VM


@pytest.mark.parametrize("via", ["sweep", "verify"])
@pytest.mark.parametrize("already_running", [False, True])
def test_round90_mac_native_workload_uses_verified_uuid_across_name_swap(
    tmp_path: Path, via: str, already_running: bool
) -> None:
    """CR R90 Outside #1 (4455696af259b8bad1070dbb): Sweep and verify address MAC_NATIVE
    workload operations (install, configure_ui, terminate, launch, screenshot, a11y) by verified
    UUID after boot even if the logical name is reassigned to another simulator, while keeping
    logical names in reports/baselines and deciding cleanup separately."""
    from simbox.fabric import verify as verify_mod

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = SimboxPaths(home=tmp_path / "box")
    app_bundle = tmp_path / "Demo.app"
    app_bundle.mkdir()
    (app_bundle / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.ex.app"}))

    class _MacNameSwapDriver(_FakeSweepDriver):
        def __init__(self) -> None:
            super().__init__()
            self.node_id = "local-mac-native"
            self.backend = BackendKind.MAC_NATIVE
            self.provenance = HardwareProvenance.APPLE_HARDWARE
            self.name_table = {"phone": udid_a}
            self.workload_targets: list[tuple[str, str]] = []
            self.transition_reads: list[str] = []

        def probe_capabilities(self) -> NodeCapabilityManifest:
            return NodeCapabilityManifest(
                node_id="local-mac-native",
                backend=BackendKind.MAC_NATIVE,
                provenance=HardwareProvenance.APPLE_HARDWARE,
                host_os="darwin",
                host_arch="arm64",
                status=NodeStatus.READY,
                cpu_cores=8,
                memory_gb=16.0,
                supported_platforms=("ios",),
                supported_runtimes=("ios-27", "ios-27.2"),
                supported_steps=(StepKind.BOOT, StepKind.SWEEP, StepKind.VERIFY),
                labels=("local", "apple-silicon"),
                probed_at="2026-12-15T00:00:00Z",
            )

        def _resolve_target(self, target: str) -> str:
            return self.name_table.get(target, target)

        def get_boot_transition(self, op_id: str) -> dict[str, Any] | None:
            self.transition_reads.append(op_id)
            return {
                "op_id": op_id,
                "udid": udid_a,
                "did_transition": not already_running,
                "prior_state": "running" if already_running else "stopped",
                "already_booted": already_running,
            }

        def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
            del dry_run
            return DriverActionResult(
                ok=True,
                action="ensure-device",
                backend=self.backend,
                node_id="local-mac-native",
                device=spec.name,
                data={"udid": udid_a},
            )

        def boot_device(
            self,
            device_name: str,
            *,
            preset: str | None = None,
            dry_run: bool = False,
            expected_uuid: str | None = None,
        ) -> DriverActionResult:
            del preset, dry_run
            assert expected_uuid == udid_a
            # Simulate name reassignment immediately after boot completes.
            self.name_table["phone"] = udid_b
            return DriverActionResult(
                ok=True,
                action="boot-device",
                backend=self.backend,
                node_id="local-mac-native",
                device=device_name,
                data={
                    "boot_op_id": "mac-boot-1",
                    "udid": udid_a,
                    "did_transition": not already_running,
                    "prior_state": "running" if already_running else "stopped",
                    "already_booted": already_running,
                },
            )

        def install_app(
            self, device_name: str, app_path: Path, *, timeout: float = 120.0
        ) -> DriverActionResult:
            del app_path, timeout
            self.workload_targets.append(("install_app", self._resolve_target(device_name)))
            return DriverActionResult(
                ok=True,
                action="install-app",
                backend=self.backend,
                node_id="local-mac-native",
                device=device_name,
            )

        def configure_ui(self, device_name: str, **kwargs: Any) -> DriverActionResult:
            self.workload_targets.append(("configure_ui", self._resolve_target(device_name)))
            return super().configure_ui(device_name, **kwargs)

        def terminate_app(
            self, device_name: str, bundle_id: str, *, timeout: float = 30.0
        ) -> DriverActionResult:
            del bundle_id, timeout
            self.workload_targets.append(("terminate_app", self._resolve_target(device_name)))
            return DriverActionResult(
                ok=True,
                action="terminate-app",
                backend=self.backend,
                node_id="local-mac-native",
                device=device_name,
            )

        def launch_app(
            self,
            device_name: str,
            bundle_id: str,
            *,
            args: tuple[str, ...] = (),
            timeout: float = 60.0,
        ) -> DriverActionResult:
            self.workload_targets.append(("launch_app", self._resolve_target(device_name)))
            return super().launch_app(device_name, bundle_id, args=args, timeout=timeout)

        def screenshot(
            self, device_name: str, output_path: Path, *, timeout: float = 60.0
        ) -> DriverActionResult:
            self.workload_targets.append(("screenshot", self._resolve_target(device_name)))
            return super().screenshot(device_name, output_path, timeout=timeout)

        def capture_accessibility_tree(
            self, device_name: str, *, timeout: float = 60.0
        ) -> DriverActionResult:
            self.workload_targets.append(("a11y", self._resolve_target(device_name)))
            return super().capture_accessibility_tree(device_name, timeout=timeout)

        def stop_device(
            self,
            device_name: str,
            *,
            dry_run: bool = False,
            by_uuid: bool | None = None,
            allow_ambiguous_cli: bool = True,
        ) -> DriverActionResult:
            del dry_run
            self.stop_calls.append((device_name, by_uuid, allow_ambiguous_cli))
            return DriverActionResult(
                ok=True,
                action="stop-device",
                backend=self.backend,
                node_id="local-mac-native",
                device=device_name,
            )

    drv = _MacNameSwapDriver()
    manifest = drv.probe_capabilities()
    if via == "sweep":
        base_dir = tmp_path / "base"
        a11y_dir = tmp_path / "a11y"
        plan = SweepPlan(
            name="r90-mac-uuid",
            bundle_id="com.ex.app",
            app_path=app_bundle,
            devices=("phone",),
            appearances=("dark",),
            baselines_dir=base_dir,
            a11y_baselines_dir=a11y_dir,
            update_baselines=True,
            audit_accessibility=True,
        )
        report = run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, drv)})
        assert report.ok is True
        assert report.cells[0].cell.device == "phone"
        assert (base_dir / f"{report.cells[0].cell.cell_id}.png").is_file()
        assert (a11y_dir / f"{report.cells[0].cell.cell_id}.a11y.json").is_file()
        expected_ops = {
            "install_app",
            "configure_ui",
            "terminate_app",
            "launch_app",
            "screenshot",
            "a11y",
        }
        assert {op for op, _ in drv.workload_targets} == expected_ops
    else:
        store = ArtifactStore(paths)
        art = store.put(app_bundle)
        run = verify_mod._run_verify_on_node(
            drv,
            manifest,
            plan=verify_mod.VerifyPlan("phone", "com.ex.app"),
            store=store,
            resolved_artifact_id=art.artifact_id,
            run_id="r90-mac-uuid",
        )
        assert run.ok is True
        assert run.device_name == "phone"
        assert {op for op, _ in drv.workload_targets} == {
            "install_app",
            "launch_app",
            "screenshot",
        }

    # Every workload step resolved to A, never reassigned B, with at most one ledger read.
    assert all(target == udid_a for _, target in drv.workload_targets)
    assert len(drv.transition_reads) <= 1
    assert drv.stop_calls == ([] if already_running else [(udid_a, True, False)])


@pytest.mark.parametrize("cas_install", [True, False])
def test_remote_sweep_checks_install_capability_and_kind(tmp_path: Path, cas_install: bool) -> None:
    paths = SimboxPaths(home=tmp_path / "home")
    manifest = replace(_FakeSweepDriver().probe_capabilities(), labels=("remote",))
    driver = RemoteMeshDriver(
        RemoteMeshClient("http://127.0.0.1:9999", "test"),
        node_id=manifest.node_id,
        backend=manifest.backend,
        provenance=manifest.provenance,
        mesh_features=("cas-install",) if cas_install else (),
    )
    app = tmp_path / ("Demo" if cas_install else "Demo.app")
    app.mkdir()
    (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.ex.demo"}))
    plan = SweepPlan(devices=("duo",), app_path=app, bundle_id="com.ex.demo", dry_run=True)
    with pytest.raises(FabricError, match="kind='directory'" if cas_install else "cas-install"):
        run_visual_sweep(paths, plan, executors={manifest.node_id: (manifest, driver)})
    assert not paths.home.exists()


def test_sweep_dry_run_validates_path_without_writing_and_rechecks_cas(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "home")
    drv = _FakeSweepDriver()
    executors = {drv.node_id: (drv.probe_capabilities(), drv)}
    app = tmp_path / "Demo.app"
    app.mkdir()
    (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleIdentifier": "com.ex.demo"}))
    plan = SweepPlan(devices=("duo",), app_path=app, bundle_id="com.ex.demo", dry_run=True)
    assert run_visual_sweep(paths, plan, executors=executors).ok
    assert not paths.home.exists()
    store = ArtifactStore(paths)
    aid = store.put(app).artifact_id
    (store.payload_path(aid) / "Info.plist").unlink()
    with pytest.raises(FabricError, match="integrity"):
        run_visual_sweep(paths, replace(plan, app_path=None, artifact_id=aid), executors=executors)
    assert drv.calls == []


def test_android_sweep_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("SIMBOX_CONSOLE_URL", raising=False)
    android = AndroidDriver(node_id="pixel")
    drv = _FakeSweepDriver(node_id="pixel", boot_udid=None)
    drv.backend = BackendKind.ANDROID
    drv.provenance = HardwareProvenance.ANDROID_HOST
    for method in (
        "ensure_device",
        "boot_device",
        "stop_device",
        "install_app",
        "launch_app",
        "screenshot",
    ):
        monkeypatch.setattr(android, method, getattr(drv, method))
    manifest = replace(drv.probe_capabilities(), supported_platforms=("android",))

    def run(paths: SimboxPaths, plan: SweepPlan, **kwargs: Any) -> Any:
        assert plan.preset == "default"
        return run_visual_sweep(paths, plan, executors={drv.node_id: (manifest, android)}, **kwargs)

    monkeypatch.setattr("simbox.fabric.sweep.run_visual_sweep", run)
    apk = tmp_path / "Demo.apk"
    apk.write_bytes(apk_bytes())
    html = tmp_path / "report.html"
    trace = tmp_path / "run.simtrace"
    args = [
        "sweep",
        "--app",
        str(apk),
        "--platform",
        "android",
        "--backend",
        "android",
        "--device",
        "pixel",
        "--baselines-dir",
        str(tmp_path / "baselines"),
        "--appearance",
        "dark",
        "--locale",
        "fr_FR",
        "--allow-degraded-baselines",
        "--a11y",
        "--json",
    ]
    assert cli_main([*args, "--update-baselines"]) == 0
    assert json.loads(capsys.readouterr().out)["baselines_updated"] == 1
    assert (
        cli_main(
            [*args, "--html-report", str(html), "--always-write-trace", "--trace-out", str(trace)]
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    cell = report["cells"][0]
    assert cell["visual_diff"]["passed"]
    assert not cell["a11y_report"]["supported"]
    assert cell["unsupported_axes"] and cell["warnings"]
    assert load_simtrace(trace).replay.bundle_id == "com.ex.demo"
    assert "com.ex.demo" in html.read_text()
    assert any(action == "install" and params[1].endswith(".apk") for action, params in drv.calls)
    assert ("launch", ("pixel", "com.ex.demo", ())) in drv.calls
