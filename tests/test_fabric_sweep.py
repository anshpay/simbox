"""Unit and end-to-end tests for Slice 3 visual, foldable, and accessibility sweeps."""

from __future__ import annotations

import array
import json
import subprocess
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest

from simbox.cli import main as cli_main
from simbox.errors import FabricError
from simbox.fabric.drivers.linux_kvm_vm import LinuxKvmVmDriver
from simbox.fabric.drivers.linux_x86sim import LinuxX86SimDriver
from simbox.fabric.drivers.mac_native import MacNativeDriver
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
        screenshot_by_appearance: dict[str, bytes] | None = None,
        memory_mb: float | None = None,
        launch_delay_s: float = 0.0,
    ) -> None:
        self.node_id = node_id
        self.already_booted = already_booted
        self.unsupported_axes = unsupported_axes
        self.a11y_supported = a11y_supported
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
        return DriverActionResult(
            ok=True,
            action="boot_device",
            node_id=self.node_id,
            backend=self.backend,
            device=name,
            data={
                "lifecycle_transition": "already_running" if self.already_booted else "started",
                "prior_state": "running" if self.already_booted else "stopped",
            },
        )

    def terminate_app(
        self, name: str, bundle_id: str, *, timeout: float = 30.0
    ) -> DriverActionResult:
        self.calls.append(("terminate_app", (name, bundle_id)))
        return DriverActionResult(
            ok=True, action="terminate-app", node_id=self.node_id, backend=self.backend, device=name
        )

    def stop_device(self, name: str) -> DriverActionResult:
        self.calls.append(("stop", name))
        return DriverActionResult(
            ok=True,
            action="stop_device",
            node_id=self.node_id,
            backend=self.backend,
            device=name,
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
            ok=True, action="screenshot", node_id=self.node_id, backend=self.backend, device=name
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
        return DriverActionResult(
            ok=True,
            action="capture_accessibility_tree",
            node_id=self.node_id,
            backend=self.backend,
            device=name,
            data={"supported": True, "elements": list(self.a11y_elements)},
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
    assert up_report.baselines_updated == 2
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
