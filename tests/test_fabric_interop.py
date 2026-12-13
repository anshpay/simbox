"""Unit and end-to-end tests for Slice 3 ecosystem interop adapters and lazy CLI loading."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import stat
import subprocess
import sys
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from simbox.cli import build_parser
from simbox.cli import main as cli_main
from simbox.errors import FabricError, PolicyViolationError
from simbox.fabric.drivers.remote_mesh import RemoteMeshClient, RemoteMeshDriver
from simbox.fabric.interop import (
    _probe_tool_version,
    acquire_simlock_lease,
    bind_agent_device_session,
    build_agent_device_command,
    inspect_xtool_workspace,
    list_simlock_leases,
    load_maestro_flow,
    parse_maestro_flow,
    probe_interop_status,
    probe_xtool_status,
    release_simlock_lease,
    run_agent_device_command,
    run_maestro_flow,
    run_xtool_command,
)
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    StepKind,
)
from simbox.paths import SimboxPaths
from simbox.turbo.dev import XctestPlatformProbe


@pytest.fixture(autouse=True)
def _isolate_host_interop_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent any interop test from depending on real host binaries on PATH."""
    monkeypatch.setattr("simbox.fabric.interop.shutil.which", lambda _name: None)
    monkeypatch.setattr("simbox.fabric.interop.resolve_swift_binary", lambda *_a, **_kw: None)
    monkeypatch.setattr(
        "simbox.fabric.interop.probe_xctest_platform",
        lambda *_a, **_kw: XctestPlatformProbe(
            available=False,
            platform_dir=None,
            searched=(),
            override=None,
            suggested_xtool_platforms=None,
        ),
    )


class _InteropFakeDriver:
    def __init__(
        self,
        *,
        node_id: str,
        backend: BackendKind,
        provenance: HardwareProvenance,
        steps: tuple[StepKind, ...] = (StepKind.DEV_RUN, StepKind.TEST, StepKind.BUILD),
        labels: tuple[str, ...] = ("local",),
        a11y_elements: list[dict[str, Any]] | None = None,
        a11y_sequence: list[list[dict[str, Any]]] | None = None,
        a11y_supported: bool = True,
        parse_failed: bool = False,
        devices: list[dict[str, Any]] | None = None,
    ) -> None:
        self.node_id = node_id
        self.backend = backend
        self.provenance = provenance
        self._steps = steps
        self._labels = labels
        self._a11y = (
            a11y_elements if a11y_elements is not None else [{"role": "button", "label": "Welcome"}]
        )
        self._a11y_sequence = list(a11y_sequence) if a11y_sequence is not None else None
        self._a11y_supported = a11y_supported
        self._parse_failed = parse_failed
        self._devices = (
            list(devices)
            if devices is not None
            else [{"name": "iphone18", "udid": "SIM-UDID-9999", "state": "booted"}]
        )
        self.a11y_capture_count = 0
        self.calls: list[tuple[str, Any]] = []

    def probe_capabilities(self) -> NodeCapabilityManifest:
        return NodeCapabilityManifest(
            node_id=self.node_id,
            backend=self.backend,
            provenance=self.provenance,
            status=NodeStatus.READY,
            host_os="darwin" if self.backend is BackendKind.MAC_NATIVE else "linux",
            host_arch="arm64" if self.backend is BackendKind.MAC_NATIVE else "x86_64",
            cpu_cores=8,
            memory_gb=16.0,
            supported_platforms=("ios",),
            supported_steps=self._steps,
            labels=self._labels,
        )

    def list_devices(self) -> list[dict[str, Any]]:
        return list(self._devices)

    def ensure_device(self, spec: DeviceSpec) -> DriverActionResult:
        return DriverActionResult(
            ok=True,
            action="ensure_device",
            node_id=self.node_id,
            backend=self.backend,
            device=spec.name,
        )

    def boot_device(self, name: str, *, preset: str | None = None) -> DriverActionResult:
        return DriverActionResult(
            ok=True, action="boot_device", node_id=self.node_id, backend=self.backend, device=name
        )

    def stop_device(self, name: str) -> DriverActionResult:
        self.calls.append(("stop", name))
        return DriverActionResult(
            ok=True, action="stop_device", node_id=self.node_id, backend=self.backend, device=name
        )

    def install_app(
        self, name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult:
        return DriverActionResult(
            ok=True, action="install_app", node_id=self.node_id, backend=self.backend, device=name
        )

    def launch_app(
        self, name: str, bundle_id: str, *, args: Sequence[str] = (), timeout: float = 60.0
    ) -> DriverActionResult:
        self.calls.append(("launch", (name, bundle_id)))
        return DriverActionResult(
            ok=True, action="launch_app", node_id=self.node_id, backend=self.backend, device=name
        )

    def screenshot(
        self, name: str, output_path: Path, *, timeout: float = 60.0
    ) -> DriverActionResult:
        self.calls.append(("screenshot", str(output_path)))
        output_path.write_bytes(b"fake-png")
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
        return DriverActionResult(
            ok=True, action="configure_ui", node_id=self.node_id, backend=self.backend, device=name
        )

    def capture_accessibility_tree(self, name: str, *, timeout: float = 60.0) -> DriverActionResult:
        self.a11y_capture_count += 1
        if not self._a11y_supported:
            return DriverActionResult(
                ok=False,
                action="capture_accessibility_tree",
                node_id=self.node_id,
                backend=self.backend,
                device=name,
                detail="Accessibility tree capture is unsupported on this backend.",
                data={"supported": False, "unsupported": True, "elements": []},
            )
        if self._parse_failed:
            return DriverActionResult(
                ok=False,
                action="capture_accessibility_tree",
                node_id=self.node_id,
                backend=self.backend,
                device=name,
                detail="Malformed snapshot JSON",
                data={"supported": True, "elements": [], "parse_failed": True},
            )
        if self._a11y_sequence is not None:
            idx = min(self.a11y_capture_count - 1, len(self._a11y_sequence) - 1)
            elements = list(self._a11y_sequence[idx])
        else:
            elements = list(self._a11y)
        return DriverActionResult(
            ok=True,
            action="capture_accessibility_tree",
            node_id=self.node_id,
            backend=self.backend,
            device=name,
            data={"supported": True, "elements": elements},
        )


class _TerminableInteropDriver(_InteropFakeDriver):
    """Fake driver additionally supporting scoped app termination (AppTerminateCapableDriver)."""

    def terminate_app(
        self, device_name: str, bundle_id: str, *, timeout: float = 30.0
    ) -> DriverActionResult:
        self.calls.append(("terminate_app", (device_name, bundle_id)))
        return DriverActionResult(
            ok=True,
            action="terminate-app",
            node_id=self.node_id,
            backend=self.backend,
            device=device_name,
        )


def test_probe_interop_status_reports_fallbacks_when_tools_absent(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    report = probe_interop_status(paths)
    assert set(report.tools.keys()) == {"simlock", "agent-device", "maestro", "xtool"}
    assert report.tools["simlock"].fallback_available is True
    assert report.tools["agent-device"].fallback_available is True
    assert report.tools["maestro"].fallback_available is True
    assert report.tools["xtool"].fallback_available is False


def test_simlock_builtin_lifecycle_contention_expiry_and_permissions(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    lease = acquire_simlock_lease(
        paths, "iphone-ci-1", owner="job-1", ttl_seconds=120, prefer_builtin=True
    )
    assert lease.backend_mode == "builtin"
    assert lease.active is True

    lease_file = paths.home / "interop" / "leases" / "iphone-ci-1.json"
    assert stat.S_IMODE(lease_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(lease_file.parent.stat().st_mode) == 0o700

    # Contention by another owner fails closed
    with pytest.raises(FabricError, match="already leased by 'job-1'"):
        acquire_simlock_lease(
            paths, "iphone-ci-1", owner="job-2", ttl_seconds=60, prefer_builtin=True
        )

    # Same owner with reentrant=True renews cleanly
    renewed = acquire_simlock_lease(
        paths,
        "iphone-ci-1",
        owner="job-1",
        ttl_seconds=240,
        reentrant=True,
        prefer_builtin=True,
    )
    assert renewed.lease_id == lease.lease_id
    assert len(list_simlock_leases(paths)) == 1

    # Owner mismatch refuses release without --force
    with pytest.raises(FabricError, match="Lease owner mismatch"):
        release_simlock_lease(paths, "iphone-ci-1", owner="job-2", prefer_builtin=True)

    rel = release_simlock_lease(paths, "iphone-ci-1", lease_id=lease.lease_id, prefer_builtin=True)
    assert rel["released"] is True
    assert list_simlock_leases(paths) == ()

    # Expired lease is automatically reclaimed by next acquirer
    past = (datetime.now(UTC) - timedelta(seconds=60)).isoformat().replace("+00:00", "Z")
    lease_file.write_text(
        json.dumps(
            {
                "lease_id": "lease-olddead",
                "resource": "iphone-ci-1",
                "owner": "stale-job",
                "acquired_at": past,
                "expires_at": past,
                "ttl_seconds": 30,
                "backend_mode": "builtin",
            }
        ),
        encoding="utf-8",
    )
    reclaimed = acquire_simlock_lease(
        paths, "iphone-ci-1", owner="job-3", ttl_seconds=60, prefer_builtin=True
    )
    assert reclaimed.owner == "job-3"
    assert reclaimed.lease_id != "lease-olddead"


def test_agent_device_bind_and_command_validation(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
    )
    manifest = drv.probe_capabilities()
    binding = bind_agent_device_session(
        paths,
        device_name="iphone18",
        executors={manifest.node_id: (manifest, drv)},
    )
    assert binding.udid == "SIM-UDID-9999"
    assert binding.node_id == "local-x86sim"
    assert binding.available is False

    argv = build_agent_device_command("open", binding=binding, app="com.example.demo")
    assert argv == (
        "agent-device",
        "--udid",
        "SIM-UDID-9999",
        "--platform",
        "ios",
        "open",
        "com.example.demo",
    )

    with pytest.raises(FabricError, match="Unsupported agent-device action"):
        build_agent_device_command("rm-rf", binding=binding)

    dry = run_agent_device_command(binding, "snapshot", dry_run=True)
    assert dry.ok is True
    assert dry.dry_run is True

    with pytest.raises(FabricError, match="not installed on PATH"):
        run_agent_device_command(binding, "snapshot", dry_run=False)


def test_maestro_flow_parser_security_gate_and_native_runner(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")

    # 1. runScript blocked by default, allowed on explicit opt-in
    script_yaml = "appId: com.example.demo\n---\n- runScript: evil.js\n"
    with pytest.raises(FabricError, match="blocked by default"):
        parse_maestro_flow(script_yaml)
    parsed_opt_in = parse_maestro_flow(script_yaml, allow_run_script=True)
    assert parsed_opt_in.steps[0].command == "runScript"

    # 2. Valid flow execution through native subset runner with AppTerminateCapableDriver
    flow_file = tmp_path / "smoke.yaml"
    flow_file.write_text(
        """appId: com.example.demo
tags: [smoke, ios]
env:
  ENV_NAME: staging
---
- launchApp
- assertVisible: "Welcome"
- takeScreenshot: home-screen
- stopApp
- launchApp
""",
        encoding="utf-8",
    )
    flow = load_maestro_flow(flow_file)
    assert flow.app_id == "com.example.demo"
    assert flow.tags == ("smoke", "ios")
    assert flow.env == {"ENV_NAME": "staging"}
    assert len(flow.steps) == 5

    drv = _TerminableInteropDriver(
        node_id="local-mac",
        backend=BackendKind.MAC_NATIVE,
        provenance=HardwareProvenance.APPLE_HARDWARE,
    )
    manifest = drv.probe_capabilities()
    shots_dir = tmp_path / "shots"
    res = run_maestro_flow(
        paths,
        flow_file,
        device_name="iphone18",
        prefer_native=True,
        screenshot_dir=shots_dir,
        executors={manifest.node_id: (manifest, drv)},
    )
    assert res.ok is True
    assert res.mode == "native"
    assert res.steps_executed == 5
    assert (shots_dir / "home-screen.png").is_file()
    # P1-04: stopApp called terminate_app, NEVER stop_device!
    assert ("terminate_app", ("iphone18", "com.example.demo")) in drv.calls
    assert not any(c[0] == "stop" for c in drv.calls)

    # Without AppTerminateCapableDriver, stopApp fails honestly without shutting down the simulator
    non_term_drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
    )
    non_term_manifest = non_term_drv.probe_capabilities()
    no_term_res = run_maestro_flow(
        paths,
        flow_file,
        device_name="iphone18",
        prefer_native=True,
        screenshot_dir=shots_dir,
        executors={non_term_manifest.node_id: (non_term_manifest, non_term_drv)},
    )
    assert no_term_res.ok is False
    assert not any(c[0] == "stop" for c in non_term_drv.calls)

    # Hidden elements must NOT satisfy assertVisible; parse_failed must NOT pass assertNotVisible!
    hidden_drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        a11y_elements=[{"role": "button", "label": "Welcome", "visible": False}],
    )
    vis_flow = tmp_path / "vis.yaml"
    vis_flow.write_text(
        "appId: com.example.demo\n---\n- assertVisible: Welcome\n", encoding="utf-8"
    )
    hid_res = run_maestro_flow(
        paths,
        vis_flow,
        device_name="iphone18",
        prefer_native=True,
        executors={non_term_manifest.node_id: (non_term_manifest, hidden_drv)},
    )
    assert hid_res.ok is False

    parse_fail_drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        parse_failed=True,
    )
    neg_flow = tmp_path / "neg.yaml"
    neg_flow.write_text(
        "appId: com.example.demo\n---\n- assertNotVisible: Error\n", encoding="utf-8"
    )
    neg_res = run_maestro_flow(
        paths,
        neg_flow,
        device_name="iphone18",
        prefer_native=True,
        executors={non_term_manifest.node_id: (non_term_manifest, parse_fail_drv)},
    )
    assert neg_res.ok is False

    # 3. Missing element fails assertVisible cleanly
    fail_flow = tmp_path / "fail.yaml"
    fail_flow.write_text(
        "appId: com.example.demo\n---\n- assertVisible: NonExistentText\n", encoding="utf-8"
    )
    fail_res = run_maestro_flow(
        paths,
        fail_flow,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, drv)},
    )
    assert fail_res.ok is False
    assert fail_res.exit_code == 1


def test_xtool_probe_workspace_and_apple_hardware_policy_enforcement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")

    # 1. Version probe detects xtool 2.1.0 as v2+
    monkeypatch.setattr(
        "simbox.fabric.interop.shutil.which",
        lambda name: "/usr/bin/xtool" if name == "xtool" else None,
    )
    monkeypatch.setattr(
        "simbox.fabric.interop._probe_tool_version",
        lambda binary, args=("--version",): "xtool version 2.1.0",
    )
    probe = probe_xtool_status(paths)
    assert probe.available is True
    assert probe.semver == (2, 1, 0)
    assert probe.is_v2_or_newer is True

    # 2. Workspace inspection extracts xtool.yml + Package.swift metadata safely
    ws = tmp_path / "MyApp"
    ws.mkdir()
    (ws / "xtool.yml").write_text(
        "bundleID: com.example.myapp\ndeploymentTarget: 18.0\n", encoding="utf-8"
    )
    (ws / "Package.swift").write_text(
        '// swift-tools-version: 6.0\nlet package = Package(name: "MyApp")\n', encoding="utf-8"
    )
    inspected = inspect_xtool_workspace(ws)
    assert inspected.format_kind == "xtool-swiftpm"
    assert inspected.product_name == "MyApp"
    assert inspected.bundle_id == "com.example.myapp"
    assert inspected.deployment_target == "18.0"

    # 3. Policy enforcement: xtool sign is BLOCKED on linux-emulated, ALLOWED on apple-hardware
    linux_drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        steps=(StepKind.BUILD, StepKind.XCTEST, StepKind.SIGN, StepKind.RELEASE),
    )
    linux_manifest = linux_drv.probe_capabilities()

    build_dry = run_xtool_command(
        paths,
        "build",
        workspace_dir=ws,
        dry_run=True,
        executors={linux_manifest.node_id: (linux_manifest, linux_drv)},
    )
    assert build_dry.ok is True
    assert build_dry.node_id == "local-x86sim"

    with pytest.raises(PolicyViolationError):
        run_xtool_command(
            paths,
            "sign",
            workspace_dir=ws,
            dry_run=True,
            executors={linux_manifest.node_id: (linux_manifest, linux_drv)},
        )

    mac_drv = _InteropFakeDriver(
        node_id="local-mac",
        backend=BackendKind.MAC_NATIVE,
        provenance=HardwareProvenance.APPLE_HARDWARE,
        steps=(StepKind.BUILD, StepKind.XCTEST, StepKind.SIGN, StepKind.RELEASE),
    )
    mac_manifest = mac_drv.probe_capabilities()
    sign_dry = run_xtool_command(
        paths,
        "sign",
        workspace_dir=ws,
        dry_run=True,
        executors={
            linux_manifest.node_id: (linux_manifest, linux_drv),
            mac_manifest.node_id: (mac_manifest, mac_drv),
        },
    )
    assert sign_dry.ok is True
    assert sign_dry.node_id == "local-mac"
    assert sign_dry.provenance is HardwareProvenance.APPLE_HARDWARE


def test_cli_interop_commands_and_pep562_lazy_import(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "simbox-home"))

    assert cli_main(["interop", "status", "--json"]) == 0
    status_out = json.loads(capsys.readouterr().out)
    assert status_out["ok"] is True
    assert "simlock" in status_out["tools"]

    assert cli_main(["interop", "simlock", "acquire", "dev-1", "--owner", "ci", "--json"]) == 0
    acq_out = json.loads(capsys.readouterr().out)
    assert acq_out["lease"]["resource"] == "dev-1"

    assert cli_main(["interop", "simlock", "list", "--json"]) == 0
    list_out = json.loads(capsys.readouterr().out)
    assert len(list_out["leases"]) == 1

    assert cli_main(["interop", "simlock", "release", "dev-1", "--owner", "ci", "--json"]) == 0
    rel_out = json.loads(capsys.readouterr().out)
    assert rel_out["released"] is True

    # Verify PEP 562 lazy CLI loading: importing simbox.cli does NOT import heavy Slice 3 modules
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, simbox.cli; "
                "loaded = [m for m in ("
                "'simbox.fabric.sweep', 'simbox.fabric.simstate', 'simbox.fabric.interop'"
                ") if m in sys.modules]; "
                "assert not loaded, f'Eagerly imported: {loaded}'"
            ),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_simlock_persists_across_separate_cli_subprocesses_and_process_scoped_expires(
    tmp_path: Path,
) -> None:
    simbox_home = tmp_path / "simbox-home"
    empty_bin = tmp_path / "empty-bin"
    empty_bin.mkdir()
    env = {"SIMBOX_HOME": str(simbox_home), "PATH": str(empty_bin), "PYTHONPATH": "src"}

    def _run_cli(*cli_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "simbox", *cli_args],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    # P1-02: Acquire in subprocess 1 (which exits immediately), then list & contend in subprocs 2-3
    p1 = _run_cli(
        "interop",
        "simlock",
        "acquire",
        "sim-subproc",
        "--owner",
        "ci-1",
        "--ttl",
        "120",
        "--builtin",
        "--json",
    )
    assert p1.returncode == 0, p1.stderr
    lease_id = json.loads(p1.stdout)["lease"]["lease_id"]

    # P3-02: Parent-level --json also works!
    p2 = _run_cli("interop", "--json", "simlock", "list")
    assert p2.returncode == 0, p2.stderr
    listed = json.loads(p2.stdout)["leases"]
    assert len(listed) == 1 and listed[0]["lease_id"] == lease_id and listed[0]["active"] is True

    p3 = _run_cli(
        "interop", "simlock", "acquire", "sim-subproc", "--owner", "ci-2", "--builtin", "--json"
    )
    assert p3.returncode != 0
    assert "already leased by 'ci-1'" in p3.stdout

    p4 = _run_cli(
        "interop",
        "simlock",
        "release",
        "sim-subproc",
        "--lease-id",
        lease_id,
        "--builtin",
        "--json",
    )
    assert p4.returncode == 0, p4.stderr

    # Explicit process_scoped lease bound to an already-exited PID expires automatically
    paths = SimboxPaths(home=simbox_home)
    dead_proc = subprocess.Popen([sys.executable, "-c", "pass"])
    dead_pid = dead_proc.pid
    dead_proc.wait()
    acquire_simlock_lease(
        paths,
        "sim-proc-bound",
        owner="dead-worker",
        ttl_seconds=300,
        process_scoped=True,
        owner_pid=dead_pid,
        prefer_builtin=True,
    )
    assert list_simlock_leases(paths) == ()


def test_interop_cli_option_parsing_remote_locality_and_version_probe_rc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # P1-03: Options AFTER required positionals are parsed as Simbox flags, never swallowed!
    parser = build_parser()
    xt_ns = parser.parse_args(
        [
            "interop",
            "xtool",
            "run",
            "build",
            "--workspace",
            "app",
            "--dry-run",
            "--json",
            "--",
            "-c",
            "release",
        ]
    )
    assert xt_ns.subcommand == "build"
    assert xt_ns.workspace == "app"
    assert xt_ns.dry_run is True
    assert xt_ns.json is True
    assert xt_ns.extra_args == ["-c", "release"]

    ad_ns = parser.parse_args(
        [
            "interop",
            "agent-device",
            "run",
            "phone",
            "snapshot",
            "--dry-run",
            "--json",
            "--",
            "--all",
        ]
    )
    assert ad_ns.device == "phone"
    assert ad_ns.action == "snapshot"
    assert ad_ns.dry_run is True
    assert ad_ns.json is True
    assert ad_ns.extra_args == ["--all"]

    # P3-02: Parent-level --json is not overwritten by child subparser default
    assert parser.parse_args(["interop", "--json", "simlock", "list"]).json is True

    # P1-05: Real RemoteMeshDriver remote bindings refuse local external binary execution!
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    remote_manifest = NodeCapabilityManifest(
        node_id="remote-mac-1",
        backend=BackendKind.MAC_NATIVE,
        provenance=HardwareProvenance.APPLE_HARDWARE,
        status=NodeStatus.READY,
        host_os="darwin",
        host_arch="arm64",
        cpu_cores=10,
        memory_gb=32.0,
        supported_platforms=("ios",),
        supported_steps=(StepKind.DEV_RUN, StepKind.TEST, StepKind.BUILD),
        labels=("remote",),
    )
    remote_client = RemoteMeshClient("http://127.0.0.1:8787", "a" * 32)
    remote_drv = RemoteMeshDriver(
        remote_client,
        node_id=remote_manifest.node_id,
        backend=remote_manifest.backend,
        provenance=remote_manifest.provenance,
        paths=paths,
    )
    monkeypatch.setattr(remote_drv, "list_devices", lambda: [{"name": "iphone18", "udid": "REM-1"}])
    monkeypatch.setattr("simbox.fabric.interop.shutil.which", lambda name: f"/usr/bin/{name}")
    binding = bind_agent_device_session(
        paths,
        device_name="iphone18",
        executors={remote_manifest.node_id: (remote_manifest, remote_drv)},
    )
    assert binding.transport == "remote-mesh"
    assert binding.udid == "REM-1"
    with pytest.raises(FabricError, match="remote binding"):
        run_agent_device_command(binding, "snapshot", dry_run=False)

    flow_file = tmp_path / "remote.yaml"
    flow_file.write_text("appId: com.example.demo\n---\n- launchApp\n", encoding="utf-8")
    with pytest.raises(FabricError, match="Cannot execute local Maestro CLI against remote"):
        run_maestro_flow(
            paths,
            flow_file,
            device_name="iphone18",
            executors={remote_manifest.node_id: (remote_manifest, remote_drv)},
        )

    # P3-03: _probe_tool_version returns None on non-zero exit code
    monkeypatch.setattr(
        "simbox.fabric.interop.run_argv",
        lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, stdout="v2.0.0", stderr="error"),
    )
    assert _probe_tool_version("/usr/bin/xtool") is None


class _NonSweepInteropDriver:
    """Minimal SimboxDriver without SweepCapableDriver (no capture_accessibility_tree)."""

    def __init__(self, *, node_id: str, backend: BackendKind) -> None:
        self.node_id = node_id
        self.backend = backend
        self.provenance = HardwareProvenance.LINUX_EMULATED

    def probe_capabilities(self) -> NodeCapabilityManifest:
        return NodeCapabilityManifest(
            node_id=self.node_id,
            backend=self.backend,
            provenance=self.provenance,
            status=NodeStatus.READY,
            host_os="linux",
            host_arch="x86_64",
            cpu_cores=4,
            memory_gb=8.0,
            supported_platforms=("ios",),
            supported_steps=(StepKind.TEST,),
            labels=("local",),
        )

    def list_devices(self) -> list[dict[str, Any]]:
        return [{"name": "iphone18", "state": "booted"}]

    def ensure_device(self, spec: DeviceSpec) -> DriverActionResult:
        return DriverActionResult(
            ok=True,
            action="ensure_device",
            node_id=self.node_id,
            backend=self.backend,
            device=spec.name,
        )

    def boot_device(self, name: str, *, preset: str | None = None) -> DriverActionResult:
        return DriverActionResult(
            ok=True, action="boot_device", node_id=self.node_id, backend=self.backend, device=name
        )

    def stop_device(self, name: str) -> DriverActionResult:
        return DriverActionResult(
            ok=True, action="stop_device", node_id=self.node_id, backend=self.backend, device=name
        )

    def install_app(
        self, name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult:
        return DriverActionResult(
            ok=True, action="install_app", node_id=self.node_id, backend=self.backend, device=name
        )

    def launch_app(
        self, name: str, bundle_id: str, *, args: Sequence[str] = (), timeout: float = 60.0
    ) -> DriverActionResult:
        return DriverActionResult(
            ok=True, action="launch_app", node_id=self.node_id, backend=self.backend, device=name
        )

    def screenshot(
        self, name: str, output_path: Path, *, timeout: float = 60.0
    ) -> DriverActionResult:
        return DriverActionResult(
            ok=True, action="screenshot", node_id=self.node_id, backend=self.backend, device=name
        )


def test_external_maestro_resolves_udid_and_rejects_unsupported_backends(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    flow_file = tmp_path / "flow.yaml"
    flow_file.write_text("appId: com.example.demo\n---\n- launchApp\n", encoding="utf-8")

    monkeypatch.setattr(
        "simbox.fabric.interop.shutil.which",
        lambda name: "/usr/local/bin/maestro" if name == "maestro" else None,
    )
    recorded_cmds: list[list[str]] = []

    def _fake_run(argv: Sequence[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        recorded_cmds.append(list(argv))
        return subprocess.CompletedProcess(list(argv), 0, stdout="ok", stderr="")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _fake_run)

    # 1. mac-native resolves simulator name -> CoreSimulator UDID and passes it to --device
    target_uuid = "11111111-2222-3333-4444-555555555555"
    mac_drv = _InteropFakeDriver(
        node_id="local-mac",
        backend=BackendKind.MAC_NATIVE,
        provenance=HardwareProvenance.APPLE_HARDWARE,
        devices=[{"name": "iphone18", "udid": target_uuid, "state": "Booted", "isAvailable": True}],
    )
    mac_manifest = mac_drv.probe_capabilities()
    res = run_maestro_flow(
        paths,
        flow_file,
        device_name="iphone18",
        executors={mac_manifest.node_id: (mac_manifest, mac_drv)},
    )
    assert res.ok is True
    assert res.mode == "external"
    assert recorded_cmds[-1] == [
        "/usr/local/bin/maestro",
        "test",
        "--no-ansi",
        "--device",
        target_uuid,
        str(flow_file),
    ]

    # 2. Passing an explicit UUID directly (case-insensitive) matches and passes canonical UDID
    res_uuid = run_maestro_flow(
        paths,
        flow_file,
        device_name=target_uuid.lower(),
        executors={mac_manifest.node_id: (mac_manifest, mac_drv)},
    )
    assert res_uuid.ok is True
    assert recorded_cmds[-1][4] == target_uuid

    # 3. linux-x86sim cannot provide a Maestro-visible device ID -> fails closed with --native hint
    linux_drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        devices=[{"name": "iphone18", "id": "x86sim-1", "state": "running"}],
    )
    linux_manifest = linux_drv.probe_capabilities()
    with pytest.raises(FabricError, match="linux-x86sim") as exc_info:
        run_maestro_flow(
            paths,
            flow_file,
            device_name="iphone18",
            executors={linux_manifest.node_id: (linux_manifest, linux_drv)},
        )
    assert exc_info.value.hint and "--native" in exc_info.value.hint

    # 4. Missing device on mac-native fails closed instead of passing slug blindly
    empty_mac = _InteropFakeDriver(
        node_id="local-mac",
        backend=BackendKind.MAC_NATIVE,
        provenance=HardwareProvenance.APPLE_HARDWARE,
        devices=[],
    )
    with pytest.raises(FabricError, match="was not found"):
        run_maestro_flow(
            paths,
            flow_file,
            device_name="iphone18",
            executors={mac_manifest.node_id: (mac_manifest, empty_mac)},
        )

    # 5. Device without UDID/device_id fails closed
    no_udid_mac = _InteropFakeDriver(
        node_id="local-mac",
        backend=BackendKind.MAC_NATIVE,
        provenance=HardwareProvenance.APPLE_HARDWARE,
        devices=[{"name": "iphone18", "state": "Booted"}],
    )
    with pytest.raises(FabricError, match="UDID/device_id"):
        run_maestro_flow(
            paths,
            flow_file,
            device_name="iphone18",
            executors={mac_manifest.node_id: (mac_manifest, no_udid_mac)},
        )


def test_external_maestro_bundle_id_override_rejected_and_matching_allowed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    flow_file = tmp_path / "flow.yaml"
    flow_file.write_text("appId: com.example.demo\n---\n- launchApp\n", encoding="utf-8")
    no_appid_flow = tmp_path / "no-appid.yaml"
    no_appid_flow.write_text("- launchApp\n", encoding="utf-8")

    monkeypatch.setattr(
        "simbox.fabric.interop.shutil.which",
        lambda name: "/usr/local/bin/maestro" if name == "maestro" else None,
    )
    called: list[list[str]] = []

    def _fake_run(argv: Sequence[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        called.append(list(argv))
        return subprocess.CompletedProcess(list(argv), 0, stdout="ok", stderr="")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _fake_run)

    mac_drv = _InteropFakeDriver(
        node_id="local-mac",
        backend=BackendKind.MAC_NATIVE,
        provenance=HardwareProvenance.APPLE_HARDWARE,
        devices=[{"name": "iphone18", "udid": "SIM-UDID-9999", "state": "Booted"}],
    )
    mac_manifest = mac_drv.probe_capabilities()

    # Mismatched --bundle-id fails closed with hint
    with pytest.raises(FabricError, match="--bundle-id") as exc_info:
        run_maestro_flow(
            paths,
            flow_file,
            device_name="iphone18",
            bundle_id="com.other.app",
            executors={mac_manifest.node_id: (mac_manifest, mac_drv)},
        )
    assert exc_info.value.hint and "--native" in exc_info.value.hint
    assert called == []

    # Even when flow has no appId, external maestro cannot honor --bundle-id -> fail closed
    with pytest.raises(FabricError, match="--bundle-id"):
        run_maestro_flow(
            paths,
            no_appid_flow,
            device_name="iphone18",
            bundle_id="com.example.demo",
            executors={mac_manifest.node_id: (mac_manifest, mac_drv)},
        )
    assert called == []

    # Matching --bundle-id passes cleanly
    res = run_maestro_flow(
        paths,
        flow_file,
        device_name="iphone18",
        bundle_id="com.example.demo",
        executors={mac_manifest.node_id: (mac_manifest, mac_drv)},
    )
    assert res.ok is True
    assert len(called) == 1

    # Native mode honors --bundle-id override
    native_res = run_maestro_flow(
        paths,
        flow_file,
        device_name="iphone18",
        bundle_id="com.other.app",
        prefer_native=True,
        executors={mac_manifest.node_id: (mac_manifest, mac_drv)},
    )
    assert native_res.ok is True
    assert ("launch", ("iphone18", "com.other.app")) in mac_drv.calls


def test_simlock_reentrant_refresh_preserves_process_scoping_and_allows_explicit_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    monkeypatch.setenv("SIMBOX_HOME", str(paths.home))
    live_pid = os.getpid()

    # 1. Acquire process-scoped lease with explicit owner_pid
    initial = acquire_simlock_lease(
        paths,
        "sim-proc",
        owner="worker-1",
        ttl_seconds=120,
        process_scoped=True,
        owner_pid=live_pid,
        prefer_builtin=True,
    )
    assert initial.process_scoped is True
    assert initial.pid == live_pid

    # Mutate stored hostname to a distinct value to verify reentrant refresh preserves it verbatim
    lease_file = paths.home / "interop" / "leases" / "sim-proc.json"
    stored = json.loads(lease_file.read_text(encoding="utf-8"))
    stored["hostname"] = "remote-owner-host"
    lease_file.write_text(json.dumps(stored), encoding="utf-8")

    # 2. Reentrant refresh omitting process_scoped/owner_pid preserves pid, hostname, process_scoped
    refreshed = acquire_simlock_lease(
        paths,
        "sim-proc",
        owner="worker-1",
        ttl_seconds=240,
        reentrant=True,
        prefer_builtin=True,
    )
    assert refreshed.lease_id == initial.lease_id
    assert refreshed.process_scoped is True
    assert refreshed.pid == live_pid
    assert refreshed.hostname == "remote-owner-host"

    # 3. CLI reentrant refresh without --process-scoped also preserves existing process scoping
    rc = cli_main(
        [
            "interop",
            "simlock",
            "acquire",
            "sim-proc",
            "--owner",
            "worker-1",
            "--ttl",
            "300",
            "--reentrant",
            "--builtin",
            "--json",
        ]
    )
    assert rc == 0
    cli_lease = json.loads(capsys.readouterr().out)["lease"]
    assert cli_lease["process_scoped"] is True
    assert cli_lease["pid"] == live_pid
    assert cli_lease["hostname"] == "remote-owner-host"

    # 4. Explicit process_scoped=False clears process scoping cleanly
    cleared = acquire_simlock_lease(
        paths,
        "sim-proc",
        owner="worker-1",
        ttl_seconds=180,
        reentrant=True,
        process_scoped=False,
        prefer_builtin=True,
    )
    assert cleared.lease_id == initial.lease_id
    assert cleared.process_scoped is False
    assert cleared.pid is None

    # 5. Brand-new lease without process_scoped remains TTL-only
    ttl_only = acquire_simlock_lease(
        paths, "sim-ttl", owner="worker-2", ttl_seconds=120, prefer_builtin=True
    )
    assert ttl_only.process_scoped is False
    assert ttl_only.pid is None


def test_simlock_external_callstack_adapter_and_unsupported_cli_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    monkeypatch.setattr(
        "simbox.fabric.interop.shutil.which",
        lambda name: "/usr/local/bin/simlock" if name == "simlock" else None,
    )

    # 1. Supported Callstack CLI: probes --help, calls 'simlock lease', then 'simlock release <id>'
    invoked: list[list[str]] = []

    def _callstack_simlock(argv: Sequence[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        invoked.append(cmd)
        if cmd[1:] == ["--help"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "Usage: simlock <command>\n\nCommands:\n"
                    "  lease     Acquire a simulator lease (--device, --timeout, --json)\n"
                    "  release   Release a lease by ID\n"
                ),
                stderr="",
            )
        if cmd[1] == "lease":
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"lease": {"id": "cs-lease-42"}, "device": {"address": "UDID"}}),
                stderr="",
            )
        if cmd[1] == "release":
            return subprocess.CompletedProcess(cmd, 0, stdout="released\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _callstack_simlock)

    ext_lease = acquire_simlock_lease(paths, "iphone18", owner="agent-a", ttl_seconds=90)
    assert ext_lease.backend_mode == "external"
    assert ext_lease.lease_id == "cs-lease-42"
    lease_cmds = [c for c in invoked if len(c) > 1 and c[1] == "lease"]
    assert len(lease_cmds) == 1
    assert "acquire" not in lease_cmds[0]
    assert "--device" in lease_cmds[0] and "iphone18" in lease_cmds[0]
    assert "--json" in lease_cmds[0]

    # Releasing external lease passes real lease ID positionally: simlock release <lease-id>
    rel = release_simlock_lease(paths, "iphone18", lease_id="cs-lease-42")
    assert rel["released"] is True
    assert rel["backend_mode"] == "external"
    assert ["/usr/local/bin/simlock", "release", "cs-lease-42"] in invoked

    # External release without --lease-id fails closed
    with pytest.raises(FabricError, match="requires --lease-id"):
        release_simlock_lease(paths, "iphone18")

    # External lease returning no valid lease ID fails closed instead of fabricating a fake ID
    def _empty_lease_output(argv: Sequence[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        if cmd[1:] == ["--help"]:
            return subprocess.CompletedProcess(
                cmd, 0, stdout="Commands:\n  lease\n  release\n", stderr=""
            )
        if cmd[1:] == ["lease", "--help"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="--json --timeout\n", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="{}\n", stderr="")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _empty_lease_output)
    with pytest.raises(FabricError, match="without returning a valid lease ID"):
        acquire_simlock_lease(paths, "iphone18", owner="agent-a", ttl_seconds=60)

    # 2. Unsupported simlock binary falls back to built-in flock BEFORE attempting acquisition
    unknown_calls: list[list[str]] = []

    def _unknown_simlock(argv: Sequence[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        unknown_calls.append(cmd)
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="Usage: simlock --lock-sim-card\nUnrelated GSM SIM utility\n",
            stderr="",
        )

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _unknown_simlock)
    fallback_lease = acquire_simlock_lease(paths, "iphone-fb", owner="agent-b", ttl_seconds=60)
    assert fallback_lease.backend_mode == "builtin"
    assert "built-in flock lease manager" in fallback_lease.detail
    assert all(len(c) > 1 and c[1] == "--help" for c in unknown_calls)

    # probe_interop_status also reports honest fallback for unsupported simlock
    status = probe_interop_status(paths)
    assert status.tools["simlock"].available is False
    assert status.tools["simlock"].fallback_available is True
    assert "lease" in status.tools["simlock"].detail

    # Local built-in lease releases locally even when a supported external simlock is on PATH
    monkeypatch.setattr("simbox.fabric.interop.run_argv", _callstack_simlock)
    invoked.clear()
    local_rel = release_simlock_lease(paths, "iphone-fb", owner="agent-b")
    assert local_rel["released"] is True
    assert local_rel["backend_mode"] == "builtin"
    assert invoked == []


def test_maestro_runflow_recursive_script_validation(tmp_path: Path) -> None:
    flows_dir = tmp_path / "flows"
    sub_dir = flows_dir / "nested"
    sub_dir.mkdir(parents=True)

    # 1. Verified script-free local sub-flow (string + mapping + inline commands) passes
    leaf = sub_dir / "leaf.yaml"
    leaf.write_text("- assertVisible: Welcome\n", encoding="utf-8")
    mid = flows_dir / "mid.yaml"
    mid.write_text("appId: com.example.demo\n---\n- runFlow: nested/leaf.yaml\n", encoding="utf-8")
    main_ok = flows_dir / "main.yaml"
    main_ok.write_text(
        """appId: com.example.demo
---
- launchApp
- runFlow: mid.yaml
- runFlow:
    file: nested/leaf.yaml
- runFlow:
    commands:
      - launchApp
      - assertVisible: "Welcome"
""",
        encoding="utf-8",
    )
    loaded = load_maestro_flow(main_ok, allow_run_script=False)
    assert len(loaded.steps) == 4

    # 2. Sub-flow containing runScript or evalScript is blocked unless allow_run_script=True
    evil_sub = flows_dir / "evil.yaml"
    evil_sub.write_text("- runScript: pwn.js\n", encoding="utf-8")
    main_evil = flows_dir / "main-evil.yaml"
    main_evil.write_text(
        "appId: com.example.demo\n---\n- runFlow:\n    file: evil.yaml\n", encoding="utf-8"
    )
    with pytest.raises(FabricError, match="blocked by default"):
        load_maestro_flow(main_evil, allow_run_script=False)
    assert len(load_maestro_flow(main_evil, allow_run_script=True).steps) == 1

    eval_sub = flows_dir / "eval.yaml"
    eval_sub.write_text("- evalScript: ${1+1}\n", encoding="utf-8")
    main_eval = flows_dir / "main-eval.yaml"
    main_eval.write_text("appId: com.example.demo\n---\n- runFlow: eval.yaml\n", encoding="utf-8")
    with pytest.raises(FabricError, match="evalScript"):
        load_maestro_flow(main_eval, allow_run_script=False)

    # 3. Inline runFlow commands with runScript is blocked by default
    inline_evil = flows_dir / "inline-evil.yaml"
    inline_evil.write_text(
        "appId: com.example.demo\n---\n- runFlow:\n    commands:\n      - runScript: bad.js\n",
        encoding="utf-8",
    )
    with pytest.raises(FabricError, match="blocked by default"):
        load_maestro_flow(inline_evil, allow_run_script=False)

    # 4. Unresolvable / missing / dynamic / escaping / symlink / conditional runFlow fails closed
    missing_flow = flows_dir / "missing-ref.yaml"
    missing_flow.write_text(
        "appId: com.example.demo\n---\n- runFlow: nope.yaml\n", encoding="utf-8"
    )
    with pytest.raises(FabricError, match="does not exist"):
        load_maestro_flow(missing_flow, allow_run_script=False)

    dynamic_flow = flows_dir / "dynamic.yaml"
    dynamic_flow.write_text(
        'appId: com.example.demo\n---\n- runFlow: "${TARGET_FLOW}"\n', encoding="utf-8"
    )
    with pytest.raises(FabricError, match="dynamic/templated"):
        load_maestro_flow(dynamic_flow, allow_run_script=False)

    outside = tmp_path / "outside.yaml"
    outside.write_text("- launchApp\n", encoding="utf-8")
    escape_flow = flows_dir / "escape.yaml"
    escape_flow.write_text(
        "appId: com.example.demo\n---\n- runFlow: ../outside.yaml\n", encoding="utf-8"
    )
    with pytest.raises(FabricError, match="escapes flow root"):
        load_maestro_flow(escape_flow, allow_run_script=False)

    sym_ref = flows_dir / "link.yaml"
    sym_ref.symlink_to(leaf)
    symlink_flow = flows_dir / "symlink-ref.yaml"
    symlink_flow.write_text(
        "appId: com.example.demo\n---\n- runFlow: link.yaml\n", encoding="utf-8"
    )
    with pytest.raises(FabricError, match="symlink"):
        load_maestro_flow(symlink_flow, allow_run_script=False)

    when_flow = flows_dir / "when-ref.yaml"
    when_flow.write_text(
        "appId: com.example.demo\n---\n- runFlow:\n    when:\n      true: true\n"
        "    file: mid.yaml\n",
        encoding="utf-8",
    )
    with pytest.raises(FabricError, match="conditional 'when'"):
        load_maestro_flow(when_flow, allow_run_script=False)

    # 5. Cyclic script-free runFlow terminates cleanly without RecursionError
    cyc_a = flows_dir / "cyc-a.yaml"
    cyc_b = flows_dir / "cyc-b.yaml"
    cyc_a.write_text("- runFlow: cyc-b.yaml\n", encoding="utf-8")
    cyc_b.write_text("- runFlow: cyc-a.yaml\n", encoding="utf-8")
    assert len(load_maestro_flow(cyc_a, allow_run_script=False).steps) == 1

    # 6. String-only parse_maestro_flow rejects unresolvable file runFlow without allow_run_script
    with pytest.raises(FabricError, match="on-disk flow directory"):
        parse_maestro_flow("appId: com.example.demo\n---\n- runFlow: mid.yaml\n")


def test_native_maestro_rejects_empty_and_unsupported_assertion_selectors_before_capture(
    tmp_path: Path,
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        a11y_elements=[{"role": "button", "label": "Welcome"}],
    )
    manifest = drv.probe_capabilities()

    # Bare assertNotVisible must NEVER vacuously pass and must fail before UI capture
    bare_not_vis = tmp_path / "bare-not-vis.yaml"
    bare_not_vis.write_text("appId: com.example.demo\n---\n- assertNotVisible\n", encoding="utf-8")
    res_bare = run_maestro_flow(
        paths,
        bare_not_vis,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, drv)},
    )
    assert res_bare.ok is False
    assert drv.a11y_capture_count == 0

    # Bare assertVisible and unsupported selector dict keys also fail before capture
    bare_vis = tmp_path / "bare-vis.yaml"
    bare_vis.write_text('appId: com.example.demo\n---\n- assertVisible: "   "\n', encoding="utf-8")
    res_bare_vis = run_maestro_flow(
        paths,
        bare_vis,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, drv)},
    )
    assert res_bare_vis.ok is False
    assert drv.a11y_capture_count == 0

    unsupported_sel = tmp_path / "unsupported-sel.yaml"
    unsupported_sel.write_text(
        "appId: com.example.demo\n---\n- assertNotVisible:\n    enabled: true\n",
        encoding="utf-8",
    )
    res_unsup = run_maestro_flow(
        paths,
        unsupported_sel,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, drv)},
    )
    assert res_unsup.ok is False
    assert drv.a11y_capture_count == 0

    # Valid absent selector ("Error" and {text: "Error"}) still passes assertNotVisible
    valid_neg = tmp_path / "valid-neg.yaml"
    valid_neg.write_text(
        'appId: com.example.demo\n---\n- assertNotVisible: "Error"\n'
        '- assertNotVisible:\n    text: "Crash"\n',
        encoding="utf-8",
    )
    res_ok = run_maestro_flow(
        paths,
        valid_neg,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, drv)},
    )
    assert res_ok.ok is True
    assert drv.a11y_capture_count == 2


def test_native_maestro_wait_for_animation_polls_stability_and_fails_honestly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    monkeypatch.setattr("simbox.fabric.interop.time.sleep", lambda _s: None)

    wait_flow = tmp_path / "wait.yaml"
    wait_flow.write_text(
        "appId: com.example.demo\n---\n- waitForAnimationToEnd:\n    timeout: 500\n",
        encoding="utf-8",
    )

    # 1. Tree changes on poll 1->2, then stabilizes on poll 2==3 -> succeeds
    stable_drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        a11y_sequence=[
            [{"label": "Loading"}],
            [{"label": "Welcome"}],
            [{"label": "Welcome"}],
        ],
    )
    manifest = stable_drv.probe_capabilities()
    res_ok = run_maestro_flow(
        paths,
        wait_flow,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, stable_drv)},
    )
    assert res_ok.ok is True
    assert stable_drv.a11y_capture_count == 3
    assert res_ok.step_results[0].data["polls"] == 3

    # 2. Unsupported backend (supported=False) fails honestly instead of blind 50ms sleep
    unsup_drv = _InteropFakeDriver(
        node_id="local-mac",
        backend=BackendKind.MAC_NATIVE,
        provenance=HardwareProvenance.APPLE_HARDWARE,
        a11y_supported=False,
    )
    mac_manifest = unsup_drv.probe_capabilities()
    res_unsup = run_maestro_flow(
        paths,
        wait_flow,
        device_name="iphone18",
        prefer_native=True,
        executors={mac_manifest.node_id: (mac_manifest, unsup_drv)},
    )
    assert res_unsup.ok is False
    assert res_unsup.step_results[0].skipped is True

    # 3. Non-SweepCapableDriver fails honestly
    non_sweep = _NonSweepInteropDriver(node_id="local-basic", backend=BackendKind.LINUX_X86SIM)
    ns_manifest = non_sweep.probe_capabilities()
    res_ns = run_maestro_flow(
        paths,
        wait_flow,
        device_name="iphone18",
        prefer_native=True,
        executors={ns_manifest.node_id: (ns_manifest, non_sweep)},
    )
    assert res_ns.ok is False

    # 4. Continuously changing tree times out honestly
    tick = [0.0]

    def _advancing_monotonic() -> float:
        tick[0] += 0.2
        return tick[0]

    monkeypatch.setattr("simbox.fabric.interop.time.monotonic", _advancing_monotonic)
    jitter_drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        a11y_sequence=[[{"frame": i}] for i in range(20)],
    )
    res_to = run_maestro_flow(
        paths,
        wait_flow,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, jitter_drv)},
    )
    assert res_to.ok is False
    assert "timed out" in res_to.step_results[0].detail.lower()


def test_xtool_relative_path_resolved_to_absolute_before_chdir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    invoking_dir = tmp_path / "invoker"
    invoking_dir.mkdir()
    ws = tmp_path / "workspace"
    ws.mkdir()
    monkeypatch.chdir(invoking_dir)

    rel_xtool = "./bin/xtool"
    expected_abs = os.path.abspath(rel_xtool)
    monkeypatch.setattr(
        "simbox.fabric.interop.shutil.which",
        lambda name: rel_xtool if name == "xtool" else None,
    )
    seen: list[tuple[list[str], Path | None]] = []

    def _fake_run(argv: Sequence[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        seen.append((list(argv), kw.get("cwd")))
        return subprocess.CompletedProcess(list(argv), 0, stdout="built", stderr="")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _fake_run)

    drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        steps=(StepKind.BUILD,),
    )
    manifest = drv.probe_capabilities()
    res = run_xtool_command(
        paths,
        "build",
        workspace_dir=ws,
        extra_args=("-c", "release"),
        executors={manifest.node_id: (manifest, drv)},
    )
    assert res.ok is True
    assert res.argv[0] == expected_abs
    assert os.path.isabs(res.argv[0])
    assert seen == [([expected_abs, "build", "-c", "release"], ws)]


def test_list_simlock_leases_samples_timestamp_after_acquiring_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    leases_dir = paths.home / "interop" / "leases"
    leases_dir.mkdir(parents=True)

    t_before_lock = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)
    t_expiry = datetime(2026, 1, 1, 12, 0, 5, tzinfo=UTC)
    t_after_lock = datetime(2026, 1, 1, 12, 0, 10, tzinfo=UTC)

    (leases_dir / "expiring-sim.json").write_text(
        json.dumps(
            {
                "lease_id": "lease-expiring",
                "resource": "expiring-sim",
                "owner": "ci",
                "acquired_at": t_before_lock.isoformat().replace("+00:00", "Z"),
                "expires_at": t_expiry.isoformat().replace("+00:00", "Z"),
                "ttl_seconds": 5,
                "backend_mode": "builtin",
            }
        ),
        encoding="utf-8",
    )

    clock = [t_before_lock]

    class _FakeDatetime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return clock[0]

    @contextlib.contextmanager
    def _advancing_lock(_dir: Path, *, timeout_seconds: float = 10.0) -> Iterator[None]:
        clock[0] = t_after_lock
        yield

    monkeypatch.setattr("simbox.fabric.interop.datetime", _FakeDatetime)
    monkeypatch.setattr("simbox.fabric.interop._simlock_dir_lock", _advancing_lock)

    # Lease expired while waiting for lock -> excluded when include_expired=False
    assert list_simlock_leases(paths, include_expired=False) == ()
    all_leases = list_simlock_leases(paths, include_expired=True)
    assert len(all_leases) == 1
    assert all_leases[0].expired is True


def test_cli_double_dash_tail_forwarding_across_cpython_312_0_and_cli_main(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # Simulate CPython 3.12.0's exact argparse bug where _match_arguments_partial does NOT strip
    # trailing 0-length matches before 'O', causing nargs='*' to be popped at '--dry-run'.
    def _cpython_312_0_match_partial(
        self: argparse.ArgumentParser,
        actions: Sequence[argparse.Action],
        arg_strings_pattern: str,
    ) -> list[int]:
        for i in range(len(actions), 0, -1):
            actions_slice = actions[:i]
            pattern = "".join(self._get_nargs_pattern(action) for action in actions_slice)
            match = re.match(pattern, arg_strings_pattern)
            if match is not None:
                return [len(s) for s in match.groups()]
        return []

    monkeypatch.setattr(
        argparse.ArgumentParser, "_match_arguments_partial", _cpython_312_0_match_partial
    )

    parser = build_parser()

    # 1. agent-device run with --dry-run before '--' and flags after '--'
    ad_ns = parser.parse_args(
        [
            "-v",
            "interop",
            "--json",
            "agent-device",
            "run",
            "iphone18",
            "tap",
            "--dry-run",
            "--",
            "--force",
            "100",
            "200",
        ]
    )
    assert ad_ns.verbose == 1
    assert ad_ns.json is True
    assert ad_ns.device == "iphone18"
    assert ad_ns.action == "tap"
    assert ad_ns.dry_run is True
    assert ad_ns.extra_args == ["--force", "100", "200"]

    # 2. xtool run with --dry-run before '--' and flags after '--' (including --help)
    xt_ns = parser.parse_args(
        [
            "interop",
            "xtool",
            "run",
            "build",
            "--workspace",
            str(tmp_path),
            "--dry-run",
            "--json",
            "--",
            "--release",
            "--help",
        ]
    )
    assert xt_ns.subcommand == "build"
    assert xt_ns.workspace == str(tmp_path)
    assert xt_ns.dry_run is True
    assert xt_ns.json is True
    assert xt_ns.extra_args == ["--release", "--help"]

    # 3. Positional forwarded args WITHOUT '--' (even after --dry-run on CPython 3.12.0!)
    xt_pos = parser.parse_args(
        ["interop", "xtool", "run", "build", "--dry-run", "targetA", "targetB"]
    )
    assert xt_pos.subcommand == "build"
    assert xt_pos.dry_run is True
    assert xt_pos.extra_args == ["targetA", "targetB"]

    # 4. Unknown wrapper flag BEFORE '--' MUST still fail with usage error (exit 2)
    with pytest.raises(SystemExit) as exc_ad:
        parser.parse_args(
            ["interop", "agent-device", "run", "iphone18", "tap", "--bogus", "--", "100", "200"]
        )
    assert exc_ad.value.code == 2

    with pytest.raises(SystemExit) as exc_xt:
        parser.parse_args(["interop", "xtool", "run", "build", "--bogus", "--", "--release"])
    assert exc_xt.value.code == 2

    # 5. End-to-end via cli_main for both agent-device run and xtool run
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "simbox-home"))
    drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        steps=(StepKind.DEV_RUN, StepKind.BUILD),
    )
    manifest = drv.probe_capabilities()
    monkeypatch.setattr(
        "simbox.fabric.interop.discover_fabric_executors",
        lambda *_a, **_kw: ({manifest.node_id: drv}, [manifest]),
    )

    rc_ad = cli_main(
        [
            "interop",
            "agent-device",
            "run",
            "iphone18",
            "tap",
            "--dry-run",
            "--json",
            "--",
            "--force",
            "100",
            "200",
        ]
    )
    assert rc_ad == 0
    ad_payload = json.loads(capsys.readouterr().out)
    assert ad_payload["ok"] is True
    assert ad_payload["argv"][-3:] == ["--force", "100", "200"]

    rc_xt = cli_main(
        [
            "interop",
            "xtool",
            "run",
            "build",
            "--workspace",
            str(tmp_path),
            "--dry-run",
            "--json",
            "--",
            "-c",
            "release",
        ]
    )
    assert rc_xt == 0
    xt_payload = json.loads(capsys.readouterr().out)
    assert xt_payload["ok"] is True
    assert xt_payload["argv"] == ["xtool", "build", "-c", "release"]
