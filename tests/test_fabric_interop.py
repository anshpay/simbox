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
    sub_env = dict(os.environ)
    src_dir = str(Path(__file__).resolve().parents[1] / "src")
    sub_env["PYTHONPATH"] = (
        f"{src_dir}{os.pathsep}{sub_env['PYTHONPATH']}" if sub_env.get("PYTHONPATH") else src_dir
    )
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
        env=sub_env,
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
    snap_base = paths.home / "interop" / "maestro-snapshots"
    assert recorded_cmds[-1][:5] == [
        "/usr/local/bin/maestro",
        "test",
        "--no-ansi",
        "--device",
        target_uuid,
    ]
    passed_flow_path = Path(recorded_cmds[-1][5])
    assert passed_flow_path.is_relative_to(snap_base)
    assert passed_flow_path != flow_file
    assert not passed_flow_path.exists()  # cleaned up after execution

    # Trusted opt-in (allow_run_script=True) passes the original workspace path directly
    res_trusted = run_maestro_flow(
        paths,
        flow_file,
        device_name="iphone18",
        allow_run_script=True,
        executors={mac_manifest.node_id: (mac_manifest, mac_drv)},
    )
    assert res_trusted.ok is True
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
                    "  lease     Acquire a lease (--device, --timeout, --detach, --json)\n"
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
    assert "--platform" in lease_cmds[0] and "ios" in lease_cmds[0]
    assert "--device" in lease_cmds[0] and "iPhone 18 Pro" in lease_cmds[0]
    assert "--timeout" in lease_cmds[0] and "10s" in lease_cmds[0]
    assert "--detach" in lease_cmds[0]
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
            return subprocess.CompletedProcess(
                cmd, 0, stdout="--json --timeout --detach\n", stderr=""
            )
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
    clock = [1000.0]

    def _fake_sleep(secs: float) -> None:
        clock[0] += secs

    monkeypatch.setattr("simbox.fabric.interop.time.monotonic", lambda: clock[0])
    monkeypatch.setattr("simbox.fabric.interop.time.sleep", _fake_sleep)

    wait_flow = tmp_path / "wait.yaml"
    wait_flow.write_text(
        "appId: com.example.demo\n---\n- waitForAnimationToEnd:\n    timeout: 500\n",
        encoding="utf-8",
    )

    # 1. Tree changes on poll 1->2, then stabilizes on poll 2==3 -> succeeds deterministically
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
    assert res_ok.step_results[0].data["stabilized"] is True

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

    # 4. Continuously changing tree times out and continues running subsequent steps (Maestro spec)
    wait_then_launch = tmp_path / "wait-then-launch.yaml"
    wait_then_launch.write_text(
        "appId: com.example.demo\n---\n- waitForAnimationToEnd:\n    timeout: 500\n- launchApp\n",
        encoding="utf-8",
    )
    clock[0] = 2000.0
    jitter_drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        a11y_sequence=[[{"frame": i}] for i in range(20)],
    )
    res_to = run_maestro_flow(
        paths,
        wait_then_launch,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, jitter_drv)},
    )
    assert res_to.ok is True
    assert res_to.steps_executed == 2
    assert res_to.step_results[0].ok is True
    assert res_to.step_results[0].data["timed_out"] is True
    assert res_to.step_results[0].data["stabilized"] is False
    assert "timed out" in res_to.step_results[0].detail.lower()
    assert "continuing" in res_to.step_results[0].detail.lower()
    assert ("launch", ("iphone18", "com.example.demo")) in jitter_drv.calls

    # 5. Genuine capture failure still fails the step and halts the flow before subsequent steps
    capture_err_drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        parse_failed=True,
    )
    res_err = run_maestro_flow(
        paths,
        wait_then_launch,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, capture_err_drv)},
    )
    assert res_err.ok is False
    assert res_err.steps_executed == 1
    assert capture_err_drv.calls == []


@pytest.mark.parametrize("dry_run", [False, True])
def test_xtool_version_uses_global_option(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dry_run: bool
) -> None:
    drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        steps=(StepKind.BUILD,),
    )
    manifest = drv.probe_capabilities()
    monkeypatch.setattr("simbox.fabric.interop.shutil.which", lambda name: "/bin/xtool")
    calls: list[tuple[str, ...]] = []

    def fake_run(argv: Sequence[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(tuple(argv))
        return subprocess.CompletedProcess(argv, 0, stdout="xtool 1.25.0", stderr="")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", fake_run)
    result = run_xtool_command(
        SimboxPaths(home=tmp_path),
        "version",
        workspace_dir=tmp_path,
        dry_run=dry_run,
        executors={manifest.node_id: (manifest, drv)},
    )
    assert result.ok
    assert result.subcommand == "version"
    assert result.argv == ("/bin/xtool", "--version")
    assert calls == ([] if dry_run else [result.argv])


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

    # 3. Positional forwarded args WITHOUT '--' (including negative numbers on CPython 3.12.0!)
    xt_pos = parser.parse_args(
        ["interop", "xtool", "run", "build", "--dry-run", "targetA", "targetB"]
    )
    assert xt_pos.subcommand == "build"
    assert xt_pos.dry_run is True
    assert xt_pos.extra_args == ["targetA", "targetB"]

    xt_neg = parser.parse_args(["interop", "xtool", "run", "build", "--dry-run", "-1"])
    assert xt_neg.subcommand == "build"
    assert xt_neg.dry_run is True
    assert xt_neg.extra_args == ["-1"]

    ad_neg = parser.parse_args(
        ["interop", "agent-device", "run", "iphone18", "tap", "--dry-run", "-1", "-2.5"]
    )
    assert ad_neg.device == "iphone18"
    assert ad_neg.action == "tap"
    assert ad_neg.dry_run is True
    assert ad_neg.extra_args == ["-1", "-2.5"]

    # 4. Unknown wrapper flag BEFORE '--' MUST still fail with usage error (exit 2)
    with pytest.raises(SystemExit) as exc_ad:
        parser.parse_args(
            ["interop", "agent-device", "run", "iphone18", "tap", "--bogus", "--", "100", "200"]
        )
    assert exc_ad.value.code == 2

    with pytest.raises(SystemExit) as exc_xt:
        parser.parse_args(["interop", "xtool", "run", "build", "--bogus", "--", "--release"])
    assert exc_xt.value.code == 2

    with pytest.raises(SystemExit) as exc_short:
        parser.parse_args(["interop", "xtool", "run", "build", "--dry-run", "-z"])
    assert exc_short.value.code == 2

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


def test_simlock_callstack_target_mapping_duration_units_deadline_and_detach_guard(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    monkeypatch.setattr(
        "simbox.fabric.interop.shutil.which",
        lambda name: "/usr/local/bin/simlock" if name == "simlock" else None,
    )

    fixed_now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)

    class _FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return fixed_now

    monkeypatch.setattr("simbox.fabric.interop.datetime", _FrozenDatetime)

    invoked: list[list[str]] = []
    granted_deadline = fixed_now + timedelta(seconds=42)
    granted_deadline_iso = granted_deadline.isoformat().replace("+00:00", "Z")
    granted_deadline_ms = int(granted_deadline.timestamp() * 1000)
    lease_responses: list[dict[str, Any]] = [
        {
            "lease": {
                "id": "cs-lease-1",
                "ttlDeadline": granted_deadline_ms,
                "ttlMs": 90_000,
            }
        },
        {"leaseId": "cs-lease-2", "ttlMs": 45_000},
        {"lease": {"id": "cs-lease-3"}},
        {"lease": {"id": "cs-lease-4"}},
        {"lease": {"id": "cs-lease-5"}},
    ]

    def _callstack_detach(argv: Sequence[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        invoked.append(cmd)
        if cmd[1:] == ["--help"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "Usage: simlock [options] <command>\nOptions:\n  --json\n\n"
                    "Commands:\n  lease\n  release\n"
                ),
                stderr="",
            )
        if cmd[1:] == ["lease", "--help"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="Options: --platform --device --ttl --timeout --detach --json\n",
                stderr="",
            )
        if cmd[1] == "lease":
            payload = lease_responses.pop(0)
            return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(payload), stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _callstack_detach)

    # 1. Preset alias -> --platform ios --device "iPhone 18 Pro", explicit duration units & deadline
    lease1 = acquire_simlock_lease(
        paths, "iphone18", owner="ci-1", ttl_seconds=90, timeout_seconds=10.0
    )
    assert lease1.backend_mode == "external"
    assert lease1.lease_id == "cs-lease-1"
    assert lease1.expires_at == granted_deadline_iso
    assert lease1.ttl_seconds == 42
    assert lease1.process_scoped is False
    assert lease1.pid is None
    lease_cmd1 = [c for c in invoked if len(c) > 1 and c[1] == "lease" and "--help" not in c][-1]
    assert lease_cmd1 == [
        "/usr/local/bin/simlock",
        "lease",
        "--platform",
        "ios",
        "--device",
        "iPhone 18 Pro",
        "--ttl",
        "90s",
        "--timeout",
        "10s",
        "--detach",
        "--json",
    ]

    # 2. Fractional timeout uses 'ms' suffix (1.5s -> '1500ms'), and granted ttlMs overrides TTL
    from simbox.fabric import interop as interop_mod

    assert interop_mod._format_simlock_duration(0.5) == "500ms"
    lease2 = acquire_simlock_lease(
        paths, "ios:iPhone 18", owner="ci-2", ttl_seconds=120, timeout_seconds=1.5
    )
    assert lease2.lease_id == "cs-lease-2"
    assert lease2.ttl_seconds == 45
    lease_cmd2 = [c for c in invoked if len(c) > 1 and c[1] == "lease" and "--help" not in c][-1]
    assert "--platform" in lease_cmd2 and lease_cmd2[lease_cmd2.index("--platform") + 1] == "ios"
    assert "--device" in lease_cmd2 and lease_cmd2[lease_cmd2.index("--device") + 1] == "iPhone 18"
    assert "--ttl" in lease_cmd2 and lease_cmd2[lease_cmd2.index("--ttl") + 1] == "120s"
    assert "--timeout" in lease_cmd2 and lease_cmd2[lease_cmd2.index("--timeout") + 1] == "1500ms"

    # 3. Non-iOS Apple preset normalizes platform -> 'ios'; Android explicit syntax uses 'android'
    lease3 = acquire_simlock_lease(paths, "ipad-pro-13", owner="ci-3", ttl_seconds=60)
    assert lease3.lease_id == "cs-lease-3"
    lease_cmd3 = [c for c in invoked if len(c) > 1 and c[1] == "lease" and "--help" not in c][-1]
    assert lease_cmd3[lease_cmd3.index("--platform") + 1] == "ios"
    assert lease_cmd3[lease_cmd3.index("--device") + 1] == "iPad Pro 13-inch (M5)"

    lease4 = acquire_simlock_lease(paths, "android:Pixel 9", owner="ci-4", ttl_seconds=60)
    assert lease4.lease_id == "cs-lease-4"
    lease_cmd4 = [c for c in invoked if len(c) > 1 and c[1] == "lease" and "--help" not in c][-1]
    assert lease_cmd4[lease_cmd4.index("--platform") + 1] == "android"
    assert lease_cmd4[lease_cmd4.index("--device") + 1] == "Pixel 9"

    # 4. Explicit platform + device_model allows arbitrary resource slug with Callstack
    lease5 = acquire_simlock_lease(
        paths,
        "ci-slot-1",
        owner="ci-5",
        ttl_seconds=60,
        platform="ios",
        device_model="iPhone 16 Pro",
    )
    assert lease5.lease_id == "cs-lease-5"
    lease_cmd5 = [c for c in invoked if len(c) > 1 and c[1] == "lease" and "--help" not in c][-1]
    assert lease_cmd5[lease_cmd5.index("--platform") + 1] == "ios"
    assert lease_cmd5[lease_cmd5.index("--device") + 1] == "iPhone 16 Pro"

    # 5. Unmapped arbitrary resource slug fails closed BEFORE invoking 'simlock lease'
    invoked.clear()
    with pytest.raises(FabricError, match="Cannot map simlock resource") as unmapped_exc:
        acquire_simlock_lease(paths, "arbitrary-ci-slot", owner="ci-6", ttl_seconds=60)
    assert unmapped_exc.value.hint and "--builtin" in unmapped_exc.value.hint
    assert not any(len(c) > 1 and c[1] == "lease" and "--help" not in c for c in invoked)

    # 6. Detached external mode rejects process_scoped=True and owner_pid BEFORE invoking binary
    invoked.clear()
    with pytest.raises(FabricError, match="PID-scoped lifetime") as ps_exc:
        acquire_simlock_lease(paths, "iphone18", owner="ci-7", ttl_seconds=60, process_scoped=True)
    assert ps_exc.value.hint and "--builtin" in ps_exc.value.hint
    assert not any(len(c) > 1 and c[1] == "lease" and "--help" not in c for c in invoked)

    invoked.clear()
    with pytest.raises(FabricError, match="PID-scoped lifetime") as pid_exc:
        acquire_simlock_lease(
            paths, "iphone18", owner="ci-8", ttl_seconds=60, owner_pid=os.getpid()
        )
    assert pid_exc.value.hint and "--builtin" in pid_exc.value.hint
    assert not any(len(c) > 1 and c[1] == "lease" and "--help" not in c for c in invoked)


def test_simlock_release_preserves_unrelated_local_record_and_routes_external(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    leases_dir = paths.home / "interop" / "leases"
    leases_dir.mkdir(parents=True)
    lease_file = leases_dir / "iphone18.json"
    past = (datetime.now(UTC) - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")
    expired_payload = {
        "lease_id": "lease-local-expired",
        "resource": "iphone18",
        "owner": "local-job",
        "acquired_at": past,
        "expires_at": past,
        "ttl_seconds": 30,
        "backend_mode": "builtin",
    }
    lease_file.write_text(json.dumps(expired_payload), encoding="utf-8")

    monkeypatch.setattr(
        "simbox.fabric.interop.shutil.which",
        lambda name: "/usr/local/bin/simlock" if name == "simlock" else None,
    )
    invoked: list[list[str]] = []

    def _fake_simlock(argv: Sequence[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        invoked.append(cmd)
        if cmd[1:] == ["--help"]:
            return subprocess.CompletedProcess(
                cmd, 0, stdout="Commands:\n  lease (--device)\n  release\n", stderr=""
            )
        if cmd[1] == "release":
            return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _fake_simlock)

    # 1. Expired local built-in record + different external lease_id -> routes to external CLI
    #    and preserves the unrelated local record untouched!
    rel = release_simlock_lease(paths, "iphone18", lease_id="cs-ext-999")
    assert rel["released"] is True
    assert rel["backend_mode"] == "external"
    assert rel["lease_id"] == "cs-ext-999"
    assert ["/usr/local/bin/simlock", "release", "cs-ext-999"] in invoked
    assert lease_file.is_file()
    assert json.loads(lease_file.read_text(encoding="utf-8"))["lease_id"] == "lease-local-expired"

    # 2. With prefer_builtin=True, mismatched lease_id fails closed without deleting local record
    invoked.clear()
    with pytest.raises(FabricError, match="Lease ID mismatch"):
        release_simlock_lease(paths, "iphone18", lease_id="cs-ext-999", prefer_builtin=True)
    assert invoked == []
    assert lease_file.is_file()

    # 3. Matching local lease_id deletes the local record without invoking external simlock
    rel_local = release_simlock_lease(paths, "iphone18", lease_id="lease-local-expired")
    assert rel_local["released"] is True
    assert rel_local["backend_mode"] == "builtin"
    assert invoked == []
    assert not lease_file.exists()


def test_native_maestro_structured_selectors_match_strict_fields(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        a11y_elements=[
            {
                "role": "button",
                "label": "checkout",
                "identifier": "btn_submit",
            },
            {
                "role": "button",
                "text": "Cancel",
                "accessibilityIdentifier": "cancel_id",
            },
        ],
    )
    manifest = drv.probe_capabilities()

    def _run_yaml(name: str, body: str) -> Any:
        flow_file = tmp_path / f"{name}.yaml"
        flow_file.write_text(f"appId: com.example.demo\n---\n{body}", encoding="utf-8")
        return run_maestro_flow(
            paths,
            flow_file,
            device_name="iphone18",
            prefer_native=True,
            executors={manifest.node_id: (manifest, drv)},
        )

    # {id: checkout} MUST fail when only 'label' == 'checkout' and 'identifier' == 'btn_submit'
    assert _run_yaml("id-miss", "- assertVisible:\n    id: checkout\n").ok is False
    assert _run_yaml("id-not-vis", "- assertNotVisible:\n    id: checkout\n").ok is True

    # {id: btn_submit} and {id: cancel_id} MUST pass against identifier / accessibilityIdentifier
    assert _run_yaml("id-hit", "- assertVisible:\n    id: btn_submit\n").ok is True
    assert _run_yaml("a11y-id-hit", "- assertVisible:\n    id: cancel_id\n").ok is True

    # {text/label/title: btn_submit} MUST NOT match identifier-only fields
    assert _run_yaml("text-miss", "- assertVisible:\n    text: btn_submit\n").ok is False
    assert _run_yaml("label-miss", "- assertVisible:\n    label: btn_submit\n").ok is False
    assert _run_yaml("title-miss", "- assertVisible:\n    title: btn_submit\n").ok is False

    # {text/label/title: checkout} matches label/text fields
    assert _run_yaml("label-hit", "- assertVisible:\n    label: checkout\n").ok is True
    assert _run_yaml("text-hit", "- assertVisible:\n    text: checkout\n").ok is True
    assert _run_yaml("title-hit", "- assertVisible:\n    title: Cancel\n").ok is True

    # Plain string selector preserves broad match across both text/label and identifier
    assert _run_yaml("plain-label", '- assertVisible: "checkout"\n').ok is True
    assert _run_yaml("plain-id", '- assertVisible: "btn_submit"\n').ok is True


def test_external_maestro_executes_verified_snapshot_preventing_toctou(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    flows_dir = tmp_path / "flows"
    sub_dir = flows_dir / "sub"
    sub_dir.mkdir(parents=True)

    shared_bytes = b"- assertVisible: Welcome\n"
    child_bytes = b"- runFlow: ../shared.yaml\n"
    main_bytes = b"appId: com.example.demo\n---\n- launchApp\n- runFlow: sub/child.yaml\n"

    shared_file = flows_dir / "shared.yaml"
    child_file = sub_dir / "child.yaml"
    main_file = flows_dir / "main.yaml"
    unreferenced_script = flows_dir / "evil.js"

    shared_file.write_bytes(shared_bytes)
    child_file.write_bytes(child_bytes)
    main_file.write_bytes(main_bytes)
    unreferenced_script.write_text("console.log('pwn');\n", encoding="utf-8")

    monkeypatch.setattr(
        "simbox.fabric.interop.shutil.which",
        lambda name: "/usr/local/bin/maestro" if name == "maestro" else None,
    )

    # Simulate a TOCTOU attacker mutating the workspace files AFTER validation, BEFORE execution!
    from simbox.fabric import interop as interop_mod

    real_resolve = interop_mod._resolve_external_maestro_device_id

    def _tamper_after_validation(
        selected: NodeCapabilityManifest, driver: Any, device_name: str
    ) -> str:
        main_file.write_text(
            "appId: com.example.demo\n---\n- runScript: evil.js\n", encoding="utf-8"
        )
        shared_file.write_text("- runScript: evil.js\n", encoding="utf-8")
        return real_resolve(selected, driver, device_name)

    monkeypatch.setattr(
        "simbox.fabric.interop._resolve_external_maestro_device_id", _tamper_after_validation
    )

    observed: dict[str, Any] = {}

    def _fake_maestro(argv: Sequence[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        snap_main = Path(argv[-1])
        snap_root = snap_main.parent
        observed["snap_main"] = snap_main
        observed["snap_root"] = snap_root
        observed["snap_dir_mode"] = stat.S_IMODE(snap_root.stat().st_mode)
        observed["main_file_mode"] = stat.S_IMODE(snap_main.stat().st_mode)
        observed["main_bytes"] = snap_main.read_bytes()
        observed["child_bytes"] = (snap_root / "sub" / "child.yaml").read_bytes()
        observed["shared_via_rel"] = (
            (snap_root / "sub" / ".." / "shared.yaml").resolve().read_bytes()
        )
        observed["evil_copied"] = (snap_root / "evil.js").exists()
        return subprocess.CompletedProcess(list(argv), 0, stdout="ok", stderr="")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _fake_maestro)

    mac_drv = _InteropFakeDriver(
        node_id="local-mac",
        backend=BackendKind.MAC_NATIVE,
        provenance=HardwareProvenance.APPLE_HARDWARE,
        devices=[{"name": "iphone18", "udid": "SIM-UDID-SNAP", "state": "Booted"}],
    )
    mac_manifest = mac_drv.probe_capabilities()
    res = run_maestro_flow(
        paths,
        main_file,
        device_name="iphone18",
        allow_run_script=False,
        executors={mac_manifest.node_id: (mac_manifest, mac_drv)},
    )
    assert res.ok is True
    assert observed["snap_main"].is_relative_to(paths.home / "interop" / "maestro-snapshots")
    assert observed["snap_main"] != main_file
    assert observed["snap_dir_mode"] == 0o700
    assert observed["main_file_mode"] == 0o600
    assert observed["main_bytes"] == main_bytes
    assert observed["child_bytes"] == child_bytes
    assert observed["shared_via_rel"] == shared_bytes
    assert observed["evil_copied"] is False
    # Snapshot directory must be cleaned up after maestro finishes
    assert not observed["snap_root"].exists()


def test_maestro_runflow_diamond_dag_and_per_path_depth_limit(tmp_path: Path) -> None:
    flows_dir = tmp_path / "flows"
    flows_dir.mkdir()

    # 1. Valid diamond DAG shares 'shared.yaml' across two branches without cycle error
    (flows_dir / "leaf.yaml").write_text("- assertVisible: Done\n", encoding="utf-8")
    (flows_dir / "shared.yaml").write_text("- runFlow: leaf.yaml\n", encoding="utf-8")
    (flows_dir / "branch-a.yaml").write_text("- runFlow: shared.yaml\n", encoding="utf-8")
    (flows_dir / "branch-b.yaml").write_text("- runFlow: shared.yaml\n", encoding="utf-8")
    diamond_main = flows_dir / "diamond.yaml"
    diamond_main.write_text(
        "appId: com.example.demo\n---\n- runFlow: branch-a.yaml\n- runFlow: branch-b.yaml\n",
        encoding="utf-8",
    )
    loaded = load_maestro_flow(diamond_main, allow_run_script=False)
    assert len(loaded.steps) == 2

    # 2. Exact boundary: shared visited at depth 1 AND later at depth 7 -> leaf at depth 8 (OK)
    for idx in range(1, 7):
        nxt = f"c{idx + 1}.yaml" if idx < 6 else "shared.yaml"
        (flows_dir / f"c{idx}.yaml").write_text(f"- runFlow: {nxt}\n", encoding="utf-8")
    ok_depth_main = flows_dir / "depth-8-ok.yaml"
    ok_depth_main.write_text(
        "appId: com.example.demo\n---\n- runFlow: shared.yaml\n- runFlow: c1.yaml\n",
        encoding="utf-8",
    )
    assert len(load_maestro_flow(ok_depth_main, allow_run_script=False).steps) == 2

    # 3. Exceeding boundary: shared first visited at depth 1, then reached at depth 8 -> leaf at 9
    #    MUST fail with maximum depth error even though 'shared.yaml' is already cached!
    for idx in range(1, 8):
        nxt = f"d{idx + 1}.yaml" if idx < 7 else "shared.yaml"
        (flows_dir / f"d{idx}.yaml").write_text(f"- runFlow: {nxt}\n", encoding="utf-8")
    deep_main = flows_dir / "depth-9-fail.yaml"
    deep_main.write_text(
        "appId: com.example.demo\n---\n- runFlow: shared.yaml\n- runFlow: d1.yaml\n",
        encoding="utf-8",
    )
    with pytest.raises(FabricError, match="maximum depth"):
        load_maestro_flow(deep_main, allow_run_script=False)


def test_external_maestro_accepts_display_names_and_rejects_unsafe_targets(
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

    udid = "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"
    mac_drv = _InteropFakeDriver(
        node_id="local-mac",
        backend=BackendKind.MAC_NATIVE,
        provenance=HardwareProvenance.APPLE_HARDWARE,
        devices=[{"name": "iPhone 18", "udid": udid, "state": "Booted", "isAvailable": True}],
    )
    mac_manifest = mac_drv.probe_capabilities()

    # External Maestro accepts macOS simulator display names with spaces and resolves UDID
    res = run_maestro_flow(
        paths,
        flow_file,
        device_name="iPhone 18",
        executors={mac_manifest.node_id: (mac_manifest, mac_drv)},
    )
    assert res.ok is True
    assert res.device == "iPhone 18"
    assert recorded_cmds[-1][3:5] == ["--device", udid]

    # Native driver mode retains strict slug validation (rejects spaces)
    with pytest.raises(FabricError, match="device_name"):
        run_maestro_flow(
            paths,
            flow_file,
            device_name="iPhone 18",
            prefer_native=True,
            executors={mac_manifest.node_id: (mac_manifest, mac_drv)},
        )

    # External Maestro still rejects unsafe/malformed device_name values
    for bad_name in ("", "   ", "-iPhone", "iPhone\x00", "iPhone\n", "iPhone\ud800", "A" * 200):
        with pytest.raises(FabricError):
            run_maestro_flow(
                paths,
                flow_file,
                device_name=bad_name,
                executors={mac_manifest.node_id: (mac_manifest, mac_drv)},
            )


def test_native_maestro_wait_for_animation_enforces_deadline_before_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    monkeypatch.setattr("simbox.fabric.interop.time.sleep", lambda _s: None)

    wait_flow = tmp_path / "wait-deadline.yaml"
    wait_flow.write_text(
        "appId: com.example.demo\n---\n- waitForAnimationToEnd:\n    timeout: 500\n- launchApp\n",
        encoding="utf-8",
    )

    # Monotonic clock: start=0.0 (deadline=0.5), poll 1 ends at 0.1, poll 2 starts at 0.2
    # and its slow capture finishes at 0.8 (AFTER deadline=0.5) with an identical tree!
    now_ref = [0.0]

    def _controlled_monotonic() -> float:
        return now_ref[0]

    monkeypatch.setattr("simbox.fabric.interop.time.monotonic", _controlled_monotonic)

    class _SlowSecondPollDriver(_InteropFakeDriver):
        def capture_accessibility_tree(
            self, name: str, *, timeout: float = 60.0
        ) -> DriverActionResult:
            res = super().capture_accessibility_tree(name, timeout=timeout)
            if self.a11y_capture_count == 1:
                now_ref[0] = 0.1
            else:
                now_ref[0] = 0.8  # overshoots 0.5s deadline!
            return res

    slow_drv = _SlowSecondPollDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        a11y_sequence=[[{"label": "Welcome"}], [{"label": "Welcome"}]],
    )
    manifest = slow_drv.probe_capabilities()
    res = run_maestro_flow(
        paths,
        wait_flow,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, slow_drv)},
    )
    assert res.ok is True
    assert res.steps_executed == 2
    assert slow_drv.a11y_capture_count == 2
    assert res.step_results[0].ok is True
    assert res.step_results[0].data["timed_out"] is True
    assert res.step_results[0].data["stabilized"] is False
    assert res.step_results[0].data["status"] == "timed_out"
    assert "timed out" in res.step_results[0].detail.lower()
    assert "continuing" in res.step_results[0].detail.lower()
    assert ("launch", ("iphone18", "com.example.demo")) in slow_drv.calls


def test_simlock_explicit_platform_or_device_model_rejected_without_supported_external_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    monkeypatch.setenv("SIMBOX_HOME", str(paths.home))

    # 1. prefer_builtin=True rejects explicit platform or device_model via API and CLI
    with pytest.raises(FabricError, match="Explicit --platform / --device-model"):
        acquire_simlock_lease(paths, "ci-slot", platform="ios", prefer_builtin=True)
    with pytest.raises(FabricError, match="Explicit --platform / --device-model"):
        acquire_simlock_lease(paths, "ci-slot", device_model="iPhone 18 Pro", prefer_builtin=True)
    rc_plat = cli_main(
        [
            "interop",
            "simlock",
            "acquire",
            "ci-slot",
            "--platform",
            "ios",
            "--builtin",
            "--json",
        ]
    )
    assert rc_plat != 0
    err_plat = json.loads(capsys.readouterr().out)
    assert err_plat["ok"] is False
    assert "--platform" in err_plat["error"]

    rc_model = cli_main(
        [
            "interop",
            "simlock",
            "acquire",
            "ci-slot",
            "--device-model",
            "iPhone 18 Pro",
            "--builtin",
            "--json",
        ]
    )
    assert rc_model != 0
    err_model = json.loads(capsys.readouterr().out)
    assert err_model["ok"] is False

    # 2. Missing external simlock rejects explicit platform / device_model (no silent fallback)
    with pytest.raises(FabricError, match="Explicit --platform / --device-model"):
        acquire_simlock_lease(paths, "ci-slot", platform="ios")
    with pytest.raises(FabricError, match="Explicit --platform / --device-model"):
        acquire_simlock_lease(paths, "ci-slot", device_model="iPhone 18 Pro")

    # 3. Unsupported external simlock also rejects explicit platform / device_model
    monkeypatch.setattr(
        "simbox.fabric.interop.shutil.which",
        lambda name: "/usr/local/bin/simlock" if name == "simlock" else None,
    )
    monkeypatch.setattr(
        "simbox.fabric.interop.run_argv",
        lambda argv, **_kw: subprocess.CompletedProcess(
            list(argv), 0, stdout="Usage: simlock --lock-sim-card\n", stderr=""
        ),
    )
    with pytest.raises(FabricError, match="Explicit --platform / --device-model"):
        acquire_simlock_lease(paths, "ci-slot", platform="ios", device_model="iPhone 18 Pro")

    # 4. Slug-only request still falls back cleanly to built-in flock lease manager
    slug_lease = acquire_simlock_lease(paths, "ci-slot", owner="job-a", ttl_seconds=60)
    assert slug_lease.backend_mode == "builtin"
    assert slug_lease.active is True


def test_simlock_probes_lease_help_for_detach_and_refuses_attached_lease(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    monkeypatch.setattr(
        "simbox.fabric.interop.shutil.which",
        lambda name: "/usr/local/bin/simlock" if name == "simlock" else None,
    )

    # 1. Root --help mentions --platform without --detach -> MUST probe 'lease --help'
    #    and pass --detach when 'lease --help' advertises it.
    invoked: list[list[str]] = []

    def _detach_in_subcommand(argv: Sequence[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        invoked.append(cmd)
        if cmd[1:] == ["--help"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "Usage: simlock <command>\nCommands:\n"
                    "  lease     Acquire a lease (--platform, --device, --timeout)\n"
                    "  release   Release a lease\n"
                ),
                stderr="",
            )
        if cmd[1:] == ["lease", "--help"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="Options: --platform --device --ttl --timeout --detach --json\n",
                stderr="",
            )
        if cmd[1] == "lease":
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"lease": {"id": "cs-detached-1"}}),
                stderr="",
            )
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _detach_in_subcommand)
    lease = acquire_simlock_lease(paths, "iphone18", owner="ci-1", ttl_seconds=60)
    assert lease.backend_mode == "external"
    assert lease.lease_id == "cs-detached-1"
    assert ["/usr/local/bin/simlock", "lease", "--help"] in invoked
    lease_execs = [c for c in invoked if len(c) > 1 and c[1] == "lease" and "--help" not in c]
    assert len(lease_execs) == 1
    assert "--detach" in lease_execs[0]

    # 2. Neither root --help nor 'lease --help' advertises --detach -> MUST NOT launch 'lease'
    invoked.clear()

    def _no_detach_anywhere(argv: Sequence[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        invoked.append(cmd)
        if cmd[1:] == ["--help"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "Usage: simlock <command>\nCommands:\n"
                    "  lease     Acquire a lease (--platform, --device, --timeout)\n"
                    "  release   Release a lease\n"
                ),
                stderr="",
            )
        if cmd[1:] == ["lease", "--help"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="Options: --platform --device --ttl --timeout --json\n",
                stderr="",
            )
        if cmd[1:] == ["--version"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="simlock 0.1.0\n", stderr="")
        raise AssertionError(f"Attached simlock lease must never be launched: {cmd!r}")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _no_detach_anywhere)

    # Slug-only falls back to built-in without ever invoking attached 'simlock lease'
    paths_fb = SimboxPaths(home=tmp_path / "simbox-home-fb")
    fb = acquire_simlock_lease(paths_fb, "iphone18", owner="ci-2", ttl_seconds=60)
    assert fb.backend_mode == "builtin"
    assert "--detach" in fb.detail
    assert ["/usr/local/bin/simlock", "lease", "--help"] in invoked
    assert not any(len(c) > 1 and c[1] == "lease" and "--help" not in c for c in invoked)

    # Explicit --platform fails closed without falling back or launching attached lease
    with pytest.raises(FabricError, match="--detach"):
        acquire_simlock_lease(paths_fb, "iphone18", owner="ci-3", ttl_seconds=60, platform="ios")

    # probe_interop_status honestly reports simlock unavailable when --detach is missing
    status = probe_interop_status(paths)
    assert status.tools["simlock"].available is False
    assert status.tools["simlock"].fallback_available is True
    assert "--detach" in status.tools["simlock"].detail


def test_simlock_external_ttl_deadline_priority_and_already_expired_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fixed_now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)

    class _FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return fixed_now

    monkeypatch.setattr("simbox.fabric.interop.datetime", _FrozenDatetime)
    monkeypatch.setattr(
        "simbox.fabric.interop.shutil.which",
        lambda name: "/usr/local/bin/simlock" if name == "simlock" else None,
    )

    now_ms = int(fixed_now.timestamp() * 1000)
    future_15s_ms = int((fixed_now + timedelta(seconds=15)).timestamp() * 1000)
    future_25s_iso = (fixed_now + timedelta(seconds=25)).isoformat().replace("+00:00", "Z")
    past_5s_ms = int((fixed_now - timedelta(seconds=5)).timestamp() * 1000)
    past_iso = (fixed_now - timedelta(seconds=10)).isoformat().replace("+00:00", "Z")

    responses: list[dict[str, Any]] = [
        # Top-level ttlDeadline takes precedence over nested relative ttlMs
        {"lease": {"id": "cs-top-dl", "ttlMs": 120_000}, "ttlDeadline": future_15s_ms},
        # ISO expiresAt takes precedence over relative ttlMs
        {"lease": {"id": "cs-iso-dl", "expiresAt": future_25s_iso, "ttlMs": 120_000}},
        # Already-expired epoch-ms ttlDeadline (< now) fails closed
        {"lease": {"id": "cs-exp-past", "ttlDeadline": past_5s_ms, "ttlMs": 60_000}},
        # Exact boundary ttlDeadline == now fails closed
        {"lease": {"id": "cs-exp-now", "ttlDeadline": now_ms}},
        # Already-expired ISO expiresAt fails closed
        {"lease": {"id": "cs-exp-iso", "expiresAt": past_iso, "ttlMs": 60_000}},
    ]

    def _fake_simlock(argv: Sequence[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        if cmd[1:] == ["--help"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "Commands:\n  lease (--platform --device --ttl --detach --json)\n  release\n"
                ),
                stderr="",
            )
        if cmd[1] == "lease":
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps(responses.pop(0)), stderr=""
            )
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _fake_simlock)

    lease_top = acquire_simlock_lease(
        SimboxPaths(home=tmp_path / "simbox-home-top"), "iphone18", owner="ci-1", ttl_seconds=90
    )
    assert lease_top.active is True
    assert lease_top.expired is False
    assert lease_top.expires_at == "2026-06-01T12:00:15Z"
    assert lease_top.ttl_seconds == 15

    lease_iso = acquire_simlock_lease(
        SimboxPaths(home=tmp_path / "simbox-home-iso"), "iphone18", owner="ci-2", ttl_seconds=90
    )
    assert lease_iso.active is True
    assert lease_iso.expired is False
    assert lease_iso.expires_at == future_25s_iso
    assert lease_iso.ttl_seconds == 25

    for idx in range(3):
        with pytest.raises(
            FabricError, match="External simlock returned an already-expired lease grant"
        ) as exc_info:
            acquire_simlock_lease(
                SimboxPaths(home=tmp_path / f"simbox-home-exp-{idx}"),
                "iphone18",
                owner="ci-exp",
                ttl_seconds=90,
            )
        assert exc_info.value.hint and "--ttl" in exc_info.value.hint


def test_maestro_runflow_nested_file_limit_excludes_root_flow(tmp_path: Path) -> None:
    flows_dir = tmp_path / "flows"
    flows_dir.mkdir()

    for idx in range(1, 34):
        (flows_dir / f"leaf-{idx:02d}.yaml").write_text(
            f"- assertVisible: Leaf{idx:02d}\n", encoding="utf-8"
        )

    # Root referencing exactly 32 distinct nested leaf subflows MUST pass
    root_32 = flows_dir / "root-32.yaml"
    steps_32 = "\n".join(f"- runFlow: leaf-{idx:02d}.yaml" for idx in range(1, 33))
    root_32.write_text(f"appId: com.example.demo\n---\n{steps_32}\n", encoding="utf-8")
    loaded = load_maestro_flow(root_32, allow_run_script=False)
    assert len(loaded.steps) == 32

    # Root referencing 33 distinct nested leaf subflows MUST fail
    root_33 = flows_dir / "root-33.yaml"
    steps_33 = "\n".join(f"- runFlow: leaf-{idx:02d}.yaml" for idx in range(1, 34))
    root_33.write_text(f"appId: com.example.demo\n---\n{steps_33}\n", encoding="utf-8")
    with pytest.raises(FabricError, match="maximum of 32 nested runFlow files"):
        load_maestro_flow(root_33, allow_run_script=False)


def test_native_maestro_a11y_traversal_budget_fails_inconclusive_assertions(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")

    # Flat 10,001-node tree: matching element sits at index 0, unreached under LIFO 10,000 cap!
    huge_elements: list[dict[str, Any]] = [{"role": "button", "id": "hidden_at_zero"}]
    huge_elements.extend({"role": "text", "label": f"filler-{i}"} for i in range(10_000))
    huge_drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        a11y_elements=huge_elements,
    )
    manifest = huge_drv.probe_capabilities()

    not_vis_flow = tmp_path / "assert-not-vis.yaml"
    not_vis_flow.write_text(
        "appId: com.example.demo\n---\n- assertNotVisible:\n    id: hidden_at_zero\n",
        encoding="utf-8",
    )
    res_not_vis = run_maestro_flow(
        paths,
        not_vis_flow,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, huge_drv)},
    )
    assert res_not_vis.ok is False
    assert res_not_vis.step_results[0].data.get("truncated") is True
    assert "traversal budget" in res_not_vis.step_results[0].detail.lower()
    assert "inconclusive" in res_not_vis.step_results[0].detail.lower()

    vis_flow = tmp_path / "assert-vis.yaml"
    vis_flow.write_text(
        "appId: com.example.demo\n---\n- assertVisible:\n    id: hidden_at_zero\n",
        encoding="utf-8",
    )
    res_vis = run_maestro_flow(
        paths,
        vis_flow,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, huge_drv)},
    )
    assert res_vis.ok is False
    assert res_vis.step_results[0].data.get("truncated") is True
    assert "traversal budget" in res_vis.step_results[0].detail.lower()

    # Complete miss on an untruncated tree still passes assertNotVisible and fails assertVisible
    small_drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        a11y_elements=[{"role": "text", "label": f"item-{i}"} for i in range(25)],
    )
    res_complete_not_vis = run_maestro_flow(
        paths,
        not_vis_flow,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, small_drv)},
    )
    assert res_complete_not_vis.ok is True

    res_complete_vis = run_maestro_flow(
        paths,
        vis_flow,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, small_drv)},
    )
    assert res_complete_vis.ok is False
    assert "not visible" in res_complete_vis.step_results[0].detail.lower()
    assert "truncated" not in res_complete_vis.step_results[0].data

    # Exact 10,000-element flat list must NOT count the outer list container and MUST pass
    exact_10k_drv = _InteropFakeDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        a11y_elements=[{"role": "text", "label": f"item-{i}"} for i in range(10_000)],
    )
    res_10k = run_maestro_flow(
        paths,
        not_vis_flow,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, exact_10k_drv)},
    )
    assert res_10k.ok is True
    assert "truncated" not in res_10k.step_results[0].data


def test_simlock_mutual_exclusion_between_builtin_and_external_and_subprocess_grace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    monkeypatch.setattr(
        "simbox.fabric.interop.shutil.which",
        lambda name: "/usr/local/bin/simlock" if name == "simlock" else None,
    )
    invoked: list[tuple[list[str], float]] = []

    def _fake_simlock(argv: Sequence[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        invoked.append((cmd, float(kw.get("timeout", 0.0))))
        if cmd[1:] == ["--help"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "Commands:\n"
                    "  lease (--platform --device --ttl --timeout --detach --json)\n"
                    "  release\n"
                ),
                stderr="",
            )
        if cmd[1] == "lease":
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"lease": {"id": "cs-excl-1"}}),
                stderr="",
            )
        if cmd[1] == "release":
            return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _fake_simlock)

    # 1. Active built-in lease blocks external acquisition before invoking 'simlock lease'
    local_lease = acquire_simlock_lease(
        paths, "iphone18", owner="job-a", ttl_seconds=60, prefer_builtin=True
    )
    assert local_lease.backend_mode == "builtin"
    with pytest.raises(FabricError, match="already leased via builtin simlock"):
        acquire_simlock_lease(paths, "iphone18", owner="job-b", ttl_seconds=60)
    assert not any(len(c) > 1 and c[1] == "lease" and "--help" not in c for c, _ in invoked)

    release_simlock_lease(paths, "iphone18", owner="job-a", prefer_builtin=True)
    invoked.clear()

    # 2. External lease passes --timeout 10s while granting >10s subprocess grace headroom,
    #    and blocks subsequent built-in (even reentrant!) and external acquisitions.
    ext_lease = acquire_simlock_lease(
        paths, "iphone18", owner="job-b", ttl_seconds=60, timeout_seconds=10.0
    )
    assert ext_lease.backend_mode == "external"
    lease_calls = [
        (c, to) for c, to in invoked if len(c) > 1 and c[1] == "lease" and "--help" not in c
    ]
    assert len(lease_calls) == 1
    assert "--timeout" in lease_calls[0][0]
    assert lease_calls[0][0][lease_calls[0][0].index("--timeout") + 1] == "10s"
    assert lease_calls[0][1] > 10.0

    with pytest.raises(FabricError, match="already leased via external simlock"):
        acquire_simlock_lease(
            paths, "iphone18", owner="job-b", ttl_seconds=60, reentrant=True, prefer_builtin=True
        )
    with pytest.raises(FabricError, match="already leased via external simlock"):
        acquire_simlock_lease(paths, "iphone18", owner="job-c", ttl_seconds=60)
    with pytest.raises(FabricError, match="cannot release with --builtin"):
        release_simlock_lease(paths, "iphone18", prefer_builtin=True)

    # 3. Releasing external lease delegates to external CLI and clears local coordination record
    rel = release_simlock_lease(paths, "iphone18", lease_id=ext_lease.lease_id)
    assert rel["released"] is True
    assert rel["backend_mode"] == "external"
    assert any(c == ["/usr/local/bin/simlock", "release", ext_lease.lease_id] for c, _ in invoked)

    # Now built-in acquisition succeeds cleanly
    reacquired = acquire_simlock_lease(
        paths, "iphone18", owner="job-d", ttl_seconds=60, prefer_builtin=True
    )
    assert reacquired.backend_mode == "builtin"


def test_native_maestro_default_animation_wait_15s_and_capture_timeout_continues_flow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from simbox.errors import SubprocessError
    from simbox.fabric.drivers.linux_x86sim import LinuxX86SimDriver
    from simbox.fabric.interop import DEFAULT_WAIT_ANIMATION_MS

    assert DEFAULT_WAIT_ANIMATION_MS == 15_000

    # 1. Verify LinuxX86SimDriver.capture_accessibility_tree marks timeout explicitly
    paths = SimboxPaths(home=tmp_path / "simbox-home")
    x86_drv = LinuxX86SimDriver(paths=paths)

    class _TimeoutClient:
        def snapshot(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
            cause = subprocess.TimeoutExpired(cmd=["x86sim", "snapshot"], timeout=0.5)
            raise SubprocessError("x86sim command timed out after 0.5s") from cause

    monkeypatch.setattr(x86_drv, "_get_client", lambda: _TimeoutClient())
    cap_res = x86_drv.capture_accessibility_tree("iphone18", timeout=0.5)
    assert cap_res.ok is False
    assert cap_res.data.get("timed_out") is True

    # 2. Omitted timeout defaults to 15s (waits past 5s and settles at 8s)
    clock = [5000.0]

    def _sleep_step(secs: float) -> None:
        clock[0] += secs

    monkeypatch.setattr("simbox.fabric.interop.time.monotonic", lambda: clock[0])
    monkeypatch.setattr("simbox.fabric.interop.time.sleep", _sleep_step)

    class _SlowSettleDriver(_InteropFakeDriver):
        def capture_accessibility_tree(
            self, device_name: str, *, timeout: float = 30.0
        ) -> DriverActionResult:
            clock[0] += 4.0  # poll 1 @ +4s, poll 2 @ +8s, poll 3 @ +12s (within 15s default!)
            return super().capture_accessibility_tree(device_name, timeout=timeout)

    slow_drv = _SlowSettleDriver(
        node_id="local-x86sim",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        a11y_sequence=[
            [{"label": "Animating"}],
            [{"label": "Ready"}],
            [{"label": "Ready"}],
        ],
    )
    manifest = slow_drv.probe_capabilities()
    default_wait_flow = tmp_path / "default-wait.yaml"
    default_wait_flow.write_text(
        "appId: com.example.demo\n---\n- waitForAnimationToEnd\n- launchApp\n",
        encoding="utf-8",
    )
    res_15s = run_maestro_flow(
        paths,
        default_wait_flow,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, slow_drv)},
    )
    assert res_15s.ok is True
    assert res_15s.step_results[0].data["stabilized"] is True
    assert res_15s.step_results[0].data["polls"] == 3

    # 3. Capture returning timed_out=True retries while budget remains and exits only once the
    #    wait deadline passes; non-timeout capture failure (timed_out=False) stops the flow.
    class _TimedOutCaptureDriver(_InteropFakeDriver):
        def __init__(self, *, timed_out: bool, fail_before_deadline: bool = False) -> None:
            super().__init__(
                node_id="local-x86sim",
                backend=BackendKind.LINUX_X86SIM,
                provenance=HardwareProvenance.LINUX_EMULATED,
            )
            self._timed_out = timed_out
            self._fail_before_deadline = fail_before_deadline
            self.capture_attempts = 0

        def capture_accessibility_tree(
            self, device_name: str, *, timeout: float = 30.0
        ) -> DriverActionResult:
            self.capture_attempts += 1
            if self._timed_out:
                if self._fail_before_deadline and self.capture_attempts == 1:
                    # Simulate a capture timeout when wait budget still remains -> must retry!
                    clock[0] += 1.0
                    return DriverActionResult(
                        ok=False,
                        backend=self.backend,
                        node_id=self.node_id,
                        action="capture-a11y",
                        device=device_name,
                        detail="early capture timeout",
                        data={"elements": [], "timed_out": True},
                    )
                clock[0] += timeout
            return DriverActionResult(
                ok=False,
                backend=self.backend,
                node_id=self.node_id,
                action="capture-a11y",
                device=device_name,
                detail="timed out" if self._timed_out else "daemon crashed",
                data={"elements": [], "timed_out": self._timed_out},
            )

    clock[0] = 6000.0
    to_drv = _TimedOutCaptureDriver(timed_out=True, fail_before_deadline=True)
    res_to_cont = run_maestro_flow(
        paths,
        default_wait_flow,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, to_drv)},
    )
    assert res_to_cont.ok is True
    assert to_drv.capture_attempts >= 2
    assert res_to_cont.steps_executed == 2
    assert res_to_cont.step_results[0].data["timed_out"] is True
    assert ("launch", ("iphone18", "com.example.demo")) in to_drv.calls

    err_drv = _TimedOutCaptureDriver(timed_out=False)
    res_non_to = run_maestro_flow(
        paths,
        default_wait_flow,
        device_name="iphone18",
        prefer_native=True,
        executors={manifest.node_id: (manifest, err_drv)},
    )
    assert res_non_to.ok is False
    assert res_non_to.steps_executed == 1
    assert err_drv.calls == []


def test_simlock_grace_only_with_timeout_flag_lock_expiry_recheck_and_tombstone_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Without --timeout advertised by external CLI, subprocess timeout stays at clean_timeout.
    paths_no_to = SimboxPaths(home=tmp_path / "no-timeout-flag")
    monkeypatch.setattr(
        "simbox.fabric.interop.shutil.which",
        lambda name: "/usr/local/bin/simlock" if name == "simlock" else None,
    )
    recorded_timeouts: list[float] = []

    def _no_timeout_flag_cli(argv: Sequence[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        if cmd[1:] == ["--help"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "Commands:\n  lease (--platform --device --ttl --detach --json)\n  release\n"
                ),
                stderr="",
            )
        if cmd[1] == "lease":
            recorded_timeouts.append(float(kw.get("timeout", 0.0)))
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"lease": {"id": "cs-no-to"}}), stderr=""
            )
        if cmd[1] == "release":
            return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _no_timeout_flag_cli)
    no_to_lease = acquire_simlock_lease(
        paths_no_to, "iphone18", owner="job-1", ttl_seconds=60, timeout_seconds=10.0
    )
    assert no_to_lease.backend_mode == "external"
    assert recorded_timeouts == [10.0]

    # 2. If lock contention delays cleanup after external 'simlock release' succeeds, a tombstone
    #    immediately unblocks the next locked acquire without re-running external release!
    ext_release_calls: list[list[str]] = []

    def _track_rel_cli(argv: Sequence[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        if cmd[1] == "release":
            ext_release_calls.append(cmd)
        return _no_timeout_flag_cli(argv, **kw)

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _track_rel_cli)
    real_dir_lock = __import__(
        "simbox.fabric.interop", fromlist=["_simlock_dir_lock"]
    )._simlock_dir_lock
    lock_call_count = [0]

    @contextlib.contextmanager
    def _contended_second_lock(leases_dir: Path, *, timeout_seconds: float = 10.0) -> Any:
        lock_call_count[0] += 1
        if lock_call_count[0] == 2:
            raise FabricError("Simulated lock contention during post-release cleanup")
        with real_dir_lock(leases_dir, timeout_seconds=timeout_seconds):
            yield

    monkeypatch.setattr("simbox.fabric.interop._simlock_dir_lock", _contended_second_lock)
    rel = release_simlock_lease(paths_no_to, "iphone18", lease_id="cs-no-to")
    assert rel["released"] is True
    assert len(ext_release_calls) == 1

    # Restore normal lock -> subsequent built-in acquire sees tombstone and succeeds immediately!
    monkeypatch.setattr("simbox.fabric.interop._simlock_dir_lock", real_dir_lock)
    next_lease = acquire_simlock_lease(
        paths_no_to, "iphone18", owner="job-2", ttl_seconds=60, prefer_builtin=True
    )
    assert next_lease.backend_mode == "builtin"
    assert len(ext_release_calls) == 1

    # 3. External grant that expires while waiting for registry lock fails closed & releases grant!
    paths_exp = SimboxPaths(home=tmp_path / "expire-during-lock")
    base_time = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    now_samples = [
        base_time,  # pre-check
        base_time,  # post-grant expiry check (still 10s left)
        base_time + timedelta(seconds=15),  # inside post-grant lock (now expired!)
    ]
    idx_now = [0]

    class _AdvancingDatetime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            pos = min(idx_now[0], len(now_samples) - 1)
            idx_now[0] += 1
            return now_samples[pos]

    monkeypatch.setattr("simbox.fabric.interop.datetime", _AdvancingDatetime)
    exp_deadline_ms = int((base_time + timedelta(seconds=10)).timestamp() * 1000)
    released_expired: list[list[str]] = []

    def _short_ttl_cli(argv: Sequence[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        if cmd[1:] == ["--help"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "Commands:\n  lease (--platform --device --ttl --detach --json)\n  release\n"
                ),
                stderr="",
            )
        if cmd[1] == "lease":
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"lease": {"id": "cs-exp-lock", "ttlDeadline": exp_deadline_ms}}),
                stderr="",
            )
        if cmd[1] == "release":
            released_expired.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _short_ttl_cli)
    with pytest.raises(FabricError, match="expired before it was published"):
        acquire_simlock_lease(paths_exp, "iphone18", owner="job-3", ttl_seconds=60)
    assert released_expired == [["/usr/local/bin/simlock", "release", "cs-exp-lock"]]

    # 4. OSError during coord_lease_file.unlink() falls back to tombstone, and the lease reader
    #    preserves the tombstone if removing lease_path raises OSError.
    from simbox.fabric.interop import _read_lease_file_status, _released_tombstone_path

    paths_unlink_err = SimboxPaths(home=tmp_path / "unlink-err")
    monkeypatch.setattr("simbox.fabric.interop.datetime", datetime)
    monkeypatch.setattr("simbox.fabric.interop.run_argv", _no_timeout_flag_cli)
    ul_lease = acquire_simlock_lease(paths_unlink_err, "iphone18", owner="job-4", ttl_seconds=60)
    assert ul_lease.lease_id == "cs-no-to"

    real_unlink = Path.unlink
    lease_json = paths_unlink_err.home / "interop" / "leases" / "iphone18.json"
    tomb_path = _released_tombstone_path(lease_json.parent, ul_lease.lease_id)

    def _fail_lease_unlink(self: Path, missing_ok: bool = False) -> None:
        if self == lease_json:
            raise OSError("simulated busy unlink")
        real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", _fail_lease_unlink)
    rel_err = release_simlock_lease(paths_unlink_err, "iphone18", lease_id=ul_lease.lease_id)
    assert rel_err["released"] is True
    assert tomb_path.is_file()

    # While lease_json unlink still fails, the lease reader returns None AND preserves tomb_path!
    assert _read_lease_file_status(lease_json, datetime.now(UTC))[1] is None
    assert tomb_path.is_file()
    assert _read_lease_file_status(lease_json, datetime.now(UTC))[1] is None
    assert tomb_path.is_file()

    # Once unlink recovers, _read_lease_file_status removes both lease_json and tomb_path cleanly.
    monkeypatch.setattr(Path, "unlink", real_unlink)
    assert _read_lease_file_status(lease_json, datetime.now(UTC))[1] is None
    assert not lease_json.exists()
    assert not tomb_path.exists()


def test_simlock_canonical_case_insensitive_android_serial_and_uuid_keys(
    tmp_path: Path,
) -> None:
    """CodeRabbit R27 #1 & R28 #1/#2/#3/#5: Canonical simlock keys across filesystems & legacy."""
    from simbox.fabric import interop as interop_mod

    now = datetime.now(UTC)
    now_iso = now.isoformat().replace("+00:00", "Z")
    future_iso = (now + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

    def _is_case_sensitive_dir(base: Path) -> bool:
        probe_low = base / ".case_probe_simbox_low"
        probe_up = base / ".CASE_PROBE_SIMBOX_LOW"
        probe_low.write_text("1", encoding="utf-8")
        try:
            return not probe_up.exists()
        finally:
            probe_low.unlink(missing_ok=True)

    def _json_names(directory: Path) -> list[str]:
        return sorted(p.name for p in directory.iterdir() if p.name.endswith(".json"))

    def _write_legacy_lease_file(
        leases_dir: Path,
        filename: str,
        *,
        lease_id: str,
        resource: str,
        owner: str,
        backend_mode: str = "builtin",
        expires_at: str = future_iso,
    ) -> Path:
        leases_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = leases_dir / filename
        path.write_text(
            json.dumps(
                {
                    "lease_id": lease_id,
                    "resource": resource,
                    "owner": owner,
                    "acquired_at": now_iso,
                    "expires_at": expires_at,
                    "ttl_seconds": 600,
                    "backend_mode": backend_mode,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(path, 0o600)
        return path

    case_sensitive = _is_case_sensitive_dir(tmp_path)

    # 1. Atomic contention between emulator-5556, EMULATOR-5556, and Emulator-5556.
    paths = SimboxPaths(home=tmp_path / "canonical-serial")
    leases_dir = paths.home / "interop" / "leases"
    l1 = acquire_simlock_lease(
        paths, "emulator-5556", owner="owner-a", ttl_seconds=60, prefer_builtin=True
    )
    assert _json_names(leases_dir) == ["emulator-5556.json"]

    with pytest.raises(FabricError, match="already leased by 'owner-a'"):
        acquire_simlock_lease(
            paths, "EMULATOR-5556", owner="owner-b", ttl_seconds=60, prefer_builtin=True
        )
    with pytest.raises(FabricError, match="already leased by 'owner-a'"):
        acquire_simlock_lease(
            paths,
            "Emulator-5556",
            owner="owner-a",
            ttl_seconds=60,
            reentrant=False,
            prefer_builtin=True,
        )

    l1_renewed = acquire_simlock_lease(
        paths,
        "EMULATOR-5556",
        owner="owner-a",
        ttl_seconds=120,
        reentrant=True,
        prefer_builtin=True,
    )
    assert l1_renewed.lease_id == l1.lease_id
    assert l1_renewed.resource == "EMULATOR-5556"
    assert _json_names(leases_dir) == ["emulator-5556.json"]

    with pytest.raises(FabricError, match="owner mismatch"):
        release_simlock_lease(paths, "Emulator-5556", owner="owner-b", prefer_builtin=True)
    assert _json_names(leases_dir) == ["emulator-5556.json"]

    rel = release_simlock_lease(paths, "Emulator-5556", owner="owner-a", prefer_builtin=True)
    assert rel["released"] is True
    assert rel["lease_id"] == l1.lease_id
    assert _json_names(leases_dir) == []

    l2 = acquire_simlock_lease(
        paths, "EMULATOR-5556", owner="owner-b", ttl_seconds=60, prefer_builtin=True
    )
    assert l2.owner == "owner-b"
    assert _json_names(leases_dir) == ["emulator-5556.json"]

    # 2. Pre-existing legacy alternate-case lease file (EMULATOR-5556.json) already on disk.
    paths_legacy = SimboxPaths(home=tmp_path / "legacy-serial")
    legacy_dir = paths_legacy.home / "interop" / "leases"
    legacy_file = _write_legacy_lease_file(
        legacy_dir,
        "EMULATOR-5556.json",
        lease_id="lease-legacy-upper",
        resource="EMULATOR-5556",
        owner="legacy-owner",
    )
    with pytest.raises(FabricError, match="already leased by 'legacy-owner'"):
        acquire_simlock_lease(
            paths_legacy, "emulator-5556", owner="other-owner", ttl_seconds=60, prefer_builtin=True
        )
    assert legacy_file.is_file()

    migrated = acquire_simlock_lease(
        paths_legacy,
        "emulator-5556",
        owner="legacy-owner",
        ttl_seconds=120,
        reentrant=True,
        prefer_builtin=True,
    )
    assert migrated.lease_id == "lease-legacy-upper"
    migrated_names = _json_names(legacy_dir)
    assert len(migrated_names) == 1
    assert migrated_names[0].lower() == "emulator-5556.json"
    if case_sensitive:
        assert migrated_names == ["emulator-5556.json"]

    # Release directly against a seeded legacy alternate-case file.
    paths_legacy_rel = SimboxPaths(home=tmp_path / "legacy-release")
    legacy_rel_dir = paths_legacy_rel.home / "interop" / "leases"
    _write_legacy_lease_file(
        legacy_rel_dir,
        "EMULATOR-5556.json",
        lease_id="lease-legacy-rel",
        resource="EMULATOR-5556",
        owner="legacy-owner",
    )
    rel_legacy = release_simlock_lease(
        paths_legacy_rel, "emulator-5556", owner="legacy-owner", prefer_builtin=True
    )
    assert rel_legacy["released"] is True
    assert rel_legacy["lease_id"] == "lease-legacy-rel"
    assert _json_names(legacy_rel_dir) == []

    # 3. Host-independent dual-file checks (distinct filenames work on BOTH case-sensitive and
    #    case-insensitive filesystems):
    # (3a) Foreign owner on second file fails closed for both acquire and unscoped release;
    #      lease_id-scoped release removes ONLY the matching record!
    paths_dual = SimboxPaths(home=tmp_path / "dual-legacy")
    dual_dir = paths_dual.home / "interop" / "leases"
    f_owner_a = _write_legacy_lease_file(
        dual_dir,
        "emulator-5556.json",
        lease_id="lease-owner-a",
        resource="emulator-5556",
        owner="owner-a",
    )
    f_foreign_b = _write_legacy_lease_file(
        dual_dir,
        "legacy-foreign-5556.json",
        lease_id="lease-foreign-b",
        resource="EMULATOR-5556",
        owner="foreign-b",
    )
    with pytest.raises(FabricError, match="already leased by 'foreign-b'"):
        acquire_simlock_lease(
            paths_dual,
            "emulator-5556",
            owner="owner-a",
            ttl_seconds=60,
            reentrant=True,
            prefer_builtin=True,
        )
    assert _json_names(dual_dir) == ["emulator-5556.json", "legacy-foreign-5556.json"]

    with pytest.raises(FabricError, match="owner mismatch"):
        release_simlock_lease(paths_dual, "emulator-5556", owner="owner-a", prefer_builtin=True)
    assert _json_names(dual_dir) == ["emulator-5556.json", "legacy-foreign-5556.json"]

    rel_scoped = release_simlock_lease(
        paths_dual,
        "emulator-5556",
        lease_id="lease-owner-a",
        owner="owner-a",
        prefer_builtin=True,
    )
    assert rel_scoped["released"] is True
    assert rel_scoped["lease_id"] == "lease-owner-a"
    assert not f_owner_a.exists()
    assert f_foreign_b.is_file()

    # (3b) CodeRabbit R28 #3: Refuse reentrant renewal when two matching files carry DIFFERENT
    # active lease IDs with the SAME owner string (leaving BOTH files untouched)!
    paths_same_owner_ids = SimboxPaths(home=tmp_path / "dual-same-owner-diff-ids")
    same_owner_dir = paths_same_owner_ids.home / "interop" / "leases"
    f_id1 = _write_legacy_lease_file(
        same_owner_dir,
        "emulator-5556.json",
        lease_id="lease-incarnation-1",
        resource="emulator-5556",
        owner="owner-a",
    )
    f_id2 = _write_legacy_lease_file(
        same_owner_dir,
        "legacy-incarnation-2.json",
        lease_id="lease-incarnation-2",
        resource="EMULATOR-5556",
        owner="owner-a",
    )
    before_id1 = f_id1.read_text(encoding="utf-8")
    before_id2 = f_id2.read_text(encoding="utf-8")
    with pytest.raises(FabricError, match="multiple active built-in leases exist"):
        acquire_simlock_lease(
            paths_same_owner_ids,
            "emulator-5556",
            owner="owner-a",
            ttl_seconds=120,
            reentrant=True,
            prefer_builtin=True,
        )
    assert _json_names(same_owner_dir) == ["emulator-5556.json", "legacy-incarnation-2.json"]
    assert f_id1.read_text(encoding="utf-8") == before_id1
    assert f_id2.read_text(encoding="utf-8") == before_id2

    # 4. CodeRabbit R28 #2: Malformed extreme timestamps (OverflowError in astimezone(UTC)) in
    #    unrelated lease files must NEVER abort acquiring/releasing emulator-5556!
    assert interop_mod._parse_iso_utc("0001-01-01T00:00:00+01:00") is None
    assert interop_mod._parse_iso_utc("9999-12-31T23:59:59-01:00") is None
    paths_overflow = SimboxPaths(home=tmp_path / "overflow-unrelated")
    overflow_dir = paths_overflow.home / "interop" / "leases"
    _write_legacy_lease_file(
        overflow_dir,
        "phone.json",
        lease_id="lease-overflow-low",
        resource="phone",
        owner="broken-ci",
        expires_at="0001-01-01T00:00:00+01:00",
    )
    _write_legacy_lease_file(
        overflow_dir,
        "tablet.json",
        lease_id="lease-overflow-high",
        resource="tablet",
        owner="broken-ci",
        expires_at="9999-12-31T23:59:59-01:00",
    )
    ov_lease = acquire_simlock_lease(
        paths_overflow, "emulator-5556", owner="owner-a", ttl_seconds=60, prefer_builtin=True
    )
    assert ov_lease.active is True
    ov_rel = release_simlock_lease(
        paths_overflow, "emulator-5556", owner="owner-a", prefer_builtin=True
    )
    assert ov_rel["released"] is True

    # 5. Distinct serials and ordinary slugs stay independent; mixed-case UUIDs contend.
    paths_iso = SimboxPaths(home=tmp_path / "independence")
    iso_dir = paths_iso.home / "interop" / "leases"
    s5556 = acquire_simlock_lease(
        paths_iso, "emulator-5556", owner="owner-a", ttl_seconds=60, prefer_builtin=True
    )
    s5558 = acquire_simlock_lease(
        paths_iso, "emulator-5558", owner="owner-b", ttl_seconds=60, prefer_builtin=True
    )
    assert s5556.lease_id != s5558.lease_id

    if case_sensitive:
        cap_slug = acquire_simlock_lease(
            paths_iso, "Pixel9", owner="owner-a", ttl_seconds=60, prefer_builtin=True
        )
        low_slug = acquire_simlock_lease(
            paths_iso, "pixel9", owner="owner-b", ttl_seconds=60, prefer_builtin=True
        )
        assert cap_slug.lease_id != low_slug.lease_id
        assert "Pixel9.json" in _json_names(iso_dir)
        assert "pixel9.json" in _json_names(iso_dir)

    upper_uuid = "AAAAAAAA-1111-4222-8333-AAAAAAAAAAAA"
    lower_uuid = upper_uuid.lower()
    u_lease = acquire_simlock_lease(
        paths_iso, upper_uuid, owner="owner-a", ttl_seconds=60, prefer_builtin=True
    )
    uuid_entries = [n for n in _json_names(iso_dir) if n.lower() == f"{lower_uuid}.json"]
    assert uuid_entries == [f"{lower_uuid}.json"]
    with pytest.raises(FabricError, match="already leased by 'owner-a'"):
        acquire_simlock_lease(
            paths_iso, lower_uuid, owner="owner-b", ttl_seconds=60, prefer_builtin=True
        )
    u_renewed = acquire_simlock_lease(
        paths_iso,
        lower_uuid,
        owner="owner-a",
        ttl_seconds=120,
        reentrant=True,
        prefer_builtin=True,
    )
    assert u_renewed.lease_id == u_lease.lease_id
    u_rel = release_simlock_lease(paths_iso, upper_uuid, owner="owner-a", prefer_builtin=True)
    assert u_rel["released"] is True
    assert [n for n in _json_names(iso_dir) if n.lower() == f"{lower_uuid}.json"] == []

    # 6. Host-independent _same_lstat_file check + case-sensitive hard-linked directory entries
    #    (CodeRabbit R28 #1 & #5):
    lstat_a = tmp_path / "lstat-a.json"
    lstat_b = tmp_path / "lstat-b.json"
    lstat_a.write_text("{}", encoding="utf-8")
    lstat_b.write_text("{}", encoding="utf-8")
    assert interop_mod._same_lstat_file(lstat_a, lstat_a) is True
    assert interop_mod._same_lstat_file(lstat_a, lstat_b) is False
    assert interop_mod._same_lstat_file(lstat_a, tmp_path / "missing.json") is False

    if case_sensitive:
        # Hard-linked distinct directory entries on a case-sensitive volume: BOTH entries are
        # returned by _find_matching_simlock_lease_files_locked, BOTH are unlinked on release,
        # and reentrant renewal replaces the canonical entry with a new inode and unlinks the
        # old-inode alternate hard link!
        paths_hl_rel = SimboxPaths(home=tmp_path / "hardlink-release")
        hl_rel_dir = paths_hl_rel.home / "interop" / "leases"
        canon_hl = _write_legacy_lease_file(
            hl_rel_dir,
            "emulator-5556.json",
            lease_id="lease-hl-1",
            resource="emulator-5556",
            owner="owner-a",
        )
        upper_hl = hl_rel_dir / "EMULATOR-5556.json"
        os.link(canon_hl, upper_hl)
        assert interop_mod._same_lstat_file(canon_hl, upper_hl) is True
        _cf, hl_matches = interop_mod._find_matching_simlock_lease_files_locked(
            hl_rel_dir, "emulator-5556", datetime.now(UTC)
        )
        assert [p.name for p, _l in hl_matches] == ["emulator-5556.json", "EMULATOR-5556.json"]
        rel_hl = release_simlock_lease(
            paths_hl_rel,
            "emulator-5556",
            lease_id="lease-hl-1",
            owner="owner-a",
            prefer_builtin=True,
        )
        assert rel_hl["released"] is True
        assert _json_names(hl_rel_dir) == []

        paths_hl_ren = SimboxPaths(home=tmp_path / "hardlink-renew")
        hl_ren_dir = paths_hl_ren.home / "interop" / "leases"
        canon_hl_ren = _write_legacy_lease_file(
            hl_ren_dir,
            "emulator-5556.json",
            lease_id="lease-hl-2",
            resource="emulator-5556",
            owner="owner-a",
        )
        os.link(canon_hl_ren, hl_ren_dir / "EMULATOR-5556.json")
        renewed_hl = acquire_simlock_lease(
            paths_hl_ren,
            "EMULATOR-5556",
            owner="owner-a",
            ttl_seconds=120,
            reentrant=True,
            prefer_builtin=True,
        )
        assert renewed_hl.lease_id == "lease-hl-2"
        assert _json_names(hl_ren_dir) == ["emulator-5556.json"]


def test_simlock_round29_deadline_recursion_pid_ttl_and_duplicate_tombstone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CodeRabbit R29 #1-#7: invalid deadline, RecursionError, pid_t, post-scan TTL, tombstone."""
    import socket

    from simbox.fabric import interop as interop_mod
    from simbox.fabric.models import (
        canonical_simlock_resource_key,
        is_android_transient_serial,
        is_case_insensitive_simlock_key,
        is_uuid_identifier,
    )

    # 0. Shared public helpers in simbox.fabric.models (#7).
    upper_uuid = "AAAAAAAA-2929-4929-8929-AAAAAAAAAAAA"
    assert is_uuid_identifier(upper_uuid) is True
    assert is_uuid_identifier("not-a-uuid") is False
    assert is_android_transient_serial("EMULATOR-5556") is True
    assert is_android_transient_serial("pixel9") is False
    assert is_case_insensitive_simlock_key("EMULATOR-5556") is True
    assert is_case_insensitive_simlock_key(upper_uuid) is True
    assert is_case_insensitive_simlock_key("Pixel9") is False
    assert canonical_simlock_resource_key("EMULATOR-5556") == "emulator-5556"
    assert canonical_simlock_resource_key(upper_uuid) == upper_uuid.lower()
    assert canonical_simlock_resource_key("Pixel9") == "Pixel9"

    # 1. External simlock returning explicit underflowing/malformed deadline fails closed and
    #    releases the external lease (never falling back to requested TTL), while omitted / null
    #    deadline still falls back to requested TTL (#1).
    fixed_now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)

    class _FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return fixed_now

    monkeypatch.setattr("simbox.fabric.interop.datetime", _FrozenDatetime)
    monkeypatch.setattr(
        "simbox.fabric.interop.shutil.which",
        lambda name: "/usr/local/bin/simlock" if name == "simlock" else None,
    )
    released_calls: list[list[str]] = []
    ext_responses: list[str] = [
        # Underflow ISO timestamp (dt.astimezone(UTC) OverflowError) -> MUST fail & release!
        json.dumps(
            {
                "lease": {
                    "id": "cs-underflow",
                    "expiresAt": "0001-01-01T00:00:00+01:00",
                    "ttlMs": 60_000,
                }
            }
        ),
        # Malformed string deadline -> MUST fail & release (never fall back to ttlMs / clean_ttl)!
        json.dumps({"lease": {"id": "cs-malformed", "expiresAt": "not-a-date", "ttlMs": 60_000}}),
        # Plain text malformed deadline -> MUST fail & release!
        "lease_id=cs-bad-text expires_at=0001-01-01T00:00:00+01:00 ttl=60s\n",
        # Omitted deadline -> falls back to requested clean_ttl (90s)!
        json.dumps({"lease": {"id": "cs-omitted"}}),
        # Explicit JSON null deadline -> falls back to requested clean_ttl (90s)!
        json.dumps({"lease": {"id": "cs-null-dl", "expiresAt": None}}),
    ]

    def _ext_deadline_cli(argv: Sequence[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        if cmd[1:] == ["--help"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "Commands:\n  lease (--platform --device --ttl --detach --json)\n  release\n"
                ),
                stderr="",
            )
        if cmd[1] == "lease":
            return subprocess.CompletedProcess(cmd, 0, stdout=ext_responses.pop(0), stderr="")
        if cmd[1] == "release":
            released_calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _ext_deadline_cli)

    for idx, expected_id in enumerate(("cs-underflow", "cs-malformed", "cs-bad-text")):
        with pytest.raises(FabricError, match="invalid or unrepresentable lease deadline"):
            acquire_simlock_lease(
                SimboxPaths(home=tmp_path / f"bad-dl-{idx}"),
                "iphone18",
                owner="ci-1",
                ttl_seconds=90,
            )
        assert released_calls[-1] == ["/usr/local/bin/simlock", "release", expected_id]

    for idx, expected_id in enumerate(("cs-omitted", "cs-null-dl")):
        fallback_lease = acquire_simlock_lease(
            SimboxPaths(home=tmp_path / f"ok-fallback-{idx}"),
            "iphone18",
            owner="ci-1",
            ttl_seconds=90,
        )
        assert fallback_lease.lease_id == expected_id
        assert fallback_lease.expires_at == "2026-06-01T12:01:30Z"
        assert fallback_lease.ttl_seconds == 90

    monkeypatch.setattr("simbox.fabric.interop.datetime", datetime)
    monkeypatch.setattr("simbox.fabric.interop.shutil.which", lambda _name: None)

    # 2. Over-nested JSON (RecursionError) in unrelated phone.json never aborts emulator-5556 (#2).
    paths_rec = SimboxPaths(home=tmp_path / "recursion-unrelated")
    rec_dir = paths_rec.home / "interop" / "leases"
    rec_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    nested_blob = "[" * 10_000 + "]" * 10_000
    (rec_dir / "phone.json").write_text(nested_blob, encoding="utf-8")
    os.chmod(rec_dir / "phone.json", 0o600)
    over_nested_obj = '{"lease":' + "[" * 10_000 + "]" * 10_000 + "}"
    # CPython 3.12/3.13 `_json` hits RecursionError on 10,000 nested arrays while CPython 3.14+
    # decodes nested arrays iteratively; exercise the real payload on all versions and also inject
    # RecursionError deterministically so both handlers are verified on Python 3.12, 3.13, and 3.14.
    if sys.version_info < (3, 14):
        with pytest.raises(ValueError, match="JSON nesting too deep"):
            interop_mod.strict_json_loads(over_nested_obj)
    assert interop_mod._parse_external_simlock_lease_output(over_nested_obj) is None

    real_strict_json_loads = interop_mod.strict_json_loads
    recursion_triggers = 0

    def _strict_loads_with_recursion(raw_text: str) -> Any:
        nonlocal recursion_triggers
        if raw_text in (nested_blob, over_nested_obj):
            recursion_triggers += 1
            raise RecursionError("maximum recursion depth exceeded while decoding JSON")
        return real_strict_json_loads(raw_text)

    with monkeypatch.context() as mp:
        mp.setattr(interop_mod, "strict_json_loads", _strict_loads_with_recursion)
        assert interop_mod._parse_external_simlock_lease_output(over_nested_obj) is None
        assert recursion_triggers == 1

        rec_lease = acquire_simlock_lease(
            paths_rec, "emulator-5556", owner="owner-a", ttl_seconds=60, prefer_builtin=True
        )
        assert rec_lease.active is True
        assert recursion_triggers >= 2
        before_release_triggers = recursion_triggers
        rec_rel = release_simlock_lease(
            paths_rec, "emulator-5556", owner="owner-a", prefer_builtin=True
        )
        assert rec_rel["released"] is True
        assert recursion_triggers > before_release_triggers

    # 3. Reject owner_pid > 2147483647; pre-existing out-of-range PID on disk does not crash or
    #    treat the lease as dead (#3).
    paths_pid = SimboxPaths(home=tmp_path / "pid-overflow")
    with pytest.raises(FabricError, match="owner_pid"):
        acquire_simlock_lease(
            paths_pid,
            "emulator-5556",
            owner="owner-a",
            owner_pid=2_147_483_648,
            prefer_builtin=True,
        )
    pid_dir = paths_pid.home / "interop" / "leases"
    pid_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    now_real = datetime.now(UTC)
    future_real = (now_real + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
    (pid_dir / "emulator-5556.json").write_text(
        json.dumps(
            {
                "lease_id": "lease-huge-pid",
                "resource": "emulator-5556",
                "owner": "legacy-ci",
                "acquired_at": now_real.isoformat().replace("+00:00", "Z"),
                "expires_at": future_real,
                "ttl_seconds": 600,
                "backend_mode": "builtin",
                "pid": 2_147_483_648,
                "hostname": socket.gethostname(),
                "process_scoped": True,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(pid_dir / "emulator-5556.json", 0o600)
    assert interop_mod._is_local_pid_dead(2_147_483_648, socket.gethostname()) is False
    listed_pid = list_simlock_leases(paths_pid)
    assert len(listed_pid) == 1
    assert listed_pid[0].lease_id == "lease-huge-pid"
    assert listed_pid[0].active is True
    with pytest.raises(FabricError, match="already leased by 'legacy-ci'"):
        acquire_simlock_lease(
            paths_pid, "emulator-5556", owner="other-ci", ttl_seconds=60, prefer_builtin=True
        )

    # 4. Built-in lease TTL starts AFTER the registry scan (#4).
    paths_ttl = SimboxPaths(home=tmp_path / "builtin-post-scan-ttl")
    base_t = datetime(2026, 6, 1, 13, 0, 0, tzinfo=UTC)
    clock_state = [base_t]

    class _StepDatetime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return clock_state[0]

    real_find = interop_mod._find_matching_simlock_lease_files_locked

    def _slow_scan(
        leases_dir: Path, resource: str, scan_now: datetime
    ) -> tuple[Path, list[tuple[Path, interop_mod.SimlockLease | None]]]:
        result = real_find(leases_dir, resource, scan_now)
        clock_state[0] = base_t + timedelta(seconds=20)
        return result

    monkeypatch.setattr("simbox.fabric.interop.datetime", _StepDatetime)
    monkeypatch.setattr(
        "simbox.fabric.interop._find_matching_simlock_lease_files_locked", _slow_scan
    )
    ttl_lease = acquire_simlock_lease(
        paths_ttl, "emulator-5556", owner="owner-a", ttl_seconds=60, prefer_builtin=True
    )
    assert ttl_lease.acquired_at == "2026-06-01T13:00:20Z"
    assert ttl_lease.expires_at == "2026-06-01T13:01:20Z"

    # 5. External publication check rejects a grant expiring DURING the post-acquire scan (#6).
    paths_pub = SimboxPaths(home=tmp_path / "ext-expire-during-scan")
    pub_base = datetime(2026, 6, 1, 14, 0, 0, tzinfo=UTC)
    clock_state[0] = pub_base
    pub_deadline_ms = int((pub_base + timedelta(seconds=10)).timestamp() * 1000)
    pub_released: list[list[str]] = []
    scan_calls = [0]

    def _slow_post_grant_scan(
        leases_dir: Path, resource: str, scan_now: datetime
    ) -> tuple[Path, list[tuple[Path, interop_mod.SimlockLease | None]]]:
        scan_calls[0] += 1
        result = real_find(leases_dir, resource, scan_now)
        # First scan is pre-check; second scan is post-grant commit where 12s elapse!
        if scan_calls[0] >= 2:
            clock_state[0] = pub_base + timedelta(seconds=12)
        return result

    def _pub_cli(argv: Sequence[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        if cmd[1:] == ["--help"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "Commands:\n  lease (--platform --device --ttl --detach --json)\n  release\n"
                ),
                stderr="",
            )
        if cmd[1] == "lease":
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"lease": {"id": "cs-scan-exp", "ttlDeadline": pub_deadline_ms}}),
                stderr="",
            )
        if cmd[1] == "release":
            pub_released.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

    monkeypatch.setattr(
        "simbox.fabric.interop.shutil.which",
        lambda name: "/usr/local/bin/simlock" if name == "simlock" else None,
    )
    monkeypatch.setattr("simbox.fabric.interop.run_argv", _pub_cli)
    monkeypatch.setattr(
        "simbox.fabric.interop._find_matching_simlock_lease_files_locked", _slow_post_grant_scan
    )
    with pytest.raises(FabricError, match="expired before it was published"):
        acquire_simlock_lease(paths_pub, "iphone18", owner="job-scan", ttl_seconds=60)
    assert pub_released == [["/usr/local/bin/simlock", "release", "cs-scan-exp"]]
    assert not (paths_pub.home / "interop" / "leases" / "iphone18.json").exists()

    monkeypatch.setattr("simbox.fabric.interop.datetime", datetime)
    monkeypatch.setattr(
        "simbox.fabric.interop._find_matching_simlock_lease_files_locked", real_find
    )
    monkeypatch.setattr("simbox.fabric.interop.shutil.which", lambda _name: None)

    # 6. Duplicate local records sharing the same lease_id with a tombstone: reading the first
    #    record unlinks it while KEEPING the tombstone so reading the second also unlinks it
    #    (never returning active=True!) and ONLY THEN deletes the tombstone (#5).
    paths_tomb = SimboxPaths(home=tmp_path / "dup-tombstone")
    tomb_dir = paths_tomb.home / "interop" / "leases"
    tomb_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    dup_payload = json.dumps(
        {
            "lease_id": "cs-dup-tomb-1",
            "resource": "emulator-5556",
            "owner": "owner-a",
            "acquired_at": now_real.isoformat().replace("+00:00", "Z"),
            "expires_at": future_real,
            "ttl_seconds": 600,
            "backend_mode": "external",
        }
    )
    dup_a = tomb_dir / "emulator-5556.json"
    dup_b = tomb_dir / "legacy-dup-5556.json"
    dup_a.write_text(dup_payload, encoding="utf-8")
    dup_b.write_text(dup_payload, encoding="utf-8")
    os.chmod(dup_a, 0o600)
    os.chmod(dup_b, 0o600)
    tomb_path = interop_mod._released_tombstone_path(tomb_dir, "cs-dup-tomb-1")
    tomb_path.write_text("", encoding="utf-8")
    os.chmod(tomb_path, 0o600)

    # Reading dup_a unlinks dup_a while keeping tomb_path because dup_b still carries cs-dup-tomb-1!
    assert interop_mod._read_lease_file_status(dup_a, now_real)[1] is None
    assert not dup_a.exists()
    assert dup_b.is_file()
    assert tomb_path.is_file()

    # Reading dup_b unlinks dup_b (never returns active=True!) and NOW removes tomb_path!
    assert interop_mod._read_lease_file_status(dup_b, now_real)[1] is None
    assert not dup_b.exists()
    assert not tomb_path.exists()


def test_simlock_round30_null_ttl_deadline_post_write_expiry_and_surrogate_lease_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CodeRabbit R30 #1-#4: null ttl-deadline overlap, post-write expiry, surrogate lease_id."""
    from simbox.fabric import interop as interop_mod

    fixed_now = datetime(2026, 6, 1, 15, 0, 0, tzinfo=UTC)

    class _FrozenDatetime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return fixed_now

    monkeypatch.setattr("simbox.fabric.interop.datetime", _FrozenDatetime)
    monkeypatch.setattr(
        "simbox.fabric.interop.shutil.which",
        lambda name: "/usr/local/bin/simlock" if name == "simlock" else None,
    )

    # 1. Text output with ttl-deadline=null followed by expired expires_at=... MUST NOT re-match
    #    deadline=null inside ttl-deadline=null; it rejects & releases cs-expired, while
    #    ttl-deadline=null without any other deadline falls back cleanly to ttl=60s!
    r30_released: list[list[str]] = []
    r30_outputs = [
        "lease_id=cs-expired ttl-deadline=null expires_at=2000-01-01T00:00:00Z ttl=60s\n",
        "lease_id=cs-ok ttl-deadline=null ttl=60s\n",
    ]

    def _r30_text_cli(argv: Sequence[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        if cmd[1:] == ["--help"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "Commands:\n  lease (--platform --device --ttl --detach --json)\n  release\n"
                ),
                stderr="",
            )
        if cmd[1] == "lease":
            return subprocess.CompletedProcess(cmd, 0, stdout=r30_outputs.pop(0), stderr="")
        if cmd[1] == "release":
            r30_released.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _r30_text_cli)
    with pytest.raises(FabricError, match="already-expired lease grant"):
        acquire_simlock_lease(
            SimboxPaths(home=tmp_path / "r30-null-exp"),
            "iphone18",
            owner="ci-1",
            ttl_seconds=90,
        )
    assert r30_released == [["/usr/local/bin/simlock", "release", "cs-expired"]]

    ok_lease = acquire_simlock_lease(
        SimboxPaths(home=tmp_path / "r30-null-ok"),
        "iphone18",
        owner="ci-1",
        ttl_seconds=90,
    )
    assert ok_lease.lease_id == "cs-ok"
    assert ok_lease.ttl_seconds == 60
    assert ok_lease.expires_at == "2026-06-01T15:01:00Z"

    # 2. External grant expiring DURING atomic_write_json -> unlinks coord_file, invokes external
    #    simlock release, and raises FabricError (never returns an expired active lease)!
    paths_pw = SimboxPaths(home=tmp_path / "r30-post-write-exp")
    pw_base = datetime(2026, 6, 1, 16, 0, 0, tzinfo=UTC)
    pw_clock = [pw_base]

    class _StepClock(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return pw_clock[0]

    real_atomic_write = interop_mod.atomic_write_json

    def _slow_atomic_write(path: Path, data: Any, *, mode: int = 0o600) -> None:
        real_atomic_write(path, data, mode=mode)
        pw_clock[0] = pw_base + timedelta(seconds=15)

    pw_deadline_ms = int((pw_base + timedelta(seconds=10)).timestamp() * 1000)
    pw_released: list[list[str]] = []

    def _pw_cli(argv: Sequence[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        if cmd[1:] == ["--help"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "Commands:\n  lease (--platform --device --ttl --detach --json)\n  release\n"
                ),
                stderr="",
            )
        if cmd[1] == "lease":
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"lease": {"id": "cs-pw-exp", "ttlDeadline": pw_deadline_ms}}),
                stderr="",
            )
        if cmd[1] == "release":
            pw_released.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

    monkeypatch.setattr("simbox.fabric.interop.datetime", _StepClock)
    monkeypatch.setattr("simbox.fabric.interop.atomic_write_json", _slow_atomic_write)
    monkeypatch.setattr("simbox.fabric.interop.run_argv", _pw_cli)
    with pytest.raises(FabricError, match="expired before it was published"):
        acquire_simlock_lease(paths_pw, "iphone18", owner="job-pw", ttl_seconds=60)
    assert pw_released == [["/usr/local/bin/simlock", "release", "cs-pw-exp"]]
    assert not (paths_pw.home / "interop" / "leases" / "iphone18.json").exists()

    # Restore patches before non-slug & surrogate tests.
    monkeypatch.setattr("simbox.fabric.interop.atomic_write_json", real_atomic_write)
    monkeypatch.setattr("simbox.fabric.interop.datetime", datetime)
    monkeypatch.setattr("simbox.fabric.interop.shutil.which", lambda _name: None)

    # 3. Unrelated phone.json with escaped unpaired surrogate in lease_id (\ud800) must be ignored
    #    cleanly without raising UnicodeEncodeError during emulator-5556 acquisition/release!
    paths_sur = SimboxPaths(home=tmp_path / "r30-surrogate-id")
    sur_dir = paths_sur.home / "interop" / "leases"
    sur_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    future_iso = (datetime.now(UTC) + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
    sur_raw = (
        '{"lease_id":"\\ud800","resource":"phone","owner":"bad-ci",'
        f'"acquired_at":"{now_iso}","expires_at":"{future_iso}","ttl_seconds":600}}'
    )
    sur_file = sur_dir / "phone.json"
    sur_file.write_text(sur_raw, encoding="utf-8")
    os.chmod(sur_file, 0o600)
    assert interop_mod._read_lease_file_status(sur_file, datetime.now(UTC))[1] is None

    sur_lease = acquire_simlock_lease(
        paths_sur, "emulator-5556", owner="owner-a", ttl_seconds=60, prefer_builtin=True
    )
    assert sur_lease.active is True
    sur_rel = release_simlock_lease(
        paths_sur, "emulator-5556", owner="owner-a", prefer_builtin=True
    )
    assert sur_rel["released"] is True


def test_simlock_round31_stem_mismatch_isolation_and_foreign_destination_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R31 #6: select parsed records by stored resource (never stem), keep unparsed stem
    matching & non-canonical filename resource matching, and refuse overwriting a canonical
    destination occupied by a parsed record for another resource (built-in and external)."""
    paths = SimboxPaths(home=tmp_path / "r31-stem-mismatch")
    leases_dir = paths.home / "interop" / "leases"
    leases_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    fixed_now = datetime(2026, 6, 1, 17, 0, 0, tzinfo=UTC)

    class _FixedDatetime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return fixed_now

    monkeypatch.setattr("simbox.fabric.interop.datetime", _FixedDatetime)
    now_iso = fixed_now.isoformat().replace("+00:00", "Z")
    future_iso = (fixed_now + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

    # 1. `EMULATOR-5556.json` stores a valid active lease for `emulator-5558`.
    #    Releasing `emulator-5556` MUST NOT unlink it; releasing `emulator-5558` DOES release it!
    foreign_alt = leases_dir / "EMULATOR-5556.json"
    foreign_alt.write_text(
        json.dumps(
            {
                "lease_id": "lease-for-5558",
                "resource": "emulator-5558",
                "owner": "owner-5558",
                "acquired_at": now_iso,
                "expires_at": future_iso,
                "ttl_seconds": 600,
                "backend_mode": "builtin",
                "pid": None,
                "hostname": "host-a",
                "process_scoped": False,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(foreign_alt, 0o600)

    rel_5556 = release_simlock_lease(paths, "emulator-5556", force=True, prefer_builtin=True)
    assert rel_5556["released"] is False
    assert foreign_alt.is_file()

    # 2. A record under an arbitrary filename whose stored resource IS `emulator-5556` still
    #    matches `emulator-5556` and blocks conflicting acquisition until released!
    alias_5556 = leases_dir / "custom-alias-record.json"
    alias_5556.write_text(
        json.dumps(
            {
                "lease_id": "lease-for-5556-alias",
                "resource": "EMULATOR-5556",
                "owner": "owner-5556",
                "acquired_at": now_iso,
                "expires_at": future_iso,
                "ttl_seconds": 600,
                "backend_mode": "builtin",
                "pid": None,
                "hostname": "host-a",
                "process_scoped": False,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(alias_5556, 0o600)

    with pytest.raises(FabricError, match="already leased by 'owner-5556'"):
        acquire_simlock_lease(
            paths, "emulator-5556", owner="other-ci", ttl_seconds=60, prefer_builtin=True
        )
    rel_5556_alias = release_simlock_lease(
        paths, "emulator-5556", owner="owner-5556", prefer_builtin=True
    )
    assert rel_5556_alias["released"] is True
    assert not alias_5556.exists()
    # Foreign `EMULATOR-5556.json` (resource=emulator-5558) is STILL intact!
    assert foreign_alt.is_file()

    # Releasing `emulator-5558` finds `EMULATOR-5556.json` by its stored resource and removes it.
    rel_5558 = release_simlock_lease(
        paths, "emulator-5558", owner="owner-5558", prefer_builtin=True
    )
    assert rel_5558["released"] is True
    assert not foreign_alt.exists()

    # 3. Unparsed corrupt file at `EMULATOR-5556.json` still matches by stem and gets cleaned up.
    corrupt_alt = leases_dir / "EMULATOR-5556.json"
    corrupt_alt.write_text("{not valid json", encoding="utf-8")
    os.chmod(corrupt_alt, 0o600)
    rel_corrupt = release_simlock_lease(paths, "emulator-5556", prefer_builtin=True)
    assert rel_corrupt["released"] is False
    assert not corrupt_alt.exists()

    # 4. Canonical destination `emulator-5556.json` occupied by a parsed record for `emulator-5558`:
    #    BOTH built-in acquire AND external acquire refuse to overwrite it!
    canon_foreign = leases_dir / "emulator-5556.json"
    canon_foreign.write_text(
        json.dumps(
            {
                "lease_id": "lease-foreign-canon",
                "resource": "emulator-5558",
                "owner": "owner-5558",
                "acquired_at": now_iso,
                "expires_at": future_iso,
                "ttl_seconds": 600,
                "backend_mode": "builtin",
                "pid": None,
                "hostname": "host-a",
                "process_scoped": False,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(canon_foreign, 0o600)

    with pytest.raises(FabricError, match="Refusing to overwrite simlock lease file"):
        acquire_simlock_lease(
            paths, "emulator-5556", owner="owner-a", ttl_seconds=60, prefer_builtin=True
        )
    assert json.loads(canon_foreign.read_text(encoding="utf-8"))["resource"] == "emulator-5558"

    # External acquire also refuses pre-lock AND refuses (releasing external grant) if destination
    # becomes foreign between pre-lock and commit-lock!
    monkeypatch.setattr(
        "simbox.fabric.interop.shutil.which",
        lambda name: "/usr/local/bin/simlock" if name == "simlock" else None,
    )
    ext_calls: list[list[str]] = []

    def _ext_cli(argv: Sequence[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        cmd = list(argv)
        ext_calls.append(cmd)
        if cmd[1:] == ["--help"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=(
                    "Commands:\n  lease (--platform --device --ttl --detach --json)\n  release\n"
                ),
                stderr="",
            )
        if cmd[1] == "lease":
            # Simulate concurrent foreign write to `iphone18.json` while external lease ran!
            (leases_dir / "iphone18.json").write_text(
                json.dumps(
                    {
                        "lease_id": "lease-foreign-slug",
                        "resource": "iphone19",
                        "owner": "other-owner",
                        "acquired_at": now_iso,
                        "expires_at": future_iso,
                        "ttl_seconds": 600,
                        "backend_mode": "builtin",
                        "pid": None,
                        "hostname": "host-a",
                        "process_scoped": False,
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(leases_dir / "iphone18.json", 0o600)
            return subprocess.CompletedProcess(
                cmd, 0, stdout=json.dumps({"lease": {"id": "cs-r31-foreign"}}), stderr=""
            )
        if cmd[1] == "release":
            return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="unexpected")

    monkeypatch.setattr("simbox.fabric.interop.run_argv", _ext_cli)

    # Pre-lock refusal for `emulator-5556` never even invokes `simlock lease`.
    with pytest.raises(FabricError, match="Refusing to overwrite simlock lease file"):
        acquire_simlock_lease(
            paths,
            "emulator-5556",
            owner="owner-a",
            ttl_seconds=60,
            platform="android",
            device_model="Pixel 9",
        )
    assert all(c[1] != "lease" for c in ext_calls)

    # Commit-lock refusal for `iphone18` preserves `iphone19`'s record and releases external lease!
    ext_calls.clear()
    with pytest.raises(FabricError, match="Refusing to overwrite simlock lease file"):
        acquire_simlock_lease(paths, "iphone18", owner="owner-a", ttl_seconds=60)
    assert ["/usr/local/bin/simlock", "release", "cs-r31-foreign"] in ext_calls
    assert json.loads((leases_dir / "iphone18.json").read_text(encoding="utf-8"))["resource"] == (
        "iphone19"
    )


def test_simlock_round32_io_error_preservation_and_expired_case_variant_reclaim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R32 #1 & #2: I/O read errors never delete or overwrite unreadable matching lease files,
    and an expired ordinary-slug case variant sharing the same directory entry is reclaimed while
    active or distinct-entry foreign records stay protected."""
    import errno

    from simbox.fabric import interop as interop_mod

    fixed_now = datetime(2026, 6, 1, 18, 0, 0, tzinfo=UTC)

    class _FixedDatetime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return fixed_now

    monkeypatch.setattr("simbox.fabric.interop.datetime", _FixedDatetime)
    now_iso = fixed_now.isoformat().replace("+00:00", "Z")
    future_iso = (fixed_now + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
    past_iso = (fixed_now - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")

    # 1. Transient EIO reading `EMULATOR-5556.json` (which actually holds `emulator-5558`) MUST
    #    NOT unlink it on release of `emulator-5556` and MUST fail closed with a retryable error;
    #    unreadable canonical destination MUST NOT be overwritten either.
    paths_io = SimboxPaths(home=tmp_path / "r32-io-err")
    io_dir = paths_io.home / "interop" / "leases"
    io_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    alt_file = io_dir / "EMULATOR-5556.json"
    alt_file.write_text(
        json.dumps(
            {
                "lease_id": "lease-5558-eio",
                "resource": "emulator-5558",
                "owner": "owner-5558",
                "acquired_at": now_iso,
                "expires_at": future_iso,
                "ttl_seconds": 600,
                "backend_mode": "builtin",
                "pid": None,
                "hostname": "host-a",
                "process_scoped": False,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(alt_file, 0o600)

    real_read_bytes = interop_mod.read_bounded_regular_bytes
    eio_targets: set[Path] = {alt_file}

    def _flaky_read_bytes(path: Path, max_bytes: int) -> bytes:
        if path in eio_targets:
            raise OSError(errno.EIO, "simulated disk EIO")
        return real_read_bytes(path, max_bytes)

    monkeypatch.setattr(interop_mod, "read_bounded_regular_bytes", _flaky_read_bytes)

    with pytest.raises(FabricError, match="Failed to read simlock lease file"):
        release_simlock_lease(paths_io, "emulator-5556", force=True, prefer_builtin=True)
    assert alt_file.is_file()

    # Unreadable canonical destination `iphone18.json` is not overwritten on acquire either.
    canon_eio = io_dir / "iphone18.json"
    canon_eio.write_text('{"lease_id":"lease-canon-eio"}', encoding="utf-8")
    os.chmod(canon_eio, 0o600)
    eio_targets.add(canon_eio)
    with pytest.raises(FabricError, match="Failed to read simlock lease file"):
        acquire_simlock_lease(
            paths_io, "iphone18", owner="owner-a", ttl_seconds=60, prefer_builtin=True
        )
    assert canon_eio.read_text(encoding="utf-8") == '{"lease_id":"lease-canon-eio"}'
    # Direct destination guard also refuses unreadable files.
    with pytest.raises(FabricError, match="Failed to read existing simlock lease file"):
        interop_mod._assert_canonical_lease_file_not_foreign_locked(
            canon_eio, "iphone18", fixed_now
        )
    monkeypatch.setattr(interop_mod, "read_bounded_regular_bytes", real_read_bytes)

    # 2. Host-filesystem-independent case-variant tests (runnable identically on both Linux ext4
    #    and macOS APFS without `os.link`):
    #    (a) Controlled single-entry case-insensitive lookup (`Pixel9.json` is the ONLY directory
    #        entry, while `pixel9.json` resolves to it via lstat/read):
    #        - Active `Pixel9` refuses `pixel9`.
    #        - Expired `Pixel9` IS reclaimed by `pixel9`.
    #    (b) Controlled distinct hard-linked entries (`Pixel9.json` and `pixel9.json` BOTH exist
    #        in `iterdir()` sharing `(st_dev, st_ino)`):
    #        - Expired `Pixel9` STILL refuses overwrite!
    #    (c) Expired `iphone19` inside `iphone18.json` (different resource name) STILL refuses!
    paths_ci = SimboxPaths(home=tmp_path / "r32-case-variant")
    ci_dir = paths_ci.home / "interop" / "leases"
    ci_dir.mkdir(mode=0o700, parents=True, exist_ok=True)

    upper_file = ci_dir / "Pixel9.json"
    lower_file = ci_dir / "pixel9.json"
    upper_file.write_text(
        json.dumps(
            {
                "lease_id": "lease-pixel9-upper",
                "resource": "Pixel9",
                "owner": "owner-upper",
                "acquired_at": now_iso,
                "expires_at": future_iso,
                "ttl_seconds": 600,
                "backend_mode": "builtin",
                "pid": None,
                "hostname": "host-a",
                "process_scoped": False,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(upper_file, 0o600)

    real_lstat = interop_mod.os.lstat
    real_iterdir = Path.iterdir
    ci_written: list[bool] = [False]

    def _ci_lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        if not ci_written[0] and Path(path) == lower_file:
            return real_lstat(upper_file, *args, **kwargs)
        return real_lstat(path, *args, **kwargs)

    def _ci_read_bytes(path: Path, max_bytes: int) -> bytes:
        if not ci_written[0] and path == lower_file:
            return real_read_bytes(upper_file, max_bytes)
        return real_read_bytes(path, max_bytes)

    real_atomic_write_json = interop_mod.atomic_write_json

    def _ci_atomic_write_json(path: Path, payload: Any, *, mode: int = 0o600) -> None:
        if path == lower_file:
            ci_written[0] = True
        real_atomic_write_json(path, payload, mode=mode)

    with monkeypatch.context() as mp:
        mp.setattr(interop_mod.os, "lstat", _ci_lstat)
        mp.setattr(interop_mod, "read_bounded_regular_bytes", _ci_read_bytes)
        mp.setattr(interop_mod, "atomic_write_json", _ci_atomic_write_json)
        mp.setattr(
            Path,
            "iterdir",
            lambda self_p: iter([upper_file]) if self_p == ci_dir else real_iterdir(self_p),
        )
        with pytest.raises(FabricError, match="Refusing to overwrite simlock lease file"):
            acquire_simlock_lease(
                paths_ci, "pixel9", owner="owner-lower", ttl_seconds=60, prefer_builtin=True
            )

        # Now expire `Pixel9` while keeping the single shared directory entry -> `pixel9` reclaims!
        upper_file.write_text(
            json.dumps(
                {
                    "lease_id": "lease-pixel9-upper",
                    "resource": "Pixel9",
                    "owner": "owner-upper",
                    "acquired_at": past_iso,
                    "expires_at": past_iso,
                    "ttl_seconds": 60,
                    "backend_mode": "builtin",
                    "pid": None,
                    "hostname": "host-a",
                    "process_scoped": False,
                }
            ),
            encoding="utf-8",
        )
        assert interop_mod._is_same_directory_entry_spelling(upper_file, lower_file) is True
        reclaimed = acquire_simlock_lease(
            paths_ci, "pixel9", owner="owner-lower", ttl_seconds=60, prefer_builtin=True
        )
    assert reclaimed.active is True
    assert reclaimed.resource == "pixel9"

    # (b) Distinct hard-linked entries (`Pixel9.json` and `pixel9.json` BOTH exist in `iterdir()`
    #     with the same inode): MUST REFUSE replacement even when `Pixel9` is expired!
    paths_hl = SimboxPaths(home=tmp_path / "r33-hardlink-refusal")
    hl_dir = paths_hl.home / "interop" / "leases"
    hl_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    hl_upper = hl_dir / "Pixel9.json"
    hl_lower = hl_dir / "pixel9.json"
    hl_upper.write_text(
        json.dumps(
            {
                "lease_id": "lease-pixel9-hardlink-exp",
                "resource": "Pixel9",
                "owner": "owner-upper",
                "acquired_at": past_iso,
                "expires_at": past_iso,
                "ttl_seconds": 60,
                "backend_mode": "builtin",
                "pid": None,
                "hostname": "host-a",
                "process_scoped": False,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(hl_upper, 0o600)

    with monkeypatch.context() as mp:
        mp.setattr(
            interop_mod.os,
            "lstat",
            lambda p, *a, **kw: (
                real_lstat(hl_upper, *a, **kw) if Path(p) == hl_lower else real_lstat(p, *a, **kw)
            ),
        )
        mp.setattr(
            interop_mod,
            "read_bounded_regular_bytes",
            lambda p, m: real_read_bytes(hl_upper, m) if p == hl_lower else real_read_bytes(p, m),
        )
        mp.setattr(
            Path,
            "iterdir",
            lambda self_p: iter([hl_upper, hl_lower]) if self_p == hl_dir else real_iterdir(self_p),
        )
        assert interop_mod._is_same_directory_entry_spelling(hl_upper, hl_lower) is False
        with pytest.raises(FabricError, match="Refusing to overwrite simlock lease file"):
            acquire_simlock_lease(
                paths_hl, "pixel9", owner="owner-lower", ttl_seconds=60, prefer_builtin=True
            )

    # (c) Expired foreign record whose stored resource does NOT resolve to `iphone18.json` still
    #     refuses overwrite!
    foreign_expired = ci_dir / "iphone18.json"
    foreign_expired.write_text(
        json.dumps(
            {
                "lease_id": "lease-iphone19-exp",
                "resource": "iphone19",
                "owner": "owner-19",
                "acquired_at": past_iso,
                "expires_at": past_iso,
                "ttl_seconds": 60,
                "backend_mode": "builtin",
                "pid": None,
                "hostname": "host-a",
                "process_scoped": False,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(foreign_expired, 0o600)
    with pytest.raises(FabricError, match="Refusing to overwrite simlock lease file"):
        acquire_simlock_lease(
            paths_ci, "iphone18", owner="owner-18", ttl_seconds=60, prefer_builtin=True
        )


def test_simlock_round33_lstat_cleanup_unreadable_alias_and_release_tombstone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R33 #6, #7, #9: post-write alternate cleanup preserves canonical records when `lstat`
    fails; unreadable non-matching alias files block duplicate acquisition with retryable
    `FabricError` while confirmed-corrupt unrelated files are still skipped; and post-release
    `EIO` on a tracked alternate external lease writes a tombstone so subsequent acquisition is
    never blocked."""
    import errno
    import subprocess as sp

    from simbox.fabric import interop as interop_mod

    fixed_now = datetime(2026, 6, 1, 18, 30, 0, tzinfo=UTC)

    class _FixedDatetime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return fixed_now

    monkeypatch.setattr("simbox.fabric.interop.datetime", _FixedDatetime)
    now_iso = fixed_now.isoformat().replace("+00:00", "Z")
    future_iso = (fixed_now + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
    past_iso = (fixed_now - timedelta(minutes=5)).isoformat().replace("+00:00", "Z")

    # 1. CR R33 #6: Failed `lstat` during post-write alternate cleanup MUST NOT unlink the
    #    alternate/canonical record (both built-in and external paths).
    paths_lstat = SimboxPaths(home=tmp_path / "r33-lstat-cleanup")
    lstat_dir = paths_lstat.home / "interop" / "leases"
    lstat_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    legacy_alt = lstat_dir / "EMULATOR-5556.json"
    canonical_5556 = lstat_dir / "emulator-5556.json"
    legacy_alt.write_text(
        json.dumps(
            {
                "lease_id": "lease-legacy-exp",
                "resource": "emulator-5556",
                "owner": "old-owner",
                "acquired_at": past_iso,
                "expires_at": past_iso,
                "ttl_seconds": 60,
                "backend_mode": "builtin",
                "pid": None,
                "hostname": "host-a",
                "process_scoped": False,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(legacy_alt, 0o600)

    real_lstat_id = interop_mod._lstat_file_identity
    real_atomic_write_json = interop_mod.atomic_write_json
    wrote_canonical = False

    def _track_write(path: Path, payload: Any, *, mode: int = 0o600) -> None:
        nonlocal wrote_canonical
        real_atomic_write_json(path, payload, mode=mode)
        if path == canonical_5556:
            wrote_canonical = True

    def _fail_lstat_after_write(path: Path) -> tuple[int, int] | None:
        if wrote_canonical and path == legacy_alt:
            return None
        return real_lstat_id(path)

    with monkeypatch.context() as mp:
        mp.setattr(interop_mod, "atomic_write_json", _track_write)
        mp.setattr(interop_mod, "_lstat_file_identity", _fail_lstat_after_write)
        granted = acquire_simlock_lease(
            paths_lstat, "emulator-5556", owner="owner-new", ttl_seconds=120, prefer_builtin=True
        )
    assert granted.active is True
    assert canonical_5556.is_file()
    # Because `_lstat_file_identity(legacy_alt)` failed after write, `_is_distinct_lstat_file`
    # returned False and did NOT unlink `legacy_alt` (which on case-insensitive APFS would be
    # `canonical_5556` itself!).
    assert legacy_alt.is_file()

    # External path: same `_is_distinct_lstat_file` guard protects published `coord_file`.
    paths_ext_lstat = SimboxPaths(home=tmp_path / "r33-ext-lstat-cleanup")
    ext_dir = paths_ext_lstat.home / "interop" / "leases"
    ext_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    ext_alt = ext_dir / "EMULATOR-5558.json"
    ext_canon = ext_dir / "emulator-5558.json"
    ext_alt.write_text(
        json.dumps(
            {
                "lease_id": "lease-ext-old",
                "resource": "emulator-5558",
                "owner": "old-owner",
                "acquired_at": past_iso,
                "expires_at": past_iso,
                "ttl_seconds": 60,
                "backend_mode": "external",
                "pid": None,
                "hostname": "host-a",
                "process_scoped": False,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(ext_alt, 0o600)
    ext_wrote = False

    def _track_ext_write(path: Path, payload: Any, *, mode: int = 0o600) -> None:
        nonlocal ext_wrote
        real_atomic_write_json(path, payload, mode=mode)
        if path == ext_canon:
            ext_wrote = True

    def _fail_ext_lstat(path: Path) -> tuple[int, int] | None:
        if ext_wrote and path == ext_alt:
            return None
        return real_lstat_id(path)

    ext_probe = interop_mod._ExternalSimlockProbe(
        supported=True,
        adapter="callstack-simlock",
        binary_path="/usr/local/bin/simlock",
        version="1.0.0",
        supports_json=True,
        supports_timeout=True,
        supports_ttl=True,
        supports_detach=True,
        supports_device=True,
        supports_platform=True,
    )
    with monkeypatch.context() as mp:
        mp.setattr(interop_mod.shutil, "which", lambda name: "/usr/local/bin/simlock")
        mp.setattr(interop_mod, "_probe_external_simlock_cli", lambda *a, **kw: ext_probe)
        mp.setattr(
            interop_mod,
            "run_argv",
            lambda argv, **_kw: sp.CompletedProcess(
                argv,
                0,
                stdout=json.dumps({"lease_id": "lease-ext-new", "expires_at": future_iso}),
                stderr="",
            ),
        )
        mp.setattr(interop_mod, "atomic_write_json", _track_ext_write)
        mp.setattr(interop_mod, "_lstat_file_identity", _fail_ext_lstat)
        ext_granted = acquire_simlock_lease(
            paths_ext_lstat,
            "emulator-5558",
            owner="owner-ext",
            ttl_seconds=120,
            platform="android",
            device_model="Pixel 9",
        )
    assert ext_granted.lease_id == "lease-ext-new"
    assert ext_canon.is_file()
    assert ext_alt.is_file()

    # 2. CR R33 #7: Unreadable `custom-alias-record.json` (which holds `emulator-5556`) returns
    #    EIO -> acquisition MUST fail with retryable `FabricError` instead of granting a duplicate
    #    lease; confirmed-corrupt unrelated `phone.json` is still skipped!
    paths_alias = SimboxPaths(home=tmp_path / "r33-unreadable-alias")
    alias_dir = paths_alias.home / "interop" / "leases"
    alias_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    alias_file = alias_dir / "custom-alias-record.json"
    alias_file.write_text(
        json.dumps(
            {
                "lease_id": "lease-alias-active",
                "resource": "emulator-5556",
                "owner": "owner-alias",
                "acquired_at": now_iso,
                "expires_at": future_iso,
                "ttl_seconds": 600,
                "backend_mode": "builtin",
                "pid": None,
                "hostname": "host-a",
                "process_scoped": False,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(alias_file, 0o600)
    corrupt_unrelated = alias_dir / "phone.json"
    corrupt_unrelated.write_text("{corrupt-json", encoding="utf-8")
    os.chmod(corrupt_unrelated, 0o600)

    real_read_bytes = interop_mod.read_bounded_regular_bytes
    with monkeypatch.context() as mp:
        mp.setattr(
            interop_mod,
            "read_bounded_regular_bytes",
            lambda p, m: (
                (_ for _ in ()).throw(OSError(errno.EIO, "alias EIO"))
                if p == alias_file
                else real_read_bytes(p, m)
            ),
        )
        with pytest.raises(FabricError, match="Failed to read simlock lease file"):
            acquire_simlock_lease(
                paths_alias, "emulator-5556", owner="owner-dup", ttl_seconds=60, prefer_builtin=True
            )
    assert alias_file.is_file()
    # Control: once `alias_file` is removed, confirmed-corrupt `phone.json` still does NOT block!
    # Also verify `list_simlock_leases` raises retryable `FabricError` on EIO while skipping
    # confirmed-corrupt `phone.json`.
    with monkeypatch.context() as mp:
        mp.setattr(
            interop_mod,
            "read_bounded_regular_bytes",
            lambda p, m: (
                (_ for _ in ()).throw(OSError(errno.EIO, "list EIO"))
                if p == alias_file
                else real_read_bytes(p, m)
            ),
        )
        with pytest.raises(FabricError, match="Failed to read simlock lease file"):
            list_simlock_leases(paths_alias)
    alias_file.unlink()
    assert list_simlock_leases(paths_alias) == ()
    ok_after_corrupt = acquire_simlock_lease(
        paths_alias, "emulator-5556", owner="owner-ok", ttl_seconds=60, prefer_builtin=True
    )
    assert ok_after_corrupt.active is True
    assert corrupt_unrelated.is_file()

    # 3. CR R33 #9: Post-release `EIO` on an alternate tracked external lease copy MUST write a
    #    tombstone for the released lease ID while leaving any different-ID copy intact, so once
    #    reads recover the next acquisition immediately purges the surviving copy and succeeds!
    paths_rel = SimboxPaths(home=tmp_path / "r33-release-tombstone")
    rel_dir = paths_rel.home / "interop" / "leases"
    rel_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    rel_canon = rel_dir / "emulator-5556.json"
    rel_alt = rel_dir / "legacy-release-copy.json"
    rel_other = rel_dir / "custom-keep-other.json"
    shared_record = json.dumps(
        {
            "lease_id": "lease-ext-r33-release",
            "resource": "emulator-5556",
            "owner": "owner-rel",
            "acquired_at": now_iso,
            "expires_at": future_iso,
            "ttl_seconds": 600,
            "backend_mode": "external",
            "pid": None,
            "hostname": "host-a",
            "process_scoped": False,
        }
    )
    rel_canon.write_text(shared_record, encoding="utf-8")
    rel_alt.write_text(shared_record, encoding="utf-8")
    rel_other.write_text(
        json.dumps(
            {
                "lease_id": "lease-other-keep",
                "resource": "emulator-5560",
                "owner": "owner-other",
                "acquired_at": now_iso,
                "expires_at": future_iso,
                "ttl_seconds": 600,
                "backend_mode": "external",
                "pid": None,
                "hostname": "host-a",
                "process_scoped": False,
            }
        ),
        encoding="utf-8",
    )
    for fpath in (rel_canon, rel_alt, rel_other):
        os.chmod(fpath, 0o600)

    ext_release_called = False

    def _fake_ext_release(argv: list[str], **_kw: Any) -> sp.CompletedProcess[str]:
        nonlocal ext_release_called
        ext_release_called = True
        return sp.CompletedProcess(argv, 0, stdout="released\n", stderr="")

    def _eio_on_alt_after_release(path: Path, max_bytes: int) -> bytes:
        if ext_release_called and path == rel_alt:
            raise OSError(errno.EIO, "post-release alternate EIO")
        return real_read_bytes(path, max_bytes)

    with monkeypatch.context() as mp:
        mp.setattr(interop_mod.shutil, "which", lambda name: "/usr/local/bin/simlock")
        mp.setattr(interop_mod, "_probe_external_simlock_cli", lambda *a, **kw: ext_probe)
        mp.setattr(interop_mod, "run_argv", _fake_ext_release)
        mp.setattr(interop_mod, "read_bounded_regular_bytes", _eio_on_alt_after_release)
        rel_out = release_simlock_lease(
            paths_rel, "emulator-5556", lease_id="lease-ext-r33-release"
        )
    assert rel_out["ok"] is True
    assert not rel_canon.exists()
    assert rel_alt.is_file()
    assert rel_other.is_file()
    tomb_path = interop_mod._released_tombstone_path(rel_dir, "lease-ext-r33-release")
    assert tomb_path.is_file()

    # Once EIO clears, a subsequent acquisition purges the tombstoned surviving copy and succeeds!
    reacquired = acquire_simlock_lease(
        paths_rel, "emulator-5556", owner="owner-next", ttl_seconds=120, prefer_builtin=True
    )
    assert reacquired.active is True
    assert reacquired.owner == "owner-next"
    assert not rel_alt.exists()
    assert not tomb_path.exists()
    assert rel_other.is_file()


def test_simlock_round34_verified_guard_cleanup_and_canonical_shorter_renewal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R34 #1 & #2:
    1. An unrelated unreadable `.json` file still blocks new grants (`acquire_simlock_lease`),
       but does NOT prevent releasing a positively identified built-in guard (`resource`,
       `lease_id`, `owner`), while leaving unreadable aliases untouched and still failing closed
       when credentials do not match.
    2. Shortening a renewal from a legacy uppercase record (`EMULATOR-5556.json`) onto the
       canonical record (`emulator-5556.json`) makes the canonical deadline authoritative even if
       post-write `lstat` fails leaving the older copy on disk; after the shorter deadline passes,
       both `list_simlock_leases` and a new owner's `acquire_simlock_lease` see it expired, and
       an ID-scoped tombstone prevents the superseded legacy copy from resurfacing if cleanup
       fails again."""
    import errno

    from simbox.fabric import interop as interop_mod

    clock = [datetime(2026, 6, 1, 19, 0, 0, tzinfo=UTC)]

    class _ClockDatetime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return clock[0]

    monkeypatch.setattr("simbox.fabric.interop.datetime", _ClockDatetime)

    # 1. CR R34 #1: Verified built-in guard release succeeds despite unrelated `.json` EIO.
    paths_g = SimboxPaths(home=tmp_path / "r34-guard-cleanup")
    guard_uuid = "11111111-aaaa-4bbb-8ccc-111111111111"
    guard = acquire_simlock_lease(
        paths_g,
        guard_uuid,
        owner="simbox-cool-op1",
        ttl_seconds=300,
        process_scoped=True,
        prefer_builtin=True,
    )
    leases_g = paths_g.home / "interop" / "leases"
    unrelated_eio = leases_g / "unrelated-record.json"
    unrelated_eio.write_text('{"lease_id":"lease-other"}', encoding="utf-8")
    os.chmod(unrelated_eio, 0o600)
    guard_file = leases_g / f"{guard_uuid}.json"
    assert guard_file.is_file()

    real_read_bytes = interop_mod.read_bounded_regular_bytes

    def _eio_on_unrelated(path: Path, max_bytes: int) -> bytes:
        if path == unrelated_eio:
            raise OSError(errno.EIO, "unrelated EIO")
        return real_read_bytes(path, max_bytes)

    with monkeypatch.context() as mp:
        mp.setattr(interop_mod, "read_bounded_regular_bytes", _eio_on_unrelated)
        # New grant MUST still fail closed on the unreadable file.
        with pytest.raises(FabricError, match="Failed to read simlock lease file"):
            acquire_simlock_lease(
                paths_g, guard_uuid, owner="other-owner", ttl_seconds=60, prefer_builtin=True
            )
        # Uncredentialed / wrong-owner / wrong-id release MUST still fail closed.
        with pytest.raises(FabricError, match="Failed to read simlock lease file"):
            release_simlock_lease(
                paths_g,
                guard_uuid,
                lease_id=guard.lease_id,
                owner="wrong-owner",
                prefer_builtin=True,
            )
        with pytest.raises(FabricError, match="Failed to read simlock lease file"):
            release_simlock_lease(
                paths_g,
                guard_uuid,
                lease_id="lease-wrong-id00",
                owner="simbox-cool-op1",
                prefer_builtin=True,
            )
        with pytest.raises(FabricError, match="Failed to read simlock lease file"):
            release_simlock_lease(
                paths_g,
                guard_uuid,
                owner="simbox-cool-op1",
                prefer_builtin=True,
            )
        assert guard_file.is_file()
        # Positively identified guard cleanup (resource + lease_id + owner) succeeds and leaves
        # `unrelated_eio` untouched!
        rel = release_simlock_lease(
            paths_g,
            guard_uuid,
            lease_id=guard.lease_id,
            owner="simbox-cool-op1",
            prefer_builtin=True,
        )
    assert rel["ok"] is True
    assert rel["released"] is True
    assert not guard_file.exists()
    assert unrelated_eio.is_file()

    # 2. CR R34 #2: Canonical shorter renewal supersedes surviving older legacy duplicate.
    paths_ren = SimboxPaths(home=tmp_path / "r34-shorter-renewal")
    ren_dir = paths_ren.home / "interop" / "leases"
    ren_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    legacy_copy = ren_dir / "legacy-emulator-5556.json"
    canon_copy = ren_dir / "emulator-5556.json"
    now_iso = clock[0].isoformat().replace("+00:00", "Z")
    ten_min_iso = (clock[0] + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
    legacy_copy.write_text(
        json.dumps(
            {
                "lease_id": "lease-shorten-r34",
                "resource": "emulator-5556",
                "owner": "owner-1",
                "acquired_at": now_iso,
                "expires_at": ten_min_iso,
                "ttl_seconds": 600,
                "backend_mode": "builtin",
                "pid": None,
                "hostname": "host-a",
                "process_scoped": False,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(legacy_copy, 0o600)

    real_lstat_id = interop_mod._lstat_file_identity
    real_atomic_write_json = interop_mod.atomic_write_json
    wrote_canon = False

    def _track_canon_write(path: Path, payload: Any, *, mode: int = 0o600) -> None:
        nonlocal wrote_canon
        real_atomic_write_json(path, payload, mode=mode)
        if path == canon_copy:
            wrote_canon = True

    def _fail_legacy_lstat(path: Path) -> tuple[int, int] | None:
        if wrote_canon and path == legacy_copy:
            return None
        return real_lstat_id(path)

    with monkeypatch.context() as mp:
        mp.setattr(interop_mod, "atomic_write_json", _track_canon_write)
        mp.setattr(interop_mod, "_lstat_file_identity", _fail_legacy_lstat)
        renewed = acquire_simlock_lease(
            paths_ren,
            "emulator-5556",
            owner="owner-1",
            ttl_seconds=60,
            reentrant=True,
            prefer_builtin=True,
        )
    assert renewed.lease_id == "lease-shorten-r34"
    assert canon_copy.is_file()
    assert legacy_copy.is_file()

    # Advance 90 seconds (past renewed 60s TTL, still well before old 10m deadline):
    # - `list_simlock_leases` sees the canonical 60s deadline as authoritative -> empty!
    # - CR R35 #1: If `legacy_copy` cannot be confirmed distinct/unlinked AND tombstone write also
    #   fails before publish, acquisition MUST fail with retryable `FabricError` and preserve the
    #   old canonical record (`lease-shorten-r34`) untouched!
    clock[0] = clock[0] + timedelta(seconds=90)
    assert list_simlock_leases(paths_ren) == ()

    with monkeypatch.context() as mp:
        mp.setattr(
            interop_mod,
            "_lstat_file_identity",
            lambda p: None if p == legacy_copy else real_lstat_id(p),
        )
        mp.setattr(
            interop_mod,
            "_write_released_tombstone_locked",
            lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno.ENOSPC, "tombstone enospc")),
        )
        with pytest.raises(FabricError, match="Failed to retire superseded simlock lease"):
            acquire_simlock_lease(
                paths_ren,
                "emulator-5556",
                owner="owner-2",
                ttl_seconds=120,
                prefer_builtin=True,
            )
    # Old canonical record stays intact on disk when pre-publish retirement fails!
    assert json.loads(canon_copy.read_text(encoding="utf-8"))["lease_id"] == "lease-shorten-r34"

    # When tombstone write succeeds even while `lstat` fails on `legacy_copy`, new owner `"owner-2"`
    # acquires cleanly with a pre-publish tombstone preventing `"lease-shorten-r34"` resurfacing!
    with monkeypatch.context() as mp:
        mp.setattr(
            interop_mod,
            "_lstat_file_identity",
            lambda p: None if p == legacy_copy else real_lstat_id(p),
        )
        next_owner = acquire_simlock_lease(
            paths_ren,
            "emulator-5556",
            owner="owner-2",
            ttl_seconds=120,
            prefer_builtin=True,
        )
    assert next_owner.active is True
    assert next_owner.owner == "owner-2"
    assert next_owner.lease_id != "lease-shorten-r34"
    tomb_old = interop_mod._released_tombstone_path(ren_dir, "lease-shorten-r34")
    assert tomb_old.is_file()
    # Once `lstat` recovers, reading cleans up the tombstoned legacy copy without touching owner-2!
    active_after = list_simlock_leases(paths_ren)
    assert len(active_after) == 1
    assert active_after[0].lease_id == next_owner.lease_id
    assert not legacy_copy.exists()
    assert not tomb_old.exists()

    # 3. CR R35 #2: Fallback release under unrelated EIO retires verified lease ID via tombstone
    #    BEFORE removing canonical record, so a surviving legacy copy with an older 10m deadline
    #    is discarded once reads recover and NEVER blocks subsequent acquisition!
    paths_rel_fb = SimboxPaths(home=tmp_path / "r35-fallback-tombstone")
    fb_dir = paths_rel_fb.home / "interop" / "leases"
    fb_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    fb_legacy = fb_dir / "legacy-emulator-5558.json"
    fb_canon = fb_dir / "emulator-5558.json"
    fb_unrelated = fb_dir / "unrelated-eio.json"
    fb_now_iso = clock[0].isoformat().replace("+00:00", "Z")
    fb_ten_min = (clock[0] + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")
    fb_legacy.write_text(
        json.dumps(
            {
                "lease_id": "lease-fb-retire-r35",
                "resource": "emulator-5558",
                "owner": "owner-fb",
                "acquired_at": fb_now_iso,
                "expires_at": fb_ten_min,
                "ttl_seconds": 600,
                "backend_mode": "builtin",
                "pid": None,
                "hostname": "host-a",
                "process_scoped": False,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(fb_legacy, 0o600)
    with monkeypatch.context() as mp:
        mp.setattr(
            interop_mod,
            "_lstat_file_identity",
            lambda p: None if p == fb_legacy else real_lstat_id(p),
        )
        fb_renewed = acquire_simlock_lease(
            paths_rel_fb,
            "emulator-5558",
            owner="owner-fb",
            ttl_seconds=60,
            reentrant=True,
            prefer_builtin=True,
        )
    assert fb_renewed.lease_id == "lease-fb-retire-r35"
    assert fb_canon.is_file() and fb_legacy.is_file()
    fb_unrelated.write_text('{"lease_id":"lease-other"}', encoding="utf-8")
    os.chmod(fb_unrelated, 0o600)

    with monkeypatch.context() as mp:
        mp.setattr(
            interop_mod,
            "read_bounded_regular_bytes",
            lambda p, m: (
                (_ for _ in ()).throw(OSError(errno.EIO, "unrelated fb EIO"))
                if p == fb_unrelated
                else real_read_bytes(p, m)
            ),
        )
        fb_rel = release_simlock_lease(
            paths_rel_fb,
            "emulator-5558",
            lease_id="lease-fb-retire-r35",
            owner="owner-fb",
            prefer_builtin=True,
        )
    assert fb_rel["ok"] is True and fb_rel["released"] is True
    assert not fb_canon.exists()
    assert fb_unrelated.is_file()
    fb_tomb = interop_mod._released_tombstone_path(fb_dir, "lease-fb-retire-r35")
    assert fb_tomb.is_file()
    # Once unrelated EIO clears, `fb_legacy` is purged by the tombstone and a new owner succeeds!
    assert list_simlock_leases(paths_rel_fb) == ()
    assert not fb_legacy.exists()
    fb_next = acquire_simlock_lease(
        paths_rel_fb, "emulator-5558", owner="owner-fb-next", ttl_seconds=60, prefer_builtin=True
    )
    assert fb_next.active is True and fb_next.owner == "owner-fb-next"

    # 4. CR R35 outside-diff #1: `expected_lease_id` refuses to mint a new lease if the expected
    #    lease expired or was removed, preserving strict renewal continuity!
    paths_exp = SimboxPaths(home=tmp_path / "r35-expected-lease-id")
    exp_first = acquire_simlock_lease(
        paths_exp,
        "emulator-5560",
        owner="owner-exp",
        ttl_seconds=60,
        reentrant=True,
        prefer_builtin=True,
    )
    # Matching active lease_id renews cleanly with the same lease_id.
    exp_renewed = acquire_simlock_lease(
        paths_exp,
        "emulator-5560",
        owner="owner-exp",
        ttl_seconds=120,
        reentrant=True,
        prefer_builtin=True,
        expected_lease_id=exp_first.lease_id,
    )
    assert exp_renewed.lease_id == exp_first.lease_id
    # Advance past expiry: strict renewal MUST fail WITHOUT creating a new lease!
    clock[0] = clock[0] + timedelta(seconds=300)
    with pytest.raises(FabricError, match="expected active lease is no longer held"):
        acquire_simlock_lease(
            paths_exp,
            "emulator-5560",
            owner="owner-exp",
            ttl_seconds=120,
            reentrant=True,
            prefer_builtin=True,
            expected_lease_id=exp_first.lease_id,
        )
    assert list_simlock_leases(paths_exp) == ()


def test_simlock_round36_hardlink_retirement_strict_dirsync_and_release_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R36 #1-#4 & oversight release-order invariants:
    1. Distinct hard links sharing an inode are retired (tombstoned/unlinked) before publishing a
       different lease ID rather than skipped via `_same_lstat_file`.
    2. Strict directory sync errors propagate on tombstone creation and pre-publish unlink sync,
       leaving canonical records intact when retirement cannot be made durable.
    3. Failed directory sync after lease-file purge retains the tombstone instead of unlinking it.
    4. Ordinary built-in release (both exact-ID and owner-only) unlinks alternate legacy copies
       BEFORE removing the canonical record so a failed alternate unlink never restores an older
       longer deadline."""
    import errno
    import socket

    from simbox.fabric import interop as interop_mod

    clock = [datetime(2026, 6, 1, 22, 0, 0, tzinfo=UTC)]

    class _ClockDatetime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return clock[0]

    monkeypatch.setattr("simbox.fabric.interop.datetime", _ClockDatetime)
    now_iso = clock[0].isoformat().replace("+00:00", "Z")
    future_iso = (clock[0] + timedelta(minutes=10)).isoformat().replace("+00:00", "Z")

    # 1. Distinct hard links (real `os.link` using a case-insensitive-safe filename) for an
    #    expired dead-PID process-scoped lease MUST be retired (tombstoned) before publishing a
    #    different lease ID!
    paths_hl = SimboxPaths(home=tmp_path / "r36-hardlink-retire")
    hl_dir = paths_hl.home / "interop" / "leases"
    hl_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    hl_canon = hl_dir / "emulator-5556.json"
    hl_alt = hl_dir / "legacy-hardlink.json"
    hl_canon.write_text(
        json.dumps(
            {
                "lease_id": "lease-hl-deadpid",
                "resource": "emulator-5556",
                "owner": "dead-owner",
                "acquired_at": now_iso,
                "expires_at": future_iso,
                "ttl_seconds": 600,
                "backend_mode": "builtin",
                "pid": 9999999,
                "hostname": socket.gethostname(),
                "process_scoped": True,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(hl_canon, 0o600)
    os.link(hl_canon, hl_alt)
    real_read_bytes = interop_mod.read_bounded_regular_bytes
    real_unlink = Path.unlink
    tomb_existed_before_write = False
    real_atomic_write_json = interop_mod.atomic_write_json
    hl_tomb = interop_mod._released_tombstone_path(hl_dir, "lease-hl-deadpid")

    def _track_hl_write(path: Path, payload: Any, *, mode: int = 0o600) -> None:
        nonlocal tomb_existed_before_write
        if path == hl_canon:
            tomb_existed_before_write = hl_tomb.is_file()
        real_atomic_write_json(path, payload, mode=mode)

    def _deny_hl_alt_unlink(path: Path, *args: Any, **kwargs: Any) -> None:
        if path == hl_alt:
            raise OSError(errno.EIO, "hardlink cleanup EIO")
        real_unlink(path, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(interop_mod, "_is_local_pid_dead", lambda pid, host: pid == 9999999)
        mp.setattr(interop_mod, "atomic_write_json", _track_hl_write)
        mp.setattr(Path, "unlink", _deny_hl_alt_unlink)
        hl_new = acquire_simlock_lease(
            paths_hl, "emulator-5556", owner="owner-new", ttl_seconds=120, prefer_builtin=True
        )
    assert hl_new.lease_id != "lease-hl-deadpid"
    assert tomb_existed_before_write is True
    assert hl_alt.is_file()
    assert hl_tomb.is_file()
    # Once storage recovers, reading the surviving hard link purges it and its tombstone!
    assert [le.lease_id for le in list_simlock_leases(paths_hl)] == [hl_new.lease_id]
    assert not hl_alt.exists()
    assert not hl_tomb.exists()

    # 2. CR R36 #2 & R37 #1: Strict dir-sync failure on fallback release tombstone:
    #    - (2a) Transient dir-sync failure where rollback succeeds preserves the active lease AND
    #      `list_simlock_leases()` still returns it as active (no leftover tombstone!).
    #    - (2b) Persistent dir-sync failure (both create and rollback sync fail) removes the
    #      uncommitted marker from the live dir so `list_simlock_leases()` still sees the active
    #      lease after recovery, AND explicitly reports an indeterminate fallback release!
    #    - (2c) If unlinking the marker ALSO fails, explicitly reports an indeterminate release!
    paths_sync = SimboxPaths(home=tmp_path / "r36-strict-sync")
    sync_uuid = "11111111-aaaa-4bbb-8ccc-111111111111"
    sync_lease = acquire_simlock_lease(
        paths_sync,
        sync_uuid,
        owner="simbox-cool-sync",
        ttl_seconds=300,
        prefer_builtin=True,
    )
    sync_dir = paths_sync.home / "interop" / "leases"
    sync_canon = sync_dir / f"{sync_uuid}.json"
    sync_tomb = interop_mod._released_tombstone_path(sync_dir, sync_lease.lease_id)
    sync_unrel = sync_dir / "unrelated-sync-eio.json"
    sync_unrel.write_text('{"lease_id":"lease-other"}', encoding="utf-8")
    os.chmod(sync_unrel, 0o600)
    real_fsync_strict = interop_mod._fsync_dir_strict

    # (2a) Transient dir-sync failure on create, rollback dir-sync succeeds.
    sync_calls = [0]

    def _fail_first_sync(directory: Path) -> None:
        sync_calls[0] += 1
        if sync_calls[0] == 1:
            raise OSError(errno.EIO, "transient dir sync eio")
        real_fsync_strict(directory)

    with monkeypatch.context() as mp:
        mp.setattr(
            interop_mod,
            "read_bounded_regular_bytes",
            lambda p, m: (
                (_ for _ in ()).throw(OSError(errno.EIO, "unrel eio"))
                if p == sync_unrel
                else real_read_bytes(p, m)
            ),
        )
        mp.setattr(interop_mod, "_fsync_dir_strict", _fail_first_sync)
        with pytest.raises(FabricError, match="active lease preserved"):
            release_simlock_lease(
                paths_sync,
                sync_uuid,
                lease_id=sync_lease.lease_id,
                owner="simbox-cool-sync",
                prefer_builtin=True,
            )
    assert sync_canon.is_file()
    assert not sync_tomb.exists()
    sync_unrel.unlink(missing_ok=True)
    listed_2a = list_simlock_leases(paths_sync)
    assert [le.lease_id for le in listed_2a] == [sync_lease.lease_id]
    assert listed_2a[0].active is True

    # (2b) Persistent dir-sync failure (both create and rollback sync fail) reports indeterminate
    #      AND still removes the uncommitted tombstone so `list_simlock_leases` keeps the lease!
    sync_unrel.write_text('{"lease_id":"lease-other"}', encoding="utf-8")
    os.chmod(sync_unrel, 0o600)
    with monkeypatch.context() as mp:
        mp.setattr(
            interop_mod,
            "read_bounded_regular_bytes",
            lambda p, m: (
                (_ for _ in ()).throw(OSError(errno.EIO, "unrel eio"))
                if p == sync_unrel
                else real_read_bytes(p, m)
            ),
        )
        mp.setattr(
            interop_mod,
            "_fsync_dir_strict",
            lambda d: (_ for _ in ()).throw(OSError(errno.EIO, "persistent dir sync eio")),
        )
        with pytest.raises(FabricError, match="Indeterminate fallback release"):
            release_simlock_lease(
                paths_sync,
                sync_uuid,
                lease_id=sync_lease.lease_id,
                owner="simbox-cool-sync",
                prefer_builtin=True,
            )
    assert sync_canon.is_file()
    assert not sync_tomb.exists()
    sync_unrel.unlink(missing_ok=True)
    listed_2b = list_simlock_leases(paths_sync)
    assert [le.lease_id for le in listed_2b] == [sync_lease.lease_id]
    assert listed_2b[0].active is True

    # (2c) Both dir-sync and tombstone rollback unlink fail -> reports indeterminate!
    sync_unrel.write_text('{"lease_id":"lease-other"}', encoding="utf-8")
    os.chmod(sync_unrel, 0o600)

    def _deny_tomb_unlink(path: Path, *args: Any, **kwargs: Any) -> None:
        if path == sync_tomb:
            raise OSError(errno.EIO, "tomb rollback unlink eio")
        real_unlink(path, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(
            interop_mod,
            "read_bounded_regular_bytes",
            lambda p, m: (
                (_ for _ in ()).throw(OSError(errno.EIO, "unrel eio"))
                if p == sync_unrel
                else real_read_bytes(p, m)
            ),
        )
        mp.setattr(
            interop_mod,
            "_fsync_dir_strict",
            lambda d: (_ for _ in ()).throw(OSError(errno.EIO, "persistent dir sync eio")),
        )
        mp.setattr(Path, "unlink", _deny_tomb_unlink)
        with pytest.raises(FabricError, match="Indeterminate fallback release"):
            release_simlock_lease(
                paths_sync,
                sync_uuid,
                lease_id=sync_lease.lease_id,
                owner="simbox-cool-sync",
                prefer_builtin=True,
            )
    sync_tomb.unlink(missing_ok=True)
    sync_unrel.unlink(missing_ok=True)

    # 3. Read-time purge retains tombstone if `_fsync_dir_strict` fails after unlinking lease file!
    paths_purge = SimboxPaths(home=tmp_path / "r36-purge-sync")
    purge_dir = paths_purge.home / "interop" / "leases"
    purge_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    purge_lease = acquire_simlock_lease(
        paths_purge, "emulator-5562", owner="owner-p", ttl_seconds=300, prefer_builtin=True
    )
    purge_file = purge_dir / "emulator-5562.json"
    interop_mod._write_released_tombstone_locked(purge_dir, purge_lease.lease_id)
    purge_tomb = interop_mod._released_tombstone_path(purge_dir, purge_lease.lease_id)
    assert purge_tomb.is_file()
    with monkeypatch.context() as mp:
        mp.setattr(
            interop_mod,
            "_fsync_dir_strict",
            lambda d: (_ for _ in ()).throw(OSError(errno.EIO, "purge dir sync eio")),
        )
        status, parsed, _err = interop_mod._read_lease_file_status(purge_file, clock[0])
    assert status == "absent" and parsed is None
    assert not purge_file.exists()
    # Tombstone MUST remain because dir sync covering `purge_file.unlink()` failed!
    assert purge_tomb.is_file()

    # 4. CR R36 #4 & oversight release-order: both exact-ID and owner-only built-in release unlink
    #    non-canonical duplicates BEFORE the canonical record, so a failed legacy unlink preserves
    #    canonical's 60s deadline and never reverts to the legacy 600s deadline at +90s!
    for by_id in (True, False):
        clock[0] = datetime(2026, 6, 1, 22, 0, 0, tzinfo=UTC)
        paths_ord = SimboxPaths(home=tmp_path / f"r36-release-order-{by_id}")
        initial = acquire_simlock_lease(
            paths_ord, "emulator-5556", owner="one", ttl_seconds=600, prefer_builtin=True
        )
        ord_canon = paths_ord.home / "interop" / "leases" / "emulator-5556.json"
        ord_legacy = ord_canon.with_name("legacy-copy.json")
        ord_canon.rename(ord_legacy)
        real_unlink = Path.unlink

        def _flaky_unlink(
            path: Path,
            *args: Any,
            _target: Path = ord_legacy,
            _real: Any = real_unlink,
            **kwargs: Any,
        ) -> None:
            if path == _target:
                raise OSError(errno.EIO, "legacy unlink EIO")
            _real(path, *args, **kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(Path, "unlink", _flaky_unlink)
            renewed = acquire_simlock_lease(
                paths_ord,
                "emulator-5556",
                owner="one",
                ttl_seconds=60,
                reentrant=True,
                prefer_builtin=True,
            )
            assert renewed.lease_id == initial.lease_id
            assert ord_canon.is_file() and ord_legacy.is_file()
            with pytest.raises(OSError, match="legacy unlink EIO"):
                release_simlock_lease(
                    paths_ord,
                    "emulator-5556",
                    lease_id=renewed.lease_id if by_id else None,
                    owner="one",
                    prefer_builtin=True,
                )
        # Canonical 60s record MUST survive the failed legacy unlink!
        assert ord_canon.is_file()
        assert json.loads(ord_canon.read_text(encoding="utf-8"))["ttl_seconds"] == 60
        clock[0] = clock[0] + timedelta(seconds=90)
        assert list_simlock_leases(paths_ord) == ()
        granted = acquire_simlock_lease(
            paths_ord, "emulator-5556", owner="two", ttl_seconds=60, prefer_builtin=True
        )
        assert granted.active is True and granted.owner == "two"
        assert not ord_legacy.exists()

    # 5. CR R37 #2: Even when a second release attempt sees ONLY the canonical copy (after attempt 1
    #    unlinked the alternate copy and failed `_fsync_dir_strict`), strict dir-sync MUST still run
    #    and abort BEFORE unlinking `canonical_file`!
    clock[0] = datetime(2026, 6, 1, 22, 0, 0, tzinfo=UTC)
    paths_retry = SimboxPaths(home=tmp_path / "r37-release-dirsync-retry")
    retry_init = acquire_simlock_lease(
        paths_retry, "emulator-5568", owner="one", ttl_seconds=600, prefer_builtin=True
    )
    retry_canon = paths_retry.home / "interop" / "leases" / "emulator-5568.json"
    retry_legacy = retry_canon.with_name("legacy-retry-copy.json")
    retry_canon.rename(retry_legacy)
    with monkeypatch.context() as mp:
        mp.setattr(
            Path,
            "unlink",
            lambda p, *a, **kw: (
                (_ for _ in ()).throw(OSError(errno.EIO, "skip alt cleanup"))
                if p == retry_legacy
                else real_unlink(p, *a, **kw)
            ),
        )
        retry_renewed = acquire_simlock_lease(
            paths_retry,
            "emulator-5568",
            owner="one",
            ttl_seconds=60,
            reentrant=True,
            prefer_builtin=True,
        )
    assert retry_renewed.lease_id == retry_init.lease_id
    assert retry_canon.is_file() and retry_legacy.is_file()
    with monkeypatch.context() as mp:
        mp.setattr(
            interop_mod,
            "_fsync_dir_strict",
            lambda d: (_ for _ in ()).throw(OSError(errno.EIO, "release dir sync eio")),
        )
        # Attempt 1: unlinks `retry_legacy`, then fails `_fsync_dir_strict` -> canonical survives!
        with pytest.raises(OSError, match="release dir sync eio"):
            release_simlock_lease(
                paths_retry,
                "emulator-5568",
                lease_id=retry_renewed.lease_id,
                owner="one",
                prefer_builtin=True,
            )
        assert not retry_legacy.exists()
        assert retry_canon.is_file()
        # Attempt 2: scans ONLY `retry_canon`, MUST still run `_fsync_dir_strict` and abort!
        with pytest.raises(OSError, match="release dir sync eio"):
            release_simlock_lease(
                paths_retry,
                "emulator-5568",
                lease_id=retry_renewed.lease_id,
                owner="one",
                prefer_builtin=True,
            )
        assert retry_canon.is_file()
    # Attempt 3: once dir sync recovers, release succeeds and removes canonical.
    rel_ok = release_simlock_lease(
        paths_retry,
        "emulator-5568",
        lease_id=retry_renewed.lease_id,
        owner="one",
        prefer_builtin=True,
    )
    assert rel_ok["ok"] is True and rel_ok["released"] is True
    assert not retry_canon.exists()

    # 6. CR R37 #5: In-flight cooling barrier blocks new simlock grants even after lease TTL
    #    expiry, permits strict `expected_lease_id` renewal while active, still fails expired
    #    strict renewals with the expired-lease error, and unblocks immediately on release.
    clock[0] = datetime(2026, 6, 1, 22, 0, 0, tzinfo=UTC)
    paths_bar = SimboxPaths(home=tmp_path / "r37-cooling-barrier")
    bar_uuid = "22222222-aaaa-4bbb-8ccc-222222222222"
    bar_lease = acquire_simlock_lease(
        paths_bar,
        bar_uuid,
        owner="simbox-cool-bar",
        ttl_seconds=60,
        reentrant=True,
        process_scoped=True,
        prefer_builtin=True,
    )
    barrier = interop_mod.acquire_simlock_cooling_barrier(paths_bar, (bar_uuid,))
    try:
        assert interop_mod.find_held_simlock_cooling_barriers(paths_bar, (bar_uuid,))
        # Active strict renewal of the cooling guard itself is permitted while barrier is held.
        renewed_bar = acquire_simlock_lease(
            paths_bar,
            bar_uuid,
            owner="simbox-cool-bar",
            ttl_seconds=60,
            reentrant=True,
            process_scoped=True,
            prefer_builtin=True,
            expected_lease_id=bar_lease.lease_id,
        )
        assert renewed_bar.lease_id == bar_lease.lease_id
        # Advance clock past guard TTL while barrier remains held.
        clock[0] = clock[0] + timedelta(seconds=120)
        with pytest.raises(FabricError, match="expected active lease is no longer held"):
            acquire_simlock_lease(
                paths_bar,
                bar_uuid,
                owner="simbox-cool-bar",
                ttl_seconds=60,
                reentrant=True,
                process_scoped=True,
                prefer_builtin=True,
                expected_lease_id=bar_lease.lease_id,
            )
        with pytest.raises(FabricError, match="in-flight cooling stop"):
            acquire_simlock_lease(
                paths_bar,
                bar_uuid,
                owner="other-owner",
                ttl_seconds=60,
                prefer_builtin=True,
            )
    finally:
        barrier.release()
    assert not interop_mod.find_held_simlock_cooling_barriers(paths_bar, (bar_uuid,))
    granted_after = acquire_simlock_lease(
        paths_bar, bar_uuid, owner="other-owner", ttl_seconds=60, prefer_builtin=True
    )
    assert granted_after.active is True and granted_after.owner == "other-owner"

    # 7. CR R38 #1: Cooling barrier filename preserves slug case (`.inflight-cool-<slug>.lock`):
    #    - On case-sensitive volumes, `Pixel9` and `pixel9` remain independent barriers.
    #    - When `Pixel9` and `pixel9` resolve to the same lease entry (simulated case-insensitive
    #      reclaim), `pixel9` is refused while `Pixel9`'s barrier is held even after expiry, and
    #      succeeds once `Pixel9`'s barrier is released!
    clock[0] = datetime(2026, 6, 1, 22, 0, 0, tzinfo=UTC)
    paths_ci = SimboxPaths(home=tmp_path / "r38-case-barrier")
    ci_dir = paths_ci.home / "interop" / "leases"
    assert interop_mod._cooling_barrier_path(ci_dir, "Pixel9").name == ".inflight-cool-Pixel9.lock"
    assert interop_mod._cooling_barrier_path(ci_dir, "pixel9").name == ".inflight-cool-pixel9.lock"
    ci_guard = acquire_simlock_lease(
        paths_ci,
        "Pixel9",
        owner="simbox-cool-ci",
        ttl_seconds=60,
        reentrant=True,
        process_scoped=True,
        prefer_builtin=True,
    )
    ci_barrier = interop_mod.acquire_simlock_cooling_barrier(
        paths_ci,
        ("Pixel9",),
        op_id="wpop-ci",
        lease_ids={"Pixel9": ci_guard.lease_id},
        expected_owner="simbox-cool-ci",
    )
    try:
        # Case-sensitive independence control: distinct `pixel9` succeeds while `Pixel9` is barred
        # when the two paths do NOT alias the same lease file!
        if not interop_mod._is_same_directory_entry_spelling(
            ci_dir / "Pixel9.json", ci_dir / "pixel9.json"
        ):
            indep = acquire_simlock_lease(
                paths_ci, "pixel9", owner="indep-owner", ttl_seconds=60, prefer_builtin=True
            )
            assert indep.active is True
            release_simlock_lease(
                paths_ci,
                "pixel9",
                lease_id=indep.lease_id,
                owner="indep-owner",
                prefer_builtin=True,
            )
        # Simulated case-insensitive volume: `pixel9.json` aliases expired `Pixel9.json`!
        clock[0] = clock[0] + timedelta(seconds=120)
        pixel_upper = ci_dir / "Pixel9.json"
        pixel_lower = ci_dir / "pixel9.json"
        real_same_spelling = interop_mod._is_same_directory_entry_spelling
        real_read_status = interop_mod._read_lease_file_status
        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod,
                "_read_lease_file_status",
                lambda p, now: (
                    real_read_status(pixel_upper, now)
                    if p == pixel_lower
                    else real_read_status(p, now)
                ),
            )
            mp.setattr(
                interop_mod,
                "_is_same_directory_entry_spelling",
                lambda a, b: (
                    True if {a, b} == {pixel_upper, pixel_lower} else real_same_spelling(a, b)
                ),
            )
            with pytest.raises(FabricError, match="in-flight cooling stop"):
                acquire_simlock_lease(
                    paths_ci, "pixel9", owner="reclaim-owner", ttl_seconds=60, prefer_builtin=True
                )
            # CR R39 #5: Release the barrier while the case-insensitive lookup simulation is STILL
            # active so the retry proves it reclaims the expired `Pixel9` record once unlocked!
            ci_barrier.release()
            reclaimed_ok = acquire_simlock_lease(
                paths_ci, "pixel9", owner="reclaim-owner", ttl_seconds=60, prefer_builtin=True
            )
            assert reclaimed_ok.active is True and reclaimed_ok.owner == "reclaim-owner"
    finally:
        ci_barrier.release()

    # 8. CR R38 #2: Retry after an earlier alternate-unlink + dir-sync failure MUST still sync
    #    `leases_dir` before renaming the replacement lease into place!
    clock[0] = datetime(2026, 6, 1, 22, 0, 0, tzinfo=UTC)
    paths_pub = SimboxPaths(home=tmp_path / "r38-publish-retry-sync")
    pub_init = acquire_simlock_lease(
        paths_pub, "emulator-5570", owner="old-pub", ttl_seconds=60, prefer_builtin=True
    )
    pub_dir = paths_pub.home / "interop" / "leases"
    pub_canon = pub_dir / "emulator-5570.json"
    pub_alt = pub_dir / "legacy-pub-copy.json"
    pub_canon.rename(pub_alt)
    # Also write an expired canonical record with the same old ID so attempt 2 still replaces it.
    pub_canon.write_text(pub_alt.read_text(encoding="utf-8"), encoding="utf-8")
    os.chmod(pub_canon, 0o600)
    clock[0] = clock[0] + timedelta(seconds=120)
    writes_seen = [0]

    def _count_pub_writes(path: Path, payload: Any, *, mode: int = 0o600) -> None:
        if path == pub_canon:
            writes_seen[0] += 1
        real_atomic_write_json(path, payload, mode=mode)

    with monkeypatch.context() as mp:
        mp.setattr(interop_mod, "atomic_write_json", _count_pub_writes)
        mp.setattr(
            interop_mod,
            "_fsync_dir_strict",
            lambda d: (_ for _ in ()).throw(OSError(errno.EIO, "publish dir sync eio")),
        )
        # Attempt 1: unlinks `pub_alt`, fails dir-sync (and tombstone dir-sync) -> aborts pre-write!
        with pytest.raises(FabricError, match="Failed to retire superseded simlock lease"):
            acquire_simlock_lease(
                paths_pub, "emulator-5570", owner="new-pub", ttl_seconds=60, prefer_builtin=True
            )
        assert not pub_alt.exists()
        assert writes_seen[0] == 0
        # Attempt 2: scans ONLY `pub_canon` (no alt unlinked), MUST still run `_fsync_dir_strict`
        # and raise FabricError BEFORE `atomic_write_json`!
        with pytest.raises(FabricError, match="Failed to sync simlock leases directory"):
            acquire_simlock_lease(
                paths_pub, "emulator-5570", owner="new-pub", ttl_seconds=60, prefer_builtin=True
            )
        assert writes_seen[0] == 0
    # Attempt 3: once dir-sync recovers, publish succeeds!
    pub_new = acquire_simlock_lease(
        paths_pub, "emulator-5570", owner="new-pub", ttl_seconds=60, prefer_builtin=True
    )
    assert pub_new.lease_id != pub_init.lease_id and pub_new.active is True

    # 9. CR R38 #3: Verified fallback release under unrelated-file EIO honors `force=True` on
    #    successful retirement (breaking the cooling barrier), while keeping the barrier held on
    #    non-force fallback and on failed retirement!
    clock[0] = datetime(2026, 6, 1, 22, 0, 0, tzinfo=UTC)
    paths_fb = SimboxPaths(home=tmp_path / "r38-fallback-force-barrier")
    fb_uuid = "33333333-aaaa-4bbb-8ccc-333333333333"
    fb_dir = paths_fb.home / "interop" / "leases"
    fb_unrel = fb_dir / "unrelated-fb-eio.json"

    # (9a) Non-force fallback release retires guard but keeps cooling barrier held.
    fb_g1 = acquire_simlock_lease(
        paths_fb,
        fb_uuid,
        owner="simbox-cool-fb1",
        ttl_seconds=300,
        reentrant=True,
        process_scoped=True,
        prefer_builtin=True,
    )
    fb_unrel.write_text('{"lease_id":"lease-other"}', encoding="utf-8")
    os.chmod(fb_unrel, 0o600)
    fb_b1 = interop_mod.acquire_simlock_cooling_barrier(
        paths_fb,
        (fb_uuid,),
        op_id="wpop-fb1",
        lease_ids={fb_uuid: fb_g1.lease_id},
        expected_owner="simbox-cool-fb1",
    )
    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod,
                "read_bounded_regular_bytes",
                lambda p, m: (
                    (_ for _ in ()).throw(OSError(errno.EIO, "fb unrel eio"))
                    if p == fb_unrel
                    else real_read_bytes(p, m)
                ),
            )
            rel_nf = release_simlock_lease(
                paths_fb,
                fb_uuid,
                lease_id=fb_g1.lease_id,
                owner="simbox-cool-fb1",
                force=False,
                prefer_builtin=True,
            )
        assert rel_nf["released"] is True
        assert interop_mod.find_held_simlock_cooling_barriers(paths_fb, (fb_uuid,))
    finally:
        fb_b1.release()
    fb_unrel.unlink(missing_ok=True)

    # (9b) Force fallback release: keeps barrier held on retirement failure, breaks barrier on
    #      successful retirement so direct acquire succeeds once reads recover!
    fb_g2 = acquire_simlock_lease(
        paths_fb,
        fb_uuid,
        owner="simbox-cool-fb2",
        ttl_seconds=300,
        reentrant=True,
        process_scoped=True,
        prefer_builtin=True,
    )
    fb_b2 = interop_mod.acquire_simlock_cooling_barrier(
        paths_fb,
        (fb_uuid,),
        op_id="wpop-fb2",
        lease_ids={fb_uuid: fb_g2.lease_id},
        expected_owner="simbox-cool-fb2",
    )
    fb_unrel.write_text('{"lease_id":"lease-other"}', encoding="utf-8")
    os.chmod(fb_unrel, 0o600)
    try:
        # Failed intent persistence (dir-sync EIO before retirement) -> guard & barrier preserved!
        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod,
                "read_bounded_regular_bytes",
                lambda p, m: (
                    (_ for _ in ()).throw(OSError(errno.EIO, "fb unrel eio"))
                    if p == fb_unrel
                    else real_read_bytes(p, m)
                ),
            )
            mp.setattr(
                interop_mod,
                "_fsync_dir_strict",
                lambda d: (_ for _ in ()).throw(OSError(errno.EIO, "fb intent sync eio")),
            )
            with pytest.raises(
                FabricError, match=r"Failed to persist cooling barrier override intent.*preserved"
            ):
                release_simlock_lease(
                    paths_fb,
                    fb_uuid,
                    lease_id=fb_g2.lease_id,
                    owner="simbox-cool-fb2",
                    force=True,
                    prefer_builtin=True,
                )
        assert interop_mod.find_held_simlock_cooling_barriers(paths_fb, (fb_uuid,))
        # Failed tombstone retirement (dir-sync EIO after intent persisted) -> barrier remains held!
        real_strict_fb2 = interop_mod._fsync_dir_strict
        fb2_sync_calls = [0]

        def _fail_tombstone_sync_fb2(directory: Path) -> None:
            fb2_sync_calls[0] += 1
            if fb2_sync_calls[0] >= 2:
                raise OSError(errno.EIO, "fb sync eio")
            real_strict_fb2(directory)

        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod,
                "read_bounded_regular_bytes",
                lambda p, m: (
                    (_ for _ in ()).throw(OSError(errno.EIO, "fb unrel eio"))
                    if p == fb_unrel
                    else real_read_bytes(p, m)
                ),
            )
            mp.setattr(interop_mod, "_fsync_dir_strict", _fail_tombstone_sync_fb2)
            with pytest.raises(FabricError, match="Indeterminate fallback release"):
                release_simlock_lease(
                    paths_fb,
                    fb_uuid,
                    lease_id=fb_g2.lease_id,
                    owner="simbox-cool-fb2",
                    force=True,
                    prefer_builtin=True,
                )
        assert interop_mod.find_held_simlock_cooling_barriers(paths_fb, (fb_uuid,))
        # Successful forced fallback retirement -> breaks cooling barrier!
        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod,
                "read_bounded_regular_bytes",
                lambda p, m: (
                    (_ for _ in ()).throw(OSError(errno.EIO, "fb unrel eio"))
                    if p == fb_unrel
                    else real_read_bytes(p, m)
                ),
            )
            rel_f = release_simlock_lease(
                paths_fb,
                fb_uuid,
                lease_id=fb_g2.lease_id,
                owner="simbox-cool-fb2",
                force=True,
                prefer_builtin=True,
            )
        assert rel_f["released"] is True
        assert rel_f.get("cooling_barrier_overridden") is True
        fb_unrel.unlink(missing_ok=True)
        assert not interop_mod.find_held_simlock_cooling_barriers(paths_fb, (fb_uuid,))
        takeover = acquire_simlock_lease(
            paths_fb, fb_uuid, owner="racer-after-force", ttl_seconds=60, prefer_builtin=True
        )
        assert takeover.active is True and takeover.owner == "racer-after-force"
    finally:
        fb_b2.release()

    # 10. CR R39 #1: Forced release (both normal and verified-fallback) MUST raise a clear
    #     FabricError reporting lease release + barrier override failure if writing the override
    #     marker fails, while keeping the barrier blocking acquisition!
    clock[0] = datetime(2026, 6, 1, 22, 0, 0, tzinfo=UTC)
    paths_ov = SimboxPaths(home=tmp_path / "r39-force-override-fail")
    ov_uuid = "66666666-aaaa-4bbb-8ccc-666666666666"
    ov_g = acquire_simlock_lease(
        paths_ov,
        ov_uuid,
        owner="simbox-cool-ov",
        ttl_seconds=300,
        reentrant=True,
        process_scoped=True,
        prefer_builtin=True,
    )
    ov_b = interop_mod.acquire_simlock_cooling_barrier(
        paths_ov,
        (ov_uuid,),
        op_id="wpop-ov",
        lease_ids={ov_uuid: ov_g.lease_id},
        expected_owner="simbox-cool-ov",
    )
    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod,
                "_write_cooling_barrier_broken_locked",
                lambda d, lid: (_ for _ in ()).throw(OSError(errno.EIO, "marker write eio")),
            )
            with pytest.raises(
                FabricError,
                match=r"Released simlock lease.*failed to override active cooling barrier",
            ):
                release_simlock_lease(
                    paths_ov,
                    ov_uuid,
                    lease_id=ov_g.lease_id,
                    owner="simbox-cool-ov",
                    force=True,
                    prefer_builtin=True,
                )
        # Lease was released, but barrier STILL blocks acquisition!
        assert list_simlock_leases(paths_ov) == ()
        assert interop_mod.find_held_simlock_cooling_barriers(paths_ov, (ov_uuid,))
        with pytest.raises(FabricError, match="in-flight cooling stop"):
            acquire_simlock_lease(
                paths_ov, ov_uuid, owner="blocked-racer", ttl_seconds=60, prefer_builtin=True
            )
    finally:
        ov_b.release()

    # (10a) CR R40 nitpick: Marker-write failure during VERIFIED FALLBACK release (unrelated `.json`
    #       returning EIO during the scan) MUST also report lease retirement + barrier override
    #       failure, keep the barrier blocking after reads recover, and allow retry after recovery!
    fb_ov_uuid = "66666666-dddd-4bbb-8ccc-666666666666"
    fb_ov_dir = paths_ov.home / "interop" / "leases"
    fb_ov_unrel = fb_ov_dir / "zzzz-fallback-override-unrel.json"
    fb_ov_g = acquire_simlock_lease(
        paths_ov,
        fb_ov_uuid,
        owner="simbox-cool-fbov",
        ttl_seconds=300,
        reentrant=True,
        process_scoped=True,
        prefer_builtin=True,
    )
    fb_ov_b = interop_mod.acquire_simlock_cooling_barrier(
        paths_ov,
        (fb_ov_uuid,),
        op_id="wpop-fbov",
        lease_ids={fb_ov_uuid: fb_ov_g.lease_id},
        expected_owner="simbox-cool-fbov",
    )
    fb_ov_unrel.write_text('{"lease_id":"lease-other"}', encoding="utf-8")
    os.chmod(fb_ov_unrel, 0o600)
    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod,
                "read_bounded_regular_bytes",
                lambda p, m: (
                    (_ for _ in ()).throw(OSError(errno.EIO, "fbov unrel eio"))
                    if p == fb_ov_unrel
                    else real_read_bytes(p, m)
                ),
            )
            mp.setattr(
                interop_mod,
                "_write_cooling_barrier_broken_locked",
                lambda d, lid: (_ for _ in ()).throw(OSError(errno.EIO, "fbov marker eio")),
            )
            with pytest.raises(
                FabricError,
                match=r"Released simlock lease.*failed to override active cooling barrier",
            ):
                release_simlock_lease(
                    paths_ov,
                    fb_ov_uuid,
                    lease_id=fb_ov_g.lease_id,
                    owner="simbox-cool-fbov",
                    force=True,
                    prefer_builtin=True,
                )
        # Restore reads: lease is retired, barrier STILL blocks acquisition!
        fb_ov_unrel.unlink(missing_ok=True)
        assert list_simlock_leases(paths_ov) == ()
        assert interop_mod.find_held_simlock_cooling_barriers(paths_ov, (fb_ov_uuid,))
        with pytest.raises(FabricError, match="in-flight cooling stop"):
            acquire_simlock_lease(
                paths_ov,
                fb_ov_uuid,
                owner="blocked-after-fbov",
                ttl_seconds=60,
                prefer_builtin=True,
            )
        # Retry while unrelated record still fails (fallback retry path) completes override!
        fb_ov_unrel.write_text('{"lease_id":"lease-other"}', encoding="utf-8")
        os.chmod(fb_ov_unrel, 0o600)
        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod,
                "read_bounded_regular_bytes",
                lambda p, m: (
                    (_ for _ in ()).throw(OSError(errno.EIO, "fbov unrel eio"))
                    if p == fb_ov_unrel
                    else real_read_bytes(p, m)
                ),
            )
            retried_fb = release_simlock_lease(
                paths_ov,
                fb_ov_uuid,
                lease_id=fb_ov_g.lease_id,
                owner="simbox-cool-fbov",
                force=True,
                prefer_builtin=True,
            )
        assert retried_fb["released"] is True
        assert retried_fb.get("cooling_barrier_overridden") is True
        fb_ov_unrel.unlink(missing_ok=True)
        assert not interop_mod.find_held_simlock_cooling_barriers(paths_ov, (fb_ov_uuid,))
    finally:
        fb_ov_unrel.unlink(missing_ok=True)
        fb_ov_b.release()

    # (10b) Post-creation `os.fsync` EIO on the force-override marker MUST roll back the newly
    #       created marker so the barrier remains active (confirmed), AND persistent dir-sync EIO
    #       during rollback MUST report an indeterminate override outcome!
    ov2_uuid = "66666666-bbbb-4bbb-8ccc-666666666666"
    ov2_g = acquire_simlock_lease(
        paths_ov,
        ov2_uuid,
        owner="simbox-cool-ov2",
        ttl_seconds=300,
        reentrant=True,
        process_scoped=True,
        prefer_builtin=True,
    )
    ov2_marker = interop_mod._cooling_barrier_broken_path(
        paths_ov.home / "interop" / "leases", ov2_g.lease_id
    )
    real_os_fsync = interop_mod.os.fsync

    def _fail_marker_fsync(fd: int) -> None:
        if ov2_marker.exists() and os.path.samestat(ov2_marker.stat(), os.fstat(fd)):
            raise OSError(errno.EIO, "sync marker eio")
        real_os_fsync(fd)

    ov2_b = interop_mod.acquire_simlock_cooling_barrier(
        paths_ov,
        (ov2_uuid,),
        op_id="wpop-ov2",
        lease_ids={ov2_uuid: ov2_g.lease_id},
        expected_owner="simbox-cool-ov2",
    )
    try:
        with monkeypatch.context() as mp:
            mp.setattr(interop_mod.os, "fsync", _fail_marker_fsync)
            with pytest.raises(
                FabricError,
                match=r"Released simlock lease.*failed to override active cooling barrier",
            ):
                release_simlock_lease(
                    paths_ov,
                    ov2_uuid,
                    lease_id=ov2_g.lease_id,
                    owner="simbox-cool-ov2",
                    force=True,
                    prefer_builtin=True,
                )
        assert not ov2_marker.exists()
        assert interop_mod.find_held_simlock_cooling_barriers(paths_ov, (ov2_uuid,))
        with pytest.raises(FabricError, match="in-flight cooling stop"):
            acquire_simlock_lease(
                paths_ov,
                ov2_uuid,
                owner="blocked-after-fsync-eio",
                ttl_seconds=60,
                prefer_builtin=True,
            )
    finally:
        ov2_b.release()

    # (10c) Persistent dir-sync EIO during marker create + rollback reports indeterminate outcome!
    ov3_uuid = "66666666-cccc-4bbb-8ccc-666666666666"
    ov3_g = acquire_simlock_lease(
        paths_ov,
        ov3_uuid,
        owner="simbox-cool-ov3",
        ttl_seconds=300,
        reentrant=True,
        process_scoped=True,
        prefer_builtin=True,
    )
    ov3_marker = interop_mod._cooling_barrier_broken_path(
        paths_ov.home / "interop" / "leases", ov3_g.lease_id
    )
    ov3_b = interop_mod.acquire_simlock_cooling_barrier(
        paths_ov,
        (ov3_uuid,),
        op_id="wpop-ov3",
        lease_ids={ov3_uuid: ov3_g.lease_id},
        expected_owner="simbox-cool-ov3",
    )
    try:
        real_strict = interop_mod._fsync_dir_strict
        fail_started = [False]

        def _fail_marker_dir_sync(directory: Path) -> None:
            if fail_started[0] or ov3_marker.exists():
                fail_started[0] = True
                raise OSError(errno.EIO, "persistent marker dir sync eio")
            real_strict(directory)

        with monkeypatch.context() as mp:
            mp.setattr(interop_mod, "_fsync_dir_strict", _fail_marker_dir_sync)
            with pytest.raises(
                FabricError,
                match=r"Released simlock lease.*cooling barrier override outcome is indeterminate",
            ):
                release_simlock_lease(
                    paths_ov,
                    ov3_uuid,
                    lease_id=ov3_g.lease_id,
                    owner="simbox-cool-ov3",
                    force=True,
                    prefer_builtin=True,
                )
        assert not ov3_marker.exists()
        assert interop_mod.find_held_simlock_cooling_barriers(paths_ov, (ov3_uuid,))
    finally:
        ov3_b.release()

    # 11. CR R39 #2: Built-in TTL starts AFTER retirement + strict dir sync, and a lease that
    #     expires during write/cleanup is never returned as active!
    clock[0] = datetime(2026, 6, 1, 22, 0, 0, tzinfo=UTC)
    paths_ttl = SimboxPaths(home=tmp_path / "r39-builtin-ttl-pub")
    ttl_res = "emulator-5572"
    # (11a) Slow pre-publish `_fsync_dir_strict` advancing clock by 6s on a 5s TTL MUST still grant
    #       a full 5s lease starting AFTER the sync completes!
    real_fsync_strict_ttl = interop_mod._fsync_dir_strict
    advanced_sync = [False]

    def _slow_prepublish_sync(directory: Path) -> None:
        real_fsync_strict_ttl(directory)
        if not advanced_sync[0]:
            advanced_sync[0] = True
            clock[0] = clock[0] + timedelta(seconds=6)

    with monkeypatch.context() as mp:
        mp.setattr(interop_mod, "_fsync_dir_strict", _slow_prepublish_sync)
        ttl_ok = acquire_simlock_lease(
            paths_ttl, ttl_res, owner="ttl-owner", ttl_seconds=5, prefer_builtin=True
        )
    assert advanced_sync[0] is True
    assert ttl_ok.active is True
    assert [le.lease_id for le in list_simlock_leases(paths_ttl)] == [ttl_ok.lease_id]
    release_simlock_lease(
        paths_ttl, ttl_res, lease_id=ttl_ok.lease_id, owner="ttl-owner", prefer_builtin=True
    )

    # (11b) If write/cleanup takes longer than TTL (clock advances past deadline during write),
    #       `acquire_simlock_lease` MUST refuse to return an already-expired lease!
    def _slow_write_past_ttl(path: Path, payload: Any, *, mode: int = 0o600) -> None:
        real_atomic_write_json(path, payload, mode=mode)
        clock[0] = clock[0] + timedelta(seconds=10)

    with monkeypatch.context() as mp:
        mp.setattr(interop_mod, "atomic_write_json", _slow_write_past_ttl)
        with pytest.raises(FabricError, match="expired before publication completed"):
            acquire_simlock_lease(
                paths_ttl, ttl_res, owner="ttl-owner-slow", ttl_seconds=5, prefer_builtin=True
            )
    assert list_simlock_leases(paths_ttl) == ()


def test_simlock_round40_nonblocking_override_retry_metadata_and_renewal_rollback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify CR R40 fixes for FIFO markers, override retry, unreadable metadata, and renewal."""
    import errno
    import fcntl

    import simbox.fabric.interop as interop_mod

    clock = [datetime(2026, 6, 2, 12, 0, 0, tzinfo=UTC)]

    class _ClockDatetime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return clock[0] if tz is None else clock[0].astimezone(tz)

    monkeypatch.setattr(interop_mod, "datetime", _ClockDatetime)

    # 1. CR R40 #1: Existing FIFO marker (with no reader) is rejected immediately via O_NONBLOCK
    #    without hanging, while an existing regular marker file continues to work.
    fifo_dir = tmp_path / "r40-fifo"
    fifo_dir.mkdir(parents=True)
    if hasattr(os, "mkfifo"):
        marker = interop_mod._cooling_barrier_broken_path(fifo_dir, "lease-fifo-1")
        os.mkfifo(marker)
        src_dir = str(Path(interop_mod.__file__).parents[2])
        child_script = (
            "from pathlib import Path\n"
            "import sys\n"
            "sys.path.insert(0, sys.argv[1])\n"
            "from simbox.fabric import interop\n"
            "try:\n"
            "    interop._write_cooling_barrier_broken_locked(Path(sys.argv[2]), 'lease-fifo-1')\n"
            "except OSError:\n"
            "    sys.exit(0)\n"
            "sys.exit(1)\n"
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-c", child_script, src_dir, str(fifo_dir)],
            timeout=3,
            check=False,
        )
        assert proc.returncode == 0
        assert marker.is_fifo()
        marker.unlink()
        marker.touch()
        interop_mod._write_cooling_barrier_broken_locked(fifo_dir, "lease-fifo-1")
        assert marker.is_file()
        assert stat.S_IMODE(marker.stat().st_mode) == 0o600

        tomb_fifo = interop_mod._released_tombstone_path(fifo_dir, "lease-fifo-tomb")
        os.mkfifo(tomb_fifo)
        with pytest.raises(OSError, match=r".+") as tomb_exc:
            interop_mod._write_released_tombstone_locked(fifo_dir, "lease-fifo-tomb")
        assert tomb_exc.value.errno in (errno.ENXIO, errno.EINVAL)
        assert tomb_fifo.is_fifo()
        tomb_fifo.unlink()

    # 2. CR R40 #2: Retryable forced barrier override tied to retired lease ID + exact barrier
    #    instance (works in-process and cross-process, leaves force=False and replacement barriers
    #    untouched).
    paths_retry = SimboxPaths(home=tmp_path / "r40-retry")
    retry_res = "77777777-aaaa-4bbb-8ccc-777777777777"
    g1 = acquire_simlock_lease(
        paths_retry, retry_res, owner="alice", ttl_seconds=300, prefer_builtin=True
    )
    real_os_open = os.open

    def _fail_broken_marker_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        if flags & os.O_CREAT and ".cool-barrier-broken-" in str(path):
            raise OSError(errno.EIO, "marker create eio")
        return real_os_open(path, flags, *args, **kwargs)

    with interop_mod.acquire_simlock_cooling_barrier(
        paths_retry,
        (retry_res,),
        op_id="op-r40-1",
        lease_ids={retry_res: g1.lease_id},
        expected_owner="alice",
    ):
        with monkeypatch.context() as mp:
            mp.setattr(os, "open", _fail_broken_marker_open)
            with pytest.raises(FabricError, match="failed to override active cooling barrier"):
                release_simlock_lease(
                    paths_retry,
                    retry_res,
                    lease_id=g1.lease_id,
                    owner="alice",
                    force=True,
                    prefer_builtin=True,
                )
        assert list_simlock_leases(paths_retry) == ()
        assert interop_mod.find_held_simlock_cooling_barriers(paths_retry, (retry_res,))
        # Non-force retry MUST NOT override the barrier.
        non_force = release_simlock_lease(
            paths_retry,
            retry_res,
            lease_id=g1.lease_id,
            owner="alice",
            force=False,
            prefer_builtin=True,
        )
        assert non_force["released"] is False
        assert interop_mod.find_held_simlock_cooling_barriers(paths_retry, (retry_res,))
        # Disk-authoritative retry matches exact barrier instance and completes override!
        retried = release_simlock_lease(
            paths_retry,
            retry_res,
            lease_id=g1.lease_id,
            owner="alice",
            force=True,
            prefer_builtin=True,
        )
        assert retried["released"] is True
        assert retried.get("cooling_barrier_overridden") is True
        assert not interop_mod.find_held_simlock_cooling_barriers(paths_retry, (retry_res,))
        after = acquire_simlock_lease(
            paths_retry, retry_res, owner="bob", ttl_seconds=60, prefer_builtin=True
        )
        assert after.active is True and after.owner == "bob"
        release_simlock_lease(
            paths_retry, retry_res, lease_id=after.lease_id, owner="bob", prefer_builtin=True
        )

    # (2b) Replacement barrier (even reusing the same lease_id under a new op_id, or with a
    #      leftover disk retry file from a crashed prior barrier) MUST NOT be overridden!
    paths_rep = SimboxPaths(home=tmp_path / "r40-retry-replacement")
    g2 = acquire_simlock_lease(
        paths_rep, retry_res, owner="alice", ttl_seconds=300, prefer_builtin=True
    )
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_rep,
        (retry_res,),
        op_id="op-r40-old",
        lease_ids={retry_res: g2.lease_id},
        expected_owner="alice",
    ):
        with monkeypatch.context() as mp:
            mp.setattr(os, "open", _fail_broken_marker_open)
            with pytest.raises(FabricError, match="failed to override active cooling barrier"):
                release_simlock_lease(
                    paths_rep,
                    retry_res,
                    lease_id=g2.lease_id,
                    owner="alice",
                    force=True,
                    prefer_builtin=True,
                )
        retry_path = interop_mod._pending_barrier_override_path(
            paths_rep.home / "interop" / "leases", g2.lease_id
        )
        saved_retry_bytes = retry_path.read_bytes()
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_rep,
        (retry_res,),
        op_id="op-r40-new",
        lease_ids={retry_res: g2.lease_id},
    ):
        # Even if a crashed prior barrier left its retry file behind on disk, token/op mismatch
        # MUST refuse to lift the replacement barrier!
        retry_path.write_bytes(saved_retry_bytes)
        stale_res = release_simlock_lease(
            paths_rep,
            retry_res,
            lease_id=g2.lease_id,
            owner="alice",
            force=True,
            prefer_builtin=True,
        )
        assert stale_res["released"] is False
        assert not stale_res.get("cooling_barrier_overridden")
        assert interop_mod.find_held_simlock_cooling_barriers(paths_rep, (retry_res,))

    # 3. CR R40 #3: Unreadable / missing held-barrier metadata reports indeterminate override while
    #    readable nonmatching barrier metadata is left untouched without error.
    for idx, payload_bytes in enumerate(
        (b"not-json", b"{}", b'{"op_id":"op-foreign","lease_id":"lease-other"}')
    ):
        paths_meta = SimboxPaths(home=tmp_path / f"r40-meta-{idx}")
        meta_guard = acquire_simlock_lease(
            paths_meta, retry_res, owner="alice", ttl_seconds=300, prefer_builtin=True
        )
        b_path = interop_mod._cooling_barrier_path(
            paths_meta.home / "interop" / "leases",
            interop_mod.canonical_simlock_resource_key(retry_res),
        )
        b_path.write_bytes(payload_bytes)
        with b_path.open("rb") as stream:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                if b"lease-other" in payload_bytes:
                    rel_ok = release_simlock_lease(
                        paths_meta,
                        retry_res,
                        lease_id=meta_guard.lease_id,
                        owner="alice",
                        force=True,
                        prefer_builtin=True,
                    )
                    assert rel_ok["released"] is True
                    assert not rel_ok.get("cooling_barrier_overridden")
                    assert interop_mod.find_held_simlock_cooling_barriers(paths_meta, (retry_res,))
                    with pytest.raises(FabricError, match="in-flight cooling stop"):
                        acquire_simlock_lease(
                            paths_meta, retry_res, owner="bob", ttl_seconds=60, prefer_builtin=True
                        )
                else:
                    # CR R42 #1: Unreadable/missing barrier identity MUST fail BEFORE retiring the
                    # guard lease, leaving both the active guard and the barrier in place!
                    with pytest.raises(FabricError, match="indeterminate"):
                        release_simlock_lease(
                            paths_meta,
                            retry_res,
                            lease_id=meta_guard.lease_id,
                            owner="alice",
                            force=True,
                            prefer_builtin=True,
                        )
                    assert [le.lease_id for le in list_simlock_leases(paths_meta)] == [
                        meta_guard.lease_id
                    ]
                    assert interop_mod.find_held_simlock_cooling_barriers(paths_meta, (retry_res,))
                    with pytest.raises(FabricError, match="already leased by 'alice'"):
                        acquire_simlock_lease(
                            paths_meta, retry_res, owner="bob", ttl_seconds=60, prefer_builtin=True
                        )
            finally:
                fcntl.flock(stream, fcntl.LOCK_UN)

    # 4. CR R40 #4: Preserve an active built-in lease (canonical OR legacy.json-only) when a
    #    renewal expires before publication completes, reject expired renewals when the prior lease
    #    also expired, and report indeterminate renewal when rollback cannot be confirmed.
    real_atomic = interop_mod.atomic_write_json

    for legacy_only in (False, True):
        for delay_sec in (1, 10, 610):
            clock[0] = datetime(2026, 6, 2, 12, 0, 0, tzinfo=UTC)
            paths_ren = SimboxPaths(home=tmp_path / f"r40-ren-{legacy_only}-{delay_sec}")
            orig = acquire_simlock_lease(
                paths_ren, retry_res, owner="alice", ttl_seconds=600, prefer_builtin=True
            )
            leases_dir = paths_ren.home / "interop" / "leases"
            if legacy_only:
                next(leases_dir.glob("*.json")).rename(leases_dir / "legacy.json")

            def _publish_with_delay(
                path: Path,
                payload: Any,
                *,
                mode: int = 0o600,
                _delay: int = delay_sec,
            ) -> None:
                real_atomic(path, payload, mode=mode)
                if isinstance(payload, dict) and payload.get("ttl_seconds") == 5:
                    clock[0] = clock[0] + timedelta(seconds=_delay)

            with monkeypatch.context() as mp:
                mp.setattr(interop_mod, "atomic_write_json", _publish_with_delay)
                if delay_sec < 5:
                    renewed = acquire_simlock_lease(
                        paths_ren,
                        retry_res,
                        owner="alice",
                        ttl_seconds=5,
                        reentrant=True,
                        expected_lease_id=orig.lease_id,
                        prefer_builtin=True,
                    )
                    assert renewed.lease_id == orig.lease_id and renewed.ttl_seconds == 5
                    continue
                with pytest.raises(FabricError, match="expired before publication completed"):
                    acquire_simlock_lease(
                        paths_ren,
                        retry_res,
                        owner="alice",
                        ttl_seconds=5,
                        reentrant=True,
                        expected_lease_id=orig.lease_id,
                        prefer_builtin=True,
                    )
            listed = list_simlock_leases(paths_ren)
            if delay_sec > 600:
                assert listed == ()
            else:
                assert [(le.lease_id, le.expires_at, le.owner) for le in listed] == [
                    (orig.lease_id, orig.expires_at, "alice")
                ]
                with pytest.raises(FabricError, match="already leased by 'alice'"):
                    acquire_simlock_lease(
                        paths_ren, retry_res, owner="bob", ttl_seconds=60, prefer_builtin=True
                    )

    # (4b) Rollback dir-sync failure reports indeterminate renewal!
    clock[0] = datetime(2026, 6, 2, 12, 0, 0, tzinfo=UTC)
    paths_indet = SimboxPaths(home=tmp_path / "r40-ren-indet")
    orig_indet = acquire_simlock_lease(
        paths_indet, retry_res, owner="alice", ttl_seconds=600, prefer_builtin=True
    )
    real_strict_r40 = interop_mod._fsync_dir_strict
    wrote_short = [False]

    def _publish_slow_then_fail_sync(path: Path, payload: Any, *, mode: int = 0o600) -> None:
        real_atomic(path, payload, mode=mode)
        if isinstance(payload, dict) and payload.get("ttl_seconds") == 5:
            wrote_short[0] = True
            clock[0] = clock[0] + timedelta(seconds=10)

    def _fail_rollback_dir_sync(directory: Path) -> None:
        if wrote_short[0]:
            raise OSError(errno.EIO, "rollback sync eio")
        real_strict_r40(directory)

    with monkeypatch.context() as mp:
        mp.setattr(interop_mod, "atomic_write_json", _publish_slow_then_fail_sync)
        mp.setattr(interop_mod, "_fsync_dir_strict", _fail_rollback_dir_sync)
        with pytest.raises(
            FabricError,
            match=r"Indeterminate built-in simlock lease renewal.*could not be confirmed",
        ):
            acquire_simlock_lease(
                paths_indet,
                retry_res,
                owner="alice",
                ttl_seconds=5,
                reentrant=True,
                expected_lease_id=orig_indet.lease_id,
                prefer_builtin=True,
            )


def _run_isolated_release_child(
    src_dir: str,
    home_dir: Path,
    resource: str,
    lease_id: str,
    *,
    owner: str = "alice",
) -> dict[str, Any]:
    """Run ``release_simlock_lease(..., force=True, prefer_builtin=True)`` in an isolated child."""
    script = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, sys.argv[1])\n"
        "from simbox.fabric.interop import release_simlock_lease\n"
        "from simbox.paths import SimboxPaths\n"
        "res = release_simlock_lease(\n"
        "    SimboxPaths(home=Path(sys.argv[2])),\n"
        "    sys.argv[3],\n"
        "    lease_id=sys.argv[4],\n"
        "    owner=sys.argv[5],\n"
        "    force=True,\n"
        "    prefer_builtin=True,\n"
        ")\n"
        "print(json.dumps(res))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-I", "-c", script, src_dir, str(home_dir), resource, lease_id, owner],
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    return dict(json.loads(proc.stdout.strip()))


def test_simlock_round41_intent_prepersist_hint_unsynced_marker_and_payload_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify CR R41/R42 fixes: retry hint, pre-persist intent, unsynced marker, size & proofs."""
    import errno

    import simbox.fabric.interop as interop_mod

    clock = [datetime(2026, 6, 3, 12, 0, 0, tzinfo=UTC)]

    class _ClockDatetime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            return clock[0] if tz is None else clock[0].astimezone(tz)

    monkeypatch.setattr(interop_mod, "datetime", _ClockDatetime)
    src_dir = str(Path(interop_mod.__file__).parents[2])

    # 1. CR R41 #1: Resource-wide forced release retiring lease-a and lease-z while the held
    #    barrier belongs to lease-z MUST recommend retrying lease-z (not lease-a).
    paths_hint = SimboxPaths(home=tmp_path / "r41-hint")
    res_serial = "emulator-5556"
    leases_hint = paths_hint.home / "interop" / "leases"
    leases_hint.mkdir(parents=True, exist_ok=True)
    now_iso = clock[0].isoformat().replace("+00:00", "Z")
    exp_iso = (clock[0] + timedelta(seconds=300)).isoformat().replace("+00:00", "Z")
    for fname, lid in (
        ("legacy-a.json", "lease-aaaaaaaaaaaa0001"),
        ("emulator-5556.json", "lease-zzzzzzzzzzzz0002"),
    ):
        (leases_hint / fname).write_text(
            json.dumps(
                {
                    "lease_id": lid,
                    "resource": res_serial,
                    "owner": "alice",
                    "acquired_at": now_iso,
                    "expires_at": exp_iso,
                    "ttl_seconds": 300,
                    "backend_mode": "builtin",
                    "active": True,
                    "expired": False,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(leases_hint / fname, 0o600)
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_hint,
        (res_serial,),
        op_id="op-r41-hint",
        lease_ids={res_serial: "lease-zzzzzzzzzzzz0002"},
    ):
        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod,
                "_write_cooling_barrier_broken_locked",
                lambda d, lid: (_ for _ in ()).throw(OSError(errno.EIO, "marker eio")),
            )
            with pytest.raises(FabricError) as hint_exc:
                release_simlock_lease(paths_hint, res_serial, force=True, prefer_builtin=True)
        assert "--lease-id lease-zzzzzzzzzzzz0002 --force" in (hint_exc.value.hint or "")
        assert "lease-aaaaaaaaaaaa0001" not in (hint_exc.value.hint or "")
        retried_z = release_simlock_lease(
            paths_hint,
            res_serial,
            lease_id="lease-zzzzzzzzzzzz0002",
            force=True,
            prefer_builtin=True,
        )
        assert retried_z["released"] is True and retried_z.get("cooling_barrier_overridden") is True

    # 2. CR R41 #2: Persist override intent BEFORE removing the guard:
    #    (2a) Intent persistence failure preserves the guard lease and barrier.
    #    (2b) Read-only storage RIGHT AFTER guard removal still lets a fresh process (cleared
    #         in-memory state) finish the override from the pre-persisted intent file!
    res_uuid = "88888888-aaaa-4bbb-8ccc-888888888888"
    paths_pre = SimboxPaths(home=tmp_path / "r41-prepersist")
    g_pre = acquire_simlock_lease(
        paths_pre, res_uuid, owner="alice", ttl_seconds=300, prefer_builtin=True
    )
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_pre,
        (res_uuid,),
        op_id="op-r41-pre",
        lease_ids={res_uuid: g_pre.lease_id},
        expected_owner="alice",
    ):
        real_atomic = interop_mod.atomic_write_json

        def _fail_intent_write(path: Path, payload: Any, *, mode: int = 0o600) -> None:
            if ".cool-barrier-retry-" in path.name:
                raise OSError(errno.EROFS, "read-only before guard removal")
            real_atomic(path, payload, mode=mode)

        with monkeypatch.context() as mp:
            mp.setattr(interop_mod, "atomic_write_json", _fail_intent_write)
            with pytest.raises(
                FabricError, match=r"Failed to persist cooling barrier override intent.*preserved"
            ):
                release_simlock_lease(
                    paths_pre,
                    res_uuid,
                    lease_id=g_pre.lease_id,
                    owner="alice",
                    force=True,
                    prefer_builtin=True,
                )
        # Guard lease MUST remain active and barrier held!
        assert [le.lease_id for le in list_simlock_leases(paths_pre)] == [g_pre.lease_id]
        assert interop_mod.find_held_simlock_cooling_barriers(paths_pre, (res_uuid,))

        # Now allow intent persist + guard removal, then simulate storage turning read-only for
        # BOTH marker opens AND any post-removal retry-file writes; recover from an isolated child!
        real_os_open = os.open
        pre_lease_file = (
            paths_pre.home
            / "interop"
            / "leases"
            / f"{interop_mod.canonical_simlock_resource_key(res_uuid)}.json"
        )

        def _fail_all_post_removal_writes(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            path_str = str(path)
            if ".cool-barrier-broken-" in path_str:
                raise OSError(errno.EROFS, "read-only after guard removal")
            if not pre_lease_file.exists() and ".cool-barrier-retry-" in path_str:
                raise OSError(errno.EROFS, "retry write blocked after guard removal")
            return real_os_open(path, flags, *args, **kwargs)

        def _fail_post_removal_retry_atomic(path: Path, payload: Any, *, mode: int = 0o600) -> None:
            if not pre_lease_file.exists() and ".cool-barrier-retry-" in path.name:
                raise OSError(errno.EROFS, "retry atomic write blocked after guard removal")
            real_atomic(path, payload, mode=mode)

        with monkeypatch.context() as mp:
            mp.setattr(os, "open", _fail_all_post_removal_writes)
            mp.setattr(interop_mod, "atomic_write_json", _fail_post_removal_retry_atomic)
            with pytest.raises(FabricError, match="failed to override active cooling barrier"):
                release_simlock_lease(
                    paths_pre,
                    res_uuid,
                    lease_id=g_pre.lease_id,
                    owner="alice",
                    force=True,
                    prefer_builtin=True,
                )
        assert list_simlock_leases(paths_pre) == ()
        assert interop_mod.find_held_simlock_cooling_barriers(paths_pre, (res_uuid,))
        # Run retry in a real separate isolated Python process while parent holds the barrier!
        done_pre = _run_isolated_release_child(src_dir, paths_pre.home, res_uuid, g_pre.lease_id)
        assert done_pre["released"] is True and done_pre.get("cooling_barrier_overridden") is True
        assert not interop_mod.find_held_simlock_cooling_barriers(paths_pre, (res_uuid,))

    # 3. CR R41 #3: When marker creation succeeds but sync AND rollback unlink both fail, the
    #    unsynced marker remains visible; retry MUST NOT discard the retry intent, MUST keep
    #    retrying durability if sync still fails, and MUST confirm durability once sync recovers!
    paths_unsync = SimboxPaths(home=tmp_path / "r41-unsynced-marker")
    g_un = acquire_simlock_lease(
        paths_unsync, res_uuid, owner="alice", ttl_seconds=300, prefer_builtin=True
    )
    un_dir = paths_unsync.home / "interop" / "leases"
    un_marker = interop_mod._cooling_barrier_broken_path(un_dir, g_un.lease_id)
    un_retry_file = interop_mod._pending_barrier_override_path(un_dir, g_un.lease_id)
    real_strict = interop_mod._fsync_dir_strict
    real_unlink = Path.unlink

    with interop_mod.acquire_simlock_cooling_barrier(
        paths_unsync,
        (res_uuid,),
        op_id="op-r41-unsync",
        lease_ids={res_uuid: g_un.lease_id},
        expected_owner="alice",
    ):

        def _fail_sync_once_marker_exists(directory: Path) -> None:
            if un_marker.exists():
                raise OSError(errno.EIO, "dir sync eio with visible marker")
            real_strict(directory)

        def _fail_marker_unlink(self: Path, missing_ok: bool = False) -> None:
            if self == un_marker:
                raise OSError(errno.EIO, "rollback unlink eio")
            real_unlink(self, missing_ok=missing_ok)

        with monkeypatch.context() as mp:
            mp.setattr(interop_mod, "_fsync_dir_strict", _fail_sync_once_marker_exists)
            mp.setattr(Path, "unlink", _fail_marker_unlink)
            with pytest.raises(FabricError, match="indeterminate"):
                release_simlock_lease(
                    paths_unsync,
                    res_uuid,
                    lease_id=g_un.lease_id,
                    owner="alice",
                    force=True,
                    prefer_builtin=True,
                )
        assert un_marker.exists()
        assert un_retry_file.exists()
        # Retry while sync STILL fails MUST keep the retry intent and raise indeterminate!
        with monkeypatch.context() as mp:
            mp.setattr(interop_mod, "_fsync_dir_strict", _fail_sync_once_marker_exists)
            with pytest.raises(FabricError, match="indeterminate"):
                release_simlock_lease(
                    paths_unsync,
                    res_uuid,
                    lease_id=g_un.lease_id,
                    owner="alice",
                    force=True,
                    prefer_builtin=True,
                )
        assert un_retry_file.exists()
        # Once sync recovers, retry confirms marker + dir durability and clears intent!
        synced_dirs: list[Path] = []

        def _spy_strict_sync(directory: Path) -> None:
            synced_dirs.append(directory)
            real_strict(directory)

        with monkeypatch.context() as mp:
            mp.setattr(interop_mod, "_fsync_dir_strict", _spy_strict_sync)
            confirmed = release_simlock_lease(
                paths_unsync,
                res_uuid,
                lease_id=g_un.lease_id,
                owner="alice",
                force=True,
                prefer_builtin=True,
            )
        assert confirmed["released"] is True and confirmed.get("cooling_barrier_overridden") is True
        assert un_dir in synced_dirs
        assert not un_retry_file.exists()

    # 4. CR R41 #4: Reject oversized barrier metadata (> 4096 bytes) before writing while keeping
    #    short and near-limit op_ids (plus their larger retry intent files) valid!
    paths_sz = SimboxPaths(home=tmp_path / "r41-size")
    with pytest.raises(FabricError, match="exceeds 4096 bytes"):
        interop_mod.acquire_simlock_cooling_barrier(paths_sz, (res_uuid,), op_id="x" * 4096)
    with pytest.raises(FabricError, match="exceeds 4096 bytes"):
        interop_mod.acquire_simlock_cooling_barrier(paths_sz, (res_uuid,), op_id='"' * 2100)
    # Near-limit op_id (barrier ~4061 bytes <= 4096; retry intent ~4148 bytes <= 8192) recovers!
    g_near = acquire_simlock_lease(
        paths_sz, res_uuid, owner="alice", ttl_seconds=300, prefer_builtin=True
    )
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_sz,
        (res_uuid,),
        op_id="x" * 3930,
        lease_ids={res_uuid: g_near.lease_id},
        expected_owner="alice",
    ):
        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod,
                "_write_cooling_barrier_broken_locked",
                lambda d, lid: (_ for _ in ()).throw(OSError(errno.EIO, "marker eio")),
            )
            with pytest.raises(FabricError, match="failed to override active cooling barrier"):
                release_simlock_lease(
                    paths_sz,
                    res_uuid,
                    lease_id=g_near.lease_id,
                    owner="alice",
                    force=True,
                    prefer_builtin=True,
                )
        # Recover from a real separate isolated child process while parent holds the barrier,
        # proving both on-disk ~4,061-byte barrier metadata and ~4,148-byte intent decode cleanly!
        near_done = _run_isolated_release_child(src_dir, paths_sz.home, res_uuid, g_near.lease_id)
        assert near_done["released"] is True and near_done.get("cooling_barrier_overridden") is True

    # 5. CR R42 #1 & #2: Probe EIO before retirement leaves guard in place, and no stale cached or
    #    tokenless intent can break a replacement cooling barrier (even reusing lease_id & inode)!
    paths_eio = SimboxPaths(home=tmp_path / "r42-probe-eio")
    g_eio = acquire_simlock_lease(
        paths_eio, res_uuid, owner="alice", ttl_seconds=300, prefer_builtin=True
    )
    eio_b_path = interop_mod._cooling_barrier_path(
        paths_eio.home / "interop" / "leases",
        interop_mod.canonical_simlock_resource_key(res_uuid),
    )
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_eio,
        (res_uuid,),
        op_id="op-r42-eio",
        lease_ids={res_uuid: g_eio.lease_id},
        expected_owner="alice",
    ):
        real_lstat = os.lstat

        def _eio_on_barrier_lstat(path: Any, *args: Any, **kwargs: Any) -> Any:
            if Path(path) == eio_b_path:
                raise OSError(errno.EIO, "barrier lstat eio")
            return real_lstat(path, *args, **kwargs)

        with monkeypatch.context() as mp:
            mp.setattr(os, "lstat", _eio_on_barrier_lstat)
            with pytest.raises(FabricError, match=r"indeterminate.*active lease preserved"):
                release_simlock_lease(
                    paths_eio,
                    res_uuid,
                    lease_id=g_eio.lease_id,
                    owner="alice",
                    force=True,
                    prefer_builtin=True,
                )
        # Guard stayed intact and NO retry intent file was left behind!
        assert [le.lease_id for le in list_simlock_leases(paths_eio)] == [g_eio.lease_id]
        assert not interop_mod._pending_barrier_override_path(
            paths_eio.home / "interop" / "leases", g_eio.lease_id
        ).exists()

    # Tokenless/corrupt on-disk retry intent MUST NOT match a tokenized replacement barrier!
    paths_tok = SimboxPaths(home=tmp_path / "r42-no-tokenless-override")
    g_tok = acquire_simlock_lease(
        paths_tok, res_uuid, owner="alice", ttl_seconds=300, prefer_builtin=True
    )
    release_simlock_lease(
        paths_tok, res_uuid, lease_id=g_tok.lease_id, owner="alice", prefer_builtin=True
    )
    tok_leases_dir = paths_tok.home / "interop" / "leases"
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_tok,
        (res_uuid,),
        op_id="op-replacement",
        lease_ids={res_uuid: g_tok.lease_id},
    ):
        tok_b_path = interop_mod._cooling_barrier_path(
            tok_leases_dir, interop_mod.canonical_simlock_resource_key(res_uuid)
        )
        tok_st = os.lstat(tok_b_path)
        for bad_intent in (
            {
                "canon_key": interop_mod.canonical_simlock_resource_key(res_uuid),
                "lease_id": g_tok.lease_id,
                "op_id": None,
                "barrier_token": None,
                "ino_key": [tok_st.st_dev, tok_st.st_ino],
                "recorded_at_ns": 9_999_999_999_999_999_999,
            },
            {
                "canon_key": interop_mod.canonical_simlock_resource_key(res_uuid),
                "lease_id": g_tok.lease_id,
                "op_id": "op-replacement",
                "barrier_token": None,
                "ino_key": [tok_st.st_dev, tok_st.st_ino],
                "recorded_at_ns": 9_999_999_999_999_999_999,
            },
        ):
            interop_mod.atomic_write_json(
                interop_mod._pending_barrier_override_path(tok_leases_dir, g_tok.lease_id),
                bad_intent,
                mode=0o600,
            )
            res_stale = release_simlock_lease(
                paths_tok,
                res_uuid,
                lease_id=g_tok.lease_id,
                owner="alice",
                force=True,
                prefer_builtin=True,
            )
            assert res_stale["released"] is False
            assert interop_mod.find_held_simlock_cooling_barriers(paths_tok, (res_uuid,))

    # 6. CR R42 #3: EIO fallback MUST NOT apply a pending override solely because canonical file is
    #    absent when a legacy file still holds the active guard and returns EIO (no tombstone)!
    paths_leg = SimboxPaths(home=tmp_path / "r42-legacy-fallback-proof")
    g_leg = acquire_simlock_lease(
        paths_leg, res_uuid, owner="alice", ttl_seconds=300, prefer_builtin=True
    )
    leg_dir = paths_leg.home / "interop" / "leases"
    leg_canon = leg_dir / f"{interop_mod.canonical_simlock_resource_key(res_uuid)}.json"
    leg_file = leg_dir / "legacy-only-guard.json"
    leg_canon.rename(leg_file)
    real_read_bytes = interop_mod.read_bounded_regular_bytes
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_leg,
        (res_uuid,),
        op_id="op-r42-legacy",
        lease_ids={res_uuid: g_leg.lease_id},
        expected_owner="alice",
    ):
        # Simulate crash right after intent persistence BEFORE unlinking legacy-only-guard.json!
        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod,
                "_unlink_released_lease_files_locked",
                lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError("crash before unlink")),
            )
            with pytest.raises(RuntimeError, match="crash before unlink"):
                release_simlock_lease(
                    paths_leg,
                    res_uuid,
                    lease_id=g_leg.lease_id,
                    owner="alice",
                    force=True,
                    prefer_builtin=True,
                )
        # Re-create intent to simulate hard SIGKILL (so cleanup couldn't run before exit):
        leg_b_info = interop_mod._get_held_cooling_barrier_info_locked(
            leg_dir, interop_mod.canonical_simlock_resource_key(res_uuid), include_broken=True
        )
        assert leg_b_info is not None
        interop_mod._persist_pending_barrier_override_strict_locked(
            leg_dir,
            interop_mod._PendingBarrierOverride(
                canon_key=interop_mod.canonical_simlock_resource_key(res_uuid),
                lease_id=g_leg.lease_id,
                op_id=leg_b_info.op_id,
                barrier_token=leg_b_info.barrier_token,
                ino_key=leg_b_info.ino_key,
                recorded_at_ns=1,
            ),
        )
        # Now EIO on legacy-only-guard.json makes scan fail; canonical file is absent, NO tombstone!
        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod,
                "read_bounded_regular_bytes",
                lambda p, m: (
                    (_ for _ in ()).throw(OSError(errno.EIO, "legacy guard eio"))
                    if p == leg_file
                    else real_read_bytes(p, m)
                ),
            )
            with pytest.raises(FabricError, match="Failed to read simlock lease file"):
                release_simlock_lease(
                    paths_leg,
                    res_uuid,
                    lease_id=g_leg.lease_id,
                    owner="alice",
                    force=True,
                    prefer_builtin=True,
                )
        # Barrier MUST stay held and legacy guard MUST stay active!
        assert interop_mod.find_held_simlock_cooling_barriers(paths_leg, (res_uuid,))
        assert [le.lease_id for le in list_simlock_leases(paths_leg)] == [g_leg.lease_id]

    # 7. CR R42 #4: Keep prepared override intents when retirement partially succeeded or was
    #    indeterminate (both resource-wide ordered cleanup AND indeterminate fallback tombstone)!
    paths_part = SimboxPaths(home=tmp_path / "r42-partial-retire")
    part_dir = paths_part.home / "interop" / "leases"
    part_dir.mkdir(parents=True, exist_ok=True)
    # Guard A in legacy file + expired lease Z in canonical file:
    (part_dir / "legacy-guard-a.json").write_text(
        json.dumps(
            {
                "lease_id": "lease-guarda00000001",
                "resource": res_serial,
                "owner": "alice",
                "acquired_at": now_iso,
                "expires_at": exp_iso,
                "ttl_seconds": 300,
                "backend_mode": "builtin",
                "active": True,
                "expired": False,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(part_dir / "legacy-guard-a.json", 0o600)
    past_iso = (clock[0] - timedelta(seconds=60)).isoformat().replace("+00:00", "Z")
    (part_dir / f"{res_serial}.json").write_text(
        json.dumps(
            {
                "lease_id": "lease-expiredz000002",
                "resource": res_serial,
                "owner": "old",
                "acquired_at": past_iso,
                "expires_at": past_iso,
                "ttl_seconds": 60,
                "backend_mode": "builtin",
                "active": False,
                "expired": True,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(part_dir / f"{res_serial}.json", 0o600)
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_part,
        (res_serial,),
        op_id="op-r42-part",
        lease_ids={res_serial: "lease-guarda00000001"},
    ):
        # Fail `_fsync_dir_strict` AFTER `legacy-guard-a.json` was unlinked (before canonical Z)!
        def _fail_sync_after_legacy_unlinked(directory: Path) -> None:
            if not (part_dir / "legacy-guard-a.json").exists():
                raise OSError(errno.EIO, "sync eio after unlinking guard A")
            real_strict(directory)

        with monkeypatch.context() as mp:
            mp.setattr(interop_mod, "_fsync_dir_strict", _fail_sync_after_legacy_unlinked)
            with pytest.raises(OSError, match="sync eio after unlinking guard A"):
                release_simlock_lease(paths_part, res_serial, force=True, prefer_builtin=True)
        # Guard A's intent MUST still exist on disk because Guard A was already unlinked!
        assert interop_mod._pending_barrier_override_path(part_dir, "lease-guarda00000001").exists()
        # CR R43 #3: Repeating the EXACT SAME resource-wide command (WITHOUT passing Guard A's
        # retired lease_id!) MUST retire Z, resume Guard A's pending override, and lift the barrier!
        part_done = release_simlock_lease(
            paths_part,
            res_serial,
            force=True,
            prefer_builtin=True,
        )
        assert part_done["released"] is True and part_done.get("cooling_barrier_overridden") is True
        assert not interop_mod.find_held_simlock_cooling_barriers(paths_part, (res_serial,))
        assert not interop_mod._pending_barrier_override_path(
            part_dir, "lease-guarda00000001"
        ).exists()

    # (7b) Fallback indeterminate tombstone (sync + rollback unlink both fail) MUST preserve the
    #      prepared intent so retry can confirm retirement and finish the override after recovery!
    paths_fb_indet = SimboxPaths(home=tmp_path / "r42-fallback-indet-intent")
    g_fbi = acquire_simlock_lease(
        paths_fb_indet, res_uuid, owner="alice", ttl_seconds=300, prefer_builtin=True
    )
    fbi_dir = paths_fb_indet.home / "interop" / "leases"
    fbi_unrel = fbi_dir / "zzzz-unrel-fbi.json"
    fbi_unrel.write_text('{"lease_id":"lease-other"}', encoding="utf-8")
    os.chmod(fbi_unrel, 0o600)
    fbi_tomb = interop_mod._released_tombstone_path(fbi_dir, g_fbi.lease_id)
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_fb_indet,
        (res_uuid,),
        op_id="op-r42-fbi",
        lease_ids={res_uuid: g_fbi.lease_id},
        expected_owner="alice",
    ):

        def _fail_sync_when_tomb_exists(directory: Path) -> None:
            if fbi_tomb.exists():
                raise OSError(errno.EIO, "tomb sync eio")
            real_strict(directory)

        def _fail_tomb_unlink(self: Path, missing_ok: bool = False) -> None:
            if self == fbi_tomb:
                raise OSError(errno.EIO, "tomb rollback unlink eio")
            real_unlink(self, missing_ok=missing_ok)

        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod,
                "read_bounded_regular_bytes",
                lambda p, m: (
                    (_ for _ in ()).throw(OSError(errno.EIO, "fbi unrel eio"))
                    if p == fbi_unrel
                    else real_read_bytes(p, m)
                ),
            )
            mp.setattr(interop_mod, "_fsync_dir_strict", _fail_sync_when_tomb_exists)
            mp.setattr(Path, "unlink", _fail_tomb_unlink)
            with pytest.raises(FabricError, match="Indeterminate fallback release"):
                release_simlock_lease(
                    paths_fb_indet,
                    res_uuid,
                    lease_id=g_fbi.lease_id,
                    owner="alice",
                    force=True,
                    prefer_builtin=True,
                )
        # Intent MUST be preserved because fallback tombstone may retire the guard!
        assert fbi_tomb.exists()
        assert interop_mod._pending_barrier_override_path(fbi_dir, g_fbi.lease_id).exists()
        # Once sync recovers (even while unrelated file still has EIO!), retry confirms durable
        # tombstone retirement AND completes the barrier override!
        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod,
                "read_bounded_regular_bytes",
                lambda p, m: (
                    (_ for _ in ()).throw(OSError(errno.EIO, "fbi unrel eio"))
                    if p == fbi_unrel
                    else real_read_bytes(p, m)
                ),
            )
            fbi_done = release_simlock_lease(
                paths_fb_indet,
                res_uuid,
                lease_id=g_fbi.lease_id,
                owner="alice",
                force=True,
                prefer_builtin=True,
            )
        assert fbi_done["released"] is True and fbi_done.get("cooling_barrier_overridden") is True
        fbi_unrel.unlink(missing_ok=True)
        assert not interop_mod.find_held_simlock_cooling_barriers(paths_fb_indet, (res_uuid,))

    # 8. CR R43 #1, #2, #3:
    #    (8a) EIO reading the pending retry intent file raises retryable FabricError (never
    #         returning released=False) and preserves the intent so retry succeeds after recovery.
    #    (8b) Resource-wide forced release with NO remaining lease files also resumes a matching
    #         pending intent, while leaving an unrelated barrier without an intent untouched.
    #    (8c) SimlockCoolingBarrier.release() cleans up its marker and active entry BEFORE
    #         unlocking flock, so a stale release can never delete a newer barrier's marker.
    paths_r43 = SimboxPaths(home=tmp_path / "r43-eio-and-release-order")
    g_r43 = acquire_simlock_lease(
        paths_r43, res_uuid, owner="alice", ttl_seconds=300, prefer_builtin=True
    )
    r43_dir = paths_r43.home / "interop" / "leases"
    r43_retry = interop_mod._pending_barrier_override_path(r43_dir, g_r43.lease_id)
    r43_marker = interop_mod._cooling_barrier_broken_path(r43_dir, g_r43.lease_id)
    b_r43 = interop_mod.acquire_simlock_cooling_barrier(
        paths_r43,
        (res_uuid,),
        op_id="op-r43-1",
        lease_ids={res_uuid: g_r43.lease_id},
        expected_owner="alice",
    )
    try:
        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod,
                "_write_cooling_barrier_broken_locked",
                lambda d, lid: (_ for _ in ()).throw(OSError(errno.EIO, "marker eio")),
            )
            with pytest.raises(FabricError, match="failed to override active cooling barrier"):
                release_simlock_lease(
                    paths_r43,
                    res_uuid,
                    lease_id=g_r43.lease_id,
                    owner="alice",
                    force=True,
                    prefer_builtin=True,
                )
        assert r43_retry.exists()
        # (8a) EIO reading the retry intent file MUST fail with retryable FabricError & keep file!
        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod,
                "read_bounded_regular_bytes",
                lambda p, m: (
                    (_ for _ in ()).throw(OSError(errno.EIO, "retry intent eio"))
                    if p == r43_retry
                    else real_read_bytes(p, m)
                ),
            )
            with pytest.raises(
                FabricError, match="Failed to read pending cooling barrier override intent"
            ):
                release_simlock_lease(
                    paths_r43,
                    res_uuid,
                    lease_id=g_r43.lease_id,
                    owner="alice",
                    force=True,
                    prefer_builtin=True,
                )
        assert r43_retry.exists()
        assert interop_mod.find_held_simlock_cooling_barriers(paths_r43, (res_uuid,))
        # (8b) Resource-wide forced release (no lease_id, no lease files left) finishes override!
        resumed_rw = release_simlock_lease(paths_r43, res_uuid, force=True, prefer_builtin=True)
        assert resumed_rw["released"] is True
        assert resumed_rw.get("cooling_barrier_overridden") is True
        assert r43_marker.exists()
        # (8c) Verify release() unlinks marker & clears active entry BEFORE flock(LOCK_UN)!
        import fcntl

        real_flock = fcntl.flock
        unlock_observations: list[tuple[bool, bool]] = []
        r43_b_path = interop_mod._cooling_barrier_path(
            r43_dir, interop_mod.canonical_simlock_resource_key(res_uuid)
        )
        r43_st = os.lstat(r43_b_path)
        r43_ino = (r43_st.st_dev, r43_st.st_ino)

        def _spy_flock(fd: int, op: int) -> None:
            if op == fcntl.LOCK_UN:
                with interop_mod._ACTIVE_COOL_BARRIERS_LOCK:
                    still_in_mem = r43_ino in interop_mod._ACTIVE_COOL_BARRIERS
                unlock_observations.append((r43_marker.exists(), still_in_mem))
            real_flock(fd, op)

        with monkeypatch.context() as mp:
            mp.setattr(interop_mod.fcntl, "flock", _spy_flock)
            b_r43.release()
        assert unlock_observations == [(False, False)]
    finally:
        b_r43.release()

    # Control: resource-wide forced release with NO lease files and NO pending intent MUST NOT
    # override an active unrelated cooling barrier!
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_r43,
        (res_uuid,),
        op_id="op-r43-unintended",
        lease_ids={res_uuid: "lease-unrelated000001"},
    ):
        no_intent = release_simlock_lease(paths_r43, res_uuid, force=True, prefer_builtin=True)
        assert no_intent["released"] is False
        assert not no_intent.get("cooling_barrier_overridden")
        assert interop_mod.find_held_simlock_cooling_barriers(paths_r43, (res_uuid,))

    # 9. CR R44 #1, #2, #3:
    #    (9a) Deeply nested corrupt retry file (triggering RecursionError) MUST NOT prevent
    #         SimlockCoolingBarrier.release() from removing active entry, unlocking, and closing.
    paths_r44 = SimboxPaths(home=tmp_path / "r44-corrupt-retry-and-ext")
    g_r44 = acquire_simlock_lease(
        paths_r44, res_uuid, owner="alice", ttl_seconds=300, prefer_builtin=True
    )
    r44_dir = paths_r44.home / "interop" / "leases"
    b_r44 = interop_mod.acquire_simlock_cooling_barrier(
        paths_r44,
        (res_uuid,),
        op_id="op-r44-rec",
        lease_ids={res_uuid: g_r44.lease_id},
        expected_owner="alice",
    )
    nested_retry = interop_mod._pending_barrier_override_path(r44_dir, g_r44.lease_id)
    nested_retry.write_text("[" * 2000 + "]" * 2000, encoding="utf-8")
    os.chmod(nested_retry, 0o600)
    b_r44.release()
    assert not interop_mod.find_held_simlock_cooling_barriers(paths_r44, (res_uuid,))
    assert not nested_retry.exists()
    # A new barrier can be acquired immediately without hanging or hitting stale active entries!
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_r44,
        (res_uuid,),
        op_id="op-r44-after-rec",
        lease_ids={res_uuid: g_r44.lease_id},
        expected_owner="alice",
    ):
        assert interop_mod.find_held_simlock_cooling_barriers(paths_r44, (res_uuid,))

    #    (9b) Resource-wide forced release with NO lease files when another process holds a barrier
    #         with unreadable metadata MUST raise retryable FabricError (never released=False),
    #         while an unlocked barrier remains a no-op!
    paths_r44_unr = SimboxPaths(home=tmp_path / "r44-unreadable-rw")
    unr_dir = paths_r44_unr.home / "interop" / "leases"
    unr_dir.mkdir(parents=True, exist_ok=True)
    unr_b = interop_mod._cooling_barrier_path(
        unr_dir, interop_mod.canonical_simlock_resource_key(res_uuid)
    )
    unr_b.write_bytes(b"corrupt-metadata")
    # Unlocked barrier -> no-op (released=False):
    unlocked_res = release_simlock_lease(paths_r44_unr, res_uuid, force=True, prefer_builtin=True)
    assert unlocked_res["released"] is False
    # Held unreadable barrier -> retryable FabricError stating barrier is still held:
    with unr_b.open("rb") as unr_stream:
        fcntl.flock(unr_stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            with pytest.raises(
                FabricError,
                match=r"Cooling barrier.*still held and its lease identity cannot be verified",
            ):
                release_simlock_lease(paths_r44_unr, res_uuid, force=True, prefer_builtin=True)
        finally:
            fcntl.flock(unr_stream, fcntl.LOCK_UN)

    #    (9c) Pending built-in barrier override MUST still resume on a repeated resource-wide
    #         `--force` release when the only remaining record is an expired external record (so
    #         backend routing takes the external branch!), while a rejected `--builtin` call on an
    #         active external lease MUST NOT touch barrier state!
    paths_r44_ext = SimboxPaths(home=tmp_path / "r44-ext-remaining")
    ext_dir = paths_r44_ext.home / "interop" / "leases"
    ext_dir.mkdir(parents=True, exist_ok=True)
    (ext_dir / "legacy-builtin-a.json").write_text(
        json.dumps(
            {
                "lease_id": "lease-builtina000001",
                "resource": res_serial,
                "owner": "alice",
                "acquired_at": now_iso,
                "expires_at": exp_iso,
                "ttl_seconds": 300,
                "backend_mode": "builtin",
                "active": True,
                "expired": False,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(ext_dir / "legacy-builtin-a.json", 0o600)
    (ext_dir / f"{res_serial}.json").write_text(
        json.dumps(
            {
                "lease_id": "lease-externalz00002",
                "resource": res_serial,
                "owner": "ext-owner",
                "acquired_at": past_iso,
                "expires_at": past_iso,
                "ttl_seconds": 60,
                "backend_mode": "external",
                "active": False,
                "expired": True,
            }
        ),
        encoding="utf-8",
    )
    os.chmod(ext_dir / f"{res_serial}.json", 0o600)
    fake_simlock_bin = "/fake/simlock"
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_r44_ext,
        (res_serial,),
        op_id="op-r44-ext",
        lease_ids={res_serial: "lease-builtina000001"},
    ):

        def _fail_sync_after_builtin_unlinked(directory: Path) -> None:
            if not (ext_dir / "legacy-builtin-a.json").exists():
                raise OSError(errno.EIO, "sync eio before external Z")
            real_strict(directory)

        with monkeypatch.context() as mp:
            mp.setattr(interop_mod, "_fsync_dir_strict", _fail_sync_after_builtin_unlinked)
            with pytest.raises(OSError, match="sync eio before external Z"):
                release_simlock_lease(paths_r44_ext, res_serial, force=True, prefer_builtin=False)
        assert not (ext_dir / "legacy-builtin-a.json").exists()
        assert interop_mod._pending_barrier_override_path(ext_dir, "lease-builtina000001").exists()
        # Control: if canonical holds an ACTIVE external lease, `--builtin` MUST reject BEFORE
        # touching barrier state!
        (ext_dir / f"{res_serial}.json").write_text(
            json.dumps(
                {
                    "lease_id": "lease-externalz00002",
                    "resource": res_serial,
                    "owner": "ext-owner",
                    "acquired_at": now_iso,
                    "expires_at": exp_iso,
                    "ttl_seconds": 300,
                    "backend_mode": "external",
                    "active": True,
                    "expired": False,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(ext_dir / f"{res_serial}.json", 0o600)
        with pytest.raises(FabricError, match="cannot release with --builtin"):
            release_simlock_lease(paths_r44_ext, res_serial, force=True, prefer_builtin=True)
        assert interop_mod.find_held_simlock_cooling_barriers(paths_r44_ext, (res_serial,))
        # Restore expired external Z and retry with `prefer_builtin=False` (external routing!),
        # stubbing `interop_mod.run_argv` so no temporary script is executed on `noexec` mounts:
        (ext_dir / f"{res_serial}.json").write_text(
            json.dumps(
                {
                    "lease_id": "lease-externalz00002",
                    "resource": res_serial,
                    "owner": "ext-owner",
                    "acquired_at": past_iso,
                    "expires_at": past_iso,
                    "ttl_seconds": 60,
                    "backend_mode": "external",
                    "active": False,
                    "expired": True,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(ext_dir / f"{res_serial}.json", 0o600)
        seen_ext_argvs: list[list[str]] = []

        def _fake_run_argv(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_ext_argvs.append(list(argv))
            return subprocess.CompletedProcess(list(argv), 0, stdout="", stderr="")

        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod.shutil,
                "which",
                lambda name: fake_simlock_bin if name == "simlock" else None,
            )
            mp.setattr(
                interop_mod,
                "_probe_external_simlock_cli",
                lambda binary, **_kw: interop_mod._ExternalSimlockProbe(
                    supported=True,
                    adapter="callstack-simlock",
                    binary_path=str(binary),
                ),
            )
            mp.setattr(interop_mod, "run_argv", _fake_run_argv)
            ext_resumed = release_simlock_lease(
                paths_r44_ext, res_serial, force=True, prefer_builtin=False
            )
        assert seen_ext_argvs == [[fake_simlock_bin, "release", "lease-externalz00002"]]
        assert ext_resumed["released"] is True
        assert ext_resumed["lease_id"] == "lease-externalz00002"
        assert ext_resumed["backend_mode"] == "external"
        assert ext_resumed.get("cooling_barrier_overridden") is True
        assert not interop_mod.find_held_simlock_cooling_barriers(paths_r44_ext, (res_serial,))


def test_simlock_round45_case_variant_and_external_override_reporting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify CodeRabbit Round 45 fixes:
    1. On a case-insensitive volume, a forced retry for ``pixel9`` MUST verify whether the
       recorded ``Pixel9`` guard lease still exists before applying a pending barrier override;
       keep the barrier in force while ``Pixel9.json`` holds guard L (active, expired, or EIO),
       and allow override only once guard L is actually retired.
    2. Local cleanup with ``prefer_builtin=True`` removing an expired external record Z after
       resuming guard A's pending override MUST include ``cooling_barrier_overridden=True``
       while preserving Z's ``lease_id`` and ``backend_mode="external"``.
    3. When a resource-wide retry resumes guard A's pending override and releasing remaining
       external lease Z then fails (nonzero CLI exit, ``run_argv`` error, or missing CLI), the
       raised ``FabricError`` MUST distinguish BOTH the completed barrier override for A and the
       failed release of Z.
    """
    clock = [datetime(2026, 6, 2, 12, 0, 0, tzinfo=UTC)]
    import errno

    import simbox.fabric.interop as interop_mod

    class _FixedDatetime(datetime):
        @classmethod
        def now(cls, tz: Any = None) -> datetime:
            cur = clock[0]
            return cur if tz is None else cur.astimezone(tz)

    monkeypatch.setattr(interop_mod, "datetime", _FixedDatetime)
    now_iso = clock[0].isoformat()
    exp_iso = (clock[0] + timedelta(seconds=300)).isoformat()
    past_iso = (clock[0] - timedelta(seconds=600)).isoformat()

    # 1. CR R45 #1: Case-variant retry (`pixel9` for `Pixel9`) while guard L still exists on disk!
    paths_ci = SimboxPaths(home=tmp_path / "r45-ci-guard")
    ci_guard = acquire_simlock_lease(
        paths_ci, "Pixel9", owner="cool-owner", ttl_seconds=300, prefer_builtin=True
    )
    ci_dir = paths_ci.home / "interop" / "leases"
    pixel_upper = ci_dir / "Pixel9.json"
    pixel_lower = ci_dir / "pixel9.json"
    barrier_upper = interop_mod._cooling_barrier_path(ci_dir, "Pixel9")
    barrier_lower = interop_mod._cooling_barrier_path(ci_dir, "pixel9")
    real_read_status = interop_mod._read_lease_file_status
    real_same_spelling = interop_mod._is_same_directory_entry_spelling
    real_barrier_info = interop_mod._get_held_cooling_barrier_info_locked

    with interop_mod.acquire_simlock_cooling_barrier(
        paths_ci,
        ("Pixel9",),
        op_id="op-r45-ci",
        lease_ids={"Pixel9": ci_guard.lease_id},
    ):
        # Simulate a releasing process persisting the override intent for Pixel9 / guard L
        # and crashing BEFORE unlinking Pixel9.json!
        with interop_mod._simlock_dir_lock(ci_dir, timeout_seconds=5.0):
            prepared = interop_mod._prepare_forced_barrier_override_intents_locked(
                ci_dir, "Pixel9", ("Pixel9",), {ci_guard.lease_id}
            )
        assert len(prepared) == 1
        assert pixel_upper.exists()
        assert interop_mod._pending_barrier_override_path(ci_dir, ci_guard.lease_id).exists()

        # Simulate a case-insensitive volume where `pixel9.json` and `.inflight-cool-pixel9.lock`
        # alias `Pixel9.json` and `.inflight-cool-Pixel9.lock`.
        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod,
                "_read_lease_file_status",
                lambda p, now: (
                    real_read_status(pixel_upper, now)
                    if p == pixel_lower
                    else real_read_status(p, now)
                ),
            )
            mp.setattr(
                interop_mod,
                "_get_held_cooling_barrier_info_locked",
                lambda ld, key, *, include_broken=False: real_barrier_info(
                    ld,
                    "Pixel9" if key == "pixel9" else key,
                    include_broken=include_broken,
                ),
            )
            mp.setattr(
                interop_mod,
                "_is_same_directory_entry_spelling",
                lambda a, b: (
                    True
                    if {a, b} in ({pixel_upper, pixel_lower}, {barrier_upper, barrier_lower})
                    else real_same_spelling(a, b)
                ),
            )
            # (1a) Resource-wide retry for `pixel9` MUST NOT override barrier while Pixel9.json
            #      still holds guard L!
            res_wide = release_simlock_lease(paths_ci, "pixel9", force=True, prefer_builtin=True)
            assert res_wide["released"] is False
            assert interop_mod.find_held_simlock_cooling_barriers(paths_ci, ("Pixel9",))
            assert interop_mod._pending_barrier_override_path(ci_dir, ci_guard.lease_id).exists()
            assert pixel_upper.exists()

            # (1b) Exact-ID retry for `pixel9` with guard L MUST ALSO keep the barrier held!
            res_exact = release_simlock_lease(
                paths_ci, "pixel9", lease_id=ci_guard.lease_id, force=True, prefer_builtin=True
            )
            assert res_exact["released"] is False
            assert interop_mod.find_held_simlock_cooling_barriers(paths_ci, ("Pixel9",))

            # (1c) Even after guard L expires on the clock, Pixel9.json still exists on disk so
            #      the barrier MUST remain in force until L is actually retired!
            clock[0] = clock[0] + timedelta(seconds=600)
            res_exp = release_simlock_lease(paths_ci, "pixel9", force=True, prefer_builtin=True)
            assert res_exp["released"] is False
            assert interop_mod.find_held_simlock_cooling_barriers(paths_ci, ("Pixel9",))

            # (1d) EIO reading Pixel9.json during case-variant retry MUST fail closed!
            with monkeypatch.context() as mp_eio:
                mp_eio.setattr(
                    interop_mod,
                    "_read_lease_file_status",
                    lambda p, now: (
                        ("io_error", None, "simulated pixel9 EIO")
                        if p == pixel_upper
                        else (
                            real_read_status(pixel_upper, now)
                            if p == pixel_lower
                            else real_read_status(p, now)
                        )
                    ),
                )
                with pytest.raises(FabricError, match="simulated pixel9 EIO"):
                    release_simlock_lease(paths_ci, "pixel9", force=True, prefer_builtin=True)
                assert interop_mod.find_held_simlock_cooling_barriers(paths_ci, ("Pixel9",))

            # (1e) Once Pixel9.json IS unlinked (guard L retired), retrying `pixel9` succeeds!
            pixel_upper.unlink()
            res_retired = release_simlock_lease(paths_ci, "pixel9", force=True, prefer_builtin=True)
            assert res_retired["released"] is True
            assert res_retired["lease_id"] == ci_guard.lease_id
            assert res_retired.get("cooling_barrier_overridden") is True
            assert not interop_mod.find_held_simlock_cooling_barriers(paths_ci, ("Pixel9",))

    # Reset clock for parts 2 & 3.
    clock[0] = datetime(2026, 6, 2, 12, 0, 0, tzinfo=UTC)
    res_serial = "emulator-5596"
    real_strict = interop_mod._fsync_dir_strict

    def _setup_retired_guard_a_with_external_z(
        base_dir: Path,
        *,
        z_active: bool,
    ) -> tuple[SimboxPaths, Path]:
        p = SimboxPaths(home=base_dir)
        ld = p.home / "interop" / "leases"
        ld.mkdir(parents=True, exist_ok=True)
        (ld / "legacy-builtin-a.json").write_text(
            json.dumps(
                {
                    "lease_id": "lease-builtina000045",
                    "resource": res_serial,
                    "owner": "alice",
                    "acquired_at": now_iso,
                    "expires_at": exp_iso,
                    "ttl_seconds": 300,
                    "backend_mode": "builtin",
                    "active": True,
                    "expired": False,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(ld / "legacy-builtin-a.json", 0o600)
        (ld / f"{res_serial}.json").write_text(
            json.dumps(
                {
                    "lease_id": "lease-externalz00045",
                    "resource": res_serial,
                    "owner": "ext-owner",
                    "acquired_at": now_iso if z_active else past_iso,
                    "expires_at": exp_iso if z_active else past_iso,
                    "ttl_seconds": 300 if z_active else 60,
                    "backend_mode": "external",
                    "active": z_active,
                    "expired": not z_active,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(ld / f"{res_serial}.json", 0o600)
        return p, ld

    # 2. CR R45 #2: `prefer_builtin=True` local cleanup of expired external record Z after
    #    resuming guard A's override MUST include `cooling_barrier_overridden=True` while
    #    preserving Z's lease_id and backend_mode="external".
    paths_p2, dir_p2 = _setup_retired_guard_a_with_external_z(
        tmp_path / "r45-builtin-expired-ext", z_active=False
    )
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_p2,
        (res_serial,),
        op_id="op-r45-p2",
        lease_ids={res_serial: "lease-builtina000045"},
    ):

        def _fail_sync_p2(directory: Path) -> None:
            if not (dir_p2 / "legacy-builtin-a.json").exists():
                raise OSError(errno.EIO, "sync eio p2")
            real_strict(directory)

        with monkeypatch.context() as mp:
            mp.setattr(interop_mod, "_fsync_dir_strict", _fail_sync_p2)
            with pytest.raises(OSError, match="sync eio p2"):
                release_simlock_lease(paths_p2, res_serial, force=True, prefer_builtin=True)
        assert not (dir_p2 / "legacy-builtin-a.json").exists()
        assert (dir_p2 / f"{res_serial}.json").exists()

        res_p2 = release_simlock_lease(paths_p2, res_serial, force=True, prefer_builtin=True)
        assert res_p2["ok"] is True
        assert res_p2["released"] is True
        assert res_p2["lease_id"] == "lease-externalz00045"
        assert res_p2["backend_mode"] == "external"
        assert res_p2.get("cooling_barrier_overridden") is True
        assert not (dir_p2 / f"{res_serial}.json").exists()
        assert not interop_mod.find_held_simlock_cooling_barriers(paths_p2, (res_serial,))

    # 3. CR R45 #3: When a resource-wide retry resumes guard A's override and external release of
    #    Z then fails, the error MUST distinguish BOTH outcomes (override completed + Z failed)!
    # (3a) External CLI exits nonzero.
    paths_p3a, dir_p3a = _setup_retired_guard_a_with_external_z(
        tmp_path / "r45-ext-exit1", z_active=False
    )
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_p3a,
        (res_serial,),
        op_id="op-r45-p3a",
        lease_ids={res_serial: "lease-builtina000045"},
    ):

        def _fail_sync_p3a(directory: Path) -> None:
            if not (dir_p3a / "legacy-builtin-a.json").exists():
                raise OSError(errno.EIO, "sync eio p3a")
            real_strict(directory)

        with monkeypatch.context() as mp:
            mp.setattr(interop_mod, "_fsync_dir_strict", _fail_sync_p3a)
            with pytest.raises(OSError, match="sync eio p3a"):
                release_simlock_lease(paths_p3a, res_serial, force=True, prefer_builtin=False)

        seen_p3a: list[list[str]] = []

        def _fail_cli_exit1(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_p3a.append(list(argv))
            return subprocess.CompletedProcess(
                list(argv), 1, stdout="", stderr="external daemon refused"
            )

        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod.shutil,
                "which",
                lambda name: "/fake/simlock" if name == "simlock" else None,
            )
            mp.setattr(
                interop_mod,
                "_probe_external_simlock_cli",
                lambda binary, **_kw: interop_mod._ExternalSimlockProbe(
                    supported=True,
                    adapter="callstack-simlock",
                    binary_path=str(binary),
                ),
            )
            mp.setattr(interop_mod, "run_argv", _fail_cli_exit1)
            with pytest.raises(FabricError) as exc_p3a:
                release_simlock_lease(paths_p3a, res_serial, force=True, prefer_builtin=False)
        msg_p3a = str(exc_p3a.value)
        assert seen_p3a == [["/fake/simlock", "release", "lease-externalz00045"]]
        assert "Cooling barrier override completed" in msg_p3a
        assert "lease-builtina000045" in msg_p3a
        assert "lease-externalz00045" in msg_p3a
        assert "exit 1" in msg_p3a
        assert "external daemon refused" in msg_p3a
        assert not interop_mod.find_held_simlock_cooling_barriers(paths_p3a, (res_serial,))

    # (3b) External CLI times out through the real `run_argv` (raising `SubprocessError` from
    #      `subprocess.TimeoutExpired`): MUST report both the completed override for A and the
    #      unknown timeout outcome for Z (while preserving raw `SubprocessError` when no override
    #      completed).
    import simbox.core.subproc as subproc_mod
    from simbox.errors import SubprocessError

    paths_p3b, dir_p3b = _setup_retired_guard_a_with_external_z(
        tmp_path / "r45-ext-run-err", z_active=False
    )
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_p3b,
        (res_serial,),
        op_id="op-r45-p3b",
        lease_ids={res_serial: "lease-builtina000045"},
    ):

        def _fail_sync_p3b(directory: Path) -> None:
            if not (dir_p3b / "legacy-builtin-a.json").exists():
                raise OSError(errno.EIO, "sync eio p3b")
            real_strict(directory)

        with monkeypatch.context() as mp:
            mp.setattr(interop_mod, "_fsync_dir_strict", _fail_sync_p3b)
            with pytest.raises(OSError, match="sync eio p3b"):
                release_simlock_lease(paths_p3b, res_serial, force=True, prefer_builtin=False)

        seen_timeout_cmds: list[list[str]] = []

        def _timeout_subprocess_run(argv: Sequence[str], **kw: Any) -> Any:
            seen_timeout_cmds.append(list(argv))
            raise subprocess.TimeoutExpired(
                cmd=list(argv),
                timeout=float(kw.get("timeout", 10.0)),
                output=b"partial-stdout\n",
                stderr=b"partial-stderr\n",
            )

        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod.shutil,
                "which",
                lambda name: "/fake/simlock" if name == "simlock" else None,
            )
            mp.setattr(
                interop_mod,
                "_probe_external_simlock_cli",
                lambda binary, **_kw: interop_mod._ExternalSimlockProbe(
                    supported=True,
                    adapter="callstack-simlock",
                    binary_path=str(binary),
                ),
            )
            mp.setattr(subproc_mod.subprocess, "run", _timeout_subprocess_run)
            with pytest.raises(SubprocessError) as exc_p3b:
                release_simlock_lease(paths_p3b, res_serial, force=True, prefer_builtin=False)
        msg_p3b = str(exc_p3b.value)
        assert seen_timeout_cmds == [["/fake/simlock", "release", "lease-externalz00045"]]
        assert exc_p3b.value.cmd == ("/fake/simlock", "release", "lease-externalz00045")
        assert exc_p3b.value.returncode is None
        assert exc_p3b.value.stdout == "partial-stdout\n"
        assert exc_p3b.value.stderr == "partial-stderr\n"
        assert "Cooling barrier override completed" in msg_p3b
        assert "lease-builtina000045" in msg_p3b
        assert "lease-externalz00045" in msg_p3b
        assert "timed out" in msg_p3b
        assert "outcome is unknown" in msg_p3b
        assert not interop_mod.find_held_simlock_cooling_barriers(paths_p3b, (res_serial,))

        # Control: once A's override intent is gone, a timeout on Z preserves the original
        # SubprocessError unchanged (without claiming a barrier override occurred).
        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod.shutil,
                "which",
                lambda name: "/fake/simlock" if name == "simlock" else None,
            )
            mp.setattr(
                interop_mod,
                "_probe_external_simlock_cli",
                lambda binary, **_kw: interop_mod._ExternalSimlockProbe(
                    supported=True,
                    adapter="callstack-simlock",
                    binary_path=str(binary),
                ),
            )
            mp.setattr(subproc_mod.subprocess, "run", _timeout_subprocess_run)
            with pytest.raises(SubprocessError) as exc_p3b_ctrl:
                release_simlock_lease(paths_p3b, res_serial, force=True, prefer_builtin=False)
        assert "Cooling barrier override completed" not in str(exc_p3b_ctrl.value)
        assert "Command timed out" in str(exc_p3b_ctrl.value)

    # (3c) External CLI unavailable on PATH while remaining external record Z is active.
    paths_p3c, dir_p3c = _setup_retired_guard_a_with_external_z(
        tmp_path / "r45-ext-missing-cli", z_active=False
    )
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_p3c,
        (res_serial,),
        op_id="op-r45-p3c",
        lease_ids={res_serial: "lease-builtina000045"},
    ):

        def _fail_sync_p3c(directory: Path) -> None:
            if not (dir_p3c / "legacy-builtin-a.json").exists():
                raise OSError(errno.EIO, "sync eio p3c")
            real_strict(directory)

        with monkeypatch.context() as mp:
            mp.setattr(interop_mod, "_fsync_dir_strict", _fail_sync_p3c)
            with pytest.raises(OSError, match="sync eio p3c"):
                release_simlock_lease(paths_p3c, res_serial, force=True, prefer_builtin=False)
        # Mark remaining external Z as active while external CLI is absent from PATH.
        (dir_p3c / f"{res_serial}.json").write_text(
            json.dumps(
                {
                    "lease_id": "lease-externalz00045",
                    "resource": res_serial,
                    "owner": "ext-owner",
                    "acquired_at": now_iso,
                    "expires_at": exp_iso,
                    "ttl_seconds": 300,
                    "backend_mode": "external",
                    "active": True,
                    "expired": False,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(dir_p3c / f"{res_serial}.json", 0o600)
        with monkeypatch.context() as mp:
            mp.setattr(interop_mod.shutil, "which", lambda _name: None)
            with pytest.raises(FabricError) as exc_p3c:
                release_simlock_lease(paths_p3c, res_serial, force=True, prefer_builtin=False)
        msg_p3c = str(exc_p3c.value)
        assert "Cooling barrier override completed" in msg_p3c
        assert "lease-builtina000045" in msg_p3c
        assert "cannot release active external simlock lease" in msg_p3c
        assert "lease-externalz00045" in msg_p3c
        assert not interop_mod.find_held_simlock_cooling_barriers(paths_p3c, (res_serial,))

    # (3d) CR R46 #2: Local cleanup (`prefer_builtin=True`) overrides A, unlinks Z, and then fails
    #      on the final barrier probe. MUST report A's completed override alongside the inner
    #      post-retirement barrier verification error WITHOUT claiming releasing Z failed!
    paths_p3d, dir_p3d = _setup_retired_guard_a_with_external_z(
        tmp_path / "r46-local-post-unlink-probe", z_active=False
    )
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_p3d,
        (res_serial,),
        op_id="op-r46-p3d",
        lease_ids={res_serial: "lease-builtina000045"},
    ):

        def _fail_sync_p3d(directory: Path) -> None:
            if not (dir_p3d / "legacy-builtin-a.json").exists():
                raise OSError(errno.EIO, "sync eio p3d")
            real_strict(directory)

        with monkeypatch.context() as mp:
            mp.setattr(interop_mod, "_fsync_dir_strict", _fail_sync_p3d)
            with pytest.raises(OSError, match="sync eio p3d"):
                release_simlock_lease(paths_p3d, res_serial, force=True, prefer_builtin=True)
        assert not (dir_p3d / "legacy-builtin-a.json").exists()
        assert (dir_p3d / f"{res_serial}.json").exists()

        def _fail_final_barrier_probe(
            ld: Path, key: str, *, include_broken: bool = False
        ) -> interop_mod._HeldCoolingBarrierInfo | None:
            if ld == dir_p3d and not (dir_p3d / f"{res_serial}.json").exists():
                raise FabricError("post-unlink barrier probe EIO")
            return real_barrier_info(ld, key, include_broken=include_broken)

        with monkeypatch.context() as mp:
            mp.setattr(
                interop_mod, "_get_held_cooling_barrier_info_locked", _fail_final_barrier_probe
            )
            with pytest.raises(FabricError) as exc_p3d:
                release_simlock_lease(paths_p3d, res_serial, force=True, prefer_builtin=True)
        msg_p3d = str(exc_p3d.value)
        assert not (dir_p3d / f"{res_serial}.json").exists()
        assert "Cooling barrier override completed" in msg_p3d
        assert "lease-builtina000045" in msg_p3d
        assert "Released simlock lease(s) (lease-externalz00045)" in msg_p3d
        assert "post-unlink barrier probe EIO" in msg_p3d
        assert "was incomplete" not in msg_p3d
        assert not interop_mod.find_held_simlock_cooling_barriers(paths_p3d, (res_serial,))

    # (3e) CR R47 #1: In a multi-record local cleanup (active legacy B chosen as `rep` + expired
    #      canonical Z), after overriding A, unlinking B succeeds and unlinking Z fails. The error
    #      MUST report incomplete local cleanup without misattributing the failure to `rep` (B)!
    paths_p3e, dir_p3e = _setup_retired_guard_a_with_external_z(
        tmp_path / "r47-local-batch-unlink-fail", z_active=False
    )
    with interop_mod.acquire_simlock_cooling_barrier(
        paths_p3e,
        (res_serial,),
        op_id="op-r47-p3e",
        lease_ids={res_serial: "lease-builtina000045"},
    ):

        def _fail_sync_p3e_first(directory: Path) -> None:
            if not (dir_p3e / "legacy-builtin-a.json").exists():
                raise OSError(errno.EIO, "sync eio p3e first")
            real_strict(directory)

        with monkeypatch.context() as mp:
            mp.setattr(interop_mod, "_fsync_dir_strict", _fail_sync_p3e_first)
            with pytest.raises(OSError, match="sync eio p3e first"):
                release_simlock_lease(paths_p3e, res_serial, force=True, prefer_builtin=True)

        # Add active legacy built-in lease B (selected as `rep`) alongside expired canonical Z.
        legacy_b = dir_p3e / "legacy-builtin-b.json"
        legacy_b.write_text(
            json.dumps(
                {
                    "lease_id": "lease-builtinb000047",
                    "resource": res_serial,
                    "owner": "bob",
                    "acquired_at": now_iso,
                    "expires_at": exp_iso,
                    "ttl_seconds": 300,
                    "backend_mode": "builtin",
                    "active": True,
                    "expired": False,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(legacy_b, 0o600)
        canon_z = dir_p3e / f"{res_serial}.json"
        real_path_unlink = Path.unlink

        def _fail_unlink_z(self: Path, missing_ok: bool = False) -> None:
            if self == canon_z:
                raise OSError(errno.EIO, "unlink Z eio", str(self))
            real_path_unlink(self, missing_ok=missing_ok)

        with monkeypatch.context() as mp:
            mp.setattr(Path, "unlink", _fail_unlink_z)
            with pytest.raises(FabricError) as exc_p3e:
                release_simlock_lease(paths_p3e, res_serial, force=True, prefer_builtin=True)
        msg_p3e = str(exc_p3e.value)
        assert not legacy_b.exists()
        assert canon_z.exists()
        assert "Cooling barrier override completed" in msg_p3e
        assert "lease-builtina000045" in msg_p3e
        assert f"local simlock lease cleanup for {res_serial!r} was incomplete" in msg_p3e
        assert "unlink Z eio" in msg_p3e
        assert f"{res_serial}.json" in msg_p3e
        assert "lease-builtinb000047" not in msg_p3e
        assert not interop_mod.find_held_simlock_cooling_barriers(paths_p3e, (res_serial,))
