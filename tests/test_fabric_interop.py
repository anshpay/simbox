"""Unit and end-to-end tests for Slice 3 ecosystem interop adapters and lazy CLI loading."""

from __future__ import annotations

import json
import stat
import subprocess
import sys
from collections.abc import Sequence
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
        parse_failed: bool = False,
    ) -> None:
        self.node_id = node_id
        self.backend = backend
        self.provenance = provenance
        self._steps = steps
        self._labels = labels
        self._a11y = a11y_elements or [{"role": "button", "label": "Welcome"}]
        self._parse_failed = parse_failed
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
        return [{"name": "iphone18", "udid": "SIM-UDID-9999", "state": "booted"}]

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
        return DriverActionResult(
            ok=True,
            action="capture_accessibility_tree",
            node_id=self.node_id,
            backend=self.backend,
            device=name,
            data={"supported": True, "elements": list(self._a11y)},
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
    lease = acquire_simlock_lease(paths, "iphone-ci-1", owner="job-1", ttl_seconds=120)
    assert lease.backend_mode == "builtin"
    assert lease.active is True

    lease_file = paths.home / "interop" / "leases" / "iphone-ci-1.json"
    assert stat.S_IMODE(lease_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(lease_file.parent.stat().st_mode) == 0o700

    # Contention by another owner fails closed
    with pytest.raises(FabricError, match="already leased by 'job-1'"):
        acquire_simlock_lease(paths, "iphone-ci-1", owner="job-2", ttl_seconds=60)

    # Same owner with reentrant=True renews cleanly
    renewed = acquire_simlock_lease(
        paths, "iphone-ci-1", owner="job-1", ttl_seconds=240, reentrant=True
    )
    assert renewed.lease_id == lease.lease_id
    assert len(list_simlock_leases(paths)) == 1

    # Owner mismatch refuses release without --force
    with pytest.raises(FabricError, match="Lease owner mismatch"):
        release_simlock_lease(paths, "iphone-ci-1", owner="job-2")

    rel = release_simlock_lease(paths, "iphone-ci-1", lease_id=lease.lease_id)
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
    reclaimed = acquire_simlock_lease(paths, "iphone-ci-1", owner="job-3", ttl_seconds=60)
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
    env = {"SIMBOX_HOME": str(simbox_home), "PATH": "/usr/bin:/bin", "PYTHONPATH": "src"}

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
