"""Tests for hybrid build/test runner, differential verify, safe replay, and lazy workflow CLI."""

from __future__ import annotations

import json
import os
import struct
import subprocess
import sys
import time
import zlib
from pathlib import Path
from typing import Any

import pytest
from apk_fixtures import apk_bytes

from simbox.cli import build_parser, main
from simbox.core.subproc import run_process_group_bounded
from simbox.errors import FabricError, PolicyViolationError, SubprocessError
from simbox.fabric.artifacts import ArtifactStore
from simbox.fabric.drivers.mac_native import MacNativeDriver
from simbox.fabric.drivers.remote_mesh import RemoteMeshClient, RemoteMeshDriver
from simbox.fabric.mesh_protocol import (
    MAX_STEP_LOG_BYTES,
    MeshJobResult,
    MeshOperationError,
    generate_op_id,
    validate_mesh_job_result,
)
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DivergenceKind,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeSpec,
    NodeStatus,
    PolicyConfig,
    PolicyRule,
    SimboxProjectSpec,
    StepKind,
)
from simbox.fabric.runner import (
    FabricStepRequest,
    enforce_mandatory_policy,
    plan_fabric_step,
    run_fabric_step,
)
from simbox.fabric.simtrace import (
    SimtraceReplayMetadata,
    create_simtrace,
    load_simtrace,
    redact_sensitive_text,
)
from simbox.fabric.verify import VerifyPlan, replay_simtrace, run_differential_verify
from simbox.fabric.visual_diff import encode_rgba8_png
from simbox.paths import SimboxPaths


def _solid_png(width: int, height: int, rgba: tuple[int, int, int, int]) -> bytes:
    buf = bytes(rgba) * (width * height)
    return encode_rgba8_png(width, height, buf)


def _manifest(
    node_id: str,
    *,
    backend: BackendKind,
    provenance: HardwareProvenance,
    status: NodeStatus = NodeStatus.READY,
    host_os: str = "linux",
    host_arch: str = "x86_64",
    steps: tuple[StepKind, ...] = (
        StepKind.BUILD,
        StepKind.TEST,
        StepKind.SIGN,
        StepKind.ARCHIVE,
        StepKind.RELEASE,
        StepKind.KMP_LINK,
        StepKind.XCODE_ASSET,
        StepKind.VERIFY,
    ),
    platforms: tuple[str, ...] | None = None,
    runtimes: tuple[str, ...] = (),
    labels: tuple[str, ...] = (),
) -> NodeCapabilityManifest:
    resolved_platforms = (
        platforms
        if platforms is not None
        else (("macos",) if backend == BackendKind.LINUX_KVM_VM else ("ios",))
    )
    return NodeCapabilityManifest(
        node_id=node_id,
        backend=backend,
        provenance=provenance,
        status=status,
        host_os=host_os,
        host_arch=host_arch,
        cpu_cores=8,
        memory_gb=16.0,
        supported_steps=steps,
        supported_platforms=resolved_platforms,
        supported_runtimes=runtimes,
        labels=labels,
    )


class _StubVerifyDriver:
    def __init__(
        self,
        manifest: NodeCapabilityManifest,
        *,
        png_bytes: bytes | None = None,
        boot_data: dict[str, Any] | None = None,
        boot_ok: bool = True,
        boot_exc: BaseException | None = None,
        boot_transition_on_exc: dict[str, Any] | None = None,
        install_ok: bool = True,
        install_detail: str = "installed",
        install_data: dict[str, Any] | None = None,
        launch_ok: bool = True,
        launch_detail: str = "launched",
        shot_exc: BaseException | None = None,
    ) -> None:
        self._manifest = manifest
        self.png_bytes = png_bytes if png_bytes is not None else _solid_png(4, 4, (10, 20, 30, 255))
        if boot_data is not None:
            self.boot_data = dict(boot_data)
        else:
            self.boot_data = {"lifecycle_transition": "started"}
            if manifest.backend in {BackendKind.LINUX_X86SIM, BackendKind.MAC_NATIVE}:
                self.boot_data["udid"] = "11111111-aaaa-4bbb-8ccc-111111111111"
        self.boot_ok = boot_ok
        self.boot_exc = boot_exc
        self.boot_transition_on_exc = boot_transition_on_exc
        self.last_boot_transition: dict[str, Any] | None = None
        self.install_ok = install_ok
        self.install_detail = install_detail
        self.install_data = dict(install_data or {})
        self.launch_ok = launch_ok
        self.launch_detail = launch_detail
        self.shot_exc = shot_exc
        self.calls: list[str] = []
        self.stop_calls: list[tuple[str, bool | None, bool]] = []

    @property
    def node_id(self) -> str:
        return self._manifest.node_id

    @property
    def backend(self) -> BackendKind:
        return self._manifest.backend

    @property
    def provenance(self) -> HardwareProvenance:
        return self._manifest.provenance

    def probe_capabilities(
        self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
    ) -> NodeCapabilityManifest:
        return self._manifest

    def list_devices(self) -> list[dict[str, Any]]:
        return []

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        self.calls.append("ensure")
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self.node_id,
            action="ensure-device",
            device=spec.name,
        )

    def boot_device(
        self, device_name: str, *, preset: str | None = None, dry_run: bool = False
    ) -> DriverActionResult:
        self.calls.append("boot")
        if self.boot_exc is not None:
            if self.boot_transition_on_exc is not None:
                self.last_boot_transition = dict(self.boot_transition_on_exc)
            raise self.boot_exc
        return DriverActionResult(
            ok=self.boot_ok,
            backend=self.backend,
            node_id=self.node_id,
            action="boot-device",
            device=device_name,
            detail="booted" if self.boot_ok else "boot failed",
            data=dict(self.boot_data),
        )

    def stop_device(
        self,
        device_name: str,
        *,
        by_uuid: bool | None = None,
        allow_ambiguous_cli: bool = True,
        dry_run: bool = False,
    ) -> DriverActionResult:
        self.calls.append("stop")
        self.stop_calls.append((device_name, by_uuid, allow_ambiguous_cli))
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self.node_id,
            action="stop-device",
            device=device_name,
        )

    def install_app(
        self, device_name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult:
        self.calls.append(f"install:{app_path.name}")
        return DriverActionResult(
            ok=self.install_ok,
            backend=self.backend,
            node_id=self.node_id,
            action="install-app",
            device=device_name,
            detail=self.install_detail,
            data=dict(self.install_data),
        )

    def launch_app(
        self,
        device_name: str,
        bundle_id: str,
        *,
        args: tuple[str, ...] = (),
        timeout: float = 60.0,
    ) -> DriverActionResult:
        self.launched_package = bundle_id
        self.calls.append("launch")
        return DriverActionResult(
            ok=self.launch_ok,
            backend=self.backend,
            node_id=self.node_id,
            action="launch-app",
            device=device_name,
            detail=self.launch_detail,
        )

    def screenshot(
        self, device_name: str, output_path: Path, *, timeout: float = 30.0
    ) -> DriverActionResult:
        self.calls.append("screenshot")
        if self.shot_exc is not None:
            raise self.shot_exc
        output_path.write_bytes(self.png_bytes)
        return DriverActionResult(
            ok=True,
            backend=self.backend,
            node_id=self.node_id,
            action="screenshot",
            device=device_name,
        )


class TestHybridRunnerPolicyAndExecution:
    def test_apple_hardware_steps_cannot_be_weakened_by_policy_config(self) -> None:
        weakened = PolicyConfig(
            default_rule=PolicyRule.ANY,
            require_apple_hardware_for=(),
            step_rules=((StepKind.SIGN, PolicyRule.ANY), (StepKind.RELEASE, PolicyRule.LINUX_ONLY)),
        )
        enforced = enforce_mandatory_policy(weakened)
        for protected in (
            StepKind.SIGN,
            StepKind.ARCHIVE,
            StepKind.RELEASE,
            StepKind.KMP_LINK,
            StepKind.XCODE_ASSET,
        ):
            assert protected in enforced.require_apple_hardware_for

        linux_node = _manifest(
            "local-linux",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
        )
        kvm_node = _manifest(
            "local-kvm",
            backend=BackendKind.LINUX_KVM_VM,
            provenance=HardwareProvenance.LINUX_KVM,
        )
        mac_node = _manifest(
            "remote-mac",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            labels=("remote", "apple-hardware"),
        )

        # Without genuine Apple hardware, sign MUST fail closed even with weakened policy!
        req = FabricStepRequest(step=StepKind.SIGN, command=("xcrun", "codesign", "--verify"))
        with pytest.raises(PolicyViolationError):
            plan_fabric_step(req, [linux_node, kvm_node], policy=weakened)

        # Pinning --node local-linux for sign MUST also fail closed!
        pinned_req = FabricStepRequest(
            step=StepKind.SIGN,
            command=("xcrun", "codesign", "--verify"),
            target_node_id="local-linux",
        )
        with pytest.raises(PolicyViolationError):
            plan_fabric_step(pinned_req, [linux_node, mac_node], policy=weakened)

        # With genuine Apple hardware available, routes cleanly to remote-mac!
        decision = plan_fabric_step(req, [linux_node, mac_node], policy=weakened)
        assert decision.selected_node.node_id == "remote-mac"
        assert decision.policy_rule == PolicyRule.APPLE_HARDWARE_ONLY

    def test_remote_node_without_run_step_feature_is_excluded_and_rejected_if_pinned(self) -> None:
        client = RemoteMeshClient("http://127.0.0.1:8080", "tok-1")
        rdrv_no_exec = RemoteMeshDriver(
            client,
            node_id="mac-no-exec",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            mesh_features=("cas-install",),
        )
        mac_manifest = _manifest(
            "mac-no-exec",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            labels=("remote", "apple-hardware"),
        )
        req = FabricStepRequest(
            step=StepKind.BUILD,
            command=("swift", "build"),
            target_node_id="mac-no-exec",
        )
        with pytest.raises(FabricError, match="run-step"):
            plan_fabric_step(req, [mac_manifest], remote_executors={"mac-no-exec": rdrv_no_exec})

    def test_local_run_fabric_step_dry_run_and_gradlew_cas_provenance(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "simbox-home")
        ws = tmp_path / "workspace"
        ws.mkdir()
        gradlew = ws / "gradlew"
        gradlew.write_text(
            "#!/bin/sh\n"
            "set -eu\n"
            'if [ -z "${SIMBOX_HOME:-}" ] || [ -n "${XDG_TOKEN:-}" ]; then exit 6; fi\n'
            'if [ -n "${AWS_SECRET_ACCESS_KEY:-}" ]; then exit 7; fi\n'
            "mkdir -p build/Local.app\n"
            'printf "<plist><dict><key>CFBundleIdentifier</key>'
            '<string>com.example.local</string></dict></plist>\\n" '
            "> build/Local.app/Info.plist\n"
            'printf "bin" > build/Local.app/Local\n'
            "chmod 755 build/Local.app/Local\n"
            'echo "LOCAL_OK"\n',
            encoding="utf-8",
        )
        os.chmod(gradlew, 0o700)
        monkeypatch.setenv("SIMBOX_HOME", str(paths.home))
        monkeypatch.setenv("XDG_TOKEN", "private")
        monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "top-secret-must-scrub")

        local_m = _manifest(
            "local-linux-x86sim",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
            labels=("local",),
        )
        stub_drv = _StubVerifyDriver(local_m)

        # Dry run writes no provenance and executes nothing
        dry_req = FabricStepRequest(
            step=StepKind.BUILD,
            command=("./gradlew", "assemble"),
            workspace_root=ws,
            output_artifact="build/Local.app",
            dry_run=True,
        )
        dry_receipt = run_fabric_step(
            paths, dry_req, executors={local_m.node_id: stub_drv}, nodes=[local_m]
        )
        assert dry_receipt.ok is True
        assert dry_receipt.dry_run is True
        assert not (ws / "build").exists()
        assert not (paths.home / "fabric" / "provenance.jsonl").exists()

        # Real local execution produces CAS artifact & records provenance audit
        real_req = FabricStepRequest(
            step=StepKind.BUILD,
            command=("./gradlew", "assemble"),
            workspace_root=ws,
            output_artifact="build/Local.app",
            dry_run=False,
        )
        receipt = run_fabric_step(
            paths, real_req, executors={local_m.node_id: stub_drv}, nodes=[local_m]
        )
        assert receipt.ok is True
        assert receipt.exit_code == 0
        assert "LOCAL_OK" in receipt.stdout
        assert receipt.artifact_id is not None
        assert ArtifactStore(paths).verify(receipt.artifact_id) is True

        prov_lines = (
            (paths.home / "fabric" / "provenance.jsonl").read_text(encoding="utf-8").splitlines()
        )
        assert len(prov_lines) == 1
        prov_entry = json.loads(prov_lines[0])
        assert prov_entry["artifact_id"] == receipt.artifact_id
        assert prov_entry["node_id"] == local_m.node_id


class TestDifferentialVerifyAndReplay:
    def test_pass_prefers_apple_hardware_baseline_and_cleans_up_started_devices(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        app = tmp_path / "Demo.app"
        app.mkdir()
        (app / "Info.plist").write_text(
            "<plist><dict><key>CFBundleIdentifier</key>"
            "<string>com.example.demo</string></dict></plist>",
            encoding="utf-8",
        )
        (app / "Demo").write_bytes(b"bin")

        same_png = _solid_png(8, 8, (40, 80, 120, 255))
        linux_m = _manifest(
            "local-linux",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
        )
        mac_m = _manifest(
            "office-mac",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            labels=("apple-hardware",),
        )
        d_linux = _StubVerifyDriver(linux_m, png_bytes=same_png)
        d_mac = _StubVerifyDriver(mac_m, png_bytes=same_png, boot_data={"already_booted": True})

        res = run_differential_verify(
            paths,
            VerifyPlan(device_name="iphone-17", bundle_id="com.example.demo", app_path=app),
            executors={linux_m.node_id: d_linux, mac_m.node_id: d_mac},
            nodes=[linux_m, mac_m],
        )
        assert res.ok is True
        assert res.classification == DivergenceKind.PASS
        assert res.baseline_node_id == "office-mac"
        assert res.trace_path is None
        assert len(res.diffs) == 1
        assert res.diffs[0].report.passed is True
        # Authoritative cleanup ledger: linux stopped, pre-running mac NOT stopped!
        assert "stop" in d_linux.calls
        assert "stop" not in d_mac.calls
        by_node = {r.node_id: r for r in res.runs}
        assert by_node["local-linux"].cleanup_action == "stopped"
        assert by_node["office-mac"].cleanup_action == "skipped_already_booted"

    def test_two_same_backend_remote_macs_execute_by_node_id_and_auto_trace_divergence(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        app = tmp_path / "Demo.app"
        app.mkdir()
        (app / "Info.plist").write_text(
            "<plist><dict><key>CFBundleIdentifier</key>"
            "<string>com.example.demo</string></dict></plist>",
            encoding="utf-8",
        )

        mac_a = _manifest(
            "mac-studio-a",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            labels=("apple-hardware",),
        )
        mac_b = _manifest(
            "mac-studio-b",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            labels=("apple-hardware",),
        )
        d_a = _StubVerifyDriver(mac_a, png_bytes=_solid_png(8, 8, (10, 10, 10, 255)))
        d_b = _StubVerifyDriver(mac_b, png_bytes=_solid_png(8, 8, (240, 20, 20, 255)))

        res = run_differential_verify(
            paths,
            VerifyPlan(
                device_name="iphone-17",
                bundle_id="com.example.demo",
                app_path=app,
                spec_toml_text='[project]\nname = "demo"\ntoken = "secret-xyz-123"\n',
            ),
            executors={mac_a.node_id: d_a, mac_b.node_id: d_b},
            nodes=[mac_a, mac_b],
        )
        assert res.ok is False
        assert res.classification == DivergenceKind.RUNTIME_DIVERGENCE
        assert res.trace_path is not None
        bundle_path = Path(res.trace_path)
        assert bundle_path.is_file()

        # Verify trace integrity, redaction, extraction, and safe declarative --re-run!
        bundle = load_simtrace(bundle_path)
        assert bundle.classification == DivergenceKind.RUNTIME_DIVERGENCE
        assert bundle.replay.artifact_id == res.artifact_id
        assert len(bundle.runs) == 2
        assert len(bundle.diffs) == 1
        assert bundle.diffs[0].diff_png_member is not None

        extracted_dir = tmp_path / "extracted"
        inspect_out = replay_simtrace(paths, bundle_path, extract_to=extracted_dir)
        assert inspect_out["ok"] is True
        assert (extracted_dir / "trace.json").is_file()
        assert bundle.spec_member is not None
        assert "secret-xyz-123" not in (extracted_dir / bundle.spec_member).read_text(
            encoding="utf-8"
        )

        # Now fix candidate screenshot and safely re-run directly from verified .simtrace!
        d_b.png_bytes = _solid_png(8, 8, (10, 10, 10, 255))
        rerun_out = replay_simtrace(
            paths,
            bundle_path,
            re_run=True,
            executors={mac_a.node_id: d_a, mac_b.node_id: d_b},
            nodes=[mac_a, mac_b],
        )
        assert rerun_out["ok"] is True
        assert rerun_out["re_run"]["classification"] == DivergenceKind.PASS.value

    def test_classification_precedence_and_uncertain_partial_boot_keyboard_interrupt_cleanup(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        n1 = _manifest(
            "mac-1",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
        )
        n2 = _manifest(
            "linux-2",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
        )

        # 1. APP_FAILURE when both fail launch
        res_app = run_differential_verify(
            paths,
            VerifyPlan(device_name="d1", bundle_id="com.ex.app"),
            executors={
                "mac-1": _StubVerifyDriver(n1, launch_ok=False, launch_detail="crash on launch"),
                "linux-2": _StubVerifyDriver(n2, launch_ok=False, launch_detail="crash on launch"),
            },
            nodes=[n1, n2],
        )
        assert res_app.classification == DivergenceKind.APP_FAILURE

        # 2. ENV_MISMATCH on dimension mismatch
        res_dim = run_differential_verify(
            paths,
            VerifyPlan(device_name="d1", bundle_id="com.ex.app"),
            executors={
                "mac-1": _StubVerifyDriver(n1, png_bytes=_solid_png(4, 4, (0, 0, 0, 255))),
                "linux-2": _StubVerifyDriver(n2, png_bytes=_solid_png(8, 8, (0, 0, 0, 255))),
            },
            nodes=[n1, n2],
        )
        assert res_dim.classification == DivergenceKind.ENV_MISMATCH

        # 3. ENV_MISMATCH when explicitly requesting linux-kvm-vm without guest-simctl
        kvm_m = _manifest(
            "kvm-1",
            backend=BackendKind.LINUX_KVM_VM,
            provenance=HardwareProvenance.LINUX_KVM,
        )
        res_kvm = run_differential_verify(
            paths,
            VerifyPlan(
                device_name="d1",
                bundle_id="com.ex.app",
                target_node_ids=("mac-1", "kvm-1"),
            ),
            executors={
                "mac-1": _StubVerifyDriver(n1),
                "kvm-1": _StubVerifyDriver(kvm_m),
            },
            nodes=[n1, kvm_m],
        )
        assert res_kvm.classification == DivergenceKind.ENV_MISMATCH

        # 4. INFRA_ERROR + uncertain boot NEVER stops uncertain device, while partial_boot stops!
        d_uncertain = _StubVerifyDriver(
            n1,
            boot_exc=MeshOperationError("lost lease", code="wait_timeout", outcome="uncertain"),
        )
        d_partial = _StubVerifyDriver(
            n2,
            boot_ok=False,
            boot_data={
                "partial_boot": True,
                "lifecycle_transition": "partial_boot",
                "udid": "22222222-aaaa-4bbb-8ccc-222222222222",
            },
        )
        res_infra = run_differential_verify(
            paths,
            VerifyPlan(device_name="d1", bundle_id="com.ex.app"),
            executors={"mac-1": d_uncertain, "linux-2": d_partial},
            nodes=[n1, n2],
        )
        assert res_infra.classification == DivergenceKind.INFRA_ERROR
        assert "stop" not in d_uncertain.calls
        assert "stop" in d_partial.calls
        runs_map = {r.node_id: r for r in res_infra.runs}
        assert runs_map["mac-1"].cleanup_action == "skipped_uncertain"
        assert runs_map["linux-2"].cleanup_action == "stopped"

        # 5. KeyboardInterrupt during screenshot still cleans up started device!
        d_ki = _StubVerifyDriver(n1, shot_exc=KeyboardInterrupt())
        with pytest.raises(KeyboardInterrupt):
            run_differential_verify(
                paths,
                VerifyPlan(device_name="d1", bundle_id="com.ex.app"),
                executors={"mac-1": d_ki, "linux-2": _StubVerifyDriver(n2)},
                nodes=[n1, n2],
            )
        assert "stop" in d_ki.calls


class TestWorkflowCliAndLazyImports:
    def test_cli_build_parser_keeps_fabric_deploy_tarfile_http_lazy(self) -> None:
        code = (
            "import json, sys\n"
            "import simbox.cli\n"
            "parser = simbox.cli.build_parser()\n"
            "forbidden = ['simbox.fabric', 'simbox.deploy', 'http.client', 'tarfile']\n"
            "loaded = [m for m in forbidden if m in sys.modules]\n"
            "sub = [a for a in parser._actions if isinstance(a.choices, dict)][0]\n"
            "cmds = sorted(k for k in ('build', 'test', 'verify', 'replay') if k in sub.choices)\n"
            "print(json.dumps({'loaded': loaded, 'cmds': cmds}))\n"
        )
        sub_env = dict(os.environ)
        src_dir = str(Path(__file__).resolve().parents[1] / "src")
        sub_env["PYTHONPATH"] = (
            f"{src_dir}{os.pathsep}{sub_env['PYTHONPATH']}"
            if sub_env.get("PYTHONPATH")
            else src_dir
        )
        out = subprocess.check_output([sys.executable, "-c", code], text=True, env=sub_env)
        parsed = json.loads(out)
        assert parsed["loaded"] == []
        assert parsed["cmds"] == ["build", "replay", "test", "verify"]

    def test_cli_join_rejects_allow_remote_exec_without_exec_root(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = main(["join", "--resume", "--allow-remote-exec", "--json"])
        assert rc == 1
        data = json.loads(capsys.readouterr().out)
        assert data["ok"] is False
        assert "exec-root" in data["error"]

    def test_cli_build_test_verify_replay_dispatch(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Verify parser parses all four new top-level commands cleanly
        parser = build_parser()
        ns_build = parser.parse_args(
            ["build", "--step", "sign", "--dry-run", "--json", "--", "xcrun", "codesign"]
        )
        assert ns_build.command == "build"
        assert ns_build.step == "sign"
        assert ns_build.dry_run is True

        ns_test = parser.parse_args(["test", "--step", "xctest", "--", "swift", "test"])
        assert ns_test.command == "test"
        assert ns_test.step == "xctest"

        # End-to-end replay CLI against a real .simtrace produced by run_differential_verify
        paths = SimboxPaths(home=tmp_path / "cli-home")
        monkeypatch.setenv("SIMBOX_HOME", str(paths.home))
        n1 = _manifest(
            "mac-1",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
        )
        n2 = _manifest(
            "linux-2",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
        )
        trace_file = tmp_path / "sample.simtrace"
        run_differential_verify(
            paths,
            VerifyPlan(
                device_name="d1",
                bundle_id="com.ex.app",
                trace_out=trace_file,
                always_write_trace=True,
            ),
            executors={"mac-1": _StubVerifyDriver(n1), "linux-2": _StubVerifyDriver(n2)},
            nodes=[n1, n2],
        )
        assert trace_file.is_file()

        rc = main(["replay", str(trace_file), "--json"])
        assert rc == 0
        replayed = json.loads(capsys.readouterr().out)
        assert replayed["ok"] is True
        assert replayed["classification"] == "pass"
        assert len(replayed["runs"]) == 2

    def test_astra_regressions_runner_binding_op_id_and_process_group_kill(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "runner-reg")

        # Finding #1: missing executor or mismatched/local driver for remote Apple manifest
        # MUST fail closed instead of falling back to local execution!
        remote_mac = _manifest(
            "remote-mac-1",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            labels=("remote", "apple-hardware"),
        )
        req_sign = FabricStepRequest(step=StepKind.SIGN, command=("xcrun", "codesign"))
        with pytest.raises(FabricError, match="No bound executor"):
            run_fabric_step(paths, req_sign, executors={}, nodes=[remote_mac])

        # Non-remote driver bound to a 'remote' manifest fails closed
        with pytest.raises(FabricError, match="non-remote driver"):
            run_fabric_step(
                paths,
                req_sign,
                executors={"remote-mac-1": _StubVerifyDriver(remote_mac)},
                nodes=[remote_mac],
            )

        # Finding #10: stable op_id & enrollment_id forwarded and surfaced in receipt & error hints
        client = RemoteMeshClient("http://127.0.0.1:9999", "tok-10")
        seen_op_ids: list[str | None] = []
        aid = "e" * 64

        def _fake_submit(req: Any) -> MeshJobResult:
            seen_op_ids.append(req.op_id)
            return MeshJobResult(
                ok=True,
                op="run_step",
                outcome="completed",
                op_id=req.op_id,
                data={"artifact_id": aid, "exit_code": 0, "step_kind": "build"},
            )

        monkeypatch.setattr(client, "submit_job", _fake_submit)
        monkeypatch.setattr(
            client,
            "download_artifact",
            lambda _aid, _store: (_ for _ in ()).throw(
                MeshOperationError("network blip", code="transport_error", http_status=503)
            ),
        )
        enr_id = "0123456789abcdef0123456789abcdef"
        rdrv = RemoteMeshDriver(
            client,
            node_id="remote-mac-1",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            enrollment_id=enr_id,
            mesh_features=("cas-install", "run-step"),
        )
        custom_op = generate_op_id()
        with pytest.raises(MeshOperationError) as dl_err:
            run_fabric_step(
                paths,
                FabricStepRequest(
                    step=StepKind.BUILD,
                    command=("swift", "build"),
                    output_artifact="build/Out.app",
                    target_node_id="remote-mac-1",
                    op_id=custom_op,
                    expected_enrollment_id=enr_id,
                ),
                executors={"remote-mac-1": rdrv},
                nodes=[remote_mac],
            )
        assert seen_op_ids == [custom_op]
        assert dl_err.value.code == "artifact_download_failed"
        assert dl_err.value.op_id == custom_op
        assert dl_err.value.outcome == "completed"
        assert dl_err.value.hint is not None and custom_op in dl_err.value.hint

        # CLI --op-id and --enrollment-id parse cleanly
        parser = build_parser()
        ns = parser.parse_args(
            [
                "build",
                "--node",
                "remote-mac-1",
                "--op-id",
                custom_op,
                "--enrollment-id",
                enr_id,
                "--",
                "swift",
                "build",
            ]
        )
        assert ns.op_id == custom_op
        assert ns.enrollment_id == enr_id

        # Finding #7: descendant holding stdout open after leader exits is SIGKILL'd cleanly!
        pid_file = tmp_path / "descendant.pid"
        helper_py = tmp_path / "spawn_desc.py"
        helper_py.write_text(
            "import os, signal, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            f"open({str(pid_file)!r}, 'w').write(str(os.getpid()))\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        launcher = tmp_path / "launcher.sh"
        launcher.write_text(
            f'#!/bin/sh\n"{sys.executable}" "{helper_py}" &\nexit 0\n',
            encoding="utf-8",
        )
        os.chmod(launcher, 0o700)
        t0 = time.monotonic()
        with pytest.raises(SubprocessError, match="timed out"):
            run_process_group_bounded(
                [str(launcher)],
                cwd=tmp_path,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin")},
                timeout_seconds=0.4,
                max_stream_bytes=4096,
            )
        assert time.monotonic() - t0 < 5.0
        assert pid_file.exists()
        desc_pid = int(pid_file.read_text(encoding="utf-8").strip())
        # Wait briefly for kernel process teardown and assert descendant is gone
        deadline = time.monotonic() + 2.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(desc_pid, 0)
            except ProcessLookupError:
                alive = False
                break
            time.sleep(0.05)
        assert alive is False

    def test_astra_regressions_verify_policy_dups_bundle_boot_caps_replay_and_bad_png(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "verify-reg")
        n1 = _manifest(
            "mac-1",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
        )
        n2 = _manifest(
            "linux-2",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
        )

        # Finding #4: duplicate target_node_ids rejected upfront
        with pytest.raises(FabricError, match="Duplicate target_node_id"):
            VerifyPlan(
                device_name="d1",
                bundle_id="com.ex.app",
                target_node_ids=("mac-1", "mac-1"),
            )

        # Finding #3: PolicyRule.DENY for StepKind.VERIFY fails closed before touching devices!
        d1 = _StubVerifyDriver(n1)
        d2 = _StubVerifyDriver(n2)
        deny_policy = PolicyConfig(step_rules=((StepKind.VERIFY, PolicyRule.DENY),))
        with pytest.raises(PolicyViolationError):
            run_differential_verify(
                paths,
                VerifyPlan(device_name="d1", bundle_id="com.ex.app"),
                policy=deny_policy,
                executors={"mac-1": d1, "linux-2": d2},
                nodes=[n1, n2],
            )
        assert d1.calls == [] and d2.calls == []

        # Finding #5: bundle_id mismatch in --app AND --artifact-id fails closed before devices!
        wrong_app = tmp_path / "Wrong.app"
        wrong_app.mkdir()
        (wrong_app / "Info.plist").write_text(
            "<plist><dict><key>CFBundleIdentifier</key>"
            "<string>com.ex.other</string></dict></plist>",
            encoding="utf-8",
        )
        with pytest.raises(FabricError, match="does not match requested bundle_id"):
            run_differential_verify(
                paths,
                VerifyPlan(device_name="d1", bundle_id="com.ex.expected", app_path=wrong_app),
                executors={"mac-1": d1, "linux-2": d2},
                nodes=[n1, n2],
            )
        wrong_aid = ArtifactStore(paths).put(wrong_app).artifact_id
        with pytest.raises(FabricError, match="does not match requested bundle_id"):
            run_differential_verify(
                paths,
                VerifyPlan(device_name="d1", bundle_id="com.ex.expected", artifact_id=wrong_aid),
                executors={"mac-1": d1, "linux-2": d2},
                nodes=[n1, n2],
            )
        assert d1.calls == [] and d2.calls == []

        # Finding #6: interrupted boot with last_boot_transition stops started device;
        # normal boot without authoritative transition metadata does NOT stop device!
        d_boot_ki = _StubVerifyDriver(
            n1,
            boot_exc=KeyboardInterrupt(),
            boot_transition_on_exc={
                "did_transition": True,
                "prior_state": "stopped",
                "udid": "11111111-aaaa-4bbb-8ccc-111111111111",
            },
        )
        with pytest.raises(KeyboardInterrupt):
            run_differential_verify(
                paths,
                VerifyPlan(device_name="d1", bundle_id="com.ex.app"),
                executors={"mac-1": d_boot_ki, "linux-2": _StubVerifyDriver(n2)},
                nodes=[n1, n2],
            )
        assert "stop" in d_boot_ki.calls

        d_unknown_owner = _StubVerifyDriver(n1, boot_data={})
        res_unk = run_differential_verify(
            paths,
            VerifyPlan(device_name="d1", bundle_id="com.ex.app"),
            executors={"mac-1": d_unknown_owner, "linux-2": _StubVerifyDriver(n2)},
            nodes=[n1, n2],
        )
        assert res_unk.ok is True
        assert "stop" not in d_unknown_owner.calls
        unk_run = next(r for r in res_unk.runs if r.node_id == "mac-1")
        assert unk_run.cleanup_action == "skipped_unknown_ownership"

        # Finding #16: degraded build-only Mac, guest-simctl KVM for ios, & remote without
        # cas-install are rejected in preflight before touching any device!
        degraded_mac = _manifest(
            "mac-build-only",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            status=NodeStatus.DEGRADED,
            host_os="darwin",
            host_arch="arm64",
            steps=(StepKind.BUILD,),
            platforms=(),
        )
        kvm_guest = _manifest(
            "kvm-guest",
            backend=BackendKind.LINUX_KVM_VM,
            provenance=HardwareProvenance.LINUX_KVM,
            labels=("guest-simctl",),
            platforms=("macos",),
        )
        client16 = RemoteMeshClient("http://127.0.0.1:9999", "tok-16")
        remote_no_cas = RemoteMeshDriver(
            client16,
            node_id="remote-no-cas",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            mesh_features=(),
        )
        remote_no_cas_m = _manifest(
            "remote-no-cas",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            labels=("remote", "apple-hardware"),
        )
        d_deg = _StubVerifyDriver(degraded_mac)
        d_kvm = _StubVerifyDriver(kvm_guest)
        res_caps = run_differential_verify(
            paths,
            VerifyPlan(
                device_name="d1",
                bundle_id="com.ex.other",
                artifact_id=wrong_aid,
                target_node_ids=("mac-build-only", "kvm-guest", "remote-no-cas"),
            ),
            executors={
                "mac-build-only": d_deg,
                "kvm-guest": d_kvm,
                "remote-no-cas": remote_no_cas,
            },
            nodes=[degraded_mac, kvm_guest, remote_no_cas_m],
        )
        assert res_caps.classification == DivergenceKind.ENV_MISMATCH
        assert d_deg.calls == [] and d_kvm.calls == []

        # Finding #17: RemoteMeshDriver.boot_device receives plan.timeout_seconds!
        boot_timeouts: list[float] = []
        r_client17 = RemoteMeshClient("http://127.0.0.1:9999", "tok-17")

        def _fake_submit17(req: Any) -> MeshJobResult:
            if req.op == "boot_device":
                boot_timeouts.append(req.timeout_seconds)
                return MeshJobResult(
                    ok=True,
                    op="boot_device",
                    outcome="completed",
                    data={"lifecycle_transition": "started"},
                )
            if req.op == "screenshot":
                import base64

                return MeshJobResult(
                    ok=True,
                    op="screenshot",
                    outcome="completed",
                    png_b64=base64.b64encode(_solid_png(4, 4, (10, 20, 30, 255))).decode("ascii"),
                )
            return MeshJobResult(ok=True, op=req.op, outcome="completed", detail="ok")

        monkeypatch.setattr(r_client17, "submit_job", _fake_submit17)
        r_mac17 = RemoteMeshDriver(
            r_client17,
            node_id="remote-mac-17",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            mesh_features=("cas-install",),
        )
        r_mac17_m = _manifest(
            "remote-mac-17",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            labels=("remote", "apple-hardware"),
        )
        res17 = run_differential_verify(
            paths,
            VerifyPlan(device_name="d1", bundle_id="com.ex.app", timeout_seconds=185.0),
            executors={"remote-mac-17": r_mac17, "linux-2": _StubVerifyDriver(n2)},
            nodes=[r_mac17_m, n2],
        )
        assert res17.ok is True
        assert boot_timeouts == [185.0]

        # Finding #18: artifact_transfer error_domain classifies as INFRA_ERROR (never divergence!)
        d_art_fail = _StubVerifyDriver(
            n2,
            install_ok=False,
            install_detail="connection reset during download",
            install_data={"error_domain": "artifact_transfer"},
        )
        res18 = run_differential_verify(
            paths,
            VerifyPlan(device_name="d1", bundle_id="com.ex.other", artifact_id=wrong_aid),
            executors={"mac-1": _StubVerifyDriver(n1), "linux-2": d_art_fail},
            nodes=[n1, n2],
        )
        assert res18.classification == DivergenceKind.INFRA_ERROR

        # Finding #25b: invalid palette-index PNG (valid headers, invalid pixel index) fails
        # cleanly per-node as INFRA_ERROR with a .simtrace instead of crashing compare_png_bytes!
        def _png_chunk(ctype: bytes, data: bytes) -> bytes:
            crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
            return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

        bad_palette_png = (
            b"\x89PNG\r\n\x1a\n"
            + _png_chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 3, 0, 0, 0))
            + _png_chunk(b"PLTE", b"\x00\x00\x00")
            + _png_chunk(b"IDAT", zlib.compress(b"\x00\x05"))  # palette index 5 out of range!
            + _png_chunk(b"IEND", b"")
        )
        res25 = run_differential_verify(
            paths,
            VerifyPlan(device_name="d1", bundle_id="com.ex.app"),
            executors={
                "mac-1": _StubVerifyDriver(n1),
                "linux-2": _StubVerifyDriver(n2, png_bytes=bad_palette_png),
            },
            nodes=[n1, n2],
        )
        assert res25.classification == DivergenceKind.INFRA_ERROR
        assert res25.trace_path is not None

        # Finding #12 & #26a: KVM-only 0-node trace keeps target_scope='explicit' & refuses
        # expansion; legacy trace without target_scope/targets refuses --re-run; replay
        # restores channel_tolerance=0, baseline_node_id, settle_seconds, & launch_args warning!
        kvm_trace = tmp_path / "kvm-empty.simtrace"
        res_kvm_only = run_differential_verify(
            paths,
            VerifyPlan(
                device_name="d1",
                bundle_id="com.ex.app",
                target_backends=(BackendKind.LINUX_KVM_VM,),
                trace_out=kvm_trace,
            ),
            executors={"mac-1": _StubVerifyDriver(n1), "linux-2": _StubVerifyDriver(n2)},
            nodes=[n1, n2],
        )
        assert res_kvm_only.classification == DivergenceKind.ENV_MISMATCH
        kvm_bundle = load_simtrace(kvm_trace)
        assert kvm_bundle.replay.target_scope == "explicit"
        assert kvm_bundle.replay.target_backends == (BackendKind.LINUX_KVM_VM,)
        rerun_kvm = replay_simtrace(
            paths,
            kvm_trace,
            re_run=True,
            executors={"mac-1": _StubVerifyDriver(n1), "linux-2": _StubVerifyDriver(n2)},
            nodes=[n1, n2],
        )
        assert rerun_kvm["ok"] is False
        assert rerun_kvm["re_run"]["classification"] == DivergenceKind.ENV_MISMATCH.value

        # Legacy trace with empty targets and target_scope=None refuses --re-run
        legacy_empty_trace = tmp_path / "legacy-empty.simtrace"
        create_simtrace(
            legacy_empty_trace,
            classification=DivergenceKind.ENV_MISMATCH,
            summary="legacy empty",
            runs=[],
            diffs=[],
            replay=SimtraceReplayMetadata(
                device_name="d1",
                platform="ios",
                preset="iphone-17-pro",
                bundle_id="com.ex.app",
                target_backends=(),
                target_nodes=(),
                target_scope=None,
            ),
        )
        with pytest.raises(FabricError, match="target_scope='auto'"):
            replay_simtrace(
                paths,
                legacy_empty_trace,
                re_run=True,
                executors={"mac-1": _StubVerifyDriver(n1), "linux-2": _StubVerifyDriver(n2)},
                nodes=[n1, n2],
            )

        # Replay restores channel_tolerance=0 (1-unit delta still fails!) & surfaces launch_args!
        # Use two mac-native nodes because linux-x86sim rejects launch_args at preflight!
        mac_2 = _manifest(
            "mac-2",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
        )
        tol_trace = tmp_path / "tol0.simtrace"
        d_tol_1 = _StubVerifyDriver(n1, png_bytes=_solid_png(4, 4, (10, 20, 30, 255)))
        d_tol_2 = _StubVerifyDriver(mac_2, png_bytes=_solid_png(4, 4, (11, 20, 30, 255)))
        res_tol = run_differential_verify(
            paths,
            VerifyPlan(
                device_name="d1",
                bundle_id="com.ex.app",
                launch_args=("--dark-mode",),
                channel_tolerance=0,
                max_diff_ratio=0.0,
                baseline_node_id="mac-2",
                trace_out=tol_trace,
            ),
            executors={"mac-1": d_tol_1, "mac-2": d_tol_2},
            nodes=[n1, mac_2],
        )
        assert res_tol.classification == DivergenceKind.RUNTIME_DIVERGENCE
        assert res_tol.baseline_node_id == "mac-2"
        rerun_tol = replay_simtrace(
            paths,
            tol_trace,
            re_run=True,
            executors={"mac-1": d_tol_1, "mac-2": d_tol_2},
            nodes=[n1, mac_2],
        )
        assert rerun_tol["ok"] is False
        assert rerun_tol["re_run"]["classification"] == DivergenceKind.RUNTIME_DIVERGENCE.value
        assert rerun_tol["re_run"]["baseline_node_id"] == "mac-2"
        assert any("launch_args" in w for w in rerun_tol["warnings"])

    def test_astra_recheck_round2_regressions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "recheck2")

        # 1. MacNativeDriver exposes authoritative public node_id & mismatched node_id fails closed
        mac_drv = MacNativeDriver(node_id="real-mac-node")
        assert mac_drv.node_id == "real-mac-node"
        wrong_mac_m = _manifest(
            "spoofed-mac-node",
            backend=BackendKind.MAC_NATIVE,
            provenance=mac_drv.provenance,
            host_os="darwin",
            host_arch="arm64",
        )
        with pytest.raises(FabricError, match="node_id mismatch"):
            run_fabric_step(
                paths,
                FabricStepRequest(step=StepKind.BUILD, command=("swift", "build"), dry_run=True),
                executors={"spoofed-mac-node": mac_drv},
                nodes=[wrong_mac_m],
            )

        # 2. Verify rejects RemoteMeshDriver paired with a 'local' manifest under LOCAL_ONLY!
        c_loc = RemoteMeshClient("http://127.0.0.1:9999", "tok-loc")
        r_spoof = RemoteMeshDriver(
            c_loc,
            node_id="local-spoof",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            mesh_features=("cas-install",),
        )
        spoof_m = _manifest(
            "local-spoof",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            labels=("local",),
        )
        n_ok = _manifest(
            "local-real",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
            labels=("local",),
        )
        res_spoof = run_differential_verify(
            paths,
            VerifyPlan(
                device_name="d1",
                bundle_id="com.ex.app",
                target_node_ids=("local-spoof", "local-real"),
            ),
            policy=PolicyConfig(default_rule=PolicyRule.LOCAL_ONLY),
            executors={"local-spoof": r_spoof, "local-real": _StubVerifyDriver(n_ok)},
            nodes=[spoof_m, n_ok],
        )
        assert res_spoof.classification == DivergenceKind.INFRA_ERROR

        # 3. 132-char CFBundleIdentifier preserved & missing CFBundleIdentifier rejected!
        long_bid = "com.example." + ("a" * 120)
        assert len(long_bid) == 132
        long_app = tmp_path / "Long.app"
        long_app.mkdir()
        (long_app / "Info.plist").write_text(
            f"<plist><dict><key>CFBundleIdentifier</key><string>{long_bid}</string></dict></plist>",
            encoding="utf-8",
        )
        long_m = ArtifactStore(paths).put(long_app)
        assert long_m.bundle_id == long_bid

        no_bid_app = tmp_path / "NoBid.app"
        no_bid_app.mkdir()
        (no_bid_app / "Info.plist").write_text("<plist><dict/></plist>", encoding="utf-8")
        with pytest.raises(FabricError, match="CFBundleIdentifier"):
            run_differential_verify(
                paths,
                VerifyPlan(device_name="d1", bundle_id="com.ex.app", app_path=no_bid_app),
                executors={"local-real": _StubVerifyDriver(n_ok)},
                nodes=[n_ok],
            )

        # 4. Normal failed boot STILL consults last_boot_transition and calls stop_device!
        n_mac = _manifest(
            "mac-r2",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
        )

        class _FailedBootLedgerDriver(_StubVerifyDriver):
            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                self.calls.append("boot")
                self.last_boot_transition = {
                    "did_transition": True,
                    "prior_state": "stopped",
                    "udid": "11111111-aaaa-4bbb-8ccc-111111111111",
                }
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self.node_id,
                    action="boot-device",
                    device=device_name,
                    detail="boot failed with empty data",
                    data={},
                )

        d_fail_boot = _FailedBootLedgerDriver(n_mac)
        res_fb = run_differential_verify(
            paths,
            VerifyPlan(device_name="d1", bundle_id="com.ex.app"),
            executors={"mac-r2": d_fail_boot, "local-real": _StubVerifyDriver(n_ok)},
            nodes=[n_mac, n_ok],
        )
        assert "stop" in d_fail_boot.calls
        fb_run = next(r for r in res_fb.runs if r.node_id == "mac-r2")
        assert fb_run.cleanup_action == "stopped"

        # A different client booted the simulator between ensure and boot.
        class _AdoptedDriver(_FailedBootLedgerDriver):
            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                result = super().boot_device(device_name)
                self.last_boot_transition = {
                    "did_transition": False,
                    "prior_state": "running",
                    "attempted": True,
                }
                return result

            def ensure_device(
                self, spec: DeviceSpec, *, dry_run: bool = False
            ) -> DriverActionResult:
                from dataclasses import replace

                return replace(super().ensure_device(spec), data={"created": True})

        adopted = _AdoptedDriver(n_mac)
        adopted_run = run_differential_verify(
            paths,
            VerifyPlan(device_name="d1", bundle_id="com.ex.app"),
            executors={"mac-r2": adopted, "local-real": _StubVerifyDriver(n_ok)},
            nodes=[n_mac, n_ok],
        )
        assert "stop" not in adopted.calls
        assert (
            next(r for r in adopted_run.runs if r.node_id == "mac-r2").cleanup_action
            == "skipped_already_booted"
        )

        # 5. RemoteMeshDriver.run_step rejects ok=True with nonzero exit_code & unsolicited artifact
        c8 = RemoteMeshClient("http://127.0.0.1:9999", "tok-8")
        r8 = RemoteMeshDriver(
            c8,
            node_id="mac-8",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            enrollment_id="0123456789abcdef0123456789abcdef",
            mesh_features=("cas-install", "run-step"),
        )
        with pytest.raises(FabricError, match="exit_code"):
            MeshJobResult(
                ok=True,
                op="run_step",
                outcome="completed",
                data={"exit_code": 9},
            )
        monkeypatch.setattr(
            c8,
            "submit_job",
            lambda req: MeshJobResult(
                ok=True,
                op="run_step",
                outcome="completed",
                op_id=req.op_id,
                data={"exit_code": 0, "artifact_id": "a" * 64},
            ),
        )
        with pytest.raises(MeshOperationError, match="unsolicited artifact_id"):
            r8.run_step(StepKind.TEST, ["swift", "test"])

        # 6. Explicit op_id rejects local execution AND permits offline remote terminal recovery!
        with pytest.raises(FabricError, match="not a remote mesh executor"):
            run_fabric_step(
                paths,
                FabricStepRequest(
                    step=StepKind.BUILD,
                    command=("swift", "build"),
                    target_node_id="local-real",
                    op_id=generate_op_id(),
                ),
                executors={"local-real": _StubVerifyDriver(n_ok)},
                nodes=[n_ok],
            )
        offline_mac_m = _manifest(
            "mac-8",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            status=NodeStatus.OFFLINE,
            host_os="darwin",
            host_arch="arm64",
            labels=("remote", "apple-hardware"),
        )
        seen_reattach_flags: list[bool] = []

        def _capture_reattach(req: Any) -> MeshJobResult:
            seen_reattach_flags.append(req.reattach_only)
            return MeshJobResult(
                ok=True,
                op="run_step",
                outcome="completed",
                op_id=req.op_id,
                data={"exit_code": 0},
            )

        monkeypatch.setattr(c8, "submit_job", _capture_reattach)
        reattach_op = generate_op_id()
        rec_offline = run_fabric_step(
            paths,
            FabricStepRequest(
                step=StepKind.BUILD,
                command=("swift", "build"),
                target_node_id="mac-8",
                op_id=reattach_op,
                expected_enrollment_id="0123456789abcdef0123456789abcdef",
            ),
            executors={"mac-8": r8},
            nodes=[offline_mac_m],
        )
        assert rec_offline.ok is True
        assert rec_offline.op_id == reattach_op
        assert seen_reattach_flags == [True]

        # Offline signing reattachment MUST respect combined APPLE_HARDWARE_ONLY + LOCAL_ONLY!
        with pytest.raises(PolicyViolationError):
            run_fabric_step(
                paths,
                FabricStepRequest(
                    step=StepKind.SIGN,
                    command=("xcrun", "codesign"),
                    target_node_id="mac-8",
                    op_id=reattach_op,
                    expected_enrollment_id="0123456789abcdef0123456789abcdef",
                ),
                policy=PolicyConfig(default_rule=PolicyRule.LOCAL_ONLY),
                executors={"mac-8": r8},
                nodes=[offline_mac_m],
            )

        # Disabled node in simbox.toml MUST refuse offline reattachment immediately!
        disabled_spec = SimboxProjectSpec(
            project_name="demo",
            nodes=(NodeSpec(name="mac-8", backend=BackendKind.MAC_NATIVE, enabled=False),),
        )
        with pytest.raises(FabricError, match="disabled in simbox"):
            run_fabric_step(
                paths,
                FabricStepRequest(
                    step=StepKind.SIGN,
                    command=("xcrun", "codesign"),
                    target_node_id="mac-8",
                    op_id=reattach_op,
                    expected_enrollment_id="0123456789abcdef0123456789abcdef",
                ),
                spec=disabled_spec,
                executors={"mac-8": r8},
                nodes=[offline_mac_m],
            )

        # 7. Nested log redaction ('detail=token=secret') and multiline TOML whitespace-before-comma
        assert "topsecret123" not in redact_sensitive_text("detail=token=topsecret123")
        multiline_toml = 'command = [\n  "--token"\n  # comment\n  ,\n  "secret-toml-99"\n]\n'
        assert "secret-toml-99" not in redact_sensitive_text(multiline_toml)

        # 8. Failed MeshJobResult decoding preserves stdout_truncated=True when shortened
        failed_res = validate_mesh_job_result(
            "run_step",
            {
                "ok": False,
                "op": "run_step",
                "outcome": "failed",
                "error": "build failed",
                "data": {"stdout": "Z" * (MAX_STEP_LOG_BYTES + 4000), "stdout_truncated": False},
            },
        )
        assert failed_res.data["stdout_truncated"] is True

        # 9. Unsupported x86sim + launch_args rejected in preflight before touching any device!
        d_x86 = _StubVerifyDriver(n_ok)
        res_x86_args = run_differential_verify(
            paths,
            VerifyPlan(
                device_name="d1",
                bundle_id="com.ex.app",
                launch_args=("--arg",),
                target_node_ids=("mac-r2", "local-real"),
            ),
            executors={"mac-r2": _StubVerifyDriver(n_mac), "local-real": d_x86},
            nodes=[n_mac, n_ok],
        )
        assert res_x86_args.classification == DivergenceKind.ENV_MISMATCH
        assert d_x86.calls == []

    def test_local_run_step_records_provenance_audit_when_output_collection_fails(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        ws = tmp_path / "ws"
        ws.mkdir()
        gradlew = ws / "gradlew"
        gradlew.write_text("#!/bin/sh\necho RAN_OK\n", encoding="utf-8")
        os.chmod(gradlew, 0o700)

        local_m = _manifest(
            "local-mac",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            labels=("apple-hardware",),
        )
        with pytest.raises(FabricError, match="does not exist"):
            run_fabric_step(
                paths,
                FabricStepRequest(
                    step=StepKind.BUILD,
                    command=("./gradlew", "assemble"),
                    workspace_root=ws,
                    output_artifact="build/NeverCreated.app",
                    target_node_id="local-mac",
                ),
                executors={"local-mac": _StubVerifyDriver(local_m)},
                nodes=[local_m],
            )
        audit_path = paths.home / "fabric" / "provenance.jsonl"
        assert audit_path.is_file()
        entries = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines()]
        assert len(entries) == 1
        assert entries[0]["node_id"] == "local-mac"
        assert entries[0]["step"] == "build"
        assert entries[0]["provenance"] == HardwareProvenance.APPLE_HARDWARE.value

    def test_verify_preserves_result_when_trace_write_fails_auto_and_explicit(
        self, tmp_path: Path
    ) -> None:
        from simbox.cli.workflow import _format_verify_result

        paths = SimboxPaths(home=tmp_path / "home")
        paths.home.mkdir(parents=True, exist_ok=True)
        # Block automatic trace directory creation by placing a regular file at traces/
        (paths.home / "traces").write_text("not-a-directory", encoding="utf-8")

        n_mac = _manifest(
            "mac-1",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            labels=("apple-hardware",),
        )
        n_lin = _manifest(
            "linux-1",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
        )
        png_red = _solid_png(8, 8, (255, 0, 0, 255))
        png_blue = _solid_png(8, 8, (0, 0, 255, 255))

        # 1. Automatic trace write failure on divergence MUST still return full VerifyResult!
        res_auto = run_differential_verify(
            paths,
            VerifyPlan(
                device_name="d1",
                bundle_id="com.ex.app",
                target_node_ids=("mac-1", "linux-1"),
            ),
            executors={
                "mac-1": _StubVerifyDriver(n_mac, png_bytes=png_red),
                "linux-1": _StubVerifyDriver(n_lin, png_bytes=png_blue),
            },
            nodes=[n_mac, n_lin],
        )
        assert res_auto.ok is False
        assert res_auto.classification == DivergenceKind.RUNTIME_DIVERGENCE
        assert len(res_auto.runs) == 2
        assert len(res_auto.diffs) == 1
        assert res_auto.trace_path is None
        assert res_auto.trace_id is None
        assert res_auto.trace_error is not None and len(res_auto.trace_error) > 0
        formatted = _format_verify_result(res_auto.to_dict())
        assert "Trace Error:" in formatted

        # 2. Explicit --trace-out failure marks ok=False while STILL preserving classification/runs!
        dir_target = tmp_path / "existing-dir"
        dir_target.mkdir()
        res_explicit = run_differential_verify(
            paths,
            VerifyPlan(
                device_name="d1",
                bundle_id="com.ex.app",
                target_node_ids=("mac-1", "linux-1"),
                trace_out=dir_target,
            ),
            executors={
                "mac-1": _StubVerifyDriver(n_mac, png_bytes=png_red),
                "linux-1": _StubVerifyDriver(n_lin, png_bytes=png_red),
            },
            nodes=[n_mac, n_lin],
        )
        assert res_explicit.ok is False
        assert res_explicit.classification == DivergenceKind.PASS
        assert len(res_explicit.runs) == 2
        assert len(res_explicit.diffs) == 1
        assert res_explicit.trace_path is None
        assert (
            res_explicit.trace_error is not None and "directory" in res_explicit.trace_error.lower()
        )

    def test_round67_verify_cleanup_forwards_uuid_and_disables_ambiguous_cli(
        self, tmp_path: Path
    ) -> None:
        """CR R67 T19: Differential verify cleanup passes the verified boot UUID with
        by_uuid=True and allow_ambiguous_cli=False to stop_device."""
        paths = SimboxPaths(home=tmp_path / "simbox")
        udid = "11111111-aaaa-4bbb-8ccc-111111111111"
        png = encode_rgba8_png(2, 2, bytes([20, 120, 220, 255] * 4))
        n_mac = _manifest(
            "mac-1",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
        )
        n_lin = _manifest(
            "linux-1",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
            host_os="linux",
        )
        drv_mac = _StubVerifyDriver(n_mac, png_bytes=png)
        drv_lin = _StubVerifyDriver(
            n_lin,
            png_bytes=png,
            boot_data={"lifecycle_transition": "started", "udid": udid},
        )
        res = run_differential_verify(
            paths,
            VerifyPlan(
                device_name="phone",
                bundle_id="com.ex.app",
                target_node_ids=("mac-1", "linux-1"),
            ),
            executors={"mac-1": drv_mac, "linux-1": drv_lin},
            nodes=[n_mac, n_lin],
        )
        assert res.ok is True
        assert drv_lin.stop_calls == [(udid, True, False)]


@pytest.mark.parametrize("source", ["inventory", "folder", "created", "uninitialized", "rewritten"])
@pytest.mark.parametrize("replacement", [True, False])
def test_round69_verify_pins_ensured_uuid_and_device_path_before_boot(
    tmp_path: Path, source: str, replacement: bool
) -> None:
    """Ensure-to-boot pinning: _run_verify_on_node forwards expected_uuid and expected_device_path
    from ensure_device to LinuxX86SimDriver.boot_device, refusing replacements before start."""
    from unittest.mock import Mock

    from simbox.fabric import verify as verify_mod
    from simbox.fabric.artifacts import ArtifactStore
    from simbox.fabric.drivers import LinuxX86SimDriver
    from simbox.fabric.models import NodeCapabilityManifest
    from simbox.native.client import NativeSimulatorClient
    from simbox.native.models import X86SimDevice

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
            model="iPhone 17 Pro",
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
    run = verify_mod._run_verify_on_node(
        driver,
        manifest,
        plan=VerifyPlan("phone", "com.example.test", keep_running=True),
        store=ArtifactStore(paths),
        resolved_artifact_id=None,
        run_id="r69-bind",
    )
    assert not run.ok and run.stage == "boot"
    assert client.start_device.call_count == (0 if replacement else 1)
    if not replacement:
        kwargs = client.start_device.call_args.kwargs
        assert kwargs["device_path"] == Path(dev_a.path)
        assert kwargs.get("expected_uuid") == (None if source == "uninitialized" else udid_a)


@pytest.mark.parametrize(
    "case",
    [
        "stable",
        "rotate",
        "foreign",
        "embedded_foreign",
        "current_udid_control",
        "missing_uuid",
        "did_transition_false",
        "cleanup_succeeded",
        "uuid_conflict",
        "matching_last",
        "stale_last",
    ],
)
def test_round70_verify_op_scoped_transition_ledger_and_conflict_vetoes(
    tmp_path: Path, case: str
) -> None:
    """R70/R71 PRRT_kwDOWLcHvc7EGyJo & PRRT_kwDOWLcHvc7EHzp6: verify reads boot transition once
    for the current op_id, rejects foreign/embedded op_id and UUID conflicts even when the current
    boot result has UUID A, preserves cleanup vetoes, and never falls back to plain-name stop."""
    from simbox.fabric import verify as verify_mod

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    manifest = _manifest(
        "worker", backend=BackendKind.LINUX_X86SIM, provenance=HardwareProvenance.LINUX_EMULATED
    )
    reads: list[str] = []

    class _LedgerDriver(_StubVerifyDriver):
        def get_boot_transition(self, op_id: str) -> dict[str, Any] | None:
            reads.append(op_id)
            if case in {
                "matching_last",
                "stale_last",
                "missing_uuid",
                "embedded_foreign",
                "current_udid_control",
            }:
                return None
            uid = udid_b if case == "rotate" and len(reads) > 1 else udid_a
            return {
                "op_id": "other-op" if case == "foreign" else op_id,
                "udid": uid,
                "did_transition": True,
            }

        def boot_device(
            self, device_name: str, *, preset: str | None = None, dry_run: bool = False
        ) -> DriverActionResult:
            if case == "missing_uuid":
                self.last_boot_transition = {"op_id": "current", "did_transition": True}
            else:
                self.last_boot_transition = {
                    "op_id": "current" if case == "matching_last" else "other-op",
                    "udid": udid_a,
                    "did_transition": True,
                }
            return super().boot_device(device_name, preset=preset, dry_run=dry_run)

    data: dict[str, Any] = {
        "boot_op_id": "current",
        "lifecycle_transition": "started",
        "did_transition": case != "did_transition_false",
    }
    if case in {"foreign", "embedded_foreign", "current_udid_control"}:
        data["udid"] = udid_a
    if case == "embedded_foreign":
        data["boot_transition"] = {"op_id": "other-op", "udid": udid_a, "did_transition": True}
    if case == "cleanup_succeeded":
        data["cleanup_succeeded"] = True
    if case == "uuid_conflict":
        data["device_uuid"] = udid_b

    drv = _LedgerDriver(manifest, boot_data=data)
    verify_mod._run_verify_on_node(
        drv,
        manifest,
        plan=VerifyPlan("phone", "com.ex.app"),
        store=ArtifactStore(SimboxPaths(home=tmp_path / "box")),
        resolved_artifact_id=None,
        run_id="r70-ledger",
    )
    if case in {"stable", "rotate"}:
        assert reads == ["current"]
    else:
        assert len(reads) <= 1
    assert drv.stop_calls == (
        [(udid_a, True, False)]
        if case in {"stable", "rotate", "matching_last", "current_udid_control"}
        else []
    )


def test_round71_boot_pin_never_dropped_and_mac_native_honors_expected_uuid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CR R71 PRRT_kwDOWLcHvc7EHzpQ: call_driver_boot_device refuses dropping expected_uuid or
    expected_device_path on any driver lacking support, while MacNativeDriver enforces expected_uuid
    via exact-UDID selection without booting a replacement simulator."""
    import subprocess

    from simbox.fabric.drivers.mac_native import MacNativeDriver
    from simbox.fabric.protocol import call_driver_boot_device

    udid_a = "11111111-AAAA-4BBB-8CCC-111111111111"
    udid_b = "22222222-AAAA-4BBB-8CCC-222222222222"

    class _NoPinMacDriver:
        backend = BackendKind.MAC_NATIVE
        calls: list[str]

        def __init__(self) -> None:
            self.calls = []

        def boot_device(
            self, device_name: str, *, preset: str | None = None, dry_run: bool = False
        ) -> DriverActionResult:
            del preset, dry_run
            self.calls.append(device_name)
            return DriverActionResult(
                ok=True, backend=self.backend, node_id="mac", action="boot-device"
            )

    no_pin = _NoPinMacDriver()
    with pytest.raises(FabricError, match="cannot enforce 'expected_uuid'"):
        call_driver_boot_device(no_pin, "phone", expected_uuid=udid_a)
    with pytest.raises(FabricError, match="cannot enforce 'expected_device_path'"):
        call_driver_boot_device(no_pin, "phone", expected_device_path="/tmp/device-a64-phone")
    assert no_pin.calls == []
    assert call_driver_boot_device(no_pin, "phone").ok is True
    assert no_pin.calls == ["phone"]

    # MacNativeDriver resolves by exact expected_uuid even if name 'phone' now belongs to B.
    mac_drv = MacNativeDriver(node_id="mac-pin")
    monkeypatch.setattr(mac_drv, "_require_binary", lambda name, **_kw: f"/usr/bin/{name}")
    monkeypatch.setattr(
        mac_drv,
        "list_devices",
        lambda: [
            {"name": "old-phone", "udid": udid_a, "state": "Shutdown", "isAvailable": True},
            {"name": "phone", "udid": udid_b, "state": "Shutdown", "isAvailable": True},
        ],
    )
    simctl_cmds: list[list[str]] = []

    def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        simctl_cmds.append(list(argv))
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(mac_drv, "_run_tool", _fake_run)
    monkeypatch.setattr("simbox.fabric.drivers.mac_native.run_bounded", _fake_run)
    res = call_driver_boot_device(mac_drv, "phone", expected_uuid=udid_a)
    assert res.ok is True
    assert any(cmd[-2:] == ["boot", udid_a] for cmd in simctl_cmds)
    assert not any(udid_b in cmd for cmd in simctl_cmds)
    # Missing pinned UUID must fail without creating a simulator even when preset is supplied.
    with pytest.raises(FabricError, match="Pinned macOS simulator"):
        call_driver_boot_device(
            mac_drv,
            "phone",
            preset="iPhone 16 Pro",
            expected_uuid="33333333-AAAA-4BBB-8CCC-333333333333",
        )
    assert not any("create" in cmd for cmd in simctl_cmds)


def test_round72_non_x86sim_kwargs_boot_refused_and_mac_stop_selector_guards() -> None:
    """CR R72 PRRT_kwDOWLcHvc7EIoGD & PRRT_kwDOWLcHvc7EIoF0:
    - call_driver_boot_device only forwards pins through **kwargs for LINUX_X86SIM drivers;
      other backends must declare expected_uuid / expected_device_path explicitly.
    - call_driver_stop_device rejects MAC_NATIVE stops with by_uuid=True on a non-UUID name
      or by_uuid=False on a UUID-shaped name while keeping valid UUID and unqualified stops."""
    from simbox.fabric.protocol import call_driver_boot_device, call_driver_stop_device

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"

    class _KwargsMacDriver:
        backend = BackendKind.MAC_NATIVE

        def __init__(self) -> None:
            self.boot_calls: list[tuple[str, dict[str, Any]]] = []
            self.stop_calls: list[str] = []

        def boot_device(self, device_name: str, **kwargs: Any) -> DriverActionResult:
            self.boot_calls.append((device_name, dict(kwargs)))
            return DriverActionResult(
                ok=True, backend=self.backend, node_id="mac", action="boot-device"
            )

        def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult:
            del dry_run
            self.stop_calls.append(device_name)
            return DriverActionResult(
                ok=True, backend=self.backend, node_id="mac", action="stop-device"
            )

    mac = _KwargsMacDriver()
    with pytest.raises(FabricError, match="cannot enforce 'expected_uuid'"):
        call_driver_boot_device(mac, "phone", expected_uuid=udid_a)
    with pytest.raises(FabricError, match="cannot enforce 'expected_device_path'"):
        call_driver_boot_device(mac, "phone", expected_device_path="/tmp/device-a64-phone")
    assert mac.boot_calls == []
    assert call_driver_boot_device(mac, "phone").ok is True
    assert len(mac.boot_calls) == 1

    # Mac stop selector guards
    with pytest.raises(FabricError, match="by_uuid=True"):
        call_driver_stop_device(mac, "phone", by_uuid=True)
    with pytest.raises(FabricError, match="UUID-shaped"):
        call_driver_stop_device(mac, udid_a, by_uuid=False)
    assert mac.stop_calls == []
    assert call_driver_stop_device(mac, udid_a, by_uuid=True).ok is True
    assert call_driver_stop_device(mac, "phone", by_uuid=False).ok is True
    assert call_driver_stop_device(mac, "phone").ok is True
    assert mac.stop_calls == [udid_a, "phone", "phone"]


@pytest.mark.parametrize(
    "case",
    [
        "stale",
        "unscoped",
        "matching",
        "conflict",
        "ensure-conflict",
        "disagree",
        "cleaned",
        "getter",
        "foreign",
        "denied",
        "getter-cleaned",
    ],
)
@pytest.mark.parametrize("backend", [BackendKind.LINUX_X86SIM, BackendKind.MAC_NATIVE])
def test_verify_cleanup_requires_a_uuid_for_this_operation(
    tmp_path: Path, case: str, backend: BackendKind
) -> None:
    from dataclasses import replace

    from simbox.fabric import verify

    uid = "11111111-aaaa-4bbb-8ccc-111111111111"
    other = "22222222-aaaa-4bbb-8ccc-222222222222"
    linux = backend is BackendKind.LINUX_X86SIM
    manifest = _manifest(
        "node",
        backend=backend,
        provenance=HardwareProvenance.LINUX_EMULATED
        if linux
        else HardwareProvenance.APPLE_HARDWARE,
        host_os="linux" if linux else "darwin",
    )

    reads: list[str] = []

    class Driver(_StubVerifyDriver):
        def get_boot_transition(self, op: str) -> dict[str, object] | None:
            reads.append(op)
            if case not in ("getter", "foreign", "denied", "getter-cleaned"):
                return None
            return {
                "op_id": "old" if case == "foreign" else op,
                "did_transition": True,
                "udid": uid if len(reads) == 1 else other,
            }

        def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
            result = super().ensure_device(spec)
            return replace(
                result,
                data={"udid": uid, "device_uuid": other if case == "ensure-conflict" else uid},
            )

        def boot_device(
            self,
            device_name: str,
            *,
            preset: str | None = None,
            dry_run: bool = False,
            expected_uuid: str | None = None,
        ) -> DriverActionResult:
            result = super().boot_device(device_name)
            self.last_boot_transition = {"did_transition": True, "udid": uid}
            if case != "unscoped":
                self.last_boot_transition["op_id"] = "old" if case == "stale" else "current"
            data: dict[str, Any] = {"lifecycle_transition": "started", "boot_op_id": "current"}
            data["did_transition"] = case != "denied"
            if case == "disagree":
                self.last_boot_transition["did_transition"] = False
            if case in ("cleaned", "getter-cleaned"):
                data["cleanup_succeeded"] = True
            if case == "conflict":
                data["udid"] = other
            return replace(result, data=data)

    driver = Driver(manifest)
    run = verify._run_verify_on_node(
        driver,
        manifest,
        plan=VerifyPlan(uid, "com.ex.app"),
        store=ArtifactStore(SimboxPaths(home=tmp_path / "box")),
        resolved_artifact_id=None,
        run_id="r",
    )
    assert reads == ([] if case == "ensure-conflict" else ["current"])
    if case in ("matching", "getter"):
        assert driver.stop_calls == [(uid, True, False)]
    else:
        assert not driver.stop_calls
        if case == "ensure-conflict":
            assert "boot" not in driver.calls
        if case in ("stale", "unscoped"):
            assert run.cleanup_action == "skipped_unverified_identity"
            assert any("verified simulator UUID" in warning for warning in run.warnings)


@pytest.mark.parametrize("mode", ["timeout", "busy"])
@pytest.mark.parametrize("cached", [False, True])
def test_round90_probe_early_exit_does_not_read_driver_properties(
    monkeypatch: pytest.MonkeyPatch, mode: str, cached: bool
) -> None:
    """CR R90 PRRT_kwDOWLcHvc7EPNzJ: Expired-deadline and busy early-exit responses in
    probe_driver_defensively never read blocking driver.node_id or driver.provenance properties."""
    import time

    from simbox.fabric import protocol as proto_mod
    from simbox.fabric.protocol import probe_driver_defensively

    reads: list[str] = []

    class _PropertyDriver:
        backend = BackendKind.LINUX_X86SIM

        @property
        def node_id(self) -> str:
            reads.append("node_id")
            return "blocking-node"

        @property
        def provenance(self) -> HardwareProvenance:
            reads.append("provenance")
            return HardwareProvenance.LINUX_EMULATED

        def probe_capabilities(self) -> NodeCapabilityManifest:
            raise AssertionError("probe_capabilities must not be invoked on early exit")

    drv = _PropertyDriver()
    if mode == "busy":
        monkeypatch.setattr(proto_mod, "_claim_driver_probe", lambda _key: (False, False))

    manifest = probe_driver_defensively(
        drv,  # type: ignore[arg-type]
        backend=BackendKind.LINUX_X86SIM,
        deadline=(time.monotonic() - 1.0) if mode == "timeout" else None,
        fallback_node_id="cached-node" if cached else None,
        fallback_provenance=HardwareProvenance.APPLE_HARDWARE if cached else None,
    )
    assert reads == []
    assert manifest.status is NodeStatus.OFFLINE
    if cached:
        assert manifest.node_id == "cached-node"
        assert manifest.provenance is HardwareProvenance.APPLE_HARDWARE
    else:
        assert manifest.node_id == f"local-{BackendKind.LINUX_X86SIM.value}"
        assert manifest.provenance is HardwareProvenance.LINUX_EMULATED


def test_round90_mesh_worker_and_stop_wrapper_refuse_unenforceable_x86sim_by_uuid(
    tmp_path: Path,
) -> None:
    """Stop85 worker boundary: call_driver_stop_device and execute_mesh_job refuse by_uuid=True
    (and by_uuid=False on UUID-shaped targets) when a LINUX_X86SIM driver accepts
    allow_ambiguous_cli but lacks by_uuid support."""
    from simbox.deploy.mesh_worker import execute_mesh_job
    from simbox.fabric.mesh_protocol import MeshJobRequest
    from simbox.fabric.protocol import call_driver_stop_device

    udid_a = "aaaaaaaa-1111-4222-8333-444444444444"
    calls: list[tuple[str, bool]] = []

    class _LegacyStopX86Driver:
        backend = BackendKind.LINUX_X86SIM

        def stop_device(
            self,
            device_name: str,
            *,
            dry_run: bool = False,
            allow_ambiguous_cli: bool = True,
        ) -> DriverActionResult:
            del dry_run
            calls.append((device_name, allow_ambiguous_cli))
            return DriverActionResult(
                ok=True,
                backend=self.backend,
                node_id="worker",
                action="stop-device",
                device=device_name,
            )

    drv = _LegacyStopX86Driver()
    req = MeshJobRequest(
        node_id="worker",
        op="stop_device",
        params={"device_name": udid_a, "by_uuid": True, "allow_ambiguous_cli": False},
    )
    res = execute_mesh_job(drv, req, node_id="worker", work_dir=tmp_path)  # type: ignore[arg-type]
    assert res.ok is False
    assert "by_uuid" in res.detail
    assert calls == []

    with pytest.raises(FabricError, match="by_uuid=True"):
        call_driver_stop_device(drv, udid_a, by_uuid=True, allow_ambiguous_cli=False)
    with pytest.raises(FabricError, match="by_uuid=False"):
        call_driver_stop_device(drv, udid_a, by_uuid=False, allow_ambiguous_cli=False)
    assert calls == []
    # Display-name stop with by_uuid=False on a non-UUID name remains allowed when
    # allow_ambiguous_cli is enforced.
    assert call_driver_stop_device(drv, "phone", by_uuid=False, allow_ambiguous_cli=False).ok
    assert calls == [("phone", False)]


@pytest.mark.parametrize("transport", ["direct", "remote"])
@pytest.mark.parametrize("scope", ["agree", "foreign", "omitted"])
@pytest.mark.parametrize("embedded", [True, False])
def test_round90_remote_mesh_boot_distinguishes_job_op_id_from_worker_inline_op_id(
    transport: str, scope: str, embedded: bool
) -> None:
    """Mesh-op87 adapter boundary: RemoteMeshDriver._to_action_result validates worker inline
    and nested boot transition op_ids BEFORE overwriting public data['op_id'] with the transport
    job ID, preserves public data['op_id'] for delivery recovery, allows valid remote boots to
    retain ownership, and never trusts an arbitrary outcome field as proof of remote origin."""
    from unittest.mock import Mock

    from simbox.fabric.drivers.remote_mesh import RemoteMeshClient, RemoteMeshDriver
    from simbox.fabric.mesh_protocol import MeshJobResult
    from simbox.fabric.protocol import reconcile_boot_cleanup

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    data: dict[str, Any] = {
        "udid": udid_a,
        "boot_op_id": "boot-id",
        "did_transition": True,
        "outcome": "completed",
    }
    if scope != "omitted":
        data["op_id"] = "other-id" if scope == "foreign" else "boot-id"
    if embedded:
        data["boot_transition"] = {"op_id": "boot-id", "udid": udid_a, "did_transition": True}

    if transport == "remote":
        client = Mock(spec=RemoteMeshClient)
        driver: Any = RemoteMeshDriver(
            client,
            node_id="worker",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
        )
        client.submit_job.return_value = MeshJobResult.from_dict(
            "boot_device",
            MeshJobResult(ok=True, op="boot_device", data=data, outcome="completed").to_dict(),
        )
        result = driver.boot_device("phone")
        assert result.data["op_id"] == client.submit_job.call_args.args[0].op_id
    else:
        driver = Mock(spec=[])
        result = DriverActionResult(
            ok=True,
            backend=BackendKind.LINUX_X86SIM,
            action="boot-device",
            node_id="worker",
            data=data,
        )

    owned, _, uncertain, _, uid = reconcile_boot_cleanup(
        driver,
        boot_res=result,
        boot_exc=None,
        created_by_ensure=False,
    )
    if scope == "foreign":
        assert (owned, uncertain, uid) == (False, True, None)
    else:
        assert (owned, uncertain, uid) == (True, False, udid_a)


@pytest.mark.parametrize(
    "case",
    ["repeat", "restart", "late", "nested_only", "conflict_job_eq_boot", "nested_conflict"],
)
@pytest.mark.parametrize("valid", [False, True])
def test_round90_remote_mesh_boot_scope_survives_repeat_restart_eviction_and_all_consumers(
    case: str, valid: bool
) -> None:
    """Mesh-scope88 stateless binding: Worker boot op_id conflicts and valid transport job IDs
    are bound directly to the response data before overwriting public data['op_id'], surviving
    repeated job IDs, serialization round-trips with a fresh driver, >1024 subsequent jobs,
    and working consistently across protocol, topology, and warm_pool."""
    from unittest.mock import Mock

    from simbox.fabric.drivers.remote_mesh import RemoteMeshClient, RemoteMeshDriver
    from simbox.fabric.mesh_protocol import MeshJobResult
    from simbox.fabric.protocol import reconcile_boot_cleanup, resolve_boot_transition_record
    from simbox.fabric.topology import _extract_scoped_boot_udid, _should_rollback_boot_result
    from simbox.fabric.warm_pool import _inspect_action_data_identity

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    client = Mock(spec=RemoteMeshClient)

    def _make_driver() -> RemoteMeshDriver:
        return RemoteMeshDriver(
            client,
            node_id="worker",
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
        )

    driver = _make_driver()
    job = "transport-job"
    boot = job if case == "conflict_job_eq_boot" else "worker-boot"

    def _submit(ok_scope: bool, job_op: str) -> DriverActionResult:
        data: dict[str, Any] = {
            "udid": udid_a,
            "boot_op_id": boot,
            "did_transition": True,
            "op_id": boot if ok_scope else "wrong-boot",
            "boot_transition": {"op_id": boot, "udid": udid_a, "did_transition": True},
        }
        if case == "nested_only":
            del data["did_transition"]
            data["boot_transition"]["op_id"] = data.pop("op_id")
        elif case == "nested_conflict":
            data["boot"] = {"op_id": data.pop("op_id")}
        client.submit_job.return_value = MeshJobResult.from_dict(
            "boot_device",
            MeshJobResult(
                ok=True, op="boot_device", data=data, outcome="completed", op_id=job_op
            ).to_dict(),
        )
        return driver.boot_device("phone", op_id=job_op)

    first = _submit(valid, job)

    def _assert_all_consumers(drv: RemoteMeshDriver, res: DriverActionResult) -> None:
        assert res.data["op_id"] == job
        owned, _, uncertain, _, uid = reconcile_boot_cleanup(
            drv, boot_res=res, boot_exc=None, created_by_ensure=False
        )
        assert (owned, uncertain, uid) == ((True, False, udid_a) if valid else (False, True, None))
        trans = resolve_boot_transition_record(drv, boot_res=res, boot_exc=None)
        if valid:
            assert _extract_scoped_boot_udid(res, trans) == udid_a
            assert _should_rollback_boot_result(res, transition_rec=trans) is True
            aliases, conflict = _inspect_action_data_identity(
                res.data, backend=BackendKind.LINUX_X86SIM, driver=drv
            )
            assert conflict is False
            assert udid_a in aliases
        else:
            with pytest.raises(FabricError):
                _extract_scoped_boot_udid(res, trans)
            assert _should_rollback_boot_result(res, transition_rec=trans) is False
            aliases, conflict = _inspect_action_data_identity(
                res.data, backend=BackendKind.LINUX_X86SIM, driver=drv
            )
            assert conflict is True
            assert aliases == ()

    _assert_all_consumers(driver, first)

    if case == "repeat":
        _submit(not valid, job)
    elif case == "late":
        for idx in range(1025):
            _submit(True, f"transport-{idx}")
    else:
        driver = _make_driver()
        first = DriverActionResult.from_dict(first.to_dict())

    _assert_all_consumers(driver, first)

    # A direct (non-remote) driver cannot bypass inline op_id validation by setting mesh_op_id.
    if case == "repeat" and not valid:
        spoofed = DriverActionResult(
            ok=True,
            backend=BackendKind.LINUX_X86SIM,
            action="boot-device",
            node_id="worker",
            data={
                "udid": udid_a,
                "boot_op_id": "worker-boot",
                "did_transition": True,
                "op_id": "wrong-boot",
                "mesh_op_id": "wrong-boot",
                "outcome": "completed",
            },
        )
        direct_drv = Mock(spec=[])
        assert reconcile_boot_cleanup(
            direct_drv, boot_res=spoofed, boot_exc=None, created_by_ensure=False
        ) == (False, False, True, False, None)
        assert _inspect_action_data_identity(
            spoofed.data, backend=BackendKind.LINUX_X86SIM, driver=direct_drv
        ) == ((), True)


@pytest.mark.parametrize("via_cas", [False, True])
def test_verify_android_apk_identity(tmp_path: Path, via_cas: bool) -> None:
    paths = SimboxPaths(home=tmp_path / "home")
    apk = tmp_path / "Demo.apk"
    apk.write_bytes(apk_bytes())
    plan = VerifyPlan(
        device_name="phone",
        platform="android",
        app_path=None if via_cas else apk,
        artifact_id=ArtifactStore(paths).put(apk).artifact_id if via_cas else None,
    )
    nodes = [
        _manifest(
            name,
            backend=BackendKind.ANDROID,
            provenance=HardwareProvenance.ANDROID_HOST,
            platforms=("android",),
        )
        for name in ("pixel1", "pixel2")
    ]
    drivers = {node.node_id: _StubVerifyDriver(node) for node in nodes}
    result = run_differential_verify(paths, plan, executors=drivers, nodes=nodes)
    assert result.ok and len(result.runs) == 2
    for driver in drivers.values():
        assert driver.calls == [
            "ensure",
            "boot",
            "install:Demo.apk",
            "launch",
            "screenshot",
            "stop",
        ]
        assert driver.launched_package == "com.ex.demo"


def test_verify_rejects_android_launch_args_before_setup(tmp_path: Path) -> None:
    paths = SimboxPaths(home=tmp_path / "home")
    node = _manifest(
        "android",
        backend=BackendKind.ANDROID,
        provenance=HardwareProvenance.LINUX_EMULATED,
        platforms=("android",),
    )
    driver = _StubVerifyDriver(node)
    plan = VerifyPlan(
        device_name="phone",
        bundle_id="com.ex.demo",
        platform="android",
        target_node_ids=(node.node_id,),
        launch_args=("--debug",),
    )
    result = run_differential_verify(paths, plan, executors={node.node_id: driver}, nodes=[node])
    assert result.classification == DivergenceKind.ENV_MISMATCH
    assert "launch_args" in result.runs[0].detail
    assert driver.calls == []


def test_verify_auto_selection_records_launch_args_rejection_when_under_two_remain(
    tmp_path: Path,
) -> None:
    paths = SimboxPaths(home=tmp_path / "home")
    mac = _manifest(
        "mac-a",
        backend=BackendKind.MAC_NATIVE,
        provenance=HardwareProvenance.APPLE_HARDWARE,
        platforms=("ios",),
    )
    linux = _manifest(
        "linux-a",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        platforms=("ios",),
    )
    mac_driver = _StubVerifyDriver(mac)
    linux_driver = _StubVerifyDriver(linux)
    plan = VerifyPlan(
        device_name="phone",
        bundle_id="com.ex.demo",
        platform="ios",
        launch_args=("--debug",),
    )
    result = run_differential_verify(
        paths,
        plan,
        executors={mac.node_id: mac_driver, linux.node_id: linux_driver},
        nodes=[mac, linux],
    )
    assert result.classification == DivergenceKind.ENV_MISMATCH
    assert any(r.node_id == "linux-a" and "launch_args" in r.detail for r in result.runs)
    assert mac_driver.calls == []
    assert linux_driver.calls == []


def test_verify_auto_selection_ignores_rejected_candidate_when_two_compatible_remain(
    tmp_path: Path,
) -> None:
    paths = SimboxPaths(home=tmp_path / "home")
    mac1 = _manifest(
        "mac-a",
        backend=BackendKind.MAC_NATIVE,
        provenance=HardwareProvenance.APPLE_HARDWARE,
        platforms=("ios",),
    )
    mac2 = _manifest(
        "mac-b",
        backend=BackendKind.MAC_NATIVE,
        provenance=HardwareProvenance.APPLE_HARDWARE,
        platforms=("ios",),
    )
    linux = _manifest(
        "linux-a",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        platforms=("ios",),
    )
    png = _solid_png(4, 4, (10, 20, 30, 255))
    mac1_driver = _StubVerifyDriver(mac1, png_bytes=png)
    mac2_driver = _StubVerifyDriver(mac2, png_bytes=png)
    linux_driver = _StubVerifyDriver(linux, png_bytes=png)
    plan = VerifyPlan(
        device_name="phone",
        bundle_id="com.ex.demo",
        platform="ios",
        launch_args=("--debug",),
    )
    result = run_differential_verify(
        paths,
        plan,
        executors={
            mac1.node_id: mac1_driver,
            mac2.node_id: mac2_driver,
            linux.node_id: linux_driver,
        },
        nodes=[mac1, mac2, linux],
    )
    assert result.classification == DivergenceKind.PASS
    assert {r.node_id for r in result.runs} == {"mac-a", "mac-b"}
    assert linux_driver.calls == []
