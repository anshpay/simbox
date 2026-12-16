"""Isolated unit tests for the Simbox Fabric facade and CLI commands."""

from __future__ import annotations

import json
import os
import plistlib
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

import simbox.fabric as fabric_pkg
from simbox.cli import build_parser, main
from simbox.cli.completion import generate_completion
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    StepKind,
)
from simbox.fabric.protocol import DriverRegistry

_REAL_SHUTIL_WHICH = shutil.which


class _FakeDriver:
    """Deterministic in-memory SimboxDriver stub for isolated CLI tests."""

    def __init__(
        self,
        *,
        backend: BackendKind,
        provenance: HardwareProvenance,
        node_id: str,
        status: NodeStatus = NodeStatus.READY,
        host_os: str = "linux",
        host_arch: str = "x86_64",
        gpu_available: bool = True,
        gpu_name: str | None = "FakeGPU",
        supported_platforms: tuple[str, ...] = ("ios", "ipados", "watchos", "tvos", "visionos"),
        supported_steps: tuple[StepKind, ...] = (
            StepKind.BOOT,
            StepKind.DEV_RUN,
            StepKind.BUILD,
            StepKind.TEST,
            StepKind.XCTEST,
            StepKind.VERIFY,
            StepKind.SWEEP,
        ),
        labels: tuple[str, ...] = ("local", "linux"),
        fail_boot: bool = False,
        fail_stop: bool = False,
    ) -> None:
        self._backend = backend
        self._provenance = provenance
        self._node_id = node_id
        self._status = status
        self._host_os = host_os
        self._host_arch = host_arch
        self._gpu_available = gpu_available
        self._gpu_name = gpu_name
        self._supported_platforms = supported_platforms
        self._supported_steps = supported_steps
        self._labels = labels
        self._fail_boot = fail_boot
        self._fail_stop = fail_stop
        self.calls: list[tuple[str, str, bool]] = []
        self._running: set[str] = set()

    @property
    def backend(self) -> BackendKind:
        return self._backend

    @property
    def provenance(self) -> HardwareProvenance:
        return self._provenance

    def probe_capabilities(
        self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
    ) -> NodeCapabilityManifest:
        merged_labels = tuple(dict.fromkeys((*self._labels, *labels)))
        return NodeCapabilityManifest(
            node_id=node_id or self._node_id,
            backend=self._backend,
            provenance=self._provenance,
            status=self._status,
            host_os=self._host_os,
            host_arch=self._host_arch,
            cpu_cores=8,
            memory_gb=16.0,
            gpu_available=self._gpu_available,
            gpu_name=self._gpu_name,
            supported_platforms=self._supported_platforms,
            supported_runtimes=("ios-27.2",),
            supported_steps=self._supported_steps,
            labels=merged_labels,
            probed_at="2026-01-01T00:00:00Z",
        )

    def list_devices(self) -> list[dict[str, Any]]:
        return [{"name": name, "state": "running", "home": True} for name in sorted(self._running)]

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        self.calls.append(("ensure", spec.name, dry_run))
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="ensure-device",
            device=spec.name,
            detail=f"Ensured {spec.name}",
        )

    def boot_device(
        self, device_name: str, *, preset: str | None = None, dry_run: bool = False
    ) -> DriverActionResult:
        self.calls.append(("boot", device_name, dry_run))
        if self._fail_boot:
            return DriverActionResult(
                ok=False,
                backend=self._backend,
                node_id=self._node_id,
                action="boot-device",
                device=device_name,
                detail=f"Simulated boot failure for {device_name}",
            )
        if not dry_run:
            self._running.add(device_name)
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="boot-device",
            device=device_name,
            detail=f"Booted {device_name} ({preset or 'default'})",
        )

    def stop_device(
        self, device_name: str, *, allow_ambiguous_cli: bool = True, dry_run: bool = False
    ) -> DriverActionResult:
        self.calls.append(("stop", device_name, dry_run))
        if self._fail_stop:
            return DriverActionResult(
                ok=False,
                backend=self._backend,
                node_id=self._node_id,
                action="stop-device",
                device=device_name,
                detail=f"Simulated stop failure for {device_name}",
            )
        if not dry_run:
            self._running.discard(device_name)
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="stop-device",
            device=device_name,
            detail=f"Stopped {device_name}",
        )

    def install_app(
        self, device_name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult:
        _ = (app_path, timeout)
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="install-app",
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
        _ = (bundle_id, args, timeout)
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="launch-app",
            device=device_name,
        )

    def screenshot(
        self, device_name: str, output_path: Path, *, timeout: float = 30.0
    ) -> DriverActionResult:
        _ = (output_path, timeout)
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="screenshot",
            device=device_name,
        )


def _make_linux_registry(
    *, fail_boot: bool = False, fail_stop: bool = False
) -> tuple[DriverRegistry, _FakeDriver]:
    driver = _FakeDriver(
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        node_id="local-linux-x86sim",
        fail_boot=fail_boot,
        fail_stop=fail_stop,
    )
    reg = DriverRegistry()
    reg.register(driver)
    return reg, driver


def _create_sample_app_bundle(parent: Path, name: str = "Demo.app") -> Path:
    app_dir = parent / name
    app_dir.mkdir(parents=True, exist_ok=True)
    plist_data = {
        "CFBundleIdentifier": "com.example.demo",
        "CFBundleExecutable": "Demo",
    }
    (app_dir / "Info.plist").write_bytes(plistlib.dumps(plist_data))
    (app_dir / "Demo").write_bytes(b"#!/bin/sh\necho demo\n")
    return app_dir


class TestFabricFacadeAndLazyImports:
    def test_fabric_public_exports_complete(self) -> None:
        expected = {
            "BackendKind",
            "HardwareProvenance",
            "StepKind",
            "PolicyRule",
            "DivergenceKind",
            "NodeStatus",
            "DeviceSpec",
            "PolicyConfig",
            "NodeSpec",
            "SweepAxisSpec",
            "WorkflowStepSpec",
            "SimboxProjectSpec",
            "NodeCapabilityManifest",
            "ArtifactEntry",
            "ArtifactManifest",
            "RouteRequirements",
            "ProvenanceRecord",
            "RouteDecision",
            "DriverActionResult",
            "TopologyAction",
            "TopologyPlan",
            "TopologyApplyResult",
            "discover_project_spec",
            "parse_project_spec_toml",
            "load_project_spec",
            "render_default_simbox_toml",
            "init_project_spec",
            "validate_project_spec",
            "fingerprint_artifact",
            "verify_artifact_path",
            "ArtifactStore",
            "PolicyRouter",
            "route_step",
            "append_provenance_audit",
            "SimboxDriver",
            "DriverRegistry",
            "LinuxX86SimDriver",
            "LinuxKvmVmDriver",
            "MacNativeDriver",
            "build_default_registry",
            "collect_node_manifests",
            "plan_topology",
            "apply_topology",
            "teardown_topology",
            "load_topology_state",
        }
        assert expected.issubset(set(fabric_pkg.__all__))
        for sym in expected:
            assert hasattr(fabric_pkg, sym), f"Missing export {sym!r} in simbox.fabric"

    def test_import_simbox_cli_does_not_eagerly_import_fabric_or_heavy_stdlib(self) -> None:
        script = (
            "import json, sys\n"
            "import simbox.cli\n"
            "simbox.cli.build_parser()\n"
            "forbidden = [\n"
            "    'simbox.fabric',\n"
            "    'simbox.fabric.models',\n"
            "    'simbox.fabric.spec',\n"
            "    'simbox.fabric.topology',\n"
            "    'http.client',\n"
            "    'urllib.request',\n"
            "    'ssl',\n"
            "    'tarfile',\n"
            "    'importlib.resources',\n"
            "]\n"
            "loaded = [m for m in forbidden if m in sys.modules]\n"
            "print(json.dumps(loaded))\n"
        )
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
            "LC_ALL": "C",
        }
        proc = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            env=env,
            timeout=15,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert json.loads(proc.stdout) == []


class TestFabricInitAndValidate:
    def test_fabric_init_human_json_force_and_duplicate_error(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.chdir(tmp_path)

        # Default human init creates ./simbox.toml.
        assert main(["fabric", "init"]) == 0
        out = capsys.readouterr().out
        assert "Created" in out
        assert (tmp_path / "simbox.toml").is_file()

        # Duplicate init without --force returns exit 1 and ok=False in JSON mode.
        assert main(["fabric", "init", "--json"]) == 1
        err_payload = json.loads(capsys.readouterr().out)
        assert err_payload["ok"] is False
        assert err_payload["type"] == "FabricError"

        # --force overwrites and honors --name, --no-mac-node, --no-duo, --output.
        custom_path = tmp_path / "custom" / "simbox.toml"
        assert (
            main(
                [
                    "fabric",
                    "init",
                    "--output",
                    str(custom_path),
                    "--name",
                    "demo-app",
                    "--no-mac-node",
                    "--no-duo",
                    "--json",
                ]
            )
            == 0
        )
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is True
        assert payload["project_name"] == "demo-app"
        assert Path(payload["path"]) == custom_path.resolve()

        # Re-run with --force succeeds.
        assert (
            main(
                [
                    "fabric",
                    "init",
                    "--output",
                    str(custom_path),
                    "--name",
                    "demo-app-v2",
                    "--force",
                    "--json",
                ]
            )
            == 0
        )
        payload2 = json.loads(capsys.readouterr().out)
        assert payload2["ok"] is True
        assert payload2["project_name"] == "demo-app-v2"

        # Empty flags must be rejected explicitly.
        assert main(["fabric", "init", "--output", "", "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["ok"] is False
        assert main(["fabric", "init", "--name", "", "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["ok"] is False

    def test_fabric_validate_human_json_warnings_and_errors(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.chdir(tmp_path)
        spec_path = tmp_path / "simbox.toml"

        assert main(["fabric", "init", "--name", "val-app", "--no-mac-node"]) == 0
        capsys.readouterr()

        # Human output includes project name and Apple-hardware node warning.
        assert main(["fabric", "validate"]) == 0
        out = capsys.readouterr().out
        assert "val-app" in out
        assert "Warnings:" in out

        # JSON output matches structured contract.
        assert main(["fabric", "validate", "--spec", str(spec_path), "--json"]) == 0
        data = json.loads(capsys.readouterr().out)
        assert data["ok"] is True
        assert data["project_name"] == "val-app"
        assert data["schema_version"] == 1
        assert len(data["devices"]) == 2
        assert len(data["nodes"]) == 1
        assert len(data["sweeps"]) == 1
        assert len(data["workflows"]) == 1
        assert len(data["warnings"]) >= 1

        # Empty --spec rejected.
        assert main(["fabric", "validate", "--spec", "", "--json"]) == 1
        err_data = json.loads(capsys.readouterr().out)
        assert err_data["ok"] is False
        assert err_data["type"] == "FabricError"


class TestFabricNodesAndRoute:
    def test_fabric_nodes_without_and_with_spec(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.chdir(tmp_path)
        reg, _ = _make_linux_registry()

        # Works WITHOUT any simbox.toml present (isolated from ancestor specs).
        with (
            patch("simbox.cli.discover_project_spec", return_value=None),
            patch("simbox.cli.build_default_registry", return_value=reg),
        ):
            assert main(["fabric", "nodes", "--json"]) == 0
            data = json.loads(capsys.readouterr().out)
            assert data["ok"] is True
            assert [n["node_id"] for n in data["nodes"]] == ["local-linux-x86sim"]

            assert main(["fabric", "nodes"]) == 0
            table = capsys.readouterr().out
            assert "local-linux-x86sim" in table
            assert "linux-x86sim" in table

        # With simbox.toml, configured [nodes] are merged as offline/unprobed targets.
        assert main(["fabric", "init", "--name", "nodes-app"]) == 0
        capsys.readouterr()
        with patch("simbox.cli.build_default_registry", return_value=reg):
            assert main(["fabric", "nodes", "--json"]) == 0
            merged = json.loads(capsys.readouterr().out)
            assert merged["ok"] is True
            by_id = {n["node_id"]: n for n in merged["nodes"]}
            assert {"local-linux-x86sim", "local-mac", "local-linux"} <= set(by_id)
            assert by_id["local-linux-x86sim"]["status"] == "ready"
            assert by_id["local-mac"]["status"] == "offline"
            assert by_id["local-mac"]["supported_steps"] == []

        # Empty --spec rejected.
        assert main(["fabric", "nodes", "--spec", "", "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["ok"] is False

    def test_route_sign_cannot_opt_out_of_apple_hardware(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.chdir(tmp_path)
        (tmp_path / "simbox.toml").write_text(
            "[policy]\nrequire_apple_hardware_for = []\n", encoding="utf-8"
        )
        registry = DriverRegistry()
        registry.register(
            _FakeDriver(
                backend=BackendKind.LINUX_X86SIM,
                provenance=HardwareProvenance.LINUX_EMULATED,
                node_id="local-linux-x86sim",
                supported_steps=(StepKind.SIGN,),
            )
        )
        with patch("simbox.cli.build_default_registry", return_value=registry):
            assert main(["fabric", "route", "sign"]) == 1
            assert "Policy: apple-hardware-only" in " ".join(capsys.readouterr().out.split())
            assert main(["fabric", "route", "sign", "--json"]) == 1
            result = json.loads(capsys.readouterr().out)
            assert result["policy_rule"] == "apple-hardware-only"
            assert result["selected_node_id"] is None
            assert result["error_type"] == "PolicyViolationError"

    def test_fabric_route_matched_policy_violation_and_validation(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.chdir(tmp_path)
        reg, _ = _make_linux_registry()

        # Matched route on Linux zero-VM backend without a spec file (isolated from ancestors).
        with (
            patch("simbox.cli.discover_project_spec", return_value=None),
            patch("simbox.cli.build_default_registry", return_value=reg),
        ):
            assert (
                main(
                    [
                        "fabric",
                        "route",
                        "dev-run",
                        "--platform",
                        "ios",
                        "--runtime",
                        "ios-27.2",
                        "--arch",
                        "x86_64",
                        "--gpu",
                        "--prefer",
                        "linux-x86sim",
                        "--label",
                        "local",
                        "--json",
                    ]
                )
                == 0
            )
            matched = json.loads(capsys.readouterr().out)
            assert matched["ok"] is True
            assert matched["matched"] is True
            assert matched["selected_node_id"] == "local-linux-x86sim"

            # Human output on matched route.
            assert main(["fabric", "route", "dev-run", "--platform", "ios"]) == 0
            human_ok = capsys.readouterr().out
            assert "local-linux-x86sim" in human_ok

            # Apple-hardware-only policy rejection (sign step on Linux-only nodes).
            assert main(["fabric", "route", "sign", "--json"]) == 1
            denied = json.loads(capsys.readouterr().out)
            assert denied["ok"] is False
            assert denied["matched"] is False
            assert denied["policy_rule"] == "apple-hardware-only"
            assert denied["error_type"] == "PolicyViolationError"

            # Human output on policy rejection also exits 1.
            assert main(["fabric", "route", "sign"]) == 1
            human_denied = capsys.readouterr().out
            assert "apple-hardware-only" in human_denied

            # Excluding the only matching node returns exit 1 and ok=False.
            assert (
                main(
                    [
                        "fabric",
                        "route",
                        "dev-run",
                        "--exclude",
                        "local-linux-x86sim",
                        "--json",
                    ]
                )
                == 1
            )
            excluded = json.loads(capsys.readouterr().out)
            assert excluded["ok"] is False
            assert excluded["matched"] is False

        # Invalid step and empty flag rejections.
        assert main(["fabric", "route", "unknown-step", "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["ok"] is False
        assert main(["fabric", "route", "dev-run", "--prefer", "invalid-backend", "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["ok"] is False
        assert main(["fabric", "route", "dev-run", "--platform", "", "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["ok"] is False


class TestFabricArtifacts:
    def test_artifact_hash_store_list_verify_lifecycle(
        self,
        tmp_path: Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        app_bundle = _create_sample_app_bundle(tmp_path)

        # Empty list initially.
        assert main(["fabric", "artifact", "list", "--json"]) == 0
        empty = json.loads(capsys.readouterr().out)
        assert empty == {"ok": True, "count": 0, "artifacts": []}

        # Fingerprint without storing (human + JSON).
        assert main(["fabric", "artifact", "hash", str(app_bundle)]) == 0
        human_hash = capsys.readouterr().out
        assert "com.example.demo" in human_hash
        assert "app-bundle" in human_hash

        assert main(["fabric", "artifact", "hash", str(app_bundle), "--json"]) == 0
        hashed = json.loads(capsys.readouterr().out)
        assert hashed["ok"] is True
        assert hashed["stored"] is False
        assert hashed["kind"] == "app-bundle"
        assert hashed["bundle_id"] == "com.example.demo"
        assert hashed["file_count"] == 2
        artifact_id = hashed["artifact_id"]

        # Store artifact and verify via list + verify.
        assert main(["fabric", "artifact", "hash", str(app_bundle), "--store", "--json"]) == 0
        stored = json.loads(capsys.readouterr().out)
        assert stored["ok"] is True
        assert stored["stored"] is True
        assert stored["artifact_id"] == artifact_id
        stored_payload = Path(stored["stored_path"])
        assert stored_payload.is_dir()

        assert main(["fabric", "artifact", "list", "--json"]) == 0
        listed = json.loads(capsys.readouterr().out)
        assert listed["ok"] is True
        assert listed["count"] == 1
        assert listed["artifacts"][0]["artifact_id"] == artifact_id

        assert main(["fabric", "artifact", "list"]) == 0
        assert artifact_id in capsys.readouterr().out

        # Verify succeeds before tampering.
        assert main(["fabric", "artifact", "verify", artifact_id, "--json"]) == 0
        verified = json.loads(capsys.readouterr().out)
        assert verified["ok"] is True
        assert verified["valid"] is True
        assert "error" not in verified
        assert "type" not in verified

        assert main(["fabric", "artifact", "verify", artifact_id]) == 0
        assert "verified" in capsys.readouterr().out

        # Tamper with stored payload -> verify returns exit 1 and ok=False with error/type.
        (stored_payload / "Demo").write_bytes(b"tampered\n")
        assert main(["fabric", "artifact", "verify", artifact_id, "--json"]) == 1
        tampered = json.loads(capsys.readouterr().out)
        assert tampered["ok"] is False
        assert tampered["valid"] is False
        assert tampered["type"] == "FabricError"
        assert artifact_id in tampered["error"]

        assert main(["fabric", "artifact", "verify", artifact_id]) == 1
        assert "failed" in capsys.readouterr().out

        # Empty arguments rejected.
        assert main(["fabric", "artifact", "hash", "", "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["ok"] is False
        assert main(["fabric", "artifact", "hash", str(app_bundle), "--kind", "", "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["ok"] is False
        assert main(["fabric", "artifact", "verify", "", "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["ok"] is False


class TestTopologyUpDownAndStatus:
    def test_up_dry_run_preserves_mandatory_steps_and_extra_boot_rule(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.chdir(tmp_path)
        path = tmp_path / "simbox.toml"
        spec = (
            "[policy]\nrequire_apple_hardware_for = []\n"
            '[devices.phone]\nplatform = "ios"\npreset = "iphone-18-pro"\n'
        )
        path.write_text(spec, encoding="utf-8")
        registry, driver = _make_linux_registry()
        with patch("simbox.fabric.topology.build_default_registry", return_value=registry):
            assert main(["up", "--dry-run", "--json"]) == 0
            plan = json.loads(capsys.readouterr().out)["plan"]
            assert any(
                "sign" in warning and "xcode-asset" in warning for warning in plan["warnings"]
            )
            path.write_text(spec.replace("[]", '["boot"]'), encoding="utf-8")
            assert main(["up", "--dry-run", "--json"]) == 1
            assert "apple-hardware-only" in json.loads(capsys.readouterr().out)["error"]
        assert driver.calls == []

    def test_up_down_dry_run_apply_and_status(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.chdir(tmp_path)
        assert (
            main(
                [
                    "fabric",
                    "init",
                    "--name",
                    "topo-app",
                    "--no-mac-node",
                    "--no-duo",
                ]
            )
            == 0
        )
        capsys.readouterr()

        # Status before any apply shows no state.
        assert main(["fabric", "status", "--json"]) == 0
        status_empty = json.loads(capsys.readouterr().out)
        assert status_empty["ok"] is True
        assert status_empty["has_state"] is False
        assert status_empty["state"] == {}

        assert main(["fabric", "status"]) == 0
        assert "No active fabric topology state" in capsys.readouterr().out

        reg, driver = _make_linux_registry()

        # `simbox up --dry-run` must NOT call ensure/boot or persist state.
        with patch("simbox.fabric.topology.build_default_registry", return_value=reg):
            assert main(["up", "--dry-run", "--json"]) == 0
            dry_up = json.loads(capsys.readouterr().out)
            assert dry_up["ok"] is True
            assert dry_up["dry_run"] is True
            assert dry_up["project_name"] == "topo-app"
            assert len(dry_up["plan"]["actions"]) == 1
            assert driver.calls == []

            assert main(["up", "--dry-run"]) == 0
            assert "dry-run" in capsys.readouterr().out

            # Real `simbox up` runs ensure+boot and persists topology state.
            assert main(["up", "--json"]) == 0
            up_res = json.loads(capsys.readouterr().out)
            assert up_res["ok"] is True
            assert up_res["dry_run"] is False
            assert "error" not in up_res
            assert "type" not in up_res
            assert ("ensure", "iphone18", False) in driver.calls
            assert ("boot", "iphone18", False) in driver.calls

        # `simbox fabric status` reflects active v2 project-scoped state.
        assert main(["fabric", "status", "--json"]) == 0
        status_active = json.loads(capsys.readouterr().out)
        assert status_active["ok"] is True
        assert status_active["active"] is True
        assert status_active["state"]["schema_version"] == 2
        topo_devices = status_active["state"]["projects"]["topo-app"]["devices"]
        assert [d["device_name"] for d in topo_devices] == ["iphone18"]

        assert main(["fabric", "status"]) == 0
        status_human = capsys.readouterr().out
        assert "topo-app" in status_human
        assert "iphone18" in status_human

        # `simbox down --dry-run` previews stop without mutating state.
        with patch("simbox.fabric.topology.build_default_registry", return_value=reg):
            assert main(["down", "--dry-run", "--json"]) == 0
            dry_down = json.loads(capsys.readouterr().out)
            assert dry_down["ok"] is True
            assert dry_down["dry_run"] is True
            assert ("stop", "iphone18", True) in driver.calls

            assert main(["down", "--dry-run"]) == 0
            assert "dry-run" in capsys.readouterr().out

            # Real `simbox down` stops devices and removes the project from active state.
            assert main(["down", "--json"]) == 0
            down_res = json.loads(capsys.readouterr().out)
            assert down_res["ok"] is True
            assert "error" not in down_res
            assert "type" not in down_res
            assert ("stop", "iphone18", False) in driver.calls

        assert main(["fabric", "status", "--json"]) == 0
        status_stopped = json.loads(capsys.readouterr().out)
        assert status_stopped["ok"] is True
        assert status_stopped["active"] is False
        assert status_stopped["state"]["projects"] == {}

        # Empty --spec rejected on up and down.
        assert main(["up", "--spec", "", "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["ok"] is False
        assert main(["down", "--spec", "", "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["ok"] is False

    def test_up_failure_returns_nonzero_and_json_ok_false(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.chdir(tmp_path)
        assert main(["fabric", "init", "--name", "fail-app", "--no-mac-node", "--no-duo"]) == 0
        capsys.readouterr()

        reg, _ = _make_linux_registry(fail_boot=True)
        with patch("simbox.fabric.topology.build_default_registry", return_value=reg):
            assert main(["up", "--no-rollback", "--json"]) == 1
            payload = json.loads(capsys.readouterr().out)
            assert payload["ok"] is False
            assert payload["type"] == "FabricError"
            assert payload["errors"]
            assert payload["error"] == "; ".join(payload["errors"])
            assert "results" in payload
            assert "plan" in payload

    def test_down_failure_returns_nonzero_and_json_ok_false(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.chdir(tmp_path)
        assert main(["fabric", "init", "--name", "fail-down-app", "--no-mac-node", "--no-duo"]) == 0
        capsys.readouterr()

        reg, _ = _make_linux_registry(fail_stop=True)
        with patch("simbox.fabric.topology.build_default_registry", return_value=reg):
            assert main(["up", "--json"]) == 0
            capsys.readouterr()

            assert main(["down", "--json"]) == 1
            payload = json.loads(capsys.readouterr().out)
            assert payload["ok"] is False
            assert payload["type"] == "FabricError"
            assert payload["errors"]
            assert payload["error"] == "; ".join(payload["errors"])
            assert "results" in payload
            assert "plan" in payload

    def test_status_translates_non_finite_json_serialization_error_to_fabric_error(
        self,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        bad_state = {"schema_version": 2, "projects": {}, "bad": float("inf")}
        with patch("simbox.cli.load_topology_state", return_value=bad_state):
            assert main(["fabric", "status", "--json"]) == 1
            err_payload = json.loads(capsys.readouterr().out)
            assert err_payload["ok"] is False
            assert err_payload["type"] == "FabricError"
            assert "JSON" in err_payload["error"]


class TestFabricCompletions:
    def test_bash_completion_includes_fabric_and_passes_syntax_check(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert main(["completion", "bash"]) == 0
        script = capsys.readouterr().out
        for token in (
            "fabric",
            "up",
            "down",
            "artifact",
            "validate",
            "nodes",
            "route",
            "status",
            "pool",
        ):
            assert token in script

        # Also verify zsh and fish generate cleanly.
        assert "fabric" in generate_completion(build_parser(), "zsh")
        assert "fabric" in generate_completion(build_parser(), "fish")

        controlled_env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}
        bash = _REAL_SHUTIL_WHICH("bash", path=controlled_env["PATH"])
        if bash is None:
            pytest.skip("system bash not found in /usr/bin:/bin")
        compat_probe = subprocess.run(
            [bash, "-O", "compat32", "-c", "true"],
            capture_output=True,
            env=controlled_env,
            timeout=10,
            check=False,
        )
        argv = [bash, "-O", "compat32", "-n"] if compat_probe.returncode == 0 else [bash, "-n"]
        proc = subprocess.run(
            argv,
            input=script,
            text=True,
            capture_output=True,
            env=controlled_env,
            timeout=10,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr


class TestFabricPoolAndRequireBackendCli:
    def test_fabric_pool_status_warm_acquire_release_cool_reconcile(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "simbox-home"))

        # Empty pool status
        assert main(["fabric", "pool", "status", "--json"]) == 0
        empty = json.loads(capsys.readouterr().out)
        assert empty["ok"] is True
        assert empty["slots"] == []

        # Dry-run warm, real warm + acquire (via patched registry), cool refusal, release, reconcile
        reg, _ = _make_linux_registry()
        with patch("simbox.fabric.warm_pool.build_default_registry", return_value=reg):
            assert (
                main(
                    [
                        "fabric",
                        "pool",
                        "warm",
                        "iphone18",
                        "--backend",
                        "linux-x86sim",
                        "--preset",
                        "iphone-18-pro",
                        "--dry-run",
                        "--json",
                    ]
                )
                == 0
            )
            warm_res = json.loads(capsys.readouterr().out)
            assert warm_res["ok"] is True
            assert warm_res["dry_run"] is True
            assert warm_res["action"] == "warm"

            assert (
                main(
                    [
                        "fabric",
                        "pool",
                        "acquire",
                        "iphone18",
                        "--backend",
                        "linux-x86sim",
                        "--owner",
                        "ci-job-1",
                        "--json",
                    ]
                )
                == 0
            )
            acq = json.loads(capsys.readouterr().out)
            assert acq["ok"] is True
            lease_id = acq["slot"]["lease_id"]
            assert lease_id

            # Cool refuses active lease with rc=1 and structured JSON error
            assert (
                main(
                    [
                        "fabric",
                        "pool",
                        "cool",
                        "iphone18",
                        "--backend",
                        "linux-x86sim",
                        "--json",
                    ]
                )
                == 1
            )
            cool_refused = json.loads(capsys.readouterr().out)
            assert cool_refused["ok"] is False
            assert cool_refused["type"] == "FabricError"
            assert "lease" in cool_refused["error"].lower()

            # Release without --lease-id, --owner, or --force must fail closed and preserve lease
            assert (
                main(
                    [
                        "fabric",
                        "pool",
                        "release",
                        "iphone18",
                        "--backend",
                        "linux-x86sim",
                        "--json",
                    ]
                )
                == 1
            )
            no_sel = json.loads(capsys.readouterr().out)
            assert no_sel["ok"] is False
            assert "--force" in no_sel["error"]

            assert main(["fabric", "pool", "status", "--json"]) == 0
            still_leased = json.loads(capsys.readouterr().out)
            assert still_leased["slots"][0]["lease_id"] == lease_id

            # Release succeeds with explicit --lease-id and clears the lease
            assert (
                main(
                    [
                        "fabric",
                        "pool",
                        "release",
                        "iphone18",
                        "--backend",
                        "linux-x86sim",
                        "--lease-id",
                        lease_id,
                        "--json",
                    ]
                )
                == 0
            )
            rel = json.loads(capsys.readouterr().out)
            assert rel["ok"] is True

            assert main(["fabric", "pool", "status", "--json"]) == 0
            after_release = json.loads(capsys.readouterr().out)
            assert after_release["slots"][0]["lease_id"] is None

            # Status human output and reconcile
            assert main(["fabric", "pool", "status"]) == 0
            assert "linux-x86sim:iphone18" in capsys.readouterr().out

            assert main(["fabric", "pool", "reconcile", "--json"]) == 0
            rec = json.loads(capsys.readouterr().out)
            assert rec["ok"] is True

    def test_fabric_route_require_backend_filters_strictly(
        self,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        reg, _ = _make_linux_registry()
        with patch("simbox.cli.build_default_registry", return_value=reg):
            rc = main(
                [
                    "fabric",
                    "route",
                    "boot",
                    "--platform",
                    "ios",
                    "--require-backend",
                    "physical-ios",
                    "--json",
                ]
            )
        assert rc == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False
        assert payload["matched"] is False


@pytest.mark.parametrize(
    "argv",
    [
        ["build"],
        ["test"],
        ["verify", "--bundle-id", "com.example.app"],
        ["state", "capture", "phone", "com.example.app", "test.simstate"],
        ["state", "restore", "test.simstate", "phone"],
        ["sweep"],
    ],
)
def test_workflow_backend_choices(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    parser = build_parser()
    for backend in ("linux-x86sim", "mac-native"):
        assert parser.parse_args([*argv, "--backend", backend]).backend == [backend]
    with pytest.raises(SystemExit) as rejected:
        parser.parse_args([*argv, "--backend", "linux-kvm-vm"])
    assert rejected.value.code == 2
    error = capsys.readouterr().err
    assert "linux-kvm-vm" in error
    if argv[0] == "sweep":
        assert "UI configuration" in error
    if argv[0] in {"verify", "sweep"}:
        assert parser.parse_args([*argv, "--backend", "android"]).backend == ["android"]
    else:
        with pytest.raises(SystemExit):
            parser.parse_args([*argv, "--backend", "android"])


@pytest.mark.parametrize(
    ("command", "platform"),
    [
        ("build", "android"),
        ("test", "android"),
        ("verify", "macos"),
        ("verify", "android"),
    ],
)
def test_incompatible_platform_fails_before_dispatch(
    command: str, platform: str, capsys: pytest.CaptureFixture[str]
) -> None:
    tail = ["--bundle-id", "com.example.app"] if command == "verify" else ["--", "swift", command]
    with (
        patch("simbox.cli.run_fabric_step") as step,
        patch("simbox.cli.run_differential_verify") as verify,
    ):
        rc = main([command, "--backend", "linux-x86sim", "--platform", platform, *tail])
    assert rc != 0
    step.assert_not_called()
    verify.assert_not_called()
    error = capsys.readouterr().err
    assert platform in error and "linux-x86sim" in error


@pytest.mark.parametrize("command", ["build", "test", "verify"])
def test_workflow_backend_routing(command: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SIMBOX_CONSOLE_URL", raising=False)
    flags = ["--backend", "linux-x86sim", "--backend", "mac-native", "--json"]
    expected = (BackendKind.LINUX_X86SIM, BackendKind.MAC_NATIVE)
    with patch("simbox.cli.discover_project_spec", return_value=None):
        if command == "verify":
            with patch("simbox.cli.run_differential_verify") as verify:
                verify.return_value.to_dict.return_value = {"ok": True}
                assert main([command, *flags, "--bundle-id", "com.example.app"]) == 0
                assert verify.call_args.args[1].target_backends == expected
        else:
            with patch("simbox.cli.run_fabric_step") as step:
                step.return_value.to_dict.return_value = {"ok": True}
                assert main([command, *flags, "--platform", "macos", "--", "swift", command]) == 0
                assert step.call_args.args[1].preferred_backends == expected


@pytest.mark.parametrize("command", ["build", "test"])
def test_pinned_node_allows_macos_even_when_backend_preference_is_linux(
    command: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SIMBOX_CONSOLE_URL", raising=False)
    with (
        patch("simbox.cli.discover_project_spec", return_value=None),
        patch("simbox.cli.run_fabric_step") as step,
    ):
        step.return_value.to_dict.return_value = {"ok": True}
        rc = main(
            [
                command,
                "--backend",
                "linux-x86sim",
                "--platform",
                "macos",
                "--node",
                "mac-mini-1",
                "--json",
                "--",
                "swift",
                command,
            ]
        )
        assert rc == 0
        req = step.call_args.args[1]
        assert req.target_node_id == "mac-mini-1"
        assert req.platform == "macos"


@pytest.mark.parametrize("command", ["verify", "sweep"])
@pytest.mark.parametrize(
    ("platform", "backend"),
    [("ios", "android"), ("android", "linux-x86sim"), ("android", "mac-native")],
)
def test_android_incompatible_cli(
    command: str, platform: str, backend: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert (
        main([command, "--platform", platform, "--backend", backend, "--bundle-id", "com.ex.demo"])
        != 0
    )
    error = capsys.readouterr().err
    assert platform in error and backend in error


def test_android_verify_cli() -> None:
    with patch("simbox.cli.run_differential_verify") as verify:
        verify.return_value.to_dict.return_value = {"ok": True}
        assert (
            main(
                [
                    "verify",
                    "--backend",
                    "android",
                    "--platform",
                    "android",
                    "--app",
                    "Demo.apk",
                    "--json",
                ]
            )
            == 0
        )
        plan = verify.call_args.args[1]
        assert plan.platform == "android" and plan.preset == "default"
        assert plan.bundle_id is None and plan.target_backends == (BackendKind.ANDROID,)


def test_sweep_cli_validates_resolved_spec_cell_platforms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("SIMBOX_CONSOLE_URL", raising=False)
    spec_file = tmp_path / "simbox.toml"
    spec_file.write_text(
        '[project]\nname = "demo"\n\n[devices.pixel]\nplatform = "android"\npreset = "pixel_8"\n',
        encoding="utf-8",
    )
    with patch("simbox.cli.run_visual_sweep") as sweep:
        sweep.return_value.to_dict.return_value = {"ok": True}
        sweep.return_value.dry_run = True
        assert (
            main(
                [
                    "sweep",
                    "--spec",
                    str(spec_file),
                    "--device",
                    "pixel",
                    "--platform",
                    "ios",
                    "--backend",
                    "android",
                    "--bundle-id",
                    "com.ex.demo",
                    "--dry-run",
                    "--json",
                ]
            )
            == 0
        )
    assert (
        main(
            [
                "sweep",
                "--spec",
                str(spec_file),
                "--device",
                "pixel",
                "--backend",
                "linux-x86sim",
                "--bundle-id",
                "com.ex.demo",
                "--dry-run",
                "--json",
            ]
        )
        != 0
    )
