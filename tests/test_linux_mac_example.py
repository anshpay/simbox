"""Real console, worker, build subprocess, CAS, diff and replay with fixture devices."""

from __future__ import annotations

import os
import runpy
import secrets
import shutil
import subprocess
import threading
from pathlib import Path

import pytest
from test_fabric_runner_and_verify import _manifest, _solid_png, _StubVerifyDriver
from test_mesh_cas_and_remote_exec import _live_console, _wait_online

from simbox.deploy.mesh_worker import pair_mesh_worker, serve_mesh_worker
from simbox.errors import FabricError
from simbox.fabric.artifacts import fingerprint_artifact
from simbox.fabric.drivers.remote_mesh import RemoteMeshClient
from simbox.fabric.models import BackendKind, DriverActionResult, HardwareProvenance
from simbox.fabric.protocol import DriverRegistry
from simbox.fabric.runner import discover_fabric_executors
from simbox.fabric.simtrace import load_simtrace
from simbox.fabric.spec import parse_project_spec_toml
from simbox.fabric.workflows import execute_named_workflow
from simbox.paths import SimboxPaths

EXAMPLE = Path(__file__).resolve().parents[1] / "examples/linux-mac/run.py"


class _RecordingDevice(_StubVerifyDriver):
    def install_app(
        self, device_name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult:
        self.calls.append(fingerprint_artifact(app_path).artifact_id)
        return super().install_app(device_name, app_path, timeout=timeout)


@pytest.mark.parametrize("diverge", [False, True])
def test_linux_mac_workflow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, diverge: bool) -> None:
    example = runpy.run_path(str(EXAMPLE))
    repo = tmp_path / "repo"
    repo.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["LC_ALL"] = "C"

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", *args],
            cwd=repo,
            env=env,
            check=True,
            timeout=15,
            text=True,
            capture_output=True,
        ).stdout.strip()

    git("init", "-q")
    (repo / ".gitignore").write_text(".simbox/\n")
    git("add", ".gitignore")
    git("-c", "user.name=CI", "-c", "user.email=ci@example.org", "commit", "-qm", "fixture")
    revision = git("rev-parse", "HEAD")
    tool = tmp_path / "xcodebuild"
    tool.write_text(
        "#!/bin/sh\nset -eu\n"
        'if [ "$1" = test-without-building ]; then\n'
        '  test "$2" = -xctestrun && test -f "$3" || exit 2\n'
        '  test "$4" = -destination\n'
        '  test "$5" = "platform=iOS Simulator,name=iPhone 18 Pro,OS=latest" || exit 2\n'
        "  echo tested > .simbox/qa\n"
        "  exit 0\n"
        "fi\n"
        'test "$1" = -scheme && test "$2" = Demo || exit 2\n'
        'test "$7" = -derivedDataPath\n'
        'app="$8/Build/Products/Debug-iphonesimulator/Demo.app"\n'
        'mkdir -p "$app"\necho build >> .simbox/count\n'
        "echo '<plist><dict><key>CFBundleIdentifier</key><string>org.example.demo</string>"
        '</dict></plist>\' > "$app/Info.plist"\n'
        'echo fixture > "$app/Demo"\n'
    )
    tool.chmod(0o700)
    git_path = subprocess.check_output(["which", "git"], text=True, timeout=10).strip()
    monkeypatch.setattr(shutil, "which", {"git": git_path, "xcodebuild": str(tool)}.get)
    linux = _RecordingDevice(
        _manifest(
            example["LINUX"],
            backend=BackendKind.LINUX_X86SIM,
            provenance=HardwareProvenance.LINUX_EMULATED,
            runtimes=("iOS 27.2",),
        )
    )
    if diverge:
        linux.png_bytes = _solid_png(4, 4, (255, 255, 255, 255))
    registry = DriverRegistry()
    registry.register(linux)
    mac = _RecordingDevice(
        _manifest(
            example["MAC"],
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            runtimes=("iOS 27.2",),
        )
    )
    worker = SimboxPaths(home=tmp_path / "worker")
    operator = SimboxPaths(home=tmp_path / "operator")
    token = secrets.token_hex(16)
    with _live_console(tmp_path, auth_token=token) as (_, origin, _):
        client = RemoteMeshClient(origin, token, timeout=10)
        code = client.issue_join_code(node_id=mac.node_id)["code"]
        creds = pair_mesh_worker(
            worker,
            origin=origin,
            code=code,
            driver=mac,
            manifest=mac.probe_capabilities(),
            node_id=mac.node_id,
            mesh_features=("cas-install", "run-step"),
        )
        stop = threading.Event()
        thread = threading.Thread(
            target=serve_mesh_worker,
            kwargs={
                "paths": worker,
                "origin": origin,
                "key": creds["key"],
                "node_id": mac.node_id,
                "driver": mac,
                "initial_manifest": mac.probe_capabilities(),
                "enrollment_id": creds["enrollment_id"],
                "expected_generation": creds["lease_generation"],
                "stop_event": stop,
                "allow_remote_exec": True,
                "exec_root": repo,
            },
            daemon=True,
        )
        thread.start()
        try:
            _wait_online(client, mac.node_id)
            if not diverge:
                products = repo / ".simbox/Products"
                products.mkdir(parents=True)
                (products / "Demo.xctestrun").touch()
                spec = parse_project_spec_toml(EXAMPLE.with_name("mac-only.toml").read_text())
                drivers, nodes = discover_fabric_executors(
                    operator, registry=registry, remote_client=client, spec=spec
                )
                receipt = execute_named_workflow(
                    operator,
                    spec,
                    "regression",
                    node_override="team-mac",
                    expected_source_rev=revision,
                    executors=drivers,
                    nodes=nodes,
                )
                assert receipt.ok and receipt.remote, receipt.detail
                assert receipt.node_id == mac.node_id
                assert receipt.artifact_id is None
                assert (repo / ".simbox/qa").read_text() == "tested\n"
                assert not linux.calls
                with pytest.raises(FabricError, match="Mac build failed"):
                    example["run"](
                        operator, client, "0" * 40, tmp_path / "wrong-rev", registry=registry
                    )
                assert not (repo / ".simbox/count").exists()
            result = example["run"](
                operator,
                client,
                revision,
                tmp_path / "results",
                registry=registry,
                settle_seconds=0,
            )
        finally:
            stop.set()
            thread.join(timeout=10)
        assert not thread.is_alive()
    digest = fingerprint_artifact(repo / example["PRODUCT"]).artifact_id
    assert result["artifact_id"] == digest
    assert result["ok"] is not diverge, result
    assert (repo / ".simbox/count").read_text() == "build\n"
    trace = load_simtrace(tmp_path / "results/compare.simtrace")
    assert trace.replay.artifact_id == digest
    for phase in ("comparison", "replay"):
        report = result[phase]
        assert report["ok"] is not diverge, report
        assert report["baseline_node_id"] == mac.node_id
        assert len(report["diffs"]) == 1
    for driver in (mac, linux):
        assert driver.calls.count(digest) == 2
        assert driver.calls.count("launch") == 2
        assert len(driver.stop_calls) == 2
