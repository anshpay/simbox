"""Named workflows use real project parsing, policy routing and execution receipts."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from simbox.cli import main
from simbox.errors import FabricError, PolicyViolationError
from simbox.fabric.drivers.remote_mesh import RemoteMeshClient, RemoteMeshDriver
from simbox.fabric.models import (
    BackendKind,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    StepKind,
)
from simbox.fabric.spec import parse_project_spec_toml
from simbox.fabric.workflows import execute_named_workflow, list_workflows, resolve_workflow_step
from simbox.paths import SimboxPaths

PROJECT = """\
schema_version = 1
[project]
name = "example"
[devices.phone]
platform = "ios"
preset = "iphone-17-pro"
runtime = "27.2"
backend = "linux-x86sim"
[devices.phone.env]
MODE = "default"
KEEP = "yes"

[workflows.unit]
kind = "test"
device = "phone"
command = ["swift", "test"]
required_labels = ["ci"]
timeout_seconds = 45

[workflows.compile]
kind = "build"
device = "phone"
preferred_backends = ["mac-native"]
command = ["swift", "build"]
"""


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SIMBOX_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("SIMBOX_CONSOLE_URL", raising=False)
    path = tmp_path / "simbox.toml"
    path.write_text(PROJECT, encoding="utf-8")
    return path


def _linux(*labels: str) -> NodeCapabilityManifest:
    return NodeCapabilityManifest(
        node_id="linux",
        backend=BackendKind.LINUX_X86SIM,
        provenance=HardwareProvenance.LINUX_EMULATED,
        status=NodeStatus.READY,
        host_os="linux",
        host_arch="x86_64",
        cpu_cores=8,
        memory_gb=16,
        supported_steps=tuple(StepKind),
        supported_platforms=("ios",),
        supported_runtimes=("27.2",),
        labels=("ci", *labels),
    )


def _driver(node: NodeCapabilityManifest) -> Mock:
    return Mock(node_id=node.node_id, backend=node.backend, provenance=node.provenance)


def test_list_and_resolve() -> None:
    spec = parse_project_spec_toml(PROJECT)
    build, test = list_workflows(spec)
    assert [build.workflow.name, test.workflow.name] == ["compile", "unit"]
    assert build.preferred_backends == (BackendKind.MAC_NATIVE,)
    assert test == resolve_workflow_step(spec, "unit")
    assert test.device == spec.devices[0]
    assert (test.platform, test.runtime, test.preset) == ("ios", "27.2", "iphone-17-pro")
    assert test.preferred_backends == (BackendKind.LINUX_X86SIM,)
    assert test.kind is StepKind.TEST
    assert test.timeout_seconds == 45
    overridden = resolve_workflow_step(
        spec,
        "unit",
        node_override="mac",
        backend_override=BackendKind.MAC_NATIVE,
        timeout_override=90,
        extra_env={"MODE": "ci"},
        command_override=["swift", "test", "-v"],
    )
    assert overridden.target_node_id == "mac"
    assert overridden.preferred_backends == (BackendKind.MAC_NATIVE,)
    assert overridden.env == {"KEEP": "yes", "MODE": "ci"}
    assert overridden.command == ("swift", "test", "-v")
    assert overridden.timeout_seconds == 90
    assert test == resolve_workflow_step(spec, "unit")


def test_lookup_and_command_validation() -> None:
    spec = parse_project_spec_toml(PROJECT + '[workflows.dev]\nkind="dev-run"\n')
    with pytest.raises(FabricError, match="Unknown workflow") as exc:
        resolve_workflow_step(spec, "missing")
    assert "compile, dev, unit" in str(exc.value.hint)
    assert len(list_workflows(spec)) == 3
    with pytest.raises(FabricError, match="requires a command"):
        resolve_workflow_step(spec, "dev")
    assert resolve_workflow_step(spec, "dev", command_override=["swift", "run"]).command == (
        "swift",
        "run",
    )
    with pytest.raises(FabricError, match="requires a command"):
        resolve_workflow_step(spec, "unit", command_override=[])
    with pytest.raises(FabricError, match="disallowed"):
        resolve_workflow_step(spec, "unit", extra_env={"LD_PRELOAD": "unsafe"})
    with pytest.raises(FabricError, match="timeout"):
        resolve_workflow_step(spec, "unit", timeout_override=0)


@pytest.mark.parametrize("kind", ["sign", "archive", "release", "kmp-link", "xcode-asset"])
def test_mandatory_apple_policy(tmp_path: Path, kind: str) -> None:
    spec = parse_project_spec_toml(
        PROJECT
        + f"""
[policy]
require_apple_hardware_for = []
[workflows.protected]
kind = "{kind}"
command = ["xcodebuild", "archive"]
"""
    )
    node = _linux()
    with pytest.raises(PolicyViolationError):
        execute_named_workflow(
            SimboxPaths(home=tmp_path),
            spec,
            "protected",
            node_override="linux",
            backend_override=node.backend,
            dry_run=True,
            nodes=[node],
            executors={"linux": _driver(node)},
        )


@pytest.mark.parametrize(
    ("kind", "command"), [("verify", "verify"), ("sweep", "sweep"), ("boot", "up")]
)
def test_specialized_command(tmp_path: Path, kind: str, command: str) -> None:
    spec = parse_project_spec_toml(PROJECT + f'[workflows.special]\nkind="{kind}"\n')
    with pytest.raises(FabricError, match=f"simbox {command}"):
        execute_named_workflow(
            SimboxPaths(home=tmp_path), spec, "special", command_override=["swift", "build"]
        )


def test_local_execution_and_cas(tmp_path: Path) -> None:
    node = _linux()
    tool = tmp_path / "gradlew"
    tool.write_text('#!/bin/sh\nprintf "%s" "$MODE" > result.txt\n', encoding="utf-8")
    tool.chmod(0o700)
    paths = SimboxPaths(home=tmp_path / "home")
    receipt = execute_named_workflow(
        paths,
        parse_project_spec_toml(PROJECT),
        "unit",
        workspace_root=tmp_path,
        command_override=["./gradlew", "test"],
        extra_env={"MODE": "ci"},
        output_artifact="result.txt",
        nodes=[node],
        executors={"linux": _driver(node)},
    )
    assert receipt.ok and not receipt.remote and receipt.artifact_id
    assert receipt.provenance_record.artifact_id == receipt.artifact_id
    assert (tmp_path / "result.txt").read_text() == "ci"


def test_remote_execution(tmp_path: Path) -> None:
    node = _linux("remote")
    client = RemoteMeshClient("http://127.0.0.1:9999", "test")
    driver = RemoteMeshDriver(
        client,
        node_id=node.node_id,
        backend=node.backend,
        provenance=node.provenance,
        mesh_features=("run-step",),
    )
    result = DriverActionResult(
        ok=True,
        backend=node.backend,
        node_id=node.node_id,
        action="run-step",
        data={"exit_code": 0},
    )
    with patch.object(driver, "run_step", return_value=result) as run:
        receipt = execute_named_workflow(
            SimboxPaths(home=tmp_path),
            parse_project_spec_toml(PROJECT),
            "unit",
            nodes=[node],
            executors={"linux": driver},
            remote_client=client,
        )
    assert receipt.ok and receipt.remote and receipt.op_id
    assert run.call_args.args == (StepKind.TEST, ("swift", "test"))
    assert run.call_args.kwargs["exec_timeout"] == 45
    assert run.call_args.kwargs["env"] == {"MODE": "default", "KEEP": "yes"}


def test_cli_list(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["workflow", "list", "--spec", str(project), "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)["workflows"]
    assert [row["name"] for row in rows] == ["compile", "unit"]
    assert rows[1]["preferred_backends"] == ["linux-x86sim"]
    assert rows[1]["command"] == ["swift", "test"]
    assert rows[1]["platform"] == "ios" and rows[1]["device"] == "phone"
    assert "env" not in rows[1]
    assert main(["workflow", "list"]) == 0
    assert "swift test" in capsys.readouterr().out


@pytest.mark.parametrize(
    "argv",
    [
        ["workflow", "run", "unit"],
        ["test", "--workflow", "unit"],
        ["build", "--workflow", "compile"],
    ],
)
def test_cli_dry_run(project: Path, capsys: pytest.CaptureFixture[str], argv: list[str]) -> None:
    node = _linux()
    with patch(
        "simbox.fabric.runner.discover_fabric_executors",
        return_value=({"linux": _driver(node)}, [node]),
    ):
        assert main([*argv, "--dry-run", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["dry_run"] and data["ok"] and data["node_id"] == "linux"
    assert data["step"] == ("build" if argv[0] == "build" else "test")


def test_cli_overrides(project: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_AUTH", "mock")
    with patch("simbox.fabric.workflows.run_fabric_step") as run:
        run.return_value.to_dict.return_value = {"ok": False}
        run.return_value.ok = False
        assert (
            main(
                [
                    "workflow",
                    "run",
                    "unit",
                    "--json",
                    "--node",
                    "mac",
                    "--backend",
                    "mac-native",
                    "--timeout",
                    "500",
                    "--env",
                    "MODE=cli",
                    "--label",
                    "arm",
                    "--console-url",
                    "http://127.0.0.1:9999",
                    "--token-env",
                    "TEST_AUTH",
                    "--",
                    "swift",
                    "test",
                    "--filter",
                    "case one",
                ]
            )
            == 1
        )
    request = run.call_args.args[1]
    assert request.command == ("swift", "test", "--filter", "case one")
    assert request.exec_timeout_seconds == 500
    assert request.target_node_id == "mac"
    assert request.preferred_backends == (BackendKind.MAC_NATIVE,)
    assert request.required_labels == ("ci", "arm")
    assert request.env == {"MODE": "cli", "KEEP": "yes"}
    assert isinstance(run.call_args.kwargs["remote_client"], RemoteMeshClient)


@pytest.mark.parametrize(
    ("argv", "error"),
    [
        (["workflow", "run", "unknown"], "Unknown workflow"),
        (["build", "--workflow", "unit"], "expected 'build'"),
        (["test", "--workflow", "compile"], "expected 'test'"),
    ],
)
def test_cli_errors(
    project: Path, capsys: pytest.CaptureFixture[str], argv: list[str], error: str
) -> None:
    with patch("simbox.fabric.workflows.run_fabric_step") as run:
        assert main([*argv, "--json"]) == 1
        run.assert_not_called()
    data = json.loads(capsys.readouterr().out)
    assert not data["ok"] and error in data["error"]


@pytest.mark.parametrize("timeout", [0.5, 1800.1])
def test_workflow_spec_timeout_matches_runner(timeout: float) -> None:
    with pytest.raises(FabricError, match="timeout_seconds"):
        parse_project_spec_toml(PROJECT.replace("= 45", f"= {timeout}"))
    for boundary in (1, 1800):
        spec = parse_project_spec_toml(PROJECT.replace("= 45", f"= {boundary}"))
        assert resolve_workflow_step(spec, "unit").timeout_seconds == boundary


def test_workflow_validates_commands_and_label_collections(tmp_path: Path) -> None:
    spec = parse_project_spec_toml(PROJECT + '[workflows.special]\nkind="boot"\n')
    for name in ("unit", "special"):
        for command in ("swift test", ["sh", "-c", "echo hi"], ["swift", "bad\nargv"]):
            with pytest.raises(FabricError):
                resolve_workflow_step(spec, name, command_override=command)
    with pytest.raises(FabricError, match="required_labels"):
        execute_named_workflow(SimboxPaths(home=tmp_path), spec, "unit", required_labels="ci")


def test_workflow_labels_are_bound_to_backend_and_locality(tmp_path: Path) -> None:
    from simbox.fabric.runner import apply_spec_policies_to_manifests

    spec = parse_project_spec_toml(PROJECT + '[nodes.linux]\nbackend="mac-native"\nlabels=["ci"]\n')
    from dataclasses import replace

    node = replace(_linux("local"), labels=("local",))
    assert "ci" not in apply_spec_policies_to_manifests(spec, [node])[0].labels
    with pytest.raises(FabricError, match=r"eligible|offline"):
        execute_named_workflow(
            SimboxPaths(home=tmp_path),
            spec,
            "unit",
            nodes=[node],
            executors={"linux": Mock()},
            dry_run=True,
        )
    local = parse_project_spec_toml(
        PROJECT + '[nodes.linux]\nbackend="linux-x86sim"\nlabels=["local","ci"]\n'
    )
    merged = apply_spec_policies_to_manifests(local, [_linux("remote")])[0]
    assert "ci" in merged.labels and "remote" in merged.labels and "local" not in merged.labels


@pytest.mark.parametrize(("flags", "count"), [([], 48), (["--no-duo", "--no-mac-node"], 8)])
def test_starter_runs_offline(
    flags: list[str],
    count: int,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SIMBOX_CONSOLE_URL", "https://unused.invalid")
    monkeypatch.delenv("SIMBOX_AUTH_TOKEN", raising=False)
    with patch("simbox.fabric.runner.discover_fabric_executors", side_effect=AssertionError):
        for args in (["fabric", "init", *flags], ["fabric", "validate"], ["workflow", "list"]):
            assert main([*args, "--json"]) == 0
            assert json.loads(capsys.readouterr().out)["ok"]
        assert main(["workflow", "run", "verify-pr", "--json"]) == 0
        report = json.loads(capsys.readouterr().out)
        assert report["kind"] == "preflight"
        assert report["sweep_cases"] == {"pr-visual": count}
        assert bool(report["warnings"]) == bool(flags)
        for override in (["--", "swift", "test"], ["--node", "mac"], ["--output", "file"]):
            assert main(["workflow", "run", "verify-pr", "--json", *override]) == 1
            assert not json.loads(capsys.readouterr().out)["ok"]


@pytest.mark.parametrize("axis", ["postures", "appearances", "dynamic_types", "locales"])
def test_preflight_counts_empty_axes_as_zero(
    axis: str, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spec = tmp_path / "simbox.toml"
    spec.write_text(
        PROJECT + '[workflows.check]\nkind="preflight"\n'
        '[sweeps.empty]\ndevices=["phone"]\n' + axis + "= []\n"
        '[sweeps.normal]\ndevices=["phone"]\n'
    )
    assert main(["workflow", "run", "check", "--spec", str(spec), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["sweep_cases"] == {"empty": 0, "normal": 2}
    assert any(axis in warning and "zero sweep cases" in warning for warning in report["warnings"])


def test_preflight_is_never_a_command() -> None:
    from simbox.fabric.mesh_protocol import MeshJobRequest
    from simbox.fabric.runner import FabricStepRequest

    for extra in ('command=["swift"]', "timeout_seconds=30"):
        with pytest.raises(FabricError, match="preflight"):
            parse_project_spec_toml(PROJECT + f'[workflows.check]\nkind="preflight"\n{extra}')
    with pytest.raises(FabricError, match="Preflight"):
        FabricStepRequest(step=StepKind.PREFLIGHT, command=("swift", "build"))
    with pytest.raises(FabricError, match="Preflight"):
        MeshJobRequest(
            node_id="mac", op="run_step", params={"step_kind": "preflight", "command": ["swift"]}
        )
