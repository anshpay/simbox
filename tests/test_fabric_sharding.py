"""Partition, placement and execution contracts for sharded fabric tests."""

from __future__ import annotations

import itertools
import json
from dataclasses import replace
from pathlib import Path
from threading import Barrier
from unittest.mock import Mock

import pytest

from simbox.cli import main
from simbox.errors import FabricError, PolicyViolationError
from simbox.fabric import (
    FabricStepRequest,
    MeshJobRequest,
    MeshJobResult,
    RemoteMeshClient,
    RemoteMeshDriver,
    ShardedTestSummary,
    ShardTarget,
    build_shard_command,
    partition_test_targets,
    run_sharded_test_step,
)
from simbox.fabric.mesh_protocol import validate_step_env
from simbox.fabric.models import (
    BackendKind,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    PolicyConfig,
    PolicyRule,
    StepKind,
)
from simbox.fabric.protocol import SimboxDriver
from simbox.paths import SimboxPaths


def test_partition_is_canonical_with_and_without_timings() -> None:
    weights = {"a": 2, "b": 5, "c": 3, "d": 1, "e": 1}
    plain = partition_test_targets(weights, 2)
    weighted = partition_test_targets(weights, 2, weights=weights)
    assert [p.targets for p in plain] == [("a", "c", "e"), ("b", "d")]
    assert [p.targets for p in weighted] == [("b", "d"), ("c", "a", "e")]
    assert [p.estimated_weight for p in weighted] == [6, 6]
    for order in itertools.permutations(weights):
        assert partition_test_targets(order, 2) == plain
        assert partition_test_targets(order, 2, weights=weights) == weighted
        assert partition_test_targets((ShardTarget(k, weights[k]) for k in order), 2) == weighted


def test_only_nonempty_shards(tmp_path: Path) -> None:
    assert partition_test_targets([], 64) == ()
    plans = partition_test_targets(["b", "a"], 64)
    assert [(p.shard_index, p.shard_count, p.targets) for p in plans] == [
        (0, 2, ("a",)),
        (1, 2, ("b",)),
    ]
    result = run_sharded_test_step(
        SimboxPaths(home=tmp_path), FabricStepRequest(StepKind.TEST, ("swift", "test")), [], 2
    )
    assert result == ShardedTestSummary(True, 0, 0, 0, 0, 0.0, ())


@pytest.mark.parametrize("count", [0, -1, 65, True, 1.5])
def test_bad_count(count: int) -> None:
    with pytest.raises(FabricError, match="shard_count"):
        partition_test_targets([], count)


@pytest.mark.parametrize(
    "targets", [["a", "a"], [""], [" "], ["a\n"], ["\x00"], ["\x85"], ["\ud800"]]
)
def test_bad_targets(targets: list[str]) -> None:
    with pytest.raises(FabricError, match="target"):
        partition_test_targets(targets, 1)


@pytest.mark.parametrize("value", [0, -1, True, float("inf"), float("-inf"), float("nan"), 10**400])
def test_bad_weight(value: float) -> None:
    with pytest.raises(FabricError, match="weight"):
        partition_test_targets(["a"], 1, weights={"a": value})


def test_argv_and_env() -> None:
    targets = ("a b", "$(echo hi); {shard_index}")
    argv, env = build_shard_command(
        ("swift", "test", "{targets}", "--index={shard_index}/{shard_count}"),
        targets,
        shard_index=1,
        shard_count=2,
    )
    assert argv == ("swift", "test", *targets, "--index=1/2")
    assert env == {"SIMBOX_SHARD_INDEX": "1", "SIMBOX_SHARD_COUNT": "2", "SIMBOX_SHARD_TOTAL": "2"}
    assert build_shard_command(["gradle"], targets, shard_index=0, shard_count=1)[0] == (
        "gradle",
        *targets,
    )
    with pytest.raises(FabricError, match="operands"):
        build_shard_command(["gradle"], ["--help"], shard_index=0, shard_count=1)
    with pytest.raises(FabricError, match="standalone"):
        build_shard_command(["gradle", "--tests={targets}"], targets, shard_index=0, shard_count=1)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("HOME", "1"),
        ("SHARD_OTHER", "1"),
        ("SHARD_INDEX", "64"),
        ("SHARD_COUNT", "0"),
        ("SHARD_TOTAL", "1; echo"),
    ],
)
def test_env_exception_is_narrow(key: str, value: str) -> None:
    with pytest.raises(FabricError, match="SIMBOX_"):
        validate_step_env({"SIMBOX_" + key: value})


def _inventory() -> tuple[list[NodeCapabilityManifest], dict[str, SimboxDriver]]:
    local = NodeCapabilityManifest(
        "local",
        BackendKind.LINUX_X86SIM,
        HardwareProvenance.LINUX_EMULATED,
        NodeStatus.READY,
        "linux",
        "x86_64",
        8,
        16.0,
        supported_steps=(StepKind.TEST,),
        labels=("local",),
    )
    remote = replace(local, node_id="remote", labels=("remote",))
    client = RemoteMeshClient("http://127.0.0.1:8080", "test-token")
    driver = RemoteMeshDriver(
        client,
        node_id="remote",
        backend=remote.backend,
        provenance=remote.provenance,
        mesh_features=("run-step",),
    )
    return [remote, local], {
        "local": Mock(node_id=local.node_id, backend=local.backend, provenance=local.provenance),
        "remote": driver,
    }


def _request(tmp_path: Path) -> FabricStepRequest:
    return FabricStepRequest(
        StepKind.TEST, ("./gradlew", "{targets}"), workspace_root=tmp_path, env={"CUSTOM": "ok"}
    )


def test_dry_run_uses_only_snapshot(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    nodes, drivers = _inventory()
    paths = SimboxPaths(home=tmp_path / "home")
    for name in ("discover_fabric_executors", "run_fabric_step"):
        monkeypatch.setattr(
            "simbox.fabric.sharding." + name, lambda *a, **kw: pytest.fail("live call")
        )
    req = _request(tmp_path)
    with pytest.raises(FabricError, match="snapshot"):
        run_sharded_test_step(paths, req, ["a"], 1, dry_run=True)
    for order in (nodes, nodes[::-1]):
        plans = run_sharded_test_step(
            paths, req, ["a", "b", "c"], 3, nodes=order, executors=drivers, dry_run=True
        )
        assert isinstance(plans, tuple)
        assert [p.assigned_node_id for p in plans] == ["local", "remote", "local"]
        assert all(p.assigned_backend == BackendKind.LINUX_X86SIM for p in plans)
    pinned = run_sharded_test_step(
        paths,
        replace(req, dry_run=True, target_node_id="remote"),
        ["a", "b"],
        2,
        nodes=nodes,
        executors=drivers,
    )
    assert isinstance(pinned, tuple)
    assert [p.assigned_node_id for p in pinned] == ["remote", "remote"]
    assert not paths.home.exists()


@pytest.mark.parametrize("rule", [PolicyRule.DENY, PolicyRule.APPLE_HARDWARE_ONLY])
def test_policy_enforced(tmp_path: Path, rule: PolicyRule) -> None:
    nodes, drivers = _inventory()
    with pytest.raises(PolicyViolationError):
        run_sharded_test_step(
            SimboxPaths(home=tmp_path),
            _request(tmp_path),
            ["a", "b"],
            2,
            policy=PolicyConfig(step_rules=((StepKind.TEST, rule),)),
            nodes=nodes,
            executors=drivers,
        )


def test_mixed_execution_preserves_failure_and_logs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    nodes, drivers = _inventory()
    tool = tmp_path / "gradlew"
    tool.write_text('#!/bin/sh\nprintf "%s" "$CUSTOM:$SIMBOX_SHARD_INDEX/$SIMBOX_SHARD_COUNT:$1"\n')
    tool.chmod(0o700)
    jobs: list[MeshJobRequest] = []

    def submit(client: RemoteMeshClient, job: MeshJobRequest) -> MeshJobResult:
        jobs.append(job)
        return MeshJobResult(
            False,
            "run_step",
            error="failed tests",
            data={"exit_code": 7, "stdout": "started", "stderr": "bad", "stderr_truncated": True},
        )

    monkeypatch.setattr(RemoteMeshClient, "submit_job", submit)
    discover = Mock(return_value=(drivers, nodes))
    monkeypatch.setattr("simbox.fabric.sharding.discover_fabric_executors", discover)
    paths = SimboxPaths(home=tmp_path / "home")
    result = run_sharded_test_step(paths, _request(tmp_path), ["a; touch unexpected", "b", "c"], 3)
    discover.assert_called_once()
    assert isinstance(result, ShardedTestSummary)
    assert not result.ok and result.passed_shards == 2 and result.failed_shards == 1
    assert result.total_targets == result.total_shards == 3
    assert [(r.shard_index, r.node_id, r.exit_code) for r in result.shards] == [
        (0, "local", 0),
        (1, "remote", 7),
        (2, "local", 0),
    ]
    assert [r.stdout_tail for r in result.shards] == [
        "ok:0/3:a; touch unexpected",
        "started",
        "ok:2/3:c",
    ]
    assert result.shards[1].stderr_tail == "bad"
    assert len(result.warnings) == 1 and "Shard 1" in result.warnings[0]
    assert not (tmp_path / "unexpected").exists()
    assert len(jobs) == 1 and jobs[0].op_id
    assert jobs[0].params["command"] == ["./gradlew", "b"]
    assert jobs[0].params["env"]["SIMBOX_SHARD_INDEX"] == "1"
    assert len((paths.home / "fabric/provenance.jsonl").read_text().splitlines()) == 3


def test_single_node_concurrent_exception_isolated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    nodes, drivers = _inventory()
    barrier = Barrier(2, timeout=5)

    def submit(client: RemoteMeshClient, job: MeshJobRequest) -> MeshJobResult:
        index = job.params["env"]["SIMBOX_SHARD_INDEX"]
        barrier.wait()
        if index == "1":
            raise OSError("connection lost")
        return MeshJobResult(True, "run_step", data={"exit_code": 0, "stdout": index})

    monkeypatch.setattr(RemoteMeshClient, "submit_job", submit)
    result = run_sharded_test_step(
        SimboxPaths(home=tmp_path),
        replace(_request(tmp_path), target_node_id="remote"),
        list("abcd"),
        4,
        nodes=nodes,
        executors=drivers,
        max_concurrency=2,
    )
    assert isinstance(result, ShardedTestSummary)
    assert result.passed_shards == 3
    assert result.shards[1].error == "connection lost"
    assert [r.stdout_tail for r in result.shards] == ["0", "", "2", "3"]


def test_remote_opt_in_and_binding_checked_before_dispatch(tmp_path: Path) -> None:
    nodes, drivers = _inventory()
    paths = SimboxPaths(home=tmp_path)
    req = _request(tmp_path)
    drivers["remote"] = RemoteMeshDriver(
        RemoteMeshClient("http://127.0.0.1:8080", "test-token"),
        node_id="remote",
        backend=nodes[0].backend,
        provenance=nodes[0].provenance,
        mesh_features=(),
    )
    plans = run_sharded_test_step(
        paths, req, ["a", "b"], 2, nodes=nodes, executors=drivers, dry_run=True
    )
    assert isinstance(plans, tuple)
    assert [p.assigned_node_id for p in plans] == ["local", "local"]
    with pytest.raises(FabricError, match="run-step"):
        run_sharded_test_step(
            paths,
            replace(req, target_node_id="remote"),
            ["a"],
            1,
            nodes=nodes,
            executors=drivers,
            dry_run=True,
        )
    nodes[1] = replace(nodes[1], provenance=HardwareProvenance.APPLE_HARDWARE)
    with pytest.raises(FabricError, match="provenance mismatch"):
        run_sharded_test_step(paths, req, ["a"], 1, nodes=nodes, executors=drivers, dry_run=True)


_SHARDED_TEST = ["test", "--shards", "2", "--shard-target", "A", "--shard-target", "B"]


@pytest.mark.parametrize(
    ("flags", "expected"),
    [
        (["--shards", "2"], "--shard-target"),
        (["--shard-target", "A"], "--shards"),
        (["--shards", "2", "--shard-target", "A", "--output-artifact", "out"], "--output-artifact"),
        (["--shards", "2", "--shard-target", "A", "--output", "out"], "--output"),
        (["--shards", "2", "--shard-target", "A", "--op-id", "id"], "--op-id"),
        (["--shards", "2", "--shard-target", "A", "--workflow", "suite"], "--workflow"),
        (["--shards", "0", "--shard-target", "A"], "--shards"),
        (["--shards", "65", "--shard-target", "A"], "--shards"),
        (["--shards", "2", "--shard-target", "A", "--max-concurrency", "0"], "--max-concurrency"),
    ],
)
def test_cli_sharding_validation(
    flags: list[str],
    expected: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv("SIMBOX_CONSOLE_URL", raising=False)
    run = Mock()
    monkeypatch.setattr("simbox.fabric.sharding.run_sharded_test_step", run)
    assert main(["test", *flags, "--json", "--", "swift", "test"]) == 1
    error = json.loads(capsys.readouterr().out)
    assert error["ok"] is False and error["type"] == "FabricError"
    assert expected in error["error"]
    run.assert_not_called()


def test_cli_sharding_dry_run(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("SIMBOX_CONSOLE_URL", raising=False)
    monkeypatch.setattr("simbox.cli.discover_project_spec", lambda: None)
    nodes, drivers = _inventory()
    discover = Mock(return_value=(drivers, nodes))
    monkeypatch.setattr("simbox.fabric.runner.discover_fabric_executors", discover)
    execute = Mock()
    monkeypatch.setattr("simbox.fabric.sharding.run_fabric_step", execute)
    command = ["--", "swift", "test", "--filter", "{targets}"]
    assert main([*_SHARDED_TEST, "--dry-run", "--json", *command]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is True and data["dry_run"] is True
    assert data["total_shards"] == data["total_targets"] == 2
    assert [(s["shard_index"], s["targets"], s["assigned_node_id"]) for s in data["shards"]] == [
        (0, ["A"], "local"),
        (1, ["B"], "remote"),
    ]
    assert all(s["assigned_backend"] == "linux-x86sim" for s in data["shards"])
    discover.assert_called_once()
    assert main([*_SHARDED_TEST, "--dry-run", *command]) == 0
    assert "Shard 1  remote [linux-x86sim]  targets=1" in capsys.readouterr().out
    execute.assert_not_called()


@pytest.mark.parametrize("exit_code", [0, 7])
def test_cli_sharding_summary(
    exit_code: int, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("SIMBOX_CONSOLE_URL", raising=False)
    monkeypatch.setattr("simbox.cli.discover_project_spec", lambda: None)
    nodes, drivers = _inventory()
    monkeypatch.setattr(
        "simbox.fabric.sharding.discover_fabric_executors", Mock(return_value=(drivers, nodes))
    )

    def execute(paths: SimboxPaths, request: FabricStepRequest, **kwargs: object) -> Mock:
        code = exit_code if request.command[-1] == "B" else 0
        return Mock(
            ok=code == 0,
            exit_code=code,
            node_id=request.target_node_id,
            backend=BackendKind.LINUX_X86SIM,
            duration_ms=10,
            stdout="",
            stderr="",
            stdout_truncated=False,
            stderr_truncated=bool(code),
            detail="suite failed",
        )

    monkeypatch.setattr("simbox.fabric.sharding.run_fabric_step", execute)
    command = ["--", "swift", "test", "{targets}"]
    assert main([*_SHARDED_TEST, "--json", *command]) == int(bool(exit_code))
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is (exit_code == 0) and data["dry_run"] is False
    assert data["failed_shards"] == int(bool(exit_code))
    assert data["passed_shards"] == 2 - data["failed_shards"]
    assert [(s["node_id"], s["exit_code"]) for s in data["shards"]] == [
        ("local", 0),
        ("remote", exit_code),
    ]
    if exit_code:
        assert main([*_SHARDED_TEST, "--max-concurrency", "1", *command]) == 1
        output = capsys.readouterr().out
        assert "Shard 0  local [linux-x86sim]  targets=1  PASS  exit=0" in output
        assert "Shard 1  remote [linux-x86sim]  targets=1  FAIL  exit=7" in output
        assert "suite failed" in output and "Warning: Shard 1" in output


@pytest.mark.parametrize("exception", [False, True])
def test_reattach_expanded_shard_preserves_worker_digest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, exception: bool
) -> None:
    from simbox.fabric.mesh_protocol import MeshOperationError
    from simbox.fabric.runner import run_fabric_step

    nodes, drivers = _inventory()
    client = RemoteMeshClient("http://127.0.0.1:8080", "test-token")
    enrollment = "a" * 32
    drivers["remote"] = RemoteMeshDriver(
        client,
        node_id="remote",
        backend=nodes[0].backend,
        provenance=nodes[0].provenance,
        enrollment_id=enrollment,
        mesh_features=("run-step",),
    )
    jobs: list[MeshJobRequest] = []

    def submit(job: MeshJobRequest) -> MeshJobResult:
        jobs.append(job)
        if job.reattach_only:
            return MeshJobResult(True, job.op, op_id=job.op_id, data={"exit_code": 0})
        if exception:
            raise MeshOperationError("lost reply", outcome="uncertain", op_id=job.op_id)
        return MeshJobResult(
            False, job.op, outcome="uncertain", op_id=job.op_id, lease_generation=7
        )

    monkeypatch.setattr(client, "submit_job", submit)
    base = replace(
        _request(tmp_path),
        env={f"KEY_{i}": str(i) for i in range(32)},
        expected_enrollment_id=enrollment,
    )
    paths = SimboxPaths(home=tmp_path)
    summary = run_sharded_test_step(paths, base, ["one", "two"], 2, nodes=nodes, executors=drivers)
    assert isinstance(summary, ShardedTestSummary)
    assert not summary.ok and len(jobs) == 2
    for shard in summary.shards:
        assert shard.node_id == "remote" and shard.outcome == "uncertain"
        assert shard.lease_generation == (None if exception else 7)
        assert shard.op_id and shard.reattach_request is not None
        original = next(job for job in jobs if job.op_id == shard.op_id)
        assert not original.reattach_only and len(original.params["env"]) == 35
        assert run_fabric_step(paths, shard.reattach_request, nodes=nodes, executors=drivers).ok
        assert jobs[-1].reattach_only and jobs[-1].request_digest == original.request_digest
    with pytest.raises(FabricError, match="Too many env"):
        replace(base, env={**base.env, "EXTRA": "too many"})


def test_weighted_sharding_respects_argv_capacity(tmp_path: Path) -> None:
    nodes, drivers = _inventory()
    base = replace(_request(tmp_path), command=("swift", *("arg",) * 61, "{targets}"))
    paths = SimboxPaths(home=tmp_path)
    plans = run_sharded_test_step(
        paths,
        base,
        list("abcd"),
        2,
        weights={"a": 100},
        dry_run=True,
        nodes=nodes,
        executors=drivers,
    )
    assert isinstance(plans, tuple)
    assert [len(p.targets) for p in plans] == [2, 2]
    with pytest.raises(FabricError, match="capacity"):
        run_sharded_test_step(paths, base, list("abcde"), 2, nodes=nodes, executors=drivers)


def test_remote_shards_respect_broker_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from threading import Lock

    from simbox.fabric import sharding

    nodes, drivers = _inventory()
    monkeypatch.setattr(sharding, "MAX_PENDING_JOBS_PER_NODE", 2)
    monkeypatch.setattr(sharding, "MAX_CONCURRENT_MESH_WAITERS", 3)
    original_pool = sharding.ThreadPoolExecutor
    pool = Mock(side_effect=original_pool)
    monkeypatch.setattr(sharding, "ThreadPoolExecutor", pool)
    gate = Barrier(2, timeout=5)
    lock = Lock()
    active = 0
    peak = 0

    def submit(client: RemoteMeshClient, job: MeshJobRequest) -> MeshJobResult:
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(active, peak)
        gate.wait()
        with lock:
            active -= 1
        return MeshJobResult(True, job.op, data={"exit_code": 0})

    monkeypatch.setattr(RemoteMeshClient, "submit_job", submit)
    result = run_sharded_test_step(
        SimboxPaths(home=tmp_path),
        replace(_request(tmp_path), target_node_id="remote"),
        list("abcdef"),
        6,
        max_concurrency=6,
        nodes=nodes,
        executors=drivers,
    )
    assert isinstance(result, ShardedTestSummary) and result.ok
    assert peak == 2
    pool.assert_called_once_with(max_workers=3)


def test_remote_audit_failure_keeps_receipt_and_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from simbox.fabric.runner import run_fabric_step

    nodes, drivers = _inventory()
    jobs: list[MeshJobRequest] = []

    def submit(client: RemoteMeshClient, job: MeshJobRequest) -> MeshJobResult:
        jobs.append(job)
        return MeshJobResult(
            True,
            job.op,
            op_id=job.op_id,
            lease_generation=4,
            data={"exit_code": 0, "stdout": "done"},
        )

    monkeypatch.setattr(RemoteMeshClient, "submit_job", submit)
    monkeypatch.setattr(
        "simbox.fabric.runner.append_provenance_audit", Mock(side_effect=FabricError("disk full"))
    )
    receipt = run_fabric_step(
        SimboxPaths(home=tmp_path),
        replace(_request(tmp_path), target_node_id="remote"),
        nodes=nodes,
        executors=drivers,
    )
    assert not receipt.ok and "disk full" in receipt.detail
    assert receipt.op_id and receipt.op_id == jobs[0].op_id
    assert receipt.stdout == "done" and receipt.exit_code == 0 and receipt.data["operation_ok"]
    assert receipt.data["lease_generation"] == 4 and receipt.data["outcome"] == "completed"


def test_missing_workspace_is_structured(tmp_path: Path) -> None:
    from simbox.fabric.runner import run_fabric_step

    nodes, drivers = _inventory()
    with pytest.raises(FabricError, match="workspace_root"):
        run_fabric_step(
            SimboxPaths(home=tmp_path),
            _request(tmp_path / "missing"),
            nodes=nodes,
            executors=drivers,
        )
