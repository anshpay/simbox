"""Deterministic test partitioning and policy-routed execution on a fabric snapshot."""

from __future__ import annotations

import heapq
import math
import time
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import nullcontext
from dataclasses import dataclass, field, replace
from threading import BoundedSemaphore

from simbox.errors import FabricError, SimboxError
from simbox.fabric.drivers.remote_mesh import RemoteMeshClient, RemoteMeshDriver
from simbox.fabric.mesh_protocol import (
    MAX_CONCURRENT_MESH_WAITERS,
    MAX_PENDING_JOBS_PER_NODE,
    MAX_STEP_COMMAND_ARGS,
    MAX_TEST_SHARDS,
    MeshOperationError,
    validate_step_command,
    validate_step_env,
)
from simbox.fabric.models import (
    BackendKind,
    NodeCapabilityManifest,
    PolicyConfig,
    SimboxProjectSpec,
    StepKind,
    enforce_mandatory_policy,
)
from simbox.fabric.protocol import DriverRegistry, SimboxDriver
from simbox.fabric.router import PolicyRouter
from simbox.fabric.runner import (
    FabricStepRequest,
    apply_spec_policies_to_manifests,
    discover_fabric_executors,
    run_fabric_step,
    step_requirements,
    validate_executor_binding,
)
from simbox.paths import SimboxPaths

__all__ = [
    "ShardExecutionResult",
    "ShardTarget",
    "ShardedTestSummary",
    "TestShardPlan",
    "build_shard_command",
    "partition_test_targets",
    "run_sharded_test_step",
]


@dataclass(frozen=True)
class ShardTarget:
    identifier: str
    weight: float = 1.0

    def __post_init__(self) -> None:
        name = self.identifier
        if (
            not isinstance(name, str)
            or not name.strip()
            or any(unicodedata.category(c) in {"Cc", "Cs"} for c in name)
        ):
            raise FabricError("Test target must be non-empty without controls or surrogates")
        if isinstance(self.weight, bool) or not isinstance(self.weight, (int, float)):
            raise FabricError("Test weight must be numeric")
        try:
            value = float(self.weight)
        except OverflowError as exc:
            raise FabricError("Test weight is too large") from exc
        if not math.isfinite(value) or value <= 0:
            raise FabricError("Test weight must be finite and positive")
        object.__setattr__(self, "weight", value)


@dataclass(frozen=True)
class TestShardPlan:
    shard_index: int
    shard_count: int
    targets: tuple[str, ...]
    estimated_weight: float
    assigned_node_id: str | None = None
    assigned_backend: BackendKind | None = None


@dataclass(frozen=True)
class ShardExecutionResult:
    shard_index: int
    shard_count: int
    targets: tuple[str, ...]
    ok: bool
    exit_code: int
    node_id: str | None
    backend: BackendKind | None
    duration_seconds: float
    stdout_tail: str
    stderr_tail: str
    error: str | None = None
    outcome: str | None = None
    op_id: str | None = None
    lease_generation: int | None = None
    request: FabricStepRequest | None = field(default=None, repr=False)

    @property
    def reattach_request(self) -> FabricStepRequest | None:
        """Replay the exact pinned argv and environment with lookup-only semantics."""
        if self.request is None or self.op_id is None:
            return None
        return replace(self.request, op_id=self.op_id)


@dataclass(frozen=True)
class ShardedTestSummary:
    ok: bool
    total_shards: int
    passed_shards: int
    failed_shards: int
    total_targets: int
    duration_seconds: float
    shards: tuple[ShardExecutionResult, ...]
    warnings: tuple[str, ...] = ()


def _check_count(value: int, field: str) -> None:
    if type(value) is not int or not 1 <= value <= MAX_TEST_SHARDS:
        raise FabricError(f"{field} must be an integer between 1 and {MAX_TEST_SHARDS}")


def partition_test_targets(
    targets: Iterable[str | ShardTarget],
    shard_count: int,
    *,
    weights: Mapping[str, float] | None = None,
    max_targets_per_shard: int | None = None,
) -> tuple[TestShardPlan, ...]:
    """Return only nonempty shards (none for empty input), numbered from zero.

    Timing overrides take precedence over target weights. Equal weights reduce LPT
    to round-robin distribution in identifier order.
    """
    _check_count(shard_count, "shard_count")
    if isinstance(targets, (str, bytes)):
        raise FabricError("Expected a collection of test targets")
    unique: dict[str, ShardTarget] = {}
    for item in targets:
        target = item if isinstance(item, ShardTarget) else ShardTarget(item)
        name = target.identifier
        if name in unique:
            raise FabricError(f"Duplicate test target {name!r}")
        if weights is not None and name in weights:
            target = ShardTarget(name, weights[name])
        unique[name] = target
    count = min(shard_count, len(unique))
    capacity = len(unique) if max_targets_per_shard is None else max_targets_per_shard
    if type(capacity) is not int or capacity < 0 or len(unique) > count * capacity:
        raise FabricError("Test targets exceed command argument capacity. Increase shard_count.")
    bins: list[list[str]] = [[] for _ in range(count)]
    loads = [0.0] * count
    available = [(0.0, 0, i) for i in range(count)]
    for target in sorted(unique.values(), key=lambda t: (-t.weight, t.identifier)):
        load, size, index = heapq.heappop(available)
        bins[index].append(target.identifier)
        loads[index] = load + target.weight
        if not math.isfinite(loads[index]):
            raise FabricError("Combined shard weight is too large")
        if size + 1 < capacity:
            heapq.heappush(available, (loads[index], size + 1, index))
    return tuple(TestShardPlan(i, count, tuple(names), loads[i]) for i, names in enumerate(bins))


def build_shard_command(
    base_command: Sequence[str],
    shard_targets: Sequence[str],
    *,
    shard_index: int,
    shard_count: int,
) -> tuple[tuple[str, ...], dict[str, str]]:
    """Expand a standalone {targets} argument or append targets as separate operands.

    INDEX is zero-based. COUNT and TOTAL both denote the effective number of shards.
    """
    _check_count(shard_count, "shard_count")
    if type(shard_index) is not int or not 0 <= shard_index < shard_count:
        raise FabricError("Invalid shard_index")
    command = validate_step_command(base_command)
    names = validate_step_command(shard_targets)
    if any(name.startswith("-") or not name.strip() for name in names):
        raise FabricError("Test operands cannot be blank or begin with '-'")
    argv = [command[0]]
    if "{targets}" in command[0] or command.count("{targets}") > 1:
        raise FabricError("Use {targets} once as a standalone argument after the executable")
    for arg in command[1:]:
        if arg == "{targets}":
            argv.extend(names)
        elif "{targets}" in arg:
            raise FabricError("{targets} must be a standalone argument")
        else:
            argv.append(
                arg.replace("{shard_index}", str(shard_index)).replace(
                    "{shard_count}", str(shard_count)
                )
            )
    if "{targets}" not in command:
        argv.extend(names)
    return validate_step_command(argv), validate_step_env(
        {
            "SIMBOX_SHARD_INDEX": str(shard_index),
            "SIMBOX_SHARD_COUNT": str(shard_count),
            "SIMBOX_SHARD_TOTAL": str(shard_count),
        }
    )


def _place(
    plans: tuple[TestShardPlan, ...],
    request: FabricStepRequest,
    policy: PolicyConfig,
    nodes: Sequence[NodeCapabilityManifest],
    executors: Mapping[str, SimboxDriver],
) -> tuple[TestShardPlan, ...]:
    if len({n.node_id for n in nodes}) != len(nodes):
        raise FabricError("Duplicate node_id in fabric snapshot")
    remote = {k: v for k, v in executors.items() if isinstance(v, RemoteMeshDriver)}
    requirements = step_requirements(request, nodes, remote_executors=remote)
    candidates = PolicyRouter(policy).rank_nodes(nodes, requirements)[: len(plans)]
    for node in candidates:
        validate_executor_binding(
            node,
            executors.get(node.node_id),
            step=request.step,
            expected_enrollment_id=request.expected_enrollment_id,
        )
    assigned = []
    for plan in plans:
        node = candidates[plan.shard_index % len(candidates)]
        assigned.append(replace(plan, assigned_node_id=node.node_id, assigned_backend=node.backend))
    return tuple(assigned)


def run_sharded_test_step(
    paths: SimboxPaths,
    request: FabricStepRequest,
    targets: Iterable[str | ShardTarget],
    shard_count: int,
    *,
    weights: Mapping[str, float] | None = None,
    max_concurrency: int = 4,
    dry_run: bool = False,
    policy: PolicyConfig | None = None,
    spec: SimboxProjectSpec | None = None,
    registry: DriverRegistry | None = None,
    remote_client: RemoteMeshClient | None = None,
    executors: Mapping[str, SimboxDriver] | None = None,
    nodes: Sequence[NodeCapabilityManifest] | None = None,
) -> ShardedTestSummary | tuple[TestShardPlan, ...]:
    """Plan against a single inventory, then execute pinned requests in parallel.

    Dry runs require a supplied nodes/executors snapshot to avoid live probes and
    return assigned plans. Empty input is a successful no-op. Each remote shard
    receives its own operation ID from the runner. Log tails retain the last
    4096 characters of each captured stream. Exit -1 signals no reported code.
    """
    _check_count(max_concurrency, "max_concurrency")
    if not isinstance(dry_run, bool):
        raise FabricError("dry_run must be a bool")
    if request.step not in (StepKind.TEST, StepKind.XCTEST):
        raise FabricError("Sharding requires a test or xctest step")
    if request.op_id is not None or request.output_artifact is not None:
        raise FabricError("Shards cannot share a reattachment op_id or output_artifact")
    dry_run = dry_run or request.dry_run
    plans = partition_test_targets(
        targets,
        shard_count,
        weights=weights,
        max_targets_per_shard=MAX_STEP_COMMAND_ARGS
        - len(request.command)
        + int("{targets}" in request.command),
    )
    if not plans:
        return () if dry_run else ShardedTestSummary(True, 0, 0, 0, 0, 0.0, ())
    effective = enforce_mandatory_policy(
        policy if policy is not None else spec.policy if spec else None
    )
    if executors is not None and nodes is not None:
        drivers = dict(executors)
        manifests = apply_spec_policies_to_manifests(spec, nodes)
    elif dry_run or nodes is not None or executors is not None:
        raise FabricError("Supply both nodes and executors for a snapshot or dry run")
    else:
        drivers, manifests = discover_fabric_executors(
            paths, registry=registry, remote_client=remote_client, spec=spec
        )
    plans = _place(plans, request, effective, manifests, drivers)
    requests: list[FabricStepRequest] = []
    limits: dict[str, BoundedSemaphore] = {}
    for plan in plans:
        enrollment_id = request.expected_enrollment_id
        assigned = plan.assigned_node_id
        if assigned is not None:
            driver = drivers[assigned]
            if isinstance(driver, RemoteMeshDriver):
                enrollment_id = driver.enrollment_id
                if assigned not in limits:
                    limits[assigned] = BoundedSemaphore(MAX_PENDING_JOBS_PER_NODE)
        command, env = build_shard_command(
            request.command,
            plan.targets,
            shard_index=plan.shard_index,
            shard_count=plan.shard_count,
        )
        requests.append(
            replace(
                request,
                target_node_id=plan.assigned_node_id,
                expected_enrollment_id=enrollment_id,
                command=command,
                env={**request.env, **env},
            )
        )
    if dry_run:
        return plans

    def execute(plan: TestShardPlan) -> tuple[ShardExecutionResult, str | None]:
        start = time.monotonic()
        submitted = requests[plan.shard_index]
        node_id = plan.assigned_node_id or ""
        try:
            with limits[node_id] if node_id in limits else nullcontext():
                receipt = run_fabric_step(
                    paths,
                    submitted,
                    policy=effective,
                    executors={node_id: drivers[node_id]},
                    nodes=(by_id[node_id],),
                )
        except Exception as exc:
            # Isolate driver failures and preserve mesh reattachment instructions.
            error = str(exc) or type(exc).__name__
            if isinstance(exc, SimboxError) and exc.hint:
                error += f" {exc.hint}"
            failed = ShardExecutionResult(
                plan.shard_index,
                plan.shard_count,
                plan.targets,
                False,
                -1,
                plan.assigned_node_id,
                plan.assigned_backend,
                time.monotonic() - start,
                "",
                "",
                error,
                outcome=exc.outcome if isinstance(exc, MeshOperationError) else None,
                op_id=exc.op_id if isinstance(exc, MeshOperationError) else None,
                request=submitted,
            )
            return failed, None
        code = receipt.exit_code if receipt.exit_code is not None else -1
        outcome = receipt.data.get("outcome")
        generation = receipt.data.get("lease_generation")
        ok = receipt.ok and code == 0 and outcome != "uncertain"
        result = ShardExecutionResult(
            plan.shard_index,
            plan.shard_count,
            plan.targets,
            ok,
            code,
            receipt.node_id,
            receipt.backend,
            receipt.duration_ms / 1000,
            receipt.stdout[-4096:],
            receipt.stderr[-4096:],
            None if ok else receipt.detail,
            outcome=outcome if isinstance(outcome, str) else None,
            op_id=receipt.op_id if isinstance(receipt.op_id, str) else None,
            lease_generation=generation if type(generation) is int else None,
            request=submitted,
        )

        warning = None
        if receipt.stdout_truncated or receipt.stderr_truncated:
            warning = f"Shard {plan.shard_index} log tails are from truncated runner output"
        return result, warning

    started = time.monotonic()
    by_id = {node.node_id: node for node in manifests}
    workers = min(max_concurrency, len(plans))
    if limits:
        workers = min(workers, MAX_CONCURRENT_MESH_WAITERS)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        outcomes = tuple(pool.map(execute, plans))
    results = tuple(result for result, _ in outcomes)
    passed = sum(r.ok for r in results)
    return ShardedTestSummary(
        all(r.ok for r in results),
        len(results),
        passed,
        len(results) - passed,
        sum(len(r.targets) for r in results),
        time.monotonic() - started,
        results,
        tuple(w for _, w in outcomes if w is not None),
    )
