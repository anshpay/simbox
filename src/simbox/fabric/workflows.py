"""Resolve declarative project workflows and dispatch command steps through the fabric."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path

from simbox.errors import FabricError
from simbox.fabric.drivers.remote_mesh import RemoteMeshClient
from simbox.fabric.mesh_protocol import (
    DEFAULT_MESH_JOB_TIMEOUT_SECONDS,
    validate_exec_timeout,
    validate_step_env,
)
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    NodeCapabilityManifest,
    PolicyConfig,
    SimboxProjectSpec,
    StepKind,
    WorkflowStepSpec,
    enforce_mandatory_policy,
    validate_fabric_slug,
)
from simbox.fabric.protocol import SimboxDriver
from simbox.fabric.runner import (
    ExecutionReceipt,
    FabricStepRequest,
    run_fabric_step,
    validate_workflow_command,
)
from simbox.paths import SimboxPaths

_SPECIALIZED = {"verify": "verify", "sweep": "sweep", "snapshot": "state", "boot": "up"}


@dataclass(frozen=True)
class ResolvedWorkflowStep:
    """A project declaration with effective command, placement and policy."""

    workflow: WorkflowStepSpec
    device: DeviceSpec | None
    policy: PolicyConfig
    command: tuple[str, ...]
    preferred_backends: tuple[BackendKind, ...]
    timeout_seconds: float
    env: Mapping[str, str]
    target_node_id: str | None = None

    @property
    def kind(self) -> StepKind:
        return self.workflow.kind

    @property
    def platform(self) -> str | None:
        return self.device.platform if self.device else None

    @property
    def runtime(self) -> str | None:
        return self.device.runtime if self.device else None

    @property
    def preset(self) -> str | None:
        return self.device.preset if self.device else None


def _metadata(
    workflow: WorkflowStepSpec, devices: Mapping[str, DeviceSpec], policy: PolicyConfig
) -> ResolvedWorkflowStep:
    device = devices.get(workflow.device) if workflow.device is not None else None
    if workflow.device is not None and device is None:
        raise FabricError(
            f"Workflow {workflow.name!r} references unknown device {workflow.device!r}",
            hint=f"Define [devices.{workflow.device}] in simbox.toml.",
        )
    preferences = workflow.preferred_backends
    if not preferences and device and device.backend:
        preferences = (device.backend,)
    return ResolvedWorkflowStep(
        workflow=workflow,
        device=device,
        policy=policy,
        command=workflow.command,
        preferred_backends=preferences,
        timeout_seconds=workflow.timeout_seconds,
        env=dict(device.env) if device else {},
    )


def list_workflows(spec: SimboxProjectSpec) -> tuple[ResolvedWorkflowStep, ...]:
    """Include specialized steps and declarations awaiting a command override."""
    devices = {d.name: d for d in spec.devices}
    policy = enforce_mandatory_policy(spec.policy)
    return tuple(
        _metadata(w, devices, policy) for w in sorted(spec.workflows, key=lambda w: w.name)
    )


def resolve_workflow_step(
    spec: SimboxProjectSpec,
    workflow_name: str,
    *,
    command_override: Sequence[str] | None = None,
    node_override: str | None = None,
    backend_override: BackendKind | Sequence[BackendKind] | None = None,
    timeout_override: float | None = None,
    extra_env: Mapping[str, str] | None = None,
    expected_kind: StepKind | None = None,
) -> ResolvedWorkflowStep:
    """Apply invocation overrides without modifying the project or its hardware policy."""
    workflows = {w.name: w for w in spec.workflows}
    workflow = workflows.get(workflow_name)
    if workflow is None:
        raise FabricError(
            f"Unknown workflow {workflow_name!r}",
            hint=f"Available workflows: {', '.join(sorted(workflows)) or 'none'}.",
        )
    if expected_kind is not None and workflow.kind != expected_kind:
        raise FabricError(
            f"Workflow {workflow_name!r} has kind {workflow.kind.value!r}, "
            f"expected {expected_kind.value!r}",
            hint=f"Use 'simbox workflow run {workflow_name}' to run its declared kind.",
        )
    base = _metadata(
        workflow, {d.name: d for d in spec.devices}, enforce_mandatory_policy(spec.policy)
    )
    command = base.command if command_override is None else command_override
    if workflow.kind.value not in _SPECIALIZED and not command:
        raise FabricError(
            f"Workflow {workflow_name!r} requires a command",
            hint=f"Set command in [workflows.{workflow_name}] or pass argv after '--'.",
        )
    if command or command_override is not None:
        command = validate_workflow_command(command)
    preferences = base.preferred_backends
    if backend_override is not None:
        preferences = (
            (backend_override,)
            if isinstance(backend_override, BackendKind)
            else tuple(backend_override)
        )
        if not all(isinstance(b, BackendKind) for b in preferences):
            raise FabricError("Workflow backend overrides must be BackendKind values")
    return replace(
        base,
        command=tuple(command),
        preferred_backends=preferences,
        target_node_id=validate_fabric_slug(node_override, "node")
        if node_override is not None
        else None,
        timeout_seconds=validate_exec_timeout(
            base.timeout_seconds if timeout_override is None else timeout_override
        ),
        env=validate_step_env({**base.env, **(extra_env or {})}),
    )


def execute_named_workflow(
    paths: SimboxPaths,
    spec: SimboxProjectSpec,
    workflow_name: str,
    *,
    command_override: Sequence[str] | None = None,
    node_override: str | None = None,
    backend_override: BackendKind | Sequence[BackendKind] | None = None,
    timeout_override: float | None = None,
    extra_env: Mapping[str, str] | None = None,
    expected_kind: StepKind | None = None,
    workspace_root: Path | None = None,
    cwd: str = ".",
    output_artifact: str | None = None,
    output_kind: str | None = None,
    expected_source_rev: str | None = None,
    allow_dirty: bool = False,
    platform: str | None = None,
    runtime: str | None = None,
    required_arch: str | None = None,
    require_gpu: bool = False,
    required_labels: Sequence[str] = (),
    op_id: str | None = None,
    expected_enrollment_id: str | None = None,
    mesh_timeout: float = DEFAULT_MESH_JOB_TIMEOUT_SECONDS,
    dry_run: bool = False,
    remote_client: RemoteMeshClient | None = None,
    executors: Mapping[str, SimboxDriver] | None = None,
    nodes: Sequence[NodeCapabilityManifest] | None = None,
) -> ExecutionReceipt:
    """Run a single named command with the same routing and receipts as direct steps."""
    resolved = resolve_workflow_step(
        spec,
        workflow_name,
        command_override=command_override,
        node_override=node_override,
        backend_override=backend_override,
        timeout_override=timeout_override,
        extra_env=extra_env,
        expected_kind=expected_kind,
    )
    specialized = _SPECIALIZED.get(resolved.kind.value)
    if specialized:
        raise FabricError(
            f"Workflow {workflow_name!r} requires 'simbox {specialized}'",
            hint=f"Run 'simbox {specialized} --help' for the required options.",
        )
    if (
        isinstance(required_labels, (str, bytes))
        or not isinstance(required_labels, Sequence)
        or not all(isinstance(label, str) for label in required_labels)
    ):
        raise FabricError("required_labels must be a sequence of label strings")
    request = FabricStepRequest(
        step=resolved.kind,
        command=resolved.command,
        env=dict(resolved.env),
        platform=resolved.platform if platform is None else platform,
        runtime=resolved.runtime if runtime is None else runtime,
        preferred_backends=resolved.preferred_backends,
        required_labels=tuple(
            dict.fromkeys((*resolved.workflow.required_labels, *required_labels))
        ),
        target_node_id=resolved.target_node_id,
        exec_timeout_seconds=resolved.timeout_seconds,
        timeout_seconds=mesh_timeout,
        dry_run=dry_run,
        workspace_root=workspace_root,
        cwd=cwd,
        output_artifact=output_artifact,
        output_kind=output_kind,
        expected_source_rev=expected_source_rev,
        allow_dirty=allow_dirty,
        required_arch=required_arch,
        require_gpu=require_gpu,
        op_id=op_id,
        expected_enrollment_id=expected_enrollment_id,
    )
    return run_fabric_step(
        paths,
        request,
        spec=spec,
        policy=resolved.policy,
        remote_client=remote_client,
        executors=executors,
        nodes=nodes,
    )
