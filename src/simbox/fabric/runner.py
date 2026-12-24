"""Policy-enforced hybrid local/remote build and test step runner for Simbox Fabric."""

from __future__ import annotations

import os
import shutil
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from simbox.core.subproc import run_process_group_bounded
from simbox.core.validate import has_control_chars, has_surrogates
from simbox.errors import FabricError, PolicyViolationError, SimboxError, SubprocessError
from simbox.fabric.artifacts import ArtifactStore
from simbox.fabric.drivers.registry import build_default_registry
from simbox.fabric.drivers.remote_mesh import (
    RemoteMeshClient,
    RemoteMeshDriver,
    build_remote_mesh_executors,
)
from simbox.fabric.mesh_protocol import (
    DEFAULT_EXEC_TIMEOUT_SECONDS,
    DEFAULT_MESH_JOB_TIMEOUT_SECONDS,
    MAX_STEP_LOG_BYTES,
    MeshOperationError,
    check_mandatory_step_provenance,
    generate_op_id,
    validate_enrollment_id,
    validate_exec_timeout,
    validate_mesh_timeout,
    validate_op_id,
    validate_relative_exec_path,
    validate_source_rev,
    validate_step_command,
    validate_step_env,
    verify_git_source_rev,
)
from simbox.fabric.models import (
    VALID_ARTIFACT_KINDS,
    BackendKind,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    PolicyConfig,
    PolicyRule,
    ProvenanceRecord,
    RouteDecision,
    RouteRequirements,
    SimboxProjectSpec,
    StepKind,
    enforce_mandatory_policy,
    validate_fabric_slug,
)
from simbox.fabric.protocol import (
    DriverRegistry,
    SimboxDriver,
    merge_labels,
    sanitize_detail,
    sanitize_json_data,
    sanitize_warning,
    utc_now_iso,
)
from simbox.fabric.router import PolicyRouter, append_provenance_audit
from simbox.paths import SimboxPaths

_ALLOWED_STEP_TOOLS: frozenset[str] = frozenset(
    {"swift", "xcodebuild", "xcrun", "xtool", "simbox", "gradle"}
)
_SAFE_LOCAL_ENV_EXACT: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "TMPDIR",
        "TEMP",
        "TMP",
        "TERM",
        "DEVELOPER_DIR",
        "SIMBOX_HOME",
        "ANDROID_HOME",
        "ANDROID_SDK_ROOT",
        "JAVA_HOME",
    }
)
_SAFE_LOCAL_ENV_PREFIXES: tuple[str, ...] = ("XDG_", "SWIFT_")
_SENSITIVE_ENV_SUBSTRINGS: tuple[str, ...] = ("TOKEN", "SECRET", "PASSWORD", "PASSWD", "API_KEY")


@dataclass(frozen=True)
class FabricStepRequest:
    """Validated hybrid build/test/sign execution request."""

    step: StepKind
    command: tuple[str, ...]
    cwd: str = "."
    workspace_root: Path | None = None
    output_artifact: str | None = None
    output_kind: str | None = None
    expected_source_rev: str | None = None
    allow_dirty: bool = False
    env: dict[str, str] = field(default_factory=dict)
    platform: str | None = None
    runtime: str | None = None
    required_arch: str | None = None
    require_gpu: bool = False
    preferred_backends: tuple[BackendKind, ...] = ()
    required_labels: tuple[str, ...] = ()
    target_node_id: str | None = None
    op_id: str | None = None
    expected_enrollment_id: str | None = None
    timeout_seconds: float = DEFAULT_MESH_JOB_TIMEOUT_SECONDS
    exec_timeout_seconds: float = DEFAULT_EXEC_TIMEOUT_SECONDS
    dry_run: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.step, StepKind):
            raise FabricError(f"step must be a StepKind, got {type(self.step).__name__}")
        if self.step is StepKind.PREFLIGHT:
            raise FabricError("Preflight cannot execute commands")
        clean_cmd = validate_step_command(self.command)
        clean_cwd = validate_relative_exec_path(self.cwd, field_name="cwd", allow_dot=True)
        clean_out = (
            validate_relative_exec_path(
                self.output_artifact, field_name="output_artifact", allow_dot=False
            )
            if self.output_artifact is not None
            else None
        )
        if self.output_kind is not None and (
            not isinstance(self.output_kind, str) or self.output_kind not in VALID_ARTIFACT_KINDS
        ):
            raise FabricError(f"Invalid output_kind {self.output_kind!r}")
        clean_rev = (
            validate_source_rev(self.expected_source_rev)
            if self.expected_source_rev is not None
            else None
        )
        if not isinstance(self.allow_dirty, bool):
            raise FabricError("allow_dirty must be a bool")
        if not isinstance(self.require_gpu, bool):
            raise FabricError("require_gpu must be a bool")
        if not isinstance(self.dry_run, bool):
            raise FabricError("dry_run must be a bool")
        clean_env = validate_step_env(self.env)
        clean_target = (
            validate_fabric_slug(self.target_node_id, "target_node_id")
            if self.target_node_id is not None
            else None
        )
        clean_op_id = validate_op_id(self.op_id) if self.op_id is not None else None
        clean_enrollment = (
            validate_enrollment_id(self.expected_enrollment_id)
            if self.expected_enrollment_id is not None
            else None
        )
        clean_timeout = validate_mesh_timeout(self.timeout_seconds, field_name="timeout_seconds")
        clean_exec_timeout = validate_exec_timeout(
            self.exec_timeout_seconds, field_name="exec_timeout_seconds"
        )
        clean_ws: Path | None = None
        if self.workspace_root is not None:
            ws = Path(self.workspace_root)
            ws_str = str(ws)
            if not ws_str or has_control_chars(ws_str) or has_surrogates(ws_str):
                raise FabricError("workspace_root contains invalid characters")
            clean_ws = ws
        object.__setattr__(self, "command", clean_cmd)
        object.__setattr__(self, "cwd", clean_cwd)
        object.__setattr__(self, "workspace_root", clean_ws)
        object.__setattr__(self, "output_artifact", clean_out)
        object.__setattr__(self, "expected_source_rev", clean_rev)
        object.__setattr__(self, "env", clean_env)
        object.__setattr__(self, "target_node_id", clean_target)
        object.__setattr__(self, "op_id", clean_op_id)
        object.__setattr__(self, "expected_enrollment_id", clean_enrollment)
        object.__setattr__(self, "timeout_seconds", clean_timeout)
        object.__setattr__(self, "exec_timeout_seconds", clean_exec_timeout)


@dataclass(frozen=True)
class ExecutionReceipt:
    """Structured provenance-linked receipt produced by ``run_fabric_step``."""

    ok: bool
    step: StepKind
    node_id: str
    backend: BackendKind
    provenance: HardwareProvenance
    policy_rule: PolicyRule
    remote: bool
    dry_run: bool
    exit_code: int | None
    duration_ms: float
    detail: str
    artifact_id: str | None = None
    artifact_kind: str | None = None
    local_artifact_path: str | None = None
    source_rev: str | None = None
    op_id: str | None = None
    enrollment_id: str | None = None
    stdout: str = ""
    stderr: str = ""
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    decision: RouteDecision | None = None
    provenance_record: ProvenanceRecord | None = None
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "step": self.step.value,
            "node_id": self.node_id,
            "backend": self.backend.value,
            "provenance": self.provenance.value,
            "policy_rule": self.policy_rule.value,
            "remote": self.remote,
            "dry_run": self.dry_run,
            "exit_code": self.exit_code,
            "duration_ms": self.duration_ms,
            "detail": self.detail,
            "artifact_id": self.artifact_id,
            "artifact_kind": self.artifact_kind,
            "local_artifact_path": self.local_artifact_path,
            "source_rev": self.source_rev,
            "op_id": self.op_id,
            "enrollment_id": self.enrollment_id,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "stdout_truncated": self.stdout_truncated,
            "stderr_truncated": self.stderr_truncated,
            "decision": self.decision.to_dict() if self.decision is not None else None,
            "provenance_record": (
                self.provenance_record.to_dict() if self.provenance_record is not None else None
            ),
            "data": sanitize_json_data(self.data),
        }


def apply_spec_policies_to_manifests(
    spec: SimboxProjectSpec | None, manifests: Sequence[NodeCapabilityManifest]
) -> list[NodeCapabilityManifest]:
    if spec is None or not spec.nodes:
        return list(manifests)
    configured = {node.name: node for node in spec.nodes}
    out: list[NodeCapabilityManifest] = []
    for manifest in manifests:
        cfg = configured.get(manifest.node_id)
        if cfg is None:
            out.append(manifest)
            continue
        if cfg.backend is not manifest.backend:
            out.append(
                replace(
                    manifest,
                    status=NodeStatus.OFFLINE,
                    warnings=(
                        *manifest.warnings,
                        sanitize_warning(
                            f"Node '{manifest.node_id}' backend mismatch with simbox.toml"
                        ),
                    ),
                )
            )
            continue
        is_remote = bool(
            any(lbl.strip().lower() == "remote" for lbl in manifest.labels)
            or cfg.ssh_host
            or cfg.endpoint
            or any(lbl.strip().lower() == "remote" for lbl in cfg.labels)
        )
        if not cfg.enabled:
            labels = merge_labels(manifest.labels, cfg.labels)
            if is_remote:
                labels = merge_labels(
                    ("remote",), tuple(lbl for lbl in labels if lbl.strip().lower() != "local")
                )
            out.append(
                replace(
                    manifest,
                    status=NodeStatus.OFFLINE,
                    labels=labels,
                    warnings=(
                        *manifest.warnings,
                        sanitize_warning(f"Node '{manifest.node_id}' is disabled in simbox.toml"),
                    ),
                )
            )
            continue
        if is_remote:
            cleaned = tuple(
                lbl
                for lbl in merge_labels(manifest.labels, cfg.labels)
                if lbl.strip().lower() != "local"
            )
            out.append(replace(manifest, labels=merge_labels(("remote",), cleaned)))
        else:
            out.append(replace(manifest, labels=merge_labels(manifest.labels, cfg.labels)))
    return out


def discover_fabric_executors(
    paths: SimboxPaths,
    *,
    registry: DriverRegistry | None = None,
    remote_client: RemoteMeshClient | None = None,
    spec: SimboxProjectSpec | None = None,
) -> tuple[dict[str, SimboxDriver], list[NodeCapabilityManifest]]:
    """Probe local drivers and optional remote mesh nodes, keyed strictly by ``node_id``.

    Supports multiple remote nodes sharing the same ``BackendKind`` (e.g. multiple paired
    team Macs) without overwriting or collapsing identities.
    """
    active_registry = registry if registry is not None else build_default_registry(paths)
    executors: dict[str, SimboxDriver] = {}
    manifests: list[NodeCapabilityManifest] = []

    for backend, manifest in zip(
        active_registry.backends(), active_registry.probe_all(), strict=True
    ):
        driver = active_registry.get(backend)
        if manifest.node_id in executors or manifest.backend is not backend:
            raise FabricError(f"Invalid local driver binding for {manifest.node_id!r}")
        executors[manifest.node_id] = driver
        manifests.append(manifest)

    if remote_client is not None:
        remote_drivers, remote_manifests = build_remote_mesh_executors(remote_client, paths=paths)
        for nid, rdrv in remote_drivers.items():
            if nid in executors:
                raise FabricError(
                    f"Remote mesh node_id {nid!r} collides with a local driver node_id",
                    hint="Choose a distinct node_id when enrolling remote mesh workers.",
                )
            executors[nid] = rdrv
        manifests.extend(remote_manifests)

    manifests = apply_spec_policies_to_manifests(spec, manifests)
    return executors, manifests


def plan_fabric_step(
    request: FabricStepRequest,
    nodes: Sequence[NodeCapabilityManifest],
    *,
    policy: PolicyConfig | None = None,
    remote_executors: Mapping[str, RemoteMeshDriver] | None = None,
) -> RouteDecision:
    """Route ``request`` across ``nodes`` enforcing unbypassable Apple-hardware provenance."""
    if not isinstance(request, FabricStepRequest):
        raise FabricError(f"request must be a FabricStepRequest, got {type(request).__name__}")
    requirements = step_requirements(request, nodes, remote_executors=remote_executors)
    return PolicyRouter(policy).select_node(nodes, requirements)


def step_requirements(
    request: FabricStepRequest,
    nodes: Sequence[NodeCapabilityManifest],
    *,
    remote_executors: Mapping[str, RemoteMeshDriver] | None = None,
) -> RouteRequirements:
    """Apply node, worker enrollment and opt-in constraints before scoring."""
    node_list = list(nodes)
    known_ids = {n.node_id for n in node_list}

    exclude: set[str] = set()
    if request.target_node_id is not None:
        if request.target_node_id not in known_ids:
            raise FabricError(
                f"Requested target node {request.target_node_id!r} was not found among discovered "
                f"fabric nodes ({', '.join(sorted(known_ids)) or 'none'})",
                hint="Inspect available nodes with 'simbox fabric nodes' or 'simbox mesh nodes'.",
            )
        exclude.update(nid for nid in known_ids if nid != request.target_node_id)

    if request.expected_enrollment_id is not None:
        matches = {
            nid
            for nid, driver in (remote_executors or {}).items()
            if driver.enrollment_id == request.expected_enrollment_id
        }
        if not matches.intersection(known_ids - exclude):
            raise FabricError("Remote enrollment_id mismatch for requested fabric nodes")
        exclude.update(known_ids - matches)

    if remote_executors:
        for nid, rdrv in remote_executors.items():
            if "run-step" not in rdrv.mesh_features:
                if request.target_node_id == nid:
                    raise FabricError(
                        f"Remote mesh node {nid!r} does not advertise 'run-step' capability",
                        hint=(
                            "Start the remote worker with explicit --allow-remote-exec "
                            "--exec-root <dir> opt-in."
                        ),
                    )
                exclude.add(nid)

    return RouteRequirements(
        step=request.step,
        platform=request.platform,
        runtime=request.runtime,
        required_arch=request.required_arch,
        require_gpu=request.require_gpu,
        preferred_backends=request.preferred_backends,
        required_labels=request.required_labels,
        exclude_nodes=tuple(sorted(exclude)),
    )


def _resolve_contained_local(root: Path, rel_posix: str, *, must_exist: bool) -> Path:
    try:
        resolved_root = root.resolve(strict=True)
        resolved = (resolved_root / rel_posix).resolve(strict=must_exist)
    except FileNotFoundError as exc:
        raise FabricError(f"Path {rel_posix!r} does not exist under workspace {root}") from exc
    except (OSError, RuntimeError) as exc:
        raise FabricError(f"Cannot resolve {rel_posix!r} under workspace {root}: {exc}") from exc
    if not resolved.is_relative_to(resolved_root):
        raise FabricError(f"Path {rel_posix!r} escapes workspace root {resolved_root}")
    return resolved


def validate_workflow_command(command: Sequence[str]) -> tuple[str, ...]:
    """Validate executable policy before planning or dispatching a workflow."""
    argv = validate_step_command(command)
    if not argv[0].strip():
        raise FabricError("Workflow command executable cannot be blank")
    if argv[0] != "./gradlew" and argv[0] not in _ALLOWED_STEP_TOOLS:
        raise FabricError(f"Disallowed build/test tool {argv[0]!r}")
    return argv


def _resolve_local_step_tool(command: Sequence[str], *, workspace_root: Path) -> list[str]:
    clean_cmd = validate_step_command(command)
    tool = clean_cmd[0]
    if tool == "./gradlew":
        resolved_root = workspace_root.resolve(strict=True)
        gradlew = (resolved_root / "gradlew").resolve(strict=False)
        if not gradlew.is_relative_to(resolved_root) or not gradlew.is_file():
            raise FabricError(
                f"Requested './gradlew' does not exist in workspace {resolved_root}",
                hint="Ensure gradlew exists and is executable in the workspace root.",
            )
        if not os.access(gradlew, os.X_OK):
            raise FabricError(f"'{gradlew}' is not executable")
        return [str(gradlew), *clean_cmd[1:]]
    if "/" in tool or "\\" in tool or tool not in _ALLOWED_STEP_TOOLS:
        allowed = ", ".join((*sorted(_ALLOWED_STEP_TOOLS), "./gradlew"))
        raise FabricError(
            f"Disallowed build/test tool {tool!r}; allowed tools: {allowed}",
            hint=(
                "Use an allowlisted tool "
                "(swift, xcodebuild, xcrun, xtool, simbox, gradle, ./gradlew)."
            ),
        )
    located = shutil.which(tool)
    if not located:
        raise FabricError(
            f"Tool {tool!r} is not installed on this host",
            hint=f"Install {tool!r} locally or route this step to a remote node via --console.",
        )
    return [located, *clean_cmd[1:]]


def _build_local_step_env(overrides: Mapping[str, str]) -> dict[str, str]:
    clean_overrides = validate_step_env(overrides)
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        if any(s in k.upper() for s in _SENSITIVE_ENV_SUBSTRINGS):
            continue
        if k in _SAFE_LOCAL_ENV_EXACT or any(k.startswith(p) for p in _SAFE_LOCAL_ENV_PREFIXES):
            env[k] = v
    env["LC_ALL"] = "C"
    env.update(clean_overrides)
    return env


def _verify_local_git_rev(
    workspace_root: Path, *, expected_rev: str | None, allow_dirty: bool
) -> str | None:
    return verify_git_source_rev(
        workspace_root,
        expected_rev=expected_rev,
        allow_dirty=allow_dirty,
    )


def _run_local_process_group(
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_seconds: float,
) -> tuple[int, str, str, bool, bool]:
    try:
        return run_process_group_bounded(
            argv,
            cwd=cwd,
            env=env,
            timeout_seconds=timeout_seconds,
            max_stream_bytes=MAX_STEP_LOG_BYTES,
        )
    except SubprocessError as exc:
        raise FabricError(f"Local step command failed: {exc.message}") from exc


def validate_executor_binding(
    selected: NodeCapabilityManifest,
    driver: SimboxDriver | None,
    *,
    step: StepKind | None = None,
    expected_enrollment_id: str | None = None,
) -> SimboxDriver:
    """Fail closed if a node lacks a matching public executor or violates locality/policy."""
    if driver is None:
        raise FabricError(
            f"No bound executor driver found for selected node {selected.node_id!r}",
            hint=(
                "Provide a matching executor for every candidate node or let Simbox discover "
                "local/remote executors automatically."
            ),
        )
    driver_node_id = getattr(driver, "node_id", None)
    if not isinstance(driver_node_id, str) or not driver_node_id:
        raise FabricError(
            f"Bound executor for {selected.node_id!r} does not expose an authoritative public "
            "'node_id' attribute"
        )
    if driver_node_id != selected.node_id:
        raise FabricError(
            f"Bound executor node_id mismatch: manifest={selected.node_id!r}, "
            f"driver={driver_node_id!r}"
        )
    if driver.backend != selected.backend:
        raise FabricError(
            f"Bound executor backend mismatch for {selected.node_id!r}: "
            f"manifest={selected.backend.value!r}, driver={driver.backend.value!r}"
        )
    if driver.provenance != selected.provenance:
        raise FabricError(
            f"Bound executor provenance mismatch for {selected.node_id!r}: "
            f"manifest={selected.provenance.value!r}, driver={driver.provenance.value!r}"
        )
    labels_lower = {lbl.strip().lower() for lbl in selected.labels}
    manifest_is_remote = "remote" in labels_lower
    driver_is_remote = isinstance(driver, RemoteMeshDriver)
    if manifest_is_remote and not driver_is_remote:
        raise FabricError(
            f"Selected remote node {selected.node_id!r} cannot execute on a non-remote driver",
            hint="Bind a RemoteMeshDriver via --console for remote nodes.",
        )
    if driver_is_remote and not manifest_is_remote:
        raise FabricError(
            f"Selected local node {selected.node_id!r} cannot be bound to a RemoteMeshDriver",
            hint="Ensure remote node manifests carry the 'remote' label.",
        )
    if driver_is_remote and "local" in labels_lower:
        raise FabricError(
            f"Selected remote node {selected.node_id!r} has conflicting 'local' label"
        )
    if expected_enrollment_id is not None:
        if not isinstance(driver, RemoteMeshDriver):
            raise FabricError(
                f"expected_enrollment_id {expected_enrollment_id!r} requires a remote mesh node"
            )
        if driver.enrollment_id != expected_enrollment_id:
            raise FabricError(
                f"Node {selected.node_id!r} enrollment_id mismatch: expected "
                f"{expected_enrollment_id!r}, got {driver.enrollment_id!r}",
                hint="Inspect current mesh node enrollments with 'simbox mesh nodes'.",
            )
    if step is not None:
        check_mandatory_step_provenance(step, driver.provenance)
    return driver


def _plan_remote_reattach_decision(
    request: FabricStepRequest,
    pinned_manifest: NodeCapabilityManifest,
    remote_driver: RemoteMeshDriver,
    *,
    effective_policy: PolicyConfig,
    spec: SimboxProjectSpec | None = None,
) -> RouteDecision:
    """Validate policy & provenance when reattaching to a known remote ``op_id``.

    Delegates all policy & placement checks (including combined ``APPLE_HARDWARE_ONLY``
    + ``LOCAL_ONLY``) to ``PolicyRouter.evaluate_node()``, refuses disabled nodes,
    and requires ``reattach_only=True`` so unknown ``op_id`` values never dispatch
    fresh operations to offline or disabled nodes.
    """
    if any("backend mismatch with simbox.toml" in w for w in pinned_manifest.warnings):
        raise FabricError(f"Configured backend mismatch for {pinned_manifest.node_id!r}")
    if spec is not None and any(
        n.name == pinned_manifest.node_id and not n.enabled for n in spec.nodes
    ):
        raise FabricError(
            f"Node {pinned_manifest.node_id!r} is disabled in simbox.toml",
            hint="Enable the node in simbox.toml before reattaching or routing to it.",
        )
    if any("is disabled in simbox.toml" in w for w in pinned_manifest.warnings):
        raise FabricError(
            f"Node {pinned_manifest.node_id!r} is disabled in simbox.toml",
            hint="Enable the node in simbox.toml before reattaching or routing to it.",
        )

    router = PolicyRouter(effective_policy)
    policy_rule = router.effective_policy_rule(request.step)
    if policy_rule is PolicyRule.DENY:
        raise PolicyViolationError(
            f"Step '{request.step.value}' is denied by policy.",
            hint="Update [policy] in simbox.toml to permit this step if execution is intended.",
        )

    # Evaluate the exact PolicyRouter provenance + placement rules (including combined
    # APPLE_HARDWARE_ONLY + LOCAL_ONLY) by projecting only status/step for policy evaluation.
    policy_probe_manifest = replace(
        pinned_manifest,
        status=NodeStatus.READY,
        supported_steps=(request.step,),
    )
    eligible, _score, reasons = router.evaluate_node(
        policy_probe_manifest, RouteRequirements(step=request.step)
    )
    if not eligible:
        reason = (
            reasons[0]
            if reasons
            else f"Node {pinned_manifest.node_id!r} violates execution policy for "
            f"step '{request.step.value}'"
        )
        raise PolicyViolationError(
            reason,
            hint="Update [policy] in simbox.toml or choose a policy-compliant node.",
        )

    validate_executor_binding(
        pinned_manifest,
        remote_driver,
        step=request.step,
        expected_enrollment_id=request.expected_enrollment_id,
    )
    prov = ProvenanceRecord(
        step=request.step,
        node_id=pinned_manifest.node_id,
        backend=pinned_manifest.backend,
        provenance=pinned_manifest.provenance,
        policy_rule_applied=policy_rule,
        compliant=True,
        artifact_id=None,
        recorded_at=utc_now_iso(),
        host_os=pinned_manifest.host_os,
        host_arch=pinned_manifest.host_arch,
        engine_version=pinned_manifest.engine_version,
        xcode_version=pinned_manifest.xcode_version,
    )
    return RouteDecision(
        selected_node=pinned_manifest,
        policy_rule=policy_rule,
        score=0,
        reasons=(f"Reattaching remote op_id {request.op_id!r} on {pinned_manifest.node_id!r}",),
        rejected_nodes=(),
        provenance=prov,
    )


def run_fabric_step(
    paths: SimboxPaths,
    request: FabricStepRequest,
    *,
    policy: PolicyConfig | None = None,
    spec: SimboxProjectSpec | None = None,
    registry: DriverRegistry | None = None,
    remote_client: RemoteMeshClient | None = None,
    executors: Mapping[str, SimboxDriver] | None = None,
    nodes: Sequence[NodeCapabilityManifest] | None = None,
) -> ExecutionReceipt:
    """Route and execute a hybrid local/remote build, test, or Apple-hardware step."""
    if not isinstance(paths, SimboxPaths):
        raise FabricError(f"paths must be a SimboxPaths, got {type(paths).__name__}")
    if not isinstance(request, FabricStepRequest):
        raise FabricError(f"request must be a FabricStepRequest, got {type(request).__name__}")

    effective_policy = enforce_mandatory_policy(
        policy if policy is not None else (spec.policy if spec is not None else None)
    )
    if executors is not None and nodes is not None:
        active_executors: dict[str, SimboxDriver] = dict(executors)
        active_nodes = apply_spec_policies_to_manifests(spec, nodes)
    else:
        active_executors, active_nodes = discover_fabric_executors(
            paths, registry=registry, remote_client=remote_client, spec=spec
        )

    remote_map = {
        nid: drv for nid, drv in active_executors.items() if isinstance(drv, RemoteMeshDriver)
    }

    decision: RouteDecision
    reattach_only = request.op_id is not None
    if request.op_id is not None:
        # Explicit op_id reattachment is strictly a remote mesh recovery flow and must NEVER
        # fall through to local execution; offline reattachment passes reattach_only=True so
        # unknown op_id values can never dispatch fresh operations to offline/disabled nodes.
        if request.target_node_id is None:
            raise FabricError(
                "Explicit op_id reattachment requires pinning --node <remote-node-id>",
                hint="Pass --console and --node <remote-node-id> alongside --op-id.",
            )
        pinned_rdrv = remote_map.get(request.target_node_id)
        if pinned_rdrv is None:
            raise FabricError(
                f"Cannot reattach op_id {request.op_id!r}: target node "
                f"{request.target_node_id!r} is not a remote mesh executor",
                hint=(
                    "Pass --console and --node <remote-node-id> to reattach; "
                    "--op-id cannot run locally."
                ),
            )
        pinned_manifest = next(
            (m for m in active_nodes if m.node_id == request.target_node_id), None
        )
        if pinned_manifest is None:
            raise FabricError(
                f"Requested target node {request.target_node_id!r} was not found among discovered "
                "fabric nodes",
                hint="Inspect available nodes with 'simbox mesh nodes'.",
            )
        if pinned_manifest.status in (NodeStatus.READY, NodeStatus.DEGRADED):
            decision = plan_fabric_step(
                request, active_nodes, policy=effective_policy, remote_executors=remote_map
            )
        else:
            decision = _plan_remote_reattach_decision(
                request,
                pinned_manifest,
                pinned_rdrv,
                effective_policy=effective_policy,
                spec=spec,
            )
    else:
        decision = plan_fabric_step(
            request, active_nodes, policy=effective_policy, remote_executors=remote_map
        )

    selected = decision.selected_node
    selected_driver = validate_executor_binding(
        selected,
        active_executors.get(selected.node_id),
        step=request.step,
        expected_enrollment_id=request.expected_enrollment_id,
    )
    is_remote = isinstance(selected_driver, RemoteMeshDriver)
    enrollment_id = (
        selected_driver.enrollment_id if isinstance(selected_driver, RemoteMeshDriver) else None
    )

    if request.dry_run:
        return ExecutionReceipt(
            ok=True,
            step=request.step,
            node_id=selected.node_id,
            backend=selected.backend,
            provenance=selected.provenance,
            policy_rule=decision.policy_rule,
            remote=is_remote,
            dry_run=True,
            exit_code=None,
            duration_ms=0.0,
            detail=(
                f"[dry-run] Would execute {request.step.value} on "
                f"{'remote' if is_remote else 'local'} node {selected.node_id!r} "
                f"({selected.backend.value}, provenance={selected.provenance.value})"
            ),
            op_id=request.op_id,
            enrollment_id=enrollment_id,
            decision=decision,
            provenance_record=decision.provenance,
        )

    started = time.monotonic()
    store = ArtifactStore(paths)

    if isinstance(selected_driver, RemoteMeshDriver):
        effective_op_id = request.op_id or generate_op_id()
        try:
            res = selected_driver.run_step(
                request.step,
                request.command,
                cwd=request.cwd,
                output_artifact=request.output_artifact,
                output_kind=request.output_kind,
                expected_source_rev=request.expected_source_rev,
                allow_dirty=request.allow_dirty,
                env=request.env,
                timeout=request.timeout_seconds,
                exec_timeout=request.exec_timeout_seconds,
                download_store=store,
                op_id=effective_op_id,
                reattach_only=reattach_only,
            )
        except MeshOperationError as exc:
            op_ref = exc.op_id or effective_op_id
            enr_flag = (
                f" --enrollment-id {selected_driver.enrollment_id}"
                if selected_driver.enrollment_id is not None
                else ""
            )
            reattach_hint = (
                f"Reattach without duplicating execution using "
                f"--node {selected.node_id} --op-id {op_ref}{enr_flag}."
            )
            has_op = bool(exc.hint and "--op-id" in exc.hint)
            has_enr = (selected_driver.enrollment_id is None) or bool(
                exc.hint and "--enrollment-id" in exc.hint
            )
            if has_op and has_enr:
                combined_hint = exc.hint
            elif exc.hint:
                combined_hint = f"{exc.hint} {reattach_hint}"
            else:
                combined_hint = reattach_hint
            raise MeshOperationError(
                exc.message,
                code=exc.code,
                http_status=exc.http_status,
                op_id=op_ref,
                outcome=exc.outcome,
                hint=combined_hint,
            ) from exc
        duration_ms = round(max(0.0, (time.monotonic() - started) * 1000.0), 2)
        artifact_id = res.artifacts[0] if res.artifacts else res.data.get("artifact_id")
        clean_aid = artifact_id if isinstance(artifact_id, str) else None
        raw_exit = res.data.get("exit_code")
        exit_code = (
            raw_exit if isinstance(raw_exit, int) and not isinstance(raw_exit, bool) else None
        )
        res_op_id = res.data.get("op_id")
        final_op_id = res_op_id if isinstance(res_op_id, str) else effective_op_id
        prov_rec = replace(
            decision.provenance,
            artifact_id=clean_aid,
            recorded_at=utc_now_iso(),
        )
        receipt = ExecutionReceipt(
            ok=res.ok,
            step=request.step,
            node_id=selected.node_id,
            backend=selected.backend,
            provenance=selected.provenance,
            policy_rule=decision.policy_rule,
            remote=True,
            dry_run=False,
            exit_code=exit_code,
            duration_ms=duration_ms,
            detail=sanitize_detail(res.detail),
            artifact_id=clean_aid,
            artifact_kind=(
                res.data.get("artifact_kind")
                if isinstance(res.data.get("artifact_kind"), str)
                else None
            ),
            local_artifact_path=(
                res.data.get("local_artifact_path")
                if isinstance(res.data.get("local_artifact_path"), str)
                else None
            ),
            source_rev=(
                res.data.get("source_rev") if isinstance(res.data.get("source_rev"), str) else None
            ),
            op_id=final_op_id,
            enrollment_id=selected_driver.enrollment_id,
            stdout=res.data.get("stdout", "") if isinstance(res.data.get("stdout"), str) else "",
            stderr=res.data.get("stderr", "") if isinstance(res.data.get("stderr"), str) else "",
            stdout_truncated=bool(res.data.get("stdout_truncated", False)),
            stderr_truncated=bool(res.data.get("stderr_truncated", False)),
            decision=decision,
            provenance_record=prov_rec,
            data=dict(res.data),
        )

        if effective_policy.require_provenance_audit:
            try:
                append_provenance_audit(paths.home / "fabric" / "provenance.jsonl", prov_rec)
            except (SimboxError, OSError) as exc:
                # The worker has already executed. Preserve its receipt even when
                # local audit publication fails, so recovery never needs a rerun.
                error = sanitize_detail(f"Provenance audit failed: {exc}")
                return replace(
                    receipt,
                    ok=False,
                    detail=error,
                    data={
                        **receipt.data,
                        "audit_error": error,
                        "operation_ok": receipt.ok,
                        "operation_detail": receipt.detail,
                    },
                )
        return receipt

    # Local node execution
    try:
        ws_root = (request.workspace_root or Path.cwd()).resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise FabricError(f"Cannot resolve workspace_root: {exc}") from exc
    if not ws_root.is_dir():
        raise FabricError(f"workspace_root is not a directory: {ws_root}")
    resolved_cwd = _resolve_contained_local(ws_root, request.cwd, must_exist=True)
    if not resolved_cwd.is_dir():
        raise FabricError(f"Step cwd {request.cwd!r} is not a directory")
    if request.output_artifact is not None:
        _resolve_contained_local(ws_root, request.output_artifact, must_exist=False)
    actual_rev = _verify_local_git_rev(
        ws_root,
        expected_rev=request.expected_source_rev,
        allow_dirty=request.allow_dirty,
    )
    resolved_argv = _resolve_local_step_tool(request.command, workspace_root=ws_root)
    local_env = _build_local_step_env(request.env)
    rc, stdout_text, stderr_text, out_trunc, err_trunc = _run_local_process_group(
        resolved_argv,
        cwd=resolved_cwd,
        env=local_env,
        timeout_seconds=request.exec_timeout_seconds,
    )
    duration_ms = round(max(0.0, (time.monotonic() - started) * 1000.0), 2)

    artifact_id_out: str | None = None
    artifact_kind_out: str | None = None
    local_art_path: str | None = None
    output_collect_exc: Exception | None = None
    if rc == 0 and request.output_artifact is not None:
        try:
            resolved_out = _resolve_contained_local(
                ws_root, request.output_artifact, must_exist=True
            )
            stored = store.put(resolved_out, kind=request.output_kind)
            artifact_id_out = stored.artifact_id
            artifact_kind_out = stored.kind
            local_art_path = str(store.payload_path(stored.artifact_id))
        except (SimboxError, OSError, ValueError) as exc:
            output_collect_exc = exc

    prov_rec = replace(
        decision.provenance,
        artifact_id=artifact_id_out,
        recorded_at=utc_now_iso(),
    )
    if effective_policy.require_provenance_audit:
        append_provenance_audit(paths.home / "fabric" / "provenance.jsonl", prov_rec)

    if output_collect_exc is not None:
        raise output_collect_exc

    ok = rc == 0
    detail = (
        f"Completed local {request.step.value} step on {selected.node_id} (exit 0)"
        if ok
        else f"Local {request.step.value} step failed on {selected.node_id} (exit {rc})"
    )
    return ExecutionReceipt(
        ok=ok,
        step=request.step,
        node_id=selected.node_id,
        backend=selected.backend,
        provenance=selected.provenance,
        policy_rule=decision.policy_rule,
        remote=False,
        dry_run=False,
        exit_code=rc,
        duration_ms=duration_ms,
        detail=detail,
        artifact_id=artifact_id_out,
        artifact_kind=artifact_kind_out,
        local_artifact_path=local_art_path,
        source_rev=actual_rev,
        stdout=stdout_text,
        stderr=stderr_text,
        stdout_truncated=out_trunc,
        stderr_truncated=err_trunc,
        decision=decision,
        provenance_record=prov_rec,
    )


__all__ = [
    "ExecutionReceipt",
    "FabricStepRequest",
    "apply_spec_policies_to_manifests",
    "discover_fabric_executors",
    "enforce_mandatory_policy",
    "plan_fabric_step",
    "run_fabric_step",
    "step_requirements",
    "validate_executor_binding",
    "validate_workflow_command",
]
