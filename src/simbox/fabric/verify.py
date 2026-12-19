"""Cross-backend differential verification and safe ``.simtrace`` replay orchestration."""

from __future__ import annotations

import contextlib
import hashlib
import inspect
import secrets
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from simbox._png import parse_and_validate_png_bytes
from simbox.core.fs import MAX_PNG_FILE_BYTES, read_bounded_regular_bytes, remove_path_force
from simbox.core.validate import validate_finite_float, validate_int_range
from simbox.errors import FabricError, PolicyViolationError, SimboxError
from simbox.fabric.artifacts import ArtifactStore
from simbox.fabric.cas_transfer import (
    materialize_artifact_for_install,
    resolve_app_artifact,
    validate_cas_artifact_id,
)
from simbox.fabric.drivers.remote_mesh import RemoteMeshClient, RemoteMeshDriver
from simbox.fabric.mesh_protocol import MeshOperationError, validate_mesh_timeout
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DivergenceKind,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    PolicyConfig,
    PolicyRule,
    RouteRequirements,
    SimboxProjectSpec,
    StepKind,
    validate_fabric_slug,
)
from simbox.fabric.protocol import (
    DriverRegistry,
    SimboxDriver,
    call_driver_boot_device,
    call_driver_stop_device,
    extract_verified_result_device_path,
    extract_verified_result_uuid,
    reconcile_boot_cleanup,
    reconcile_boot_ownership,
    resolve_boot_evidence,
    sanitize_detail,
    sanitize_json_data,
    validate_driver_bundle_id,
    validate_driver_device_name,
    validate_driver_launch_args,
    validate_driver_path,
    validate_driver_preset,
)
from simbox.fabric.router import PolicyRouter
from simbox.fabric.runner import (
    apply_spec_policies_to_manifests,
    discover_fabric_executors,
    validate_executor_binding,
)
from simbox.fabric.simtrace import (
    SimtraceDiff,
    SimtraceReplayMetadata,
    SimtraceRun,
    create_simtrace,
    extract_simtrace,
    load_simtrace,
    redact_sensitive_text,
)
from simbox.fabric.visual_diff import (
    DEFAULT_CHANNEL_TOLERANCE,
    DEFAULT_MAX_DIFF_RATIO,
    MAX_DIFF_PIXELS,
    DecodedRgbaImage,
    VisualDiffReport,
    compare_decoded_rgba_images,
    compare_png_bytes,
    decode_parsed_png_rgba16,
    decode_png_rgba16,
)
from simbox.paths import SimboxPaths

_INFRA_ERROR_DOMAINS: frozenset[str] = frozenset(
    {"transport", "artifact_transfer", "infra", "infra_error"}
)
_ENV_ERROR_DOMAINS: frozenset[str] = frozenset({"environment", "env_mismatch"})
_APP_ERROR_DOMAINS: frozenset[str] = frozenset({"app", "app_failure"})
_INFRA_ERROR_CODES: frozenset[str] = frozenset(
    {
        "transport_error",
        "upload_timeout",
        "download_timeout",
        "wait_timeout",
        "mesh_unavailable",
        "worker_rejected",
        "stale_lease",
        "artifact_download_failed",
    }
)
_ENV_MISMATCH_MARKERS: tuple[str, ...] = (
    "runtime",
    "preset",
    "unsupported",
    "not installed",
    "not available",
    "architecture",
    "mismatch",
    "does not support",
    "missing xcode",
    "kvm",
)


@dataclass(frozen=True)
class VerifyPlan:
    """Declarative cross-node differential verification plan."""

    device_name: str
    bundle_id: str | None = None
    platform: str = "ios"
    preset: str | None = None
    runtime: str | None = None
    app_path: Path | None = None
    artifact_id: str | None = None
    launch_args: tuple[str, ...] = ()
    settle_seconds: float = 0.0
    max_diff_ratio: float = DEFAULT_MAX_DIFF_RATIO
    channel_tolerance: int = DEFAULT_CHANNEL_TOLERANCE
    baseline_node_id: str | None = None
    target_node_ids: tuple[str, ...] = ()
    target_backends: tuple[BackendKind, ...] = ()
    keep_running: bool = False
    trace_out: Path | None = None
    always_write_trace: bool = False
    include_diff_png: bool = True
    spec_toml_text: str | None = None
    timeout_seconds: float = 120.0

    def __post_init__(self) -> None:
        clean_dev = validate_driver_device_name(self.device_name)
        if self.bundle_id is None and self.app_path is None and self.artifact_id is None:
            raise FabricError("Verification requires --bundle-id, --app or --artifact-id")
        clean_bundle = (
            validate_driver_bundle_id(self.bundle_id) if self.bundle_id is not None else None
        )
        clean_plat = validate_fabric_slug(self.platform, "platform")
        default_preset = "default" if clean_plat == "android" else "iphone-17-pro"
        clean_preset = validate_driver_preset(
            self.preset if self.preset is not None else default_preset
        )
        clean_args = validate_driver_launch_args(self.launch_args)
        if self.app_path is not None and self.artifact_id is not None:
            raise FabricError("Specify either app_path or artifact_id for verification, not both")
        clean_app = (
            validate_driver_path(self.app_path, "app_path") if self.app_path is not None else None
        )
        clean_aid = (
            validate_cas_artifact_id(self.artifact_id) if self.artifact_id is not None else None
        )
        clean_settle = validate_finite_float(
            self.settle_seconds,
            label="VerifyPlan.settle_seconds",
            minimum=0.0,
            maximum=30.0,
            error_cls=FabricError,
        )
        clean_max_diff = validate_finite_float(
            self.max_diff_ratio,
            label="VerifyPlan.max_diff_ratio",
            minimum=0.0,
            maximum=1.0,
            error_cls=FabricError,
        )
        clean_tol = validate_int_range(
            self.channel_tolerance,
            label="VerifyPlan.channel_tolerance",
            minimum=0,
            maximum=255,
            error_cls=FabricError,
        )
        clean_baseline = (
            validate_fabric_slug(self.baseline_node_id, "baseline_node_id")
            if self.baseline_node_id is not None
            else None
        )
        clean_nodes = tuple(
            validate_fabric_slug(nid, "target_node_ids") for nid in self.target_node_ids
        )
        seen_nodes: set[str] = set()
        for nid in clean_nodes:
            if nid in seen_nodes:
                raise FabricError(
                    f"Duplicate target_node_id {nid!r} in VerifyPlan.target_node_ids",
                    hint="Provide at least two distinct target nodes for verification.",
                )
            seen_nodes.add(nid)
        for b in self.target_backends:
            if not isinstance(b, BackendKind):
                raise FabricError(f"target_backends entry must be BackendKind, got {b!r}")
        for flag_name, flag_val in (
            ("keep_running", self.keep_running),
            ("always_write_trace", self.always_write_trace),
            ("include_diff_png", self.include_diff_png),
        ):
            if not isinstance(flag_val, bool):
                raise FabricError(f"{flag_name} must be a bool")
        clean_trace = (
            validate_driver_path(self.trace_out, "trace_out")
            if self.trace_out is not None
            else None
        )
        clean_timeout = validate_mesh_timeout(self.timeout_seconds, field_name="timeout_seconds")

        object.__setattr__(self, "device_name", clean_dev)
        object.__setattr__(self, "bundle_id", clean_bundle)
        object.__setattr__(self, "platform", clean_plat)
        object.__setattr__(self, "preset", clean_preset)
        object.__setattr__(self, "app_path", clean_app)
        object.__setattr__(self, "artifact_id", clean_aid)
        object.__setattr__(self, "launch_args", clean_args)
        object.__setattr__(self, "settle_seconds", clean_settle)
        object.__setattr__(self, "max_diff_ratio", clean_max_diff)
        object.__setattr__(self, "channel_tolerance", clean_tol)
        object.__setattr__(self, "baseline_node_id", clean_baseline)
        object.__setattr__(self, "target_node_ids", clean_nodes)
        object.__setattr__(self, "trace_out", clean_trace)
        object.__setattr__(self, "timeout_seconds", clean_timeout)


@dataclass(frozen=True)
class NodeVerifyRun:
    """Recorded verification lifecycle outcome on a single fabric node."""

    run_id: str
    node_id: str
    backend: BackendKind
    provenance: HardwareProvenance
    ok: bool
    status: str
    stage: str
    duration_ms: float
    device_name: str
    platform: str
    preset: str
    runtime: str | None
    detail: str
    warnings: tuple[str, ...] = ()
    screenshot_bytes: bytes | None = field(default=None, repr=False)
    screenshot_sha256: str | None = None
    cleanup_action: str = "none"
    data: dict[str, Any] = field(default_factory=dict)
    # Local provenance only. Driver error data can also describe an artifact transfer.
    materialization_failed: bool = field(default=False, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "node_id": self.node_id,
            "backend": self.backend.value,
            "provenance": self.provenance.value,
            "ok": self.ok,
            "status": self.status,
            "stage": self.stage,
            "duration_ms": self.duration_ms,
            "device_name": self.device_name,
            "platform": self.platform,
            "preset": self.preset,
            "runtime": self.runtime,
            "detail": self.detail,
            "warnings": list(self.warnings),
            "has_screenshot": self.screenshot_bytes is not None,
            "screenshot_sha256": self.screenshot_sha256,
            "cleanup_action": self.cleanup_action,
            "data": sanitize_json_data(self.data),
        }


@dataclass(frozen=True)
class VerifyDiffEntry:
    """Pairwise baseline-vs-candidate pixel diff outcome."""

    pair_id: str
    baseline_node_id: str
    candidate_node_id: str
    baseline_run_id: str
    candidate_run_id: str
    report: VisualDiffReport

    def to_dict(self) -> dict[str, Any]:
        return {
            "pair_id": self.pair_id,
            "baseline_node_id": self.baseline_node_id,
            "candidate_node_id": self.candidate_node_id,
            "baseline_run_id": self.baseline_run_id,
            "candidate_run_id": self.candidate_run_id,
            "report": self.report.to_dict(),
        }


@dataclass(frozen=True)
class VerifyResult:
    """Top-level outcome of cross-backend differential verification."""

    ok: bool
    classification: DivergenceKind
    summary: str
    baseline_node_id: str | None
    artifact_id: str | None
    runs: tuple[NodeVerifyRun, ...]
    diffs: tuple[VerifyDiffEntry, ...]
    trace_path: str | None = None
    trace_id: str | None = None
    trace_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "classification": self.classification.value,
            "summary": self.summary,
            "baseline_node_id": self.baseline_node_id,
            "artifact_id": self.artifact_id,
            "runs": [r.to_dict() for r in self.runs],
            "diffs": [d.to_dict() for d in self.diffs],
            "trace_path": self.trace_path,
            "trace_id": self.trace_id,
            "trace_error": self.trace_error,
        }


def _bounded_slug(raw: str, *, max_len: int = 128) -> str:
    if len(raw) <= max_len:
        return validate_fabric_slug(raw, "slug")
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    trimmed = raw[: max_len - 13].rstrip("._-")
    return validate_fabric_slug(f"{trimmed}-{digest}", "slug")


def _evaluate_verify_candidate(
    manifest: NodeCapabilityManifest,
    driver: SimboxDriver | None,
    *,
    router: PolicyRouter,
    requirements: RouteRequirements,
    plan: VerifyPlan,
    resolved_artifact_id: str | None,
) -> tuple[bool, str | None, bool, str]:
    """Evaluate policy, platform/runtime/step capability, and bound executor readiness.

    Returns ``(eligible, reason, is_policy_rejection, failure_status)``.
    """
    try:
        bound_driver = validate_executor_binding(manifest, driver)
    except FabricError as exc:
        return False, exc.message, False, "infra_error"

    eligible, _score, reasons = router.evaluate_node(manifest, requirements)
    if not eligible:
        reason = reasons[0] if reasons else f"Node {manifest.node_id!r} is ineligible for verify"
        is_policy = reason.lower().startswith("policy violation:")
        return False, reason, is_policy, "env_mismatch"

    if manifest.backend == BackendKind.LINUX_KVM_VM and plan.platform != "macos":
        return (
            False,
            f"Node {manifest.node_id!r} uses linux-kvm-vm which does not support direct "
            f"{plan.platform!r} simulator verification",
            False,
            "env_mismatch",
        )

    if plan.launch_args and manifest.backend in {
        BackendKind.LINUX_X86SIM,
        BackendKind.ANDROID,
        BackendKind.MAC_TART_VM,
        BackendKind.LINUX_KVM_VM,
    }:
        return (
            False,
            f"Node {manifest.node_id!r} ({manifest.backend.value}) "
            "does not support forwarding app launch_args",
            False,
            "env_mismatch",
        )

    if (
        resolved_artifact_id is not None
        and isinstance(bound_driver, RemoteMeshDriver)
        and "cas-install" not in bound_driver.mesh_features
    ):
        return (
            False,
            f"Remote mesh node {manifest.node_id!r} does not advertise 'cas-install' capability "
            "required to install the verification artifact",
            False,
            "env_mismatch",
        )
    return True, None, False, "ok"


def _reconcile_boot_ownership(
    driver: SimboxDriver,
    *,
    boot_res: DriverActionResult | None,
    boot_exc: BaseException | None,
    created_by_ensure: bool,
) -> tuple[bool, bool, bool, bool]:
    """Reconcile boot ownership via the shared authoritative protocol ledger."""
    return reconcile_boot_ownership(
        driver,
        boot_res=boot_res,
        boot_exc=boot_exc,
        created_by_ensure=created_by_ensure,
    )


def _baseline_sort_key(manifest: NodeCapabilityManifest) -> tuple[int, int, int, str]:
    is_apple = 0 if manifest.provenance == HardwareProvenance.APPLE_HARDWARE else 1
    is_ready = 0 if manifest.status == NodeStatus.READY else 1
    is_mac = 0 if manifest.backend == BackendKind.MAC_NATIVE else 1
    return (is_apple, is_ready, is_mac, manifest.node_id)


def _classify_stage_failure(
    stage: str,
    detail: str,
    *,
    uncertain: bool = False,
    data: Mapping[str, Any] | None = None,
) -> str:
    if uncertain:
        return "uncertain"
    if isinstance(data, Mapping):
        raw_domain = data.get("error_domain")
        if isinstance(raw_domain, str):
            norm_domain = raw_domain.strip().lower()
            if norm_domain in _INFRA_ERROR_DOMAINS:
                return "infra_error"
            if norm_domain in _ENV_ERROR_DOMAINS:
                return "env_mismatch"
            if norm_domain in _APP_ERROR_DOMAINS:
                return "app_failure"
        raw_code = data.get("code")
        if isinstance(raw_code, str) and raw_code.strip().lower() in _INFRA_ERROR_CODES:
            return "infra_error"
    lower = detail.lower()
    if stage in ("preflight", "ensure"):
        if any(m in lower for m in _ENV_MISMATCH_MARKERS):
            return "env_mismatch"
        return "infra_error"
    if stage == "boot":
        if any(m in lower for m in _ENV_MISMATCH_MARKERS):
            return "env_mismatch"
        return "infra_error"
    if stage in ("install", "launch"):
        if any(
            m in lower for m in ("unsupported_operation", "not enrolled", "offline", "timed out")
        ):
            return "infra_error"
        if any(m in lower for m in ("architecture", "wrong platform", "incompatible")):
            return "env_mismatch"
        return "app_failure"
    return "infra_error"


def _extract_android_boot_serial(
    boot_res: DriverActionResult | None,
    boot_exc: BaseException | None = None,
) -> str | None:
    candidates: list[Mapping[str, Any]] = []
    if boot_res is not None:
        candidates.append(boot_res.data)
        nested = boot_res.data.get("boot_transition")
        if isinstance(nested, Mapping):
            candidates.append(nested)
    if boot_exc is not None:
        exc_trans = getattr(boot_exc, "boot_transition", None)
        if isinstance(exc_trans, Mapping):
            candidates.append(exc_trans)
    for rec in candidates:
        raw = rec.get("serial")
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return None


def _stop_device_with_android_pin(
    driver: SimboxDriver,
    stop_target: str,
    *,
    by_uuid: bool,
    android_serial: str | None,
) -> DriverActionResult:
    if getattr(driver, "backend", None) is BackendKind.ANDROID:
        params: Mapping[str, Any]
        try:
            params = inspect.signature(driver.stop_device).parameters
        except (TypeError, ValueError):
            params = {}
        if "expected_serials" in params:
            expected = (android_serial,) if android_serial is not None else ()
            return driver.stop_device(stop_target, expected_serials=expected)  # type: ignore[call-arg]
    return call_driver_stop_device(
        driver,
        stop_target,
        by_uuid=by_uuid,
        allow_ambiguous_cli=False,
    )


def run_local_verification(
    driver: SimboxDriver, plan: VerifyPlan, store: ArtifactStore, *, work: Path
) -> NodeVerifyRun:
    """Exercise one local artifact without claiming a differential comparison."""
    if plan.artifact_id is None or isinstance(driver, RemoteMeshDriver):
        raise FabricError("Single-node verification requires a local driver and CAS artifact")
    artifact = resolve_app_artifact(
        store,
        app_path=None,
        artifact_id=plan.artifact_id,
        bundle_id=plan.bundle_id,
        platform=plan.platform,
    )
    if artifact is None:
        raise FabricError("Missing verification artifact")
    manifest = driver.probe_capabilities()
    eligible, reason, _, _ = _evaluate_verify_candidate(
        manifest,
        driver,
        router=PolicyRouter(),
        requirements=RouteRequirements(
            step=StepKind.VERIFY, platform=plan.platform, runtime=plan.runtime
        ),
        plan=plan,
        resolved_artifact_id=artifact.artifact_id,
    )
    if not eligible or manifest.backend not in plan.target_backends:
        raise FabricError(reason or "Unexpected verification backend")
    return _run_verify_on_node(
        driver,
        manifest,
        plan=replace(plan, bundle_id=artifact.bundle_id),
        store=store,
        resolved_artifact_id=artifact.artifact_id,
        run_id="probe",
        temp_dir=work,
    )


def _run_verify_on_node(
    driver: SimboxDriver,
    manifest: NodeCapabilityManifest,
    *,
    plan: VerifyPlan,
    store: ArtifactStore,
    resolved_artifact_id: str | None,
    run_id: str,
    temp_dir: Path | None = None,
) -> NodeVerifyRun:
    preset = plan.preset
    if plan.bundle_id is None or preset is None:
        raise FabricError("Missing resolved launch identity")
    started = time.monotonic()
    warnings: list[str] = []
    started_by_us = False
    already_booted = False
    boot_uncertain = False
    ownership_unknown = False
    cleanup_action = "none"
    stage = "ensure"

    def _elapsed_ms() -> float:
        return round(max(0.0, (time.monotonic() - started) * 1000.0), 2)

    def _finish_fail(
        status: str,
        detail: str,
        *,
        data: Mapping[str, Any] | None = None,
        materialization_failed: bool = False,
    ) -> NodeVerifyRun:
        return NodeVerifyRun(
            run_id=run_id,
            node_id=manifest.node_id,
            backend=manifest.backend,
            provenance=manifest.provenance,
            ok=False,
            status=status,
            stage=stage,
            duration_ms=_elapsed_ms(),
            device_name=plan.device_name,
            platform=plan.platform,
            preset=preset,
            runtime=plan.runtime,
            detail=sanitize_detail(detail),
            warnings=tuple(warnings),
            cleanup_action=cleanup_action,
            data=sanitize_json_data(dict(data or {})),
            materialization_failed=materialization_failed,
        )

    outcome_run: NodeVerifyRun | None = None
    verified_boot_uuid: str | None = None
    booted_android_serial: str | None = None
    try:
        # 1. Ensure device
        spec = DeviceSpec(
            name=plan.device_name,
            platform=plan.platform,
            preset=preset,
            runtime=plan.runtime,
        )
        ens_res = driver.ensure_device(spec)
        if not ens_res.ok:
            uncertain = ens_res.data.get("outcome") == "uncertain"
            outcome_run = _finish_fail(
                _classify_stage_failure(
                    stage, ens_res.detail, uncertain=uncertain, data=ens_res.data
                ),
                ens_res.detail or f"ensure_device failed on {manifest.node_id}",
                data=ens_res.data,
            )
            return outcome_run
        created_by_ensure = ens_res.data.get("created") is True
        ensured_uuid = extract_verified_result_uuid(ens_res)
        ensured_device_path = extract_verified_result_device_path(ens_res)

        # 2. Boot device and reconcile authoritative ownership on normal AND exceptional exits!
        stage = "boot"
        if hasattr(driver, "last_boot_transition"):
            driver_any: Any = driver
            with contextlib.suppress(AttributeError, TypeError):
                driver_any.last_boot_transition = None
        try:
            boot_res = call_driver_boot_device(
                driver,
                plan.device_name,
                preset=preset,
                timeout=plan.timeout_seconds if isinstance(driver, RemoteMeshDriver) else None,
                expected_uuid=ensured_uuid,
                expected_device_path=ensured_device_path,
            )
        except BaseException as boot_exc:
            (
                started_by_us,
                already_booted,
                boot_uncertain,
                ownership_unknown,
                verified_boot_uuid,
            ) = reconcile_boot_cleanup(
                driver,
                ensure_res=ens_res,
                boot_res=None,
                boot_exc=boot_exc,
                created_by_ensure=created_by_ensure,
            )
            booted_android_serial = _extract_android_boot_serial(None, boot_exc)
            if isinstance(boot_exc, MeshOperationError):
                outcome_run = _finish_fail(
                    "uncertain" if boot_uncertain else "infra_error",
                    boot_exc.message,
                    data={
                        "code": boot_exc.code,
                        "op_id": boot_exc.op_id,
                        "outcome": boot_exc.outcome,
                        "error_domain": "transport",
                    },
                )
                return outcome_run
            raise

        evidence = resolve_boot_evidence(
            driver,
            boot_res=boot_res,
            ensure_res=ens_res,
            created_by_ensure=created_by_ensure,
            expected_uuid=ensured_uuid,
        )
        started_by_us, already_booted, boot_uncertain, ownership_unknown = evidence.ownership
        verified_boot_uuid = evidence.verified_uuid
        booted_android_serial = _extract_android_boot_serial(boot_res)
        if evidence.unready:
            outcome_run = _finish_fail(
                "infra_error", "The simulator did not reach home.", data=boot_res.data
            )
            return outcome_run

        if boot_uncertain:
            outcome_run = _finish_fail(
                "uncertain",
                boot_res.detail or f"boot_device outcome uncertain on {manifest.node_id}",
                data=boot_res.data,
            )
            return outcome_run

        if not boot_res.ok:
            outcome_run = _finish_fail(
                _classify_stage_failure(stage, boot_res.detail, data=boot_res.data),
                boot_res.detail or f"boot_device failed on {manifest.node_id}",
                data=boot_res.data,
            )
            return outcome_run

        workload_uuid = verified_boot_uuid or ensured_uuid
        workload_target = (
            workload_uuid
            if manifest.backend is BackendKind.MAC_NATIVE and workload_uuid is not None
            else plan.device_name
        )

        # 3. Install app artifact (optional when verifying a pre-installed bundle_id)
        if resolved_artifact_id is not None:
            stage = "install"
            if isinstance(driver, RemoteMeshDriver):
                try:
                    inst_res = driver.install_artifact(
                        workload_target,
                        resolved_artifact_id,
                        store=store,
                        timeout=plan.timeout_seconds,
                    )
                except MeshOperationError:
                    raise
                except (SimboxError, OSError, ValueError) as exc:
                    msg = (
                        exc.message
                        if isinstance(exc, SimboxError)
                        else (str(exc) or type(exc).__name__)
                    )
                    outcome_run = _finish_fail(
                        "infra_error",
                        msg,
                        data={
                            "error_domain": "artifact_transfer",
                            "error_type": type(exc).__name__,
                        },
                    )
                    return outcome_run
            else:
                with tempfile.TemporaryDirectory(
                    dir=temp_dir, prefix="simbox-verify-install-"
                ) as tmp_inst:
                    try:
                        materialized = materialize_artifact_for_install(
                            store, resolved_artifact_id, Path(tmp_inst)
                        )
                    except (SimboxError, OSError, ValueError) as exc:
                        msg = (
                            exc.message
                            if isinstance(exc, SimboxError)
                            else (str(exc) or type(exc).__name__)
                        )
                        outcome_run = _finish_fail(
                            "infra_error",
                            msg,
                            materialization_failed=True,
                            data={
                                "error_domain": "artifact_transfer",
                                "error_type": type(exc).__name__,
                            },
                        )
                        return outcome_run
                    try:
                        inst_res = driver.install_app(
                            workload_target, materialized, timeout=plan.timeout_seconds
                        )
                    finally:
                        with contextlib.suppress(OSError):
                            remove_path_force(materialized)
            if not inst_res.ok:
                uncertain = inst_res.data.get("outcome") == "uncertain"
                outcome_run = _finish_fail(
                    _classify_stage_failure(
                        stage, inst_res.detail, uncertain=uncertain, data=inst_res.data
                    ),
                    inst_res.detail or f"install_app failed on {manifest.node_id}",
                    data=inst_res.data,
                )
                return outcome_run

        # 4. Launch app
        stage = "launch"
        launch_res = driver.launch_app(
            workload_target,
            plan.bundle_id,
            args=plan.launch_args,
            timeout=plan.timeout_seconds,
        )
        if not launch_res.ok:
            uncertain = launch_res.data.get("outcome") == "uncertain"
            outcome_run = _finish_fail(
                _classify_stage_failure(
                    stage, launch_res.detail, uncertain=uncertain, data=launch_res.data
                ),
                launch_res.detail or f"launch_app failed on {manifest.node_id}",
                data=launch_res.data,
            )
            return outcome_run

        if plan.settle_seconds > 0.0:
            time.sleep(plan.settle_seconds)

        # 5. Capture and fully decode-validate screenshot PNG (including pixel budget & palette!)
        stage = "screenshot"
        with tempfile.TemporaryDirectory(dir=temp_dir, prefix="simbox-verify-shot-") as tmp_shot:
            shot_path = Path(tmp_shot) / f"{run_id}.png"
            shot_res = driver.screenshot(workload_target, shot_path, timeout=plan.timeout_seconds)
            if not shot_res.ok:
                uncertain = shot_res.data.get("outcome") == "uncertain"
                outcome_run = _finish_fail(
                    "uncertain" if uncertain else "infra_error",
                    shot_res.detail or f"screenshot failed on {manifest.node_id}",
                    data=shot_res.data,
                )
                return outcome_run
            png_bytes = read_bounded_regular_bytes(shot_path, MAX_PNG_FILE_BYTES)
            parsed_png, err = parse_and_validate_png_bytes(png_bytes, max_pixels=MAX_DIFF_PIXELS)
            if parsed_png is None:
                outcome_run = _finish_fail(
                    "infra_error",
                    f"Driver returned invalid PNG screenshot: {err or 'malformed PNG'}",
                    data={"error_domain": "infra"},
                )
                return outcome_run
            try:
                decode_parsed_png_rgba16(parsed_png, max_pixels=MAX_DIFF_PIXELS)
            except FabricError as dec_exc:
                outcome_run = _finish_fail(
                    "infra_error",
                    f"Driver returned undecodable PNG screenshot: {dec_exc.message}",
                    data={"error_domain": "infra"},
                )
                return outcome_run

        stage = "complete"
        shot_sha = hashlib.sha256(png_bytes).hexdigest()
        outcome_run = NodeVerifyRun(
            run_id=run_id,
            node_id=manifest.node_id,
            backend=manifest.backend,
            provenance=manifest.provenance,
            ok=True,
            status="ok",
            stage=stage,
            duration_ms=_elapsed_ms(),
            device_name=plan.device_name,
            platform=plan.platform,
            preset=preset,
            runtime=plan.runtime,
            detail=(
                f"Captured {parsed_png.width}x{parsed_png.height} screenshot on {manifest.node_id}"
            ),
            warnings=tuple(warnings),
            screenshot_bytes=png_bytes,
            screenshot_sha256=shot_sha,
            cleanup_action="none",
            data={"width": parsed_png.width, "height": parsed_png.height},
        )
        return outcome_run
    except MeshOperationError as exc:
        status = "uncertain" if exc.outcome == "uncertain" else "infra_error"
        if stage == "boot" and status == "uncertain":
            boot_uncertain = True
        outcome_run = _finish_fail(
            status,
            exc.message,
            data={
                "code": exc.code,
                "op_id": exc.op_id,
                "outcome": exc.outcome,
                "error_domain": "transport",
            },
        )
        return outcome_run
    except (SimboxError, OSError, ValueError, RuntimeError) as exc:
        msg = exc.message if isinstance(exc, SimboxError) else (str(exc) or type(exc).__name__)
        outcome_run = _finish_fail(_classify_stage_failure(stage, msg), msg)
        return outcome_run
    finally:
        # Authoritative cleanup ledger (runs even on KeyboardInterrupt unless keep_running=True).
        if boot_uncertain:
            cleanup_action = "skipped_uncertain"
        elif already_booted:
            cleanup_action = "skipped_already_booted"
        elif ownership_unknown:
            cleanup_action = "skipped_unknown_ownership"
        elif plan.keep_running:
            cleanup_action = "skipped_keep_running"
        elif started_by_us:
            if verified_boot_uuid is None and getattr(driver, "backend", None) in {
                BackendKind.LINUX_X86SIM,
                BackendKind.MAC_NATIVE,
            }:
                cleanup_action = "skipped_unverified_identity"
                warnings.append(
                    f"Skipping cleanup stop for {plan.device_name!r} on {manifest.node_id!r}: "
                    "boot did not confirm a verified simulator UUID."
                )
            else:
                try:
                    stop_target = verified_boot_uuid or plan.device_name
                    stop_res = _stop_device_with_android_pin(
                        driver,
                        stop_target,
                        by_uuid=(verified_boot_uuid is not None),
                        android_serial=booted_android_serial,
                    )
                    if stop_res.ok:
                        cleanup_action = "stopped"
                    else:
                        cleanup_action = "stop_failed"
                        warnings.append(
                            f"Failed stopping device {plan.device_name!r} on {manifest.node_id!r}: "
                            f"{stop_res.detail}"
                        )
                except (SimboxError, OSError, ValueError, RuntimeError) as stop_exc:
                    cleanup_action = "stop_failed"
                    warnings.append(
                        f"Exception stopping device {plan.device_name!r} on {manifest.node_id!r}: "
                        f"{stop_exc}"
                    )
        if outcome_run is not None:
            object.__setattr__(outcome_run, "cleanup_action", cleanup_action)
            object.__setattr__(outcome_run, "warnings", tuple(warnings))


def _classify_verify_outcome(
    runs: Sequence[NodeVerifyRun],
    diffs: Sequence[VerifyDiffEntry],
    *,
    baseline_node_id: str | None,
) -> tuple[DivergenceKind, str]:
    """Classify overall differential verification result with honest precedence.

    Precedence: INFRA_ERROR -> ENV_MISMATCH -> APP_FAILURE -> RUNTIME_DIVERGENCE -> PASS.
    """
    infra_runs = [r for r in runs if r.status in ("infra_error", "uncertain")]
    if infra_runs:
        nodes_s = ", ".join(r.node_id for r in infra_runs)
        return (
            DivergenceKind.INFRA_ERROR,
            f"Infrastructure/transport failure during verification on node(s): {nodes_s}",
        )

    env_runs = [r for r in runs if r.status == "env_mismatch"]
    non_comparable_diffs = [d for d in diffs if not d.report.comparable]
    if env_runs or non_comparable_diffs or len(runs) < 2:
        reasons: list[str] = []
        if len(runs) < 2:
            reasons.append("at least 2 verification-capable nodes are required")
        if env_runs:
            reasons.append("environment mismatch on " + ", ".join(r.node_id for r in env_runs))
        if non_comparable_diffs:
            reasons.append(
                "screenshot dimension mismatch on "
                + ", ".join(d.candidate_node_id for d in non_comparable_diffs)
            )
        return DivergenceKind.ENV_MISMATCH, "; ".join(reasons)

    app_failed = [r for r in runs if r.status == "app_failure"]
    if app_failed:
        if len(app_failed) == len(runs):
            return (
                DivergenceKind.APP_FAILURE,
                "App install/launch failed across all target nodes: "
                + ", ".join(r.node_id for r in app_failed),
            )
        failed_ids = ", ".join(r.node_id for r in app_failed)
        base_ok = any(r.node_id == baseline_node_id and r.ok for r in runs)
        if base_ok:
            return (
                DivergenceKind.RUNTIME_DIVERGENCE,
                f"Baseline node {baseline_node_id!r} succeeded while candidate(s) failed "
                f"app execution: {failed_ids}",
            )
        return (
            DivergenceKind.RUNTIME_DIVERGENCE,
            f"Divergent app execution outcomes across nodes (failed: {failed_ids})",
        )

    failed_diffs = [d for d in diffs if not d.report.passed]
    if failed_diffs:
        worst = max(failed_diffs, key=lambda d: d.report.diff_ratio)
        return (
            DivergenceKind.RUNTIME_DIVERGENCE,
            f"Visual divergence detected against baseline {baseline_node_id!r}: "
            f"{worst.candidate_node_id!r} diff_ratio={worst.report.diff_ratio:.4f} "
            f"(max={worst.report.max_diff_ratio:.4f})",
        )

    return (
        DivergenceKind.PASS,
        f"Differential verification passed across {len(runs)} node(s) "
        f"(baseline={baseline_node_id})",
    )


def run_differential_verify(
    paths: SimboxPaths,
    plan: VerifyPlan,
    *,
    policy: PolicyConfig | None = None,
    spec: SimboxProjectSpec | None = None,
    registry: DriverRegistry | None = None,
    remote_client: RemoteMeshClient | None = None,
    executors: Mapping[str, SimboxDriver] | None = None,
    nodes: Sequence[NodeCapabilityManifest] | None = None,
) -> VerifyResult:
    """Execute cross-backend differential verification and emit ``.simtrace`` on divergence."""
    if not isinstance(paths, SimboxPaths):
        raise FabricError(f"paths must be a SimboxPaths, got {type(paths).__name__}")
    if not isinstance(plan, VerifyPlan):
        raise FabricError(f"plan must be a VerifyPlan, got {type(plan).__name__}")

    router = PolicyRouter(
        policy if policy is not None else (spec.policy if spec is not None else None)
    )
    if router.effective_policy_rule(StepKind.VERIFY) is PolicyRule.DENY:
        raise PolicyViolationError(
            "Step 'verify' is denied by policy.",
            hint="Update [policy] in simbox.toml to permit 'verify' if execution is intended.",
        )

    store = ArtifactStore(paths)
    artifact = resolve_app_artifact(
        store,
        app_path=plan.app_path,
        artifact_id=plan.artifact_id,
        bundle_id=plan.bundle_id,
        platform=plan.platform,
    )
    if artifact is not None and plan.bundle_id is None:
        plan = replace(plan, bundle_id=artifact.bundle_id)
    if plan.preset is None:
        raise FabricError("Missing resolved verification preset")
    resolved_artifact_id = artifact.artifact_id if artifact is not None else None

    if executors is not None and nodes is not None:
        active_executors: dict[str, SimboxDriver] = dict(executors)
        active_manifests = apply_spec_policies_to_manifests(spec, nodes)
    else:
        active_executors, active_manifests = discover_fabric_executors(
            paths, registry=registry, remote_client=remote_client, spec=spec
        )

    manifest_by_id: dict[str, NodeCapabilityManifest] = {}
    for m in active_manifests:
        if m.node_id in manifest_by_id:
            raise FabricError(f"Duplicate node_id {m.node_id!r} in discovered verification nodes")
        manifest_by_id[m.node_id] = m

    verify_reqs = RouteRequirements(
        step=StepKind.VERIFY,
        platform=plan.platform,
        runtime=plan.runtime,
    )
    selected_manifests: list[NodeCapabilityManifest] = []
    preflight_runs: list[NodeVerifyRun] = []
    policy_rejections: list[str] = []

    if plan.target_node_ids:
        for idx, nid in enumerate(plan.target_node_ids):
            manifest = manifest_by_id.get(nid)
            if manifest is None:
                preflight_runs.append(
                    NodeVerifyRun(
                        run_id=_bounded_slug(f"run-{idx}-{nid}"),
                        node_id=nid,
                        backend=BackendKind.EXTERNAL_INTEROP,
                        provenance=HardwareProvenance.EXTERNAL_PROVIDER,
                        ok=False,
                        status="env_mismatch",
                        stage="preflight",
                        duration_ms=0.0,
                        device_name=plan.device_name,
                        platform=plan.platform,
                        preset=plan.preset,
                        runtime=plan.runtime,
                        detail=f"Requested target node {nid!r} is not enrolled or discovered",
                    )
                )
                continue
            if plan.target_backends and manifest.backend not in plan.target_backends:
                preflight_runs.append(
                    NodeVerifyRun(
                        run_id=_bounded_slug(f"run-{idx}-{nid}"),
                        node_id=nid,
                        backend=manifest.backend,
                        provenance=manifest.provenance,
                        ok=False,
                        status="env_mismatch",
                        stage="preflight",
                        duration_ms=0.0,
                        device_name=plan.device_name,
                        platform=plan.platform,
                        preset=plan.preset,
                        runtime=plan.runtime,
                        detail=(
                            f"Requested target node {nid!r} (backend={manifest.backend.value}) "
                            "does not match target_backends filter"
                        ),
                    )
                )
                continue
            eligible, reason, is_policy, fail_status = _evaluate_verify_candidate(
                manifest,
                active_executors.get(nid),
                router=router,
                requirements=verify_reqs,
                plan=plan,
                resolved_artifact_id=resolved_artifact_id,
            )
            if not eligible:
                if is_policy:
                    policy_rejections.append(reason or f"policy violation on {nid!r}")
                    continue
                preflight_runs.append(
                    NodeVerifyRun(
                        run_id=_bounded_slug(f"run-{idx}-{nid}"),
                        node_id=nid,
                        backend=manifest.backend,
                        provenance=manifest.provenance,
                        ok=False,
                        status=fail_status,
                        stage="preflight",
                        duration_ms=0.0,
                        device_name=plan.device_name,
                        platform=plan.platform,
                        preset=plan.preset,
                        runtime=plan.runtime,
                        detail=reason or f"Node {nid!r} failed verification preflight",
                    )
                )
                continue
            selected_manifests.append(manifest)
        if policy_rejections:
            raise PolicyViolationError(
                f"Verification target node(s) rejected by policy: {'; '.join(policy_rejections)}",
                hint="Update [policy] in simbox.toml or choose policy-compliant nodes.",
            )
    else:
        auto_rejected_runs: list[NodeVerifyRun] = []
        for idx, manifest in enumerate(active_manifests, start=1):
            if plan.target_backends and manifest.backend not in plan.target_backends:
                continue
            eligible, reason, is_policy, fail_status = _evaluate_verify_candidate(
                manifest,
                active_executors.get(manifest.node_id),
                router=router,
                requirements=verify_reqs,
                plan=plan,
                resolved_artifact_id=resolved_artifact_id,
            )
            if not eligible:
                if is_policy:
                    policy_rejections.append(reason or f"policy violation on {manifest.node_id!r}")
                else:
                    auto_rejected_runs.append(
                        NodeVerifyRun(
                            run_id=_bounded_slug(f"run-{idx}-{manifest.node_id}"),
                            node_id=manifest.node_id,
                            backend=manifest.backend,
                            provenance=manifest.provenance,
                            ok=False,
                            status=fail_status,
                            stage="preflight",
                            duration_ms=0.0,
                            device_name=plan.device_name,
                            platform=plan.platform,
                            preset=plan.preset,
                            runtime=plan.runtime,
                            detail=reason
                            or f"Node {manifest.node_id!r} failed verification preflight",
                        )
                    )
                continue
            selected_manifests.append(manifest)
        if len(selected_manifests) < 2 and policy_rejections:
            raise PolicyViolationError(
                "Insufficient policy-compliant nodes available for verification: "
                + "; ".join(policy_rejections),
                hint="Update [policy] in simbox.toml or enroll additional compliant nodes.",
            )
        if len(selected_manifests) < 2 and auto_rejected_runs:
            preflight_runs.extend(auto_rejected_runs)

    selected_manifests.sort(key=_baseline_sort_key)

    baseline_id: str | None = None
    if plan.baseline_node_id is not None:
        if any(m.node_id == plan.baseline_node_id for m in selected_manifests):
            baseline_id = plan.baseline_node_id
            # Put baseline first for deterministic execution order.
            selected_manifests.sort(
                key=lambda m: (0 if m.node_id == baseline_id else 1, _baseline_sort_key(m))
            )
        elif not any(r.node_id == plan.baseline_node_id for r in preflight_runs):
            preflight_runs.append(
                NodeVerifyRun(
                    run_id=_bounded_slug(f"run-base-{plan.baseline_node_id}"),
                    node_id=plan.baseline_node_id,
                    backend=BackendKind.EXTERNAL_INTEROP,
                    provenance=HardwareProvenance.EXTERNAL_PROVIDER,
                    ok=False,
                    status="env_mismatch",
                    stage="preflight",
                    duration_ms=0.0,
                    device_name=plan.device_name,
                    platform=plan.platform,
                    preset=plan.preset,
                    runtime=plan.runtime,
                    detail=f"Requested baseline node {plan.baseline_node_id!r} is unavailable",
                )
            )
    elif selected_manifests:
        baseline_id = selected_manifests[0].node_id

    executed_runs: list[NodeVerifyRun] = list(preflight_runs)
    # Only execute on devices when we have >= 2 distinct selected nodes and zero preflight failures.
    distinct_selected = len({m.node_id for m in selected_manifests})
    if distinct_selected >= 2 and not preflight_runs:
        for idx, manifest in enumerate(selected_manifests):
            driver = active_executors[manifest.node_id]
            run_id = _bounded_slug(f"run-{idx + 1}-{manifest.node_id}")
            executed_runs.append(
                _run_verify_on_node(
                    driver,
                    manifest,
                    plan=plan,
                    store=store,
                    resolved_artifact_id=resolved_artifact_id,
                    run_id=run_id,
                )
            )
    elif len(selected_manifests) == 1 and not preflight_runs:
        only = selected_manifests[0]
        executed_runs.append(
            NodeVerifyRun(
                run_id=_bounded_slug(f"run-1-{only.node_id}"),
                node_id=only.node_id,
                backend=only.backend,
                provenance=only.provenance,
                ok=False,
                status="env_mismatch",
                stage="preflight",
                duration_ms=0.0,
                device_name=plan.device_name,
                platform=plan.platform,
                preset=plan.preset,
                runtime=plan.runtime,
                detail=(
                    f"Only 1 verification-ready node found ({only.node_id!r}); "
                    "at least 2 nodes are required for differential verification."
                ),
            )
        )

    # Compare every candidate screenshot against the baseline screenshot.
    diffs: list[VerifyDiffEntry] = []
    baseline_run = next((r for r in executed_runs if r.node_id == baseline_id and r.ok), None)
    if baseline_run is not None and baseline_run.screenshot_bytes is not None:
        decoded_baseline: DecodedRgbaImage | None = None
        try:
            decoded_baseline = decode_png_rgba16(baseline_run.screenshot_bytes)
        except FabricError:
            decoded_baseline = None
        for idx, cand in enumerate(list(executed_runs)):
            if cand.run_id == baseline_run.run_id or not cand.ok or cand.screenshot_bytes is None:
                continue
            try:
                if decoded_baseline is not None:
                    decoded_cand = decode_png_rgba16(cand.screenshot_bytes)
                    report = compare_decoded_rgba_images(
                        decoded_baseline,
                        decoded_cand,
                        channel_tolerance=plan.channel_tolerance,
                        max_diff_ratio=plan.max_diff_ratio,
                        include_diff_png=plan.include_diff_png,
                    )
                else:
                    report = compare_png_bytes(
                        baseline_run.screenshot_bytes,
                        cand.screenshot_bytes,
                        channel_tolerance=plan.channel_tolerance,
                        max_diff_ratio=plan.max_diff_ratio,
                        include_diff_png=plan.include_diff_png,
                    )
            except FabricError as cmp_exc:
                executed_runs[idx] = NodeVerifyRun(
                    run_id=cand.run_id,
                    node_id=cand.node_id,
                    backend=cand.backend,
                    provenance=cand.provenance,
                    ok=False,
                    status="infra_error",
                    stage="compare",
                    duration_ms=cand.duration_ms,
                    device_name=cand.device_name,
                    platform=cand.platform,
                    preset=cand.preset,
                    runtime=cand.runtime,
                    detail=sanitize_detail(f"Screenshot comparison failed: {cmp_exc.message}"),
                    warnings=cand.warnings,
                    screenshot_bytes=cand.screenshot_bytes,
                    screenshot_sha256=cand.screenshot_sha256,
                    cleanup_action=cand.cleanup_action,
                    data={**cand.data, "error_domain": "infra"},
                )
                continue
            diffs.append(
                VerifyDiffEntry(
                    pair_id=_bounded_slug(f"{baseline_run.node_id}-vs-{cand.node_id}"),
                    baseline_node_id=baseline_run.node_id,
                    candidate_node_id=cand.node_id,
                    baseline_run_id=baseline_run.run_id,
                    candidate_run_id=cand.run_id,
                    report=report,
                )
            )

    classification, summary = _classify_verify_outcome(
        executed_runs, diffs, baseline_node_id=baseline_id
    )
    ok = classification == DivergenceKind.PASS

    trace_path_str: str | None = None
    trace_id_str: str | None = None
    trace_error_str: str | None = None
    should_write_trace = not ok or plan.trace_out is not None or plan.always_write_trace
    if should_write_trace:
        candidate_trace_id = f"verify-{secrets.token_hex(8)}"
        target_trace_path = (
            plan.trace_out
            if plan.trace_out is not None
            else (paths.home / "traces" / f"{candidate_trace_id}.simtrace")
        )
        try:
            simtrace_runs: list[SimtraceRun] = []
            run_logs: dict[str, str] = {}
            run_shots: dict[str, bytes] = {}
            for r in executed_runs:
                simtrace_runs.append(
                    SimtraceRun(
                        run_id=r.run_id,
                        node_id=r.node_id,
                        backend=r.backend,
                        provenance=r.provenance,
                        ok=r.ok,
                        status=r.status,
                        duration_ms=r.duration_ms,
                        device_name=r.device_name,
                        platform=r.platform,
                        preset=r.preset,
                        runtime=r.runtime,
                        warnings=r.warnings,
                        data={
                            **r.data,
                            "stage": r.stage,
                            "cleanup_action": r.cleanup_action,
                        },
                    )
                )
                log_lines = [
                    (
                        f"node_id={r.node_id} backend={r.backend.value} "
                        f"provenance={r.provenance.value}"
                    ),
                    f"status={r.status} stage={r.stage} cleanup={r.cleanup_action}",
                    f"detail={redact_sensitive_text(r.detail)}",
                    *[f"warning={redact_sensitive_text(w)}" for w in r.warnings],
                ]
                run_logs[r.run_id] = "\n".join(log_lines) + "\n"
                if r.screenshot_bytes is not None:
                    run_shots[r.run_id] = r.screenshot_bytes

            simtrace_diffs: list[SimtraceDiff] = []
            diff_pngs: dict[str, bytes] = {}
            for d in diffs:
                simtrace_diffs.append(
                    SimtraceDiff(
                        pair_id=d.pair_id,
                        baseline_run_id=d.baseline_run_id,
                        candidate_run_id=d.candidate_run_id,
                        comparable=d.report.comparable,
                        diff_ratio=d.report.diff_ratio,
                        max_channel_delta_8bit=d.report.max_channel_delta_8bit,
                        mean_abs_error_8bit=d.report.mean_abs_error_8bit,
                        passed=d.report.passed,
                        reason=d.report.reason,
                    )
                )
                if d.report.diff_png is not None:
                    diff_pngs[d.pair_id] = d.report.diff_png

            has_explicit_targets = bool(plan.target_node_ids or plan.target_backends)
            replay_meta = SimtraceReplayMetadata(
                device_name=plan.device_name,
                platform=plan.platform,
                preset=plan.preset,
                runtime=plan.runtime,
                bundle_id=plan.bundle_id,
                artifact_id=resolved_artifact_id,
                max_diff_ratio=plan.max_diff_ratio,
                target_backends=plan.target_backends,
                target_nodes=plan.target_node_ids,
                baseline_node_id=plan.baseline_node_id,
                channel_tolerance=plan.channel_tolerance,
                settle_seconds=plan.settle_seconds,
                launch_args_omitted=bool(plan.launch_args),
                target_scope="explicit" if has_explicit_targets else "auto",
            )
            bundle = create_simtrace(
                target_trace_path,
                classification=classification,
                summary=summary,
                runs=simtrace_runs,
                diffs=simtrace_diffs,
                replay=replay_meta,
                spec_toml_text=plan.spec_toml_text,
                run_logs=run_logs,
                run_screenshots=run_shots,
                diff_pngs=diff_pngs,
                trace_id=candidate_trace_id,
            )
        except (SimboxError, OSError, ValueError) as exc:
            raw_err = (
                exc.message if isinstance(exc, SimboxError) else (str(exc) or type(exc).__name__)
            )
            trace_error_str = redact_sensitive_text(raw_err)[:512]
            trace_path_str = None
            trace_id_str = None
            if plan.trace_out is not None:
                ok = False
        else:
            trace_path_str = str(target_trace_path)
            trace_id_str = bundle.trace_id

    return VerifyResult(
        ok=ok,
        classification=classification,
        summary=summary,
        baseline_node_id=baseline_id,
        artifact_id=resolved_artifact_id,
        runs=tuple(executed_runs),
        diffs=tuple(diffs),
        trace_path=trace_path_str,
        trace_id=trace_id_str,
        trace_error=trace_error_str,
    )


def replay_simtrace(
    paths: SimboxPaths,
    bundle_path: Path | str,
    *,
    extract_to: Path | str | None = None,
    force_extract: bool = False,
    re_run: bool = False,
    policy: PolicyConfig | None = None,
    spec: SimboxProjectSpec | None = None,
    remote_client: RemoteMeshClient | None = None,
    registry: DriverRegistry | None = None,
    executors: Mapping[str, SimboxDriver] | None = None,
    nodes: Sequence[NodeCapabilityManifest] | None = None,
    trace_out: Path | None = None,
) -> dict[str, Any]:
    """Verify, inspect, optionally extract, and safely re-run a ``.simtrace`` bundle.

    ``re_run=True`` NEVER executes raw shell commands, env vars, or host paths from
    the archive; it reconstructs only a safe declarative :class:`VerifyPlan` validated
    against local CAS and live trusted fabric executors.
    """
    if not isinstance(paths, SimboxPaths):
        raise FabricError(f"paths must be a SimboxPaths, got {type(paths).__name__}")
    if not isinstance(re_run, bool):
        raise FabricError("re_run must be a bool")

    extracted_dir: Path | None = None
    if extract_to is not None:
        bundle, extracted_dir = extract_simtrace(bundle_path, extract_to, force=force_extract)
    else:
        bundle = load_simtrace(bundle_path)

    replay_warnings: list[str] = []
    if bundle.replay.launch_args_omitted:
        replay_warnings.append(
            "Original verification launch_args were intentionally omitted from this redacted "
            ".simtrace bundle; replay cannot reproduce original launch arguments."
        )

    payload: dict[str, Any] = {
        "ok": True,
        "bundle_path": str(bundle_path),
        "trace_id": bundle.trace_id,
        "created_at": bundle.created_at,
        "simbox_version": bundle.simbox_version,
        "classification": bundle.classification.value,
        "summary": bundle.summary,
        "redacted": bundle.redacted,
        "replay": bundle.replay.to_dict(),
        "runs": [r.to_dict() for r in bundle.runs],
        "diffs": [d.to_dict() for d in bundle.diffs],
        "extracted_to": str(extracted_dir) if extracted_dir is not None else None,
        "warnings": replay_warnings,
        "re_run": None,
    }

    if not re_run:
        return payload

    meta = bundle.replay
    if not meta.device_name or not meta.bundle_id:
        raise FabricError(
            "Cannot --re-run simtrace: replay metadata is missing required "
            "device_name or bundle_id",
            hint="Inspect the bundle without --re-run or re-create it with simbox verify.",
        )
    if meta.target_scope != "auto" and not meta.target_nodes and not meta.target_backends:
        raise FabricError(
            "Cannot --re-run simtrace: replay metadata has no target nodes or backends "
            "and is not marked as unrestricted target_scope='auto'",
            hint=(
                "Refusing to expand an empty or unrecorded target scope to all nodes. "
                "Inspect the trace without --re-run or run 'simbox verify' with explicit targets."
            ),
        )

    plan = VerifyPlan(
        device_name=meta.device_name,
        bundle_id=meta.bundle_id,
        platform=meta.platform or "ios",
        preset=meta.preset,
        runtime=meta.runtime,
        artifact_id=meta.artifact_id,
        settle_seconds=meta.settle_seconds if meta.settle_seconds is not None else 0.0,
        max_diff_ratio=meta.max_diff_ratio,
        channel_tolerance=(
            meta.channel_tolerance
            if meta.channel_tolerance is not None
            else DEFAULT_CHANNEL_TOLERANCE
        ),
        baseline_node_id=meta.baseline_node_id,
        target_backends=meta.target_backends,
        target_node_ids=meta.target_nodes,
        trace_out=trace_out,
    )
    rerun_res = run_differential_verify(
        paths,
        plan,
        policy=policy,
        spec=spec,
        registry=registry,
        remote_client=remote_client,
        executors=executors,
        nodes=nodes,
    )
    payload["re_run"] = rerun_res.to_dict()
    payload["ok"] = rerun_res.ok
    return payload


__all__ = [
    "NodeVerifyRun",
    "VerifyDiffEntry",
    "VerifyPlan",
    "VerifyResult",
    "replay_simtrace",
    "run_differential_verify",
]
