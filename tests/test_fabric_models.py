"""Unit tests for simbox.fabric.models and fabric error types."""

from __future__ import annotations

import dataclasses
import json
from typing import Any

import pytest

from simbox.core.validate import strict_json_loads
from simbox.errors import (
    ExitCode,
    FabricError,
    PolicyViolationError,
    SimboxError,
    classify_error_exit_code,
)
from simbox.fabric import models as fabric_models
from simbox.fabric.models import (
    DEFAULT_APPLE_HARDWARE_STEPS,
    EMPTY_SHA256,
    VALID_ARTIFACT_KINDS,
    VALID_ARTIFACT_ROOT_TYPES,
    VALID_TOPOLOGY_ACTIONS,
    ArtifactEntry,
    ArtifactManifest,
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
    ProvenanceRecord,
    RouteDecision,
    RouteRequirements,
    SimboxProjectSpec,
    StepKind,
    SweepAxisSpec,
    TopologyAction,
    TopologyApplyResult,
    TopologyPlan,
    WorkflowStepSpec,
    is_apple_hardware_provenance,
    validate_fabric_slug,
)

SAMPLE_SHA256 = "a" * 64
SAMPLE_SHA256_B = "0123456789abcdef" * 4


def _json_roundtrip(payload: dict[str, Any]) -> dict[str, Any]:
    encoded = json.dumps(payload, allow_nan=False)
    decoded = strict_json_loads(encoded)
    assert isinstance(decoded, dict)
    return decoded


def _sample_node_manifest() -> NodeCapabilityManifest:
    return NodeCapabilityManifest(
        node_id="mac-studio-01",
        backend=BackendKind.MAC_NATIVE,
        provenance=HardwareProvenance.APPLE_HARDWARE,
        status=NodeStatus.READY,
        host_os="macOS 27.2",
        host_arch="arm64",
        cpu_cores=16,
        memory_gb=64.0,
        gpu_available=True,
        gpu_name="Apple M4 Max",
        kvm_available=False,
        xcode_version="27.2",
        engine_version="0.1.1",
        supported_platforms=("ios", "ipados", "watchos", "macos"),
        supported_runtimes=("iOS-27-2", "watchOS-27-2"),
        supported_steps=(StepKind.BUILD, StepKind.SIGN, StepKind.ARCHIVE, StepKind.VERIFY),
        labels=("apple-silicon", "tier:release", "zone/us-west"),
        warnings=("disk below 20% headroom",),
        probed_at="2026-12-13T00:00:00Z",
    )


def _sample_provenance() -> ProvenanceRecord:
    return ProvenanceRecord(
        step=StepKind.SIGN,
        node_id="mac-studio-01",
        backend=BackendKind.MAC_NATIVE,
        provenance=HardwareProvenance.APPLE_HARDWARE,
        policy_rule_applied=PolicyRule.APPLE_HARDWARE_ONLY,
        compliant=True,
        artifact_id=SAMPLE_SHA256,
        recorded_at="2026-12-13T00:01:00Z",
        host_os="macOS 27.2",
        host_arch="arm64",
        engine_version="0.1.1",
        xcode_version="27.2",
    )


def _sample_route_decision() -> RouteDecision:
    return RouteDecision(
        selected_node=_sample_node_manifest(),
        policy_rule=PolicyRule.APPLE_HARDWARE_ONLY,
        score=120,
        reasons=("policy satisfied: apple-hardware", "preferred backend match"),
        rejected_nodes=(("linux-ci-1", "violates apple-hardware-only policy"),),
        provenance=_sample_provenance(),
    )


def _sample_topology_plan() -> TopologyPlan:
    return TopologyPlan(
        project_name="demo-app",
        actions=(
            TopologyAction(
                device_name="iphone-main",
                action="boot",
                node_id="mac-studio-01",
                backend=BackendKind.MAC_NATIVE,
                reason="device not yet booted",
            ),
        ),
        routes=(_sample_route_decision(),),
        warnings=("using remote node over SSH",),
    )


class TestFabricErrors:
    def test_hierarchy_and_attributes(self) -> None:
        err = FabricError("bad spec", hint="check simbox.toml")
        assert isinstance(err, SimboxError)
        assert err.message == "bad spec"
        assert err.hint == "check simbox.toml"

        policy_err = PolicyViolationError("apple hardware required", hint="add a mac node")
        assert isinstance(policy_err, FabricError)
        assert isinstance(policy_err, SimboxError)
        assert policy_err.message == "apple hardware required"
        assert policy_err.hint == "add a mac node"

    def test_exit_code_classification(self) -> None:
        assert classify_error_exit_code(FabricError("fabric failure")) == ExitCode.GENERAL_ERROR
        assert (
            classify_error_exit_code(PolicyViolationError("policy blocked"))
            == ExitCode.GENERAL_ERROR
        )


class TestEnumsAndHelpers:
    def test_all_enum_values(self) -> None:
        assert {m.value for m in BackendKind} == {
            "linux-x86sim",
            "linux-kvm-vm",
            "mac-native",
            "mac-tart-vm",
            "physical-ios",
            "android",
            "external-interop",
        }
        assert {m.value for m in HardwareProvenance} == {
            "apple-hardware",
            "linux-emulated",
            "linux-kvm",
            "physical-device",
            "android-host",
            "external-provider",
        }
        assert {m.value for m in StepKind} == {
            "dev-run",
            "build",
            "test",
            "xctest",
            "kmp-link",
            "xcode-asset",
            "sign",
            "archive",
            "release",
            "verify",
            "sweep",
            "boot",
        }
        assert {m.value for m in PolicyRule} == {
            "any",
            "apple-hardware-only",
            "linux-only",
            "local-only",
            "deny",
        }
        assert {m.value for m in DivergenceKind} == {
            "pass",
            "app-failure",
            "env-mismatch",
            "runtime-divergence",
            "infra-error",
        }
        assert {m.value for m in NodeStatus} == {
            "ready",
            "degraded",
            "offline",
            "unsupported",
        }

    def test_is_apple_hardware_provenance(self) -> None:
        assert is_apple_hardware_provenance(HardwareProvenance.APPLE_HARDWARE) is True
        assert is_apple_hardware_provenance(HardwareProvenance.PHYSICAL_DEVICE) is True
        assert is_apple_hardware_provenance(HardwareProvenance.LINUX_EMULATED) is False
        assert is_apple_hardware_provenance(HardwareProvenance.LINUX_KVM) is False
        assert is_apple_hardware_provenance(HardwareProvenance.ANDROID_HOST) is False
        assert is_apple_hardware_provenance(HardwareProvenance.EXTERNAL_PROVIDER) is False
        with pytest.raises(FabricError):
            is_apple_hardware_provenance("apple-hardware")  # type: ignore[arg-type]

    @pytest.mark.parametrize(
        "slug",
        ["a", "iphone-18-pro", "node_1.prod", "en_US", "iOS27.2", "a" * 128],
    )
    def test_validate_fabric_slug_valid(self, slug: str) -> None:
        assert validate_fabric_slug(slug, "slug") == slug

    @pytest.mark.parametrize(
        "bad_slug",
        [
            "",
            None,
            123,
            True,
            "-leading-dash",
            "--flag",
            ".hidden",
            "_underscore",
            "foo..bar",
            "../escape",
            "a/b",
            "a\\b",
            "has space",
            "nul\x00byte",
            "ctrl\nchar",
            "ctrl\rchar",
            "ctrl\tchar",
            "del\x7fchar",
            "surrogate\ud800char",
            "a" * 129,
            "node\u0661",
            "café",
        ],
    )
    def test_validate_fabric_slug_invalid(self, bad_slug: object) -> None:
        with pytest.raises(FabricError):
            validate_fabric_slug(bad_slug, "slug")

    def test_dunder_all_exports_everything_expected(self) -> None:
        for name in fabric_models.__all__:
            assert hasattr(fabric_models, name)


class TestModelRoundTrips:
    def test_device_spec_roundtrip(self) -> None:
        dev = DeviceSpec(
            name="iphone-duo-1",
            platform="ios",
            preset="iphone-duo",
            runtime="iOS-27-2",
            backend=BackendKind.LINUX_X86SIM,
            paired_with="watch-ultra-1",
            env=(("SIMBOX_MODE", "fast"), ("API_URL", "https://example.invalid")),
            permissions=("camera", "location"),
            locale="en_US",
            appearance="dark",
            postures=("folded", "unfolded"),
        )
        as_dict = _json_roundtrip(dev.to_dict())
        assert DeviceSpec.from_dict(as_dict) == dev
        # Also accepts env as list of pairs.
        as_dict["env"] = [["SIMBOX_MODE", "fast"], ["API_URL", "https://example.invalid"]]
        assert DeviceSpec.from_dict(as_dict) == dev

        minimal = DeviceSpec(name="d1", platform="ios", preset="iPhone 18 Pro")
        assert DeviceSpec.from_dict(_json_roundtrip(minimal.to_dict())) == minimal

    def test_policy_config_roundtrip(self) -> None:
        default_policy = PolicyConfig()
        assert default_policy.require_apple_hardware_for == DEFAULT_APPLE_HARDWARE_STEPS
        assert PolicyConfig.from_dict(_json_roundtrip(default_policy.to_dict())) == default_policy
        assert PolicyConfig.from_dict({}) == default_policy

        custom = PolicyConfig(
            default_rule=PolicyRule.LINUX_ONLY,
            require_apple_hardware_for=(StepKind.SIGN, StepKind.RELEASE),
            step_rules=(
                (StepKind.SIGN, PolicyRule.APPLE_HARDWARE_ONLY),
                (StepKind.DEV_RUN, PolicyRule.LOCAL_ONLY),
            ),
            allow_linux_emulation=True,
            allow_linux_kvm=False,
            require_provenance_audit=True,
        )
        as_dict = _json_roundtrip(custom.to_dict())
        assert PolicyConfig.from_dict(as_dict) == custom
        as_dict["step_rules"] = [["sign", "apple-hardware-only"], ["dev-run", "local-only"]]
        assert PolicyConfig.from_dict(as_dict) == custom

    def test_node_spec_roundtrip(self) -> None:
        node = NodeSpec(
            name="mac-builder-1",
            backend=BackendKind.MAC_TART_VM,
            endpoint="https://builder.internal:8443",
            ssh_host="[::1]",
            ssh_port=2222,
            ssh_user="simbox_ci",
            labels=("apple-silicon", "arch=arm64", "gpu:metal3"),
            enabled=False,
        )
        assert NodeSpec.from_dict(_json_roundtrip(node.to_dict())) == node

    def test_sweep_axis_spec_roundtrip(self) -> None:
        sweep = SweepAxisSpec(
            name="foldable-matrix",
            devices=("iphone-duo-1", "ipad-pro"),
            postures=("folded", "unfolded"),
            appearances=("light", "dark"),
            dynamic_types=("S", "L", "AX3"),
            locales=("en_US", "ja_JP"),
            max_diff_ratio=0.025,
            launch_budget_ms=1500,
            memory_budget_mb=512,
        )
        assert SweepAxisSpec.from_dict(_json_roundtrip(sweep.to_dict())) == sweep
        minimal = SweepAxisSpec(name="basic")
        assert SweepAxisSpec.from_dict(_json_roundtrip(minimal.to_dict())) == minimal

    def test_workflow_step_spec_roundtrip(self) -> None:
        step = WorkflowStepSpec(
            name="run-tests",
            kind=StepKind.XCTEST,
            command=("swift", "test", "--filter", ""),
            device="iphone-duo-1",
            preferred_backends=(BackendKind.LINUX_X86SIM, BackendKind.MAC_NATIVE),
            required_labels=("gpu:vulkan",),
            timeout_seconds=120.5,
        )
        assert WorkflowStepSpec.from_dict(_json_roundtrip(step.to_dict())) == step

    def test_project_spec_roundtrip(self) -> None:
        spec = SimboxProjectSpec(
            schema_version=1,
            project_name="demo-app",
            policy=PolicyConfig(step_rules=((StepKind.VERIFY, PolicyRule.APPLE_HARDWARE_ONLY),)),
            devices=(
                DeviceSpec(name="iphone-main", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="pixel-main", platform="android", preset="pixel-9"),
            ),
            nodes=(
                NodeSpec(name="local-linux", backend=BackendKind.LINUX_X86SIM),
                NodeSpec(name="mac-studio-01", backend=BackendKind.MAC_NATIVE),
            ),
            sweeps=(SweepAxisSpec(name="smoke", devices=("iphone-main",)),),
            workflows=(
                WorkflowStepSpec(name="build-ios", kind=StepKind.BUILD, device="iphone-main"),
            ),
            source_path="/workspace/simbox.toml",
        )
        assert SimboxProjectSpec.from_dict(_json_roundtrip(spec.to_dict())) == spec
        assert SimboxProjectSpec.from_dict({}) == SimboxProjectSpec()

    def test_node_capability_manifest_roundtrip(self) -> None:
        manifest = _sample_node_manifest()
        assert NodeCapabilityManifest.from_dict(_json_roundtrip(manifest.to_dict())) == manifest
        offline = NodeCapabilityManifest(
            node_id="offline-node",
            backend=BackendKind.LINUX_KVM_VM,
            provenance=HardwareProvenance.LINUX_KVM,
            status=NodeStatus.OFFLINE,
            host_os="linux",
            host_arch="x86_64",
            cpu_cores=0,
            memory_gb=0.0,
        )
        assert NodeCapabilityManifest.from_dict(_json_roundtrip(offline.to_dict())) == offline

    def test_artifact_entry_and_manifest_roundtrip(self) -> None:
        file_entry = ArtifactEntry(
            rel_path="Demo.app/Info.plist",
            sha256=SAMPLE_SHA256,
            size_bytes=1024,
            mode=0o644,
        )
        link_entry = ArtifactEntry(
            rel_path="Demo.app/Frameworks/Current",
            sha256=SAMPLE_SHA256_B,
            size_bytes=1,
            mode=0o120777,
            is_symlink=True,
            link_target="A",
        )
        dir_entry = ArtifactEntry(
            rel_path="Demo.app/EmptySub",
            sha256=EMPTY_SHA256,
            size_bytes=0,
            mode=0o755,
            is_dir=True,
        )
        assert ArtifactEntry.from_dict(_json_roundtrip(file_entry.to_dict())) == file_entry
        assert ArtifactEntry.from_dict(_json_roundtrip(link_entry.to_dict())) == link_entry
        assert ArtifactEntry.from_dict(_json_roundtrip(dir_entry.to_dict())) == dir_entry

        # Backward compatibility: legacy serialized ArtifactEntry without is_dir defaults to False.
        legacy_entry_dict = file_entry.to_dict()
        del legacy_entry_dict["is_dir"]
        assert ArtifactEntry.from_dict(legacy_entry_dict) == file_entry

        for kind in sorted(VALID_ARTIFACT_KINDS):
            for root_type in sorted(VALID_ARTIFACT_ROOT_TYPES):
                manifest = ArtifactManifest(
                    schema_version=1,
                    artifact_id=SAMPLE_SHA256,
                    kind=kind,
                    name="Demo App.app",
                    bundle_id="com.example.demo",
                    arch="arm64",
                    total_bytes=1025,
                    file_count=3,
                    entries=(file_entry, link_entry, dir_entry),
                    created_at="2026-12-13T00:00:00Z",
                    root_type=root_type,
                )
                serialized = _json_roundtrip(manifest.to_dict())
                assert serialized["root_type"] == root_type
                assert ArtifactManifest.from_dict(serialized) == manifest

        # Backward compatibility: legacy ArtifactManifest without root_type defaults to "file".
        default_manifest = ArtifactManifest(
            schema_version=1,
            artifact_id=SAMPLE_SHA256,
            kind="file",
            name="demo.bin",
            bundle_id=None,
            arch=None,
            total_bytes=1024,
            file_count=1,
            entries=(file_entry,),
            created_at="2026-12-13T00:00:00Z",
        )
        assert default_manifest.root_type == "file"
        legacy_manifest_dict = default_manifest.to_dict()
        del legacy_manifest_dict["root_type"]
        assert ArtifactManifest.from_dict(legacy_manifest_dict) == default_manifest

    def test_route_requirements_and_decision_roundtrip(self) -> None:
        reqs = RouteRequirements(
            step=StepKind.VERIFY,
            platform="ios",
            runtime="iOS-27-2",
            required_arch="arm64",
            require_gpu=True,
            preferred_backends=(BackendKind.MAC_NATIVE, BackendKind.PHYSICAL_IOS),
            required_labels=("apple-silicon",),
            exclude_nodes=("bad-node-1",),
        )
        assert RouteRequirements.from_dict(_json_roundtrip(reqs.to_dict())) == reqs

        decision = _sample_route_decision()
        as_dict = _json_roundtrip(decision.to_dict())
        assert RouteDecision.from_dict(as_dict) == decision
        # Also supports mapping form for rejected_nodes.
        as_dict["rejected_nodes"] = {"linux-ci-1": "violates apple-hardware-only policy"}
        assert RouteDecision.from_dict(as_dict) == decision

    def test_driver_action_result_roundtrip_and_isolation(self) -> None:
        payload = {"booted": True, "nested": {"count": 2, "tags": ["a", "b"]}}
        res = DriverActionResult(
            ok=True,
            backend=BackendKind.LINUX_X86SIM,
            node_id="local-linux",
            action="boot",
            device="iphone-main",
            detail="booted\nok",
            duration_ms=42.5,
            artifacts=("/tmp/screen.png",),
            data=payload,
        )
        exported = _json_roundtrip(res.to_dict())
        assert DriverActionResult.from_dict(exported) == res
        exported["data"]["nested"]["count"] = 999
        assert res.data["nested"]["count"] == 2

    def test_topology_models_roundtrip(self) -> None:
        for action_name in sorted(VALID_TOPOLOGY_ACTIONS):
            act = TopologyAction(
                device_name="iphone-main",
                action=action_name,
                node_id="mac-studio-01",
                backend=BackendKind.MAC_NATIVE,
                reason="reconcile desired state",
            )
            assert TopologyAction.from_dict(_json_roundtrip(act.to_dict())) == act

        plan = _sample_topology_plan()
        assert TopologyPlan.from_dict(_json_roundtrip(plan.to_dict())) == plan

        applied = TopologyApplyResult(
            ok=True,
            dry_run=False,
            project_name="demo-app",
            plan=plan,
            results=(
                DriverActionResult(
                    ok=True,
                    backend=BackendKind.MAC_NATIVE,
                    node_id="mac-studio-01",
                    action="boot",
                    device="iphone-main",
                ),
            ),
            errors=(),
        )
        assert TopologyApplyResult.from_dict(_json_roundtrip(applied.to_dict())) == applied

    def test_dataclasses_are_frozen(self) -> None:
        dev = DeviceSpec(name="d1", platform="ios", preset="iphone-18-pro")
        with pytest.raises(dataclasses.FrozenInstanceError):
            dev.name = "d2"  # type: ignore[misc]


class TestValidationGuardrails:
    @pytest.mark.parametrize("bad_bool", [True, False])
    def test_rejects_bool_for_int_and_float_fields(self, bad_bool: bool) -> None:
        with pytest.raises(FabricError):
            NodeSpec(name="n1", backend=BackendKind.MAC_NATIVE, ssh_port=bad_bool)
        with pytest.raises(FabricError):
            SweepAxisSpec(name="s1", max_diff_ratio=bad_bool)
        with pytest.raises(FabricError):
            SweepAxisSpec(name="s1", launch_budget_ms=bad_bool)
        with pytest.raises(FabricError):
            SweepAxisSpec(name="s1", memory_budget_mb=bad_bool)
        with pytest.raises(FabricError):
            WorkflowStepSpec(name="w1", kind=StepKind.TEST, timeout_seconds=bad_bool)
        with pytest.raises(FabricError):
            SimboxProjectSpec(schema_version=bad_bool)
        with pytest.raises(FabricError):
            NodeCapabilityManifest(
                node_id="n1",
                backend=BackendKind.LINUX_X86SIM,
                provenance=HardwareProvenance.LINUX_EMULATED,
                status=NodeStatus.READY,
                host_os="linux",
                host_arch="x86_64",
                cpu_cores=bad_bool,
                memory_gb=8.0,
            )
        with pytest.raises(FabricError):
            NodeCapabilityManifest(
                node_id="n1",
                backend=BackendKind.LINUX_X86SIM,
                provenance=HardwareProvenance.LINUX_EMULATED,
                status=NodeStatus.READY,
                host_os="linux",
                host_arch="x86_64",
                cpu_cores=4,
                memory_gb=bad_bool,
            )
        with pytest.raises(FabricError):
            ArtifactEntry(rel_path="a.txt", sha256=SAMPLE_SHA256, size_bytes=bad_bool, mode=0o644)
        with pytest.raises(FabricError):
            ArtifactEntry(rel_path="a.txt", sha256=SAMPLE_SHA256, size_bytes=1, mode=bad_bool)
        with pytest.raises(FabricError):
            ArtifactManifest(
                schema_version=bad_bool,
                artifact_id=SAMPLE_SHA256,
                kind="file",
                name="a.bin",
                bundle_id=None,
                arch=None,
                total_bytes=1,
                file_count=1,
                entries=(),
                created_at="",
            )
        with pytest.raises(FabricError):
            ArtifactManifest(
                schema_version=1,
                artifact_id=SAMPLE_SHA256,
                kind="file",
                name="a.bin",
                bundle_id=None,
                arch=None,
                total_bytes=bad_bool,
                file_count=1,
                entries=(),
                created_at="",
            )
        with pytest.raises(FabricError):
            ArtifactManifest(
                schema_version=1,
                artifact_id=SAMPLE_SHA256,
                kind="file",
                name="a.bin",
                bundle_id=None,
                arch=None,
                total_bytes=1,
                file_count=bad_bool,
                entries=(),
                created_at="",
            )
        with pytest.raises(FabricError):
            RouteDecision(
                selected_node=_sample_node_manifest(),
                policy_rule=PolicyRule.ANY,
                score=bad_bool,
                reasons=("ok",),
                rejected_nodes=(),
                provenance=_sample_provenance(),
            )
        with pytest.raises(FabricError):
            DriverActionResult(
                ok=True,
                backend=BackendKind.LINUX_X86SIM,
                node_id="n1",
                action="boot",
                duration_ms=bad_bool,
            )

    @pytest.mark.parametrize(
        "bad_num",
        [float("nan"), float("inf"), float("-inf"), 10**5000],
        ids=["nan", "pos-inf", "neg-inf", "huge-int"],
    )
    def test_rejects_non_finite_and_overflow_floats(self, bad_num: float | int) -> None:
        with pytest.raises(FabricError):
            SweepAxisSpec(name="s1", max_diff_ratio=bad_num)
        with pytest.raises(FabricError):
            WorkflowStepSpec(name="w1", kind=StepKind.BUILD, timeout_seconds=bad_num)
        with pytest.raises(FabricError):
            NodeCapabilityManifest(
                node_id="n1",
                backend=BackendKind.LINUX_X86SIM,
                provenance=HardwareProvenance.LINUX_EMULATED,
                status=NodeStatus.READY,
                host_os="linux",
                host_arch="x86_64",
                cpu_cores=4,
                memory_gb=bad_num,
            )
        with pytest.raises(FabricError):
            DriverActionResult(
                ok=True,
                backend=BackendKind.LINUX_X86SIM,
                node_id="n1",
                action="boot",
                duration_ms=bad_num,
            )

    def test_huge_ints_never_trigger_str_digit_limit(self) -> None:
        huge_pos = 10**5000
        huge_neg = -(10**5000)
        with pytest.raises(FabricError):
            NodeSpec(name="n1", backend=BackendKind.MAC_NATIVE, ssh_port=huge_pos)
        with pytest.raises(FabricError):
            ArtifactEntry(rel_path="a.txt", sha256=SAMPLE_SHA256, size_bytes=huge_neg, mode=0o644)
        with pytest.raises(FabricError):
            ArtifactEntry(rel_path="a.txt", sha256=SAMPLE_SHA256, size_bytes=1, mode=huge_pos)
        with pytest.raises(FabricError):
            SimboxProjectSpec(schema_version=huge_neg)
        with pytest.raises(FabricError):
            SweepAxisSpec(name="s1", launch_budget_ms=huge_neg)

    def test_unknown_enums_and_malformed_from_dict(self) -> None:
        with pytest.raises(FabricError):
            NodeSpec.from_dict({"name": "n1", "backend": "unknown-backend"})
        with pytest.raises(FabricError):
            PolicyConfig.from_dict({"default_rule": "bogus-rule"})
        with pytest.raises(FabricError):
            WorkflowStepSpec.from_dict({"name": "w1", "kind": "bogus-step"})
        with pytest.raises(FabricError):
            NodeCapabilityManifest.from_dict(
                {
                    "node_id": "n1",
                    "backend": "mac-native",
                    "provenance": "bogus-prov",
                    "status": "ready",
                    "host_os": "macOS",
                    "host_arch": "arm64",
                    "cpu_cores": 8,
                    "memory_gb": 16.0,
                }
            )
        with pytest.raises(FabricError):
            NodeCapabilityManifest.from_dict(
                {
                    "node_id": "n1",
                    "backend": "mac-native",
                    "provenance": "apple-hardware",
                    "status": "bogus-status",
                    "host_os": "macOS",
                    "host_arch": "arm64",
                    "cpu_cores": 8,
                    "memory_gb": 16.0,
                }
            )
        with pytest.raises(FabricError):
            DeviceSpec.from_dict("not-a-dict")  # type: ignore[arg-type]
        with pytest.raises(FabricError):
            DeviceSpec.from_dict({"name": "only-name"})

    def test_domain_invariants_and_injection_guards(self) -> None:
        # Self-pairing rejected.
        with pytest.raises(FabricError):
            DeviceSpec(name="d1", platform="ios", preset="iphone-18-pro", paired_with="d1")
        # Duplicate env keys rejected.
        with pytest.raises(FabricError):
            DeviceSpec(
                name="d1",
                platform="ios",
                preset="iphone-18-pro",
                env=(("A", "1"), ("A", "2")),
            )
        # Duplicate step rules rejected.
        with pytest.raises(FabricError):
            PolicyConfig(
                step_rules=(
                    (StepKind.SIGN, PolicyRule.APPLE_HARDWARE_ONLY),
                    (StepKind.SIGN, PolicyRule.DENY),
                )
            )
        # Duplicate names in project spec rejected.
        with pytest.raises(FabricError):
            SimboxProjectSpec(
                devices=(
                    DeviceSpec(name="dup", platform="ios", preset="p1"),
                    DeviceSpec(name="dup", platform="ios", preset="p2"),
                )
            )
        # Path traversal & bad sha256 & symlink invariants in ArtifactEntry.
        for bad_rel in ("/abs/path", "../escape", "a/../b", "a\\b", "a//b", "a/./b", "a\x00b"):
            with pytest.raises(FabricError):
                ArtifactEntry(rel_path=bad_rel, sha256=SAMPLE_SHA256, size_bytes=0, mode=0o644)
        for bad_sha in ("short", "A" * 64, "g" * 64, 123):
            with pytest.raises(FabricError):
                ArtifactEntry(
                    rel_path="ok.txt",
                    sha256=bad_sha,  # type: ignore[arg-type]
                    size_bytes=0,
                    mode=0o644,
                )
        with pytest.raises(FabricError):
            ArtifactEntry(
                rel_path="link",
                sha256=SAMPLE_SHA256,
                size_bytes=0,
                mode=0o120777,
                is_symlink=True,
                link_target=None,
            )
        with pytest.raises(FabricError):
            ArtifactEntry(
                rel_path="reg",
                sha256=SAMPLE_SHA256,
                size_bytes=0,
                mode=0o644,
                is_symlink=False,
                link_target="target",
            )
        # Directory entry invariants (Finding #7).
        with pytest.raises(FabricError):
            ArtifactEntry(
                rel_path="dir_and_link",
                sha256=EMPTY_SHA256,
                size_bytes=0,
                mode=0o755,
                is_symlink=True,
                link_target="A",
                is_dir=True,
            )
        with pytest.raises(FabricError):
            ArtifactEntry(
                rel_path="dir_nonzero",
                sha256=EMPTY_SHA256,
                size_bytes=1,
                mode=0o755,
                is_dir=True,
            )
        with pytest.raises(FabricError):
            ArtifactEntry(
                rel_path="dir_bad_sha",
                sha256=SAMPLE_SHA256,
                size_bytes=0,
                mode=0o755,
                is_dir=True,
            )
        with pytest.raises(FabricError):
            ArtifactEntry(
                rel_path="dir_with_target",
                sha256=EMPTY_SHA256,
                size_bytes=0,
                mode=0o755,
                is_dir=True,
                link_target="target",
            )
        with pytest.raises(FabricError):
            ArtifactEntry(
                rel_path="dir_bad_bool",
                sha256=EMPTY_SHA256,
                size_bytes=0,
                mode=0o755,
                is_dir=1,  # type: ignore[arg-type]
            )
        # Invalid artifact kind, root_type, and topology action.
        with pytest.raises(FabricError):
            ArtifactManifest(
                schema_version=1,
                artifact_id=SAMPLE_SHA256,
                kind="unknown-kind",
                name="demo.app",
                bundle_id=None,
                arch=None,
                total_bytes=0,
                file_count=0,
                entries=(),
                created_at="",
            )
        for bad_root_type in ("symlink", "", "dir", 123):
            with pytest.raises(FabricError):
                ArtifactManifest(
                    schema_version=1,
                    artifact_id=SAMPLE_SHA256,
                    kind="file",
                    name="demo.bin",
                    bundle_id=None,
                    arch=None,
                    total_bytes=0,
                    file_count=0,
                    entries=(),
                    created_at="",
                    root_type=bad_root_type,  # type: ignore[arg-type]
                )
            with pytest.raises(FabricError):
                ArtifactManifest.from_dict(
                    {
                        "schema_version": 1,
                        "artifact_id": SAMPLE_SHA256,
                        "kind": "file",
                        "name": "demo.bin",
                        "total_bytes": 0,
                        "file_count": 0,
                        "entries": [],
                        "created_at": "",
                        "root_type": bad_root_type,
                    }
                )
        with pytest.raises(FabricError):
            TopologyAction(
                device_name="d1",
                action="invalid-action",
                node_id="n1",
                backend=BackendKind.LINUX_X86SIM,
                reason="r",
            )
        # Invalid DriverActionResult.data payloads.
        with pytest.raises(FabricError):
            DriverActionResult(
                ok=True,
                backend=BackendKind.LINUX_X86SIM,
                node_id="n1",
                action="boot",
                data={"bad": float("nan")},
            )
        with pytest.raises(FabricError):
            DriverActionResult(
                ok=True,
                backend=BackendKind.LINUX_X86SIM,
                node_id="n1",
                action="boot",
                data={"obj": object()},
            )
        cyclic: dict[str, Any] = {}
        cyclic["self"] = cyclic
        with pytest.raises(FabricError):
            DriverActionResult(
                ok=True,
                backend=BackendKind.LINUX_X86SIM,
                node_id="n1",
                action="boot",
                data=cyclic,
            )
        # SSH host/user injection guards.
        with pytest.raises(FabricError):
            NodeSpec(name="n1", backend=BackendKind.MAC_NATIVE, ssh_host="-oProxyCommand=evil")
        with pytest.raises(FabricError):
            NodeSpec(name="n1", backend=BackendKind.MAC_NATIVE, ssh_user="-root")
        with pytest.raises(FabricError):
            NodeSpec(name="n1", backend=BackendKind.MAC_NATIVE, labels=("-bad",))
        with pytest.raises(FabricError):
            NodeSpec(name="n1", backend=BackendKind.MAC_NATIVE, labels=("a..b",))
        # Negative or zero timeouts and out-of-range diff ratios.
        with pytest.raises(FabricError):
            WorkflowStepSpec(name="w1", kind=StepKind.TEST, timeout_seconds=0.0)
        with pytest.raises(FabricError):
            WorkflowStepSpec(name="w1", kind=StepKind.TEST, timeout_seconds=-1.0)
        with pytest.raises(FabricError):
            SweepAxisSpec(name="s1", max_diff_ratio=-0.01)
        with pytest.raises(FabricError):
            SweepAxisSpec(name="s1", max_diff_ratio=1.01)
        with pytest.raises(FabricError):
            DriverActionResult(
                ok=True,
                backend=BackendKind.LINUX_X86SIM,
                node_id="n1",
                action="boot",
                duration_ms=-0.1,
            )
