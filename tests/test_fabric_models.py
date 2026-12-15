"""Unit tests for simbox.fabric.models and fabric error types."""

from __future__ import annotations

import dataclasses
import json
import os
import subprocess
import sys
from pathlib import Path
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
from simbox.fabric import protocol as fabric_protocol
from simbox.fabric.models import (
    DEFAULT_APPLE_HARDWARE_STEPS,
    EMPTY_SHA256,
    MAX_JSON_DEPTH,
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
from simbox.fabric.protocol import (
    DriverRegistry,
    probe_driver_defensively,
    sanitize_json_data,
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

    def test_manifest_rejects_oversized_sum_without_rendering_it(self) -> None:
        entries = tuple(
            ArtifactEntry(rel_path=name, sha256=SAMPLE_SHA256, size_bytes=10**4300 - 1, mode=0o644)
            for name in ("a", "b")
        )
        with pytest.raises(FabricError, match="total_bytes does not match"):
            ArtifactManifest(
                schema_version=1,
                artifact_id=SAMPLE_SHA256,
                kind="file",
                name="a.bin",
                bundle_id=None,
                arch=None,
                total_bytes=0,
                file_count=2,
                entries=entries,
                created_at="",
            )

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
        payload: dict[str, Any] = {"booted": True, "nested": {"count": 2, "tags": ["a", "b"]}}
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
        # Mutating the original caller dict must not mutate res.data.
        payload["booted"] = False
        payload["nested"]["count"] = 777
        payload["nested"]["tags"].append("caller-mutated")
        assert res.data == {"booted": True, "nested": {"count": 2, "tags": ["a", "b"]}}

        # Mutating the dict returned directly by to_dict() must not mutate res.data.
        direct_exported = res.to_dict()
        direct_exported["data"]["booted"] = False
        direct_exported["data"]["nested"]["count"] = 888
        direct_exported["data"]["nested"]["tags"].append("direct-mutated")
        assert res.data == {"booted": True, "nested": {"count": 2, "tags": ["a", "b"]}}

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
        matching_entries = (
            (ArtifactEntry(rel_path="a.bin", sha256=SAMPLE_SHA256, size_bytes=1, mode=0o644),)
            if bad_bool
            else ()
        )
        with pytest.raises(FabricError, match="file_count must be an integer"):
            ArtifactManifest(
                schema_version=1,
                artifact_id=SAMPLE_SHA256,
                kind="file",
                name="a.bin",
                bundle_id=None,
                arch=None,
                total_bytes=1 if bad_bool else 0,
                file_count=bad_bool,
                entries=matching_entries,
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
        # ArtifactManifest total_bytes and file_count must match entries.
        sample_entry = ArtifactEntry(
            rel_path="demo.bin",
            sha256=SAMPLE_SHA256,
            size_bytes=512,
            mode=0o644,
        )
        with pytest.raises(FabricError, match="total_bytes"):
            ArtifactManifest(
                schema_version=1,
                artifact_id=SAMPLE_SHA256,
                kind="file",
                name="demo.bin",
                bundle_id=None,
                arch=None,
                total_bytes=999,
                file_count=1,
                entries=(sample_entry,),
                created_at="",
            )
        with pytest.raises(FabricError, match="file_count"):
            ArtifactManifest(
                schema_version=1,
                artifact_id=SAMPLE_SHA256,
                kind="file",
                name="demo.bin",
                bundle_id=None,
                arch=None,
                total_bytes=512,
                file_count=2,
                entries=(sample_entry,),
                created_at="",
            )
        with pytest.raises(FabricError, match="total_bytes"):
            ArtifactManifest.from_dict(
                {
                    "schema_version": 1,
                    "artifact_id": SAMPLE_SHA256,
                    "kind": "file",
                    "name": "demo.bin",
                    "total_bytes": 1,
                    "file_count": 0,
                    "entries": [],
                    "created_at": "",
                }
            )
        with pytest.raises(FabricError, match="file_count"):
            ArtifactManifest.from_dict(
                {
                    "schema_version": 1,
                    "artifact_id": SAMPLE_SHA256,
                    "kind": "file",
                    "name": "demo.bin",
                    "total_bytes": 0,
                    "file_count": 1,
                    "entries": [],
                    "created_at": "",
                }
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


class _StubProbeDriver:
    def __init__(
        self,
        backend: BackendKind,
        provenance: HardwareProvenance,
        *,
        probe_exc: BaseException | None = None,
        node_id: object = None,
        expose_node_id: bool = False,
    ) -> None:
        self._backend = backend
        self._provenance = provenance
        self._probe_exc = probe_exc
        if expose_node_id:
            self.node_id = node_id

    @property
    def backend(self) -> BackendKind:
        return self._backend

    @property
    def provenance(self) -> HardwareProvenance:
        return self._provenance

    def probe_capabilities(
        self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
    ) -> NodeCapabilityManifest:
        if self._probe_exc is not None:
            raise self._probe_exc
        resolved_id = node_id or getattr(self, "node_id", None) or f"local-{self._backend.value}"
        return NodeCapabilityManifest(
            node_id=str(resolved_id),
            backend=self._backend,
            provenance=self._provenance,
            status=NodeStatus.READY,
            host_os="linux",
            host_arch="x86_64",
            cpu_cores=4,
            memory_gb=8.0,
            labels=labels,
            probed_at="2026-01-01T00:00:00Z",
        )

    def list_devices(self) -> list[dict[str, Any]]:
        return []

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        _ = dry_run
        return DriverActionResult(
            ok=True, backend=self._backend, node_id="n1", action="ensure", device=spec.name
        )

    def boot_device(
        self, device_name: str, *, preset: str | None = None, dry_run: bool = False
    ) -> DriverActionResult:
        _ = (preset, dry_run)
        return DriverActionResult(
            ok=True, backend=self._backend, node_id="n1", action="boot", device=device_name
        )

    def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult:
        _ = dry_run
        return DriverActionResult(
            ok=True, backend=self._backend, node_id="n1", action="stop", device=device_name
        )

    def install_app(
        self, device_name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult:
        _ = (app_path, timeout)
        return DriverActionResult(
            ok=True, backend=self._backend, node_id="n1", action="install", device=device_name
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
            ok=True, backend=self._backend, node_id="n1", action="launch", device=device_name
        )

    def screenshot(
        self, device_name: str, output_path: Path, *, timeout: float = 30.0
    ) -> DriverActionResult:
        _ = (output_path, timeout)
        return DriverActionResult(
            ok=True, backend=self._backend, node_id="n1", action="screenshot", device=device_name
        )


class TestProtocolSanitizationAndProbeAll:
    def test_sanitize_json_data_enforces_depth_limit_and_cycles(self) -> None:
        # Deeply nested dict exceeding MAX_JSON_DEPTH (32) must truncate cleanly
        # without RecursionError.
        deep: dict[str, Any] = {"leaf": "ok"}
        for _ in range(MAX_JSON_DEPTH + 10):
            deep = {"nested": deep}

        sanitized_deep = sanitize_json_data(deep)
        # Must be accepted directly by DriverActionResult without raising FabricError.
        result_deep = DriverActionResult(
            ok=True,
            backend=BackendKind.LINUX_X86SIM,
            node_id="local-linux",
            action="probe",
            data=sanitized_deep,
        )
        nested = DriverActionResult(
            ok=True,
            backend=BackendKind.LINUX_KVM_VM,
            node_id="local-linux",
            action="ensure-device",
            data={"vm": fabric_protocol.sanitize_action_field(deep)},
        )
        assert nested.data["vm"]["nested"]
        cur: Any = result_deep.data
        for _ in range(MAX_JSON_DEPTH):
            assert isinstance(cur, dict)
            cur = cur["nested"]
        assert cur == "[depth-limit-exceeded]"

        # Cyclic dict and cyclic list must resolve cleanly with "[cycle]" placeholders.
        cyclic_dict: dict[str, Any] = {"name": "root"}
        cyclic_dict["self"] = cyclic_dict
        cyclic_list: list[Any] = ["item"]
        cyclic_list.append(cyclic_list)
        shared = {"k": "v"}

        sanitized_cyclic = sanitize_json_data(
            {
                "cyclic_dict": cyclic_dict,
                "cyclic_list": cyclic_list,
                "shared_a": shared,
                "shared_b": shared,
            }
        )
        result_cyclic = DriverActionResult(
            ok=True,
            backend=BackendKind.LINUX_X86SIM,
            node_id="local-linux",
            action="probe",
            data=sanitized_cyclic,
        )
        assert result_cyclic.data["cyclic_dict"]["self"] == "[cycle]"
        assert result_cyclic.data["cyclic_list"] == ["item", "[cycle]"]
        # Non-cyclic shared references (DAG) must NOT be misclassified as cycles.
        assert result_cyclic.data["shared_a"] == {"k": "v"}
        assert result_cyclic.data["shared_b"] == {"k": "v"}

    def test_probe_all_catches_timeout_value_runtime_and_preserves_node_id(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)

        reg = DriverRegistry()
        reg.register(
            _StubProbeDriver(
                BackendKind.LINUX_X86SIM,
                HardwareProvenance.LINUX_EMULATED,
                probe_exc=subprocess.TimeoutExpired(cmd=["x86sim"], timeout=5.0),
                node_id="custom-x86sim-node",
                expose_node_id=True,
            )
        )
        reg.register(
            _StubProbeDriver(
                BackendKind.LINUX_KVM_VM,
                HardwareProvenance.LINUX_KVM,
                probe_exc=ValueError("corrupt probe json"),
                node_id="",
                expose_node_id=True,
            )
        )
        reg.register(
            _StubProbeDriver(
                BackendKind.MAC_NATIVE,
                HardwareProvenance.APPLE_HARDWARE,
                probe_exc=RuntimeError("unexpected probe runtime failure"),
                expose_node_id=False,
            )
        )
        reg.register(
            _StubProbeDriver(
                BackendKind.MAC_TART_VM,
                HardwareProvenance.APPLE_HARDWARE,
                node_id="healthy-tart-node",
                expose_node_id=True,
            )
        )

        manifests = reg.probe_all(labels=("ci",))
        by_backend = {m.backend: m for m in manifests}

        assert by_backend[BackendKind.LINUX_X86SIM].status is NodeStatus.OFFLINE
        assert by_backend[BackendKind.LINUX_X86SIM].node_id == "custom-x86sim-node"

        assert by_backend[BackendKind.LINUX_KVM_VM].status is NodeStatus.OFFLINE
        assert by_backend[BackendKind.LINUX_KVM_VM].node_id == "local-linux-kvm-vm"

        assert by_backend[BackendKind.MAC_NATIVE].status is NodeStatus.OFFLINE
        assert by_backend[BackendKind.MAC_NATIVE].node_id == "local-mac-native"

        assert by_backend[BackendKind.MAC_TART_VM].status is NodeStatus.READY
        assert by_backend[BackendKind.MAC_TART_VM].node_id == "healthy-tart-node"

    @pytest.mark.parametrize("fatal_exc", [KeyboardInterrupt(), SystemExit(2)])
    def test_probe_all_propagates_keyboard_interrupt_and_system_exit(
        self, fatal_exc: BaseException
    ) -> None:
        reg = DriverRegistry()
        reg.register(
            _StubProbeDriver(
                BackendKind.LINUX_X86SIM,
                HardwareProvenance.LINUX_EMULATED,
                probe_exc=fatal_exc,
            )
        )
        with pytest.raises(type(fatal_exc)):
            reg.probe_all()

    def test_offline_probe_does_not_invoke_failed_hardware_property(self) -> None:
        class FailedDriver(_StubProbeDriver):
            @property
            def provenance(self) -> HardwareProvenance:
                raise TypeError("hardware inaccessible")

        driver = FailedDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            probe_exc=OSError("probe unavailable"),
        )
        del driver._provenance
        result = probe_driver_defensively(driver)
        assert result.status is NodeStatus.OFFLINE
        assert result.provenance is HardwareProvenance.LINUX_EMULATED

    def test_probe_driver_defensively_and_registry_probe_driver(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert "probe_driver_defensively" in fabric_protocol.__all__
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)

        timeout_driver = _StubProbeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            probe_exc=subprocess.TimeoutExpired(cmd=["x86sim"], timeout=3.0),
            node_id="custom-timeout-node",
            expose_node_id=True,
        )
        manifest = probe_driver_defensively(timeout_driver, labels=("ci",))
        assert manifest.status is NodeStatus.OFFLINE
        assert manifest.node_id == "custom-timeout-node"
        assert "local" in manifest.labels
        assert "ci" in manifest.labels

        reg = DriverRegistry()
        reg.register(timeout_driver)
        reg_manifest = reg.probe_driver(timeout_driver, labels=("gpu",))
        assert reg_manifest.status is NodeStatus.OFFLINE
        assert reg_manifest.node_id == "custom-timeout-node"
        assert "gpu" in reg_manifest.labels

        with pytest.raises(FabricError, match="labels must be a tuple"):
            probe_driver_defensively(timeout_driver, labels="ci")  # type: ignore[arg-type]

        kb_driver = _StubProbeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            probe_exc=KeyboardInterrupt("ctrl-c"),
        )
        with pytest.raises(KeyboardInterrupt, match="ctrl-c"):
            probe_driver_defensively(kb_driver)

        class _TimeoutNodeIdDriver(_StubProbeDriver):
            @property
            def node_id(self) -> str:
                raise subprocess.TimeoutExpired(cmd=["hostname"], timeout=1.0)

        timeout_nid_driver = _TimeoutNodeIdDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            probe_exc=OSError("probe failed"),
        )
        healthy_driver = _StubProbeDriver(
            BackendKind.LINUX_KVM_VM,
            HardwareProvenance.LINUX_KVM,
            node_id="healthy-kvm",
            expose_node_id=True,
        )
        reg2 = DriverRegistry()
        reg2.register(timeout_nid_driver)
        reg2.register(healthy_driver)
        manifests = reg2.probe_all()
        assert [m.node_id for m in manifests] == ["local-linux-x86sim", "healthy-kvm"]
        assert manifests[0].status is NodeStatus.OFFLINE

    def test_route_requirements_preserves_positional_args_and_tart_oci_preset(self) -> None:
        # Existing 8-arg positional call must still bind required_labels and exclude_nodes.
        req = RouteRequirements(StepKind.BOOT, "ios", None, None, False, (), ("lab",), ("spare",))
        assert req.required_labels == ("lab",)
        assert req.exclude_nodes == ("spare",)
        assert req.required_backends == ()

        # Tart backend accepts valid OCI image references in DeviceSpec.preset.
        tart_dev = DeviceSpec(
            name="tahoe-ci",
            platform="macos",
            preset="ghcr.io/cirruslabs/macos-tahoe-base:latest",
            backend=BackendKind.MAC_TART_VM,
        )
        assert DeviceSpec.from_dict(tart_dev.to_dict()) == tart_dev

        # Non-Tart backends still reject slash-containing presets.
        with pytest.raises(FabricError):
            DeviceSpec(
                name="bad-sim",
                platform="ios",
                preset="ghcr.io/cirruslabs/macos-tahoe-base:latest",
                backend=BackendKind.MAC_NATIVE,
            )

    def test_probe_all_abnormal_exception_does_not_wait_indefinitely_on_blocked_probe(
        self,
    ) -> None:
        import threading as _threading

        entered = _threading.Event()
        blocker = _threading.Event()
        exited = _threading.Event()

        class _TypeErrorDriver(_StubProbeDriver):
            def probe_capabilities(
                self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
            ) -> NodeCapabilityManifest:
                assert entered.wait(timeout=5.0), "blocker driver never entered probe_capabilities"
                raise TypeError("unexpected probe bug")

        class _BlockedDriver(_StubProbeDriver):
            def probe_capabilities(
                self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
            ) -> NodeCapabilityManifest:
                entered.set()
                try:
                    blocker.wait(timeout=10.0)
                    return super().probe_capabilities(node_id=node_id, labels=labels)
                finally:
                    exited.set()

        reg = DriverRegistry()
        reg.register(_TypeErrorDriver(BackendKind.LINUX_X86SIM, HardwareProvenance.LINUX_EMULATED))
        reg.register(_BlockedDriver(BackendKind.ANDROID, HardwareProvenance.ANDROID_HOST))
        try:
            with pytest.raises(TypeError, match="unexpected probe bug"):
                reg.probe_all(timeout=5.0)
            assert entered.is_set()
            assert not exited.is_set()
        finally:
            blocker.set()
            assert exited.wait(timeout=5.0)

    def test_probe_all_setup_avoids_driver_properties_dedups_hung_driver_and_rejects_late_results(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import threading as _threading
        import time as _time

        from simbox.fabric import protocol as proto_mod

        # Isolate the host probes used by offline fallback manifests.
        monkeypatch.setattr(proto_mod, "normalize_host_os", lambda: "linux")
        monkeypatch.setattr(proto_mod, "normalize_host_arch", lambda: "x86_64")
        monkeypatch.setattr(proto_mod, "host_cpu_cores", lambda: 8)
        monkeypatch.setattr(proto_mod, "host_memory_gb", lambda **_kwargs: 16.0)

        # 1. Registration captures fallback metadata; probe_all setup never reads driver.provenance.
        prop_calls = 0

        class _PostRegExplodingPropDriver(_StubProbeDriver):
            @property
            def provenance(self) -> HardwareProvenance:
                nonlocal prop_calls
                prop_calls += 1
                if prop_calls > 1:
                    raise AssertionError("provenance must not be read after register()")
                return super().provenance

        reg_prop = DriverRegistry()
        reg_prop.register(
            _PostRegExplodingPropDriver(
                BackendKind.MAC_TART_VM, HardwareProvenance.EXTERNAL_PROVIDER
            )
        )
        res_prop = reg_prop.probe_all(timeout=5.0)
        assert len(res_prop) == 1
        assert res_prop[0].status is NodeStatus.READY
        assert prop_calls == 1

        # 2. Hung driver is not re-entered while previous probe is running, and recovers once done.
        hung_entered = _threading.Event()
        hung_release = _threading.Event()
        hung_exited = _threading.Event()
        hung_calls = 0
        hung_prop_guard = False

        class _HungDriver(_StubProbeDriver):
            @property
            def provenance(self) -> HardwareProvenance:
                if hung_prop_guard:
                    raise AssertionError("busy probe_driver must not read live provenance")
                return super().provenance

            @property
            def node_id(self) -> str:
                if hung_prop_guard:
                    raise AssertionError("busy probe_driver must not read live node_id")
                return f"local-{self._backend.value}"

            def probe_capabilities(
                self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
            ) -> NodeCapabilityManifest:
                nonlocal hung_calls
                hung_calls += 1
                if hung_calls == 1:
                    hung_entered.set()
                    try:
                        hung_release.wait(timeout=10.0)
                    finally:
                        hung_exited.set()
                return super().probe_capabilities(node_id=node_id, labels=labels)

        hung_drv = _HungDriver(BackendKind.ANDROID, HardwareProvenance.ANDROID_HOST)
        reg_hung = DriverRegistry()
        reg_hung.register(hung_drv)
        hung_prop_guard = True
        try:
            first = reg_hung.probe_all(timeout=0.05)
            assert hung_entered.wait(timeout=2.0)
            assert first[0].status is NodeStatus.OFFLINE
            assert hung_calls == 1

            # Second probe while still hung skips starting a duplicate probe immediately.
            second = reg_hung.probe_all(timeout=0.5)
            assert second[0].status is NodeStatus.OFFLINE
            assert any("still running" in w for w in second[0].warnings)
            assert hung_calls == 1

            # Synchronous single-driver path (timeout=None) also respects in-flight guard.
            second_sync = reg_hung.probe_all(timeout=None)
            assert second_sync[0].status is NodeStatus.OFFLINE
            assert any("still running" in w for w in second_sync[0].warnings)
            assert hung_calls == 1

            # Direct probe_driver shares the in-flight claim without reading live driver properties.
            direct_res = reg_hung.probe_driver(hung_drv)
            assert direct_res.status is NodeStatus.OFFLINE
            assert any("still running" in w for w in direct_res.warnings)
            assert hung_calls == 1
        finally:
            hung_prop_guard = False
            hung_release.set()
            assert hung_exited.wait(timeout=5.0)

        # Wait briefly for worker finally block to release in-flight tracking, then probe succeeds.
        deadline_wait = _time.monotonic() + 2.0
        third: list[NodeCapabilityManifest] = []
        while _time.monotonic() < deadline_wait:
            third = reg_hung.probe_all(timeout=5.0)
            if third[0].status is NodeStatus.READY:
                break
            _time.sleep(0.01)
        assert third and third[0].status is NodeStatus.READY
        assert hung_calls == 2

        # 3. Slot 2 finishing AFTER deadline while slot 1 builds offline manifest is rejected.
        slot1_release = _threading.Event()
        slot2_allow_finish = _threading.Event()
        slot2_done = _threading.Event()

        class _SlowSlot1(_StubProbeDriver):
            def probe_capabilities(
                self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
            ) -> NodeCapabilityManifest:
                slot1_release.wait(timeout=5.0)
                return super().probe_capabilities(node_id=node_id, labels=labels)

        class _LateSlot2(_StubProbeDriver):
            def probe_capabilities(
                self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
            ) -> NodeCapabilityManifest:
                slot2_allow_finish.wait(timeout=5.0)
                try:
                    return super().probe_capabilities(node_id=node_id, labels=labels)
                finally:
                    slot2_done.set()

        orig_offline = proto_mod._offline_probe_manifest

        def _release_slot2_after_deadline(
            driver: Any,
            backend: BackendKind,
            labels: tuple[str, ...],
            warning: str,
            **kwargs: Any,
        ) -> NodeCapabilityManifest:
            if backend is BackendKind.LINUX_X86SIM and not slot2_allow_finish.is_set():
                slot2_allow_finish.set()
                assert slot2_done.wait(timeout=5.0)
                # Give worker thread a moment to record completed_at and signal done.set().
                _time.sleep(0.02)
            return orig_offline(driver, backend, labels, warning, **kwargs)

        monkeypatch.setattr(proto_mod, "_offline_probe_manifest", _release_slot2_after_deadline)
        reg_late = DriverRegistry()
        reg_late.register(_SlowSlot1(BackendKind.LINUX_X86SIM, HardwareProvenance.LINUX_EMULATED))
        reg_late.register(_LateSlot2(BackendKind.MAC_NATIVE, HardwareProvenance.APPLE_HARDWARE))
        try:
            late_res = reg_late.probe_all(timeout=0.05)
            assert late_res[0].status is NodeStatus.OFFLINE
            assert late_res[1].status is NodeStatus.OFFLINE
        finally:
            slot1_release.set()
            slot2_allow_finish.set()

        # 4. RouteRequirements.source_preset round-trip validation.
        oci_req = RouteRequirements(
            step=StepKind.BOOT,
            platform="macos",
            runtime="macos-26.2",
            required_backends=(BackendKind.MAC_TART_VM,),
            source_preset="registry.example/team/macos-26.2-base:stable",
        )
        assert RouteRequirements.from_dict(oci_req.to_dict()) == oci_req
        with pytest.raises(FabricError):
            RouteRequirements(
                step=StepKind.BOOT,
                platform="macos",
                source_preset="bad/../oci/ref",
            )

    def test_probe_all_huge_timeout_and_timeout_path_never_reprobes_provenance(self) -> None:
        import threading as _threading

        from simbox.fabric.models import validate_tart_oci_ref
        from simbox.fabric.protocol import validate_driver_preset

        # validate_tart_oci_ref and validate_driver_preset agree for Tart OCI presets.
        oci_ref = "ghcr.io/cirruslabs/macos-tahoe-base:latest"
        assert validate_tart_oci_ref(oci_ref) == oci_ref
        assert validate_driver_preset(oci_ref, allow_oci_ref=True) == oci_ref
        with pytest.raises(FabricError):
            validate_driver_preset(oci_ref, allow_oci_ref=False)

        # Very large finite timeout (> threading.TIMEOUT_MAX) must not raise OverflowError.
        fast_reg = DriverRegistry()
        fast_reg.register(
            _StubProbeDriver(BackendKind.LINUX_X86SIM, HardwareProvenance.LINUX_EMULATED)
        )
        manifests = fast_reg.probe_all(timeout=1e30)
        assert len(manifests) == 1
        assert manifests[0].status is NodeStatus.READY

        # Timed-out driver must never have driver.provenance re-invoked on timeout path.
        gate = _threading.Event()
        prov_calls = 0

        class _TimeoutDriver(_StubProbeDriver):
            @property
            def provenance(self) -> HardwareProvenance:
                nonlocal prov_calls
                prov_calls += 1
                if prov_calls > 1:
                    raise AssertionError("provenance must not be called on timeout fallback path")
                return super().provenance

            def probe_capabilities(
                self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
            ) -> NodeCapabilityManifest:
                gate.wait(timeout=5.0)
                return super().probe_capabilities(node_id=node_id, labels=labels)

        slow_reg = DriverRegistry()
        slow_reg.register(
            _TimeoutDriver(BackendKind.MAC_TART_VM, HardwareProvenance.EXTERNAL_PROVIDER)
        )
        try:
            res = slow_reg.probe_all(timeout=0.05)
            assert len(res) == 1
            assert res[0].status is NodeStatus.OFFLINE
            assert prov_calls == 1
        finally:
            gate.set()

    def test_darwin_memory_fallback_on_5000_digit_sysctl_output(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.fabric.darwin_host import probe_darwin_memory_gb, probe_darwin_memory_gb_checked

        monkeypatch.setattr(
            "simbox.fabric.darwin_host.shutil.which", lambda _name: "/usr/sbin/sysctl"
        )
        huge = subprocess.CompletedProcess(["sysctl", "-n", "hw.memsize"], 0, "9" * 5000, "")
        assert probe_darwin_memory_gb(run_tool=lambda _a, _t, _m: huge) == 1.0
        assert probe_darwin_memory_gb_checked(run_tool=lambda _a, _t, _m: huge) == (0.0, False)
        one_gib = subprocess.CompletedProcess(["sysctl", "-n", "hw.memsize"], 0, "1073741824", "")
        assert probe_darwin_memory_gb_checked(run_tool=lambda _a, _t, _m: one_gib) == (1.0, True)
        normal = subprocess.CompletedProcess(["sysctl", "-n", "hw.memsize"], 0, "34359738368", "")
        assert probe_darwin_memory_gb(run_tool=lambda _a, _t, _m: normal) == 32.0
        assert probe_darwin_memory_gb_checked(run_tool=lambda _a, _t, _m: normal) == (32.0, True)
