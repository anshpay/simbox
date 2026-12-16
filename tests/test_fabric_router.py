"""Unit tests for Simbox Open Execution Fabric Policy & Capability Router."""

from __future__ import annotations

import errno
import fcntl
import json
import os
import stat
from pathlib import Path
from unittest.mock import patch

import pytest

from simbox.errors import FabricError, PolicyViolationError
from simbox.fabric import router as router_module
from simbox.fabric.models import (
    DEFAULT_APPLE_HARDWARE_STEPS,
    BackendKind,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    PolicyConfig,
    PolicyRule,
    ProvenanceRecord,
    RouteDecision,
    RouteRequirements,
    StepKind,
)
from simbox.fabric.router import (
    ParsedRuntime,
    PolicyRouter,
    append_provenance_audit,
    parse_runtime_token,
    route_step,
    runtime_matches,
)
from simbox.fabric.spec import parse_project_spec_toml


def _make_node(
    node_id: str,
    *,
    backend: BackendKind = BackendKind.LINUX_X86SIM,
    provenance: HardwareProvenance | None = None,
    status: NodeStatus = NodeStatus.READY,
    host_os: str | None = None,
    host_arch: str = "x86_64",
    cpu_cores: int = 8,
    memory_gb: float = 16.0,
    gpu_available: bool = False,
    gpu_name: str | None = None,
    kvm_available: bool = False,
    xcode_version: str | None = None,
    engine_version: str | None = "0.1.0",
    supported_platforms: tuple[str, ...] = ("ios", "ipados"),
    supported_runtimes: tuple[str, ...] = ("iOS-27.2",),
    supported_steps: tuple[StepKind, ...] = tuple(StepKind),
    labels: tuple[str, ...] = (),
) -> NodeCapabilityManifest:
    if provenance is None:
        prov_map = {
            BackendKind.LINUX_X86SIM: HardwareProvenance.LINUX_EMULATED,
            BackendKind.LINUX_KVM_VM: HardwareProvenance.LINUX_KVM,
            BackendKind.MAC_NATIVE: HardwareProvenance.APPLE_HARDWARE,
            BackendKind.MAC_TART_VM: HardwareProvenance.APPLE_HARDWARE,
            BackendKind.PHYSICAL_IOS: HardwareProvenance.PHYSICAL_DEVICE,
            BackendKind.ANDROID: HardwareProvenance.ANDROID_HOST,
            BackendKind.EXTERNAL_INTEROP: HardwareProvenance.EXTERNAL_PROVIDER,
        }
        provenance = prov_map[backend]
    if host_os is None:
        os_map = {
            BackendKind.LINUX_X86SIM: "linux",
            BackendKind.LINUX_KVM_VM: "linux",
            BackendKind.MAC_NATIVE: "darwin",
            BackendKind.MAC_TART_VM: "darwin",
            BackendKind.PHYSICAL_IOS: "ios",
            BackendKind.ANDROID: "linux",
            BackendKind.EXTERNAL_INTEROP: "linux",
        }
        host_os = os_map[backend]
    return NodeCapabilityManifest(
        node_id=node_id,
        backend=backend,
        provenance=provenance,
        status=status,
        host_os=host_os,
        host_arch=host_arch,
        cpu_cores=cpu_cores,
        memory_gb=memory_gb,
        gpu_available=gpu_available,
        gpu_name=gpu_name,
        kvm_available=kvm_available,
        xcode_version=xcode_version,
        engine_version=engine_version,
        supported_platforms=supported_platforms,
        supported_runtimes=supported_runtimes,
        supported_steps=supported_steps,
        labels=labels,
        probed_at="2026-12-13T00:00:00Z",
    )


class TestAppleHardwareCompliance:
    """Verify Apple-hardware-only enforcement for signing/release/Xcode steps."""

    @pytest.mark.parametrize("step", ["sign", "archive", "release", "kmp-link", "xcode-asset"])
    def test_empty_apple_list_cannot_weaken_routing(self, step: str) -> None:
        spec = parse_project_spec_toml("[policy]\nrequire_apple_hardware_for = []")
        router = PolicyRouter(spec.policy)
        reqs = RouteRequirements(step=StepKind(step))
        linux = _make_node("local-linux")
        explanation = router.explain_route([linux], reqs)
        assert explanation["policy_rule"] == "apple-hardware-only"
        assert explanation["selected_node_id"] is None
        assert explanation["error_type"] == "PolicyViolationError"
        with pytest.raises(PolicyViolationError):
            router.select_node([linux], reqs)
        mac = _make_node("mac", backend=BackendKind.MAC_NATIVE)
        assert router.select_node([linux, mac], reqs).selected_node == mac

    def test_additional_apple_steps_and_local_default_compose(self) -> None:
        spec = parse_project_spec_toml(
            '[policy]\ndefault_rule = "local-only"\nrequire_apple_hardware_for = ["build"]'
        )
        router = PolicyRouter(spec.policy)
        linux = _make_node("local-linux")
        remote = _make_node("remote-mac", backend=BackendKind.MAC_NATIVE, labels=("remote",))
        local = _make_node("local-mac", backend=BackendKind.MAC_NATIVE)
        for step in (StepKind.BUILD, StepKind.SIGN):
            reqs = RouteRequirements(step=step)
            with pytest.raises(PolicyViolationError):
                router.select_node([linux, remote], reqs)
            assert router.select_node([local], reqs).selected_node == local
        assert router.effective_policy_rule(StepKind.TEST) is PolicyRule.LOCAL_ONLY

    @pytest.mark.parametrize("step", DEFAULT_APPLE_HARDWARE_STEPS)
    def test_apple_required_steps_reject_linux_nodes(self, step: StepKind) -> None:
        router = PolicyRouter(PolicyConfig())
        linux_x86sim = _make_node(
            "local-x86sim", backend=BackendKind.LINUX_X86SIM, labels=("local",)
        )
        linux_kvm = _make_node("local-kvm", backend=BackendKind.LINUX_KVM_VM, labels=("local",))
        reqs = RouteRequirements(step=step, platform="ios")

        assert router.effective_policy_rule(step) is PolicyRule.APPLE_HARDWARE_ONLY

        with pytest.raises(PolicyViolationError) as exc_info:
            router.select_node([linux_x86sim, linux_kvm], reqs)

        err = exc_info.value
        assert "local-x86sim" in err.message
        assert "local-kvm" in err.message
        assert err.hint is not None
        assert "simbox join" in err.hint or "mac-native" in err.hint

    @pytest.mark.parametrize("step", DEFAULT_APPLE_HARDWARE_STEPS)
    @pytest.mark.parametrize(
        ("backend", "provenance"),
        [
            (BackendKind.MAC_NATIVE, HardwareProvenance.APPLE_HARDWARE),
            (BackendKind.MAC_TART_VM, HardwareProvenance.APPLE_HARDWARE),
            (BackendKind.PHYSICAL_IOS, HardwareProvenance.PHYSICAL_DEVICE),
        ],
    )
    def test_apple_required_steps_route_to_apple_hardware(
        self,
        step: StepKind,
        backend: BackendKind,
        provenance: HardwareProvenance,
    ) -> None:
        router = PolicyRouter(PolicyConfig())
        linux_sim = _make_node(
            "local-x86sim",
            backend=BackendKind.LINUX_X86SIM,
            cpu_cores=32,
            memory_gb=64.0,
            gpu_available=True,
            labels=("local",),
        )
        linux_kvm = _make_node(
            "local-kvm",
            backend=BackendKind.LINUX_KVM_VM,
            cpu_cores=16,
            memory_gb=32.0,
            labels=("local",),
        )
        apple_node = _make_node(
            f"apple-{backend.value}",
            backend=backend,
            provenance=provenance,
            host_arch="arm64",
            xcode_version="27.2",
        )
        reqs = RouteRequirements(step=step, platform="ios")

        decision = router.select_node([linux_sim, linux_kvm, apple_node], reqs)

        assert decision.selected_node.node_id == apple_node.node_id
        assert decision.policy_rule is PolicyRule.APPLE_HARDWARE_ONLY
        assert decision.provenance.compliant is True
        assert decision.provenance.policy_rule_applied is PolicyRule.APPLE_HARDWARE_ONLY
        assert decision.provenance.provenance is provenance
        assert decision.provenance.backend is backend
        assert decision.provenance.xcode_version == "27.2"
        assert decision.provenance.recorded_at.endswith("Z")

        rejected_ids = [node_id for node_id, _reason in decision.rejected_nodes]
        assert rejected_ids == ["local-x86sim", "local-kvm"]

        # Verify model round-trip compatibility
        round_tripped = RouteDecision.from_dict(decision.to_dict())
        assert round_tripped.selected_node.node_id == apple_node.node_id
        assert round_tripped.provenance.compliant is True

    def test_step_override_cannot_weaken_require_apple_hardware_for(self) -> None:
        policy = PolicyConfig(
            default_rule=PolicyRule.ANY,
            require_apple_hardware_for=(StepKind.SIGN, StepKind.ARCHIVE, StepKind.RELEASE),
            step_rules=(
                (StepKind.SIGN, PolicyRule.ANY),
                (StepKind.ARCHIVE, PolicyRule.LINUX_ONLY),
                (StepKind.RELEASE, PolicyRule.DENY),
            ),
        )
        router = PolicyRouter(policy)

        assert router.effective_policy_rule(StepKind.SIGN) is PolicyRule.APPLE_HARDWARE_ONLY
        assert router.effective_policy_rule(StepKind.ARCHIVE) is PolicyRule.APPLE_HARDWARE_ONLY
        assert router.effective_policy_rule(StepKind.RELEASE) is PolicyRule.DENY

        linux_node = _make_node("local-x86sim", backend=BackendKind.LINUX_X86SIM, labels=("local",))
        mac_node = _make_node("mac-studio", backend=BackendKind.MAC_NATIVE, host_arch="arm64")

        with pytest.raises(PolicyViolationError):
            router.select_node([linux_node], RouteRequirements(step=StepKind.SIGN))
        with pytest.raises(PolicyViolationError):
            router.select_node([linux_node], RouteRequirements(step=StepKind.ARCHIVE))
        with pytest.raises(PolicyViolationError):
            router.select_node([mac_node], RouteRequirements(step=StepKind.RELEASE))

        decision = router.select_node([linux_node, mac_node], RouteRequirements(step=StepKind.SIGN))
        assert decision.selected_node.node_id == "mac-studio"

    def test_local_only_combined_with_require_apple_hardware_enforces_both(self) -> None:
        policy = PolicyConfig(
            default_rule=PolicyRule.ANY,
            require_apple_hardware_for=(StepKind.SIGN,),
            step_rules=((StepKind.SIGN, PolicyRule.LOCAL_ONLY),),
        )
        router = PolicyRouter(policy)
        assert router.effective_policy_rule(StepKind.SIGN) is PolicyRule.APPLE_HARDWARE_ONLY

        local_linux = _make_node(
            "local-x86sim", backend=BackendKind.LINUX_X86SIM, labels=("local",)
        )
        remote_mac = _make_node("remote-mac", backend=BackendKind.MAC_NATIVE, host_arch="arm64")
        local_mac = _make_node(
            "local-mac",
            backend=BackendKind.MAC_NATIVE,
            host_arch="arm64",
            labels=("local",),
        )
        reqs = RouteRequirements(step=StepKind.SIGN)

        with pytest.raises(PolicyViolationError) as exc_info:
            router.select_node([local_linux, remote_mac], reqs)
        assert "local-x86sim" in exc_info.value.message
        assert "remote-mac" in exc_info.value.message

        decision = router.select_node([local_linux, remote_mac, local_mac], reqs)
        assert decision.selected_node.node_id == "local-mac"
        assert len(decision.rejected_nodes) == 2


class TestPolicyRules:
    """Verify DENY, LINUX_ONLY, LOCAL_ONLY, and backend toggle policies."""

    def test_deny_step_rule_blocks_immediately(self) -> None:
        policy = PolicyConfig(step_rules=((StepKind.DEV_RUN, PolicyRule.DENY),))
        router = PolicyRouter(policy)
        mac = _make_node("mac-1", backend=BackendKind.MAC_NATIVE)

        eligible, score, reasons = router.evaluate_node(
            mac, RouteRequirements(step=StepKind.DEV_RUN)
        )
        assert eligible is False
        assert score == 0
        assert "denied by policy" in reasons[0]

        with pytest.raises(PolicyViolationError) as exc_info:
            router.select_node([mac], RouteRequirements(step=StepKind.DEV_RUN))
        assert "denied by policy" in exc_info.value.message
        assert exc_info.value.hint is not None

        # Even with empty node list, DENY raises PolicyViolationError immediately.
        with pytest.raises(PolicyViolationError):
            router.select_node([], RouteRequirements(step=StepKind.DEV_RUN))

    def test_default_rule_deny_wins_over_apple_and_step_rules(self) -> None:
        policy = PolicyConfig(
            default_rule=PolicyRule.DENY,
            require_apple_hardware_for=(StepKind.SIGN,),
            step_rules=((StepKind.DEV_RUN, PolicyRule.ANY),),
        )
        router = PolicyRouter(policy)

        assert router.effective_policy_rule(StepKind.SIGN) is PolicyRule.DENY
        assert router.effective_policy_rule(StepKind.DEV_RUN) is PolicyRule.DENY
        assert router.effective_policy_rule(StepKind.BUILD) is PolicyRule.DENY

    def test_linux_only_rule(self) -> None:
        policy = PolicyConfig(
            default_rule=PolicyRule.LINUX_ONLY,
            require_apple_hardware_for=(),
        )
        router = PolicyRouter(policy)
        mac = _make_node("mac-1", backend=BackendKind.MAC_NATIVE, host_arch="arm64")
        linux_sim = _make_node("linux-sim", backend=BackendKind.LINUX_X86SIM)
        linux_kvm = _make_node("linux-kvm", backend=BackendKind.LINUX_KVM_VM)
        reqs = RouteRequirements(step=StepKind.DEV_RUN)

        with pytest.raises(PolicyViolationError) as exc_info:
            router.select_node([mac], reqs)
        assert "linux-only" in exc_info.value.message

        decision = router.select_node([mac, linux_sim, linux_kvm], reqs)
        assert decision.selected_node.backend in {
            BackendKind.LINUX_X86SIM,
            BackendKind.LINUX_KVM_VM,
        }
        assert [nid for nid, _ in decision.rejected_nodes] == ["mac-1"]

    def test_local_only_rule_matches_label_or_prefix(self) -> None:
        policy = PolicyConfig(
            default_rule=PolicyRule.LOCAL_ONLY,
            require_apple_hardware_for=(),
        )
        router = PolicyRouter(policy)
        remote = _make_node("ci-mac-01", backend=BackendKind.MAC_NATIVE)
        labeled_local = _make_node(
            "workstation", backend=BackendKind.LINUX_X86SIM, labels=("local",)
        )
        prefixed_local = _make_node("local-kvm", backend=BackendKind.LINUX_KVM_VM)
        reqs = RouteRequirements(step=StepKind.TEST)

        with pytest.raises(PolicyViolationError) as exc_info:
            router.select_node([remote], reqs)
        assert "local-only" in exc_info.value.message

        ok_label, _, _ = router.evaluate_node(labeled_local, reqs)
        ok_prefix, _, _ = router.evaluate_node(prefixed_local, reqs)
        assert ok_label is True
        assert ok_prefix is True

        decision = router.select_node([remote, prefixed_local], reqs)
        assert decision.selected_node.node_id == "local-kvm"
        assert [nid for nid, _ in decision.rejected_nodes] == ["ci-mac-01"]

    def test_local_only_rejects_explicit_remote_label_even_with_local_prefix(self) -> None:
        policy = PolicyConfig(
            default_rule=PolicyRule.LOCAL_ONLY,
            require_apple_hardware_for=(),
        )
        router = PolicyRouter(policy)
        remote_prefixed = _make_node(
            "local-build-mac",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            labels=("remote",),
        )
        remote_mixed_case = _make_node(
            "local-ci-mac",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            labels=("local", "REMOTE"),
        )
        local_prefixed = _make_node("local-kvm", backend=BackendKind.LINUX_KVM_VM)
        reqs = RouteRequirements(step=StepKind.TEST)

        for remote_node in (remote_prefixed, remote_mixed_case):
            ok, score, reasons = router.evaluate_node(remote_node, reqs)
            assert ok is False
            assert score == 0
            assert "local-only" in reasons[0]

        with pytest.raises(PolicyViolationError, match="local-only"):
            router.select_node([remote_prefixed, remote_mixed_case], reqs)

        # Prefix-only local node without "remote" remains eligible.
        decision = router.select_node([remote_prefixed, remote_mixed_case, local_prefixed], reqs)
        assert decision.selected_node.node_id == "local-kvm"
        assert [nid for nid, _ in decision.rejected_nodes] == ["local-build-mac", "local-ci-mac"]

        # Also rejected under combined APPLE_HARDWARE_ONLY + LOCAL_ONLY.
        apple_local_router = PolicyRouter(
            PolicyConfig(
                default_rule=PolicyRule.LOCAL_ONLY,
                require_apple_hardware_for=(StepKind.SIGN,),
            )
        )
        with pytest.raises(PolicyViolationError, match="local Apple-hardware"):
            apple_local_router.select_node(
                [remote_prefixed],
                RouteRequirements(step=StepKind.SIGN),
            )

    def test_allow_linux_emulation_false_rejects_x86sim_but_allows_kvm(self) -> None:
        policy = PolicyConfig(allow_linux_emulation=False, allow_linux_kvm=True)
        router = PolicyRouter(policy)
        x86sim = _make_node("local-x86sim", backend=BackendKind.LINUX_X86SIM, labels=("local",))
        kvm = _make_node("local-kvm", backend=BackendKind.LINUX_KVM_VM, labels=("local",))
        reqs = RouteRequirements(step=StepKind.DEV_RUN)

        with pytest.raises(PolicyViolationError) as exc_info:
            router.select_node([x86sim], reqs)
        assert "allow_linux_emulation=false" in exc_info.value.message

        decision = router.select_node([x86sim, kvm], reqs)
        assert decision.selected_node.node_id == "local-kvm"
        assert decision.rejected_nodes[0][0] == "local-x86sim"

    def test_allow_linux_kvm_false_rejects_kvm_but_allows_x86sim(self) -> None:
        policy = PolicyConfig(allow_linux_emulation=True, allow_linux_kvm=False)
        router = PolicyRouter(policy)
        x86sim = _make_node("local-x86sim", backend=BackendKind.LINUX_X86SIM, labels=("local",))
        kvm = _make_node("local-kvm", backend=BackendKind.LINUX_KVM_VM, labels=("local",))
        reqs = RouteRequirements(step=StepKind.DEV_RUN)

        with pytest.raises(PolicyViolationError) as exc_info:
            router.select_node([kvm], reqs)
        assert "allow_linux_kvm=false" in exc_info.value.message

        decision = router.select_node([x86sim, kvm], reqs)
        assert decision.selected_node.node_id == "local-x86sim"
        assert decision.rejected_nodes[0][0] == "local-kvm"


class TestCapabilityFiltering:
    """Verify hard capability, exclusion, and status disqualifiers."""

    def test_status_and_exclusion_filters(self) -> None:
        router = PolicyRouter(PolicyConfig())
        offline = _make_node("node-offline", status=NodeStatus.OFFLINE)
        unsupported = _make_node("node-unsup", status=NodeStatus.UNSUPPORTED)
        excluded = _make_node("node-excl", status=NodeStatus.READY)
        degraded = _make_node("node-deg", status=NodeStatus.DEGRADED)
        reqs = RouteRequirements(step=StepKind.DEV_RUN, exclude_nodes=("node-excl",))

        decision = router.select_node([offline, unsupported, excluded, degraded], reqs)
        assert decision.selected_node.node_id == "node-deg"
        rejected_map = dict(decision.rejected_nodes)
        assert "unavailable" in rejected_map["node-offline"]
        assert "unavailable" in rejected_map["node-unsup"]
        assert "excluded by caller" in rejected_map["node-excl"]

    def test_offline_only_nodes_raise_fabric_error_not_policy_error(self) -> None:
        router = PolicyRouter(PolicyConfig())
        offline_linux = _make_node("offline-linux", status=NodeStatus.OFFLINE)
        with pytest.raises(FabricError) as exc_info:
            router.select_node([offline_linux], RouteRequirements(step=StepKind.SIGN))
        assert not isinstance(exc_info.value, PolicyViolationError)

    def test_empty_nodes_raises_fabric_error(self) -> None:
        router = PolicyRouter(PolicyConfig())
        with pytest.raises(FabricError) as exc_info:
            router.select_node([], RouteRequirements(step=StepKind.DEV_RUN))
        assert not isinstance(exc_info.value, PolicyViolationError)
        assert "no candidate nodes" in exc_info.value.message

    def test_supported_steps_filter(self) -> None:
        router = PolicyRouter(PolicyConfig())
        build_only = _make_node("builder", supported_steps=(StepKind.BUILD,))
        empty_steps = _make_node("broken-runner", supported_steps=())
        test_runner = _make_node("runner", supported_steps=(StepKind.BUILD, StepKind.TEST))
        reqs = RouteRequirements(step=StepKind.TEST)

        ok_build, _, reasons = router.evaluate_node(build_only, reqs)
        assert ok_build is False
        assert "does not support step 'test'" in reasons[0]

        ok_empty, score_empty, empty_reasons = router.evaluate_node(empty_steps, reqs)
        assert ok_empty is False
        assert score_empty == 0
        assert "advertises no supported steps" in empty_reasons[0]

        decision = router.select_node([build_only, empty_steps, test_runner], reqs)
        assert decision.selected_node.node_id == "runner"
        rejected = dict(decision.rejected_nodes)
        assert "does not support step 'test'" in rejected["builder"]
        assert "advertises no supported steps" in rejected["broken-runner"]

    @pytest.mark.parametrize("status", [NodeStatus.READY, NodeStatus.DEGRADED])
    @pytest.mark.parametrize("step", list(StepKind))
    def test_empty_supported_steps_fails_closed_for_all_steps_including_apple_sign(
        self,
        status: NodeStatus,
        step: StepKind,
    ) -> None:
        router = PolicyRouter(PolicyConfig())
        broken_mac = _make_node(
            "broken-mac",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            status=status,
            host_arch="arm64",
            supported_steps=(),
        )
        reqs = RouteRequirements(step=step, platform="ios")

        eligible, score, reasons = router.evaluate_node(broken_mac, reqs)
        assert eligible is False
        assert score == 0
        assert "advertises no supported steps" in reasons[0]

        with pytest.raises(FabricError) as exc_info:
            router.select_node([broken_mac], reqs)
        assert not isinstance(exc_info.value, PolicyViolationError)
        assert "advertises no supported steps" in exc_info.value.message

    def test_degraded_mac_with_no_supported_steps_never_selected_for_sign(self) -> None:
        router = PolicyRouter(PolicyConfig())
        degraded_broken_mac = _make_node(
            "degraded-mac",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            status=NodeStatus.DEGRADED,
            host_arch="arm64",
            supported_steps=(),
        )
        healthy_mac = _make_node(
            "healthy-mac",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            status=NodeStatus.READY,
            host_arch="arm64",
            supported_steps=(StepKind.SIGN, StepKind.ARCHIVE),
        )
        reqs = RouteRequirements(step=StepKind.SIGN, platform="ios")

        with pytest.raises(FabricError) as exc_info:
            router.select_node([degraded_broken_mac], reqs)
        assert "advertises no supported steps" in exc_info.value.message

        decision = router.select_node([degraded_broken_mac, healthy_mac], reqs)
        assert decision.selected_node.node_id == "healthy-mac"
        assert decision.rejected_nodes[0][0] == "degraded-mac"
        assert "advertises no supported steps" in decision.rejected_nodes[0][1]

    def test_platform_runtime_arch_gpu_and_labels_filters(self) -> None:
        router = PolicyRouter(PolicyConfig())
        wrong_platform = _make_node("n-plat", supported_platforms=("watchos",))
        empty_platform = _make_node("n-empty-plat", supported_platforms=())
        wrong_runtime = _make_node("n-rt", supported_runtimes=("iOS-26.0",))
        wrong_arch = _make_node("n-arch", host_arch="x86_64")
        no_gpu = _make_node("n-nogpu", host_arch="arm64", gpu_available=False)
        missing_label = _make_node(
            "n-nolabel",
            host_arch="arm64",
            gpu_available=True,
            labels=("tier:ci",),
        )
        matching = _make_node(
            "n-ok",
            host_arch="arm64",
            gpu_available=True,
            supported_platforms=("ios",),
            supported_runtimes=("iOS-27.2",),
            labels=("tier:ci", "region:us"),
        )
        reqs = RouteRequirements(
            step=StepKind.TEST,
            platform="ios",
            runtime="iOS-27.2",
            required_arch="arm64",
            require_gpu=True,
            required_labels=("tier:ci", "region:us"),
        )

        decision = router.select_node(
            [
                wrong_platform,
                empty_platform,
                wrong_runtime,
                wrong_arch,
                no_gpu,
                missing_label,
                matching,
            ],
            reqs,
        )
        assert decision.selected_node.node_id == "n-ok"
        rejected = dict(decision.rejected_nodes)
        assert "platform 'ios'" in rejected["n-plat"]
        assert "platform 'ios'" in rejected["n-empty-plat"]
        assert "runtime 'iOS-27.2'" in rejected["n-rt"]
        assert "requires 'arm64'" in rejected["n-arch"]
        assert "GPU" in rejected["n-nogpu"]
        assert "region:us" in rejected["n-nolabel"]

    def test_empty_supported_runtimes_fails_closed_when_runtime_requested(self) -> None:
        router = PolicyRouter(PolicyConfig())
        no_runtimes = _make_node("n-no-rt", supported_runtimes=(), cpu_cores=8, memory_gb=16.0)
        matching = _make_node(
            "n-match", supported_runtimes=("iOS 27.2 (24B8117)",), cpu_cores=8, memory_gb=16.0
        )
        reqs_with_rt = RouteRequirements(step=StepKind.TEST, platform="ios", runtime="27.2")
        reqs_no_rt = RouteRequirements(step=StepKind.TEST, platform="ios")

        ok_empty, score_empty, empty_reasons = router.evaluate_node(no_runtimes, reqs_with_rt)
        assert ok_empty is False
        assert score_empty == 0
        assert "advertises no installed runtimes" in empty_reasons[0]

        # Without a requested runtime, an empty supported_runtimes list does not block.
        ok_no_rt, score_no_rt, _ = router.evaluate_node(no_runtimes, reqs_no_rt)
        assert ok_no_rt is True

        # Canonical runtime match receives the +15 scoring bonus.
        ok_match, score_match, match_reasons = router.evaluate_node(matching, reqs_with_rt)
        assert ok_match is True
        assert score_match - score_no_rt == 15
        assert any("runtime match '27.2' (+15)" in r for r in match_reasons)

        with pytest.raises(FabricError) as exc_info:
            router.select_node([no_runtimes], reqs_with_rt)
        assert not isinstance(exc_info.value, PolicyViolationError)
        assert "advertises no installed runtimes" in exc_info.value.message

        decision = router.select_node([no_runtimes, matching], reqs_with_rt)
        assert decision.selected_node.node_id == "n-match"
        assert decision.rejected_nodes[0][0] == "n-no-rt"
        assert "advertises no installed runtimes" in decision.rejected_nodes[0][1]


class TestCanonicalRuntimeMatching:
    """Verify canonical cross-backend runtime matching and platform isolation."""

    def test_empty_advertised_or_blank_requested_returns_false(self) -> None:
        assert runtime_matches("24B8117", ()) is False
        assert runtime_matches("iOS 27.2", []) is False
        assert runtime_matches("", ["iOS 27.2"]) is False
        assert runtime_matches("   ", ["iOS 27.2"]) is False

    @pytest.mark.parametrize(
        ("requested", "advertised", "platform"),
        [
            ("24B8117", ("24B8117",), None),
            ("24b8117", ("24B8117",), "ios"),
            ("24B8117", ("iOS 27.2 (24B8117)",), None),
            ("24B8117", ("iOS 27.2 (24B8117)",), "ios"),
            ("24b8117", ("iOS 27.2 (24B8117)",), "ipados"),
            ("iOS 27.2 (24B8117)", ("24B8117", "iOS 27.2 (24B8117)", "iOS 27.2"), "ios"),
            ("iOS 27.2 (24B8117)", ("iOS 27.2 (24B8117)",), "ios"),
        ],
    )
    def test_build_id_matching(
        self,
        requested: str,
        advertised: tuple[str, ...],
        platform: str | None,
    ) -> None:
        assert runtime_matches(requested, advertised, platform=platform) is True

    @pytest.mark.parametrize(
        ("requested", "advertised", "platform"),
        [
            ("iOS 27.2", ("com.apple.CoreSimulator.SimRuntime.iOS-27-2",), None),
            ("iOS 27.2", ("com.apple.CoreSimulator.SimRuntime.iOS-27-2",), "ios"),
            ("27.2", ("com.apple.CoreSimulator.SimRuntime.iOS-27-2",), "ios"),
            ("27.2", ("com.apple.CoreSimulator.SimRuntime.iOS-27-2",), "ipados"),
            ("iOS 27.2", ("iOS 27.2 (24B8117)",), "ios"),
            ("27.2", ("iOS 27.2 (24B8117)",), "ios"),
            ("iOS-27.2", ("iOS 27.2 (24B8117)",), "ios"),
            ("iOS-27.2", ("com.apple.CoreSimulator.SimRuntime.iOS-27-2",), "ios"),
            ("com.apple.CoreSimulator.SimRuntime.iOS-27-2", ("iOS 27.2 (24B8117)",), "ios"),
            ("com.apple.CoreSimulator.SimRuntime.iOS-27-2", ("iOS 27.2",), "ios"),
            ("visionOS 27.2", ("com.apple.CoreSimulator.SimRuntime.xrOS-27-2",), "visionos"),
            ("27.2", ("com.apple.CoreSimulator.SimRuntime.xrOS-27-2",), "visionos"),
            ("macos26-x64", ("MACOS26-X64",), "macos"),
        ],
    )
    def test_version_and_identifier_canonical_matching(
        self,
        requested: str,
        advertised: tuple[str, ...],
        platform: str | None,
    ) -> None:
        assert runtime_matches(requested, advertised, platform=platform) is True

    @pytest.mark.parametrize(
        ("requested", "advertised", "platform"),
        [
            # Cross-platform rejection for pure versions
            ("27.2", ("watchOS 27.2 (24R5325f)",), "ios"),
            ("27.2", ("com.apple.CoreSimulator.SimRuntime.watchOS-27-2",), "ios"),
            ("27.2", ("tvOS 27.2 (24K5100)",), "ios"),
            ("27.2", ("com.apple.CoreSimulator.SimRuntime.xrOS-27-2",), "ios"),
            # Cross-platform rejection for explicit platform names
            ("iOS 27.2", ("watchOS 27.2 (24R5325f)",), None),
            ("iOS 27.2", ("com.apple.CoreSimulator.SimRuntime.watchOS-27-2",), "ios"),
            ("watchOS 27.2", ("watchOS 27.2 (24R5325f)",), "ios"),
            (
                "com.apple.CoreSimulator.SimRuntime.watchOS-27-2",
                ("com.apple.CoreSimulator.SimRuntime.watchOS-27-2",),
                "ios",
            ),
            # Cross-platform rejection for pure build IDs when advertised platform conflicts
            ("24R5325f", ("watchOS 27.2 (24R5325f)",), "ios"),
            ("24B8117", ("iOS 27.2 (24B8117)",), "watchos"),
            # Build ID fail-closed mismatches
            ("24B8117", ("iOS 27.2",), "ios"),
            ("24B8117", ("com.apple.CoreSimulator.SimRuntime.iOS-27-2",), "ios"),
            ("iOS 27.2 (24B8117)", ("iOS 27.2 (24B9999)",), "ios"),
            ("iOS 27.2 (24B8117)", ("iOS 27.2",), "ios"),
            # Version mismatch & boundary strictness
            ("27.2", ("iOS 27.2.1 (24B8120)",), "ios"),
            ("27.2", ("iOS 27.20 (24B8999)",), "ios"),
            ("iOS 27.2", ("iOS 27.2abc",), "ios"),
            # Non-ASCII digits must never match ASCII [0-9]
            ("iOS \u0662\u0667.\u0662", ("iOS 27.2",), "ios"),
            ("\u0662\u0667.\u0662", ("iOS 27.2",), "ios"),
            # Control chars rejected
            ("iOS\n27.2", ("iOS 27.2",), "ios"),
        ],
    )
    def test_cross_platform_and_negative_rejections(
        self,
        requested: str,
        advertised: tuple[str, ...],
        platform: str | None,
    ) -> None:
        assert runtime_matches(requested, advertised, platform=platform) is False

    def test_conflicting_alias_cannot_invent_a_third_platform(self) -> None:
        advertised = ("iOS 27.2 (24R5325f)", "watchOS 12.2 (24R5325f)", "13.1 (24R5325f)")
        assert not runtime_matches("tvOS 13.1 (24R5325f)", advertised, platform="tvos")
        assert runtime_matches("iOS 27.2 (24R5325f)", advertised, platform="ios")

    def test_runtime_matches_rejects_invalid_argument_types(self) -> None:
        with pytest.raises(FabricError):
            runtime_matches("27.2", "iOS 27.2")  # type: ignore[arg-type]
        with pytest.raises(FabricError):
            runtime_matches(27.2, ("iOS 27.2",))  # type: ignore[arg-type]
        with pytest.raises(FabricError):
            runtime_matches("27.2", ("iOS 27.2",), platform=123)  # type: ignore[arg-type]

    def test_parse_runtime_token_exported_and_parses_formats(self) -> None:
        assert "parse_runtime_token" in router_module.__all__
        assert "ParsedRuntime" in router_module.__all__

        assert parse_runtime_token("iOS 27.2 (24B8117)") == ParsedRuntime(
            normalized="ios 27.2 (24b8117)",
            platform="ios",
            version="27.2",
            build="24b8117",
        )
        assert parse_runtime_token("com.apple.CoreSimulator.SimRuntime.xrOS-27-2") == ParsedRuntime(
            normalized="com.apple.coresimulator.simruntime.xros-27-2",
            platform="visionos",
            version="27.2",
            build=None,
        )
        assert parse_runtime_token("24B8117") == ParsedRuntime(
            normalized="24b8117",
            platform=None,
            version=None,
            build="24b8117",
        )
        assert parse_runtime_token("") is None
        assert parse_runtime_token("   ") is None
        assert parse_runtime_token("iOS\n27.2") is None

        with pytest.raises(FabricError):
            parse_runtime_token(123)  # type: ignore[arg-type]

    def test_runtime_aliases_enforce_platform_and_version_isolation(self) -> None:
        advertised = ("24B8117", "iOS 27.2 (24B8117)", "iOS 27.2")

        # Bare build alias must NOT bypass sibling platform or version metadata.
        assert runtime_matches("24B8117", advertised, platform="watchos") is False
        assert runtime_matches("iOS 26.5 (24B8117)", advertised, platform="ios") is False
        assert runtime_matches("iOS 27.2 (24B9999)", advertised, platform="ios") is False

        # Compatible requests against reconciled alias set must succeed.
        assert runtime_matches("24B8117", advertised, platform="ios") is True
        assert runtime_matches("24B8117", advertised, platform="ipados") is True
        assert runtime_matches("iOS 27.2", advertised, platform="ios") is True
        assert runtime_matches("27.2", advertised, platform="ios") is True
        assert (
            runtime_matches(
                "com.apple.CoreSimulator.SimRuntime.iOS-27-2", advertised, platform="ios"
            )
            is True
        )

        # Unverifiable version against bare build fails closed.
        assert runtime_matches("iOS 26.5 (24B8117)", ("24B8117",), platform="ios") is False
        assert runtime_matches("iOS 27.2 (24B8117)", ("24B8117",), platform="ios") is False

        # Exact string match still respects caller platform isolation.
        assert (
            runtime_matches("watchOS 27.2 (24R5325f)", ("watchOS 27.2 (24R5325f)",), platform="ios")
            is False
        )

        # Bare version alias is also subsumed by richer platform-qualified sibling.
        assert runtime_matches("27.2", ("27.2", "iOS 27.2 (24B8117)"), platform="watchos") is False
        assert runtime_matches("27.2", ("27.2", "iOS 27.2 (24B8117)"), platform="ios") is True

    def test_multi_platform_advertised_aliases_stay_isolated(self) -> None:
        advertised = (
            "24B8117",
            "iOS 27.2 (24B8117)",
            "iOS 27.2",
            "24R5325f",
            "watchOS 27.2 (24R5325f)",
            "watchOS 27.2",
        )
        assert runtime_matches("24B8117", advertised, platform="ios") is True
        assert runtime_matches("24B8117", advertised, platform="ipados") is True
        assert runtime_matches("24B8117", advertised, platform="watchos") is False
        assert runtime_matches("24R5325f", advertised, platform="watchos") is True
        assert runtime_matches("24R5325f", advertised, platform="ios") is False
        assert runtime_matches("iOS 27.2 (24R5325f)", advertised, platform="ios") is False
        assert runtime_matches("watchOS 27.2 (24B8117)", advertised, platform="watchos") is False
        assert runtime_matches("27.2", advertised, platform="tvos") is False

    def test_sibling_reconciliation_does_not_borrow_version_across_platforms(self) -> None:
        # watchOS shares a build token with iOS 27.2, but must NEVER borrow iOS's 27.2 version.
        shared_build_advertised = ("iOS 27.2 (24R5325f)", "watchOS 24R5325f")
        assert (
            runtime_matches("watchOS 27.2 (24R5325f)", shared_build_advertised, platform="watchos")
            is False
        )
        assert runtime_matches("watchOS 27.2", shared_build_advertised, platform="watchos") is False
        assert runtime_matches("27.2", shared_build_advertised, platform="watchos") is False

        # Genuine matches for each platform remain intact.
        assert runtime_matches("watchOS 24R5325f", shared_build_advertised, platform="watchos")
        assert runtime_matches("24R5325f", shared_build_advertised, platform="watchos")
        assert runtime_matches("iOS 27.2 (24R5325f)", shared_build_advertised, platform="ios")
        assert runtime_matches("27.2", shared_build_advertised, platform="ios")

        # Even if a bare build alias or platform-less version+build alias is also present,
        # watchOS must still not borrow iOS's 27.2 version.
        with_bare_aliases = (
            "iOS 27.2 (24R5325f)",
            "watchOS 24R5325f",
            "24R5325f",
            "27.2 (24R5325f)",
        )
        assert (
            runtime_matches("watchOS 27.2 (24R5325f)", with_bare_aliases, platform="watchos")
            is False
        )
        assert runtime_matches("27.2", with_bare_aliases, platform="watchos") is False

        # Unambiguous unqualified build-alias resolution still works when platform is unknown.
        assert runtime_matches("iOS 27.2 (24B8117)", ("iOS 27.2 (24B8117)", "24B8117")) is True
        assert runtime_matches("24B8117", ("iOS 27.2 (24B8117)", "24B8117"), platform="ios") is True
        assert runtime_matches("27.2 (24B8117)", ("27.2 (24B8117)", "24B8117")) is True
        assert runtime_matches("watchOS 12.2 (24R5325f)", ("watchOS 24R5325f", "12.2 (24R5325f)"))

    def test_router_enforces_alias_reconciliation_for_node_selection(self) -> None:
        router = PolicyRouter(PolicyConfig())
        x86sim_node = _make_node(
            "local-x86sim",
            backend=BackendKind.LINUX_X86SIM,
            supported_platforms=("ios", "ipados", "watchos"),
            supported_runtimes=("24B8117", "iOS 27.2 (24B8117)", "iOS 27.2"),
            labels=("local",),
        )

        ok_watch, _, _ = router.evaluate_node(
            x86sim_node,
            RouteRequirements(step=StepKind.DEV_RUN, platform="watchos", runtime="24B8117"),
        )
        assert ok_watch is False

        ok_wrong_ver, _, _ = router.evaluate_node(
            x86sim_node,
            RouteRequirements(step=StepKind.DEV_RUN, platform="ios", runtime="iOS 26.5 (24B8117)"),
        )
        assert ok_wrong_ver is False

        ok_ios, _, _ = router.evaluate_node(
            x86sim_node,
            RouteRequirements(step=StepKind.DEV_RUN, platform="ios", runtime="24B8117"),
        )
        assert ok_ios is True

        ok_ipados, _, _ = router.evaluate_node(
            x86sim_node,
            RouteRequirements(step=StepKind.DEV_RUN, platform="ipados", runtime="24B8117"),
        )
        assert ok_ipados is True

    def test_router_routes_across_linux_build_id_and_mac_runtime_formats(self) -> None:
        router = PolicyRouter(PolicyConfig())
        linux_node = _make_node(
            "local-x86sim",
            backend=BackendKind.LINUX_X86SIM,
            supported_platforms=("ios", "ipados", "watchos"),
            supported_runtimes=("24B8117",),
            labels=("local",),
        )
        mac_node = _make_node(
            "remote-mac",
            backend=BackendKind.MAC_NATIVE,
            host_arch="arm64",
            supported_platforms=("ios", "ipados", "watchos"),
            supported_runtimes=(
                "iOS 27.2 (24B8117)",
                "com.apple.CoreSimulator.SimRuntime.iOS-27-2",
            ),
        )

        # Build ID request matches both Linux x86sim and Mac display name.
        ok_linux, _, _ = router.evaluate_node(
            linux_node, RouteRequirements(step=StepKind.DEV_RUN, platform="ios", runtime="24B8117")
        )
        ok_mac, _, _ = router.evaluate_node(
            mac_node, RouteRequirements(step=StepKind.DEV_RUN, platform="ios", runtime="24B8117")
        )
        assert ok_linux is True
        assert ok_mac is True

        # Version request ("27.2") matches Mac CoreSimulator/display runtime
        # and rejects Linux build-only runtime.
        decision = router.select_node(
            [linux_node, mac_node],
            RouteRequirements(step=StepKind.TEST, platform="ios", runtime="27.2"),
        )
        assert decision.selected_node.node_id == "remote-mac"
        assert decision.rejected_nodes[0][0] == "local-x86sim"
        assert "does not support runtime '27.2'" in decision.rejected_nodes[0][1]

    def test_router_rejects_watchos_runtime_for_ios_platform_request(self) -> None:
        router = PolicyRouter(PolicyConfig())
        watch_only_mac = _make_node(
            "watch-mac",
            backend=BackendKind.MAC_NATIVE,
            host_arch="arm64",
            supported_platforms=("ios", "watchos"),
            supported_runtimes=(
                "watchOS 27.2 (24R5325f)",
                "com.apple.CoreSimulator.SimRuntime.watchOS-27-2",
            ),
        )
        reqs = RouteRequirements(step=StepKind.TEST, platform="ios", runtime="27.2")

        eligible, score, reasons = router.evaluate_node(watch_only_mac, reqs)
        assert eligible is False
        assert score == 0
        assert "does not support runtime '27.2'" in reasons[0]

        with pytest.raises(FabricError) as exc_info:
            router.select_node([watch_only_mac], reqs)
        assert "does not support runtime '27.2'" in exc_info.value.message


class TestDeterministicScoring:
    """Verify preference scoring weights and deterministic tie-breaking."""

    def test_ready_beats_degraded(self) -> None:
        router = PolicyRouter(PolicyConfig())
        degraded = _make_node(
            "a-degraded", status=NodeStatus.DEGRADED, cpu_cores=32, memory_gb=64.0
        )
        ready = _make_node("z-ready", status=NodeStatus.READY, cpu_cores=2, memory_gb=4.0)
        reqs = RouteRequirements(step=StepKind.BUILD)

        decision = router.select_node([degraded, ready], reqs)
        assert decision.selected_node.node_id == "z-ready"

    def test_preferred_backends_rank_weighting_and_floor(self) -> None:
        router = PolicyRouter(PolicyConfig())
        n_sim = _make_node("n-sim", backend=BackendKind.LINUX_X86SIM, cpu_cores=4, memory_gb=8.0)
        n_kvm = _make_node("n-kvm", backend=BackendKind.LINUX_KVM_VM, cpu_cores=4, memory_gb=8.0)
        n_mac = _make_node("n-mac", backend=BackendKind.MAC_NATIVE, cpu_cores=4, memory_gb=8.0)
        n_ext = _make_node(
            "n-ext", backend=BackendKind.EXTERNAL_INTEROP, cpu_cores=4, memory_gb=8.0
        )

        prefs = (
            BackendKind.LINUX_KVM_VM,  # idx 0 -> +60
            BackendKind.MAC_NATIVE,  # idx 1 -> +50
            BackendKind.LINUX_X86SIM,  # idx 2 -> +40
            BackendKind.MAC_TART_VM,  # idx 3 -> +30
            BackendKind.PHYSICAL_IOS,  # idx 4 -> +20
            BackendKind.ANDROID,  # idx 5 -> +10
            BackendKind.EXTERNAL_INTEROP,  # idx 6 -> min +10
        )
        reqs = RouteRequirements(step=StepKind.BUILD, preferred_backends=prefs)

        _, s_kvm, _ = router.evaluate_node(n_kvm, reqs)
        _, s_mac, _ = router.evaluate_node(n_mac, reqs)
        _, s_sim, _ = router.evaluate_node(n_sim, reqs)
        _, s_ext, _ = router.evaluate_node(n_ext, reqs)

        assert s_kvm - s_mac == 10
        assert s_mac - s_sim == 10
        assert s_sim - s_ext == 30  # 40 - 10 (floor)

        decision = router.select_node([n_ext, n_sim, n_mac, n_kvm], reqs)
        assert decision.selected_node.node_id == "n-kvm"

    def test_apple_bonus_on_verify_and_fast_zero_vm_bonus_on_dev_run(self) -> None:
        router = PolicyRouter(PolicyConfig())
        local_sim = _make_node(
            "local-x86sim",
            backend=BackendKind.LINUX_X86SIM,
            cpu_cores=8,
            memory_gb=16.0,
            labels=("local",),
        )
        local_mac = _make_node(
            "local-mac",
            backend=BackendKind.MAC_NATIVE,
            cpu_cores=8,
            memory_gb=16.0,
            labels=("local",),
        )

        # For dev-run, local zero-VM x86sim gets +20 bonus and wins over equal-spec local Mac.
        dev_decision = router.select_node(
            [local_mac, local_sim], RouteRequirements(step=StepKind.DEV_RUN)
        )
        assert dev_decision.selected_node.node_id == "local-x86sim"

        # For verify / xctest, Apple hardware gets +25 bonus and wins over equal-spec Linux x86sim.
        verify_decision = router.select_node(
            [local_sim, local_mac], RouteRequirements(step=StepKind.VERIFY)
        )
        assert verify_decision.selected_node.node_id == "local-mac"

        xctest_decision = router.select_node(
            [local_sim, local_mac], RouteRequirements(step=StepKind.XCTEST)
        )
        assert xctest_decision.selected_node.node_id == "local-mac"

    def test_gpu_and_local_affinity_and_resource_caps(self) -> None:
        router = PolicyRouter(PolicyConfig())
        base = _make_node("b-base", cpu_cores=8, memory_gb=16.0, gpu_available=False, labels=())
        with_gpu = _make_node("c-gpu", cpu_cores=8, memory_gb=16.0, gpu_available=True, labels=())
        with_local = _make_node(
            "d-local", cpu_cores=8, memory_gb=16.0, gpu_available=False, labels=("local",)
        )
        huge_a = _make_node("e-huge", cpu_cores=32, memory_gb=64.0)
        huge_b = _make_node("f-massive", cpu_cores=256, memory_gb=1e12)
        reqs = RouteRequirements(step=StepKind.BUILD)

        _, s_base, _ = router.evaluate_node(base, reqs)
        _, s_gpu, _ = router.evaluate_node(with_gpu, reqs)
        _, s_local, _ = router.evaluate_node(with_local, reqs)
        _, s_huge_a, _ = router.evaluate_node(huge_a, reqs)
        _, s_huge_b, _ = router.evaluate_node(huge_b, reqs)

        assert s_gpu - s_base == 15
        assert s_local - s_base == 10
        assert s_huge_a == 100 + 32 + 16
        assert s_huge_b == s_huge_a  # capped at 32 cores + 64 GB // 4

    def test_lexicographical_tie_breaker_independent_of_input_order(self) -> None:
        router = PolicyRouter(PolicyConfig())
        node_a = _make_node("alpha-node", cpu_cores=8, memory_gb=16.0)
        node_b = _make_node("beta-node", cpu_cores=8, memory_gb=16.0)
        reqs = RouteRequirements(step=StepKind.BUILD)

        d1 = router.select_node([node_b, node_a], reqs)
        d2 = router.select_node([node_a, node_b], reqs)
        assert d1.selected_node.node_id == "alpha-node"
        assert d2.selected_node.node_id == "alpha-node"
        assert d1.score == d2.score

    def test_route_step_convenience_and_artifact_id(self) -> None:
        mac = _make_node("mac-studio", backend=BackendKind.MAC_NATIVE, host_arch="arm64")
        artifact_sha = "a" * 64
        decision = route_step(
            PolicyConfig(),
            [mac],
            RouteRequirements(step=StepKind.SIGN),
            artifact_id=artifact_sha,
        )
        assert decision.selected_node.node_id == "mac-studio"
        assert decision.provenance.artifact_id == artifact_sha


class TestExplainRoute:
    """Verify non-raising explain_route diagnostics for matched and unmatched cases."""

    def test_explain_route_matched(self) -> None:
        router = PolicyRouter(PolicyConfig())
        linux = _make_node("local-x86sim", backend=BackendKind.LINUX_X86SIM, labels=("local",))
        mac = _make_node("mac-mini", backend=BackendKind.MAC_NATIVE, host_arch="arm64")

        result = router.explain_route([linux, mac], RouteRequirements(step=StepKind.SIGN))

        assert result["matched"] is True
        assert result["policy_rule"] == PolicyRule.APPLE_HARDWARE_ONLY.value
        assert result["selected_node_id"] == "mac-mini"
        assert isinstance(result["score"], int)
        assert result["score"] > 0
        assert len(result["reasons"]) >= 1
        assert len(result["rejected_nodes"]) == 1
        assert result["rejected_nodes"][0][0] == "local-x86sim"
        assert result["provenance"]["node_id"] == "mac-mini"
        assert result["provenance"]["compliant"] is True
        assert "error" not in result

    def test_explain_route_unmatched_policy_violation(self) -> None:
        router = PolicyRouter(PolicyConfig())
        linux = _make_node("local-x86sim", backend=BackendKind.LINUX_X86SIM, labels=("local",))

        result = router.explain_route([linux], RouteRequirements(step=StepKind.RELEASE))

        assert result["matched"] is False
        assert result["policy_rule"] == PolicyRule.APPLE_HARDWARE_ONLY.value
        assert result["selected_node_id"] is None
        assert result["score"] == 0
        assert result["reasons"] == []
        assert result["provenance"] is None
        assert result["error_type"] == "PolicyViolationError"
        assert "local-x86sim" in result["error"]
        assert result["hint"] is not None
        assert len(result["rejected_nodes"]) == 1
        assert result["rejected_nodes"][0][0] == "local-x86sim"

    def test_explain_route_unmatched_capability_failure(self) -> None:
        router = PolicyRouter(PolicyConfig())
        node = _make_node("linux-nogpu", gpu_available=False)

        result = router.explain_route(
            [node], RouteRequirements(step=StepKind.DEV_RUN, require_gpu=True)
        )

        assert result["matched"] is False
        assert result["policy_rule"] == PolicyRule.ANY.value
        assert result["selected_node_id"] is None
        assert result["error_type"] == "FabricError"
        assert "GPU" in result["error"]
        assert result["hint"] is not None

    def test_explain_route_denied_step(self) -> None:
        policy = PolicyConfig(step_rules=((StepKind.SWEEP, PolicyRule.DENY),))
        router = PolicyRouter(policy)
        node = _make_node("local-x86sim", labels=("local",))

        result = router.explain_route([node], RouteRequirements(step=StepKind.SWEEP))

        assert result["matched"] is False
        assert result["policy_rule"] == PolicyRule.DENY.value
        assert result["error_type"] == "PolicyViolationError"
        assert "denied" in result["error"]
        assert result["hint"] is not None
        assert len(result["rejected_nodes"]) == 1


class TestAppendProvenanceAudit:
    """Verify hardened JSONL provenance audit log appending."""

    def _sample_record(
        self,
        node_id: str = "mac-mini",
        *,
        step: StepKind = StepKind.SIGN,
        recorded_at: str = "2026-12-13T03:00:00Z",
    ) -> ProvenanceRecord:
        return ProvenanceRecord(
            step=step,
            node_id=node_id,
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            policy_rule_applied=PolicyRule.APPLE_HARDWARE_ONLY,
            compliant=True,
            artifact_id="b" * 64,
            recorded_at=recorded_at,
            host_os="darwin",
            host_arch="arm64",
            engine_version="0.1.0",
            xcode_version="27.2",
        )

    def test_appends_jsonl_with_strict_permissions(self, tmp_path: Path) -> None:
        audit_dir = tmp_path / "nested" / "audit"
        log_path = audit_dir / "provenance.jsonl"

        rec1 = self._sample_record("mac-1")
        rec2 = self._sample_record("mac-2")

        append_provenance_audit(log_path, rec1)
        append_provenance_audit(log_path, rec2)

        assert stat.S_IMODE(audit_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE((tmp_path / "nested").stat().st_mode) == 0o700
        assert stat.S_IMODE(log_path.stat().st_mode) == 0o600

        lines = log_path.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 2
        parsed1 = ProvenanceRecord.from_dict(json.loads(lines[0]))
        parsed2 = ProvenanceRecord.from_dict(json.loads(lines[1]))
        assert parsed1 == rec1
        assert parsed2 == rec2

    def test_tightens_existing_file_mode_to_0600(self, tmp_path: Path) -> None:
        log_path = tmp_path / "provenance.jsonl"
        log_path.write_text("", encoding="utf-8")
        os.chmod(log_path, 0o644)

        append_provenance_audit(log_path, self._sample_record())
        assert stat.S_IMODE(log_path.stat().st_mode) == 0o600

    def test_refuses_symlink_to_existing_file(self, tmp_path: Path) -> None:
        victim = tmp_path / "victim.txt"
        victim.write_text("do-not-touch\n", encoding="utf-8")
        link_path = tmp_path / "audit-link.jsonl"
        link_path.symlink_to(victim)

        with pytest.raises(FabricError) as exc_info:
            append_provenance_audit(link_path, self._sample_record())

        assert "symlink" in exc_info.value.message.lower()
        assert victim.read_text(encoding="utf-8") == "do-not-touch\n"

    def test_refuses_dangling_symlink(self, tmp_path: Path) -> None:
        missing_target = tmp_path / "nonexistent.txt"
        link_path = tmp_path / "dangling-audit.jsonl"
        link_path.symlink_to(missing_target)

        with pytest.raises(FabricError) as exc_info:
            append_provenance_audit(link_path, self._sample_record())

        assert "symlink" in exc_info.value.message.lower()
        assert not missing_target.exists()

    def test_refuses_non_regular_file_and_control_char_path(self, tmp_path: Path) -> None:
        fifo_path = tmp_path / "audit.fifo"
        os.mkfifo(fifo_path)
        with pytest.raises(FabricError):
            append_provenance_audit(fifo_path, self._sample_record())

        dir_path = tmp_path / "audit-dir"
        dir_path.mkdir()
        with pytest.raises(FabricError):
            append_provenance_audit(dir_path, self._sample_record())

        chr_path = tmp_path / "stubbed-chr.jsonl"
        chr_stat = os.stat_result((stat.S_IFCHR | 0o600, 0, 0, 1, 0, 0, 0, 0, 0, 0))
        with (
            patch("simbox.fabric.router.os.fstat", return_value=chr_stat),
            pytest.raises(FabricError, match="not a regular file"),
        ):
            append_provenance_audit(chr_path, self._sample_record())

        with pytest.raises(FabricError):
            append_provenance_audit(Path("bad\x00path.jsonl"), self._sample_record())

    def test_acquires_exclusive_flock_and_fsyncs(self, tmp_path: Path) -> None:
        log_path = tmp_path / "provenance.jsonl"
        flock_ops: list[int] = []
        fsync_calls: list[int] = []

        real_flock = fcntl.flock
        real_fsync = os.fsync

        def spy_flock(fd: int, op: int) -> None:
            flock_ops.append(op)
            real_flock(fd, op)

        def spy_fsync(fd: int) -> None:
            fsync_calls.append(fd)
            real_fsync(fd)

        with (
            patch("simbox.fabric.router.fcntl.flock", side_effect=spy_flock),
            patch("simbox.fabric.router.os.fsync", side_effect=spy_fsync),
        ):
            append_provenance_audit(log_path, self._sample_record())

        assert flock_ops == [fcntl.LOCK_EX, fcntl.LOCK_UN]
        assert len(fsync_calls) >= 1

    def test_retry_after_fsync_failure_does_not_duplicate_record(self, tmp_path: Path) -> None:
        log_path = tmp_path / "provenance.jsonl"
        record = self._sample_record("mac-retry")
        real_fsync = os.fsync
        real_write = os.write
        fsync_attempts = 0
        write_calls = 0

        def flaky_fsync(fd: int) -> None:
            nonlocal fsync_attempts
            fsync_attempts += 1
            if fsync_attempts == 1:
                raise OSError(errno.EIO, "simulated post-write fsync failure")
            real_fsync(fd)

        def spy_write(fd: int, data: bytes | memoryview) -> int:
            nonlocal write_calls
            write_calls += 1
            return real_write(fd, data)

        with (
            patch("simbox.fabric.router.os.fsync", side_effect=flaky_fsync),
            patch("simbox.fabric.router.os.write", side_effect=spy_write),
        ):
            with pytest.raises(FabricError, match="simulated post-write fsync failure"):
                append_provenance_audit(log_path, record)

            writes_after_first = write_calls
            assert writes_after_first >= 1

            # Retry with the exact same record must NOT write a duplicate line,
            # while still completing fsync durability cleanly.
            append_provenance_audit(log_path, record)

        assert write_calls == writes_after_first
        assert fsync_attempts >= 2

        lines = log_path.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 1
        assert ProvenanceRecord.from_dict(json.loads(lines[0])) == record

    def test_distinct_records_all_append_cleanly(self, tmp_path: Path) -> None:
        log_path = tmp_path / "provenance.jsonl"
        rec_base = self._sample_record(
            "mac-1", step=StepKind.SIGN, recorded_at="2026-12-13T03:00:00Z"
        )
        rec_diff_time = self._sample_record(
            "mac-1", step=StepKind.SIGN, recorded_at="2026-12-13T03:00:01Z"
        )
        rec_diff_node = self._sample_record(
            "mac-2", step=StepKind.SIGN, recorded_at="2026-12-13T03:00:00Z"
        )
        rec_diff_step = self._sample_record(
            "mac-1", step=StepKind.ARCHIVE, recorded_at="2026-12-13T03:00:00Z"
        )

        for rec in (rec_base, rec_diff_time, rec_diff_node, rec_diff_step):
            append_provenance_audit(log_path, rec)

        # Re-appending an already persisted record is a no-op while distinct records stay intact.
        append_provenance_audit(log_path, rec_diff_node)

        lines = log_path.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 4
        parsed = [ProvenanceRecord.from_dict(json.loads(line)) for line in lines]
        assert parsed == [rec_base, rec_diff_time, rec_diff_node, rec_diff_step]

    def test_deduplication_streams_across_small_chunks_and_oversized_lines(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        log_path = tmp_path / "provenance.jsonl"
        # Pre-seed an oversized line longer than any target record line.
        log_path.write_text('{"padding":"' + ("x" * 2048) + '"}\n', encoding="utf-8")
        os.chmod(log_path, 0o600)

        monkeypatch.setattr(router_module, "_AUDIT_READ_CHUNK_BYTES", 64)

        rec1 = self._sample_record("mac-chunk-1", recorded_at="2026-12-13T03:01:00Z")
        rec2 = self._sample_record("mac-chunk-2", recorded_at="2026-12-13T03:02:00Z")

        append_provenance_audit(log_path, rec1)
        append_provenance_audit(log_path, rec1)  # exact duplicate across chunk boundaries
        append_provenance_audit(log_path, rec2)

        lines = log_path.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 3
        assert ProvenanceRecord.from_dict(json.loads(lines[1])) == rec1
        assert ProvenanceRecord.from_dict(json.loads(lines[2])) == rec2

    def test_partial_write_failure_truncates_torn_line_before_retry(self, tmp_path: Path) -> None:
        log_path = tmp_path / "provenance.jsonl"
        rec1 = self._sample_record("mac-first", recorded_at="2026-12-13T03:00:00Z")
        rec2 = self._sample_record("mac-second", recorded_at="2026-12-13T03:00:05Z")
        append_provenance_audit(log_path, rec1)
        initial_bytes = log_path.read_bytes()

        real_write = os.write
        call_num = 0

        def partial_then_fail(fd: int, data: bytes | memoryview) -> int:
            nonlocal call_num
            call_num += 1
            if call_num == 1:
                return real_write(fd, bytes(data[:16]))
            raise OSError(errno.ENOSPC, "simulated mid-write disk full")

        with (
            patch("simbox.fabric.router.os.write", side_effect=partial_then_fail),
            pytest.raises(FabricError, match="simulated mid-write disk full"),
        ):
            append_provenance_audit(log_path, rec2)

        # Torn bytes must already be rolled back immediately after FabricError, before retry.
        assert log_path.read_bytes() == initial_bytes

        # Retry succeeds with zero torn bytes and both records intact.
        append_provenance_audit(log_path, rec2)
        lines = log_path.read_text(encoding="utf-8").splitlines()
        assert len(lines) == 2
        assert ProvenanceRecord.from_dict(json.loads(lines[0])) == rec1
        assert ProvenanceRecord.from_dict(json.loads(lines[1])) == rec2

    def test_keyboard_interrupt_mid_write_truncates_and_propagates(self, tmp_path: Path) -> None:
        log_path = tmp_path / "provenance.jsonl"
        rec1 = self._sample_record("mac-first", recorded_at="2026-12-13T03:00:00Z")
        rec2 = self._sample_record("mac-second", recorded_at="2026-12-13T03:00:05Z")
        append_provenance_audit(log_path, rec1)
        initial_bytes = log_path.read_bytes()

        real_write = os.write
        call_num = 0

        def partial_then_interrupt(fd: int, data: bytes | memoryview) -> int:
            nonlocal call_num
            call_num += 1
            if call_num == 1:
                return real_write(fd, bytes(data[:16]))
            raise KeyboardInterrupt("simulated mid-write interrupt")

        with (
            patch("simbox.fabric.router.os.write", side_effect=partial_then_interrupt),
            pytest.raises(KeyboardInterrupt, match="simulated mid-write interrupt"),
        ):
            append_provenance_audit(log_path, rec2)

        # File must be truncated cleanly back to end_offset with zero torn bytes.
        assert log_path.read_bytes() == initial_bytes

        # Subsequent append produces valid JSONL and deduplicates cleanly.
        append_provenance_audit(log_path, rec2)
        append_provenance_audit(log_path, rec2)
        raw = log_path.read_text(encoding="utf-8")
        assert raw.endswith("\n")
        lines = raw.splitlines()
        assert len(lines) == 2
        assert ProvenanceRecord.from_dict(json.loads(lines[0])) == rec1
        assert ProvenanceRecord.from_dict(json.loads(lines[1])) == rec2

    def test_heals_preexisting_unterminated_trailing_fragment_before_appending(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        log_path = tmp_path / "provenance.jsonl"
        rec1 = self._sample_record("mac-existing", recorded_at="2026-12-13T03:00:00Z")
        rec2 = self._sample_record("mac-next", recorded_at="2026-12-13T03:00:05Z")
        append_provenance_audit(log_path, rec1)

        # Simulate a prior SIGKILL/crash leaving an unterminated trailing JSON fragment.
        with log_path.open("ab") as fh:
            fh.write(b'{"step":"boot"')

        monkeypatch.setattr(router_module, "_AUDIT_READ_CHUNK_BYTES", 32)

        events: list[str] = []
        real_flock = fcntl.flock
        real_ftruncate = os.ftruncate

        def spy_flock(fd: int, op: int) -> None:
            events.append("lock" if op == fcntl.LOCK_EX else "unlock")
            real_flock(fd, op)

        def spy_ftruncate(fd: int, length: int) -> None:
            events.append(f"ftruncate:{length}")
            real_ftruncate(fd, length)

        with (
            patch("simbox.fabric.router.fcntl.flock", side_effect=spy_flock),
            patch("simbox.fabric.router.os.ftruncate", side_effect=spy_ftruncate),
        ):
            append_provenance_audit(log_path, rec2)

        assert events[0] == "lock"
        assert events[-1] == "unlock"
        assert any(ev.startswith("ftruncate:") for ev in events[1:-1])

        # Exact-line deduplication must work for both preserved and newly appended records.
        append_provenance_audit(log_path, rec1)
        append_provenance_audit(log_path, rec2)

        raw = log_path.read_text(encoding="utf-8")
        assert raw.endswith("\n")
        lines = raw.splitlines()
        assert len(lines) == 2
        assert ProvenanceRecord.from_dict(json.loads(lines[0])) == rec1
        assert ProvenanceRecord.from_dict(json.loads(lines[1])) == rec2

    def test_heals_file_containing_only_unterminated_fragment(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        log_path = tmp_path / "provenance.jsonl"
        log_path.write_bytes(b'{"step":"boot"')
        os.chmod(log_path, 0o600)

        monkeypatch.setattr(router_module, "_AUDIT_READ_CHUNK_BYTES", 8)

        rec = self._sample_record("mac-only", recorded_at="2026-12-13T03:00:10Z")
        append_provenance_audit(log_path, rec)
        append_provenance_audit(log_path, rec)

        raw = log_path.read_text(encoding="utf-8")
        assert raw.endswith("\n")
        lines = raw.splitlines()
        assert len(lines) == 1
        assert ProvenanceRecord.from_dict(json.loads(lines[0])) == rec


class TestSlice4ARoutingInvariants:
    def test_android_runtime_tokens_match_android_and_stay_isolated_from_ios(self) -> None:
        assert (
            runtime_matches("android-35", ("android-35", "android-34"), platform="android") is True
        )
        assert runtime_matches("android-api-35", ("android-35",), platform="android") is True
        assert runtime_matches("Android API 35", ("android-35",), platform="android") is True
        assert runtime_matches("API 35", ("android-35",), platform="android") is True
        assert runtime_matches("api-35", ("android-35",), platform="android") is True
        assert runtime_matches("35", ("android-35",), platform="android") is True
        assert runtime_matches("35", ("iOS-35",), platform="ios") is False
        assert runtime_matches("35", ("macos-35",), platform="macos") is False
        assert runtime_matches("android-35", ("iOS-35",), platform="android") is False
        assert runtime_matches("android-35", ("android-35",), platform="ios") is False
        assert runtime_matches("ios-27.2", ("android-27.2",), platform="ios") is False

    def test_required_backends_enforces_hard_eligibility(self) -> None:
        router = PolicyRouter(PolicyConfig())
        sim = _make_node(
            "local-mac-native",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            supported_platforms=("ios",),
            supported_steps=(StepKind.BOOT,),
        )
        req = RouteRequirements(
            step=StepKind.BOOT,
            platform="ios",
            required_backends=(BackendKind.PHYSICAL_IOS,),
        )
        with pytest.raises(FabricError, match="physical-ios"):
            router.select_node([sim], req)

    def test_physical_ios_requires_explicit_placement_for_device_steps(self) -> None:
        router = PolicyRouter(PolicyConfig())
        physical = _make_node(
            "local-physical-ios",
            backend=BackendKind.PHYSICAL_IOS,
            provenance=HardwareProvenance.PHYSICAL_DEVICE,
            supported_platforms=("ios",),
            supported_steps=(StepKind.BOOT, StepKind.DEV_RUN, StepKind.VERIFY),
            labels=("local", "physical-ios", "physical-device"),
        )
        # Generic iOS BOOT request must NOT accidentally grab a tethered physical iPhone.
        generic_req = RouteRequirements(step=StepKind.BOOT, platform="ios")
        with pytest.raises(FabricError, match="explicit physical-device placement"):
            router.select_node([physical], generic_req)

        # Explicit backend opt-in succeeds.
        explicit_req = RouteRequirements(
            step=StepKind.BOOT,
            platform="ios",
            required_backends=(BackendKind.PHYSICAL_IOS,),
        )
        decision = router.select_node([physical], explicit_req)
        assert decision.selected_node.node_id == "local-physical-ios"

        # Explicit label opt-in also succeeds.
        label_req = RouteRequirements(
            step=StepKind.VERIFY,
            platform="ios",
            required_labels=("physical-ios",),
        )
        label_decision = router.select_node([physical], label_req)
        assert label_decision.selected_node.node_id == "local-physical-ios"

    def test_android_minor_api_and_exact_package_selectors(self) -> None:
        from simbox.fabric.router import normalize_android_api_level, runtime_matches

        # Minor Android API selectors (36.1 / 36.01 / android-36.1) stay distinct from 36.
        assert normalize_android_api_level("36.1", allow_bare_number=True) == "36.1"
        assert normalize_android_api_level("36.01", allow_bare_number=True) == "36.1"
        assert normalize_android_api_level("36.1", allow_bare_number=False) is None
        assert normalize_android_api_level("android-36.1") == "36.1"
        assert normalize_android_api_level("Android API 36.1") == "36.1"
        assert runtime_matches("36.1", ("android-36.1",), platform="android") is True
        assert runtime_matches("36.01", ("android-36.1",), platform="android") is True
        assert runtime_matches("036.01", ("android-36.1",), platform="android") is True
        assert runtime_matches("android-36.1", ("android-36.1",), platform="android") is True
        assert runtime_matches("36.1", ("android-36",), platform="android") is False
        assert runtime_matches("36.01", ("android-36",), platform="android") is False
        assert runtime_matches("36", ("android-36.1",), platform="android") is False
        # Bare integer and leading-zero minor selectors stay scoped to Android, never iOS.
        assert runtime_matches("36", ("iOS 36.0",), platform="ios") is False
        assert runtime_matches("36", ("android-36",), platform="ios") is False
        assert runtime_matches("27.01", ("iOS 27.1",), platform="ios") is False

        # Exact Android package selectors route only to nodes advertising that exact package.
        pkg = "system-images;android-35;google_apis;x86_64"
        assert runtime_matches(pkg, ("android-35", pkg), platform="android") is True
        assert runtime_matches(pkg, ("android-35",), platform="android") is False
        assert (
            runtime_matches(
                pkg,
                ("android-35", "system-images;android-35;default;x86_64"),
                platform="android",
            )
            is False
        )

        # Non-canonical Android tokens (e.g. hyphenated android-36-1) stay exact opaque tokens
        # on both requested and advertised sides rather than falling into Apple hyphen-to-dot
        # parsing, while CoreSimulator hyphen-to-dot conversion remains intact.
        assert parse_runtime_token("android-36-1") == ParsedRuntime(
            normalized="android-36-1",
            platform="android",
            version=None,
            build=None,
        )
        assert runtime_matches("android-36-1", ("android-36.1",), platform="android") is False
        assert runtime_matches("android-36-1", ("android-36.1",), platform=None) is False
        assert runtime_matches("android-36.1", ("android-36-1",), platform="android") is False
        assert runtime_matches("36.1", ("android-36-1",), platform="android") is False
        assert runtime_matches("android-36-1", ("android-36-1",), platform="android") is True
        assert runtime_matches("android-36-1", ("android-36-1",), platform="ios") is False
        assert runtime_matches("android-36.1", ("36.01",), platform="android") is True
        assert runtime_matches("android-35", ("35",), platform="android") is True
        assert (
            runtime_matches(
                "android-27.2",
                ("27.2", "iOS 27.2 (24B8117)"),
                platform="android",
            )
            is False
        )
        assert (
            runtime_matches(
                "com.apple.CoreSimulator.SimRuntime.iOS-27-2",
                ("iOS 27.2",),
                platform="ios",
            )
            is True
        )

    def test_fresh_tart_host_oci_source_routing(self) -> None:
        from simbox.fabric.router import (
            extract_tart_source_runtimes,
            tart_source_satisfies_runtime,
        )

        fresh_tart = _make_node(
            "local-mac-tart-vm",
            backend=BackendKind.MAC_TART_VM,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            supported_platforms=("macos",),
            supported_runtimes=(
                "macos",
                "macos-13",
                "macos-14",
                "macos-15",
                "macos-26",
                "macos-27",
            ),
            supported_steps=(StepKind.BOOT, StepKind.DEV_RUN),
        )
        assert extract_tart_source_runtimes("registry.example/team/macos-26.2-base:stable") == (
            "macos-26.2",
            "macos-26",
        )
        # Patch versions (e.g. 15.7.1) are captured completely without matching truncated 15.7.
        assert extract_tart_source_runtimes("registry.example/team/macos-15.7.1-base:stable") == (
            "macos-15.7.1",
            "macos-15",
        )
        assert tart_source_satisfies_runtime(
            "registry.example/team/macos-15.7.1-base:stable",
            "macos-15.7.1",
            fresh_tart.supported_runtimes,
        )
        assert not tart_source_satisfies_runtime(
            "registry.example/team/macos-15.7.1-base:stable",
            "macos-15.7",
            fresh_tart.supported_runtimes,
        )
        # Namespace segments must not supply the macOS runtime; only the final image segment counts.
        assert extract_tart_source_runtimes("registry.example/macos-26.2/macos-15-base:stable") == (
            "macos-15",
        )
        assert not tart_source_satisfies_runtime(
            "registry.example/macos-26.2/macos-15-base:stable",
            "macos-26.2",
            fresh_tart.supported_runtimes,
        )
        # Contradictory tag vs repository basename fails closed; compatible refinement succeeds.
        assert extract_tart_source_runtimes("registry.example/team/macos-15-base:macos-26.2") == ()
        assert (
            extract_tart_source_runtimes("registry.example/team/macos-15-base:macos-26.2.stable")
            == ()
        )
        assert not tart_source_satisfies_runtime(
            "registry.example/team/macos-15-base:macos-26.2",
            "macos-26.2",
            fresh_tart.supported_runtimes,
        )
        assert not tart_source_satisfies_runtime(
            "registry.example/team/macos-15-base:macos-26.2",
            "macos-15",
            fresh_tart.supported_runtimes,
        )
        assert not tart_source_satisfies_runtime(
            "registry.example/team/macos-15-base:macos-26.2.stable",
            "macos-15",
            fresh_tart.supported_runtimes,
        )
        # Dot-separated nonnumeric suffix works; truncated numeric prefixes and unreadable
        # macOS version tags reject the entire source rather than falling back to the basename.
        assert extract_tart_source_runtimes("registry.example/team/macos-26.2.stable:latest") == (
            "macos-26.2",
            "macos-26",
        )
        assert extract_tart_source_runtimes(
            "registry.example/team/macos-base:macos-26.2.stable"
        ) == (
            "macos-26.2",
            "macos-26",
        )
        assert extract_tart_source_runtimes(
            "registry.example/team/macos-26-base:macos-26.2.stable"
        ) == (
            "macos-26.2",
            "macos-26",
        )
        assert extract_tart_source_runtimes("registry.example/team/macos-15.7.1.2.3:latest") == ()
        assert (
            extract_tart_source_runtimes("registry.example/team/macos-15-base:macos-26.2.1.2.3")
            == ()
        )
        assert (
            extract_tart_source_runtimes("registry.example/team/macos-15-base:macos-15.7.1.2.3")
            == ()
        )
        assert (
            extract_tart_source_runtimes("registry.example/team/macos-15-base:macos-15.7.100") == ()
        )
        assert extract_tart_source_runtimes("registry.example/team/macos-15-base:macos-v26.2") == ()
        assert extract_tart_source_runtimes("registry.example/team/macos-15-base:macos--26.2") == ()
        assert (
            extract_tart_source_runtimes("registry.example/team/macos-26.2-base:macos-26-3") == ()
        )
        assert (
            extract_tart_source_runtimes("registry.example/team/macos-26.2-base:macos-26_3") == ()
        )
        assert (
            extract_tart_source_runtimes("registry.example/team/macos-26.2-base:macos-26.2-3") == ()
        )
        assert extract_tart_source_runtimes("registry.example/team/macos-base:macos-26.3rc1") == ()
        assert (
            extract_tart_source_runtimes("registry.example/team/macos-15-base:macos-26.3rc1") == ()
        )
        assert extract_tart_source_runtimes("registry.example/team/macos-base:macos-26.3.") == ()
        assert extract_tart_source_runtimes(
            "registry.example/team/macos-base:macos-26.3.stable"
        ) == ("macos-26.3", "macos-26")
        assert extract_tart_source_runtimes("registry.example/team/macos-26.3-base:stable") == (
            "macos-26.3",
            "macos-26",
        )
        assert not tart_source_satisfies_runtime(
            "registry.example/team/macos-base:macos-26.3rc1",
            "macos-26.3",
            fresh_tart.supported_runtimes,
        )
        assert not tart_source_satisfies_runtime(
            "registry.example/team/macos-26.2-base:macos-26-3",
            "macos-26.2",
            fresh_tart.supported_runtimes,
        )
        # Generic "macos" selector agrees with Tart ensure when the OCI source has valid
        # macOS evidence and the host advertises generic "macos", while still rejecting
        # contradictory or unverified sources and hosts not advertising generic "macos".
        assert tart_source_satisfies_runtime(
            "registry.example/team/macos-26.2-base:stable",
            "macos",
            fresh_tart.supported_runtimes,
        )
        assert not tart_source_satisfies_runtime(
            "registry.example/team/macos-26.2-base:stable",
            "macos",
            ("macos-26",),
        )
        assert not tart_source_satisfies_runtime(
            "registry.example/team/macos-15-base:macos-26.2",
            "macos",
            fresh_tart.supported_runtimes,
        )
        assert not tart_source_satisfies_runtime(
            "registry.example/team/custom-image:stable",
            "macos",
            fresh_tart.supported_runtimes,
        )
        assert not tart_source_satisfies_runtime(
            "registry.example/team/macos-15-base:macos-26.2.1.2.3",
            "macos-15",
            fresh_tart.supported_runtimes,
        )
        assert extract_tart_source_runtimes("registry.example/team/macos-15-base:tahoe") == ()
        assert extract_tart_source_runtimes("registry.example/team/macos-26-base:macos-26.2") == (
            "macos-26.2",
            "macos-26",
        )
        assert tart_source_satisfies_runtime(
            "registry.example/team/macos-26.2-base:stable",
            "macos-26.2",
            fresh_tart.supported_runtimes,
        )
        assert not tart_source_satisfies_runtime(
            "registry.example/team/macos-15-base:stable",
            "macos-26.2",
            fresh_tart.supported_runtimes,
        )
        assert not tart_source_satisfies_runtime(
            "ghcr.io/cirruslabs/macos-tahoe-base:latest",
            "macos-26.2",
            fresh_tart.supported_runtimes,
        )
        tart_router = PolicyRouter(PolicyConfig())
        tart_decision = tart_router.select_node(
            [fresh_tart],
            RouteRequirements(
                step=StepKind.BOOT,
                platform="macos",
                runtime="macos-26.2",
                required_backends=(BackendKind.MAC_TART_VM,),
                source_preset="registry.example/team/macos-26.2-base:stable",
            ),
        )
        assert tart_decision.selected_node.node_id == "local-mac-tart-vm"
        with pytest.raises(FabricError, match="does not support runtime"):
            tart_router.select_node(
                [fresh_tart],
                RouteRequirements(
                    step=StepKind.BOOT,
                    platform="macos",
                    runtime="macos-26.2",
                    required_backends=(BackendKind.MAC_TART_VM,),
                    source_preset="registry.example/team/macos-15-base:stable",
                ),
            )

    def test_unknown_memory_scoring_distinct_from_one_gib(self) -> None:
        # Unknown host memory (memory_gb=0.0) scores 0 bonus points and reports mem=unknown.
        router = PolicyRouter(PolicyConfig())
        unknown_mem = _make_node(
            "a-unknown-mem",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            cpu_cores=4,
            memory_gb=0.0,
        )
        one_gib_mem = _make_node(
            "b-one-gib",
            backend=BackendKind.MAC_NATIVE,
            provenance=HardwareProvenance.APPLE_HARDWARE,
            cpu_cores=4,
            memory_gb=1.0,
        )
        decision = router.select_node([unknown_mem], RouteRequirements(step=StepKind.BUILD))
        assert any("mem=unknown" in r for r in decision.reasons)
        decision_one = router.select_node([one_gib_mem], RouteRequirements(step=StepKind.BUILD))
        assert any("mem=1.0GB" in r for r in decision_one.reasons)


def test_audit_appends_avoid_rescans_and_notice_rewrites(tmp_path: Path) -> None:
    log = tmp_path / "audit.jsonl"
    records = [TestAppendProvenanceAudit()._sample_record(f"node-{i}") for i in range(40)]
    with patch.object(router_module.os, "read", wraps=os.read) as read:
        for record in records:
            append_provenance_audit(log, record)
        assert all(call.args[1] == 1 for call in read.call_args_list)
    lines = log.read_bytes().splitlines(keepends=True)
    log.write_bytes(lines[0])
    append_provenance_audit(log, records[-1])
    append_provenance_audit(log, records[0])
    assert log.read_bytes() == lines[0] + lines[-1]


def test_runtime_reconciliation_uses_linear_alias_lookups(monkeypatch: pytest.MonkeyPatch) -> None:
    comparisons = 0

    class Counted(str):
        __hash__ = str.__hash__

        def __eq__(self, other: object) -> bool:
            nonlocal comparisons
            comparisons += 1
            return super().__eq__(other)

        def __ne__(self, other: object) -> bool:
            return not self == other

    aliases = {}
    for i in range(200):
        for platform in ("ios", None):
            token = f"{platform}-{i}"
            aliases[token] = router_module.ParsedRuntime(
                token, platform, Counted(str(i)), Counted(f"B{i}")
            )
    monkeypatch.setattr(router_module, "parse_runtime_token", aliases.get)
    records = router_module._reconcile_advertised_runtimes(tuple(aliases))
    assert len(records) == 200 and all(rec.platform == "ios" for rec in records)
    assert comparisons < 20 * len(aliases)
