"""Host-isolated unit tests for Simbox fabric driver factory and declarative topology."""

from __future__ import annotations

import errno
import json
import linecache
import os
import stat
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest

from simbox.errors import FabricError, PolicyViolationError
from simbox.fabric import topology as topology_mod
from simbox.fabric.drivers import (
    AndroidDriver,
    LinuxKvmVmDriver,
    LinuxX86SimDriver,
    MacNativeDriver,
    MacTartVmDriver,
    PhysicalIosDriver,
    build_default_registry,
)
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeSpec,
    NodeStatus,
    PolicyConfig,
    PolicyRule,
    RouteRequirements,
    SimboxProjectSpec,
    StepKind,
)
from simbox.fabric.protocol import DriverRegistry, SimboxDriver
from simbox.fabric.router import PolicyRouter
from simbox.fabric.topology import (
    PROVENANCE_LOG_FILENAME,
    TOPOLOGY_LOCK_FILENAME,
    TOPOLOGY_STATE_FILENAME,
    TOPOLOGY_STATE_SCHEMA_VERSION,
    apply_topology,
    collect_node_manifests,
    load_topology_state,
    plan_topology,
    teardown_topology,
)
from simbox.paths import SimboxPaths


class _FakeDriver:
    """In-memory fake SimboxDriver for deterministic, host-isolated topology tests."""

    def __init__(
        self,
        backend: BackendKind,
        provenance: HardwareProvenance,
        *,
        node_id: str | None = None,
        status: NodeStatus = NodeStatus.READY,
        host_os: str = "linux",
        host_arch: str = "x86_64",
        supported_platforms: tuple[str, ...] = ("ios", "watchos", "ipados", "macos"),
        supported_runtimes: tuple[str, ...] = (),
        supported_steps: tuple[StepKind, ...] = (
            StepKind.BOOT,
            StepKind.DEV_RUN,
            StepKind.TEST,
            StepKind.VERIFY,
        ),
        labels: tuple[str, ...] = ("local",),
        fail_ensure_devices: set[str] | None = None,
        fail_boot_devices: set[str] | None = None,
        raise_boot_devices: dict[str, BaseException] | None = None,
        fail_stop_devices: set[str] | None = None,
        fail_pair: bool = False,
        ensure_data_by_device: dict[str, dict[str, Any]] | None = None,
        boot_data_by_device: dict[str, dict[str, Any]] | None = None,
        result_node_id_override: str | None = None,
        probe_error: Exception | None = None,
        probe_barrier: threading.Barrier | None = None,
    ) -> None:
        self._backend = backend
        self._provenance = provenance
        self._node_id = node_id or f"local-{backend.value}"
        self._status = status
        self._host_os = host_os
        self._host_arch = host_arch
        self._supported_platforms = supported_platforms
        self._supported_runtimes = supported_runtimes
        self._supported_steps = supported_steps
        self._labels = labels
        self._fail_ensure = fail_ensure_devices or set()
        self._fail_boot = fail_boot_devices or set()
        self._raise_boot = raise_boot_devices or {}
        self._fail_stop = fail_stop_devices or set()
        self._fail_pair = fail_pair
        self._ensure_data_by_device = ensure_data_by_device or {}
        self._boot_data_by_device = boot_data_by_device or {}
        self._result_node_id_override = result_node_id_override
        self._probe_error = probe_error
        self._probe_barrier = probe_barrier
        self.calls: list[tuple[str, Any]] = []
        self.stop_calls: list[tuple[str, bool | None, bool, bool]] = []

    @property
    def _effective_result_node_id(self) -> str:
        return self._result_node_id_override or self._node_id

    @property
    def backend(self) -> BackendKind:
        return self._backend

    @property
    def provenance(self) -> HardwareProvenance:
        return self._provenance

    def probe_capabilities(
        self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
    ) -> NodeCapabilityManifest:
        self.calls.append(("probe_capabilities", node_id or self._node_id))
        if self._probe_barrier is not None:
            self._probe_barrier.wait()
        if self._probe_error is not None:
            raise self._probe_error
        return NodeCapabilityManifest(
            node_id=node_id or self._node_id,
            backend=self._backend,
            provenance=self._provenance,
            status=self._status,
            host_os=self._host_os,
            host_arch=self._host_arch,
            cpu_cores=8,
            memory_gb=32.0,
            gpu_available=True,
            supported_platforms=self._supported_platforms,
            supported_runtimes=self._supported_runtimes,
            supported_steps=self._supported_steps,
            labels=tuple(dict.fromkeys([*self._labels, *labels])),
            probed_at="2026-01-01T00:00:00Z",
        )

    def list_devices(self) -> list[dict[str, Any]]:
        self.calls.append(("list_devices", None))
        return []

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        self.calls.append(("ensure_device", (spec.name, dry_run)))
        extra_data = dict(self._ensure_data_by_device.get(spec.name, {}))
        if spec.name in self._fail_ensure:
            return DriverActionResult(
                ok=False,
                backend=self._backend,
                node_id=self._effective_result_node_id,
                action="ensure-device",
                device=spec.name,
                detail=f"simulated ensure failure for {spec.name}",
                data=extra_data,
            )
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._effective_result_node_id,
            action="ensure-device",
            device=spec.name,
            detail=f"ensured {spec.name}",
            data={"dry_run": dry_run, **extra_data},
        )

    def boot_device(
        self, device_name: str, *, preset: str | None = None, dry_run: bool = False
    ) -> DriverActionResult:
        self.calls.append(("boot_device", (device_name, preset, dry_run)))
        if device_name in self._raise_boot:
            raise self._raise_boot[device_name]
        extra_data = dict(self._boot_data_by_device.get(device_name, {}))
        if device_name in self._fail_boot:
            return DriverActionResult(
                ok=False,
                backend=self._backend,
                node_id=self._effective_result_node_id,
                action="boot-device",
                device=device_name,
                detail=f"simulated boot failure for {device_name}",
                data=extra_data,
            )
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._effective_result_node_id,
            action="boot-device",
            device=device_name,
            detail=f"booted {device_name}",
            data={"preset": preset, "dry_run": dry_run, **extra_data},
        )

    def stop_device(
        self,
        device_name: str,
        *,
        by_uuid: bool | None = None,
        allow_ambiguous_cli: bool = True,
        dry_run: bool = False,
    ) -> DriverActionResult:
        self.calls.append(("stop_device", (device_name, dry_run)))
        self.stop_calls.append((device_name, by_uuid, allow_ambiguous_cli, dry_run))
        if device_name in self._fail_stop:
            return DriverActionResult(
                ok=False,
                backend=self._backend,
                node_id=self._effective_result_node_id,
                action="stop-device",
                device=device_name,
                detail=f"simulated stop failure for {device_name}",
            )
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._effective_result_node_id,
            action="stop-device",
            device=device_name,
            detail=f"stopped {device_name}",
            data={"dry_run": dry_run},
        )

    def pair_devices(
        self, watch_device: str, phone_device: str, *, dry_run: bool = False
    ) -> DriverActionResult:
        self.calls.append(("pair_devices", (watch_device, phone_device, dry_run)))
        if self._fail_pair:
            return DriverActionResult(
                ok=False,
                backend=self._backend,
                node_id=self._effective_result_node_id,
                action="pair",
                device=watch_device,
                detail=f"simulated pair failure for {watch_device} <-> {phone_device}",
                data={"watch": watch_device, "phone": phone_device, "dry_run": dry_run},
            )
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._effective_result_node_id,
            action="pair",
            device=watch_device,
            detail=f"paired {watch_device} with {phone_device}",
            data={"watch": watch_device, "phone": phone_device, "dry_run": dry_run},
        )

    def install_app(
        self, device_name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult:
        self.calls.append(("install_app", (device_name, str(app_path), timeout)))
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="install-app",
            device=device_name,
        )

    def launch_app(
        self,
        device_name: str,
        bundle_id: str,
        *,
        args: tuple[str, ...] = (),
        timeout: float = 60.0,
    ) -> DriverActionResult:
        self.calls.append(("launch_app", (device_name, bundle_id, args, timeout)))
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="launch-app",
            device=device_name,
        )

    def screenshot(
        self, device_name: str, output_path: Path, *, timeout: float = 30.0
    ) -> DriverActionResult:
        self.calls.append(("screenshot", (device_name, str(output_path), timeout)))
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=self._node_id,
            action="screenshot",
            device=device_name,
        )


class _FakeDriverNoPairing:
    """SimboxDriver stub that intentionally does NOT implement pair_devices()."""

    def __init__(self, inner: _FakeDriver) -> None:
        self._inner = inner

    @property
    def backend(self) -> BackendKind:
        return self._inner.backend

    @property
    def provenance(self) -> HardwareProvenance:
        return self._inner.provenance

    @property
    def calls(self) -> list[tuple[str, Any]]:
        return self._inner.calls

    def probe_capabilities(
        self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
    ) -> NodeCapabilityManifest:
        return self._inner.probe_capabilities(node_id=node_id, labels=labels)

    def list_devices(self) -> list[dict[str, Any]]:
        return self._inner.list_devices()

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        return self._inner.ensure_device(spec, dry_run=dry_run)

    def boot_device(
        self, device_name: str, *, preset: str | None = None, dry_run: bool = False
    ) -> DriverActionResult:
        return self._inner.boot_device(device_name, preset=preset, dry_run=dry_run)

    def stop_device(
        self,
        device_name: str,
        *,
        by_uuid: bool | None = None,
        allow_ambiguous_cli: bool = True,
        dry_run: bool = False,
    ) -> DriverActionResult:
        return self._inner.stop_device(
            device_name,
            by_uuid=by_uuid,
            allow_ambiguous_cli=allow_ambiguous_cli,
            dry_run=dry_run,
        )

    def install_app(
        self, device_name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult:
        return self._inner.install_app(device_name, app_path, timeout=timeout)

    def launch_app(
        self,
        device_name: str,
        bundle_id: str,
        *,
        args: tuple[str, ...] = (),
        timeout: float = 60.0,
    ) -> DriverActionResult:
        return self._inner.launch_app(device_name, bundle_id, args=args, timeout=timeout)

    def screenshot(
        self, device_name: str, output_path: Path, *, timeout: float = 30.0
    ) -> DriverActionResult:
        return self._inner.screenshot(device_name, output_path, timeout=timeout)


def _make_manifest(
    node_id: str,
    backend: BackendKind,
    provenance: HardwareProvenance,
    *,
    status: NodeStatus = NodeStatus.READY,
    host_os: str = "linux",
    host_arch: str = "x86_64",
    platforms: tuple[str, ...] = ("ios", "watchos", "ipados", "macos"),
    runtimes: tuple[str, ...] = (),
    labels: tuple[str, ...] = ("local",),
) -> NodeCapabilityManifest:
    return NodeCapabilityManifest(
        node_id=node_id,
        backend=backend,
        provenance=provenance,
        status=status,
        host_os=host_os,
        host_arch=host_arch,
        cpu_cores=8,
        memory_gb=32.0,
        gpu_available=True,
        supported_platforms=platforms,
        supported_runtimes=runtimes,
        supported_steps=(StepKind.BOOT, StepKind.DEV_RUN, StepKind.TEST, StepKind.VERIFY),
        labels=labels,
        probed_at="2026-01-01T00:00:00Z",
    )


def _make_paths(tmp_path: Path) -> SimboxPaths:
    return SimboxPaths(home=tmp_path / "simbox-home")


class TestBuildDefaultRegistry:
    def test_registers_all_builtin_drivers(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        registry = build_default_registry(paths)

        assert registry.backends() == (
            BackendKind.LINUX_X86SIM,
            BackendKind.LINUX_KVM_VM,
            BackendKind.MAC_NATIVE,
            BackendKind.ANDROID,
            BackendKind.PHYSICAL_IOS,
            BackendKind.MAC_TART_VM,
        )
        assert isinstance(registry.get(BackendKind.LINUX_X86SIM), LinuxX86SimDriver)
        assert isinstance(registry.get(BackendKind.LINUX_KVM_VM), LinuxKvmVmDriver)
        assert isinstance(registry.get(BackendKind.MAC_NATIVE), MacNativeDriver)
        assert isinstance(registry.get(BackendKind.ANDROID), AndroidDriver)
        assert isinstance(registry.get(BackendKind.PHYSICAL_IOS), PhysicalIosDriver)
        assert isinstance(registry.get(BackendKind.MAC_TART_VM), MacTartVmDriver)
        for driver in registry.all_drivers():
            assert isinstance(driver, SimboxDriver)

    def test_default_paths_and_invalid_paths_rejected(self) -> None:
        registry = build_default_registry()
        assert len(registry.backends()) == 6

        with pytest.raises(FabricError, match="SimboxPaths"):
            build_default_registry("/not/a/simbox-paths")  # type: ignore[arg-type]

    def test_probe_all_parallel_preserves_order_and_isolates_timeout(self) -> None:
        import time as _time

        gate = threading.Event()
        seen_deadlines: list[float | None] = []

        class _FastDeadlineDriver(_FakeDriver):
            def probe_capabilities(
                self,
                *,
                node_id: str | None = None,
                labels: tuple[str, ...] = (),
                deadline: float | None = None,
            ) -> NodeCapabilityManifest:
                seen_deadlines.append(deadline)
                return super().probe_capabilities(node_id=node_id, labels=labels)

        class _SlowDriver(_FakeDriver):
            @property
            def node_id(self) -> str:
                return self._node_id

            def probe_capabilities(
                self,
                *,
                node_id: str | None = None,
                labels: tuple[str, ...] = (),
                deadline: float | None = None,
            ) -> NodeCapabilityManifest:
                gate.wait(timeout=2.0)
                return super().probe_capabilities(node_id=node_id, labels=labels)

        reg = DriverRegistry()
        reg.register(
            _FastDeadlineDriver(
                BackendKind.LINUX_X86SIM,
                HardwareProvenance.LINUX_EMULATED,
                node_id="fast-node",
            )
        )
        reg.register(
            _SlowDriver(
                BackendKind.ANDROID,
                HardwareProvenance.ANDROID_HOST,
                node_id="slow-android",
            )
        )
        try:
            started = _time.monotonic()
            manifests = reg.probe_all(timeout=0.15)
            elapsed = _time.monotonic() - started
        finally:
            gate.set()

        assert elapsed < 1.5
        assert [m.node_id for m in manifests] == ["fast-node", "slow-android"]
        assert manifests[0].status is NodeStatus.READY
        assert manifests[1].status is NodeStatus.OFFLINE
        assert any("timed out" in w.lower() for w in manifests[1].warnings)
        assert seen_deadlines and seen_deadlines[0] is not None

    def test_physical_ios_device_spec_never_silently_falls_back_to_simulator(self) -> None:
        spec = SimboxProjectSpec(
            project_name="physical-pin",
            devices=(
                DeviceSpec(
                    name="lab-iphone",
                    platform="ios",
                    preset="iPhone-16-Pro",
                    backend=BackendKind.PHYSICAL_IOS,
                ),
            ),
        )
        sim_only = _make_manifest(
            "local-mac-native",
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            platforms=("ios",),
        )
        with pytest.raises(FabricError, match="physical-ios"):
            plan_topology(spec, nodes=[sim_only], action="up")


class TestCollectNodeManifests:
    def test_merges_local_configured_remote_and_extra_nodes_with_precedence(self) -> None:
        registry = DriverRegistry()
        registry.register(
            _FakeDriver(
                BackendKind.LINUX_X86SIM,
                HardwareProvenance.LINUX_EMULATED,
                node_id="local-linux-x86sim",
                labels=("local", "gpu"),
            )
        )
        registry.register(
            _FakeDriver(
                BackendKind.LINUX_KVM_VM,
                HardwareProvenance.LINUX_KVM,
                node_id="local-linux-kvm-vm",
                labels=("local", "kvm"),
            )
        )

        spec = SimboxProjectSpec(
            project_name="demo",
            nodes=(
                # Same ID as local driver -> merged without duplication
                NodeSpec(
                    name="local-linux-x86sim",
                    backend=BackendKind.LINUX_X86SIM,
                    labels=("fast-loop",),
                    enabled=True,
                ),
                # Remote enabled Mac node -> READY + APPLE_HARDWARE
                NodeSpec(
                    name="mac-studio",
                    backend=BackendKind.MAC_NATIVE,
                    ssh_host="mac-studio.local",
                    labels=("apple-silicon", "signing"),
                    enabled=True,
                ),
                # Remote disabled node -> OFFLINE
                NodeSpec(
                    name="old-mac",
                    backend=BackendKind.MAC_TART_VM,
                    endpoint="https://old-mac.internal:9443",
                    labels=("ci",),
                    enabled=False,
                ),
            ),
        )

        override_mac = _make_manifest(
            "mac-studio",
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            labels=("apple-silicon", "probed-live"),
        )
        brand_new_extra = _make_manifest(
            "usb-iphone",
            BackendKind.PHYSICAL_IOS,
            HardwareProvenance.PHYSICAL_DEVICE,
            host_os="ios",
            host_arch="arm64",
            labels=("usb",),
        )

        manifests = collect_node_manifests(
            spec,
            registry,
            extra_nodes=(override_mac, brand_new_extra),
        )

        ids = [m.node_id for m in manifests]
        assert ids == [
            "local-linux-x86sim",
            "local-linux-kvm-vm",
            "mac-studio",
            "old-mac",
            "usb-iphone",
        ]
        assert len(ids) == len(set(ids))

        by_id = {m.node_id: m for m in manifests}
        assert "fast-loop" in by_id["local-linux-x86sim"].labels
        assert "gpu" in by_id["local-linux-x86sim"].labels
        assert by_id["local-linux-x86sim"].cpu_cores == 8

        # extra_nodes overrode mac-studio while preserving remote and configured spec labels
        assert by_id["mac-studio"].status is NodeStatus.READY
        assert by_id["mac-studio"].cpu_cores == override_mac.cpu_cores
        assert "probed-live" in by_id["mac-studio"].labels
        assert "signing" in by_id["mac-studio"].labels
        assert "remote" in by_id["mac-studio"].labels
        assert "local" not in by_id["mac-studio"].labels

        # disabled configured node is OFFLINE with Apple hardware provenance
        assert by_id["old-mac"].status is NodeStatus.OFFLINE
        assert by_id["old-mac"].provenance is HardwareProvenance.APPLE_HARDWARE
        assert "remote" in by_id["old-mac"].labels
        assert by_id["old-mac"].warnings

        assert by_id["usb-iphone"] is brand_new_extra

    def test_configured_remote_node_remains_offline_until_probed_and_cannot_route(self) -> None:
        registry = DriverRegistry()
        spec = SimboxProjectSpec(
            project_name="remote-mac-demo",
            nodes=(
                NodeSpec(
                    name="office-mac",
                    backend=BackendKind.MAC_NATIVE,
                    ssh_host="10.0.0.5",
                    labels=("apple-silicon", "signing"),
                    enabled=True,
                ),
            ),
        )

        manifests = collect_node_manifests(spec, registry)
        assert len(manifests) == 1
        mac = manifests[0]
        assert mac.node_id == "office-mac"
        assert mac.backend is BackendKind.MAC_NATIVE
        assert mac.provenance is HardwareProvenance.APPLE_HARDWARE
        assert mac.status is NodeStatus.OFFLINE
        assert mac.host_os == "darwin"
        assert mac.supported_platforms == ()
        assert mac.supported_steps == ()
        assert "apple-silicon" in mac.labels
        assert "remote" in mac.labels
        assert any("not been probed" in w for w in mac.warnings)

        # Unprobed configured nodes must NOT be selected for signing or execution.
        router = PolicyRouter(spec.policy)
        with pytest.raises((FabricError, PolicyViolationError)):
            router.select_node(manifests, RouteRequirements(step=StepKind.SIGN, platform="ios"))
        with pytest.raises(FabricError):
            router.select_node(manifests, RouteRequirements(step=StepKind.BOOT, platform="ios"))

    def test_parallel_probing_preserves_deterministic_registration_order(self) -> None:
        # A 3-party barrier only completes if all 3 drivers probe concurrently.
        barrier = threading.Barrier(3, timeout=3.0)
        registry = DriverRegistry()
        registry.register(
            _FakeDriver(
                BackendKind.MAC_NATIVE,
                HardwareProvenance.APPLE_HARDWARE,
                node_id="local-mac-native",
                host_os="darwin",
                host_arch="arm64",
                probe_barrier=barrier,
            )
        )
        registry.register(
            _FakeDriver(
                BackendKind.LINUX_X86SIM,
                HardwareProvenance.LINUX_EMULATED,
                node_id="local-linux-x86sim",
                probe_barrier=barrier,
            )
        )
        registry.register(
            _FakeDriver(
                BackendKind.LINUX_KVM_VM,
                HardwareProvenance.LINUX_KVM,
                node_id="local-linux-kvm-vm",
                probe_barrier=barrier,
            )
        )

        spec = SimboxProjectSpec(project_name="parallel-test")
        manifests = collect_node_manifests(spec, registry)
        assert [m.node_id for m in manifests] == [
            "local-mac-native",
            "local-linux-x86sim",
            "local-linux-kvm-vm",
        ]

    def test_parallel_probing_isolates_driver_probe_errors(self) -> None:
        registry = DriverRegistry()
        registry.register(
            _FakeDriver(
                BackendKind.LINUX_X86SIM,
                HardwareProvenance.LINUX_EMULATED,
                probe_error=FabricError("x86sim probe crashed"),
            )
        )
        registry.register(
            _FakeDriver(
                BackendKind.MAC_NATIVE,
                HardwareProvenance.APPLE_HARDWARE,
                probe_error=OSError(errno.ENOSYS, "not supported"),
            )
        )

        spec = SimboxProjectSpec(project_name="probe-errors")
        manifests = collect_node_manifests(spec, registry)
        assert len(manifests) == 2
        assert manifests[0].status is NodeStatus.OFFLINE
        assert "x86sim probe crashed" in manifests[0].warnings[0]
        assert manifests[1].status is NodeStatus.UNSUPPORTED


class TestPlanTopology:
    def test_up_plans_boots_and_pair_after_both_devices(self) -> None:
        linux_node = _make_manifest(
            "local-linux-x86sim",
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )
        # Declare watch BEFORE iphone to verify "pair" still appears after both boots.
        spec = SimboxProjectSpec(
            project_name="watch-companion",
            devices=(
                DeviceSpec(
                    name="watch11",
                    platform="watchos",
                    preset="apple-watch-series-11",
                    paired_with="iphone18",
                ),
                DeviceSpec(
                    name="iphone18",
                    platform="ios",
                    preset="iphone-18-pro",
                ),
            ),
        )

        plan = plan_topology(spec, nodes=(linux_node,), action="up")
        assert plan.project_name == "watch-companion"
        assert [(a.action, a.device_name, a.node_id) for a in plan.actions] == [
            ("boot", "watch11", "local-linux-x86sim"),
            ("boot", "iphone18", "local-linux-x86sim"),
            ("pair", "watch11", "local-linux-x86sim"),
        ]
        assert len(plan.routes) == 2
        assert all(r.selected_node.node_id == "local-linux-x86sim" for r in plan.routes)
        # Non-fatal warning from validate_project_spec because no Apple node is declared in spec
        assert any("Apple-hardware-only" in w for w in plan.warnings)

    def test_policy_violation_propagates_when_no_apple_node_for_strict_policy(self) -> None:
        linux_node = _make_manifest(
            "local-linux-x86sim",
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )
        spec = SimboxProjectSpec(
            project_name="strict-apple",
            policy=PolicyConfig(default_rule=PolicyRule.APPLE_HARDWARE_ONLY),
            devices=(
                DeviceSpec(
                    name="iphone18",
                    platform="ios",
                    preset="iphone-18-pro",
                ),
            ),
        )

        with pytest.raises(PolicyViolationError, match="apple-hardware-only"):
            plan_topology(spec, nodes=(linux_node,), action="up")

    def test_strict_apple_policy_routes_to_apple_node_when_available(self) -> None:
        linux_node = _make_manifest(
            "local-linux-x86sim",
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )
        mac_node = _make_manifest(
            "mac-studio",
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            labels=("apple-silicon",),
        )
        spec = SimboxProjectSpec(
            project_name="strict-apple",
            policy=PolicyConfig(default_rule=PolicyRule.APPLE_HARDWARE_ONLY),
            devices=(
                DeviceSpec(
                    name="iphone18",
                    platform="ios",
                    preset="iphone-18-pro",
                ),
            ),
        )

        plan = plan_topology(spec, nodes=(linux_node, mac_node), action="up")
        assert len(plan.actions) == 1
        assert plan.actions[0].node_id == "mac-studio"
        assert plan.actions[0].backend is BackendKind.MAC_NATIVE
        assert plan.routes[0].provenance.provenance is HardwareProvenance.APPLE_HARDWARE

    def test_down_emits_stop_actions_in_reverse_device_order(self) -> None:
        linux_node = _make_manifest(
            "local-linux-x86sim",
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )
        spec = SimboxProjectSpec(
            project_name="teardown-order",
            devices=(
                DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(
                    name="watch11",
                    platform="watchos",
                    preset="apple-watch-series-11",
                    paired_with="iphone18",
                ),
            ),
        )

        plan = plan_topology(spec, nodes=(linux_node,), action="down")
        assert [(a.action, a.device_name, a.node_id) for a in plan.actions] == [
            ("stop", "watch11", "local-linux-x86sim"),
            ("stop", "iphone18", "local-linux-x86sim"),
        ]
        assert len(plan.routes) == 2

    def test_unknown_action_raises_fabric_error(self) -> None:
        spec = SimboxProjectSpec(project_name="bad-action")
        with pytest.raises(FabricError, match="Unsupported topology action"):
            plan_topology(spec, nodes=(), action="restart")


class TestApplyAndTeardownTopology:
    def test_apply_dry_run_has_zero_side_effects(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        fake_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )
        registry = DriverRegistry()
        registry.register(fake_driver)

        spec = SimboxProjectSpec(
            project_name="dry-run-app",
            devices=(DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),),
        )

        result = apply_topology(spec, paths=paths, registry=registry, dry_run=True)
        assert result.ok is True
        assert result.dry_run is True
        assert result.results == ()
        assert result.errors == ()
        assert len(result.plan.actions) == 1
        assert result.plan.actions[0].action == "boot"

        # Only probe_capabilities was called (to discover nodes); zero mutating calls.
        mutating_calls = [name for name, _ in fake_driver.calls if name != "probe_capabilities"]
        assert mutating_calls == []
        assert not (paths.home / "fabric").exists()

    def test_apply_executes_writes_provenance_and_state_with_0600(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        fake_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )
        registry = DriverRegistry()
        registry.register(fake_driver)

        spec = SimboxProjectSpec(
            project_name="live-app",
            devices=(
                DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(
                    name="watch11",
                    platform="watchos",
                    preset="apple-watch-series-11",
                    paired_with="iphone18",
                ),
            ),
        )

        result = apply_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert result.ok is True
        assert result.dry_run is False
        assert result.errors == ()
        assert [r.action for r in result.results] == [
            "ensure-device",
            "boot-device",
            "ensure-device",
            "boot-device",
            "pair",
        ]

        fabric_dir = paths.home / "fabric"
        provenance_file = fabric_dir / PROVENANCE_LOG_FILENAME
        state_file = fabric_dir / TOPOLOGY_STATE_FILENAME
        lock_file = fabric_dir / TOPOLOGY_LOCK_FILENAME

        assert provenance_file.is_file()
        assert state_file.is_file()
        assert lock_file.is_file()
        assert stat.S_IMODE(provenance_file.stat().st_mode) == 0o600
        assert stat.S_IMODE(state_file.stat().st_mode) == 0o600
        assert stat.S_IMODE(lock_file.stat().st_mode) == 0o600

        audit_lines = provenance_file.read_text(encoding="utf-8").splitlines()
        assert len(audit_lines) == 2
        for line in audit_lines:
            rec = json.loads(line)
            assert rec["step"] == "boot"
            assert rec["node_id"] == "local-linux-x86sim"
            assert rec["compliant"] is True

        state = load_topology_state(paths)
        assert state["schema_version"] == TOPOLOGY_STATE_SCHEMA_VERSION
        proj = state["projects"]["live-app"]
        assert proj["project_name"] == "live-app"
        assert proj["status"] == "active"
        dev_by_name = {d["device_name"]: d for d in proj["devices"]}
        assert set(dev_by_name.keys()) == {"iphone18", "watch11"}
        assert dev_by_name["iphone18"]["backend"] == "linux-x86sim"
        assert dev_by_name["watch11"]["paired_with"] == "iphone18"
        pair_calls = [args for name, args in fake_driver.calls if name == "pair_devices"]
        assert pair_calls == [("watch11", "iphone18", False)]

    def test_apply_skips_provenance_when_disabled(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        fake_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )
        registry = DriverRegistry()
        registry.register(fake_driver)
        spec = SimboxProjectSpec(
            project_name="no-audit",
            devices=(DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),),
        )

        res = apply_topology(
            spec, paths=paths, registry=registry, dry_run=False, record_provenance=False
        )
        assert res.ok is True
        assert not (paths.home / "fabric" / PROVENANCE_LOG_FILENAME).exists()
        assert (paths.home / "fabric" / TOPOLOGY_STATE_FILENAME).is_file()

    def test_apply_rolls_back_booted_devices_in_reverse_order_on_mid_apply_failure(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        u1 = "11111111-1111-4111-8111-111111111101"
        u2 = "22222222-2222-4222-8222-222222222202"
        fake_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={
                "dev1": {"lifecycle_transition": "started", "udid": u1},
                "dev2": {"lifecycle_transition": "started", "udid": u2},
            },
            fail_boot_devices={"dev3"},
        )
        registry = DriverRegistry()
        registry.register(fake_driver)

        spec = SimboxProjectSpec(
            project_name="rollback-demo",
            devices=(
                DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="dev2", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="dev3", platform="ios", preset="iphone-18-pro"),
            ),
        )

        result = apply_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert result.ok is False
        assert len(result.errors) == 1
        assert "dev3" in result.errors[0]

        stop_calls = [args for name, args in fake_driver.calls if name == "stop_device"]
        assert stop_calls == [(u2, False), (u1, False)]
        # Fully rolled back -> no active topology state persisted.
        assert load_topology_state(paths) == {}

    def test_apply_catches_driver_exception_and_rolls_back_without_crashing(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        u1 = "11111111-1111-4111-8111-111111111111"
        fake_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={"dev1": {"lifecycle_transition": "started", "udid": u1}},
            raise_boot_devices={"dev2": OSError("simulated device socket crash")},
        )
        registry = DriverRegistry()
        registry.register(fake_driver)

        spec = SimboxProjectSpec(
            project_name="exception-rollback",
            devices=(
                DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="dev2", platform="ios", preset="iphone-18-pro"),
            ),
        )

        result = apply_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert result.ok is False
        assert any("simulated device socket crash" in err for err in result.errors)
        stop_calls = [args for name, args in fake_driver.calls if name == "stop_device"]
        assert stop_calls == [(u1, False)]

    def test_apply_without_rollback_preserves_degraded_state(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        fake_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            fail_ensure_devices={"dev2"},
        )
        registry = DriverRegistry()
        registry.register(fake_driver)

        spec = SimboxProjectSpec(
            project_name="no-rollback",
            devices=(
                DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="dev2", platform="ios", preset="iphone-18-pro"),
            ),
        )

        result = apply_topology(
            spec,
            paths=paths,
            registry=registry,
            dry_run=False,
            rollback_on_error=False,
        )
        assert result.ok is False
        assert [args for name, args in fake_driver.calls if name == "stop_device"] == []
        state = load_topology_state(paths)
        proj = state["projects"]["no-rollback"]
        assert proj["status"] == "degraded"
        assert [d["device_name"] for d in proj["devices"]] == ["dev1"]

    def test_teardown_topology_stops_in_reverse_and_clears_state(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        fake_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )
        registry = DriverRegistry()
        registry.register(fake_driver)

        spec = SimboxProjectSpec(
            project_name="down-demo",
            devices=(
                DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(
                    name="watch11",
                    platform="watchos",
                    preset="apple-watch-series-11",
                    paired_with="iphone18",
                ),
            ),
        )

        up_res = apply_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert up_res.ok is True
        fake_driver.calls.clear()

        # Dry-run teardown must not modify persisted state
        dry_down = teardown_topology(spec, paths=paths, registry=registry, dry_run=True)
        assert dry_down.ok is True
        assert dry_down.dry_run is True
        assert [args for name, args in fake_driver.calls if name == "stop_device"] == [
            ("watch11", True),
            ("iphone18", True),
        ]
        proj_after_dry = load_topology_state(paths)["projects"]["down-demo"]
        assert {d["device_name"] for d in proj_after_dry["devices"]} == {"iphone18", "watch11"}

        fake_driver.calls.clear()
        down_res = teardown_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert down_res.ok is True
        assert down_res.dry_run is False
        assert [args for name, args in fake_driver.calls if name == "stop_device"] == [
            ("watch11", False),
            ("iphone18", False),
        ]

        cleared_state = load_topology_state(paths)
        assert cleared_state["schema_version"] == TOPOLOGY_STATE_SCHEMA_VERSION
        assert cleared_state["projects"] == {}
        state_file = paths.home / "fabric" / TOPOLOGY_STATE_FILENAME
        assert stat.S_IMODE(state_file.stat().st_mode) == 0o600

    def test_teardown_continues_across_partial_stop_failure(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        fake_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            fail_stop_devices={"watch11"},
        )
        registry = DriverRegistry()
        registry.register(fake_driver)

        spec = SimboxProjectSpec(
            project_name="partial-down",
            devices=(
                DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="watch11", platform="watchos", preset="apple-watch-series-11"),
            ),
        )

        assert apply_topology(spec, paths=paths, registry=registry, dry_run=False).ok is True
        fake_driver.calls.clear()

        down_res = teardown_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert down_res.ok is False
        assert len(down_res.errors) == 1
        assert "watch11" in down_res.errors[0]
        # Both devices were attempted despite watch11 failing first
        assert [args for name, args in fake_driver.calls if name == "stop_device"] == [
            ("watch11", False),
            ("iphone18", False),
        ]
        state = load_topology_state(paths)
        proj = state["projects"]["partial-down"]
        assert proj["status"] == "degraded"
        assert [d["device_name"] for d in proj["devices"]] == ["watch11"]

    def test_apply_rejects_symlink_lock_and_unbound_remote_node_upfront(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        fabric_dir = paths.home / "fabric"
        fabric_dir.mkdir(parents=True, exist_ok=True)
        decoy = tmp_path / "decoy.lock"
        decoy.write_text("", encoding="utf-8")
        (fabric_dir / TOPOLOGY_LOCK_FILENAME).symlink_to(decoy)

        fake_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )
        registry = DriverRegistry()
        registry.register(fake_driver)

        spec = SimboxProjectSpec(
            project_name="symlink-lock-test",
            devices=(DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),),
        )
        res = apply_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert res.ok is False
        assert any("symlink" in err.lower() for err in res.errors)
        # Lock failure occurs upfront before any driver mutation.
        mutating = [c for c in fake_driver.calls if c[0] != "probe_capabilities"]
        assert mutating == []

        # Remote placement must fail upfront with FabricError even if a local driver for the
        # same backend is registered (never execute remote placement against local drivers).
        local_mac_driver = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
        )
        mac_registry = DriverRegistry()
        mac_registry.register(local_mac_driver)
        remote_mac = _make_manifest(
            "office-mac",
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
        )
        with pytest.raises(FabricError, match="no local driver is bound"):
            apply_topology(
                spec,
                paths=_make_paths(tmp_path / "other"),
                registry=mac_registry,
                nodes=(remote_mac,),
                dry_run=False,
            )
        mutating_mac = [c for c in local_mac_driver.calls if c[0] != "probe_capabilities"]
        assert mutating_mac == []

    def test_apply_treats_driver_node_id_mismatch_as_failure(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        spoofed_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            node_id="local-linux-x86sim",
            result_node_id_override="unexpected-remote-node",
        )
        registry = DriverRegistry()
        registry.register(spoofed_driver)
        spec = SimboxProjectSpec(
            project_name="mismatch-test",
            devices=(DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),),
        )
        res = apply_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert res.ok is False
        assert any("node_id mismatch" in err for err in res.errors)
        assert load_topology_state(paths) == {}

    def test_two_projects_apply_and_teardown_preserve_unrelated_project_state(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={
                "app-a-phone": {"lifecycle_transition": "started", "udid": "UDID-APP-A"},
                "app-b-phone": {"lifecycle_transition": "started", "udid": "UDID-APP-B"},
            },
        )
        registry = DriverRegistry()
        registry.register(driver)

        spec_a = SimboxProjectSpec(
            project_name="proj-a",
            devices=(DeviceSpec(name="app-a-phone", platform="ios", preset="iphone-18-pro"),),
        )
        spec_b = SimboxProjectSpec(
            project_name="proj-b",
            devices=(DeviceSpec(name="app-b-phone", platform="ios", preset="iphone-18-pro"),),
        )

        assert apply_topology(spec_a, paths=paths, registry=registry, dry_run=False).ok is True
        assert apply_topology(spec_b, paths=paths, registry=registry, dry_run=False).ok is True

        state = load_topology_state(paths)
        assert set(state["projects"].keys()) == {"proj-a", "proj-b"}
        assert state["projects"]["proj-a"]["devices"][0]["device_id"] == "UDID-APP-A"
        assert state["projects"]["proj-b"]["devices"][0]["device_id"] == "UDID-APP-B"

        # Tear down only proj-a -> stops UDID-APP-A and leaves proj-b completely untouched!
        driver.calls.clear()
        down_a = teardown_topology(spec_a, paths=paths, registry=registry, dry_run=False)
        assert down_a.ok is True
        assert [args for name, args in driver.calls if name == "stop_device"] == [
            ("UDID-APP-A", False)
        ]

        state_after_a = load_topology_state(paths)
        assert list(state_after_a["projects"].keys()) == ["proj-b"]
        assert state_after_a["projects"]["proj-b"]["devices"][0]["device_id"] == "UDID-APP-B"

        # Project A trying to tear down Project B's device name must be refused!
        conflicting_a = SimboxProjectSpec(
            project_name="proj-a",
            devices=(DeviceSpec(name="app-b-phone", platform="ios", preset="iphone-18-pro"),),
        )
        driver.calls.clear()
        with pytest.raises(FabricError, match="owned by project 'proj-b'"):
            teardown_topology(conflicting_a, paths=paths, registry=registry, dry_run=False)
        assert [args for name, args in driver.calls if name == "stop_device"] == []

        # Unowned project teardown without persisted state must be refused!
        ghost_spec = SimboxProjectSpec(
            project_name="ghost-proj",
            devices=(DeviceSpec(name="ghost-phone", platform="ios", preset="iphone-18-pro"),),
        )
        with pytest.raises(FabricError, match="no persisted active devices"):
            teardown_topology(ghost_spec, paths=paths, registry=registry, dry_run=False)

    def test_teardown_refuses_unbound_remote_node_and_corrupt_state_before_stopping(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            node_id="local-linux-x86sim",
        )
        registry = DriverRegistry()
        registry.register(driver)

        state_file = paths.home / "fabric" / TOPOLOGY_STATE_FILENAME
        state_file.parent.mkdir(parents=True, exist_ok=True)
        remote_state = {
            "schema_version": 2,
            "updated_at": "2026-01-01T00:00:00Z",
            "projects": {
                "remote-proj": {
                    "project_name": "remote-proj",
                    "source_path": None,
                    "status": "active",
                    "updated_at": "2026-01-01T00:00:00Z",
                    "devices": [
                        {
                            "device_name": "iphone18",
                            "device_id": "iphone18",
                            "node_id": "remote-linux-worker",
                            "backend": "linux-x86sim",
                            "platform": "ios",
                            "preset": "iphone-18-pro",
                        }
                    ],
                }
            },
        }
        state_file.write_text(json.dumps(remote_state), encoding="utf-8")

        spec = SimboxProjectSpec(
            project_name="remote-proj",
            devices=(DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),),
        )
        with pytest.raises(FabricError, match="no local driver is bound"):
            teardown_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert [c for c in driver.calls if c[0] == "stop_device"] == []

        # Corrupt state must fail before issuing any stop command.
        state_file.write_text('{"schema_version": 2, "projects": 1e500}', encoding="utf-8")
        with pytest.raises(FabricError, match="non-finite"):
            teardown_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert [c for c in driver.calls if c[0] == "stop_device"] == []

    def test_rollback_skips_already_running_and_stops_started_and_partial_boot_by_udid(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        u1 = "11111111-1111-4111-8111-111111111101"
        u2 = "22222222-2222-4222-8222-222222222202"
        u3 = "33333333-3333-4333-8333-333333333303"
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            fail_boot_devices={"dev3"},
            boot_data_by_device={
                "dev1": {
                    "lifecycle_transition": "already_running",
                    "already_booted": True,
                    "udid": u1,
                },
                "dev2": {
                    "lifecycle_transition": "started",
                    "udid": u2,
                },
                "dev3": {
                    "lifecycle_transition": "partial_boot",
                    "partial_boot": True,
                    "udid": u3,
                },
            },
        )
        registry = DriverRegistry()
        registry.register(driver)

        spec = SimboxProjectSpec(
            project_name="precise-rollback",
            devices=(
                DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="dev2", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="dev3", platform="ios", preset="iphone-18-pro"),
            ),
        )

        res = apply_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert res.ok is False
        stop_calls = [args for name, args in driver.calls if name == "stop_device"]
        # dev3 (partial_boot) and dev2 (started) stopped in reverse by UDID;
        # dev1 (already_running) MUST NOT be stopped!
        assert stop_calls == [(u3, False), (u2, False)]

    def test_rollback_triggers_on_state_persistence_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = _make_paths(tmp_path)
        u_persist = "11111111-2222-4333-8444-555555555501"
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={
                "dev1": {"lifecycle_transition": "started", "udid": u_persist},
            },
        )
        registry = DriverRegistry()
        registry.register(driver)

        def _boom(*_args: Any, **_kwargs: Any) -> None:
            raise OSError("simulated disk full")

        monkeypatch.setattr("simbox.fabric.topology.atomic_write_json", _boom)

        spec = SimboxProjectSpec(
            project_name="persist-fail",
            devices=(DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),),
        )
        res = apply_topology(
            spec, paths=paths, registry=registry, dry_run=False, record_provenance=False
        )
        assert res.ok is False
        assert any("disk full" in err for err in res.errors)
        assert [args for name, args in driver.calls if name == "stop_device"] == [
            (u_persist, False)
        ]

    def test_rollback_triggers_on_provenance_audit_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = _make_paths(tmp_path)
        u_audit = "11111111-2222-4333-8444-555555555502"
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={
                "dev1": {"lifecycle_transition": "started", "udid": u_audit},
            },
        )
        registry = DriverRegistry()
        registry.register(driver)

        def _audit_boom(*_args: Any, **_kwargs: Any) -> None:
            raise FabricError("simulated audit failure")

        monkeypatch.setattr("simbox.fabric.topology.append_provenance_audit", _audit_boom)

        spec = SimboxProjectSpec(
            project_name="audit-fail",
            devices=(DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),),
        )
        res = apply_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert res.ok is False
        assert any("audit failure" in err for err in res.errors)
        assert [args for name, args in driver.calls if name == "stop_device"] == [(u_audit, False)]
        assert load_topology_state(paths) == {}

    def test_concurrent_two_project_applies_preserve_both_projects_under_lock(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        driver_a = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={"dev-a": {"lifecycle_transition": "started"}},
        )
        driver_b = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={"dev-b": {"lifecycle_transition": "started"}},
        )
        reg_a = DriverRegistry()
        reg_a.register(driver_a)
        reg_b = DriverRegistry()
        reg_b.register(driver_b)

        spec_a = SimboxProjectSpec(
            project_name="concurrent-a",
            devices=(DeviceSpec(name="dev-a", platform="ios", preset="iphone-18-pro"),),
        )
        spec_b = SimboxProjectSpec(
            project_name="concurrent-b",
            devices=(DeviceSpec(name="dev-b", platform="ios", preset="iphone-18-pro"),),
        )

        start_barrier = threading.Barrier(2, timeout=5.0)
        outcomes: list[bool] = []
        errors_caught: list[Exception] = []

        def _worker(spec: SimboxProjectSpec, reg: DriverRegistry) -> None:
            try:
                start_barrier.wait()
                res = apply_topology(
                    spec, paths=paths, registry=reg, dry_run=False, record_provenance=False
                )
                outcomes.append(res.ok)
            except Exception as exc:
                errors_caught.append(exc)

        t1 = threading.Thread(target=_worker, args=(spec_a, reg_a))
        t2 = threading.Thread(target=_worker, args=(spec_b, reg_b))
        t1.start()
        t2.start()
        t1.join(timeout=10.0)
        t2.join(timeout=10.0)

        assert errors_caught == []
        assert outcomes == [True, True]
        state = load_topology_state(paths)
        assert set(state["projects"].keys()) == {"concurrent-a", "concurrent-b"}

    def test_pairing_validates_colocation_compatibility_order_and_driver_support_upfront(
        self, tmp_path: Path
    ) -> None:
        linux_node = _make_manifest(
            "local-linux-x86sim",
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )
        mac_node = _make_manifest(
            "local-mac-native",
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
        )

        # 1. Colocation violation -> FabricError (not just a warning)
        split_spec = SimboxProjectSpec(
            project_name="split-pair",
            devices=(
                DeviceSpec(
                    name="iphone18",
                    platform="ios",
                    preset="iphone-18-pro",
                    backend=BackendKind.MAC_NATIVE,
                ),
                DeviceSpec(
                    name="watch11",
                    platform="watchos",
                    preset="apple-watch-series-11",
                    backend=BackendKind.LINUX_X86SIM,
                    paired_with="iphone18",
                ),
            ),
        )
        with pytest.raises(FabricError, match="same node and backend"):
            plan_topology(split_spec, nodes=(linux_node, mac_node), action="up")

        # 2. Incompatible platform pairing (ios + ios) -> FabricError
        bad_pair_spec = SimboxProjectSpec(
            project_name="bad-pair",
            devices=(
                DeviceSpec(name="phone1", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(
                    name="phone2",
                    platform="ios",
                    preset="iphone-18-pro",
                    paired_with="phone1",
                ),
            ),
        )
        with pytest.raises(FabricError, match="watchos"):
            plan_topology(bad_pair_spec, nodes=(linux_node,), action="up")

        # 3. Deterministic (watch, phone) normalization even when iPhone declares paired_with
        reversed_pair_spec = SimboxProjectSpec(
            project_name="reversed-pair",
            devices=(
                DeviceSpec(
                    name="iphone18",
                    platform="ios",
                    preset="iphone-18-pro",
                    paired_with="watch11",
                ),
                DeviceSpec(
                    name="watch11",
                    platform="watchos",
                    preset="apple-watch-series-11",
                ),
            ),
        )
        plan = plan_topology(reversed_pair_spec, nodes=(linux_node,), action="up")
        pair_actions = [a for a in plan.actions if a.action == "pair"]
        assert len(pair_actions) == 1
        assert pair_actions[0].device_name == "watch11"

        pair_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )
        pair_reg = DriverRegistry()
        pair_reg.register(pair_driver)
        res = apply_topology(
            reversed_pair_spec,
            paths=_make_paths(tmp_path / "norm"),
            registry=pair_reg,
            dry_run=False,
        )
        assert res.ok is True
        assert [args for name, args in pair_driver.calls if name == "pair_devices"] == [
            ("watch11", "iphone18", False)
        ]

        # 4. Unsupported driver (no pair_devices) rejected UPFRONT before booting ANY device
        no_pair_inner = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )
        no_pair_driver = _FakeDriverNoPairing(no_pair_inner)
        no_pair_reg = DriverRegistry()
        no_pair_reg.register(no_pair_driver)
        with pytest.raises(FabricError, match="pair_devices"):
            apply_topology(
                reversed_pair_spec,
                paths=_make_paths(tmp_path / "nopair"),
                registry=no_pair_reg,
                dry_run=False,
            )
        mutating = [c for c in no_pair_driver.calls if c[0] != "probe_capabilities"]
        assert mutating == []

        # 5. Pair failure returns ok=False and triggers rollback of booted devices
        u_phone = "11111111-1111-4111-8111-111111111118"
        u_watch = "22222222-2222-4222-8222-222222222211"
        fail_pair_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={
                "iphone18": {"lifecycle_transition": "started", "udid": u_phone},
                "watch11": {"lifecycle_transition": "started", "udid": u_watch},
            },
            fail_pair=True,
        )
        fail_pair_reg = DriverRegistry()
        fail_pair_reg.register(fail_pair_driver)
        fail_res = apply_topology(
            reversed_pair_spec,
            paths=_make_paths(tmp_path / "failpair"),
            registry=fail_pair_reg,
            dry_run=False,
        )
        assert fail_res.ok is False
        assert any("pair failed" in err for err in fail_res.errors)
        assert [args for name, args in fail_pair_driver.calls if name == "stop_device"] == [
            (u_watch, False),
            (u_phone, False),
        ]


class TestLoadTopologyState:
    def test_missing_file_returns_empty_dict(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        assert load_topology_state(paths) == {}

    def test_valid_v1_and_v2_json_state_load_cleanly(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        state_file = paths.home / "fabric" / TOPOLOGY_STATE_FILENAME
        state_file.parent.mkdir(parents=True, exist_ok=True)
        v1_empty = {"schema_version": 1, "project_name": "demo", "devices": {}}
        state_file.write_text(json.dumps(v1_empty), encoding="utf-8")
        assert load_topology_state(paths) == {
            "schema_version": 2,
            "updated_at": "",
            "projects": {},
        }

        v1_active = {
            "schema_version": 1,
            "project_name": "legacy-app",
            "status": "active",
            "updated_at": "2026-01-01T00:00:00Z",
            "devices": {
                "iphone18": {
                    "name": "iphone18",
                    "node_id": "local-linux-x86sim",
                    "backend": "linux-x86sim",
                    "platform": "ios",
                    "preset": "iphone-18-pro",
                }
            },
        }
        state_file.write_text(json.dumps(v1_active), encoding="utf-8")
        upgraded = load_topology_state(paths)
        assert upgraded["schema_version"] == 2
        assert "legacy-app" in upgraded["projects"]
        assert upgraded["projects"]["legacy-app"]["devices"][0]["device_id"] == "iphone18"

    def test_corrupt_json_raises_fabric_error(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        state_file = paths.home / "fabric" / TOPOLOGY_STATE_FILENAME
        state_file.parent.mkdir(parents=True, exist_ok=True)
        state_file.write_text("{corrupt json", encoding="utf-8")

        with pytest.raises(FabricError, match="Corrupted topology state JSON"):
            load_topology_state(paths)

    def test_non_object_nan_and_overflow_float_json_raise_fabric_error(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        state_file = paths.home / "fabric" / TOPOLOGY_STATE_FILENAME
        state_file.parent.mkdir(parents=True, exist_ok=True)

        state_file.write_text("[1, 2, 3]", encoding="utf-8")
        with pytest.raises(FabricError, match="expected a JSON object"):
            load_topology_state(paths)

        state_file.write_text('{"x": NaN}', encoding="utf-8")
        with pytest.raises(FabricError, match="Corrupted topology state JSON"):
            load_topology_state(paths)

        # 1e500 overflows IEEE-754 float to +inf in Python's json.loads
        # without calling parse_constant
        state_file.write_text(
            '{"schema_version": 2, "projects": {}, "overflow": 1e500}',
            encoding="utf-8",
        )
        with pytest.raises(FabricError, match="non-finite float"):
            load_topology_state(paths)

    def test_invalid_utf8_and_symlink_raise_fabric_error(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        state_file = paths.home / "fabric" / TOPOLOGY_STATE_FILENAME
        state_file.parent.mkdir(parents=True, exist_ok=True)

        state_file.write_bytes(b"\xff\xfe\xfd")
        with pytest.raises(FabricError, match="not valid UTF-8"):
            load_topology_state(paths)

        state_file.unlink()
        real_target = tmp_path / "real.json"
        real_target.write_text("{}", encoding="utf-8")
        state_file.symlink_to(real_target)
        with pytest.raises(FabricError, match="symlink"):
            load_topology_state(paths)

    def test_legacy_v1_missing_timestamps_load_persist_reload_roundtrip(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        state_file = paths.home / "fabric" / TOPOLOGY_STATE_FILENAME
        state_file.parent.mkdir(parents=True, exist_ok=True)
        # Legacy v1 payload missing BOTH top-level and device updated_at timestamps.
        v1_legacy = {
            "schema_version": 1,
            "project_name": "legacy-proj",
            "status": "active",
            "devices": {
                "legacy-phone": {
                    "name": "legacy-phone",
                    "node_id": "local-linux-x86sim",
                    "backend": "linux-x86sim",
                    "platform": "ios",
                    "preset": "iphone-18-pro",
                }
            },
        }
        state_file.write_text(json.dumps(v1_legacy), encoding="utf-8")

        loaded = load_topology_state(paths)
        assert loaded["schema_version"] == TOPOLOGY_STATE_SCHEMA_VERSION
        legacy_proj = loaded["projects"]["legacy-proj"]
        assert legacy_proj["updated_at"]
        assert legacy_proj["devices"][0]["updated_at"]

        # Persist through apply_topology of a second project, then reload.
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )
        registry = DriverRegistry()
        registry.register(driver)
        new_spec = SimboxProjectSpec(
            project_name="modern-proj",
            devices=(DeviceSpec(name="modern-phone", platform="ios", preset="iphone-18-pro"),),
        )
        res = apply_topology(
            new_spec, paths=paths, registry=registry, dry_run=False, record_provenance=False
        )
        assert res.ok is True

        reloaded = load_topology_state(paths)
        assert set(reloaded["projects"].keys()) == {"legacy-proj", "modern-proj"}
        assert reloaded["projects"]["legacy-proj"]["devices"][0]["device_name"] == "legacy-phone"
        assert reloaded["projects"]["legacy-proj"]["devices"][0]["updated_at"]


class TestRound2RegressionFixes:
    """Targeted regression tests for all Round 2 topology review findings."""

    def test_remote_manifest_colliding_with_offline_local_driver_rejected_upfront(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        offline_local = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            node_id="local-linux-x86sim",
            status=NodeStatus.OFFLINE,
            supported_steps=(),
        )
        registry = DriverRegistry()
        registry.register(offline_local)

        spec = SimboxProjectSpec(
            project_name="collision-app",
            devices=(DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),),
        )

        # 1. Ready remote manifest sharing offline local driver's (node_id, backend)
        remote_colliding = _make_manifest(
            "local-linux-x86sim",
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            status=NodeStatus.READY,
            labels=("remote",),
        )
        with pytest.raises(FabricError, match=r"collides with local driver|not operational"):
            apply_topology(
                spec,
                paths=paths,
                registry=registry,
                nodes=(remote_colliding,),
                dry_run=False,
            )
        assert [c for c in offline_local.calls if c[0] != "probe_capabilities"] == []

        # 2. Even if colliding manifest spoofs "local" label, offline local driver MUST reject
        spoofed_local = _make_manifest(
            "local-linux-x86sim",
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            status=NodeStatus.READY,
            labels=("local",),
        )
        with pytest.raises(FabricError, match="not operational"):
            apply_topology(
                spec,
                paths=paths,
                registry=registry,
                nodes=(spoofed_local,),
                dry_run=False,
            )
        assert [c for c in offline_local.calls if c[0] != "probe_capabilities"] == []

        # 3. Ready local driver MUST still reject colliding remote manifest (non-local or
        # provenance mismatch) before any mutation
        ready_local = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            node_id="local-linux-x86sim",
            status=NodeStatus.READY,
        )
        ready_registry = DriverRegistry()
        ready_registry.register(ready_local)
        with pytest.raises(FabricError, match="collides with local driver"):
            apply_topology(
                spec,
                paths=paths,
                registry=ready_registry,
                nodes=(remote_colliding,),
                dry_run=False,
            )
        provenance_mismatch = _make_manifest(
            "local-linux-x86sim",
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.APPLE_HARDWARE,
            status=NodeStatus.READY,
            labels=("local",),
        )
        with pytest.raises(FabricError, match="collides with local driver"):
            apply_topology(
                spec,
                paths=paths,
                registry=ready_registry,
                nodes=(provenance_mismatch,),
                dry_run=False,
            )
        assert [c for c in ready_local.calls if c[0] != "probe_capabilities"] == []

        # 4. Teardown also rejects offline local driver and colliding remote manifest upfront
        assert (
            apply_topology(
                spec,
                paths=paths,
                registry=ready_registry,
                dry_run=False,
                record_provenance=False,
            ).ok
            is True
        )
        offline_local.calls.clear()
        with pytest.raises(FabricError, match="not operational"):
            teardown_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert [c for c in offline_local.calls if c[0] != "probe_capabilities"] == []

        ready_local.calls.clear()
        with pytest.raises(FabricError, match="collides with local driver"):
            teardown_topology(
                spec,
                paths=paths,
                registry=ready_registry,
                nodes=(remote_colliding,),
                dry_run=False,
            )
        assert [c for c in ready_local.calls if c[0] != "probe_capabilities"] == []

    def test_reapply_subset_and_degraded_reapply_retain_previously_owned_devices(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )
        registry = DriverRegistry()
        registry.register(driver)

        spec_xy = SimboxProjectSpec(
            project_name="reapply-proj",
            devices=(
                DeviceSpec(name="dev-x", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="dev-y", platform="ios", preset="iphone-18-pro"),
            ),
        )
        assert (
            apply_topology(
                spec_xy, paths=paths, registry=registry, dry_run=False, record_provenance=False
            ).ok
            is True
        )

        # Reapply only [dev-x] -> dev-y MUST remain in persisted ownership!
        spec_x = SimboxProjectSpec(
            project_name="reapply-proj",
            devices=(DeviceSpec(name="dev-x", platform="ios", preset="iphone-18-pro"),),
        )
        assert (
            apply_topology(
                spec_x, paths=paths, registry=registry, dry_run=False, record_provenance=False
            ).ok
            is True
        )
        state = load_topology_state(paths)
        owned_names = {d["device_name"] for d in state["projects"]["reapply-proj"]["devices"]}
        assert owned_names == {"dev-x", "dev-y"}

        # Degraded reapply [dev-x, dev-z] where dev-z fails (no rollback) MUST NOT drop dev-y!
        failing_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            fail_ensure_devices={"dev-z"},
        )
        failing_reg = DriverRegistry()
        failing_reg.register(failing_driver)
        spec_xz = SimboxProjectSpec(
            project_name="reapply-proj",
            devices=(
                DeviceSpec(name="dev-x", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="dev-z", platform="ios", preset="iphone-18-pro"),
            ),
        )
        degraded_res = apply_topology(
            spec_xz,
            paths=paths,
            registry=failing_reg,
            dry_run=False,
            record_provenance=False,
            rollback_on_error=False,
        )
        assert degraded_res.ok is False
        degraded_state = load_topology_state(paths)
        degraded_proj = degraded_state["projects"]["reapply-proj"]
        assert degraded_proj["status"] == "degraded"
        assert {d["device_name"] for d in degraded_proj["devices"]} == {"dev-x", "dev-y"}

        # Teardown stops BOTH retained devices and clears project ownership.
        driver.calls.clear()
        down_res = teardown_topology(spec_x, paths=paths, registry=registry, dry_run=False)
        assert down_res.ok is True
        stopped = {args[0] for name, args in driver.calls if name == "stop_device"}
        assert stopped == {"dev-x", "dev-y"}
        assert load_topology_state(paths)["projects"] == {}

    def test_two_projects_claiming_same_device_rejected_upfront_and_by_physical_udid(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        shared_udid = "11111111-1111-1111-1111-111111111111"
        own_udid = "22222222-2222-2222-2222-222222222222"
        driver = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={
                "phone-a": {"udid": shared_udid},
                "phone-b-own": {"udid": own_udid},
                "phone-b-alias": {"udid": shared_udid},
            },
            boot_data_by_device={
                shared_udid: {"udid": shared_udid, "lifecycle_transition": "started"},
                own_udid: {"udid": own_udid, "lifecycle_transition": "started"},
            },
        )
        registry = DriverRegistry()
        registry.register(driver)

        spec_a = SimboxProjectSpec(
            project_name="proj-a",
            devices=(DeviceSpec(name="phone-a", platform="ios", preset="iphone-18-pro"),),
        )
        assert (
            apply_topology(
                spec_a, paths=paths, registry=registry, dry_run=False, record_provenance=False
            ).ok
            is True
        )

        # 1. Upfront rejection when Project B claims the same device_name on same (node, backend)
        driver.calls.clear()
        spec_b_same_name = SimboxProjectSpec(
            project_name="proj-b",
            devices=(DeviceSpec(name="phone-a", platform="ios", preset="iphone-18-pro"),),
        )
        with pytest.raises(FabricError, match="already owned by project 'proj-a'"):
            apply_topology(
                spec_b_same_name,
                paths=paths,
                registry=registry,
                dry_run=False,
                record_provenance=False,
            )
        assert [c for c in driver.calls if c[0] != "probe_capabilities"] == []

        # 2. Post-ensure rejection when Project B's distinct device name resolves to the SAME
        # physical UDID owned by Project A -> MUST reject BEFORE boot_device AND roll back
        # earlier devices started in Project B's run!
        driver.calls.clear()
        spec_b_alias = SimboxProjectSpec(
            project_name="proj-b",
            devices=(
                DeviceSpec(name="phone-b-own", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="phone-b-alias", platform="ios", preset="iphone-18-pro"),
            ),
        )
        with pytest.raises(FabricError, match="already owned by project 'proj-a'"):
            apply_topology(
                spec_b_alias,
                paths=paths,
                registry=registry,
                dry_run=False,
                record_provenance=False,
            )
        boot_targets = [args[0] for name, args in driver.calls if name == "boot_device"]
        assert shared_udid not in boot_targets
        assert boot_targets == [own_udid]
        stop_targets = [args[0] for name, args in driver.calls if name == "stop_device"]
        assert stop_targets == [own_udid]

        # Project A remains intact and can tear down cleanly without deadlock!
        state = load_topology_state(paths)
        assert list(state["projects"].keys()) == ["proj-a"]
        driver.calls.clear()
        assert teardown_topology(spec_a, paths=paths, registry=registry, dry_run=False).ok is True

    def test_failed_partial_boot_rollback_persists_concrete_udid_and_prior_running_skipped(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        pb_udid = "33333333-3333-3333-3333-333333333333"
        driver = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={"iphone18": {"udid": pb_udid}},
            fail_boot_devices={pb_udid},
            fail_stop_devices={pb_udid},
            boot_data_by_device={
                pb_udid: {
                    "udid": pb_udid,
                    "lifecycle_transition": "partial_boot",
                    "partial_boot": True,
                    "prior_state": "stopped",
                }
            },
        )
        registry = DriverRegistry()
        registry.register(driver)

        spec = SimboxProjectSpec(
            project_name="partial-boot-proj",
            devices=(DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),),
        )
        res = apply_topology(
            spec, paths=paths, registry=registry, dry_run=False, record_provenance=False
        )
        assert res.ok is False
        assert [args for name, args in driver.calls if name == "stop_device"] == [(pb_udid, False)]

        # Failed rollback of partial_boot MUST persist concrete UDID in degraded state!
        state = load_topology_state(paths)
        proj = state["projects"]["partial-boot-proj"]
        assert proj["status"] == "degraded"
        assert len(proj["devices"]) == 1
        assert proj["devices"][0]["device_name"] == "iphone18"
        assert proj["devices"][0]["device_id"] == pb_udid
        assert proj["devices"][0]["state"] == "partial_boot"

        # Verify prior_state == "running" is NEVER rolled back even if partial_boot=True!
        prior_running_paths = _make_paths(tmp_path / "prior-running")
        running_udid = "44444444-4444-4444-4444-444444444444"
        prior_running_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            ensure_data_by_device={"iphone18": {"udid": running_udid}},
            fail_boot_devices={running_udid},
            boot_data_by_device={
                running_udid: {
                    "udid": running_udid,
                    "partial_boot": True,
                    "lifecycle_transition": "partial_boot",
                    "prior_state": "running",
                }
            },
        )
        prior_reg = DriverRegistry()
        prior_reg.register(prior_running_driver)
        prior_res = apply_topology(
            spec,
            paths=prior_running_paths,
            registry=prior_reg,
            dry_run=False,
            record_provenance=False,
        )
        assert prior_res.ok is False
        assert [c for c in prior_running_driver.calls if c[0] == "stop_device"] == []

    def test_keyboard_interrupt_rolls_back_and_persists_degraded_on_stop_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = _make_paths(tmp_path)
        u_kb1 = "11111111-1111-4111-8111-111111110001"
        u_kb2 = "22222222-2222-4222-8222-222222220002"
        kb2_exc = KeyboardInterrupt("simulated ctrl-c")
        object.__setattr__(
            kb2_exc,
            "boot_transition",
            {"udid": u_kb2, "did_transition": True, "prior_state": "stopped"},
        )
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            ensure_data_by_device={"dev2": {"udid": u_kb2, "state": "shutdown"}},
            boot_data_by_device={"dev1": {"lifecycle_transition": "started", "udid": u_kb1}},
            raise_boot_devices={u_kb2: kb2_exc},
        )
        registry = DriverRegistry()
        registry.register(driver)

        spec = SimboxProjectSpec(
            project_name="kb-interrupt-proj",
            devices=(
                DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="dev2", platform="ios", preset="iphone-18-pro"),
            ),
        )

        with pytest.raises(KeyboardInterrupt, match="simulated ctrl-c"):
            apply_topology(
                spec, paths=paths, registry=registry, dry_run=False, record_provenance=False
            )
        assert [args for name, args in driver.calls if name == "stop_device"] == [
            (u_kb2, False),
            (u_kb1, False),
        ]
        assert load_topology_state(paths) == {}

        # When rollback stop fails under KeyboardInterrupt, degraded state is persisted and
        # KeyboardInterrupt is still re-raised.
        paths_degraded = _make_paths(tmp_path / "kb-degraded")
        u_kb_fail = "33333333-3333-4333-8333-333333330002"
        kb2_fail_exc = KeyboardInterrupt("ctrl-c with stop failure")
        object.__setattr__(
            kb2_fail_exc,
            "boot_transition",
            {"udid": u_kb2, "did_transition": True, "prior_state": "stopped"},
        )
        driver_fail_stop = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            ensure_data_by_device={"dev2": {"udid": u_kb2, "state": "shutdown"}},
            boot_data_by_device={"dev1": {"lifecycle_transition": "started", "udid": u_kb_fail}},
            raise_boot_devices={u_kb2: kb2_fail_exc},
            fail_stop_devices={u_kb_fail},
        )
        reg_fail_stop = DriverRegistry()
        reg_fail_stop.register(driver_fail_stop)
        with pytest.raises(KeyboardInterrupt, match="ctrl-c with stop failure"):
            apply_topology(
                spec,
                paths=paths_degraded,
                registry=reg_fail_stop,
                dry_run=False,
                record_provenance=False,
            )
        state = load_topology_state(paths_degraded)
        proj = state["projects"]["kb-interrupt-proj"]
        assert proj["status"] == "degraded"
        assert [d["device_id"] for d in proj["devices"]] == [u_kb_fail]

        # Secondary persistence error during KeyboardInterrupt cleanup must not mask it.
        paths_persist_err = _make_paths(tmp_path / "kb-persist-err")

        def _boom(*_args: Any, **_kwargs: Any) -> None:
            raise OSError("disk full during interrupt cleanup")

        monkeypatch.setattr("simbox.fabric.topology.atomic_write_json", _boom)
        with pytest.raises(KeyboardInterrupt, match="ctrl-c with stop failure"):
            apply_topology(
                spec,
                paths=paths_persist_err,
                registry=reg_fail_stop,
                dry_run=False,
                record_provenance=False,
            )

    def test_mac_topology_passes_runtime_disambiguated_udid_and_rejects_mismatch(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        phone_udid = "AAAAAAAA-1111-1111-1111-111111111111"
        watch_udid = "BBBBBBBB-2222-2222-2222-222222222222"

        class _DisambiguatingMacDriver(_FakeDriver):
            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                if device_name in {"iphone18", "watch11"}:
                    raise FabricError(f"Ambiguous macOS simulator name {device_name!r}")
                return super().boot_device(device_name, preset=preset, dry_run=dry_run)

        mac_driver = _DisambiguatingMacDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            supported_runtimes=("iOS 27.2", "watchOS 27.2"),
            ensure_data_by_device={
                "iphone18": {"udid": phone_udid},
                "watch11": {"udid": watch_udid},
            },
            boot_data_by_device={
                phone_udid: {"udid": phone_udid, "lifecycle_transition": "started"},
                watch_udid: {"udid": watch_udid, "lifecycle_transition": "started"},
            },
        )
        registry = DriverRegistry()
        registry.register(mac_driver)

        spec = SimboxProjectSpec(
            project_name="mac-disambiguated",
            devices=(
                DeviceSpec(
                    name="iphone18",
                    platform="ios",
                    preset="iphone-18-pro",
                    runtime="iOS 27.2",
                ),
                DeviceSpec(
                    name="watch11",
                    platform="watchos",
                    preset="apple-watch-series-11",
                    runtime="watchOS 27.2",
                    paired_with="iphone18",
                ),
            ),
        )
        res = apply_topology(
            spec, paths=paths, registry=registry, dry_run=False, record_provenance=False
        )
        assert res.ok is True
        assert [args[0] for name, args in mac_driver.calls if name == "boot_device"] == [
            phone_udid,
            watch_udid,
        ]
        assert [args for name, args in mac_driver.calls if name == "pair_devices"] == [
            (watch_udid, phone_udid, False)
        ]
        state = load_topology_state(paths)
        by_name = {d["device_name"]: d for d in state["projects"]["mac-disambiguated"]["devices"]}
        assert by_name["iphone18"]["device_id"] == phone_udid
        assert by_name["watch11"]["device_id"] == watch_udid

        # Identity mismatch between ensure_device UDID and boot_device UDID MUST fail.
        mismatch_udid = "CCCCCCCC-3333-3333-3333-333333333333"
        mismatch_driver = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={"iphone18": {"udid": phone_udid}},
            boot_data_by_device={
                phone_udid: {"udid": mismatch_udid, "lifecycle_transition": "started"}
            },
        )
        mismatch_reg = DriverRegistry()
        mismatch_reg.register(mismatch_driver)
        single_spec = SimboxProjectSpec(
            project_name="mac-mismatch",
            devices=(DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),),
        )
        mismatch_res = apply_topology(
            single_spec,
            paths=_make_paths(tmp_path / "mismatch"),
            registry=mismatch_reg,
            dry_run=False,
            record_provenance=False,
        )
        assert mismatch_res.ok is False
        assert any("identity mismatch" in err for err in mismatch_res.errors)

    def test_conflicting_pairing_declarations_rejected_upfront_before_boot(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )
        registry = DriverRegistry()
        registry.register(driver)
        linux_node = _make_manifest(
            "local-linux-x86sim",
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )

        # Two phones pointing to the same watch
        two_phones_one_watch = SimboxProjectSpec(
            project_name="two-phones-watch",
            devices=(
                DeviceSpec(
                    name="phone1",
                    platform="ios",
                    preset="iphone-18-pro",
                    paired_with="watch1",
                ),
                DeviceSpec(
                    name="phone2",
                    platform="ios",
                    preset="iphone-18-pro",
                    paired_with="watch1",
                ),
                DeviceSpec(
                    name="watch1",
                    platform="watchos",
                    preset="apple-watch-series-11",
                ),
            ),
        )
        with pytest.raises(FabricError, match="already paired"):
            plan_topology(two_phones_one_watch, nodes=(linux_node,), action="up")
        with pytest.raises(FabricError, match="already paired"):
            apply_topology(two_phones_one_watch, paths=paths, registry=registry, dry_run=False)
        assert [c for c in driver.calls if c[0] != "probe_capabilities"] == []

        # Two watches pointing to the same phone
        two_watches_one_phone = SimboxProjectSpec(
            project_name="two-watches-phone",
            devices=(
                DeviceSpec(name="phone1", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(
                    name="watch1",
                    platform="watchos",
                    preset="apple-watch-series-11",
                    paired_with="phone1",
                ),
                DeviceSpec(
                    name="watch2",
                    platform="watchos",
                    preset="apple-watch-series-11",
                    paired_with="phone1",
                ),
            ),
        )
        with pytest.raises(FabricError, match="already paired"):
            apply_topology(two_watches_one_phone, paths=paths, registry=registry, dry_run=False)
        assert [c for c in driver.calls if c[0] != "probe_capabilities"] == []

        # Chain conflict: watch1 -> phone1 while phone1 -> watch2
        chain_conflict = SimboxProjectSpec(
            project_name="chain-conflict",
            devices=(
                DeviceSpec(
                    name="watch1",
                    platform="watchos",
                    preset="apple-watch-series-11",
                    paired_with="phone1",
                ),
                DeviceSpec(
                    name="phone1",
                    platform="ios",
                    preset="iphone-18-pro",
                    paired_with="watch2",
                ),
                DeviceSpec(
                    name="watch2",
                    platform="watchos",
                    preset="apple-watch-series-11",
                ),
            ),
        )
        with pytest.raises(FabricError, match="Conflicting pairing"):
            apply_topology(chain_conflict, paths=paths, registry=registry, dry_run=False)
        assert [c for c in driver.calls if c[0] != "probe_capabilities"] == []

    def test_partial_provenance_failure_never_duplicates_already_appended_record(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.fabric.router import append_provenance_audit as real_append

        paths = _make_paths(tmp_path)
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )
        registry = DriverRegistry()
        registry.register(driver)

        spec = SimboxProjectSpec(
            project_name="partial-audit",
            devices=(
                DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="dev2", platform="ios", preset="iphone-18-pro"),
            ),
        )

        # Case 1: rollback_on_error=False; call #1 (dev1) succeeds, calls #2+ (dev2) fail.
        calls_seen: list[str] = []

        def _flaky_append(audit_path: Path, record: Any) -> None:
            calls_seen.append(record.node_id)
            if len(calls_seen) == 1:
                real_append(audit_path, record)
                return
            raise OSError("simulated disk full on second audit append")

        monkeypatch.setattr("simbox.fabric.topology.append_provenance_audit", _flaky_append)
        res = apply_topology(
            spec,
            paths=paths,
            registry=registry,
            dry_run=False,
            rollback_on_error=False,
        )
        assert res.ok is False
        audit_file = paths.home / "fabric" / PROVENANCE_LOG_FILENAME
        lines = audit_file.read_text(encoding="utf-8").splitlines()
        # First device's provenance record MUST appear exactly ONCE, never duplicated!
        assert len(lines) == 1

        # Case 2: rollback_on_error=True, dev2 rolls back cleanly while dev1 fails rollback;
        # dev1 was ALREADY appended, so degraded path makes ZERO extra append calls!
        paths2 = _make_paths(tmp_path / "case2")
        u_prov1 = "11111111-1111-4111-8111-111111110101"
        u_prov2 = "22222222-2222-4222-8222-222222220102"
        driver2 = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={
                "dev1": {"lifecycle_transition": "started", "udid": u_prov1},
                "dev2": {"lifecycle_transition": "started", "udid": u_prov2},
            },
            fail_stop_devices={u_prov1},
        )
        reg2 = DriverRegistry()
        reg2.register(driver2)
        calls_case2: list[int] = []

        def _fail_second_append(audit_path: Path, record: Any) -> None:
            calls_case2.append(1)
            if len(calls_case2) == 1:
                real_append(audit_path, record)
                return
            raise OSError("simulated failure on dev2")

        monkeypatch.setattr("simbox.fabric.topology.append_provenance_audit", _fail_second_append)
        res2 = apply_topology(
            spec,
            paths=paths2,
            registry=reg2,
            dry_run=False,
            rollback_on_error=True,
        )
        assert res2.ok is False
        assert len(calls_case2) == 2  # dev1 succeeded, dev2 failed; degraded path made 0 retries
        audit_file2 = paths2.home / "fabric" / PROVENANCE_LOG_FILENAME
        assert len(audit_file2.read_text(encoding="utf-8").splitlines()) == 1


class TestRound3RegressionFixes:
    """Targeted regression tests for all Round 3 topology review findings."""

    def test_interruption_without_transition_retains_recovery_without_stopping(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        uid = "10101010-2020-3030-4040-505050505050"
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            ensure_data_by_device={"phone": {"udid": uid, "state": "shutdown"}},
            raise_boot_devices={uid: KeyboardInterrupt("before dispatch")},
        )
        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="inflight",
            devices=(DeviceSpec("phone", "ios", "iphone-18-pro"),),
        )
        with pytest.raises(KeyboardInterrupt, match="before dispatch"):
            apply_topology(
                spec, paths=paths, registry=registry, dry_run=False, record_provenance=False
            )
        assert driver.stop_calls == []
        project = load_topology_state(paths)["projects"]["inflight"]
        assert project["status"] == "degraded"
        assert [row["device_id"] for row in project["devices"]] == [uid]
        assert project["devices"][0].get("ownership_unconfirmed") is True
        result = teardown_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert not result.ok and driver.stop_calls == []
        assert load_topology_state(paths)["projects"]["inflight"]["devices"] == project["devices"]

    def test_keyboard_interrupt_during_inflight_boot_stops_and_persists_degraded(
        self, tmp_path: Path
    ) -> None:
        # 1. Single device with concrete UDID: KeyboardInterrupt mid-boot with transition
        # evidence triggers stop_device(resolved_id) and re-raises cleanly.
        paths_ok = _make_paths(tmp_path / "inflight-ok")
        udid = "10101010-2020-3030-4040-505050505050"
        inflight_ok_exc = KeyboardInterrupt("ctrl-c mid-boot")
        object.__setattr__(
            inflight_ok_exc,
            "boot_transition",
            {"udid": udid, "did_transition": True, "prior_state": "stopped"},
        )
        driver_ok = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            ensure_data_by_device={"phone": {"udid": udid, "state": "shutdown"}},
            raise_boot_devices={udid: inflight_ok_exc},
        )
        reg_ok = DriverRegistry()
        reg_ok.register(driver_ok)
        spec = SimboxProjectSpec(
            project_name="inflight-kb",
            devices=(DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),),
        )
        with pytest.raises(KeyboardInterrupt, match="ctrl-c mid-boot"):
            apply_topology(
                spec, paths=paths_ok, registry=reg_ok, dry_run=False, record_provenance=False
            )
        assert [args for name, args in driver_ok.calls if name == "stop_device"] == [(udid, False)]
        assert load_topology_state(paths_ok) == {}

        # 2. If that rollback stop fails during KeyboardInterrupt, degraded ownership is persisted
        # with the concrete resolved_id before re-raising KeyboardInterrupt!
        paths_degraded = _make_paths(tmp_path / "inflight-degraded")
        inflight_fail_exc = KeyboardInterrupt("ctrl-c with stop failure")
        object.__setattr__(
            inflight_fail_exc,
            "boot_transition",
            {"udid": udid, "did_transition": True, "prior_state": "stopped"},
        )
        driver_fail_stop = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            ensure_data_by_device={"phone": {"udid": udid, "state": "shutdown"}},
            raise_boot_devices={udid: inflight_fail_exc},
            fail_stop_devices={udid},
        )
        reg_fail_stop = DriverRegistry()
        reg_fail_stop.register(driver_fail_stop)
        with pytest.raises(KeyboardInterrupt, match="ctrl-c with stop failure"):
            apply_topology(
                spec,
                paths=paths_degraded,
                registry=reg_fail_stop,
                dry_run=False,
                record_provenance=False,
            )
        assert [args for name, args in driver_fail_stop.calls if name == "stop_device"] == [
            (udid, False)
        ]
        state = load_topology_state(paths_degraded)
        proj = state["projects"]["inflight-kb"]
        assert proj["status"] == "degraded"
        assert [d["device_id"] for d in proj["devices"]] == [udid]

        # 3. Pre-existing already-running device (ensure state=booted or prior_state=running)
        # MUST NOT be stopped if KeyboardInterrupt strikes during boot_device.
        for ensure_extra in (
            {"udid": udid, "state": "booted"},
            {"udid": udid, "prior_state": "running"},
        ):
            paths_running = _make_paths(tmp_path / f"already-{ensure_extra.get('state', 'prior')}")
            driver_running = _FakeDriver(
                BackendKind.LINUX_X86SIM,
                HardwareProvenance.LINUX_EMULATED,
                ensure_data_by_device={"phone": ensure_extra},
                raise_boot_devices={udid: KeyboardInterrupt("ctrl-c on running device")},
            )
            reg_running = DriverRegistry()
            reg_running.register(driver_running)
            with pytest.raises(KeyboardInterrupt, match="ctrl-c on running device"):
                apply_topology(
                    spec,
                    paths=paths_running,
                    registry=reg_running,
                    dry_run=False,
                    record_provenance=False,
                )
            assert [c for c in driver_running.calls if c[0] == "stop_device"] == []
            assert load_topology_state(paths_running) == {}

        # 4. Boot returning ok=False with noop (not transitioned) removes provisional rollback
        # and provisional ownership cleanly.
        paths_noop = _make_paths(tmp_path / "boot-noop")
        driver_noop = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            ensure_data_by_device={"phone": {"udid": udid, "state": "shutdown"}},
            fail_boot_devices={udid},
            boot_data_by_device={
                udid: {"udid": udid, "lifecycle_transition": "noop", "partial_boot": False}
            },
        )
        reg_noop = DriverRegistry()
        reg_noop.register(driver_noop)
        noop_res = apply_topology(
            spec, paths=paths_noop, registry=reg_noop, dry_run=False, record_provenance=False
        )
        assert noop_res.ok is False
        assert [c for c in driver_noop.calls if c[0] == "stop_device"] == []
        assert load_topology_state(paths_noop) == {}

    def test_reapply_same_logical_name_with_different_physical_identity_rejected_and_preserves_old(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        udid_a = "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA"
        udid_b = "BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB"
        udid_helper = "CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC"

        driver_initial = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={"phone": {"udid": udid_a}},
            boot_data_by_device={udid_a: {"udid": udid_a, "lifecycle_transition": "started"}},
        )
        reg_initial = DriverRegistry()
        reg_initial.register(driver_initial)
        spec_phone = SimboxProjectSpec(
            project_name="rebind-proj",
            devices=(DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),),
        )
        assert (
            apply_topology(
                spec_phone,
                paths=paths,
                registry=reg_initial,
                dry_run=False,
                record_provenance=False,
            ).ok
            is True
        )

        # Case 1: ensure_device resolves logical "phone" to UDID-B -> rejected BEFORE boot_device,
        # earlier newly-started device is rolled back, and UDID-A remains intact in state!
        driver_ensure_rebind = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={
                "helper": {"udid": udid_helper},
                "phone": {"udid": udid_b},
            },
            boot_data_by_device={
                udid_helper: {"udid": udid_helper, "lifecycle_transition": "started"},
                udid_b: {"udid": udid_b, "lifecycle_transition": "started"},
            },
        )
        reg_ensure_rebind = DriverRegistry()
        reg_ensure_rebind.register(driver_ensure_rebind)
        spec_with_helper = SimboxProjectSpec(
            project_name="rebind-proj",
            devices=(
                DeviceSpec(name="helper", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),
            ),
        )
        with pytest.raises(FabricError, match="conflicts with active owned device"):
            apply_topology(
                spec_with_helper,
                paths=paths,
                registry=reg_ensure_rebind,
                dry_run=False,
                record_provenance=False,
            )
        boot_targets = [
            args[0] for name, args in driver_ensure_rebind.calls if name == "boot_device"
        ]
        assert udid_b not in boot_targets
        assert boot_targets == [udid_helper]
        stop_targets = [
            args[0] for name, args in driver_ensure_rebind.calls if name == "stop_device"
        ]
        assert stop_targets == [udid_helper]
        state_after_1 = load_topology_state(paths)
        assert [d["device_id"] for d in state_after_1["projects"]["rebind-proj"]["devices"]] == [
            udid_a
        ]

        # Case 2: ensure_device returns no concrete ID and boot_device starts UDID-B -> rejected,
        # newly started UDID-B is rolled back, and UDID-A remains intact in state!
        driver_boot_rebind = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={},
            boot_data_by_device={"phone": {"udid": udid_b, "lifecycle_transition": "started"}},
        )
        reg_boot_rebind = DriverRegistry()
        reg_boot_rebind.register(driver_boot_rebind)
        with pytest.raises(FabricError, match="conflicts with active owned device"):
            apply_topology(
                spec_phone,
                paths=paths,
                registry=reg_boot_rebind,
                dry_run=False,
                record_provenance=False,
            )
        assert [args[0] for name, args in driver_boot_rebind.calls if name == "stop_device"] == [
            udid_b
        ]
        state_after_2 = load_topology_state(paths)
        assert [d["device_id"] for d in state_after_2["projects"]["rebind-proj"]["devices"]] == [
            udid_a
        ]

        # Case 3: Reapplying logical "phone" with same UUID in lowercase succeeds (same device).
        driver_same_lower = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={"phone": {"udid": udid_a.lower()}},
            boot_data_by_device={
                udid_a.lower(): {"udid": udid_a.lower(), "lifecycle_transition": "already_running"}
            },
        )
        reg_same_lower = DriverRegistry()
        reg_same_lower.register(driver_same_lower)
        same_res = apply_topology(
            spec_phone, paths=paths, registry=reg_same_lower, dry_run=False, record_provenance=False
        )
        assert same_res.ok is True

    def test_cross_project_conflict_normalized_uuid_casing_device_id_and_teardown(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        uuid_lower = "11111111-2222-3333-4444-55555555aaaa"
        uuid_upper = "11111111-2222-3333-4444-55555555AAAA"
        dev_id_only = "66666666-7777-8888-9999-aaaaaaaaBBBB"

        driver = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={
                "proj-a-phone": {"udid": uuid_lower},
                "proj-a-devid": {"device_id": dev_id_only},
                "proj-b-upper-udid": {"udid": uuid_upper},
                "proj-b-lower-devid": {"device_id": dev_id_only.lower()},
                "proj-b-disagree": {"udid": uuid_lower, "device_id": dev_id_only},
            },
            boot_data_by_device={
                uuid_lower: {"udid": uuid_lower, "lifecycle_transition": "started"},
                dev_id_only: {"device_id": dev_id_only, "lifecycle_transition": "started"},
            },
        )
        registry = DriverRegistry()
        registry.register(driver)

        spec_a = SimboxProjectSpec(
            project_name="proj-a",
            devices=(
                DeviceSpec(name="proj-a-phone", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="proj-a-devid", platform="ios", preset="iphone-18-pro"),
            ),
        )
        assert (
            apply_topology(
                spec_a, paths=paths, registry=registry, dry_run=False, record_provenance=False
            ).ok
            is True
        )

        # 1. Cross-project conflict via differently cased UUID in data["udid"] rejected before boot
        driver.calls.clear()
        spec_b_upper = SimboxProjectSpec(
            project_name="proj-b",
            devices=(DeviceSpec(name="proj-b-upper-udid", platform="ios", preset="iphone-18-pro"),),
        )
        with pytest.raises(FabricError, match="already owned by project 'proj-a'"):
            apply_topology(
                spec_b_upper, paths=paths, registry=registry, dry_run=False, record_provenance=False
            )
        assert [c for c in driver.calls if c[0] == "boot_device"] == []

        # 2. Cross-project conflict via data["device_id"] (and different UUID case) rejected
        driver.calls.clear()
        spec_b_devid = SimboxProjectSpec(
            project_name="proj-b",
            devices=(
                DeviceSpec(name="proj-b-lower-devid", platform="ios", preset="iphone-18-pro"),
            ),
        )
        with pytest.raises(FabricError, match="already owned by project 'proj-a'"):
            apply_topology(
                spec_b_devid, paths=paths, registry=registry, dry_run=False, record_provenance=False
            )
        assert [c for c in driver.calls if c[0] == "boot_device"] == []

        # 3. Disagreeing data["udid"] and data["device_id"] rejected as identity mismatch
        driver.calls.clear()
        spec_b_disagree = SimboxProjectSpec(
            project_name="proj-b",
            devices=(DeviceSpec(name="proj-b-disagree", platform="ios", preset="iphone-18-pro"),),
        )
        disagree_res = apply_topology(
            spec_b_disagree, paths=paths, registry=registry, dry_run=False, record_provenance=False
        )
        assert disagree_res.ok is False
        assert any("identity mismatch" in err for err in disagree_res.errors)
        assert [c for c in driver.calls if c[0] == "boot_device"] == []

        # 4. Teardown ambiguity check also catches differently cased UUIDs across projects!
        state_file = paths.home / "fabric" / TOPOLOGY_STATE_FILENAME
        raw_state = json.loads(state_file.read_text(encoding="utf-8"))
        raw_state["projects"]["proj-c"] = {
            "project_name": "proj-c",
            "source_path": None,
            "status": "active",
            "updated_at": "2026-01-01T00:00:00Z",
            "devices": [
                {
                    "device_name": "proj-c-dup",
                    "device_id": uuid_upper,
                    "node_id": "local-mac-native",
                    "backend": "mac-native",
                    "platform": "ios",
                    "preset": "iphone-18-pro",
                    "state": "running",
                    "updated_at": "2026-01-01T00:00:00Z",
                }
            ],
        }
        state_file.write_text(json.dumps(raw_state), encoding="utf-8")
        driver.calls.clear()
        with pytest.raises(FabricError, match="ambiguous ownership shared with project 'proj-c'"):
            teardown_topology(spec_a, paths=paths, registry=registry, dry_run=False)
        assert [c for c in driver.calls if c[0] == "stop_device"] == []

    def test_late_ownership_conflict_never_stops_other_projects_device(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path)
        other_udid_upper = "77777777-8888-9999-AAAA-BBBBBBBBBBBB"
        own_udid = "12121212-3434-5656-7878-909090909090"

        driver_a = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={"a-phone": {"udid": other_udid_upper}},
            boot_data_by_device={
                other_udid_upper: {"udid": other_udid_upper, "lifecycle_transition": "started"}
            },
        )
        reg_a = DriverRegistry()
        reg_a.register(driver_a)
        spec_a = SimboxProjectSpec(
            project_name="proj-owner",
            devices=(DeviceSpec(name="a-phone", platform="ios", preset="iphone-18-pro"),),
        )
        assert (
            apply_topology(
                spec_a, paths=paths, registry=reg_a, dry_run=False, record_provenance=False
            ).ok
            is True
        )

        # Project B boots b-own cleanly, then for b-late ensure_device returns NO concrete ID
        # and boot_device reveals Project A's UDID (even in lowercase via device_id!).
        driver_b = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={"b-own": {"udid": own_udid}},
            boot_data_by_device={
                own_udid: {"udid": own_udid, "lifecycle_transition": "started"},
                "b-late": {
                    "device_id": other_udid_upper.lower(),
                    "lifecycle_transition": "started",
                },
            },
        )
        reg_b = DriverRegistry()
        reg_b.register(driver_b)
        spec_b = SimboxProjectSpec(
            project_name="proj-late-conflict",
            devices=(
                DeviceSpec(name="b-own", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="b-late", platform="ios", preset="iphone-18-pro"),
            ),
        )
        with pytest.raises(FabricError, match="already owned by project 'proj-owner'"):
            apply_topology(
                spec_b, paths=paths, registry=reg_b, dry_run=False, record_provenance=False
            )

        # Rollback MUST stop ONLY b-own, NEVER the other project's device or b-late!
        stop_targets = [args[0] for name, args in driver_b.calls if name == "stop_device"]
        assert stop_targets == [own_udid]
        state = load_topology_state(paths)
        assert list(state["projects"].keys()) == ["proj-owner"]
        assert state["projects"]["proj-owner"]["devices"][0]["device_id"] == other_udid_upper

    def test_boot_udid_mismatch_rolls_back_unowned_device_and_skips_other_project_device(
        self, tmp_path: Path
    ) -> None:
        udid_a = "AAAAAAAA-1111-1111-1111-111111111111"
        udid_b = "BBBBBBBB-2222-2222-2222-222222222222"
        spec = SimboxProjectSpec(
            project_name="mismatch-proj",
            devices=(DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),),
        )

        # 1. ensure returns A, boot starts unowned B -> rolls back B cleanly!
        paths_rb = _make_paths(tmp_path / "rb-ok")
        driver_rb = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={"phone": {"udid": udid_a}},
            boot_data_by_device={udid_a: {"udid": udid_b, "lifecycle_transition": "started"}},
        )
        reg_rb = DriverRegistry()
        reg_rb.register(driver_rb)
        res_rb = apply_topology(
            spec, paths=paths_rb, registry=reg_rb, dry_run=False, record_provenance=False
        )
        assert res_rb.ok is False
        assert any("identity mismatch" in err for err in res_rb.errors)
        assert [args[0] for name, args in driver_rb.calls if name == "stop_device"] == [udid_b]
        assert load_topology_state(paths_rb) == {}

        # 2. If stopping B fails during rollback -> B is retained in degraded state!
        paths_deg = _make_paths(tmp_path / "rb-fail")
        driver_deg = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={"phone": {"udid": udid_a}},
            boot_data_by_device={udid_a: {"udid": udid_b, "lifecycle_transition": "started"}},
            fail_stop_devices={udid_b},
        )
        reg_deg = DriverRegistry()
        reg_deg.register(driver_deg)
        res_deg = apply_topology(
            spec, paths=paths_deg, registry=reg_deg, dry_run=False, record_provenance=False
        )
        assert res_deg.ok is False
        assert [args[0] for name, args in driver_deg.calls if name == "stop_device"] == [udid_b]
        deg_state = load_topology_state(paths_deg)
        assert deg_state["projects"]["mismatch-proj"]["status"] == "degraded"
        assert [d["device_id"] for d in deg_state["projects"]["mismatch-proj"]["devices"]] == [
            udid_b
        ]

        # 3. If B is owned by another project (even differently cased UUID) -> DO NOT stop B!
        paths_other = _make_paths(tmp_path / "other-owned")
        driver_owner = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={"other-phone": {"udid": udid_b}},
            boot_data_by_device={udid_b: {"udid": udid_b, "lifecycle_transition": "started"}},
        )
        reg_owner = DriverRegistry()
        reg_owner.register(driver_owner)
        owner_spec = SimboxProjectSpec(
            project_name="owner-proj",
            devices=(DeviceSpec(name="other-phone", platform="ios", preset="iphone-18-pro"),),
        )
        assert (
            apply_topology(
                owner_spec,
                paths=paths_other,
                registry=reg_owner,
                dry_run=False,
                record_provenance=False,
            ).ok
            is True
        )

        driver_mismatch_other = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={"phone": {"udid": udid_a}},
            boot_data_by_device={
                udid_a: {"udid": udid_b.lower(), "lifecycle_transition": "started"}
            },
        )
        reg_mismatch_other = DriverRegistry()
        reg_mismatch_other.register(driver_mismatch_other)
        res_other = apply_topology(
            spec,
            paths=paths_other,
            registry=reg_mismatch_other,
            dry_run=False,
            record_provenance=False,
        )
        assert res_other.ok is False
        assert any("identity mismatch" in err for err in res_other.errors)
        assert [c for c in driver_mismatch_other.calls if c[0] == "stop_device"] == []
        state_other = load_topology_state(paths_other)
        assert list(state_other["projects"].keys()) == ["owner-proj"]

    def test_transient_state_write_failure_still_persists_degraded_state_after_failed_rollback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.core.fs import atomic_write_json as real_atomic_write_json

        paths = _make_paths(tmp_path)
        udid = "99999999-1111-2222-3333-444444444444"
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            ensure_data_by_device={"dev1": {"udid": udid}},
            boot_data_by_device={udid: {"udid": udid, "lifecycle_transition": "started"}},
            fail_stop_devices={udid},
        )
        registry = DriverRegistry()
        registry.register(driver)

        write_attempts = 0

        def _transient_fail_write(path: Path, payload: Any, **kwargs: Any) -> None:
            nonlocal write_attempts
            write_attempts += 1
            if write_attempts == 1:
                raise OSError("simulated transient write failure")
            real_atomic_write_json(path, payload, **kwargs)

        monkeypatch.setattr("simbox.fabric.topology.atomic_write_json", _transient_fail_write)

        spec = SimboxProjectSpec(
            project_name="transient-write-proj",
            devices=(DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),),
        )
        res = apply_topology(
            spec, paths=paths, registry=registry, dry_run=False, record_provenance=False
        )
        assert res.ok is False
        assert write_attempts == 2
        assert any("transient write failure" in err for err in res.errors)
        assert [args[0] for name, args in driver.calls if name == "stop_device"] == [udid]

        # Degraded state recovery write MUST have succeeded on attempt #2!
        state = load_topology_state(paths)
        proj = state["projects"]["transient-write-proj"]
        assert proj["status"] == "degraded"
        assert [d["device_id"] for d in proj["devices"]] == [udid]

    def test_transient_fsync_error_during_provenance_append_writes_exactly_one_line_per_device(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = _make_paths(tmp_path)
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
        )
        registry = DriverRegistry()
        registry.register(driver)

        spec = SimboxProjectSpec(
            project_name="fsync-retry-proj",
            devices=(
                DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="dev2", platform="ios", preset="iphone-18-pro"),
            ),
        )

        real_fsync = os.fsync
        fsync_calls = 0

        def _flaky_fsync(fd: int) -> None:
            nonlocal fsync_calls
            fsync_calls += 1
            if fsync_calls == 1:
                raise OSError(errno.EIO, "simulated transient post-write fsync failure")
            real_fsync(fd)

        monkeypatch.setattr("simbox.fabric.router.os.fsync", _flaky_fsync)

        res = apply_topology(
            spec,
            paths=paths,
            registry=registry,
            dry_run=False,
            record_provenance=True,
            rollback_on_error=False,
        )
        assert res.ok is False
        assert any("transient post-write fsync failure" in err for err in res.errors)
        assert fsync_calls >= 3  # initial failed fsync + retried dev1 fsync + dev2 fsync

        audit_file = paths.home / "fabric" / PROVENANCE_LOG_FILENAME
        lines = audit_file.read_text(encoding="utf-8").splitlines()
        # Retrying after post-write fsync failure MUST produce ZERO duplicates:
        # exactly ONE JSONL line per device!
        assert len(lines) == 2
        parsed = [json.loads(line) for line in lines]
        expected = [route.provenance.to_dict() for route in res.plan.routes]
        assert parsed == expected


class TestRound4RegressionFixes:
    """Targeted regression tests for all Round 4 topology review findings."""

    def test_interrupted_boot_forward_and_inverse_races_respect_last_boot_transition(
        self, tmp_path: Path
    ) -> None:
        class _TransitionFakeDriver(_FakeDriver):
            def __init__(
                self,
                *args: Any,
                transitions_by_target: dict[str, dict[str, Any] | None] | None = None,
                **kwargs: Any,
            ) -> None:
                super().__init__(*args, **kwargs)
                self.last_boot_transition: dict[str, Any] | None = None
                self._transitions_by_target = transitions_by_target or {}

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                if device_name in self._transitions_by_target:
                    target_transition = self._transitions_by_target[device_name]
                    self.last_boot_transition = (
                        dict(target_transition) if target_transition is not None else None
                    )
                return super().boot_device(device_name, preset=preset, dry_run=dry_run)

        udid = "11111111-AAAA-BBBB-CCCC-111111111111"
        spec = SimboxProjectSpec(
            project_name="race-proj",
            devices=(DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),),
        )

        # 1. Forward race: ensure_device sees Shutdown, external process boots simulator,
        # boot_device sees already-Booted (did_transition=False) and gets KeyboardInterrupt
        # during bootstatus -b -> MUST make ZERO stop_device calls!
        paths_fwd = _make_paths(tmp_path / "forward-race")
        fwd_driver = _TransitionFakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={"phone": {"udid": udid, "state": "Shutdown"}},
            raise_boot_devices={udid: KeyboardInterrupt("ctrl-c during bootstatus")},
            transitions_by_target={
                udid: {
                    "udid": udid,
                    "device": udid,
                    "prior_state": "running",
                    "did_transition": False,
                    "cleanup_attempted": False,
                    "cleanup_succeeded": None,
                }
            },
        )
        # Pre-seed stale attribute to verify topology clears last_boot_transition before boot.
        fwd_driver.last_boot_transition = {"did_transition": True, "udid": "STALE-UDID"}
        fwd_reg = DriverRegistry()
        fwd_reg.register(fwd_driver)

        with pytest.raises(KeyboardInterrupt, match="ctrl-c during bootstatus"):
            apply_topology(
                spec, paths=paths_fwd, registry=fwd_reg, dry_run=False, record_provenance=False
            )
        assert [c for c in fwd_driver.calls if c[0] == "stop_device"] == []
        assert load_topology_state(paths_fwd) == {}

        # 2. Inverse race: ensure_device sees Booted, external process shuts it down,
        # boot_device actually transitions UDID-X (did_transition=True) and gets
        # KeyboardInterrupt while driver-side cleanup fails (cleanup_succeeded=False),
        # then topology rollback stop_device also fails -> MUST attempt stop_device(UDID-X)
        # AND persist degraded ownership of UDID-X!
        udid_x = "22222222-AAAA-BBBB-CCCC-222222222222"
        paths_inv = _make_paths(tmp_path / "inverse-race")
        inv_driver = _TransitionFakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={"phone": {"udid": udid, "state": "Booted"}},
            raise_boot_devices={udid: KeyboardInterrupt("ctrl-c after boot transition")},
            fail_stop_devices={udid_x},
            transitions_by_target={
                udid: {
                    "udid": udid_x,
                    "device": udid,
                    "prior_state": "stopped",
                    "did_transition": True,
                    "cleanup_attempted": True,
                    "cleanup_succeeded": False,
                }
            },
        )
        inv_reg = DriverRegistry()
        inv_reg.register(inv_driver)

        with pytest.raises(KeyboardInterrupt, match="ctrl-c after boot transition"):
            apply_topology(
                spec, paths=paths_inv, registry=inv_reg, dry_run=False, record_provenance=False
            )
        assert [args for name, args in inv_driver.calls if name == "stop_device"] == [
            (udid_x, False)
        ]
        inv_state = load_topology_state(paths_inv)
        inv_proj = inv_state["projects"]["race-proj"]
        assert inv_proj["status"] == "degraded"
        assert [d["device_id"] for d in inv_proj["devices"]] == [udid_x]

        # 3. Driver already confirmed shutdown (did_transition=True, cleanup_succeeded=True)
        # -> topology removes provisional rollback/ownership (zero redundant stop calls).
        paths_cleaned = _make_paths(tmp_path / "driver-cleaned")
        cleaned_driver = _TransitionFakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={"phone": {"udid": udid, "state": "Shutdown"}},
            raise_boot_devices={udid: KeyboardInterrupt("ctrl-c with driver cleanup ok")},
            transitions_by_target={
                udid: {
                    "udid": udid,
                    "device": udid,
                    "prior_state": "stopped",
                    "did_transition": True,
                    "cleanup_attempted": True,
                    "cleanup_succeeded": True,
                }
            },
        )
        cleaned_reg = DriverRegistry()
        cleaned_reg.register(cleaned_driver)

        with pytest.raises(KeyboardInterrupt, match="ctrl-c with driver cleanup ok"):
            apply_topology(
                spec,
                paths=paths_cleaned,
                registry=cleaned_reg,
                dry_run=False,
                record_provenance=False,
            )
        assert [c for c in cleaned_driver.calls if c[0] == "stop_device"] == []
        assert load_topology_state(paths_cleaned) == {}

        # 4a. Stale did_transition=True from device 1 is reset to an explicit no-transition
        # record before booting device 2 -> interrupting device 2 before transition makes
        # ZERO stop_device calls and never inherits device 1's stale transition record!
        udid_1 = "33333333-1111-2222-3333-444444444444"
        udid_2 = "44444444-1111-2222-3333-444444444444"
        paths_stale_true = _make_paths(tmp_path / "stale-transition-true")
        stale_true_driver = _TransitionFakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={
                "dev1": {"udid": udid_1, "state": "Booted"},
                "dev2": {"udid": udid_2, "state": "Shutdown"},
            },
            boot_data_by_device={
                udid_1: {"udid": udid_1, "lifecycle_transition": "already_running"}
            },
            raise_boot_devices={udid_2: KeyboardInterrupt("ctrl-c on dev2 before transition set")},
            transitions_by_target={
                udid_1: {
                    "udid": udid_1,
                    "device": udid_1,
                    "prior_state": "stopped",
                    "did_transition": True,
                    "cleanup_attempted": False,
                    "cleanup_succeeded": None,
                }
            },
        )
        stale_true_reg = DriverRegistry()
        stale_true_reg.register(stale_true_driver)
        two_dev_spec = SimboxProjectSpec(
            project_name="stale-trans-proj",
            devices=(
                DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="dev2", platform="ios", preset="iphone-18-pro"),
            ),
        )
        with pytest.raises(KeyboardInterrupt, match="ctrl-c on dev2"):
            apply_topology(
                two_dev_spec,
                paths=paths_stale_true,
                registry=stale_true_reg,
                dry_run=False,
                record_provenance=False,
            )
        assert [c for c in stale_true_driver.calls if c[0] == "stop_device"] == []
        assert stale_true_driver.last_boot_transition == {
            "device": udid_2,
            "prior_state": "unknown",
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }
        assert load_topology_state(paths_stale_true) == {}

        # 4b. When device 2 clears last_boot_transition to unknown (None) mid-boot, it does
        # NOT inherit device 1's did_transition=False: dev2 is durably quarantined with
        # ownership_unconfirmed=True (never dropped cleanly like 4a, and never stopped without
        # transition evidence), while already-running dev1 is untouched.
        paths_stale = _make_paths(tmp_path / "stale-transition")
        stale_driver = _TransitionFakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={
                "dev1": {"udid": udid_1, "state": "Booted"},
                "dev2": {"udid": udid_2, "state": "Shutdown"},
            },
            boot_data_by_device={
                udid_1: {"udid": udid_1, "lifecycle_transition": "already_running"}
            },
            raise_boot_devices={udid_2: KeyboardInterrupt("ctrl-c on dev2 with unknown state")},
            transitions_by_target={
                udid_1: {
                    "udid": udid_1,
                    "device": udid_1,
                    "prior_state": "running",
                    "did_transition": False,
                    "cleanup_attempted": False,
                    "cleanup_succeeded": None,
                },
                udid_2: None,
            },
        )
        stale_reg = DriverRegistry()
        stale_reg.register(stale_driver)
        with pytest.raises(KeyboardInterrupt, match="ctrl-c on dev2"):
            apply_topology(
                two_dev_spec,
                paths=paths_stale,
                registry=stale_reg,
                dry_run=False,
                record_provenance=False,
            )
        assert [c for c in stale_driver.calls if c[0] == "stop_device"] == []
        stale_state = load_topology_state(paths_stale)
        stale_proj = stale_state["projects"]["stale-trans-proj"]
        assert stale_proj["status"] == "degraded"
        assert [
            (d["device_id"], d.get("ownership_unconfirmed")) for d in stale_proj["devices"]
        ] == [(udid_2, True)]
        down_stale = teardown_topology(two_dev_spec, paths=paths_stale, registry=stale_reg)
        assert down_stale.ok is False
        assert [c for c in stale_driver.calls if c[0] == "stop_device"] == []

    @pytest.mark.parametrize("mode", ["missing-ensure-id", "explicit-id-mismatch"])
    def test_failed_rollback_after_rebinding_retains_both_prior_and_new_device(
        self, tmp_path: Path, mode: str
    ) -> None:
        paths = _make_paths(tmp_path / mode)
        udid_a = "AAAAAAAA-1111-2222-3333-444444444444"
        udid_b = "BBBBBBBB-5555-6666-7777-888888888888"

        spec = SimboxProjectSpec(
            project_name="rebind-retain-proj",
            devices=(DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),),
        )

        # Initial apply: project owns phone -> UDID-A.
        init_driver = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={"phone": {"udid": udid_a}},
            boot_data_by_device={udid_a: {"udid": udid_a, "lifecycle_transition": "started"}},
        )
        init_reg = DriverRegistry()
        init_reg.register(init_driver)
        assert (
            apply_topology(
                spec, paths=paths, registry=init_reg, dry_run=False, record_provenance=False
            ).ok
            is True
        )

        # Reapply where boot transitions UDID-B and rollback stop_device(UDID-B) FAILS!
        if mode == "missing-ensure-id":
            rebind_driver = _FakeDriver(
                BackendKind.MAC_NATIVE,
                HardwareProvenance.APPLE_HARDWARE,
                node_id="local-mac-native",
                host_os="darwin",
                host_arch="arm64",
                ensure_data_by_device={},
                boot_data_by_device={"phone": {"udid": udid_b, "lifecycle_transition": "started"}},
                fail_stop_devices={udid_b},
            )
            rebind_reg = DriverRegistry()
            rebind_reg.register(rebind_driver)
            with pytest.raises(FabricError, match="conflicts with active owned device"):
                apply_topology(
                    spec,
                    paths=paths,
                    registry=rebind_reg,
                    dry_run=False,
                    record_provenance=False,
                )
        else:
            rebind_driver = _FakeDriver(
                BackendKind.MAC_NATIVE,
                HardwareProvenance.APPLE_HARDWARE,
                node_id="local-mac-native",
                host_os="darwin",
                host_arch="arm64",
                ensure_data_by_device={"phone": {"udid": udid_a}},
                boot_data_by_device={udid_a: {"udid": udid_b, "lifecycle_transition": "started"}},
                fail_stop_devices={udid_b},
            )
            rebind_reg = DriverRegistry()
            rebind_reg.register(rebind_driver)
            res = apply_topology(
                spec,
                paths=paths,
                registry=rebind_reg,
                dry_run=False,
                record_provenance=False,
            )
            assert res.ok is False
            assert any("identity mismatch" in err for err in res.errors)

        assert [args for name, args in rebind_driver.calls if name == "stop_device"] == [
            (udid_b, False)
        ]

        # Persisted state MUST retain BOTH UDID-A AND UDID-B, and load_topology_state MUST
        # accept both records cleanly!
        state = load_topology_state(paths)
        proj = state["projects"]["rebind-retain-proj"]
        assert proj["status"] == "degraded"
        by_id = {d["device_id"]: d for d in proj["devices"]}
        assert set(by_id.keys()) == {udid_a, udid_b}
        assert by_id[udid_a]["device_name"] == "phone"
        assert by_id[udid_b]["device_name"] == "phone"
        assert by_id[udid_b]["state"] == "degraded"

        # Another project MUST NOT be able to acquire degraded UDID-B!
        other_driver = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={"other-phone": {"udid": udid_b.lower()}},
        )
        other_reg = DriverRegistry()
        other_reg.register(other_driver)
        other_spec = SimboxProjectSpec(
            project_name="other-proj",
            devices=(DeviceSpec(name="other-phone", platform="ios", preset="iphone-18-pro"),),
        )
        with pytest.raises(FabricError, match="already owned by project 'rebind-retain-proj'"):
            apply_topology(
                other_spec,
                paths=paths,
                registry=other_reg,
                dry_run=False,
                record_provenance=False,
            )
        assert [c for c in other_driver.calls if c[0] == "boot_device"] == []

        # Partial teardown where UDID-B stops cleanly but UDID-A fails MUST retain ONLY UDID-A!
        partial_down_driver = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            fail_stop_devices={udid_a},
        )
        partial_down_reg = DriverRegistry()
        partial_down_reg.register(partial_down_driver)
        partial_down = teardown_topology(
            spec, paths=paths, registry=partial_down_reg, dry_run=False
        )
        assert partial_down.ok is False
        assert [args for name, args in partial_down_driver.calls if name == "stop_device"] == [
            (udid_b, False),
            (udid_a, False),
        ]
        state_after_partial = load_topology_state(paths)
        assert [
            d["device_id"] for d in state_after_partial["projects"]["rebind-retain-proj"]["devices"]
        ] == [udid_a]

        # Re-run teardown cleanly stopping remaining UDID-A clears project completely.
        clean_down_driver = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
        )
        clean_down_reg = DriverRegistry()
        clean_down_reg.register(clean_down_driver)
        full_down = teardown_topology(spec, paths=paths, registry=clean_down_reg, dry_run=False)
        assert full_down.ok is True
        assert [args for name, args in clean_down_driver.calls if name == "stop_device"] == [
            (udid_a, False)
        ]
        assert load_topology_state(paths)["projects"] == {}

    def test_contradictory_boot_identifiers_never_stop_provisional_target(
        self, tmp_path: Path
    ) -> None:
        udid_1 = "11111111-0000-0000-0000-000000000001"
        udid_a = "AAAAAAAA-0000-0000-0000-00000000000A"
        udid_b = "BBBBBBBB-0000-0000-0000-00000000000B"
        udid_c = "CCCCCCCC-0000-0000-0000-00000000000C"

        # 1. Single device: ensure returns A, boot returns contradictory udid=B & device_id=C
        # -> MUST fail with identity mismatch and NEVER call stop_device(A)!
        paths_single = _make_paths(tmp_path / "single-conflict")
        single_driver = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={"phone": {"udid": udid_a, "state": "Shutdown"}},
            boot_data_by_device={
                udid_a: {
                    "udid": udid_b,
                    "device_id": udid_c,
                    "lifecycle_transition": "started",
                }
            },
        )
        single_reg = DriverRegistry()
        single_reg.register(single_driver)
        single_spec = SimboxProjectSpec(
            project_name="contradictory-single",
            devices=(DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),),
        )
        single_res = apply_topology(
            single_spec,
            paths=paths_single,
            registry=single_reg,
            dry_run=False,
            record_provenance=False,
        )
        assert single_res.ok is False
        assert any("disagrees with device_id" in err for err in single_res.errors)
        assert [c for c in single_driver.calls if c[0] == "stop_device"] == []
        assert load_topology_state(paths_single) == {}

        # 2. Multi-device: dev1 boots cleanly (UDID-1), dev2 returns contradictory B vs C ->
        # rolls back ONLY confirmed dev1 (UDID-1), NEVER stops unconfirmed dev2 (UDID-A)!
        paths_multi = _make_paths(tmp_path / "multi-conflict")
        multi_driver = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            ensure_data_by_device={
                "dev1": {"udid": udid_1, "state": "Shutdown"},
                "dev2": {"udid": udid_a, "state": "Shutdown"},
            },
            boot_data_by_device={
                udid_1: {"udid": udid_1, "lifecycle_transition": "started"},
                udid_a: {
                    "udid": udid_b,
                    "device_id": udid_c,
                    "lifecycle_transition": "started",
                },
            },
        )
        multi_reg = DriverRegistry()
        multi_reg.register(multi_driver)
        multi_spec = SimboxProjectSpec(
            project_name="contradictory-multi",
            devices=(
                DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="dev2", platform="ios", preset="iphone-18-pro"),
            ),
        )
        multi_res = apply_topology(
            multi_spec,
            paths=paths_multi,
            registry=multi_reg,
            dry_run=False,
            record_provenance=False,
        )
        assert multi_res.ok is False
        assert any("disagrees with device_id" in err for err in multi_res.errors)
        assert [args for name, args in multi_driver.calls if name == "stop_device"] == [
            (udid_1, False)
        ]
        assert load_topology_state(paths_multi) == {}

    def test_keyboard_interrupt_after_state_replace_rewrites_state_removing_rolled_back_devices(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.core.fs import atomic_write_json as real_atomic_write_json

        # 1. Fresh project: atomic_write_json completes replacement on disk, then raises
        # KeyboardInterrupt -> rollback stops newly started device AND rewrites
        # topology-state.json so the stopped device is NOT left as stale active ownership!
        paths_fresh = _make_paths(tmp_path / "fresh-pub-kb")
        udid_new = "55555555-1111-2222-3333-444444444444"
        driver_fresh = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            ensure_data_by_device={"dev1": {"udid": udid_new}},
            boot_data_by_device={udid_new: {"udid": udid_new, "lifecycle_transition": "started"}},
        )
        reg_fresh = DriverRegistry()
        reg_fresh.register(driver_fresh)

        fresh_writes = 0

        def _interrupt_after_first_replace(path: Path, payload: Any, **kwargs: Any) -> None:
            nonlocal fresh_writes
            fresh_writes += 1
            real_atomic_write_json(path, payload, **kwargs)
            if fresh_writes == 1:
                raise KeyboardInterrupt("ctrl-c immediately after atomic replace")

        monkeypatch.setattr(
            "simbox.fabric.topology.atomic_write_json", _interrupt_after_first_replace
        )

        spec_fresh = SimboxProjectSpec(
            project_name="fresh-pub-proj",
            devices=(DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),),
        )
        with pytest.raises(KeyboardInterrupt, match="immediately after atomic replace"):
            apply_topology(
                spec_fresh,
                paths=paths_fresh,
                registry=reg_fresh,
                dry_run=False,
                record_provenance=False,
            )
        assert fresh_writes == 2
        assert [args for name, args in driver_fresh.calls if name == "stop_device"] == [
            (udid_new, False)
        ]
        state_fresh = load_topology_state(paths_fresh)
        assert state_fresh["projects"] == {}

        # 2. Existing project + unrelated project: KeyboardInterrupt immediately after
        # atomic replacement rolls back newly added dev2 and restores prior active ownership!
        monkeypatch.setattr("simbox.fabric.topology.atomic_write_json", real_atomic_write_json)
        paths_prior = _make_paths(tmp_path / "prior-pub-kb")
        udid_other = "66666666-1111-2222-3333-444444444444"
        udid_prior = "77777777-1111-2222-3333-444444444444"
        udid_added = "88888888-1111-2222-3333-444444444444"
        seed_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            ensure_data_by_device={
                "other-dev": {"udid": udid_other},
                "dev1": {"udid": udid_prior},
            },
            boot_data_by_device={
                udid_other: {"udid": udid_other, "lifecycle_transition": "started"},
                udid_prior: {"udid": udid_prior, "lifecycle_transition": "started"},
            },
        )
        seed_reg = DriverRegistry()
        seed_reg.register(seed_driver)
        other_spec = SimboxProjectSpec(
            project_name="unrelated-proj",
            devices=(DeviceSpec(name="other-dev", platform="ios", preset="iphone-18-pro"),),
        )
        prior_spec = SimboxProjectSpec(
            project_name="reapply-pub-proj",
            devices=(DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),),
        )
        assert (
            apply_topology(
                other_spec,
                paths=paths_prior,
                registry=seed_reg,
                dry_run=False,
                record_provenance=False,
            ).ok
            is True
        )
        assert (
            apply_topology(
                prior_spec,
                paths=paths_prior,
                registry=seed_reg,
                dry_run=False,
                record_provenance=False,
            ).ok
            is True
        )

        reapply_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            ensure_data_by_device={
                "dev1": {"udid": udid_prior, "state": "running"},
                "dev2": {"udid": udid_added, "state": "stopped"},
            },
            boot_data_by_device={
                udid_prior: {"udid": udid_prior, "lifecycle_transition": "already_running"},
                udid_added: {"udid": udid_added, "lifecycle_transition": "started"},
            },
        )
        reapply_reg = DriverRegistry()
        reapply_reg.register(reapply_driver)
        expanded_spec = SimboxProjectSpec(
            project_name="reapply-pub-proj",
            devices=(
                DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="dev2", platform="ios", preset="iphone-18-pro"),
            ),
        )

        prior_writes = 0

        def _interrupt_prior_replace(path: Path, payload: Any, **kwargs: Any) -> None:
            nonlocal prior_writes
            prior_writes += 1
            real_atomic_write_json(path, payload, **kwargs)
            if prior_writes == 1:
                raise KeyboardInterrupt("ctrl-c after reapply replace")

        monkeypatch.setattr("simbox.fabric.topology.atomic_write_json", _interrupt_prior_replace)
        with pytest.raises(KeyboardInterrupt, match="after reapply replace"):
            apply_topology(
                expanded_spec,
                paths=paths_prior,
                registry=reapply_reg,
                dry_run=False,
                record_provenance=False,
            )
        assert prior_writes == 2
        assert [args for name, args in reapply_driver.calls if name == "stop_device"] == [
            (udid_added, False)
        ]
        state_prior = load_topology_state(paths_prior)
        assert set(state_prior["projects"].keys()) == {"unrelated-proj", "reapply-pub-proj"}
        assert state_prior["projects"]["reapply-pub-proj"]["status"] == "active"
        assert [d["device_id"] for d in state_prior["projects"]["reapply-pub-proj"]["devices"]] == [
            udid_prior
        ]
        assert [d["device_id"] for d in state_prior["projects"]["unrelated-proj"]["devices"]] == [
            udid_other
        ]


class TestRound9RegressionFixes:
    """Targeted regression tests for Round 9 topology review findings."""

    def test_apply_topology_pre_boot_trace_interrupt_on_transition_tracking_driver_never_stops_untouched_device(  # noqa: E501
        self, tmp_path: Path
    ) -> None:
        class _TransitionTrackingKvmDriver(_FakeDriver):
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                self.last_boot_transition: dict[str, Any] | None = None

        paths = _make_paths(tmp_path / "pre-boot-trace-interrupt")
        driver = _TransitionTrackingKvmDriver(
            BackendKind.LINUX_KVM_VM,
            HardwareProvenance.LINUX_EMULATED,
            node_id="local-linux-kvm-vm",
            supported_runtimes=("macos26-x64",),
            ensure_data_by_device={
                "paused-vm": {
                    "prior_state": "paused",
                    "state": "paused",
                }
            },
        )
        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="pre-boot-kb-proj",
            devices=(DeviceSpec(name="paused-vm", platform="macos", preset="macos26-x64"),),
        )

        assert topology_mod.__file__ is not None
        topology_file = os.path.normcase(os.path.realpath(topology_mod.__file__))
        injected = False

        def _local_trace(frame: Any, event: str, _arg: Any) -> Any:
            nonlocal injected
            if event == "line" and not injected:
                src_line = linecache.getline(frame.f_code.co_filename, frame.f_lineno)
                if "driver.boot_device(" in src_line:
                    injected = True
                    raise KeyboardInterrupt("simulated ctrl-c right before driver.boot_device")
            return _local_trace

        def _global_trace(frame: Any, event: str, _arg: Any) -> Any:
            if (
                event == "call"
                and not injected
                and frame.f_code.co_name == "_execute_apply_boot_step"
                and os.path.normcase(os.path.realpath(frame.f_code.co_filename)) == topology_file
            ):
                return _local_trace
            return None

        prev_trace = sys.gettrace()
        sys.settrace(_global_trace)
        try:
            with pytest.raises(
                KeyboardInterrupt, match=r"simulated ctrl-c right before driver\.boot_device"
            ):
                apply_topology(
                    spec,
                    paths=paths,
                    registry=registry,
                    dry_run=False,
                    record_provenance=False,
                )
        finally:
            sys.settrace(prev_trace)

        assert injected is True
        assert [c for c in driver.calls if c[0] == "boot_device"] == []
        assert [c for c in driver.calls if c[0] == "stop_device"] == []
        assert load_topology_state(paths) == {}
        assert driver.last_boot_transition == {
            "device": "paused-vm",
            "prior_state": "unknown",
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }


class TestRound10RegressionFixes:
    """Targeted regression tests for Round 10 post-boot interruption reconciliation."""

    @staticmethod
    def _run_with_post_boot_interrupt(
        *,
        marker: str,
        driver: Any,
        spec: SimboxProjectSpec,
        paths: SimboxPaths,
    ) -> None:
        registry = DriverRegistry()
        registry.register(driver)

        assert topology_mod.__file__ is not None
        topology_file = os.path.normcase(os.path.realpath(topology_mod.__file__))
        injected = False

        def _local_trace(frame: Any, event: str, _arg: Any) -> Any:
            nonlocal injected
            if event == "line" and not injected and driver.boot_returned:
                src_line = linecache.getline(frame.f_code.co_filename, frame.f_lineno)
                if marker in src_line:
                    injected = True
                    raise KeyboardInterrupt(f"simulated ctrl-c at post-boot {marker}")
            return _local_trace

        def _global_trace(frame: Any, event: str, _arg: Any) -> Any:
            if (
                event == "call"
                and not injected
                and frame.f_code.co_name == "_execute_apply_boot_step"
                and os.path.normcase(os.path.realpath(frame.f_code.co_filename)) == topology_file
            ):
                return _local_trace
            return None

        prev_trace = sys.gettrace()
        sys.settrace(_global_trace)
        try:
            with pytest.raises(KeyboardInterrupt, match="simulated ctrl-c at post-boot"):
                apply_topology(
                    spec,
                    paths=paths,
                    registry=registry,
                    dry_run=False,
                    record_provenance=False,
                )
        finally:
            sys.settrace(prev_trace)

        assert driver.boot_returned is True
        assert injected is True

    @pytest.mark.parametrize(
        "marker",
        [
            "results.append(boot_res)",
            "_node_id_mismatch_error(",
            "_extract_result_udid(",
            "_should_rollback_boot_result(",
        ],
    )
    def test_apply_topology_post_boot_return_interrupt_noop_never_stops_untouched_device(
        self, tmp_path: Path, marker: str
    ) -> None:
        class _PostBootNoopDriver(_FakeDriver):
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                self.last_boot_transition: dict[str, Any] | None = None
                self.boot_returned = False

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                res = super().boot_device(device_name, preset=preset, dry_run=dry_run)
                self.last_boot_transition = {
                    "device": device_name,
                    "prior_state": "paused",
                    "did_transition": False,
                    "cleanup_attempted": False,
                    "cleanup_succeeded": None,
                }
                self.boot_returned = True
                return res

        paths = _make_paths(tmp_path / f"post-boot-noop-{abs(hash(marker))}")
        driver = _PostBootNoopDriver(
            BackendKind.LINUX_KVM_VM,
            HardwareProvenance.LINUX_EMULATED,
            node_id="local-linux-kvm-vm",
            supported_runtimes=("macos26-x64",),
            ensure_data_by_device={
                "paused-vm": {
                    "prior_state": "paused",
                    "state": "paused",
                }
            },
            fail_boot_devices={"paused-vm"},
            boot_data_by_device={
                "paused-vm": {
                    "lifecycle_transition": "noop",
                    "partial_boot": False,
                }
            },
        )
        spec = SimboxProjectSpec(
            project_name="post-boot-noop-proj",
            devices=(DeviceSpec(name="paused-vm", platform="macos", preset="macos26-x64"),),
        )

        self._run_with_post_boot_interrupt(marker=marker, driver=driver, spec=spec, paths=paths)

        assert [c for c in driver.calls if c[0] == "boot_device"] == [
            ("boot_device", ("paused-vm", "macos26-x64", False))
        ]
        assert [c for c in driver.calls if c[0] == "stop_device"] == []
        assert load_topology_state(paths) == {}

    @pytest.mark.parametrize(
        "marker",
        [
            "results.append(boot_res)",
            "_node_id_mismatch_error(",
            "_extract_result_udid(",
            "_should_rollback_boot_result(",
        ],
    )
    def test_apply_topology_post_boot_return_interrupt_resumed_from_stale_running_rolls_back(
        self, tmp_path: Path, marker: str
    ) -> None:
        class _PostBootResumedDriver(_FakeDriver):
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                super().__init__(*args, **kwargs)
                self.last_boot_transition: dict[str, Any] | None = None
                self.boot_returned = False

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                res = super().boot_device(device_name, preset=preset, dry_run=dry_run)
                self.last_boot_transition = {
                    "device": device_name,
                    "prior_state": "paused",
                    "did_transition": True,
                    "cleanup_attempted": False,
                    "cleanup_succeeded": None,
                }
                self.boot_returned = True
                return res

        paths = _make_paths(tmp_path / f"post-boot-woken-{abs(hash(marker))}")
        driver = _PostBootResumedDriver(
            BackendKind.LINUX_KVM_VM,
            HardwareProvenance.LINUX_EMULATED,
            node_id="local-linux-kvm-vm",
            supported_runtimes=("macos26-x64",),
            ensure_data_by_device={
                "paused-vm": {
                    "state": "running",
                    "already_booted": True,
                }
            },
            boot_data_by_device={
                "paused-vm": {
                    "lifecycle_transition": "woken",
                    "prior_state": "paused",
                }
            },
        )
        spec = SimboxProjectSpec(
            project_name="post-boot-woken-proj",
            devices=(DeviceSpec(name="paused-vm", platform="macos", preset="macos26-x64"),),
        )

        self._run_with_post_boot_interrupt(marker=marker, driver=driver, spec=spec, paths=paths)

        assert [c for c in driver.calls if c[0] == "boot_device"] == [
            ("boot_device", ("paused-vm", "macos26-x64", False))
        ]
        assert [args for name, args in driver.calls if name == "stop_device"] == [
            ("paused-vm", False)
        ]
        assert load_topology_state(paths) == {}


class TestCodeRabbitTopologyFixes:
    """Targeted regression tests for Writer Group 4 CodeRabbit findings."""

    def test_collect_node_manifests_preserves_disabled_nodes_after_live_extra_probe(self) -> None:
        registry = DriverRegistry()
        registry.register(
            _FakeDriver(
                BackendKind.LINUX_X86SIM,
                HardwareProvenance.LINUX_EMULATED,
                node_id="local-linux-x86sim",
                labels=("local",),
            )
        )
        spec = SimboxProjectSpec(
            project_name="disabled-node-preservation",
            nodes=(
                NodeSpec(
                    name="local-linux-x86sim",
                    backend=BackendKind.LINUX_X86SIM,
                    labels=("local-disabled",),
                    enabled=False,
                ),
                NodeSpec(
                    name="old-mac",
                    backend=BackendKind.MAC_NATIVE,
                    ssh_host="old-mac.internal",
                    labels=("ci",),
                    enabled=False,
                ),
                NodeSpec(
                    name="active-mac",
                    backend=BackendKind.MAC_NATIVE,
                    ssh_host="active-mac.internal",
                    labels=("signing",),
                    enabled=True,
                ),
            ),
        )
        ready_local_extra = _make_manifest(
            "local-linux-x86sim",
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            status=NodeStatus.READY,
            labels=("local", "probed"),
        )
        ready_disabled_mac_extra = _make_manifest(
            "old-mac",
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            status=NodeStatus.READY,
            labels=("apple-silicon",),
        )
        ready_enabled_mac_extra = _make_manifest(
            "active-mac",
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            status=NodeStatus.READY,
            labels=("apple-silicon", "live"),
        )

        manifests = collect_node_manifests(
            spec,
            registry,
            extra_nodes=(
                ready_local_extra,
                ready_disabled_mac_extra,
                ready_enabled_mac_extra,
            ),
        )
        by_id = {m.node_id: m for m in manifests}

        # Both disabled nodes must remain OFFLINE despite READY extra manifests.
        assert by_id["old-mac"].status is NodeStatus.OFFLINE
        assert "remote" in by_id["old-mac"].labels
        assert "ci" in by_id["old-mac"].labels
        assert any("disabled in spec" in w for w in by_id["old-mac"].warnings)

        assert by_id["local-linux-x86sim"].status is NodeStatus.OFFLINE
        assert "local-disabled" in by_id["local-linux-x86sim"].labels
        assert any("disabled in spec" in w for w in by_id["local-linux-x86sim"].warnings)

        # Enabled remote node continues merging live probe data while preserving remote/spec labels.
        assert by_id["active-mac"].status is NodeStatus.READY
        assert "live" in by_id["active-mac"].labels
        assert "signing" in by_id["active-mac"].labels
        assert "remote" in by_id["active-mac"].labels
        assert "local" not in by_id["active-mac"].labels

        # PolicyRouter must reject disabled nodes and route only to the enabled node.
        router = PolicyRouter(PolicyConfig())
        decision = router.select_node(manifests, RouteRequirements(step=StepKind.BOOT))
        assert decision.selected_node.node_id == "active-mac"
        rejected_ids = {nid for nid, _ in decision.rejected_nodes}
        assert {"old-mac", "local-linux-x86sim"} <= rejected_ids

    def test_apply_rechecks_bound_local_driver_capabilities_before_mutation(
        self, tmp_path: Path
    ) -> None:
        # 1. Spoofed/stale supplied manifest claims watchOS platform not supported by live driver.
        ios_only_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            node_id="local-linux-x86sim",
            supported_platforms=("ios",),
            supported_runtimes=("iOS 26.0",),
            supported_steps=(StepKind.BOOT, StepKind.DEV_RUN),
        )
        reg = DriverRegistry()
        reg.register(ios_only_driver)

        spoofed_platform_manifest = _make_manifest(
            "local-linux-x86sim",
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            platforms=("ios", "watchos"),
            runtimes=("iOS 26.0", "watchOS 27.2"),
            labels=("local", "team-custom"),
        )
        watch_spec = SimboxProjectSpec(
            project_name="cap-check-platform",
            devices=(DeviceSpec(name="watch11", platform="watchos", preset="apple-watch-s11"),),
        )
        with pytest.raises(FabricError, match="does not support platform 'watchos'"):
            apply_topology(
                watch_spec,
                paths=_make_paths(tmp_path / "plat"),
                registry=reg,
                nodes=(spoofed_platform_manifest,),
                dry_run=False,
            )
        assert [c for c in ios_only_driver.calls if c[0] in ("ensure_device", "boot_device")] == []

        # 2. Spoofed/stale supplied manifest claims runtime iOS 27.2 not installed on live driver.
        spoofed_runtime_manifest = _make_manifest(
            "local-linux-x86sim",
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            platforms=("ios",),
            runtimes=("iOS 27.2",),
            labels=("local", "team-custom"),
        )
        runtime_spec = SimboxProjectSpec(
            project_name="cap-check-runtime",
            devices=(
                DeviceSpec(
                    name="iphone18",
                    platform="ios",
                    preset="iphone-18-pro",
                    runtime="iOS 27.2",
                ),
            ),
        )
        with pytest.raises(FabricError, match=r"does not support runtime 'iOS 27\.2'"):
            apply_topology(
                runtime_spec,
                paths=_make_paths(tmp_path / "rt"),
                registry=reg,
                nodes=(spoofed_runtime_manifest,),
                dry_run=False,
            )
        assert [c for c in ios_only_driver.calls if c[0] in ("ensure_device", "boot_device")] == []

        # 3. Supplied manifest claims BOOT step while live driver does not support BOOT.
        no_boot_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            node_id="local-linux-x86sim",
            supported_platforms=("ios",),
            supported_runtimes=("iOS 26.0",),
            supported_steps=(StepKind.VERIFY,),
        )
        no_boot_reg = DriverRegistry()
        no_boot_reg.register(no_boot_driver)
        ios_spec = SimboxProjectSpec(
            project_name="cap-check-boot",
            devices=(
                DeviceSpec(
                    name="iphone18",
                    platform="ios",
                    preset="iphone-18-pro",
                    runtime="iOS 26.0",
                ),
            ),
        )
        valid_supplied = _make_manifest(
            "local-linux-x86sim",
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            platforms=("ios",),
            runtimes=("iOS 26.0",),
            labels=("local", "team-custom"),
        )
        with pytest.raises(FabricError, match="does not support step 'boot'"):
            apply_topology(
                ios_spec,
                paths=_make_paths(tmp_path / "boot"),
                registry=no_boot_reg,
                nodes=(valid_supplied,),
                dry_run=False,
            )
        assert [c for c in no_boot_driver.calls if c[0] in ("ensure_device", "boot_device")] == []

        # 4. Matching live capabilities succeed while preserving extra config labels in placement.
        ok_res = apply_topology(
            ios_spec,
            paths=_make_paths(tmp_path / "ok"),
            registry=reg,
            nodes=(valid_supplied,),
            dry_run=False,
            record_provenance=False,
        )
        assert ok_res.ok is True
        assert "team-custom" in ok_res.plan.routes[0].selected_node.labels

    def test_plan_topology_selects_common_node_for_paired_devices(self) -> None:
        # linux-x86sim supports only iOS (and wins BOOT bonus for iOS alone), while
        # mac-native supports both iOS and watchOS.
        linux_ios_only = _make_manifest(
            "local-linux-x86sim",
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            platforms=("ios", "ipados"),
            runtimes=("iOS 27.2",),
            labels=("local",),
        )
        mac_degraded = _make_manifest(
            "mac-degraded",
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            status=NodeStatus.DEGRADED,
            platforms=("ios", "watchos"),
            runtimes=("iOS 27.2", "watchOS 27.2"),
            labels=("apple-silicon",),
        )
        mac_ready = _make_manifest(
            "mac-ready",
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            status=NodeStatus.READY,
            platforms=("ios", "watchos"),
            runtimes=("iOS 27.2", "watchOS 27.2"),
            labels=("apple-silicon",),
        )

        spec = SimboxProjectSpec(
            project_name="joint-pair",
            devices=(
                DeviceSpec(
                    name="iphone18",
                    platform="ios",
                    preset="iphone-18-pro",
                    runtime="iOS 27.2",
                ),
                DeviceSpec(
                    name="watch11",
                    platform="watchos",
                    preset="apple-watch-series-11",
                    runtime="watchOS 27.2",
                    paired_with="iphone18",
                ),
            ),
        )
        plan = plan_topology(
            spec,
            nodes=(linux_ios_only, mac_degraded, mac_ready),
            action="up",
        )
        assert [(a.action, a.device_name, a.node_id) for a in plan.actions] == [
            ("boot", "iphone18", "mac-ready"),
            ("boot", "watch11", "mac-ready"),
            ("pair", "watch11", "mac-ready"),
        ]
        assert [r.selected_node.node_id for r in plan.routes] == ["mac-ready", "mac-ready"]
        # Lower-ranked common eligible node (mac-degraded) is NOT falsely marked ineligible.
        iphone_rejected = dict(plan.routes[0].rejected_nodes)
        assert "local-linux-x86sim" in iphone_rejected
        assert "mac-degraded" not in iphone_rejected

        # Disjoint capabilities (no common eligible node) raise a clear FabricError.
        mac_watch_only = _make_manifest(
            "mac-watch-only",
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            platforms=("watchos",),
            runtimes=("watchOS 27.2",),
        )
        with pytest.raises(FabricError, match="no common eligible node"):
            plan_topology(spec, nodes=(linux_ios_only, mac_watch_only), action="up")

    def test_write_topology_state_checks_serialized_size_before_writing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = _make_paths(tmp_path / "size-guard")
        state_path = paths.home / "fabric" / TOPOLOGY_STATE_FILENAME
        state_path.parent.mkdir(parents=True, exist_ok=True)
        existing_payload = {
            "schema_version": TOPOLOGY_STATE_SCHEMA_VERSION,
            "updated_at": "2026-01-01T00:00:00Z",
            "projects": {},
        }
        state_path.write_text(json.dumps(existing_payload) + "\n", encoding="utf-8")
        initial_bytes = state_path.read_bytes()

        write_calls = 0
        real_atomic_write_json = topology_mod.atomic_write_json

        def _spy_write(path: Path, payload: Any, **kwargs: Any) -> None:
            nonlocal write_calls
            write_calls += 1
            real_atomic_write_json(path, payload, **kwargs)

        monkeypatch.setattr(topology_mod, "atomic_write_json", _spy_write)
        monkeypatch.setattr(topology_mod, "MAX_TOPOLOGY_STATE_BYTES", 128)

        oversized_payload = {
            "schema_version": TOPOLOGY_STATE_SCHEMA_VERSION,
            "updated_at": "2026-01-01T00:00:00Z",
            "projects": {"big-proj": {"blob": "x" * 512}},
        }
        with pytest.raises(FabricError) as exc_info:
            topology_mod._write_topology_state_unlocked(paths, oversized_payload)

        assert "exceeds maximum size" in exc_info.value.message
        assert "prune" in (exc_info.value.hint or "").lower()
        assert write_calls == 0
        assert state_path.read_bytes() == initial_bytes

        # Reject before ensure or boot when even the recovery record cannot fit.
        u_sz = "11111111-2222-4333-8444-555555555599"
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={"dev1": {"lifecycle_transition": "started", "udid": u_sz}},
        )
        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="size-overflow-proj",
            devices=(DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),),
        )
        res = apply_topology(
            spec,
            paths=paths,
            registry=registry,
            dry_run=False,
            record_provenance=False,
        )
        assert res.ok is False
        assert any("exceeds maximum size" in err for err in res.errors)
        assert not [
            name
            for name, _ in driver.calls
            if name in {"ensure_device", "boot_device", "stop_device"}
        ]
        assert state_path.read_bytes() == initial_bytes
        # Existing state file remains readable and within the size limit (oversized write rejected).
        assert state_path.stat().st_size <= 128
        assert load_topology_state(paths)["projects"] == {}

    @pytest.mark.parametrize("boundary", ["before", "after", "stop_failure"])
    def test_apply_interrupted_at_rollback_boundary(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, boundary: str
    ) -> None:
        paths = _make_paths(tmp_path)
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={
                "first": {
                    "lifecycle_transition": "started",
                    "udid": "11111111-aaaa-4bbb-8ccc-111111111111",
                }
            },
            fail_boot_devices={"second"},
            fail_stop_devices={"11111111-aaaa-4bbb-8ccc-111111111111"}
            if boundary == "stop_failure"
            else set(),
        )
        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="interrupted",
            devices=tuple(DeviceSpec(name, "ios", "iphone-18-pro") for name in ("first", "second")),
        )
        rollback = topology_mod._rollback_and_persist_apply_state
        calls = 0

        def interrupt(**kwargs: Any) -> None:
            nonlocal calls
            calls += 1
            if calls == 1 and boundary != "after":
                raise KeyboardInterrupt("entering rollback")
            rollback(**kwargs)
            if calls == 1:
                raise KeyboardInterrupt("leaving rollback")

        monkeypatch.setattr(topology_mod, "_rollback_and_persist_apply_state", interrupt)
        with pytest.raises(KeyboardInterrupt, match="rollback"):
            apply_topology(
                spec, paths=paths, registry=registry, dry_run=False, record_provenance=False
            )
        assert [args for name, args in driver.calls if name == "stop_device"] == [
            ("11111111-aaaa-4bbb-8ccc-111111111111", False)
        ]
        projects = load_topology_state(paths).get("projects", {})
        if boundary == "stop_failure":
            assert projects["interrupted"]["status"] == "degraded"
            assert [r["device_id"] for r in projects["interrupted"]["devices"]] == [
                "11111111-aaaa-4bbb-8ccc-111111111111"
            ]
        else:
            assert projects == {}
        assert calls == (1 if boundary == "after" else 2)

    def test_rollback_survives_second_keyboard_interrupt_and_persists_unstopped_devices(
        self, tmp_path: Path
    ) -> None:
        class _InterruptOnStopDriver(_FakeDriver):
            def __init__(
                self,
                *args: Any,
                interrupt_stop_devices: set[str],
                **kwargs: Any,
            ) -> None:
                super().__init__(*args, **kwargs)
                self._interrupt_stop_devices = interrupt_stop_devices

            def stop_device(
                self,
                device_name: str,
                *,
                by_uuid: bool | None = None,
                allow_ambiguous_cli: bool = True,
                dry_run: bool = False,
            ) -> DriverActionResult:
                assert by_uuid is True and allow_ambiguous_cli is False
                self.calls.append(("stop_device", (device_name, dry_run)))
                if device_name in self._interrupt_stop_devices:
                    raise KeyboardInterrupt(f"second ctrl-c stopping {device_name}")
                return DriverActionResult(
                    ok=True,
                    backend=self._backend,
                    node_id=self._effective_result_node_id,
                    action="stop-device",
                    device=device_name,
                    detail="stopped",
                )

        # Scenario A: First KeyboardInterrupt mid-boot, SECOND KeyboardInterrupt during rollback.
        paths_a = _make_paths(tmp_path / "double-kb")
        # Seed an unrelated project to confirm it is also preserved untouched.
        seed_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={
                "other-phone": {"lifecycle_transition": "started", "udid": "UDID-OTHER"}
            },
        )
        seed_reg = DriverRegistry()
        seed_reg.register(seed_driver)
        other_spec = SimboxProjectSpec(
            project_name="other-proj",
            devices=(DeviceSpec(name="other-phone", platform="ios", preset="iphone-18-pro"),),
        )
        assert (
            apply_topology(
                other_spec,
                paths=paths_a,
                registry=seed_reg,
                dry_run=False,
                record_provenance=False,
            ).ok
            is True
        )

        u1 = "11111111-1111-4111-8111-111111110201"
        u2 = "22222222-2222-4222-8222-222222220202"
        u3 = "33333333-3333-4333-8333-333333330203"
        u3_exc = KeyboardInterrupt("first ctrl-c booting dev3")
        object.__setattr__(
            u3_exc,
            "boot_transition",
            {"udid": u3, "did_transition": True, "prior_state": "stopped"},
        )
        driver_a = _InterruptOnStopDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            ensure_data_by_device={"dev3": {"udid": u3, "state": "shutdown"}},
            boot_data_by_device={
                "dev1": {"lifecycle_transition": "started", "udid": u1},
                "dev2": {"lifecycle_transition": "started", "udid": u2},
            },
            raise_boot_devices={u3: u3_exc},
            interrupt_stop_devices={u2},
        )
        reg_a = DriverRegistry()
        reg_a.register(driver_a)
        spec_a = SimboxProjectSpec(
            project_name="double-kb-proj",
            devices=(
                DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="dev2", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="dev3", platform="ios", preset="iphone-18-pro"),
            ),
        )
        with pytest.raises(KeyboardInterrupt, match=f"second ctrl-c stopping {u2}"):
            apply_topology(
                spec_a,
                paths=paths_a,
                registry=reg_a,
                dry_run=False,
                record_provenance=False,
            )

        # dev3 stopped cleanly before u2 raised the second interrupt; u1 was never reached.
        assert [args for name, args in driver_a.calls if name == "stop_device"] == [
            (u3, False),
            (u2, False),
        ]
        state_a = load_topology_state(paths_a)
        assert "other-proj" in state_a["projects"]
        proj_a = state_a["projects"]["double-kb-proj"]
        assert proj_a["status"] == "degraded"
        assert {d["device_id"] for d in proj_a["devices"]} == {u1, u2}

        # Scenario B: Normal boot error triggers rollback, then KeyboardInterrupt hits stop_device.
        paths_b = _make_paths(tmp_path / "err-then-kb")
        ub1 = "11111111-1111-4111-8111-1111111102b1"
        ub2 = "22222222-2222-4222-8222-2222222202b2"
        driver_b = _InterruptOnStopDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={
                "dev1": {"lifecycle_transition": "started", "udid": ub1},
                "dev2": {"lifecycle_transition": "started", "udid": ub2},
            },
            fail_boot_devices={"dev3"},
            interrupt_stop_devices={ub2},
        )
        reg_b = DriverRegistry()
        reg_b.register(driver_b)
        with pytest.raises(KeyboardInterrupt, match=f"second ctrl-c stopping {ub2}"):
            apply_topology(
                spec_a,
                paths=paths_b,
                registry=reg_b,
                dry_run=False,
                record_provenance=False,
            )
        # Must NOT re-enter rollback on ub1 after KeyboardInterrupt.
        assert [args for name, args in driver_b.calls if name == "stop_device"] == [
            (ub2, False),
        ]
        state_b = load_topology_state(paths_b)
        proj_b = state_b["projects"]["double-kb-proj"]
        assert proj_b["status"] == "degraded"
        assert {d["device_id"] for d in proj_b["devices"]} == {ub1, ub2}

    def test_teardown_with_owned_devices_ignores_unrelated_spec_entries_but_keeps_guards(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path / "teardown-edited-spec")
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={
                "app-a-phone": {"lifecycle_transition": "started", "udid": "UDID-A"},
                "app-b-phone": {"lifecycle_transition": "started", "udid": "UDID-B"},
            },
        )
        registry = DriverRegistry()
        registry.register(driver)

        spec_a = SimboxProjectSpec(
            project_name="proj-a",
            devices=(DeviceSpec(name="app-a-phone", platform="ios", preset="iphone-18-pro"),),
        )
        spec_b = SimboxProjectSpec(
            project_name="proj-b",
            devices=(DeviceSpec(name="app-b-phone", platform="ios", preset="iphone-18-pro"),),
        )
        assert (
            apply_topology(
                spec_a, paths=paths, registry=registry, dry_run=False, record_provenance=False
            ).ok
            is True
        )
        assert (
            apply_topology(
                spec_b, paths=paths, registry=registry, dry_run=False, record_provenance=False
            ).ok
            is True
        )

        # Edited simbox.toml for proj-a mentions proj-b's device name 'app-b-phone', yet proj-a
        # still owns UDID-A -> teardown must stop ONLY proj-a's persisted UDID-A!
        edited_spec_a = SimboxProjectSpec(
            project_name="proj-a",
            devices=(
                DeviceSpec(name="app-a-phone", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="app-b-phone", platform="ios", preset="iphone-18-pro"),
            ),
        )
        driver.calls.clear()
        down_res = teardown_topology(edited_spec_a, paths=paths, registry=registry, dry_run=False)
        assert down_res.ok is True
        assert [args for name, args in driver.calls if name == "stop_device"] == [("UDID-A", False)]

        state_after = load_topology_state(paths)
        assert list(state_after["projects"].keys()) == ["proj-b"]
        assert state_after["projects"]["proj-b"]["devices"][0]["device_id"] == "UDID-B"

        # Now proj-a has NO recorded ownership -> device-name diagnostic still triggers!
        driver.calls.clear()
        with pytest.raises(FabricError, match="owned by project 'proj-b'"):
            teardown_topology(edited_spec_a, paths=paths, registry=registry, dry_run=False)
        assert [args for name, args in driver.calls if name == "stop_device"] == []

        # Shared-physical-ID guard STILL blocks teardown when two projects share a physical ID.
        paths_shared = _make_paths(tmp_path / "teardown-shared-id")
        shared_state_file = paths_shared.home / "fabric" / TOPOLOGY_STATE_FILENAME
        shared_state_file.parent.mkdir(parents=True, exist_ok=True)
        shared_state = {
            "schema_version": TOPOLOGY_STATE_SCHEMA_VERSION,
            "updated_at": "2026-01-01T00:00:00Z",
            "projects": {
                "proj-a": {
                    "project_name": "proj-a",
                    "source_path": None,
                    "status": "active",
                    "updated_at": "2026-01-01T00:00:00Z",
                    "devices": [
                        {
                            "device_name": "app-a-phone",
                            "device_id": "UDID-SHARED",
                            "node_id": "local-linux-x86sim",
                            "backend": "linux-x86sim",
                            "platform": "ios",
                            "preset": "iphone-18-pro",
                        }
                    ],
                },
                "proj-b": {
                    "project_name": "proj-b",
                    "source_path": None,
                    "status": "active",
                    "updated_at": "2026-01-01T00:00:00Z",
                    "devices": [
                        {
                            "device_name": "app-b-phone",
                            "device_id": "UDID-SHARED",
                            "node_id": "local-linux-x86sim",
                            "backend": "linux-x86sim",
                            "platform": "ios",
                            "preset": "iphone-18-pro",
                        }
                    ],
                },
            },
        }
        shared_state_file.write_text(json.dumps(shared_state), encoding="utf-8")
        driver.calls.clear()
        with pytest.raises(FabricError, match="ambiguous ownership shared with project 'proj-b'"):
            teardown_topology(edited_spec_a, paths=paths_shared, registry=registry, dry_run=False)
        assert [args for name, args in driver.calls if name == "stop_device"] == []


class TestAstraReviewFixes:
    """Regression tests for GPT-6.3 Astra P1/P2 findings on fabric topology & probing."""

    def test_explicit_nodes_enforce_disabled_spec_nodes_in_plan_and_apply(
        self, tmp_path: Path
    ) -> None:
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            node_id="local-linux-x86sim",
        )
        registry = DriverRegistry()
        registry.register(driver)

        spec = SimboxProjectSpec(
            project_name="disabled-explicit-nodes",
            devices=(DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),),
            nodes=(
                NodeSpec(
                    name="local-linux-x86sim",
                    backend=BackendKind.LINUX_X86SIM,
                    labels=("maintenance",),
                    enabled=False,
                ),
            ),
        )
        ready_disabled_manifest = _make_manifest(
            "local-linux-x86sim",
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            status=NodeStatus.READY,
            labels=("local", "gpu"),
        )

        # plan_topology MUST force configured enabled=False node OFFLINE even with explicit nodes=.
        with pytest.raises(FabricError, match="status=offline"):
            plan_topology(spec, nodes=(ready_disabled_manifest,), action="up")

        # apply_topology (both dry_run=True and dry_run=False) MUST reject and never mutate driver.
        paths = _make_paths(tmp_path / "disabled")
        with pytest.raises(FabricError, match="status=offline"):
            apply_topology(
                spec,
                paths=paths,
                registry=registry,
                nodes=(ready_disabled_manifest,),
                dry_run=True,
            )
        with pytest.raises(FabricError, match="status=offline"):
            apply_topology(
                spec,
                paths=paths,
                registry=registry,
                nodes=(ready_disabled_manifest,),
                dry_run=False,
            )
        assert [c for c in driver.calls if c[0] in ("ensure_device", "boot_device")] == []

        # When another enabled node is supplied alongside the disabled node, routing skips disabled.
        enabled_backup = _make_manifest(
            "local-linux-kvm-vm",
            BackendKind.LINUX_KVM_VM,
            HardwareProvenance.LINUX_KVM,
            status=NodeStatus.READY,
            labels=("local", "kvm"),
        )
        plan = plan_topology(spec, nodes=(ready_disabled_manifest, enabled_backup), action="up")
        assert plan.routes[0].selected_node.node_id == "local-linux-kvm-vm"
        rejected = dict(plan.routes[0].rejected_nodes)
        assert "local-linux-x86sim" in rejected
        assert "status=offline" in rejected["local-linux-x86sim"]

    @pytest.mark.parametrize(
        "remote_node_spec",
        [
            NodeSpec(
                name="local-linux-x86sim",
                backend=BackendKind.LINUX_X86SIM,
                ssh_host="remote-linux.internal",
                labels=("ci",),
                enabled=True,
            ),
            NodeSpec(
                name="local-linux-x86sim",
                backend=BackendKind.LINUX_X86SIM,
                endpoint="https://remote-linux.internal:9443",
                labels=("ci",),
                enabled=True,
            ),
            NodeSpec(
                name="local-linux-x86sim",
                backend=BackendKind.LINUX_X86SIM,
                labels=("remote", "ci"),
                enabled=True,
            ),
        ],
    )
    def test_configured_remote_local_prefix_node_cannot_bypass_local_only_or_bind_local_driver(
        self, tmp_path: Path, remote_node_spec: NodeSpec
    ) -> None:
        local_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            node_id="local-linux-x86sim",
            labels=("local",),
        )
        registry = DriverRegistry()
        registry.register(local_driver)

        spoofed_local_manifest = _make_manifest(
            "local-linux-x86sim",
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            status=NodeStatus.READY,
            labels=("local", "gpu"),
        )

        # 1. collect_node_manifests with extra_nodes MUST keep 'remote' and strip 'local'.
        local_only_spec = SimboxProjectSpec(
            project_name="remote-local-only",
            devices=(DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),),
            policy=PolicyConfig(default_rule=PolicyRule.LOCAL_ONLY),
            nodes=(remote_node_spec,),
        )
        collected = collect_node_manifests(
            local_only_spec,
            registry,
            extra_nodes=(spoofed_local_manifest,),
        )
        by_id = {m.node_id: m for m in collected}
        assert "remote" in by_id["local-linux-x86sim"].labels
        assert all(lbl.lower() != "local" for lbl in by_id["local-linux-x86sim"].labels)
        assert "ci" in by_id["local-linux-x86sim"].labels

        # 2. Under LOCAL_ONLY, plan_topology and apply_topology reject via PolicyViolationError.
        with pytest.raises(PolicyViolationError, match="local"):
            plan_topology(local_only_spec, nodes=(spoofed_local_manifest,), action="up")
        with pytest.raises(PolicyViolationError, match="local"):
            apply_topology(
                local_only_spec,
                paths=_make_paths(tmp_path / "local-only"),
                registry=registry,
                nodes=(spoofed_local_manifest,),
                dry_run=True,
            )

        # 3. Even under PolicyRule.ANY, apply_topology refuses to execute against the local driver.
        any_policy_spec = SimboxProjectSpec(
            project_name="remote-any-policy",
            devices=(DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),),
            policy=PolicyConfig(default_rule=PolicyRule.ANY),
            nodes=(remote_node_spec,),
        )
        with pytest.raises(FabricError, match=r"configured as remote|non-local"):
            apply_topology(
                any_policy_spec,
                paths=_make_paths(tmp_path / "any-policy"),
                registry=registry,
                nodes=(spoofed_local_manifest,),
                dry_run=False,
            )
        assert [c for c in local_driver.calls if c[0] in ("ensure_device", "boot_device")] == []

        # 4. Direct _validate_local_driver_binding rejects configured remote with selected_node=None
        bound = topology_mod._build_bound_local_drivers(
            registry, [local_driver.probe_capabilities()]
        )
        with pytest.raises(FabricError, match="configured as remote"):
            topology_mod._validate_local_driver_binding(
                bound,
                node_id="local-linux-x86sim",
                backend=BackendKind.LINUX_X86SIM,
                action="boot",
                device_name="iphone18",
                selected_node=None,
                configured_remote_node_ids=topology_mod._configured_remote_node_ids(
                    any_policy_spec
                ),
            )

    def test_collect_node_manifests_parallel_probe_isolates_timeout_and_preserves_custom_node_id(
        self,
    ) -> None:
        class _CustomNodeIdDriver(_FakeDriver):
            def __init__(
                self,
                *args: Any,
                custom_node_id: str,
                probe_base_exc: BaseException | None = None,
                **kwargs: Any,
            ) -> None:
                super().__init__(*args, node_id=custom_node_id, **kwargs)
                self._probe_base_exc = probe_base_exc

            @property
            def node_id(self) -> str:
                return self._node_id

            def probe_capabilities(
                self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
            ) -> NodeCapabilityManifest:
                if self._probe_base_exc is not None:
                    raise self._probe_base_exc
                return super().probe_capabilities(node_id=node_id, labels=labels)

        registry = DriverRegistry()
        registry.register(
            _CustomNodeIdDriver(
                BackendKind.LINUX_KVM_VM,
                HardwareProvenance.LINUX_KVM,
                custom_node_id="healthy-kvm-node",
            )
        )
        registry.register(
            _CustomNodeIdDriver(
                BackendKind.LINUX_X86SIM,
                HardwareProvenance.LINUX_EMULATED,
                custom_node_id="custom-x86sim-node",
                probe_error=subprocess.TimeoutExpired(cmd=["x86sim", "list"], timeout=5.0),
            )
        )
        registry.register(
            _CustomNodeIdDriver(
                BackendKind.MAC_NATIVE,
                HardwareProvenance.APPLE_HARDWARE,
                custom_node_id="custom-mac-node",
                probe_error=ValueError("corrupt simctl json"),
            )
        )

        spec = SimboxProjectSpec(project_name="parallel-timeout")
        manifests = collect_node_manifests(spec, registry)
        assert [(m.node_id, m.status) for m in manifests] == [
            ("healthy-kvm-node", NodeStatus.READY),
            ("custom-x86sim-node", NodeStatus.OFFLINE),
            ("custom-mac-node", NodeStatus.OFFLINE),
        ]
        assert any("timed out" in w.lower() for w in manifests[1].warnings)
        assert any("corrupt simctl json" in w for w in manifests[2].warnings)

        # Fatal BaseException (KeyboardInterrupt) MUST still propagate in parallel probe path.
        kb_reg = DriverRegistry()
        kb_reg.register(
            _CustomNodeIdDriver(
                BackendKind.LINUX_KVM_VM,
                HardwareProvenance.LINUX_KVM,
                custom_node_id="healthy-kvm-node",
            )
        )
        kb_reg.register(
            _CustomNodeIdDriver(
                BackendKind.LINUX_X86SIM,
                HardwareProvenance.LINUX_EMULATED,
                custom_node_id="kb-x86sim-node",
                probe_base_exc=KeyboardInterrupt("ctrl-c during parallel probe"),
            )
        )
        with pytest.raises(KeyboardInterrupt, match="ctrl-c during parallel probe"):
            collect_node_manifests(spec, kb_reg)

    def test_rollback_keyboard_interrupt_during_provenance_still_persists_degraded_state(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = _make_paths(tmp_path / "kb-rollback-prov")
        u_prov = "11111111-1111-4111-8111-111111110301"
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={"dev1": {"lifecycle_transition": "started", "udid": u_prov}},
            fail_ensure_devices={"dev2"},
            fail_stop_devices={u_prov},
        )
        registry = DriverRegistry()
        registry.register(driver)

        spec = SimboxProjectSpec(
            project_name="kb-prov-proj",
            devices=(
                DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="dev2", platform="ios", preset="iphone-18-pro"),
            ),
            policy=PolicyConfig(require_provenance_audit=True),
        )

        write_calls: list[dict[str, Any]] = []
        real_write = topology_mod._write_topology_state_unlocked

        def _spy_write(target_paths: SimboxPaths, payload: dict[str, Any]) -> None:
            write_calls.append(payload)
            real_write(target_paths, payload)

        def _interrupt_provenance(*_args: Any, **_kwargs: Any) -> None:
            raise KeyboardInterrupt("ctrl-c during rollback provenance append")

        monkeypatch.setattr(topology_mod, "_write_topology_state_unlocked", _spy_write)
        monkeypatch.setattr(topology_mod, "append_provenance_audit", _interrupt_provenance)

        with pytest.raises(KeyboardInterrupt, match="ctrl-c during rollback provenance append"):
            apply_topology(
                spec,
                paths=paths,
                registry=registry,
                dry_run=False,
                record_provenance=True,
                rollback_on_error=True,
            )

        # Rollback stop was attempted once and NOT replayed after the provenance interrupt.
        assert [args for name, args in driver.calls if name == "stop_device"] == [
            (u_prov, False),
        ]
        # Degraded ownership state MUST have been persisted despite KeyboardInterrupt in provenance.
        assert len(write_calls) == 1
        persisted = load_topology_state(paths)
        proj = persisted["projects"]["kb-prov-proj"]
        assert proj["status"] == "degraded"
        assert [d["device_id"] for d in proj["devices"]] == [u_prov]

    def test_live_pair_prefers_bound_executor_over_unbound_remote(self, tmp_path: Path) -> None:
        local = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            status=NodeStatus.DEGRADED,
            node_id="local-linux-x86sim",
        )
        registry = DriverRegistry()
        registry.register(local)
        remote = _make_manifest(
            "remote-mac",
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            labels=("remote",),
            host_os="darwin",
            host_arch="arm64",
        )
        nodes = [remote, local.probe_capabilities()]
        spec = SimboxProjectSpec(
            project_name="bound-pair",
            devices=(
                DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="watch", platform="watchos", preset="watch", paired_with="phone"),
            ),
        )
        dry = plan_topology(spec, nodes=nodes, registry=registry)
        assert {act.node_id for act in dry.actions} == {"remote-mac"}
        live = apply_topology(
            spec, paths=_make_paths(tmp_path), registry=registry, nodes=nodes, dry_run=False
        )
        assert live.ok
        assert {act.node_id for act in live.plan.actions} == {"local-linux-x86sim"}

    def test_paired_devices_skip_pairing_incapable_builtin_mac_native_driver(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = _make_paths(tmp_path / "pair-capability")
        real_mac_driver = MacNativeDriver(paths=paths)
        assert not callable(getattr(real_mac_driver, "pair_devices", None))

        ready_mac_manifest = _make_manifest(
            "local-mac-native",
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            status=NodeStatus.READY,
            platforms=("ios", "watchos"),
            runtimes=("iOS 27.2", "watchOS 27.2"),
            labels=("local", "apple-silicon"),
        )
        monkeypatch.setattr(
            real_mac_driver,
            "probe_capabilities",
            lambda *, node_id=None, labels=(): ready_mac_manifest,
        )

        degraded_x86sim_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            node_id="local-linux-x86sim",
            status=NodeStatus.DEGRADED,
            supported_platforms=("ios", "watchos"),
            supported_runtimes=("iOS 27.2", "watchOS 27.2"),
            labels=("local",),
        )

        spec = SimboxProjectSpec(
            project_name="watch-pair-cap",
            devices=(
                DeviceSpec(
                    name="iphone18",
                    platform="ios",
                    preset="iphone-18-pro",
                    runtime="iOS 27.2",
                ),
                DeviceSpec(
                    name="watch11",
                    platform="watchos",
                    preset="apple-watch-series-11",
                    runtime="watchOS 27.2",
                    paired_with="iphone18",
                ),
            ),
        )

        # With READY MacNativeDriver (no pair_devices) + DEGRADED pairing-capable linux-x86sim:
        # BOTH dry-run and live apply MUST choose local-linux-x86sim!
        mixed_registry = DriverRegistry()
        mixed_registry.register(real_mac_driver)
        mixed_registry.register(degraded_x86sim_driver)

        dry_res = apply_topology(
            spec,
            paths=paths,
            registry=mixed_registry,
            dry_run=True,
        )
        assert dry_res.ok is True
        assert [(a.action, a.device_name, a.node_id) for a in dry_res.plan.actions] == [
            ("boot", "iphone18", "local-linux-x86sim"),
            ("boot", "watch11", "local-linux-x86sim"),
            ("pair", "watch11", "local-linux-x86sim"),
        ]
        rejected_by_node = dict(dry_res.plan.routes[0].rejected_nodes)
        assert "local-mac-native" in rejected_by_node
        assert "pair_devices" in rejected_by_node["local-mac-native"]

        live_res = apply_topology(
            spec,
            paths=paths,
            registry=mixed_registry,
            dry_run=False,
            record_provenance=False,
        )
        assert live_res.ok is True
        assert [(a.action, a.device_name, a.node_id) for a in live_res.plan.actions] == [
            ("boot", "iphone18", "local-linux-x86sim"),
            ("boot", "watch11", "local-linux-x86sim"),
            ("pair", "watch11", "local-linux-x86sim"),
        ]
        assert [args for name, args in degraded_x86sim_driver.calls if name == "pair_devices"] == [
            ("watch11", "iphone18", False)
        ]

        # When ONLY MacNativeDriver is present, dry-run and live apply both fail on pair_devices.
        mac_only_registry = DriverRegistry()
        mac_only_registry.register(real_mac_driver)
        with pytest.raises(FabricError, match="pair_devices"):
            apply_topology(
                spec,
                paths=_make_paths(tmp_path / "mac-only-dry"),
                registry=mac_only_registry,
                dry_run=True,
            )
        with pytest.raises(FabricError, match="pair_devices"):
            apply_topology(
                spec,
                paths=_make_paths(tmp_path / "mac-only-live"),
                registry=mac_only_registry,
                dry_run=False,
            )

    def test_disabled_node_rejected_in_teardown_and_down_plan_fallback(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path / "disabled-teardown")
        driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            node_id="local-linux-x86sim",
            labels=("local", "linux"),
        )
        registry = DriverRegistry()
        registry.register(driver)

        enabled_spec = SimboxProjectSpec(
            project_name="disabled-down",
            devices=(DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),),
        )
        up_res = apply_topology(
            enabled_spec, paths=paths, registry=registry, record_provenance=False
        )
        assert up_res.ok is True
        driver.calls.clear()

        disabled_spec = SimboxProjectSpec(
            project_name="disabled-down",
            devices=(DeviceSpec(name="iphone18", platform="ios", preset="iphone-18-pro"),),
            nodes=(
                NodeSpec(
                    name="local-linux-x86sim",
                    backend=BackendKind.LINUX_X86SIM,
                    enabled=False,
                ),
            ),
        )
        explicit_ready = driver.probe_capabilities()

        with pytest.raises(FabricError, match="disabled"):
            teardown_topology(
                disabled_spec,
                paths=paths,
                registry=registry,
                nodes=[explicit_ready],
                dry_run=True,
            )
        with pytest.raises(FabricError, match="disabled"):
            teardown_topology(
                disabled_spec,
                paths=paths,
                registry=registry,
                nodes=[explicit_ready],
                dry_run=False,
            )
        assert not any(name == "stop_device" for name, _ in driver.calls)
        assert len(load_topology_state(paths)["projects"]["disabled-down"]["devices"]) == 1

        # plan_topology(action="down") fallback must also refuse disabled nodes.
        with pytest.raises(FabricError):
            plan_topology(disabled_spec, nodes=[explicit_ready], action="down")

    def test_kvm_runtime_alias_enforces_matching_profile_in_plan_and_binding(
        self, tmp_path: Path
    ) -> None:
        # Node with ONLY x86_64 QEMU advertises macos27-x64-hybrid + 26B131, NOT macos27-arm64.
        x86_only_kvm = _make_manifest(
            "local-linux-kvm-vm",
            BackendKind.LINUX_KVM_VM,
            HardwareProvenance.LINUX_KVM,
            platforms=("macos",),
            runtimes=("macos26-x64", "macOS 26.6", "macos27-x64-hybrid", "macOS 27.2.1 (26B131)"),
            labels=("local", "linux", "kvm"),
        )
        arm_spec = SimboxProjectSpec(
            project_name="kvm-arch-check",
            devices=(
                DeviceSpec(
                    name="mac-arm",
                    platform="macos",
                    preset="macos27-arm64",
                    runtime="26B131",
                    backend=BackendKind.LINUX_KVM_VM,
                ),
            ),
        )
        with pytest.raises(FabricError, match="macos27-arm64"):
            plan_topology(arm_spec, nodes=[x86_only_kvm], action="up")

        # Reverse: ARM64-only QEMU node must reject x86_64 preset macos27-x64-hybrid with 26B131.
        arm_only_kvm = _make_manifest(
            "local-linux-kvm-vm",
            BackendKind.LINUX_KVM_VM,
            HardwareProvenance.LINUX_KVM,
            platforms=("macos",),
            runtimes=("macos27-arm64", "macOS 27.2.1 (26B131)"),
            labels=("local", "linux", "kvm"),
        )
        x86_hybrid_spec = SimboxProjectSpec(
            project_name="kvm-arch-check-rev",
            devices=(
                DeviceSpec(
                    name="mac-x64",
                    platform="macos",
                    preset="macos27-x64-hybrid",
                    runtime="26B131",
                    backend=BackendKind.LINUX_KVM_VM,
                ),
            ),
        )
        with pytest.raises(FabricError, match="macos27-x64-hybrid"):
            plan_topology(x86_hybrid_spec, nodes=[arm_only_kvm], action="up")

        # Live binding also rejects when a supplied manifest advertises macos27-arm64
        # but the bound local KVM driver lacks it.
        local_x86_driver = _FakeDriver(
            BackendKind.LINUX_KVM_VM,
            HardwareProvenance.LINUX_KVM,
            node_id="local-linux-kvm-vm",
            supported_platforms=("macos",),
            supported_runtimes=(
                "macos26-x64",
                "macOS 26.6",
                "macos27-x64-hybrid",
                "macOS 27.2.1 (26B131)",
            ),
            labels=("local", "linux", "kvm"),
        )
        registry = DriverRegistry()
        registry.register(local_x86_driver)
        spoofed_arm_manifest = _make_manifest(
            "local-linux-kvm-vm",
            BackendKind.LINUX_KVM_VM,
            HardwareProvenance.LINUX_KVM,
            platforms=("macos",),
            runtimes=("macos27-arm64", "macOS 27.2.1 (26B131)"),
            labels=("local", "linux", "kvm"),
        )
        with pytest.raises(FabricError, match="macos27-arm64"):
            apply_topology(
                arm_spec,
                paths=_make_paths(tmp_path / "kvm-spoof"),
                registry=registry,
                nodes=[spoofed_arm_manifest],
                record_provenance=False,
            )
        assert not any(name == "ensure_device" for name, _ in local_x86_driver.calls)

        # DEGRADED KVM node with zero QEMU binaries (empty supported_runtimes) must also
        # be rejected even when dev.runtime is omitted.
        no_qemu_kvm = _make_manifest(
            "local-linux-kvm-vm",
            BackendKind.LINUX_KVM_VM,
            HardwareProvenance.LINUX_KVM,
            status=NodeStatus.DEGRADED,
            platforms=("macos",),
            runtimes=(),
            labels=("local", "linux", "kvm"),
        )
        arm_no_runtime_spec = SimboxProjectSpec(
            project_name="kvm-no-qemu",
            devices=(
                DeviceSpec(
                    name="mac-arm",
                    platform="macos",
                    preset="macos27-arm64",
                    runtime=None,
                    backend=BackendKind.LINUX_KVM_VM,
                ),
            ),
        )
        with pytest.raises(FabricError, match="macos27-arm64"):
            plan_topology(arm_no_runtime_spec, nodes=[no_qemu_kvm], action="up")

    def test_live_binding_rejects_spoofed_host_os(self, tmp_path: Path) -> None:
        darwin_driver = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            supported_platforms=("ios",),
            supported_runtimes=("iOS 27.2",),
        )
        reg = DriverRegistry()
        reg.register(darwin_driver)
        spoofed_linux_manifest = _make_manifest(
            "local-mac-native",
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            host_os="linux",
            host_arch="arm64",
            platforms=("ios",),
            runtimes=("iOS 27.2",),
            labels=("local",),
        )
        spec = SimboxProjectSpec(
            project_name="host-os-mismatch",
            devices=(DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),),
        )
        with pytest.raises(FabricError, match="collides with local driver identity"):
            apply_topology(
                spec,
                paths=_make_paths(tmp_path / "host-os"),
                registry=reg,
                nodes=(spoofed_linux_manifest,),
                dry_run=False,
                record_provenance=False,
            )
        assert [c for c in darwin_driver.calls if c[0] in ("ensure_device", "boot_device")] == []

    def test_pair_selection_skips_local_node_lacking_boot_runtime_for_fallback(
        self, tmp_path: Path
    ) -> None:
        # Primary local driver lacks required runtime iOS 27.2 (though supplied manifest spoofs it);
        # secondary degraded local driver actually supports both runtimes and pairing.
        bad_primary = _FakeDriver(
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-native",
            host_os="darwin",
            host_arch="arm64",
            supported_platforms=("ios", "watchos"),
            supported_runtimes=("iOS 26.0", "watchOS 26.0"),
        )
        good_fallback = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            node_id="local-linux-x86sim",
            host_os="linux",
            host_arch="x86_64",
            status=NodeStatus.DEGRADED,
            supported_platforms=("ios", "watchos"),
            supported_runtimes=("iOS 27.2", "watchOS 27.2"),
        )
        reg = DriverRegistry()
        reg.register(bad_primary)
        reg.register(good_fallback)
        spoofed_primary = _make_manifest(
            "local-mac-native",
            BackendKind.MAC_NATIVE,
            HardwareProvenance.APPLE_HARDWARE,
            host_os="darwin",
            host_arch="arm64",
            status=NodeStatus.READY,
            platforms=("ios", "watchos"),
            runtimes=("iOS 27.2", "watchOS 27.2"),
            labels=("local",),
        )
        fallback_manifest = good_fallback.probe_capabilities()
        spec = SimboxProjectSpec(
            project_name="pair-fallback",
            devices=(
                DeviceSpec(
                    name="phone", platform="ios", preset="iphone-18-pro", runtime="iOS 27.2"
                ),
                DeviceSpec(
                    name="watch",
                    platform="watchos",
                    preset="apple-watch-s11",
                    runtime="watchOS 27.2",
                    paired_with="phone",
                ),
            ),
        )
        res = apply_topology(
            spec,
            paths=_make_paths(tmp_path / "pair-fb"),
            registry=reg,
            nodes=(spoofed_primary, fallback_manifest),
            dry_run=False,
            record_provenance=False,
        )
        assert res.ok is True
        assert [c for c in bad_primary.calls if c[0] in ("ensure_device", "boot_device")] == []
        assert any(c[0] == "pair_devices" for c in good_fallback.calls)

    def test_v1_topology_migration_rejects_duplicate_physical_id_and_blank_status(
        self, tmp_path: Path
    ) -> None:
        paths = _make_paths(tmp_path / "v1-dup")
        state_path = paths.home / "fabric" / "topology-state.json"
        state_path.parent.mkdir(parents=True, exist_ok=True)
        dup_v1 = {
            "schema_version": 1,
            "project_name": "legacy-proj",
            "status": "active",
            "devices": {
                "phone-a": {
                    "platform": "ios",
                    "preset": "iphone-18-pro",
                    "node_id": "local-mac-native",
                    "backend": "mac-native",
                    "device_id": "AAAAAAAA-0000-0000-0000-00000000000A",
                    "state": "running",
                },
                "phone-b": {
                    "platform": "ios",
                    "preset": "iphone-18-pro",
                    "node_id": "local-mac-native",
                    "backend": "mac-native",
                    "device_id": "aaaaaaaa-0000-0000-0000-00000000000a",
                    "state": "running",
                },
            },
        }
        state_path.write_text(json.dumps(dup_v1), encoding="utf-8")
        with pytest.raises(FabricError, match="Duplicate device"):
            load_topology_state(paths)

        blank_status_v1 = {
            "schema_version": 1,
            "project_name": "legacy-proj",
            "status": "   ",
            "devices": {
                "phone-a": {
                    "platform": "ios",
                    "preset": "iphone-18-pro",
                    "node_id": "local-mac-native",
                    "backend": "mac-native",
                    "device_id": "AAAAAAAA-0000-0000-0000-00000000000A",
                    "state": "running",
                },
            },
        }
        state_path.write_text(json.dumps(blank_status_v1), encoding="utf-8")
        with pytest.raises(FabricError, match="non-empty string"):
            load_topology_state(paths)

    def test_physical_ios_detach_reports_failure_when_teardown_state_write_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from simbox.fabric import topology as topo_mod

        paths = _make_paths(tmp_path / "phys-detach-fail")
        sim_driver = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            node_id="local-linux-x86sim",
            supported_platforms=("ios",),
            supported_runtimes=("iOS 27.2",),
            labels=("local",),
        )
        phys_driver = _FakeDriver(
            BackendKind.PHYSICAL_IOS,
            HardwareProvenance.PHYSICAL_DEVICE,
            node_id="local-physical-ios",
            supported_platforms=("ios",),
            supported_runtimes=("iOS 18.2",),
            labels=("local", "physical-ios", "physical-device"),
        )
        registry = DriverRegistry()
        registry.register(sim_driver)
        registry.register(phys_driver)

        spec = SimboxProjectSpec(
            project_name="mixed-detach-proj",
            devices=(
                DeviceSpec(
                    name="sim-phone",
                    platform="ios",
                    preset="iphone-18-pro",
                    backend=BackendKind.LINUX_X86SIM,
                ),
                DeviceSpec(
                    name="usb-phone",
                    platform="ios",
                    preset="iphone-physical",
                    backend=BackendKind.PHYSICAL_IOS,
                ),
            ),
        )
        up_res = apply_topology(spec, paths=paths, registry=registry, record_provenance=False)
        assert up_res.ok is True

        def _fail_write(*_args: object, **_kwargs: object) -> None:
            raise OSError("ENOSPC persisting teardown state")

        monkeypatch.setattr(topo_mod, "atomic_write_json", _fail_write)
        down_res = teardown_topology(
            spec,
            paths=paths,
            registry=registry,
        )
        assert down_res.ok is False
        by_device = {r.device: r for r in down_res.results}
        # Physical iOS detach must NOT report ok=True when state persistence failed.
        assert by_device["usb-phone"].ok is False
        assert by_device["usb-phone"].action == "detach-device"
        assert by_device["usb-phone"].data["action"] == "release_failed"
        assert "not confirmed" in by_device["usb-phone"].detail.lower()
        # Real simulator stop succeeded on the driver even though state persistence failed.
        assert by_device["sim-phone"].ok is True
        assert by_device["sim-phone"].action == "stop-device"

    def test_fresh_tart_host_routes_and_binds_matching_minor_version_oci_source(
        self, tmp_path: Path
    ) -> None:
        tart_driver = _FakeDriver(
            BackendKind.MAC_TART_VM,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-tart-vm",
            supported_platforms=("macos",),
            supported_runtimes=(
                "macos",
                "macos-13",
                "macos-14",
                "macos-15",
                "macos-26",
                "macos-27",
            ),
            labels=("local", "apple-silicon"),
        )
        registry = DriverRegistry()
        registry.register(tart_driver)

        good_spec = SimboxProjectSpec(
            project_name="tart-minor-oci",
            devices=(
                DeviceSpec(
                    name="ci-runner",
                    platform="macos",
                    preset="registry.example/team/macos-26.2-base:stable",
                    runtime="macos-26.2",
                    backend=BackendKind.MAC_TART_VM,
                ),
            ),
        )
        res = apply_topology(
            good_spec,
            paths=_make_paths(tmp_path / "tart-minor-ok"),
            registry=registry,
            record_provenance=False,
        )
        assert res.ok is True
        assert any(name == "ensure_device" for name, _ in tart_driver.calls)

        # Disagreeing OCI source is rejected during planning.
        bad_spec = SimboxProjectSpec(
            project_name="tart-minor-mismatch",
            devices=(
                DeviceSpec(
                    name="ci-runner",
                    platform="macos",
                    preset="registry.example/team/macos-15-base:stable",
                    runtime="macos-26.2",
                    backend=BackendKind.MAC_TART_VM,
                ),
            ),
        )
        with pytest.raises(FabricError, match="does not support runtime"):
            plan_topology(
                bad_spec,
                nodes=[tart_driver.probe_capabilities()],
                action="up",
            )

        # Local binding rejects when planning manifest accepts macos-26.2 OCI source
        # but the bound local Tart driver does not advertise macos-26 or macos-26.2.
        stale_tart_driver = _FakeDriver(
            BackendKind.MAC_TART_VM,
            HardwareProvenance.APPLE_HARDWARE,
            node_id="local-mac-tart-vm",
            supported_platforms=("macos",),
            supported_runtimes=("macos", "macos-15"),
            labels=("local", "apple-silicon"),
        )
        stale_registry = DriverRegistry()
        stale_registry.register(stale_tart_driver)
        with pytest.raises(
            FabricError, match=r"local driver does not support runtime 'macos-26\.2'"
        ):
            apply_topology(
                good_spec,
                paths=_make_paths(tmp_path / "tart-minor-bind-reject"),
                registry=stale_registry,
                nodes=[
                    _make_manifest(
                        "local-mac-tart-vm",
                        BackendKind.MAC_TART_VM,
                        HardwareProvenance.APPLE_HARDWARE,
                        platforms=("macos",),
                        runtimes=("macos", "macos-26"),
                        labels=("local", "apple-silicon"),
                    )
                ],
                record_provenance=False,
            )
        assert not any(name == "ensure_device" for name, _ in stale_tart_driver.calls)

    @pytest.mark.parametrize(
        ("flag_key", "exc_mode"),
        [
            ("preserve_saved_state", False),
            ("published_live", False),
            ("preserve_saved_state", True),
            ("published_live", True),
        ],
    )
    def test_topology_rollback_suppressed_for_preserved_saved_state_and_published_live(
        self,
        tmp_path: Path,
        flag_key: str,
        exc_mode: bool,
    ) -> None:
        """CR R16 #4 + #5: topology rollback never invokes stop_device on flagged failure/exc."""
        from simbox.fabric.topology import _should_rollback_boot_result

        # Direct helper check: failed result with flag suppresses rollback; normal ok=True still
        # participates in rollback tracking.
        failed_res = DriverActionResult(
            ok=False,
            backend=BackendKind.MAC_TART_VM,
            node_id="local-mac-tart-vm",
            action="boot-device",
            device="mac-vm",
            detail="failed with suppression flag",
            data={
                "lifecycle_transition": "partial_boot",
                "partial_boot": True,
                "cleanup_succeeded": False,
                flag_key: True,
                "boot_transition": {
                    "did_transition": True,
                    "partial_boot": True,
                    "cleanup_succeeded": False,
                    flag_key: True,
                },
            },
        )
        assert _should_rollback_boot_result(failed_res) is False

        ok_res = DriverActionResult(
            ok=True,
            backend=BackendKind.MAC_TART_VM,
            node_id="local-mac-tart-vm",
            action="boot-device",
            device="mac-vm",
            data={
                "lifecycle_transition": "started",
                "did_transition": True,
                "published_live": True,
            },
        )
        assert _should_rollback_boot_result(ok_res) is True

        # End-to-end apply_topology check: stop_device is NEVER called.
        stopped: list[str] = []

        class _SuppressedRollbackDriver(_FakeDriver):
            def __init__(self) -> None:
                super().__init__(
                    BackendKind.MAC_TART_VM,
                    HardwareProvenance.APPLE_HARDWARE,
                    node_id="local-mac-tart-vm",
                    supported_platforms=("macos",),
                    supported_runtimes=("macos", "macos-26"),
                    labels=("local", "apple-silicon"),
                )
                self.last_boot_transition: dict[str, Any] | None = None

            def boot_device(
                self, device_name: str, *, preset: str | None = None, dry_run: bool = False
            ) -> DriverActionResult:
                _ = preset, dry_run
                transition: dict[str, Any] = {
                    "op_id": "op-suppress",
                    "device": device_name,
                    "prior_state": "suspended" if flag_key == "preserve_saved_state" else "stopped",
                    "did_transition": True,
                    "partial_boot": flag_key == "preserve_saved_state",
                    "attempted": True,
                    "cleanup_attempted": flag_key == "preserve_saved_state",
                    "cleanup_succeeded": False if flag_key == "preserve_saved_state" else None,
                    flag_key: True,
                }
                if exc_mode:
                    # CR R17 #12: shared `last_boot_transition` deliberately describes a DIFFERENT
                    # boot with NO veto so this test proves topology honors the exception's own
                    # scoped `boot_transition` veto rather than falling back to shared state!
                    self.last_boot_transition = {
                        "op_id": "op-other-no-veto",
                        "device": "other-vm",
                        "prior_state": "stopped",
                        "did_transition": True,
                        "partial_boot": True,
                        "attempted": True,
                        "cleanup_attempted": True,
                        "cleanup_succeeded": False,
                        "preserve_saved_state": False,
                        "published_live": False,
                    }
                    exc = KeyboardInterrupt(f"interrupted ({flag_key})")
                    object.__setattr__(exc, "boot_op_id", "op-suppress")
                    object.__setattr__(exc, "boot_transition", dict(transition))
                    raise exc
                self.last_boot_transition = transition
                return DriverActionResult(
                    ok=False,
                    backend=self.backend,
                    node_id=self._node_id,
                    action="boot-device",
                    device=device_name,
                    detail=f"failed ({flag_key})",
                    data={
                        "boot_op_id": "op-suppress",
                        "boot_transition": dict(transition),
                        "lifecycle_transition": "partial_boot",
                        "partial_boot": True,
                        "cleanup_succeeded": False,
                        flag_key: True,
                    },
                )

            def stop_device(
                self, device_name: str, *, allow_ambiguous_cli: bool = True, dry_run: bool = False
            ) -> DriverActionResult:
                _ = dry_run
                stopped.append(device_name)
                return super().stop_device(device_name)

        drv = _SuppressedRollbackDriver()
        reg = DriverRegistry()
        reg.register(drv)
        spec = SimboxProjectSpec(
            project_name=f"suppress-{flag_key}-{exc_mode}",
            devices=(
                DeviceSpec(
                    name="mac-vm",
                    platform="macos",
                    preset="macos-26-base",
                    runtime="macos-26",
                    backend=BackendKind.MAC_TART_VM,
                ),
            ),
        )
        if exc_mode:
            with pytest.raises(KeyboardInterrupt, match=flag_key):
                apply_topology(
                    spec,
                    paths=_make_paths(tmp_path / f"topo-{flag_key}-exc"),
                    registry=reg,
                    record_provenance=False,
                )
        else:
            apply_res = apply_topology(
                spec,
                paths=_make_paths(tmp_path / f"topo-{flag_key}-res"),
                registry=reg,
                record_provenance=False,
            )
            assert apply_res.ok is False
        assert stopped == []

    def test_plan_topology_down_releases_physical_ios_without_stop_in_routed_and_fallback_paths(
        self,
    ) -> None:
        """CR R17 #7: `plan_topology(action='down')` emits non-destructive ownership release for
        physical iOS (both routed and fallback) while preserving `stop` for simulators."""
        spec = SimboxProjectSpec(
            project_name="phys-down-plan",
            devices=(
                DeviceSpec(
                    name="sim-phone",
                    platform="ios",
                    preset="iphone-18-pro",
                    backend=BackendKind.LINUX_X86SIM,
                ),
                DeviceSpec(
                    name="usb-phone",
                    platform="ios",
                    preset="iphone-physical",
                    backend=BackendKind.PHYSICAL_IOS,
                ),
            ),
        )

        # Case 1: Successful routing (both nodes READY).
        ready_nodes = [
            _make_manifest(
                "local-linux-x86sim",
                BackendKind.LINUX_X86SIM,
                HardwareProvenance.LINUX_EMULATED,
                platforms=("ios",),
                runtimes=("iOS 27.2",),
                labels=("local",),
            ),
            _make_manifest(
                "local-physical-ios",
                BackendKind.PHYSICAL_IOS,
                HardwareProvenance.PHYSICAL_DEVICE,
                platforms=("ios",),
                runtimes=("iOS 18.2",),
                labels=("local", "physical-ios", "physical-device"),
            ),
        ]
        routed_plan = plan_topology(spec, nodes=ready_nodes, action="down")
        routed_by_dev = {act.device_name: act for act in routed_plan.actions}
        assert routed_by_dev["usb-phone"].action == "noop"
        assert routed_by_dev["usb-phone"].backend is BackendKind.PHYSICAL_IOS
        assert "Release topology ownership" in routed_by_dev["usb-phone"].reason
        assert "without powering it off" in routed_by_dev["usb-phone"].reason
        assert routed_by_dev["sim-phone"].action == "stop"

        # Case 2: Teardown fallback (nodes degraded / offline with no ready route).
        degraded_nodes = [
            _make_manifest(
                "local-linux-x86sim",
                BackendKind.LINUX_X86SIM,
                HardwareProvenance.LINUX_EMULATED,
                status=NodeStatus.DEGRADED,
                platforms=("ios",),
                runtimes=("iOS 27.2",),
                labels=("local",),
            ),
            _make_manifest(
                "local-physical-ios",
                BackendKind.PHYSICAL_IOS,
                HardwareProvenance.PHYSICAL_DEVICE,
                status=NodeStatus.OFFLINE,
                platforms=("ios",),
                runtimes=("iOS 18.2",),
                labels=("local", "physical-ios", "physical-device"),
            ),
        ]
        fallback_plan = plan_topology(spec, nodes=degraded_nodes, action="down")
        fallback_by_dev = {act.device_name: act for act in fallback_plan.actions}
        assert fallback_by_dev["usb-phone"].action == "noop"
        assert fallback_by_dev["usb-phone"].backend is BackendKind.PHYSICAL_IOS
        assert "Release topology ownership" in fallback_by_dev["usb-phone"].reason
        assert "(fallback)" in fallback_by_dev["usb-phone"].reason
        assert fallback_by_dev["sim-phone"].action == "stop"

    def test_round67_teardown_and_rollback_forward_uuid_and_disable_ambiguous_cli(
        self, tmp_path: Path
    ) -> None:
        """CR R67 T19: Topology teardown and rollback pass verified UUIDs with by_uuid=True and
        allow_ambiguous_cli=False to stop_device, even when device_name equals the UUID."""
        udid = "11111111-aaaa-4bbb-8ccc-111111111111"
        paths = SimboxPaths(home=tmp_path / "simbox")
        drv = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={udid: {"udid": udid, "lifecycle_transition": "started"}},
        )
        reg = DriverRegistry()
        reg.register(drv)
        spec = SimboxProjectSpec(
            project_name="uuid-named",
            devices=(DeviceSpec(name=udid, platform="ios", preset="iphone-18-pro"),),
        )
        up = apply_topology(spec, paths=paths, registry=reg, dry_run=False, record_provenance=False)
        assert up.ok, up.errors
        down = teardown_topology(spec, paths=paths, registry=reg, dry_run=False)
        assert down.ok, down.errors
        assert drv.stop_calls == [(udid, True, False, False)]

        # Also exercise rollback directly: first UUID-named device boots, second device fails.
        rb_paths = SimboxPaths(home=tmp_path / "simbox-rollback")
        rb_drv = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={udid: {"udid": udid, "lifecycle_transition": "started"}},
            fail_boot_devices={"second"},
        )
        rb_reg = DriverRegistry()
        rb_reg.register(rb_drv)
        rb_spec = SimboxProjectSpec(
            project_name="uuid-named-rollback",
            devices=(
                DeviceSpec(name=udid, platform="ios", preset="iphone-18-pro"),
                DeviceSpec(name="second", platform="ios", preset="iphone-18-pro"),
            ),
        )
        rb_up = apply_topology(
            rb_spec, paths=rb_paths, registry=rb_reg, dry_run=False, record_provenance=False
        )
        assert rb_up.ok is False
        assert rb_drv.stop_calls == [(udid, True, False, False)]


@pytest.mark.parametrize("kind", ["legacy", "name", "uuid", "typo", False, None, []])
def test_teardown_accepts_only_known_selector_kinds(tmp_path: Path, kind: object) -> None:
    uid = "11111111-aaaa-4bbb-8ccc-111111111111"
    paths = SimboxPaths(home=tmp_path)
    driver = _FakeDriver(
        BackendKind.LINUX_X86SIM,
        HardwareProvenance.LINUX_EMULATED,
        boot_data_by_device={"phone": {"udid": uid, "lifecycle_transition": "started"}},
    )
    registry = DriverRegistry()
    registry.register(driver)
    spec = SimboxProjectSpec(
        project_name="selectors",
        devices=(DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),),
    )
    assert apply_topology(
        spec, paths=paths, registry=registry, dry_run=False, record_provenance=False
    ).ok
    state = paths.home / "fabric" / TOPOLOGY_STATE_FILENAME
    data = json.loads(state.read_bytes())
    row = data["projects"]["selectors"]["devices"][0]
    assert row["device_id"] == uid and row["device_id_kind"] == "uuid"
    if kind == "legacy":
        del row["device_id_kind"]
    else:
        row["device_id_kind"] = kind
    state.write_text(json.dumps(data), encoding="utf-8")
    before = state.read_bytes()

    if kind in ("legacy", "name", "uuid"):
        assert teardown_topology(spec, paths=paths, registry=registry, dry_run=False).ok
        assert driver.stop_calls == [(uid, kind != "name", False, False)]
    else:
        with pytest.raises(FabricError, match="device_id_kind"):
            teardown_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert not driver.stop_calls and state.read_bytes() == before


def test_round68_provisional_rollback_uuid_provenance_exception_target_and_empty_udid_guard(
    tmp_path: Path,
) -> None:
    """CR R68 #6, #7 & body c131a52cc004223e03084981: Provisional partial-boot rollback preserves
    verified UUID provenance (including degraded records on failed rollback), exception tracker
    derives target and kind from the same explicit IDs and rejects conflicts, and empty udid
    cannot authorize UUID teardown."""
    from types import SimpleNamespace

    from simbox.fabric import topology as topo_mod

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"

    # 1. Partial boot failure with verified UUID forwards by_uuid=True on rollback & persists uuid.
    for fail_stop in (False, True):
        paths = SimboxPaths(home=tmp_path / f"partial-{fail_stop}")
        drv = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            boot_data_by_device={
                "phone": {"partial_boot": True, "lifecycle_transition": "started", "udid": udid_a}
            },
            fail_boot_devices={"phone"},
            fail_stop_devices={udid_a} if fail_stop else set(),
        )
        reg = DriverRegistry()
        reg.register(drv)
        spec = SimboxProjectSpec(
            project_name="partial-proj",
            devices=(DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),),
        )
        up = apply_topology(spec, paths=paths, registry=reg, dry_run=False, record_provenance=False)
        assert up.ok is False
        assert drv.stop_calls == [(udid_a, True, False, False)]
        persisted = load_topology_state(paths).get("projects", {})
        if fail_stop:
            dev_row = persisted["partial-proj"]["devices"][0]
            assert dev_row["device_id"] == udid_a and dev_row["device_id_kind"] == "uuid"
        else:
            assert "partial-proj" not in persisted

    # 2. Exception tracker resolves explicit IDs + provenance together and vetoes conflicts.
    for mode in ("id", "shadow", "conflict", "agree", "name"):
        name = udid_b if mode == "shadow" else "phone"
        trans: dict[str, Any] = {"device": name, "did_transition": True, "prior_state": "stopped"}
        if mode != "name":
            trans["device_id"] = udid_a
        if mode in {"conflict", "agree"}:
            trans["udid"] = udid_b if mode == "conflict" else udid_a
        fake_drv = SimpleNamespace(last_boot_transition=trans)
        targets: list[tuple[str, str, BackendKind, str]] = []
        active: dict[Any, dict[str, Any]] = {}
        tracker = topo_mod._BootProvisionalTracker(
            dev=DeviceSpec(name=name, platform="ios", preset="iphone-18-pro"),
            act=SimpleNamespace(node_id="local-x86sim", backend=BackendKind.LINUX_X86SIM),  # type: ignore[arg-type]
            route=None,
            rollback_targets=targets,
            active_devices_state=active,
            executed_routes_by_device={},
        )
        tracker.reconcile_boot_exception(
            driver=fake_drv,  # type: ignore[arg-type]
            clear_if_unknown=False,
            resolved_id=name,
            other_owners_by_name={},
            other_owners_by_id={},
            prior_owned_devices={},
        )
        if mode == "conflict":
            assert targets == [] and active == {}
        else:
            expected_target = name if mode == "name" else udid_a
            assert targets == [(name, expected_target, BackendKind.LINUX_X86SIM, "local-x86sim")]
            rows = [(r["device_id"], r["device_id_kind"]) for r in active.values()]
            assert rows == [(name, "name") if mode == "name" else (udid_a, "uuid")]

    # 3. Empty udid with device_id_kind="uuid" is rejected instead of falling back to device_name.
    paths_e = SimboxPaths(home=tmp_path / "empty-udid")
    drv_e = _FakeDriver(
        BackendKind.LINUX_X86SIM,
        HardwareProvenance.LINUX_EMULATED,
        boot_data_by_device={udid_a: {"udid": udid_a, "lifecycle_transition": "started"}},
    )
    reg_e = DriverRegistry()
    reg_e.register(drv_e)
    spec_e = SimboxProjectSpec(
        project_name="empty-udid-proj",
        devices=(DeviceSpec(name=udid_a, platform="ios", preset="iphone-18-pro"),),
    )
    assert apply_topology(
        spec_e, paths=paths_e, registry=reg_e, dry_run=False, record_provenance=False
    ).ok
    state_file = paths_e.home / "fabric" / TOPOLOGY_STATE_FILENAME
    raw = json.loads(state_file.read_text(encoding="utf-8"))
    item = raw["projects"]["empty-udid-proj"]["devices"][0]
    item.pop("device_id")
    item["udid"] = ""
    state_file.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(FabricError, match="device_id_kind"):
        teardown_topology(spec_e, paths=paths_e, registry=reg_e, dry_run=False)
    assert drv_e.stop_calls == []


@pytest.mark.parametrize("source", ["inventory", "folder", "created", "uninitialized", "rewritten"])
@pytest.mark.parametrize("replacement", [True, False])
def test_round69_topology_state_conflict_x86sim_uuid_rollback_and_ensure_binding(
    tmp_path: Path, source: str, replacement: bool
) -> None:
    """CR R69 F3d & ensure-to-boot pinning:
    - Contradictory device_id vs udid in persisted topology state (tagged or legacy) blocks
      teardown with zero stop_device calls.
    - Automatic LINUX_X86SIM rollback refuses name-only stops without verified UUID provenance.
    - _execute_apply_boot_step pins expected_uuid and expected_device_path from ensure_device."""
    from unittest.mock import Mock

    from simbox.fabric import topology as topo_mod
    from simbox.fabric.drivers import LinuxX86SimDriver
    from simbox.native.client import NativeSimulatorClient
    from simbox.native.models import X86SimDevice

    udid_a = "aaaaaaaa-1111-2222-3333-444444444444"
    udid_b = "bbbbbbbb-1111-2222-3333-444444444444"

    if source == "inventory" and not replacement:
        # 1. Contradictory device_id vs udid rejected on tagged and legacy persisted rows.
        for legacy in (False, True):
            p_st = _make_paths(tmp_path / f"state-conflict-{legacy}")
            d_st = _FakeDriver(
                BackendKind.LINUX_X86SIM,
                HardwareProvenance.LINUX_EMULATED,
                boot_data_by_device={"phone": {"udid": udid_a, "lifecycle_transition": "started"}},
            )
            r_st = DriverRegistry()
            r_st.register(d_st)
            s_st = SimboxProjectSpec(
                project_name="conflict-proj",
                devices=(DeviceSpec("phone", "ios", "iphone-18-pro"),),
            )
            assert apply_topology(
                s_st, paths=p_st, registry=r_st, dry_run=False, record_provenance=False
            ).ok
            st_file = p_st.home / "fabric" / TOPOLOGY_STATE_FILENAME
            raw = json.loads(st_file.read_text(encoding="utf-8"))
            row = raw["projects"]["conflict-proj"]["devices"][0]
            row["udid"] = udid_b
            if legacy:
                row.pop("device_id_kind", None)
            st_file.write_text(json.dumps(raw), encoding="utf-8")
            with pytest.raises(FabricError, match="disagrees"):
                teardown_topology(s_st, paths=p_st, registry=r_st, dry_run=False)
            assert d_st.stop_calls == []

        # 2. Automatic LINUX_X86SIM rollback skips name-only stops without verified UUID provenance.
        p_rb = _make_paths(tmp_path / "x86sim-name-only-rb")
        d_rb = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            fail_boot_devices={"dev2"},
        )
        r_rb = DriverRegistry()
        r_rb.register(d_rb)
        s_rb = SimboxProjectSpec(
            project_name="name-only-rb",
            devices=(
                DeviceSpec("dev1", "ios", "iphone-18-pro"),
                DeviceSpec("dev2", "ios", "iphone-18-pro"),
            ),
        )
        res_rb = apply_topology(
            s_rb, paths=p_rb, registry=r_rb, dry_run=False, record_provenance=False
        )
        assert res_rb.ok is False
        assert d_rb.stop_calls == []
        assert any("missing verified simulator UUID" in e for e in res_rb.errors)
        assert load_topology_state(p_rb)["projects"]["name-only-rb"]["status"] == "degraded"

    # 3. Ensure-to-boot pinning in _execute_apply_boot_step.
    paths = _make_paths(tmp_path / f"bind-{source}-{replacement}")

    def _dev(uid: str) -> X86SimDevice:
        folder = tmp_path / f"device-a64-{uid[0]}-{source}-{replacement}"
        folder.mkdir()
        (folder / "data").mkdir()
        (folder / "sim.env").write_text(f"SIMULATOR_UDID={uid}\n", encoding="utf-8")
        return X86SimDevice(
            id=uid if source == "inventory" else folder.name,
            name="phone",
            model="iPhone 18 Pro",
            os_version="iOS 27.2",
            installed=True,
            state="Stopped",
            home=False,
            responsive=None,
            hung=False,
            memory_mb=0,
            gpu_memory_mb=0,
            cpu_pct=0,
            processes=0,
            uptime_ms=0,
            path=str(folder),
        )

    dev_a, dev_b = _dev(udid_a), _dev(udid_b)
    if source == "uninitialized":
        (Path(dev_a.path) / "sim.env").unlink()
    client = Mock(spec=NativeSimulatorClient)
    client.create_device.return_value = {"name": "phone", "path": dev_a.path}

    def _inv() -> list[X86SimDevice]:
        if client.list_devices.call_count == 1:
            return [] if source in {"created", "uninitialized"} else [dev_a]
        if source == "rewritten" and replacement:
            (Path(dev_a.path) / "sim.env").write_text(
                f"SIMULATOR_UDID={udid_b}\n", encoding="utf-8"
            )
            return [dev_a]
        return [dev_b if replacement else dev_a]

    client.list_devices.side_effect = _inv
    client.start_device.side_effect = FabricError("start boundary")
    turbo = Mock(spec=["list_frozen_devices"])
    turbo.list_frozen_devices.return_value = []
    driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
    targets: list[tuple[str, str, BackendKind, str]] = []
    ok = topo_mod._execute_apply_boot_step(
        clean_spec=Mock(spec=SimboxProjectSpec, project_name="bind-test"),
        dev=DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),
        act=topo_mod.TopologyAction(
            device_name="phone",
            action="boot",
            node_id=driver.node_id,
            backend=driver.backend,
            reason="test",
        ),
        driver=driver,
        route=None,
        other_owners_by_name={},
        other_owners_by_id={},
        prior_owned_devices={},
        active_devices_state={},
        resolved_device_ids={},
        executed_routes_by_device={},
        rollback_targets=targets,
        results=[],
        errors=[],
    )
    assert not ok
    if replacement:
        assert targets == []
    assert client.start_device.call_count == (0 if replacement else 1)
    if not replacement:
        kwargs = client.start_device.call_args.kwargs
        assert kwargs["device_path"] == Path(dev_a.path)
        assert kwargs.get("expected_uuid") == (None if source == "uninitialized" else udid_a)


@pytest.mark.parametrize("case", ["unconfirmed_interrupt", "partial_verified", "partial_conflict"])
def test_round70_topology_rollback_requires_transition_or_non_running_ensure(
    tmp_path: Path, case: str
) -> None:
    """CR R70 PRRT_kwDOWLcHvc7EGyJx: if ensure_device reported a UUID without confirming non-running
    state and boot_device raises KeyboardInterrupt before transitioning, topology skips automatic
    stop and keeps degraded state; partial boot with verified UUID rolls back unless conflicted."""
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = SimboxPaths(home=tmp_path / "home")
    drv = _FakeDriver(
        BackendKind.LINUX_X86SIM,
        HardwareProvenance.LINUX_EMULATED,
        ensure_data_by_device={"phone": {"udid": udid_a}},
    )

    def _boot(device_name: str, **_kw: Any) -> DriverActionResult:
        del device_name
        if case == "unconfirmed_interrupt":
            raise KeyboardInterrupt
        return DriverActionResult(
            ok=False,
            action="boot-device",
            node_id=drv._effective_result_node_id,
            backend=BackendKind.LINUX_X86SIM,
            data={
                "partial_boot": True,
                "lifecycle_transition": "started",
                "udid": udid_a,
                "device_uuid": udid_b if case == "partial_conflict" else udid_a,
            },
        )

    drv.boot_device = _boot  # type: ignore[method-assign]
    reg = DriverRegistry()
    reg.register(drv)
    spec = SimboxProjectSpec(
        project_name="r70-rollback",
        devices=(DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),),
    )
    if case == "unconfirmed_interrupt":
        with pytest.raises(KeyboardInterrupt):
            apply_topology(spec, paths=paths, registry=reg)
        assert drv.stop_calls == []
        saved_state = load_topology_state(paths)
        proj = saved_state.get("projects", {}).get("r70-rollback", {})
        devs = proj.get("devices", [])
        assert len(devs) == 1
        assert devs[0]["device_id"] == udid_a
        assert devs[0]["device_id_kind"] == "uuid"
        assert devs[0]["state"] == "degraded"
        assert devs[0].get("ownership_unconfirmed") is True
        down_res = teardown_topology(spec, paths=paths, registry=reg)
        assert down_res.ok is False
        assert drv.stop_calls == []
    else:
        res = apply_topology(spec, paths=paths, registry=reg)
        assert not res.ok
        assert drv.stop_calls == (
            [(udid_a, True, False, False)] if case == "partial_verified" else []
        )


@pytest.mark.parametrize("mode", ["matching_scoped", "transition_uuid_conflict", "foreign_op_id"])
def test_round71_topology_scoped_boot_transition_conflict_vetoes_rollback(
    tmp_path: Path, mode: str
) -> None:
    """CR R71 Outside #1: topology rejects partial_boot rollback when boot_transition reports a
    conflicting UUID or foreign op_id, while keeping matching op-scoped partial boots eligible."""
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = SimboxPaths(home=tmp_path / "home")
    drv = _FakeDriver(
        BackendKind.LINUX_X86SIM,
        HardwareProvenance.LINUX_EMULATED,
        ensure_data_by_device={"phone": {"udid": udid_a, "state": "stopped"}},
    )

    def _boot(device_name: str, **_kw: Any) -> DriverActionResult:
        del device_name
        transition = {
            "op_id": "other-op" if mode == "foreign_op_id" else "op-1",
            "did_transition": True,
            "device_uuid": udid_b if mode == "transition_uuid_conflict" else udid_a,
        }
        return DriverActionResult(
            ok=False,
            action="boot-device",
            node_id=drv._effective_result_node_id,
            backend=BackendKind.LINUX_X86SIM,
            data={
                "boot_op_id": "op-1",
                "partial_boot": True,
                "lifecycle_transition": "partial_boot",
                "udid": udid_a,
                "boot_transition": transition,
            },
        )

    drv.boot_device = _boot  # type: ignore[method-assign]
    reg = DriverRegistry()
    reg.register(drv)
    spec = SimboxProjectSpec(
        project_name="r71-scoped-rb",
        devices=(DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),),
    )
    res = apply_topology(spec, paths=paths, registry=reg)
    assert not res.ok
    assert drv.stop_calls == ([(udid_a, True, False, False)] if mode == "matching_scoped" else [])


@pytest.mark.parametrize("backend", [BackendKind.LINUX_X86SIM, BackendKind.MAC_NATIVE])
@pytest.mark.parametrize("ensure_state", ["unknown", "shutdown", "running"])
def test_round89_unconfirmed_interrupt_quarantine_teardown_and_reapply_verification(
    tmp_path: Path, backend: BackendKind, ensure_state: str
) -> None:
    """R89 teardown quarantine:
    - A pre-transition KeyboardInterrupt after ensure state='unknown' or 'shutdown' NEVER
      triggers automatic rollback stop on apply OR automatic teardown stop later; uncertainty
      is durably persisted via ownership_unconfirmed=True until a confirmed boot transition
      verifies ownership (reapplying with already_running preserves uncertainty).
    - Running ensure control makes zero stop calls and leaves no state."""
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    paths = _make_paths(tmp_path / f"{backend.value}-{ensure_state}")
    is_mac = backend is BackendKind.MAC_NATIVE
    drv_kwargs: dict[str, Any] = {
        "node_id": "local-mac-native" if is_mac else "local-linux-x86sim",
        "host_os": "darwin" if is_mac else "linux",
        "host_arch": "arm64" if is_mac else "x86_64",
    }
    prov = HardwareProvenance.APPLE_HARDWARE if is_mac else HardwareProvenance.LINUX_EMULATED
    drv = _FakeDriver(
        backend,
        prov,
        ensure_data_by_device={"phone": {"udid": udid_a, "state": ensure_state}},
        **drv_kwargs,
    )

    def _interrupt_boot(device_name: str, **_kw: Any) -> DriverActionResult:
        del device_name
        raise KeyboardInterrupt("before dispatch")

    drv.boot_device = _interrupt_boot  # type: ignore[method-assign]
    reg = DriverRegistry()
    reg.register(drv)
    spec = SimboxProjectSpec(
        project_name="quarantine-proj",
        devices=(DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),),
    )

    with pytest.raises(KeyboardInterrupt, match="before dispatch"):
        apply_topology(spec, paths=paths, registry=reg, record_provenance=False)
    assert drv.stop_calls == []

    if ensure_state == "running":
        assert load_topology_state(paths) == {}
        return

    # Both unknown and shutdown persist ownership_unconfirmed=True and exclude teardown stop.
    saved = load_topology_state(paths)
    dev_row = saved["projects"]["quarantine-proj"]["devices"][0]
    assert dev_row["device_id"] == udid_a
    assert dev_row["state"] == "degraded"
    assert dev_row.get("ownership_unconfirmed") is True

    down_unverified = teardown_topology(spec, paths=paths, registry=reg)
    assert down_unverified.ok is False
    assert drv.stop_calls == []
    assert [act.action for act in down_unverified.plan.actions] == ["noop"]
    assert down_unverified.results[0].data.get("ownership_unconfirmed") is True
    assert down_unverified.results[0].data.get("manual_recovery_required") is True
    still_saved = load_topology_state(paths)
    assert (
        still_saved["projects"]["quarantine-proj"]["devices"][0].get("ownership_unconfirmed")
        is True
    )

    # Reapplying when boot sees already_running (no transition) preserves uncertainty!
    drv_already = _FakeDriver(
        backend,
        prov,
        ensure_data_by_device={"phone": {"udid": udid_a, "state": "running"}},
        boot_data_by_device={
            udid_a: {
                "udid": udid_a,
                "lifecycle_transition": "already_running",
                "prior_state": "running",
            },
            "phone": {
                "udid": udid_a,
                "lifecycle_transition": "already_running",
                "prior_state": "running",
            },
        },
        **drv_kwargs,
    )
    reg_already = DriverRegistry()
    reg_already.register(drv_already)
    reapply_already = apply_topology(
        spec, paths=paths, registry=reg_already, record_provenance=False
    )
    assert reapply_already.ok is True
    after_already = load_topology_state(paths)["projects"]["quarantine-proj"]
    assert after_already["status"] == "degraded"
    assert after_already["devices"][0].get("ownership_unconfirmed") is True
    assert teardown_topology(spec, paths=paths, registry=reg_already).ok is False
    assert drv_already.stop_calls == []

    # Reapplying with a genuine start transition verifies ownership and enables clean teardown!
    drv_verified = _FakeDriver(
        backend,
        prov,
        ensure_data_by_device={"phone": {"udid": udid_a, "state": "shutdown"}},
        boot_data_by_device={
            udid_a: {"udid": udid_a, "lifecycle_transition": "started", "prior_state": "stopped"},
            "phone": {"udid": udid_a, "lifecycle_transition": "started", "prior_state": "stopped"},
        },
        **drv_kwargs,
    )
    reg_verified = DriverRegistry()
    reg_verified.register(drv_verified)
    reapply_verified = apply_topology(
        spec, paths=paths, registry=reg_verified, record_provenance=False
    )
    assert reapply_verified.ok is True
    after_verified = load_topology_state(paths)["projects"]["quarantine-proj"]
    assert after_verified["status"] == "active"
    assert "ownership_unconfirmed" not in after_verified["devices"][0]
    down_verified = teardown_topology(spec, paths=paths, registry=reg_verified)
    assert down_verified.ok is True
    assert len(drv_verified.stop_calls) == 1
    assert load_topology_state(paths)["projects"] == {}


def test_round89_mixed_teardown_invalid_unconfirmed_flag_and_bad_ensure_path(
    tmp_path: Path,
) -> None:
    """R89 topology edge controls:
    1. Teardown on a project with one confirmed device and one ownership_unconfirmed device stops
       ONLY the confirmed device and retains ONLY the unconfirmed device durably.
    2. Non-bool ownership_unconfirmed in topology-state.json fails closed with FabricError.
    3. Malformed explicit device_path in ensure_device fails cleanly before calling boot_device."""
    udid_1 = "11111111-1111-4111-8111-111111111111"
    udid_2 = "22222222-2222-4222-8222-222222222222"
    paths = _make_paths(tmp_path / "mixed-teardown")
    drv = _FakeDriver(
        BackendKind.LINUX_X86SIM,
        HardwareProvenance.LINUX_EMULATED,
        ensure_data_by_device={
            "dev1": {"udid": udid_1, "state": "shutdown"},
            "dev2": {"udid": udid_2, "state": "shutdown"},
        },
        boot_data_by_device={
            udid_1: {"udid": udid_1, "lifecycle_transition": "started"},
            "dev1": {"udid": udid_1, "lifecycle_transition": "started"},
        },
        raise_boot_devices={udid_2: KeyboardInterrupt("before dev2 transition")},
        fail_stop_devices={udid_1},
    )
    reg = DriverRegistry()
    reg.register(drv)
    spec = SimboxProjectSpec(
        project_name="mixed-proj",
        devices=(
            DeviceSpec(name="dev1", platform="ios", preset="iphone-18-pro"),
            DeviceSpec(name="dev2", platform="ios", preset="iphone-18-pro"),
        ),
    )
    with pytest.raises(KeyboardInterrupt, match="before dev2 transition"):
        apply_topology(spec, paths=paths, registry=reg, record_provenance=False)
    # Apply rollback tried ONLY confirmed dev1 (failed), skipped unconfirmed dev2.
    assert [c[0] for c in drv.stop_calls] == [udid_1]
    state = load_topology_state(paths)
    by_id = {d["device_id"]: d for d in state["projects"]["mixed-proj"]["devices"]}
    assert set(by_id.keys()) == {udid_1, udid_2}
    assert "ownership_unconfirmed" not in by_id[udid_1]
    assert by_id[udid_2].get("ownership_unconfirmed") is True

    # Teardown with healthy driver stops ONLY confirmed dev1 and retains unconfirmed dev2.
    drv_ok = _FakeDriver(BackendKind.LINUX_X86SIM, HardwareProvenance.LINUX_EMULATED)
    reg_ok = DriverRegistry()
    reg_ok.register(drv_ok)
    down = teardown_topology(spec, paths=paths, registry=reg_ok)
    assert down.ok is False
    assert [c[0] for c in drv_ok.stop_calls] == [udid_1]
    after = load_topology_state(paths)["projects"]["mixed-proj"]["devices"]
    assert [(d["device_id"], d.get("ownership_unconfirmed")) for d in after] == [(udid_2, True)]

    # Non-bool ownership_unconfirmed in persisted JSON fails closed.
    state_file = paths.home / "fabric" / TOPOLOGY_STATE_FILENAME
    raw = json.loads(state_file.read_text(encoding="utf-8"))
    raw["projects"]["mixed-proj"]["devices"][0]["ownership_unconfirmed"] = "yes"
    state_file.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(FabricError, match="ownership_unconfirmed"):
        load_topology_state(paths)

    # Malformed explicit ensure device_path fails with a path-validation error before boot_device,
    # while a valid path reaches boot_device with the exact forwarded pin on a path-aware driver.
    class _PathPinFakeDriver(_FakeDriver):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self.boot_paths: list[str | None] = []

        def boot_device(
            self,
            device_name: str,
            *,
            preset: str | None = None,
            dry_run: bool = False,
            expected_device_path: Path | str | None = None,
        ) -> DriverActionResult:
            self.boot_paths.append(
                str(expected_device_path) if expected_device_path is not None else None
            )
            return super().boot_device(device_name, preset=preset, dry_run=dry_run)

    for idx, bad_path in enumerate(
        (
            "  ",
            "/worker/device-a64-phone ",
            "/worker/device-a64-phone\n",
            "relative/dir",
        )
    ):
        p_bad = _make_paths(tmp_path / f"bad-path-{idx}")
        drv_bad = _PathPinFakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            ensure_data_by_device={"phone": {"device_path": bad_path}},
        )
        reg_bad = DriverRegistry()
        reg_bad.register(drv_bad)
        spec_bad = SimboxProjectSpec(
            project_name="bad-path-proj",
            devices=(DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),),
        )
        res_bad = apply_topology(spec_bad, paths=p_bad, registry=reg_bad, record_provenance=False)
        assert res_bad.ok is False
        assert any("device_path" in err for err in res_bad.errors), res_bad.errors
        assert drv_bad.boot_paths == []
        assert [c for c in drv_bad.calls if c[0] == "boot_device"] == []
        assert drv_bad.stop_calls == []
        p_good = _make_paths(tmp_path / "good-path")
        drv_good = _PathPinFakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            ensure_data_by_device={"phone": {"device_path": "/worker/device-a64-phone"}},
            boot_data_by_device={"phone": {"udid": udid_1, "lifecycle_transition": "started"}},
        )
        reg_good = DriverRegistry()
        reg_good.register(drv_good)
        spec_good = SimboxProjectSpec(
            project_name="good-path-proj",
            devices=(DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),),
        )
        res_good = apply_topology(
            spec_good, paths=p_good, registry=reg_good, record_provenance=False
        )
        assert res_good.ok is True
        assert drv_good.boot_paths == ["/worker/device-a64-phone"]


@pytest.mark.parametrize("case", ["name", "nested", "conflict", "replaced", "damaged", "legacy"])
def test_linux_rollback_and_teardown_require_consistent_selectors(
    tmp_path: Path, case: str
) -> None:
    paths = _make_paths(tmp_path)
    uid = "11111111-aaaa-4bbb-8ccc-111111111111"
    other = "22222222-aaaa-4bbb-8ccc-222222222222"
    teardown = case in {"damaged", "legacy"}
    data: dict[str, Any] = {"lifecycle_transition": "started", "partial_boot": not teardown}
    if case != "name":
        data["boot"] = {"device_uuid": uid}
    if case == "conflict":
        data["udid"] = other
    if case == "replaced":
        data["boot_transition"] = {"udid": other, "did_transition": True}
    driver = _FakeDriver(
        BackendKind.LINUX_X86SIM,
        HardwareProvenance.LINUX_EMULATED,
        boot_data_by_device={"phone": data},
        fail_boot_devices=set() if teardown else {"phone"},
    )
    registry = DriverRegistry()
    registry.register(driver)
    spec = SimboxProjectSpec(
        project_name="demo", devices=(DeviceSpec("phone", "ios", "iphone-18-pro"),)
    )
    result = apply_topology(
        spec, paths=paths, registry=registry, dry_run=False, record_provenance=False
    )
    assert result.ok is teardown
    if teardown:
        path = paths.home / "fabric" / TOPOLOGY_STATE_FILENAME
        state = json.loads(path.read_bytes())
        row = state["projects"]["demo"]["devices"][0]
        row["udid"] = other
        if case == "legacy":
            del row["device_id_kind"]
        path.write_text(json.dumps(state), encoding="utf-8")
        before = path.read_bytes()
        with pytest.raises(FabricError, match="Contradictory"):
            teardown_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert path.read_bytes() == before
    if case == "name":
        assert any("missing verified simulator UUID" in error for error in result.errors)
    assert driver.stop_calls == ([(uid, True, False, False)] if case == "nested" else [])


def test_round90_tart_generic_macos_embedded_conflicts_vetoes_and_quarantine_reapply(
    tmp_path: Path,
) -> None:
    """CR R90 #4, #5, #6, #7 + F90-1 & F90-4:
    - Generic Tart runtime='macos' routes and binds with unversioned OCI source while versioned
      requests still enforce OCI source version evidence.
    - Flagless embedded boot_transition identity conflicts and rollback vetoes are enforced even
      when a same-operation lookup supplies a positive transition.
    - Quarantined devices require affirmative transition evidence before clearing quarantine.
    - Reapplying a confirmed device after positively observed shutdown + pre-transition interrupt
      downgrades ownership to unconfirmed, whereas observed running retains confirmed ownership."""
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"

    # 1. R90 #4 (PRRT_kwDOWLcHvc7EPNzV): Generic Tart runtime="macos" + unversioned OCI source.
    tart_drv = _FakeDriver(
        BackendKind.MAC_TART_VM,
        HardwareProvenance.APPLE_HARDWARE,
        node_id="local-mac-tart-vm",
        host_os="darwin",
        host_arch="arm64",
        supported_platforms=("macos",),
        supported_runtimes=("macos", "macos-26"),
        labels=("local", "apple-silicon"),
        boot_data_by_device={"ci-runner": {"lifecycle_transition": "started"}},
    )
    tart_reg = DriverRegistry()
    tart_reg.register(tart_drv)
    generic_spec = SimboxProjectSpec(
        project_name="tart-generic",
        devices=(
            DeviceSpec(
                name="ci-runner",
                platform="macos",
                preset="registry.example/team/custom:stable",
                runtime="macos",
                backend=BackendKind.MAC_TART_VM,
            ),
        ),
    )
    planned_generic = plan_topology(
        generic_spec, nodes=[tart_drv.probe_capabilities()], action="up"
    )
    assert planned_generic.actions[0].node_id == "local-mac-tart-vm"
    applied_generic = apply_topology(
        generic_spec,
        paths=_make_paths(tmp_path / "tart-generic"),
        registry=tart_reg,
        record_provenance=False,
    )
    assert applied_generic.ok is True

    # Versioned macos-26.2 still rejects unversioned OCI source in both plan and local binding.
    bad_ver_spec = SimboxProjectSpec(
        project_name="tart-ver-bad",
        devices=(
            DeviceSpec(
                name="ci-runner",
                platform="macos",
                preset="registry.example/team/custom:stable",
                runtime="macos-26.2",
                backend=BackendKind.MAC_TART_VM,
            ),
        ),
    )
    with pytest.raises(FabricError, match="does not support runtime"):
        plan_topology(bad_ver_spec, nodes=[tart_drv.probe_capabilities()], action="up")
    with pytest.raises(FabricError, match="does not support runtime"):
        apply_topology(
            bad_ver_spec,
            paths=_make_paths(tmp_path / "tart-ver-bad"),
            registry=tart_reg,
            record_provenance=False,
        )

    good_ver_spec = SimboxProjectSpec(
        project_name="tart-ver-good",
        devices=(
            DeviceSpec(
                name="ci-runner",
                platform="macos",
                preset="registry.example/team/macos-26.2-base:stable",
                runtime="macos-26.2",
                backend=BackendKind.MAC_TART_VM,
            ),
        ),
    )
    assert (
        apply_topology(
            good_ver_spec,
            paths=_make_paths(tmp_path / "tart-ver-good"),
            registry=tart_reg,
            record_provenance=False,
        ).ok
        is True
    )

    # 2. R90 #5 & #6 (PRRT_kwDOWLcHvc7EPNzY & PRRT_kwDOWLcHvc7EPNzc):
    # Flagless embedded identity conflicts & exception vetoes beat positive lookup transitions.
    class _LookupTransitionDriver(_FakeDriver):
        def __init__(self, *args: Any, lookup_rec: dict[str, Any] | None = None, **kwargs: Any):
            super().__init__(*args, **kwargs)
            self._lookup_rec = lookup_rec

        def get_boot_transition(self, op_id: str) -> dict[str, Any] | None:
            if self._lookup_rec is None:
                return None
            rec = dict(self._lookup_rec)
            rec.setdefault("op_id", op_id)
            return rec

    spec = SimboxProjectSpec(
        project_name="r90-proj",
        devices=(DeviceSpec(name="phone", platform="ios", preset="iphone-18-pro"),),
    )

    # 2a. Normal apply: flagless embedded udid=B conflicts with result A + lookup A.
    p_conflict = _make_paths(tmp_path / "embedded-conflict-normal")
    conflict_boot = {
        "udid": udid_a,
        "boot_op_id": "op-1",
        "boot_transition": {"udid": udid_b},
    }
    drv_conflict = _LookupTransitionDriver(
        BackendKind.LINUX_X86SIM,
        HardwareProvenance.LINUX_EMULATED,
        ensure_data_by_device={"phone": {"udid": udid_a}},
        boot_data_by_device={"phone": conflict_boot, udid_a: conflict_boot},
        lookup_rec={"udid": udid_a, "did_transition": True},
    )
    reg_conflict = DriverRegistry()
    reg_conflict.register(drv_conflict)
    res_conflict = apply_topology(
        spec, paths=p_conflict, registry=reg_conflict, record_provenance=False
    )
    assert res_conflict.ok is False
    assert drv_conflict.stop_calls == []
    assert load_topology_state(p_conflict) == {}

    # 2b. Exception apply: flagless embedded udid=B vs lookup A suppresses rollback;
    # flagless embedded vetoes suppress rollback; clean lookup control stops A.
    for exc_case in (
        "embedded_udid_b",
        "preserve_saved_state",
        "cleanup_succeeded",
        "rollback_unauthorized",
        "lookup_control",
    ):
        p_exc = _make_paths(tmp_path / f"exc-{exc_case}")
        ki = KeyboardInterrupt(f"interrupt-{exc_case}")
        object.__setattr__(ki, "boot_op_id", "op-exc")
        if exc_case == "embedded_udid_b":
            object.__setattr__(ki, "boot_transition", {"udid": udid_b})
        elif exc_case != "lookup_control":
            object.__setattr__(ki, "boot_transition", {"udid": udid_a, exc_case: True})
        drv_exc = _LookupTransitionDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            ensure_data_by_device={"phone": {"udid": udid_a, "state": "shutdown"}},
            raise_boot_devices={"phone": ki, udid_a: ki},
            lookup_rec={"op_id": "op-exc", "udid": udid_a, "did_transition": True},
        )
        reg_exc = DriverRegistry()
        reg_exc.register(drv_exc)
        with pytest.raises(KeyboardInterrupt, match=f"interrupt-{exc_case}"):
            apply_topology(spec, paths=p_exc, registry=reg_exc, record_provenance=False)
        if exc_case == "lookup_control":
            assert [c[0] for c in drv_exc.stop_calls] == [udid_a]
        else:
            assert drv_exc.stop_calls == []

    # 3. R90 #7 (PRRT_kwDOWLcHvc7EPNzi) + F90-1: Quarantine never clears without affirmative start.
    for backend, prov in (
        (BackendKind.LINUX_X86SIM, HardwareProvenance.LINUX_EMULATED),
        (BackendKind.MAC_NATIVE, HardwareProvenance.APPLE_HARDWARE),
    ):
        for reapply_case in (
            "bare_ok",
            "did_transition_none",
            "missing_op_id",
            "scoped_already_booted",
            "nominal_start_unknown_scoped",
            "affirmative_start",
        ):
            p_q = _make_paths(tmp_path / f"quarantine-{backend.value}-{reapply_case}")
            drv_seed = _FakeDriver(
                backend,
                prov,
                node_id=f"local-{backend.value}",
                host_os="darwin" if backend is BackendKind.MAC_NATIVE else "linux",
                host_arch="arm64" if backend is BackendKind.MAC_NATIVE else "x86_64",
                ensure_data_by_device={"phone": {"udid": udid_a, "state": "Shutdown"}},
                raise_boot_devices={
                    "phone": KeyboardInterrupt("seed interrupt"),
                    udid_a: KeyboardInterrupt("seed interrupt"),
                },
            )
            reg_seed = DriverRegistry()
            reg_seed.register(drv_seed)
            with pytest.raises(KeyboardInterrupt, match="seed interrupt"):
                apply_topology(spec, paths=p_q, registry=reg_seed, record_provenance=False)
            seeded = load_topology_state(p_q)["projects"]["r90-proj"]["devices"][0]
            assert seeded["ownership_unconfirmed"] is True

            lookup_rec: dict[str, Any] | None = None
            boot_data: dict[str, Any]
            if reapply_case == "bare_ok":
                boot_data = {"udid": udid_a}
            elif reapply_case == "did_transition_none":
                boot_data = {"udid": udid_a, "did_transition": None}
            elif reapply_case == "missing_op_id":
                boot_data = {"udid": udid_a, "boot_op_id": "missing-op"}
            elif reapply_case == "scoped_already_booted":
                boot_data = {"udid": udid_a, "boot_op_id": "op-ab"}
                lookup_rec = {"op_id": "op-ab", "udid": udid_a, "already_booted": True}
            elif reapply_case == "nominal_start_unknown_scoped":
                boot_data = {
                    "udid": udid_a,
                    "boot_op_id": "op-unk",
                    "lifecycle_transition": "started",
                }
                lookup_rec = {"op_id": "op-unk", "udid": udid_a, "did_transition": None}
            else:
                boot_data = {
                    "udid": udid_a,
                    "boot_op_id": "op-ok",
                    "lifecycle_transition": "started",
                }
                lookup_rec = {"op_id": "op-ok", "udid": udid_a, "did_transition": True}

            drv_re = _LookupTransitionDriver(
                backend,
                prov,
                node_id=f"local-{backend.value}",
                host_os="darwin" if backend is BackendKind.MAC_NATIVE else "linux",
                host_arch="arm64" if backend is BackendKind.MAC_NATIVE else "x86_64",
                ensure_data_by_device={"phone": {"udid": udid_a, "state": "Running"}},
                boot_data_by_device={"phone": boot_data, udid_a: boot_data},
                lookup_rec=lookup_rec,
            )
            reg_re = DriverRegistry()
            reg_re.register(drv_re)
            res_re = apply_topology(spec, paths=p_q, registry=reg_re, record_provenance=False)
            assert res_re.ok is True
            re_dev = load_topology_state(p_q)["projects"]["r90-proj"]["devices"][0]
            down = teardown_topology(spec, paths=p_q, registry=reg_re)
            if reapply_case == "affirmative_start":
                assert re_dev.get("ownership_unconfirmed") is not True
                assert down.ok is True
                assert [c[0] for c in drv_re.stop_calls] == [udid_a]
            else:
                assert re_dev.get("ownership_unconfirmed") is True
                assert down.ok is False
                assert drv_re.stop_calls == []

    # 4. F90-4: Confirmed ownership downgrades to unconfirmed if reapply positively observes
    # shutdown and is interrupted before any transition, while observed running preserves it.
    for observed_state in ("Shutdown", "Running"):
        p_f4 = _make_paths(tmp_path / f"f90-4-{observed_state}")
        drv_init = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            ensure_data_by_device={"phone": {"udid": udid_a, "state": "Shutdown"}},
            boot_data_by_device={
                "phone": {"udid": udid_a, "lifecycle_transition": "started"},
                udid_a: {"udid": udid_a, "lifecycle_transition": "started"},
            },
        )
        reg_init = DriverRegistry()
        reg_init.register(drv_init)
        assert apply_topology(spec, paths=p_f4, registry=reg_init, record_provenance=False).ok

        drv_int = _FakeDriver(
            BackendKind.LINUX_X86SIM,
            HardwareProvenance.LINUX_EMULATED,
            ensure_data_by_device={"phone": {"udid": udid_a, "state": observed_state}},
            raise_boot_devices={
                "phone": KeyboardInterrupt("reapply pre-transition"),
                udid_a: KeyboardInterrupt("reapply pre-transition"),
            },
        )
        reg_int = DriverRegistry()
        reg_int.register(drv_int)
        with pytest.raises(KeyboardInterrupt, match="reapply pre-transition"):
            apply_topology(spec, paths=p_f4, registry=reg_int, record_provenance=False)
        st = load_topology_state(p_f4)["projects"]["r90-proj"]["devices"][0]
        down = teardown_topology(spec, paths=p_f4, registry=reg_int)
        if observed_state == "Shutdown":
            assert st.get("ownership_unconfirmed") is True
            assert down.ok is False
            assert drv_int.stop_calls == []
        else:
            assert st.get("ownership_unconfirmed") is not True
            assert down.ok is True
            assert [c[0] for c in drv_int.stop_calls] == [udid_a]
