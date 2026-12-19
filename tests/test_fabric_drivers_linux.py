"""Isolated unit tests for SimboxDriver protocol, DriverRegistry, and Linux built-in drivers."""

# Synthetic executable source is intentionally kept readable as a shell-facing fixture.
# ruff: noqa: E501

from __future__ import annotations

import contextlib
import errno
import json
import linecache
import os
import signal
import socket
import subprocess
import sys
import textwrap
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from simbox.core.host import HostVulkanGpuProbe
from simbox.engine.models import EngineStatus
from simbox.errors import FabricError, IphoneBridgeError, QmpError, SubprocessError, VmError
from simbox.fabric.drivers.linux_kvm_vm import (
    LINUX_KVM_VM_SUPPORTED_PLATFORMS,
    LINUX_KVM_VM_SUPPORTED_STEPS,
    LinuxKvmVmDriver,
)
from simbox.fabric.drivers.linux_x86sim import (
    LINUX_X86SIM_SUPPORTED_STEPS,
    LinuxX86SimDriver,
)
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    DriverActionResult,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    RouteRequirements,
    SimboxProjectSpec,
    StepKind,
)
from simbox.fabric.protocol import (
    DriverRegistry,
    PairingCapableDriver,
    SimboxDriver,
    host_cpu_cores,
    host_memory_gb,
)
from simbox.fabric.router import PolicyRouter
from simbox.fabric.topology import apply_topology, plan_topology
from simbox.native.client import NativeSimulatorClient
from simbox.native.models import (
    NativeBootResult,
    X86SimCheckItem,
    X86SimDevice,
    X86SimGpu,
    X86SimGpuReport,
    X86SimInstallStatus,
    X86SimReadiness,
    X86SimRuntime,
)
from simbox.paths import SimboxPaths
from simbox.qmp import QmpClient
from simbox.turbo.client import NativeTurboClient
from simbox.turbo.freeze import FrozenDeviceRecord
from simbox.vm import VmManager, VmRecord, VmWakeResult, register_vm

_APPLE_ONLY_STEPS: frozenset[StepKind] = frozenset(
    {
        StepKind.SIGN,
        StepKind.ARCHIVE,
        StepKind.RELEASE,
        StepKind.KMP_LINK,
        StepKind.XCODE_ASSET,
    }
)


def _make_paths(tmp_path: Path) -> SimboxPaths:
    return SimboxPaths(home=tmp_path / "simbox-home")


def _make_x86sim_device(
    name: str = "iphone-1",
    state: str = "running",
    *,
    os_version: str = "27.2",
    home: bool | None = None,
    hung: bool = False,
) -> X86SimDevice:
    return X86SimDevice(
        id="DEV-001",
        name=name,
        model="iPhone 18 Pro",
        os_version=os_version,
        installed=True,
        state=state,
        home=(state == "running") if home is None else home,
        responsive=state == "running" and not hung,
        hung=hung,
        memory_mb=1200.0,
        gpu_memory_mb=256.0,
        cpu_pct=1.2,
        processes=42,
        uptime_ms=5000,
        path="/isolated/devices/DEV-001",
        gpu_name="AMD Radeon RX 7900",
    )


def _make_engine_status(
    *,
    installed: bool = True,
    with_qemu: bool = True,
    version: str | None = "0.9.1",
) -> EngineStatus:
    return EngineStatus(
        installed=installed,
        version=version if installed else None,
        tag=f"v{version}" if installed and version else None,
        source="github-release" if installed else None,
        engine_root=Path("/isolated/engine") if installed else None,
        reims_ctl=Path("/isolated/engine/bin/reims-ctl") if installed else None,
        qemu_x86_64=Path("/isolated/engine/qemu/bin/qemu-system-x86_64")
        if (installed and with_qemu)
        else None,
        qemu_aarch64=Path("/isolated/engine/qemu/bin/qemu-system-aarch64")
        if (installed and with_qemu)
        else None,
        tools={},
        manifest_path=None,
    )


class _DummyDriver:
    """Minimal structural implementation of SimboxDriver for registry tests."""

    def __init__(
        self,
        backend: BackendKind,
        provenance: HardwareProvenance,
        *,
        probe_error: Exception | None = None,
    ) -> None:
        self._backend = backend
        self._provenance = provenance
        self._probe_error = probe_error

    @property
    def backend(self) -> BackendKind:
        return self._backend

    @property
    def provenance(self) -> HardwareProvenance:
        return self._provenance

    def probe_capabilities(
        self, *, node_id: str | None = None, labels: tuple[str, ...] = ()
    ) -> NodeCapabilityManifest:
        if self._probe_error is not None:
            raise self._probe_error
        return NodeCapabilityManifest(
            node_id=node_id or f"local-{self._backend.value}",
            backend=self._backend,
            provenance=self._provenance,
            status=NodeStatus.READY,
            host_os="linux",
            host_arch="x86_64",
            cpu_cores=8,
            memory_gb=32.0,
            labels=("local", *labels),
        )

    def list_devices(self) -> list[dict[str, Any]]:
        return []

    def ensure_device(self, spec: DeviceSpec, *, dry_run: bool = False) -> DriverActionResult:
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=f"local-{self._backend.value}",
            action="ensure-device",
            device=spec.name,
        )

    def boot_device(
        self, device_name: str, *, preset: str | None = None, dry_run: bool = False
    ) -> DriverActionResult:
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=f"local-{self._backend.value}",
            action="boot-device",
            device=device_name,
        )

    def stop_device(self, device_name: str, *, dry_run: bool = False) -> DriverActionResult:
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=f"local-{self._backend.value}",
            action="stop-device",
            device=device_name,
        )

    def install_app(
        self, device_name: str, app_path: Path, *, timeout: float = 120.0
    ) -> DriverActionResult:
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=f"local-{self._backend.value}",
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
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=f"local-{self._backend.value}",
            action="launch-app",
            device=device_name,
        )

    def screenshot(
        self, device_name: str, output_path: Path, *, timeout: float = 30.0
    ) -> DriverActionResult:
        return DriverActionResult(
            ok=True,
            backend=self._backend,
            node_id=f"local-{self._backend.value}",
            action="screenshot",
            device=device_name,
        )


# ---------------------------------------------------------------------------
# Host probes (COMMON_ISSUES.md §6 & §10)
# ---------------------------------------------------------------------------


class TestHostProbes:
    def test_host_memory_gb_reads_proc_meminfo(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_meminfo = tmp_path / "meminfo"
        fake_meminfo.write_text(
            "MemTotal:       33554432 kB\nMemFree:        16777216 kB\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", fake_meminfo)
        assert host_memory_gb() == 32.0

    def test_host_memory_gb_falls_back_to_sysconf_when_meminfo_missing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        missing = tmp_path / "no-such-meminfo"
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", missing)

        def fake_sysconf(name: str) -> int:
            if name == "SC_PAGE_SIZE":
                return 4096
            if name == "SC_PHYS_PAGES":
                return 4 * 1024 * 1024  # 16 GiB
            raise ValueError(name)

        monkeypatch.setattr(os, "sysconf", fake_sysconf)
        assert host_memory_gb() == 16.0

    def test_host_memory_gb_never_returns_non_positive_when_all_probes_fail(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        missing = tmp_path / "no-such-meminfo"
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", missing)
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)
        result = host_memory_gb()
        assert result > 0.0

    def test_host_cpu_cores_fallback_when_unavailable(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(os, "cpu_count", lambda: None)
        assert host_cpu_cores() == 1
        monkeypatch.setattr(os, "cpu_count", lambda: 0)
        assert host_cpu_cores() == 1
        monkeypatch.setattr(os, "cpu_count", lambda: 16)
        assert host_cpu_cores() == 16


# ---------------------------------------------------------------------------
# Protocol conformance & DriverRegistry
# ---------------------------------------------------------------------------


class TestDriverRegistry:
    def test_builtin_linux_drivers_conform_to_protocol(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        x86_driver = LinuxX86SimDriver(paths=paths)
        kvm_driver = LinuxKvmVmDriver(paths=paths)
        assert isinstance(x86_driver, SimboxDriver)
        assert isinstance(kvm_driver, SimboxDriver)
        assert not isinstance(object(), SimboxDriver)
        assert isinstance(x86_driver, PairingCapableDriver)
        assert not isinstance(kvm_driver, PairingCapableDriver)
        assert not isinstance(object(), PairingCapableDriver)

    def test_register_duplicate_replace_get_and_missing(self) -> None:
        reg = DriverRegistry()
        d1 = _DummyDriver(BackendKind.LINUX_X86SIM, HardwareProvenance.LINUX_EMULATED)
        d2 = _DummyDriver(BackendKind.LINUX_X86SIM, HardwareProvenance.LINUX_EMULATED)
        d_kvm = _DummyDriver(BackendKind.LINUX_KVM_VM, HardwareProvenance.LINUX_KVM)

        with pytest.raises(FabricError, match="does not conform"):
            reg.register(object())  # type: ignore[arg-type]

        reg.register(d1)
        assert reg.has(BackendKind.LINUX_X86SIM) is True
        assert reg.has(BackendKind.LINUX_KVM_VM) is False
        assert reg.get(BackendKind.LINUX_X86SIM) is d1
        assert reg.backends() == (BackendKind.LINUX_X86SIM,)
        assert reg.all_drivers() == (d1,)

        with pytest.raises(FabricError, match="already registered"):
            reg.register(d2)

        reg.register(d2, replace=True)
        assert reg.get(BackendKind.LINUX_X86SIM) is d2

        reg.register(d_kvm)
        assert reg.backends() == (BackendKind.LINUX_X86SIM, BackendKind.LINUX_KVM_VM)

        with pytest.raises(FabricError) as exc_info:
            reg.get(BackendKind.MAC_NATIVE)
        assert exc_info.value.hint is not None
        assert "linux-x86sim" in exc_info.value.hint
        assert "linux-kvm-vm" in exc_info.value.hint

    def test_probe_all_isolates_driver_failures(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)

        reg = DriverRegistry()
        reg.register(
            _DummyDriver(
                BackendKind.LINUX_X86SIM,
                HardwareProvenance.LINUX_EMULATED,
                probe_error=SubprocessError("x86sim crashed"),
            )
        )
        reg.register(
            _DummyDriver(
                BackendKind.MAC_NATIVE,
                HardwareProvenance.APPLE_HARDWARE,
                probe_error=OSError(errno.ENOSYS, "not supported"),
            )
        )
        reg.register(_DummyDriver(BackendKind.LINUX_KVM_VM, HardwareProvenance.LINUX_KVM))

        manifests = reg.probe_all(labels=("ci",))
        assert len(manifests) == 3

        by_backend = {m.backend: m for m in manifests}
        assert by_backend[BackendKind.LINUX_X86SIM].status is NodeStatus.OFFLINE
        assert any("x86sim crashed" in w for w in by_backend[BackendKind.LINUX_X86SIM].warnings)
        assert "ci" in by_backend[BackendKind.LINUX_X86SIM].labels

        assert by_backend[BackendKind.MAC_NATIVE].status is NodeStatus.UNSUPPORTED
        assert by_backend[BackendKind.LINUX_KVM_VM].status is NodeStatus.READY
        assert "ci" in by_backend[BackendKind.LINUX_KVM_VM].labels


# ---------------------------------------------------------------------------
# LinuxX86SimDriver
# ---------------------------------------------------------------------------


class TestLinuxX86SimDriver:
    def test_real_subprocess_lifecycle_with_synthetic_x86sim(self, tmp_path: Path) -> None:
        """Exercise the driver through a disposable executable, without mocking client calls."""
        state = tmp_path / "fixture-state.json"
        fixture = tmp_path / "x86sim-fixture"
        fixture.write_text(
            textwrap.dedent(
                f"""\
                #!/usr/bin/env python3
                import json, pathlib, sys
                p = pathlib.Path({str(state)!r})
                device_path = p.parent / "device"
                d = json.loads(p.read_text()) if p.exists() else {{"devices": {{}}}}
                a = sys.argv[1:]
                name = next((x for x in a if x == "fixture-phone"), "fixture-phone")
                if a[:3] == ["device", "list", "--json"]:
                    phones = [{{"id": x["uuid"], "name": n, "uuid": x["uuid"], "model": "iPhone 18 Pro",  # noqa: E501
                        "os": "iOS 27.2", "state": x["state"], "home": x["state"] == "running",
                        "path": str(p.parent / "device"), "installed": True}}
                        for n, x in d["devices"].items()]
                    print(json.dumps({{"schema": 1, "phones": phones}}))
                elif a[:2] == ["device", "create"]:
                    dev = d["devices"].setdefault(name, {{"state": "stopped", "uuid": "11111111-aaaa-4bbb-8ccc-111111111111"}})  # noqa: E501
                    device_path.mkdir(exist_ok=True); (device_path / "sim.env").write_text("SIMULATOR_UDID=" + dev["uuid"] + "\\n")  # noqa: E501
                    dev["state"] = "stopped"; p.write_text(json.dumps(d)); print(device_path)
                elif a and a[0] == "start":
                    dev = d["devices"][name]
                    dev["state"] = "running"; p.write_text(json.dumps(d)); print("started")
                elif len(a) >= 3 and a[:3] == ["--phone", name, "wait"]:
                    print("home")
                elif a and a[0] == "stop":
                    dev = d["devices"][name]
                    dev["state"] = "stopped"; p.write_text(json.dumps(d)); print("stopped")
                elif len(a) >= 3 and a[:3] == ["--phone", name, "install"]:
                    dev = d["devices"][name]
                    dev["installed_app"] = a[3]; p.write_text(json.dumps(d)); print("installed")
                elif len(a) >= 3 and a[:3] == ["--phone", name, "launch"]:
                    dev = d["devices"][name]
                    dev["launched"] = a[3]; p.write_text(json.dumps(d)); print("launched")
                else:
                    print("ok")
                """,
            ),
            encoding="utf-8",
        )
        fixture.chmod(0o755)
        app = tmp_path / "Probe.app"
        app.mkdir()
        paths = _make_paths(tmp_path)
        driver = LinuxX86SimDriver(paths=paths, binary_path=fixture)
        spec = DeviceSpec(
            name="fixture-phone",
            platform="ios",
            preset="iphone18",
            backend=BackendKind.LINUX_X86SIM,
        )
        ensured = driver.ensure_device(spec)
        assert ensured.ok and ensured.data["created"] is True
        booted = driver.boot_device("fixture-phone", preset="iphone18")
        assert booted.ok and booted.data["lifecycle_transition"] == "started"
        installed = driver.install_app("fixture-phone", app)
        launched = driver.launch_app("fixture-phone", "com.example.probe")
        assert installed.ok and launched.ok
        recorded = json.loads(state.read_text())["devices"]["fixture-phone"].get("installed_app")
        assert recorded == str(app)
        stopped = driver.stop_device("fixture-phone")
        assert stopped.ok
        restarted = driver.boot_device("fixture-phone", preset="iphone18")
        assert restarted.ok and restarted.data["prior_state"] == "stopped"
        driver.stop_device("fixture-phone")
        assert (
            json.loads(state.read_text())["devices"]["fixture-phone"]["launched"]
            == "com.example.probe"
        )

    def test_probe_unsupported_os_skips_linux_commands(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "platform", "darwin")
        monkeypatch.setattr("platform.machine", lambda: "arm64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)

        get_status_spy = MagicMock(side_effect=AssertionError("must not call get_x86sim_status"))
        monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.get_x86sim_status", get_status_spy)

        driver = LinuxX86SimDriver(paths=_make_paths(tmp_path))
        manifest = driver.probe_capabilities(labels=("team-a",))

        assert driver.backend is BackendKind.LINUX_X86SIM
        assert driver.provenance is HardwareProvenance.LINUX_EMULATED
        assert manifest.status is NodeStatus.UNSUPPORTED
        assert manifest.host_os == "darwin"
        assert manifest.host_arch == "arm64"
        assert manifest.supported_steps == ()
        assert manifest.warnings
        assert "team-a" in manifest.labels
        get_status_spy.assert_not_called()

    def test_probe_unsupported_arch_on_linux(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "aarch64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)

        get_status_spy = MagicMock(side_effect=AssertionError("must not call get_x86sim_status"))
        monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.get_x86sim_status", get_status_spy)

        driver = LinuxX86SimDriver(paths=_make_paths(tmp_path))
        manifest = driver.probe_capabilities()
        assert manifest.status is NodeStatus.UNSUPPORTED
        assert manifest.host_arch == "aarch64"
        assert "linux" in manifest.labels
        get_status_spy.assert_not_called()

    def test_probe_uninstalled_returns_offline(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_x86sim.get_x86sim_status",
            lambda _paths: X86SimInstallStatus(installed=False, binary_path=None),
        )

        driver = LinuxX86SimDriver(paths=_make_paths(tmp_path))
        manifest = driver.probe_capabilities()
        assert manifest.status is NodeStatus.OFFLINE
        assert manifest.warnings
        assert manifest.supported_steps == ()
        assert set(manifest.supported_steps).isdisjoint(_APPLE_ONLY_STEPS)

        # Also verify OFFLINE on get_x86sim_status error never advertises steps.
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_x86sim.get_x86sim_status",
            MagicMock(side_effect=OSError("disk error")),
        )
        err_manifest = driver.probe_capabilities()
        assert err_manifest.status is NodeStatus.OFFLINE
        assert err_manifest.supported_steps == ()

    def test_probe_ready_with_hardware_gpu_and_no_fuse_env(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        fake_meminfo = tmp_path / "meminfo"
        fake_meminfo.write_text("MemTotal:       67108864 kB\n", encoding="utf-8")
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", fake_meminfo)
        monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: False)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_x86sim.get_x86sim_status",
            lambda _paths: X86SimInstallStatus(
                installed=True,
                binary_path=tmp_path / "x86sim.AppImage",
                version="0.5.0",
                tag="v0.5.0",
            ),
        )

        seen_envs: list[dict[str, str] | None] = []

        def fake_readiness(**kwargs: Any) -> X86SimReadiness:
            seen_envs.append(kwargs.get("env_overrides"))
            return X86SimReadiness(
                binary_path=tmp_path / "x86sim.AppImage",
                ready=True,
                host_capable=True,
                udmabuf_shared=True,
                rootless_darling=True,
                aot_available=True,
                can_boot_now=True,
                mem_available_mb=40000,
                checks=(X86SimCheckItem(name="Darling", level="ok", detail="without root"),),
            )

        def fake_list_runtimes(
            client_self: NativeSimulatorClient, platform_filter: str = "ios", **_kwargs: Any
        ) -> list[X86SimRuntime]:
            assert platform_filter == "all"
            seen_envs.append(client_self._env_overrides)
            return [
                X86SimRuntime(build="24B8117", name="iOS 27.2", size_gb=8.1, downloaded=True),
                X86SimRuntime(build="24S118", name="watchOS 27.2", size_gb=3.2, downloaded=False),
            ]

        def fake_gpu(**kwargs: Any) -> X86SimGpuReport:
            seen_envs.append(kwargs.get("env_overrides"))
            return X86SimGpuReport(
                gpus=(
                    X86SimGpu(
                        index=0,
                        gpu_type="discrete",
                        name="NVIDIA GeForce RTX 4090",
                        is_auto=True,
                        driver="nvidia",
                    ),
                    X86SimGpu(
                        index=1,
                        gpu_type="cpu",
                        name="llvmpipe",
                        is_auto=False,
                        driver="lavapipe",
                    ),
                )
            )

        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_x86sim.probe_x86sim_readiness", fake_readiness
        )
        monkeypatch.setattr(NativeSimulatorClient, "list_runtimes", fake_list_runtimes)
        monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.probe_x86sim_gpu_report", fake_gpu)

        driver = LinuxX86SimDriver(paths=_make_paths(tmp_path))
        manifest = driver.probe_capabilities(node_id="linux-gpu-1", labels=("pool-fast",))

        assert manifest.node_id == "linux-gpu-1"
        assert manifest.status is NodeStatus.READY
        assert manifest.memory_gb == 64.0
        assert manifest.gpu_available is True
        assert manifest.gpu_name == "NVIDIA GeForce RTX 4090"
        assert manifest.engine_version == "0.5.0"
        assert manifest.supported_platforms == ("ios", "ipados")
        assert manifest.supported_runtimes == ("iOS 27.2 (24B8117)",)
        assert "24B8117" not in manifest.supported_runtimes
        assert "iOS 27.2" not in manifest.supported_runtimes
        assert manifest.supported_steps == LINUX_X86SIM_SUPPORTED_STEPS
        assert set(manifest.supported_steps).isdisjoint(_APPLE_ONLY_STEPS)
        assert "local" in manifest.labels
        assert "linux" in manifest.labels
        assert "gpu" in manifest.labels
        assert "cpu-only" not in manifest.labels
        assert "pool-fast" in manifest.labels
        assert manifest.warnings == ()
        # APPIMAGE_EXTRACT_AND_RUN=1 injected when FUSE is unavailable.
        assert all(
            env is not None and env.get("APPIMAGE_EXTRACT_AND_RUN") == "1" for env in seen_envs
        )

    def test_probe_ready_cpu_only_and_degraded_on_probe_exception(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)
        monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: True)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_x86sim.get_x86sim_status",
            lambda _paths: X86SimInstallStatus(
                installed=True,
                binary_path=tmp_path / "x86sim.AppImage",
                version="0.5.0",
            ),
        )
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_x86sim.probe_x86sim_readiness",
            lambda **_kw: X86SimReadiness(
                binary_path=tmp_path / "x86sim.AppImage",
                ready=True,
                host_capable=True,
                udmabuf_shared=False,
                rootless_darling=True,
                aot_available=True,
                can_boot_now=True,
                mem_available_mb=8192,
                checks=(),
            ),
        )
        monkeypatch.setattr(
            NativeSimulatorClient,
            "list_runtimes",
            lambda _self, *_a, **_kw: [
                X86SimRuntime(
                    build="24B8117",
                    name="iOS 27.2",
                    size_gb=8.1,
                    platform="ios",
                    downloaded=True,
                )
            ],
        )
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_x86sim.probe_x86sim_gpu_report",
            lambda **_kw: X86SimGpuReport(
                gpus=(X86SimGpu(index=0, gpu_type="cpu", name="llvmpipe", is_auto=True),)
            ),
        )

        driver = LinuxX86SimDriver(paths=_make_paths(tmp_path))
        cpu_manifest = driver.probe_capabilities()
        assert cpu_manifest.status is NodeStatus.READY
        assert cpu_manifest.gpu_available is False
        assert cpu_manifest.gpu_name == "llvmpipe"
        assert cpu_manifest.supported_platforms == ("ios", "ipados")
        assert cpu_manifest.supported_steps == LINUX_X86SIM_SUPPORTED_STEPS
        assert "cpu-only" in cpu_manifest.labels
        assert "gpu" not in cpu_manifest.labels

        # Zero downloaded runtimes -> DEGRADED, empty platforms/steps, actionable warning.
        monkeypatch.setattr(
            NativeSimulatorClient,
            "list_runtimes",
            lambda _self, *_a, **_kw: [],
        )
        no_rt_manifest = driver.probe_capabilities()
        assert no_rt_manifest.status is NodeStatus.DEGRADED
        assert no_rt_manifest.supported_platforms == ()
        assert no_rt_manifest.supported_runtimes == ()
        assert no_rt_manifest.supported_steps == ()
        assert any("simbox native runtime fetch" in w for w in no_rt_manifest.warnings)

        # Now simulate a failing GPU probe -> DEGRADED with warning, no raw traceback.
        monkeypatch.setattr(
            NativeSimulatorClient,
            "list_runtimes",
            lambda _self, *_a, **_kw: [
                X86SimRuntime(
                    build="24B8117",
                    name="iOS 27.2",
                    size_gb=8.1,
                    platform="ios",
                    downloaded=True,
                )
            ],
        )
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_x86sim.probe_x86sim_gpu_report",
            MagicMock(side_effect=SubprocessError("vulkaninfo failed")),
        )
        degraded_manifest = driver.probe_capabilities()
        assert degraded_manifest.status is NodeStatus.DEGRADED
        assert any("GPU probe failed" in w for w in degraded_manifest.warnings)

    def test_lifecycle_actions_dry_run_and_delegation(self, tmp_path: Path) -> None:
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [_make_x86sim_device("iphone-1", state="stopped")]
        mock_client.create_device.return_value = {"name": "iphone-2", "model": "iPhone 18 Pro"}
        mock_client.start_device.return_value = NativeBootResult(
            device="iphone-1",
            elapsed_seconds=1.25,
            reached_home=True,
            state="running",
            memory_mb=1024.0,
            gpu_name="RADV",
        )
        mock_client.stop_device.return_value = "stopped iphone-1"
        mock_client.install_app.return_value = "installed MyApp.app"
        mock_client.launch_app.return_value = "launched com.example.app"
        shot_path = tmp_path / "shot.png"
        mock_client.screenshot.return_value = shot_path

        mock_turbo = MagicMock()
        mock_turbo.list_frozen_devices.return_value = []
        mock_turbo.freeze_device.return_value = FrozenDeviceRecord(
            device="iphone-1",
            method="sigstop",
            frozen_at="2026-01-01T00:00:00+00:00",
            cgroup_freeze_file=None,
            pids=((1234, 99),),
        )

        driver = LinuxX86SimDriver(
            paths=_make_paths(tmp_path),
            client=mock_client,
            turbo_client=mock_turbo,
        )

        # list_devices
        listed = driver.list_devices()
        assert len(listed) == 1
        assert listed[0]["name"] == "iphone-1"

        # dry_run has zero side effects and records explicit lifecycle_transition/prior_state
        spec_new = DeviceSpec(name="iphone-2", platform="ios", preset="iphone18-pro")
        dry_ensure = driver.ensure_device(spec_new, dry_run=True)
        assert dry_ensure.ok is True
        assert dry_ensure.data["dry_run"] is True
        assert dry_ensure.data["lifecycle_transition"] == "noop"
        assert dry_ensure.data["prior_state"] == "unknown"
        mock_client.create_device.assert_not_called()

        dry_boot = driver.boot_device("iphone-1", dry_run=True)
        assert dry_boot.ok is True
        assert dry_boot.data["dry_run"] is True
        assert dry_boot.data["lifecycle_transition"] == "noop"
        assert dry_boot.data["prior_state"] == "unknown"
        mock_client.start_device.assert_not_called()

        dry_stop = driver.stop_device("iphone-1", dry_run=True)
        assert dry_stop.ok is True
        assert dry_stop.data["lifecycle_transition"] == "noop"
        assert dry_stop.data["prior_state"] == "unknown"
        mock_client.stop_device.assert_not_called()

        # ensure existing vs new
        existing_spec = DeviceSpec(name="iphone-1", platform="ios", preset="iphone18-pro")
        res_existing = driver.ensure_device(existing_spec)
        assert res_existing.ok is True
        assert res_existing.data["created"] is False
        assert res_existing.data["lifecycle_transition"] == "noop"
        assert res_existing.data["prior_state"] == "stopped"
        assert res_existing.data["state"] == "stopped"

        res_new = driver.ensure_device(spec_new)
        assert res_new.ok is True
        assert res_new.data["created"] is True
        assert res_new.data["lifecycle_transition"] == "noop"
        assert res_new.data["prior_state"] == "absent"
        assert res_new.data["state"] == "stopped"
        mock_client.create_device.assert_called_once_with("iphone-2", "iphone18-pro")

        # boot stopped device -> started
        res_boot = driver.boot_device("iphone-1")
        assert res_boot.ok is True
        assert res_boot.duration_ms >= 0.0
        assert res_boot.data["lifecycle_transition"] == "started"
        assert res_boot.data["prior_state"] == "stopped"
        mock_client.start_device.assert_called_once_with("iphone-1")

        # boot already running device -> already_running (no extra start_device call)
        mock_client.list_devices.return_value = [_make_x86sim_device("iphone-1", state="running")]
        res_already = driver.boot_device("iphone-1")
        assert res_already.ok is True
        assert res_already.data["lifecycle_transition"] == "already_running"
        assert res_already.data["prior_state"] == "running"
        assert mock_client.start_device.call_count == 1

        # boot missing device with preset -> created_and_started
        def _create_and_list(name: str, _preset: str) -> dict[str, Any]:
            mock_client.list_devices.return_value = [
                _make_x86sim_device("iphone-1", state="running"),
                _make_x86sim_device(name, state="running", home=True),
            ]
            return {"name": name, "created": True}

        mock_client.create_device.side_effect = _create_and_list
        res_create_boot = driver.boot_device("iphone-3", preset="iphone18-pro")
        assert res_create_boot.ok is True
        assert res_create_boot.data["lifecycle_transition"] == "created_and_started"
        assert res_create_boot.data["prior_state"] == "absent"
        mock_client.create_device.assert_any_call("iphone-3", "iphone18-pro")

        res_freeze = driver.freeze_device("iphone-1")
        assert res_freeze.ok is True
        mock_turbo.freeze_device.assert_called_once_with("iphone-1")

        # Frozen device thaws cleanly on boot_device when processes resumed and device is running
        mock_turbo.list_frozen_devices.return_value = [
            FrozenDeviceRecord(
                device="iphone-1",
                method="sigstop",
                frozen_at="2026-01-01T00:00:00+00:00",
                cgroup_freeze_file=None,
                pids=((1234, 99),),
            )
        ]
        mock_turbo.thaw_device.return_value = {
            "device": "iphone-1",
            "method": "sigstop",
            "recorded_pids": 1,
            "resumed_processes": 1,
            "wake_ms": 12.5,
        }
        res_thaw = driver.boot_device("iphone-1")
        assert res_thaw.ok is True
        assert res_thaw.data["action"] == "thawed"
        assert res_thaw.data["lifecycle_transition"] == "thawed"
        assert res_thaw.data["prior_state"] == "frozen"
        mock_turbo.thaw_device.assert_called_once_with("iphone-1")

        # stop running device -> stopped; stop already stopped -> already_stopped
        mock_turbo.list_frozen_devices.return_value = []
        res_stop = driver.stop_device("iphone-1")
        assert res_stop.ok is True
        assert res_stop.data["lifecycle_transition"] == "stopped"
        assert res_stop.data["prior_state"] == "running"
        mock_client.stop_device.assert_called_once_with("iphone-1")

        mock_client.list_devices.return_value = [_make_x86sim_device("iphone-1", state="stopped")]
        res_stop_again = driver.stop_device("iphone-1")
        assert res_stop_again.ok is True
        assert res_stop_again.data["lifecycle_transition"] == "already_stopped"
        assert res_stop_again.data["prior_state"] == "stopped"
        assert mock_client.stop_device.call_count == 1

        # install, launch (no args succeeds; non-empty args raises FabricError), screenshot
        app_path = tmp_path / "MyApp.app"
        res_install = driver.install_app("iphone-1", app_path, timeout=90.0)
        assert res_install.ok is True
        assert str(app_path) in res_install.artifacts
        mock_client.install_app.assert_called_once_with("iphone-1", app_path, timeout=90.0)

        with pytest.raises(
            FabricError,
            match="Linux x86sim driver does not support forwarding launch arguments yet",
        ) as launch_exc:
            driver.launch_app("iphone-1", "com.example.app", args=("--debug",), timeout=45.0)
        assert launch_exc.value.hint == "Omit args or run on a mac-native node."
        mock_client.launch_app.assert_not_called()

        res_launch = driver.launch_app("iphone-1", "com.example.app", timeout=45.0)
        assert res_launch.ok is True
        mock_client.launch_app.assert_called_once_with("iphone-1", "com.example.app", timeout=45.0)

        res_shot = driver.screenshot("iphone-1", shot_path, timeout=20.0)
        assert res_shot.ok is True
        assert res_shot.artifacts == (str(shot_path),)
        mock_client.screenshot.assert_called_once_with("iphone-1", shot_path, timeout=20.0)

    def test_pair_devices_dry_run_delegation_validation_and_error_translation(
        self, tmp_path: Path
    ) -> None:
        mock_client = MagicMock()
        mock_client.pair_devices.return_value = {
            "watch": "watch-1",
            "phone": "iphone-1",
            "pair_id": "PAIR-UUID-01",
            "output": "PAIR-UUID-01",
        }
        driver = LinuxX86SimDriver(paths=_make_paths(tmp_path), client=mock_client)

        # Validation rejects invalid names and self-pairing upfront
        with pytest.raises(FabricError):
            driver.pair_devices("-bad-watch", "iphone-1")
        with pytest.raises(FabricError):
            driver.pair_devices("watch-1", "../bad-phone")
        with pytest.raises(FabricError, match="itself"):
            driver.pair_devices("iphone-1", "iphone-1")

        # Dry-run returns structured metadata with zero mutations
        dry_res = driver.pair_devices("watch-1", "iphone-1", dry_run=True)
        assert dry_res.ok is True
        assert dry_res.data["dry_run"] is True
        assert dry_res.data["watch"] == "watch-1"
        assert dry_res.data["phone"] == "iphone-1"
        mock_client.pair_devices.assert_not_called()

        # Live pairing delegates directly to NativeSimulatorClient.pair_devices
        pair_res = driver.pair_devices("watch-1", "iphone-1")
        assert pair_res.ok is True
        assert pair_res.duration_ms >= 0.0
        assert pair_res.data["watch"] == "watch-1"
        assert pair_res.data["phone"] == "iphone-1"
        assert pair_res.data["pair_id"] == "PAIR-UUID-01"
        mock_client.pair_devices.assert_called_once_with("watch-1", "iphone-1")

        # Runtime errors translate into DriverActionResult(ok=False)
        mock_client.pair_devices.side_effect = IphoneBridgeError("watch not found")
        err_res = driver.pair_devices("watch-1", "iphone-1")
        assert err_res.ok is False
        assert "watch not found" in err_res.detail
        assert err_res.data["error_type"] == "IphoneBridgeError"

    def test_ensure_device_reconciles_model_and_runtime_conflicts(self, tmp_path: Path) -> None:
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [_make_x86sim_device("iphone-1", state="stopped")]
        mock_client.create_device.return_value = {"name": "iphone-new", "model": "iPhone 18 Pro"}
        mock_client.list_runtimes.return_value = [
            X86SimRuntime(
                build="24B8117",
                name="iOS 27.2",
                version="27.2",
                platform="ios",
                size_gb=8.1,
                downloaded=True,
            ),
            X86SimRuntime(
                build="24B91016s",
                name="iOS 27.2",
                version="27.2",
                platform="ios",
                size_gb=8.3,
                downloaded=False,
            ),
        ]

        driver = LinuxX86SimDriver(paths=_make_paths(tmp_path), client=mock_client)

        # Unsupported platform raises FabricError upfront
        with pytest.raises(FabricError, match="does not support platform"):
            driver.ensure_device(DeviceSpec(name="mac-1", platform="macos", preset="macos26-x64"))

        # Existing device model conflict returns ok=False instead of silently reusing
        bad_preset = driver.ensure_device(
            DeviceSpec(name="iphone-1", platform="ios", preset="iphone-18-pro-max")
        )
        assert bad_preset.ok is False
        assert bad_preset.data["conflict"] is True
        assert bad_preset.data["conflict_field"] == "preset"
        assert bad_preset.data["lifecycle_transition"] == "noop"
        assert bad_preset.data["prior_state"] == "stopped"

        # Existing device runtime conflict returns ok=False
        bad_runtime = driver.ensure_device(
            DeviceSpec(name="iphone-1", platform="ios", preset="iphone-18-pro", runtime="iOS 26.5")
        )
        assert bad_runtime.ok is False
        assert bad_runtime.data["conflict"] is True
        assert bad_runtime.data["conflict_field"] == "runtime"

        # Existing device matching runtime build installed in catalog succeeds
        ok_existing = driver.ensure_device(
            DeviceSpec(name="iphone-1", platform="ios", preset="iphone-18-pro", runtime="24B8117")
        )
        assert ok_existing.ok is True
        assert ok_existing.data["created"] is False
        assert ok_existing.data["lifecycle_transition"] == "noop"

        # Creating a new device with an uninstalled runtime build fails closed
        missing_rt = driver.ensure_device(
            DeviceSpec(
                name="iphone-new", platform="ios", preset="iphone-18-pro", runtime="24B91016s"
            )
        )
        assert missing_rt.ok is False
        assert "not installed" in missing_rt.detail
        assert missing_rt.data["lifecycle_transition"] == "noop"
        mock_client.create_device.assert_not_called()

        # Creating a new device with an installed runtime succeeds and records verification
        devices_state = [_make_x86sim_device("iphone-1", state="stopped")]

        def _create_and_record(name: str, model: str) -> dict[str, Any]:
            devices_state.append(_make_x86sim_device(name, state="stopped"))
            return {"name": name, "model": model}

        mock_client.list_devices.side_effect = lambda: list(devices_state)
        mock_client.create_device.side_effect = _create_and_record

        ok_created = driver.ensure_device(
            DeviceSpec(
                name="iphone-new",
                platform="ios",
                preset="iphone-18-pro",
                runtime="iOS 27.2 (24B8117)",
            )
        )
        assert ok_created.ok is True
        assert ok_created.data["created"] is True
        assert ok_created.data["verified_runtime_build"] == "24B8117"
        mock_client.create_device.assert_called_once_with("iphone-new", "iphone-18-pro")

    def test_ensure_device_runtime_edge_cases_and_coresimulator_id(self, tmp_path: Path) -> None:
        catalog = [
            X86SimRuntime(
                build="24B8117",
                name="iOS 27.2",
                version="27.2",
                platform="ios",
                size_gb=8.1,
                downloaded=True,
            ),
        ]

        # 1. Existing device with missing OS metadata + explicit runtime fails closed.
        missing_os_dev = _make_x86sim_device("iphone-no-os", state="stopped", os_version="")
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [missing_os_dev]
        mock_client.list_runtimes.return_value = list(catalog)
        driver = LinuxX86SimDriver(paths=_make_paths(tmp_path), client=mock_client)

        no_meta = driver.ensure_device(
            DeviceSpec(
                name="iphone-no-os",
                platform="ios",
                preset="iphone-18-pro",
                runtime="iOS 27.2",
            )
        )
        assert no_meta.ok is False
        assert no_meta.data["conflict"] is True
        assert no_meta.data["conflict_field"] == "runtime"
        assert "metadata" in no_meta.detail.lower()

        # 2. CoreSimulator identifier matches existing device and newly created device cleanly.
        existing_dev = _make_x86sim_device("iphone-simid", state="stopped")
        devices_state: list[X86SimDevice] = [existing_dev]
        mock_client.list_devices.side_effect = lambda: list(devices_state)
        mock_client.create_device.side_effect = lambda name, model: (
            devices_state.append(_make_x86sim_device(name, state="stopped"))
            or {"name": name, "model": model}
        )

        ok_existing_simid = driver.ensure_device(
            DeviceSpec(
                name="iphone-simid",
                platform="ios",
                preset="iphone-18-pro",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
            )
        )
        assert ok_existing_simid.ok is True
        assert ok_existing_simid.data["created"] is False

        ok_created_simid = driver.ensure_device(
            DeviceSpec(
                name="iphone-simid-new",
                platform="ios",
                preset="iphone-18-pro",
                runtime="com.apple.CoreSimulator.SimRuntime.iOS-27-2",
            )
        )
        assert ok_created_simid.ok is True
        assert ok_created_simid.data["created"] is True
        assert ok_created_simid.data["verified_runtime_build"] == "24B8117"

        # The build constraint must survive a catalog change during creation.
        changed = MagicMock()
        changed.list_runtimes.side_effect = [list(catalog), []]
        changed_state: list[X86SimDevice] = []
        changed.list_devices.side_effect = lambda: list(changed_state)

        def create_during_update(name: str, model: str) -> dict[str, str]:
            changed_state.append(_make_x86sim_device(name, state="Stopped", os_version="27.2"))
            return {"name": name, "model": model}

        changed.create_device.side_effect = create_during_update
        changed_driver = LinuxX86SimDriver(paths=_make_paths(tmp_path), client=changed)
        stale = changed_driver.ensure_device(
            DeviceSpec(
                name="changed", platform="ios", preset="iphone-18-pro", runtime="iOS 27.2 (24B8117)"
            )
        )
        assert not stale.ok and stale.data["created"] and stale.data["manual_recovery_required"]
        assert changed.list_runtimes.call_count == 2
        changed.delete_device.assert_not_called()

        # 3. Created device whose post-create runtime mismatches fails closed.
        mismatch_state: list[X86SimDevice] = []
        mock_mismatch = MagicMock()
        mock_mismatch.list_runtimes.return_value = list(catalog)
        mock_mismatch.list_devices.side_effect = lambda: list(mismatch_state)
        mock_mismatch.create_device.side_effect = lambda name, model: (
            mismatch_state.append(_make_x86sim_device(name, state="stopped", os_version="26.5"))
            or {"name": name, "model": model}
        )
        mismatch_driver = LinuxX86SimDriver(paths=_make_paths(tmp_path), client=mock_mismatch)
        res_mismatch = mismatch_driver.ensure_device(
            DeviceSpec(
                name="iphone-wrong-rt",
                platform="ios",
                preset="iphone-18-pro",
                runtime="iOS 27.2",
            )
        )
        assert res_mismatch.ok is False
        assert res_mismatch.data["created"] is True
        assert res_mismatch.data["conflict"] is True
        assert res_mismatch.data["conflict_field"] == "runtime"
        assert res_mismatch.data["actual_os_version"] == "26.5"

        # 4. Created device whose post-create runtime metadata is missing fails closed.
        blank_state: list[X86SimDevice] = []
        mock_blank = MagicMock()
        mock_blank.list_runtimes.return_value = list(catalog)
        mock_blank.list_devices.side_effect = lambda: list(blank_state)
        mock_blank.create_device.side_effect = lambda name, model: (
            blank_state.append(_make_x86sim_device(name, state="stopped", os_version=""))
            or {"name": name, "model": model}
        )
        blank_driver = LinuxX86SimDriver(paths=_make_paths(tmp_path), client=mock_blank)
        res_blank = blank_driver.ensure_device(
            DeviceSpec(
                name="iphone-blank-rt",
                platform="ios",
                preset="iphone-18-pro",
                runtime="iOS 27.2",
            )
        )
        assert res_blank.ok is False
        assert res_blank.data["created"] is True
        assert res_blank.data["conflict"] is True
        assert res_blank.data["conflict_field"] == "runtime"
        assert "metadata" in res_blank.detail.lower()

    def test_probe_runtime_emits_bare_build_only_when_platform_and_version_unknown(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)
        monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: True)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_x86sim.get_x86sim_status",
            lambda _paths: X86SimInstallStatus(
                installed=True,
                binary_path=tmp_path / "x86sim.AppImage",
                version="0.5.0",
            ),
        )
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_x86sim.probe_x86sim_readiness",
            lambda **_kw: X86SimReadiness(
                binary_path=tmp_path / "x86sim.AppImage",
                ready=True,
                host_capable=True,
                udmabuf_shared=True,
                rootless_darling=True,
                aot_available=True,
                can_boot_now=True,
                mem_available_mb=8192,
                checks=(),
            ),
        )
        monkeypatch.setattr(
            NativeSimulatorClient,
            "list_runtimes",
            lambda _self, *_a, **_kw: [
                X86SimRuntime(
                    build="99Z999",
                    name="",
                    size_gb=1.0,
                    version="",
                    platform="",
                    downloaded=True,
                ),
            ],
        )
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_x86sim.probe_x86sim_gpu_report",
            lambda **_kw: X86SimGpuReport(gpus=()),
        )

        manifest = LinuxX86SimDriver(paths=_make_paths(tmp_path)).probe_capabilities()
        assert manifest.supported_runtimes == ("99Z999",)

    def test_json_runtime_catalog_integration_probe_and_ensure_device(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Regression: probe_capabilities and ensure_device use JSON-backed list_runtimes('all')."""
        fake_binary = tmp_path / "x86sim"
        fake_binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_binary.chmod(0o755)

        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)
        monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: True)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_x86sim.get_x86sim_status",
            lambda _paths: X86SimInstallStatus(
                installed=True,
                binary_path=fake_binary,
                version="0.5.0",
            ),
        )
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_x86sim.probe_x86sim_readiness",
            lambda **_kw: X86SimReadiness(
                binary_path=fake_binary,
                ready=True,
                host_capable=True,
                udmabuf_shared=True,
                rootless_darling=True,
                aot_available=True,
                can_boot_now=True,
                mem_available_mb=16384,
                checks=(),
            ),
        )
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_x86sim.probe_x86sim_gpu_report",
            lambda **_kw: X86SimGpuReport(
                gpus=(X86SimGpu(index=0, gpu_type="cpu", name="llvmpipe", is_auto=True),)
            ),
        )

        runtimes_json = json.dumps(
            {
                "schema": 1,
                "runtimes": [
                    {
                        "build": "24B8117",
                        "name": "iOS 27.2",
                        "version": "27.2",
                        "platform": "ios",
                        "gb": 8.1,
                        "beta": False,
                        "alt_of": "",
                        "downloaded": True,
                    },
                    {
                        "build": "24S118",
                        "name": "watchOS 27.2",
                        "version": "27.2",
                        "platform": "watchos",
                        "gb": 3.2,
                        "beta": False,
                        "alt_of": "",
                        "downloaded": False,
                    },
                ],
            }
        )
        devices_payload: list[dict[str, Any]] = [
            {
                "id": "DEV-RUN",
                "name": "iphone-running",
                "model": "iPhone 18 Pro",
                "os": "27.2",
                "installed": True,
                "state": "running",
                "home": True,
                "responsive": True,
                "hung": False,
            }
        ]
        seen_cmds: list[list[str]] = []

        def fake_run_x86sim(
            binary: Path,
            args: list[str] | tuple[str, ...],
            **_kwargs: Any,
        ) -> subprocess.CompletedProcess[str]:
            cmd = [str(binary), *args]
            seen_cmds.append(cmd)
            if list(args) == ["runtime", "list", "all", "--json"]:
                return subprocess.CompletedProcess(cmd, 0, runtimes_json, "")
            if list(args) == ["device", "list", "--json"]:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    json.dumps({"schema": 1, "phones": devices_payload}),
                    "",
                )
            if len(args) >= 4 and list(args[:2]) == ["device", "create"]:
                new_name = str(args[-1])
                devices_payload.append(
                    {
                        "id": "DEV-NEW",
                        "name": new_name,
                        "model": "iPhone 18 Pro",
                        "os": "27.2",
                        "installed": True,
                        "state": "stopped",
                        "home": False,
                        "responsive": False,
                        "hung": False,
                    }
                )
                return subprocess.CompletedProcess(cmd, 0, f"created {new_name}\n", "")
            raise AssertionError(f"Unexpected x86sim invocation: {args!r}")

        monkeypatch.setattr("simbox.native.client._run_x86sim", fake_run_x86sim)

        driver = LinuxX86SimDriver(paths=_make_paths(tmp_path), binary_path=fake_binary)

        # 1. probe_capabilities parses REAL JSON via NativeSimulatorClient.list_runtimes("all").
        manifest = driver.probe_capabilities()
        assert manifest.status is NodeStatus.READY
        assert manifest.warnings == ()
        assert "iOS 27.2 (24B8117)" in manifest.supported_runtimes
        assert manifest.supported_runtimes == ("iOS 27.2 (24B8117)",)
        assert [str(fake_binary), "runtime", "list", "all", "--json"] in seen_cmds

        # 2. ensure_device accepts runtime "27.2" using REAL JSON catalog & sets prior_state/state.
        res_created = driver.ensure_device(
            DeviceSpec(
                name="iphone-json-new",
                platform="ios",
                preset="iphone18-pro",
                runtime="27.2",
            )
        )
        assert res_created.ok is True
        assert res_created.data["created"] is True
        assert res_created.data["prior_state"] == "absent"
        assert res_created.data["state"] == "stopped"
        assert res_created.data["verified_runtime_build"] == "24B8117"

        # 3. ensure_device on an already-running device reports running prior_state & state.
        res_running = driver.ensure_device(
            DeviceSpec(
                name="iphone-running",
                platform="ios",
                preset="iphone18-pro",
                runtime="27.2",
            )
        )
        assert res_running.ok is True
        assert res_running.data["created"] is False
        assert res_running.data["prior_state"] == "running"
        assert res_running.data["state"] == "running"

        # 4. ensure_device on a frozen device reports prior_state="frozen" & state="frozen".
        freeze_dir = driver.paths.native_freeze_dir
        freeze_dir.mkdir(parents=True, exist_ok=True)
        (freeze_dir / "iphone-json-new.json").write_text("{}", encoding="utf-8")
        res_frozen = driver.ensure_device(
            DeviceSpec(
                name="iphone-json-new",
                platform="ios",
                preset="iphone18-pro",
                runtime="27.2",
            )
        )
        assert res_frozen.ok is True
        assert res_frozen.data["prior_state"] == "frozen"
        assert res_frozen.data["state"] == "frozen"

        # 5. If list_runtimes("all") fails, probe warns & ensure_device returns structured error.
        def failing_run_x86sim(
            binary: Path,
            args: list[str] | tuple[str, ...],
            **_kwargs: Any,
        ) -> subprocess.CompletedProcess[str]:
            if list(args) == ["runtime", "list", "all", "--json"]:
                raise SubprocessError("x86sim runtime list --json failed")
            return fake_run_x86sim(binary, args)

        monkeypatch.setattr("simbox.native.client._run_x86sim", failing_run_x86sim)
        degraded = driver.probe_capabilities()
        assert degraded.status is NodeStatus.DEGRADED
        assert degraded.supported_runtimes == ()
        assert any("runtime probe failed" in w for w in degraded.warnings)

        err_ensure = driver.ensure_device(
            DeviceSpec(
                name="iphone-probe-fail",
                platform="ios",
                preset="iphone18-pro",
                runtime="27.2",
            )
        )
        assert err_ensure.ok is False
        assert err_ensure.data["error_type"] == "SubprocessError"
        assert err_ensure.data["prior_state"] == "absent"
        assert err_ensure.data["state"] == "absent"
        assert "Failed to probe x86sim runtimes" in err_ensure.detail

    def test_boot_device_stale_cgroup_retirement_falls_back_to_start(self, tmp_path: Path) -> None:
        from dataclasses import replace

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        stopped_dev = replace(_make_x86sim_device("iphone-1", state="stopped"), id=udid_a)
        running_dev = replace(stopped_dev, state="running", home=True)
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [stopped_dev]

        def _exclusive_start(_uid: str) -> NativeBootResult:
            mock_client.list_devices.return_value = [running_dev]
            return NativeBootResult(
                device="iphone-1",
                elapsed_seconds=1.1,
                reached_home=True,
                state="running",
                memory_mb=1024.0,
                gpu_name="RADV",
                device_uuid=udid_a,
            )

        mock_client.supports_exclusive_uuid_start = True
        mock_client.start_device_by_uuid = MagicMock(side_effect=_exclusive_start)
        mock_turbo = MagicMock()
        mock_turbo.list_frozen_devices.return_value = [
            FrozenDeviceRecord(
                device="iphone-1",
                method="cgroup_v2",
                frozen_at="2026-01-01T00:00:00+00:00",
                cgroup_freeze_file="/sys/fs/cgroup/simbox/iphone-1/cgroup.freeze",
                pids=((1234, 99),),
                device_uuid=udid_a,
            )
        ]
        mock_turbo.thaw_device.return_value = {
            "device": "iphone-1",
            "method": "cgroup_v2",
            "recorded_pids": 1,
            "resumed_processes": None,
            "wake_ms": 1.8,
            "cgroup_unfrozen": False,
            "stale_record_retired": True,
        }

        driver = LinuxX86SimDriver(
            paths=_make_paths(tmp_path),
            client=mock_client,
            turbo_client=mock_turbo,
        )
        res = driver.boot_device("iphone-1")
        assert res.ok is True
        assert res.data["lifecycle_transition"] == "started"
        assert res.data["prior_state"] == "stopped"
        assert res.data["thaw_fallback"] is True
        mock_turbo.thaw_device.assert_called_once_with("iphone-1", expected_uuid=udid_a)
        mock_client.start_device_by_uuid.assert_called_once_with(udid_a)
        mock_client.start_device.assert_not_called()

    def test_boot_device_zero_resumed_processes_falls_back_to_start(self, tmp_path: Path) -> None:
        from dataclasses import replace

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        stopped_dev = replace(_make_x86sim_device("iphone-1", state="stopped"), id=udid_a)
        running_dev = replace(stopped_dev, state="running", home=True)
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [stopped_dev]

        def _exclusive_start(_uid: str) -> NativeBootResult:
            mock_client.list_devices.return_value = [running_dev]
            return NativeBootResult(
                device="iphone-1",
                elapsed_seconds=1.3,
                reached_home=True,
                state="running",
                memory_mb=1024.0,
                gpu_name="RADV",
                device_uuid=udid_a,
            )

        mock_client.supports_exclusive_uuid_start = True
        mock_client.start_device_by_uuid = MagicMock(side_effect=_exclusive_start)
        mock_turbo = MagicMock()
        mock_turbo.list_frozen_devices.return_value = [
            FrozenDeviceRecord(
                device="iphone-1",
                method="sigstop",
                frozen_at="2026-01-01T00:00:00+00:00",
                cgroup_freeze_file=None,
                pids=((1234, 99), (1235, 100)),
                device_uuid=udid_a,
            )
        ]
        mock_turbo.thaw_device.return_value = {
            "device": "iphone-1",
            "method": "sigstop",
            "recorded_pids": 2,
            "resumed_processes": 0,
            "wake_ms": 0.9,
        }

        driver = LinuxX86SimDriver(
            paths=_make_paths(tmp_path),
            client=mock_client,
            turbo_client=mock_turbo,
        )
        res = driver.boot_device("iphone-1")
        assert res.ok is True
        assert res.data["lifecycle_transition"] == "started"
        assert res.data["prior_state"] == "stopped"
        assert res.data["thaw_fallback"] is True
        mock_turbo.thaw_device.assert_called_once_with("iphone-1", expected_uuid=udid_a)
        mock_client.start_device_by_uuid.assert_called_once_with(udid_a)
        mock_client.start_device.assert_not_called()

    @pytest.mark.parametrize("bound", ["exclusive", "non_exclusive", "unbound"])
    def test_boot_device_thaw_not_running_and_partial_boot_transitions(
        self, tmp_path: Path, bound: str
    ) -> None:
        from dataclasses import replace

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        mock_client = MagicMock()
        # Even if thaw reports cgroup_unfrozen=True, list_devices showing stopped triggers fallback.
        stopped_dev = _make_x86sim_device("iphone-1", state="stopped")
        if bound != "unbound":
            stopped_dev = replace(stopped_dev, id=udid_a)
        mock_client.list_devices.return_value = [stopped_dev]
        unready_boot = NativeBootResult(
            device="iphone-1",
            elapsed_seconds=2.0,
            reached_home=False,
            state="booting",
            memory_mb=512.0,
            gpu_name="RADV",
        )
        mock_client.start_device.return_value = unready_boot
        if bound == "exclusive":
            mock_client.supports_exclusive_uuid_start = True
            mock_client.start_device_by_uuid = MagicMock(return_value=unready_boot)
        else:
            mock_client.supports_exclusive_uuid_start = False
        mock_turbo = MagicMock()
        mock_turbo.list_frozen_devices.return_value = [
            FrozenDeviceRecord(
                device="iphone-1",
                method="cgroup_v2",
                frozen_at="2026-01-01T00:00:00+00:00",
                cgroup_freeze_file="/sys/fs/cgroup/simbox/iphone-1/cgroup.freeze",
                pids=((1234, 99),),
                device_uuid=udid_a if bound != "unbound" else None,
            )
        ]
        mock_turbo.thaw_device.return_value = {
            "device": "iphone-1",
            "method": "cgroup_v2",
            "recorded_pids": 1,
            "resumed_processes": None,
            "wake_ms": 3.0,
            "cgroup_unfrozen": True,
            "stale_record_retired": False,
        }

        driver = LinuxX86SimDriver(
            paths=_make_paths(tmp_path),
            client=mock_client,
            turbo_client=mock_turbo,
        )
        res = driver.boot_device("iphone-1")
        assert res.ok is False
        assert res.data["thaw_fallback"] is True
        if bound == "exclusive":
            assert res.data["lifecycle_transition"] == "partial_boot"
            assert res.data["partial_boot"] is True
            assert res.data["udid"] == udid_a
            mock_client.start_device_by_uuid.assert_called_once_with(udid_a)
            mock_client.start_device.assert_not_called()
        elif bound == "non_exclusive":
            assert res.data["partial_boot"] is False
            assert res.data["rollback_unauthorized"] is True
            assert res.data["dispatched"] is False
            mock_client.start_device.assert_not_called()
        else:
            assert res.data["partial_boot"] is False
            assert res.data["rollback_unauthorized"] is True
            assert res.data["dispatched"] is False
            mock_client.start_device.assert_not_called()

    def test_boot_device_preexisting_running_readiness_failure_never_marks_partial_boot(
        self, tmp_path: Path
    ) -> None:
        running_settling = _make_x86sim_device("iphone-run", state="running", home=False)
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [running_settling]
        mock_client.start_device.side_effect = SubprocessError("wait home timed out")

        mock_turbo = MagicMock()
        mock_turbo.list_frozen_devices.return_value = []

        driver = LinuxX86SimDriver(
            paths=_make_paths(tmp_path),
            client=mock_client,
            turbo_client=mock_turbo,
        )

        # Exception during readiness wait on a pre-existing running device never triggers rollback.
        res_exc = driver.boot_device("iphone-run")
        assert res_exc.ok is False
        assert res_exc.data["prior_state"] == "running"
        assert res_exc.data["lifecycle_transition"] == "already_running"
        assert res_exc.data["partial_boot"] is False

        # Non-ready boot result on a pre-existing running device returns ok=False, not partial_boot.
        mock_client.start_device.side_effect = None
        mock_client.start_device.return_value = NativeBootResult(
            device="iphone-run",
            elapsed_seconds=1.5,
            reached_home=False,
            state="running",
            memory_mb=1024.0,
            gpu_name="RADV",
        )
        res_unready = driver.boot_device("iphone-run")
        assert res_unready.ok is False
        assert res_unready.data["prior_state"] == "running"
        assert res_unready.data["lifecycle_transition"] == "already_running"
        assert res_unready.data["partial_boot"] is False

    def test_input_validation_and_error_translation(self, tmp_path: Path) -> None:
        mock_client = MagicMock()
        mock_client.stop_device.side_effect = IphoneBridgeError("device not running")
        driver = LinuxX86SimDriver(paths=_make_paths(tmp_path), client=mock_client)

        # Invalid arguments raise FabricError upfront
        with pytest.raises(FabricError):
            driver.boot_device("-leading-dash")
        with pytest.raises(FabricError):
            driver.install_app("iphone-1", Path("bad\x00path.app"))
        with pytest.raises(FabricError):
            driver.launch_app("iphone-1", "com.example.app", timeout=True)  # type: ignore[arg-type]
        with pytest.raises(FabricError):
            driver.screenshot("iphone-1", Path("shot.png"), timeout=-5.0)

        # Runtime SimboxError translates into structured DriverActionResult(ok=False)
        res = driver.stop_device("iphone-1")
        assert res.ok is False
        assert "device not running" in res.detail
        assert res.data["error_type"] == "IphoneBridgeError"

    def test_boot_device_post_thaw_unready_and_hung_preserves_transition(
        self, tmp_path: Path
    ) -> None:
        """Thawing verifies running + not hung + home=True and preserves transition on failure."""
        from dataclasses import replace

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        frozen_rec = FrozenDeviceRecord(
            device="iphone-1",
            method="sigstop",
            frozen_at="2026-01-01T00:00:00+00:00",
            cgroup_freeze_file=None,
            pids=((1234, 99),),
            device_uuid=udid_a,
        )
        live_thaw_res = {
            "device": "iphone-1",
            "method": "sigstop",
            "recorded_pids": 1,
            "resumed_processes": 1,
            "wake_ms": 8.0,
        }

        # 1. Thawed simulator running but hung=True -> fails closed & preserves did_transition=True.
        mock_client_hung = MagicMock()
        mock_client_hung.list_devices.return_value = [
            replace(
                _make_x86sim_device("iphone-1", state="running", home=True, hung=True), id=udid_a
            )
        ]
        mock_turbo_hung = MagicMock()
        mock_turbo_hung.list_frozen_devices.return_value = [frozen_rec]
        mock_turbo_hung.thaw_device.return_value = dict(live_thaw_res)

        driver_hung = LinuxX86SimDriver(
            paths=_make_paths(tmp_path),
            client=mock_client_hung,
            turbo_client=mock_turbo_hung,
        )
        res_hung = driver_hung.boot_device("iphone-1")
        assert res_hung.ok is False
        assert res_hung.data["action"] == "thawed"
        assert res_hung.data["lifecycle_transition"] == "partial_boot"
        assert res_hung.data["prior_state"] == "frozen"
        assert res_hung.data["partial_boot"] is True
        assert res_hung.data["udid"] == udid_a
        assert "hung=True" in res_hung.detail
        assert driver_hung.last_boot_transition is not None
        assert isinstance(driver_hung.last_boot_transition.get("op_id"), str)
        assert {k: v for k, v in driver_hung.last_boot_transition.items() if k != "op_id"} == {
            "device": "iphone-1",
            "prior_state": "frozen",
            "did_transition": True,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
            "udid": udid_a,
        }
        mock_client_hung.start_device.assert_not_called()

        # 2. Thawed simulator running but home=False -> fails closed & keeps did_transition=True.
        mock_client_nohome = MagicMock()
        mock_client_nohome.list_devices.return_value = [
            replace(
                _make_x86sim_device("iphone-1", state="running", home=False, hung=False),
                id=udid_a,
            )
        ]
        mock_turbo_nohome = MagicMock()
        mock_turbo_nohome.list_frozen_devices.return_value = [frozen_rec]
        mock_turbo_nohome.thaw_device.return_value = dict(live_thaw_res)

        driver_nohome = LinuxX86SimDriver(
            paths=_make_paths(tmp_path),
            client=mock_client_nohome,
            turbo_client=mock_turbo_nohome,
        )
        res_nohome = driver_nohome.boot_device("iphone-1")
        assert res_nohome.ok is False
        assert res_nohome.data["action"] == "thawed"
        assert res_nohome.data["lifecycle_transition"] == "partial_boot"
        assert res_nohome.data["prior_state"] == "frozen"
        assert res_nohome.data["partial_boot"] is True
        assert res_nohome.data["udid"] == udid_a
        assert "home=False" in res_nohome.detail
        assert driver_nohome.last_boot_transition is not None
        assert isinstance(driver_nohome.last_boot_transition.get("op_id"), str)
        assert {k: v for k, v in driver_nohome.last_boot_transition.items() if k != "op_id"} == {
            "device": "iphone-1",
            "prior_state": "frozen",
            "did_transition": True,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
            "udid": udid_a,
        }
        mock_client_nohome.start_device.assert_not_called()

        # 3. Post-thaw list_devices() raising KeyboardInterrupt still preserves transition.
        mock_client_int = MagicMock()
        mock_client_int.list_devices.side_effect = [
            [replace(_make_x86sim_device("iphone-1", state="running"), id=udid_a)],
            KeyboardInterrupt("interrupted post-thaw"),
        ]
        mock_turbo_int = MagicMock()
        mock_turbo_int.list_frozen_devices.return_value = [frozen_rec]
        mock_turbo_int.thaw_device.return_value = dict(live_thaw_res)

        driver_int = LinuxX86SimDriver(
            paths=_make_paths(tmp_path),
            client=mock_client_int,
            turbo_client=mock_turbo_int,
        )
        with pytest.raises(KeyboardInterrupt, match="interrupted post-thaw"):
            driver_int.boot_device("iphone-1")
        assert driver_int.last_boot_transition is not None
        assert isinstance(driver_int.last_boot_transition.get("op_id"), str)
        assert {k: v for k, v in driver_int.last_boot_transition.items() if k != "op_id"} == {
            "device": "iphone-1",
            "prior_state": "frozen",
            "did_transition": True,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
            "udid": udid_a,
        }

    def test_ensure_device_verified_runtime_build_requires_device_evidence(
        self, tmp_path: Path
    ) -> None:
        """verified_runtime_build comes strictly from post-create device evidence, not preflight."""
        two_builds_catalog = [
            X86SimRuntime(
                build="24B8117",
                name="iOS 27.2",
                version="27.2",
                platform="ios",
                size_gb=8.1,
                downloaded=True,
            ),
            X86SimRuntime(
                build="24B8200",
                name="iOS 27.2",
                version="27.2",
                platform="ios",
                size_gb=8.2,
                downloaded=True,
            ),
        ]

        # 1. Version-only device metadata with multiple builds -> verified_runtime_build=None.
        devices_ambig: list[X86SimDevice] = []
        mock_ambig = MagicMock()
        mock_ambig.list_runtimes.return_value = list(two_builds_catalog)
        mock_ambig.list_devices.side_effect = lambda: list(devices_ambig)
        mock_ambig.create_device.side_effect = lambda name, model: (
            devices_ambig.append(_make_x86sim_device(name, state="stopped", os_version="27.2"))
            or {"name": name, "model": model}
        )
        driver_ambig = LinuxX86SimDriver(paths=_make_paths(tmp_path), client=mock_ambig)
        res_ambig = driver_ambig.ensure_device(
            DeviceSpec(
                name="iphone-vonly",
                platform="ios",
                preset="iphone18-pro",
                runtime="iOS 27.2",
            )
        )
        assert res_ambig.ok is True
        assert res_ambig.data["created"] is True
        assert res_ambig.data["verified_runtime_build"] is None

        # 2. Created device reports second build -> reports actual device build, not preflight.
        devices_exact: list[X86SimDevice] = []
        mock_exact = MagicMock()
        mock_exact.list_runtimes.return_value = list(two_builds_catalog)
        mock_exact.list_devices.side_effect = lambda: list(devices_exact)
        mock_exact.create_device.side_effect = lambda name, model: (
            devices_exact.append(
                _make_x86sim_device(name, state="stopped", os_version="iOS 27.2 (24B8200)")
            )
            or {"name": name, "model": model}
        )
        driver_exact = LinuxX86SimDriver(paths=_make_paths(tmp_path), client=mock_exact)
        res_exact = driver_exact.ensure_device(
            DeviceSpec(name="iphone-b2", platform="ios", preset="iphone18-pro", runtime="iOS 27.2")
        )
        assert res_exact.ok is True
        assert res_exact.data["created"] is True
        assert res_exact.data["verified_runtime_build"] == "24B8200"

    def test_ensure_device_post_create_list_failure_preserves_created_true(
        self, tmp_path: Path
    ) -> None:
        """If create_device succeeds and post-create list_devices raises, preserve created=True."""
        catalog = [
            X86SimRuntime(
                build="24B8117",
                name="iOS 27.2",
                version="27.2",
                platform="ios",
                size_gb=8.1,
                downloaded=True,
            ),
        ]
        mock_client = MagicMock()
        mock_client.list_runtimes.return_value = list(catalog)
        mock_client.list_devices.side_effect = [
            [],
            SubprocessError("x86sim list timed out after create"),
        ]
        mock_client.create_device.return_value = {
            "name": "iphone-created",
            "model": "iPhone 18 Pro",
        }

        driver = LinuxX86SimDriver(paths=_make_paths(tmp_path), client=mock_client)
        res = driver.ensure_device(
            DeviceSpec(
                name="iphone-created",
                platform="ios",
                preset="iphone18-pro",
                runtime="iOS 27.2",
            )
        )
        assert res.ok is False
        assert res.data["created"] is True
        assert res.data["prior_state"] == "absent"
        assert res.data["state"] == "unknown"
        assert res.data["error_type"] == "SubprocessError"
        assert res.data["result"] == {"name": "iphone-created", "model": "iPhone 18 Pro"}
        mock_client.create_device.assert_called_once_with("iphone-created", "iphone18-pro")

    def test_partial_sigstop_thaw_rollback_and_driver_transition_ownership(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Partial SIGCONT failure re-stops resumed PIDs; unrecovered PIDs preserve ownership."""
        paths = _make_paths(tmp_path)
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)
        fake_proc = tmp_path / "proc"
        uid = os.geteuid()

        for pid, starttime in ((10001, 1111), (10002, 2222)):
            pid_dir = fake_proc / str(pid)
            pid_dir.mkdir(parents=True, exist_ok=True)
            (pid_dir / "status").write_text(
                f"Name:\tx86sim\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n",
                encoding="utf-8",
            )
            (pid_dir / "stat").write_text(
                f"{pid} (x86sim) T " + " ".join(["0"] * 18) + f" {starttime} 0 0\n",
                encoding="utf-8",
            )

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        freeze_rec = FrozenDeviceRecord(
            device="iphone-1",
            method="sigstop",
            frozen_at="2026-01-01T00:00:00+00:00",
            cgroup_freeze_file=None,
            pids=((10001, 1111), (10002, 2222)),
            device_uuid=udid_a,
        )
        freeze_file = paths.native_freeze_dir / "iphone-1.json"
        freeze_file.write_text(json.dumps(freeze_rec.to_dict()), encoding="utf-8")

        fake_bin = tmp_path / "x86sim"
        fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_bin.chmod(0o755)

        monkeypatch.setattr("simbox.turbo.freeze._PROC_ROOT", fake_proc)

        fd_to_pid: dict[int, int] = {}
        opened_fds: list[int] = []
        closed_fds: list[int] = []
        signals_sent: list[tuple[int, int]] = []
        next_fd = [9100]
        real_close = os.close
        fail_refreeze: dict[str, BaseException | None] = {"exc": None}

        def fake_pidfd_open(pid: int, _flags: int = 0) -> int:
            fd = next_fd[0]
            next_fd[0] += 1
            fd_to_pid[fd] = pid
            opened_fds.append(fd)
            fdinfo_dir = fake_proc / "self" / "fdinfo"
            fdinfo_dir.mkdir(parents=True, exist_ok=True)
            (fdinfo_dir / str(fd)).write_text(f"Pid:\t{pid}\n", encoding="utf-8")
            return fd

        def fake_pidfd_send_signal(fd: int, sig: int) -> None:
            pid = fd_to_pid[fd]
            signals_sent.append((pid, int(sig)))
            if pid == 10002 and sig == signal.SIGCONT:
                raise PermissionError(errno.EPERM, "cannot resume pid 2")
            if pid == 10001 and sig == signal.SIGSTOP and fail_refreeze["exc"] is not None:
                raise fail_refreeze["exc"]

        def fake_close(fd: int) -> None:
            if fd in fd_to_pid:
                closed_fds.append(fd)
                return
            real_close(fd)

        monkeypatch.setattr("os.pidfd_open", fake_pidfd_open, raising=False)
        monkeypatch.setattr("signal.pidfd_send_signal", fake_pidfd_send_signal, raising=False)
        monkeypatch.setattr("os.close", fake_close)

        mock_client = MagicMock()
        turbo = NativeTurboClient(binary_path=fake_bin, paths=paths)
        driver = LinuxX86SimDriver(paths=paths, client=mock_client, turbo_client=turbo)

        # 1. PID 1 resumed, PID 2 fails SIGCONT, PID 1 cleanly re-stopped -> stays frozen (noop).
        res_clean = driver.boot_device("iphone-1")
        assert signals_sent == [
            (10001, int(signal.SIGCONT)),
            (10002, int(signal.SIGCONT)),
            (10001, int(signal.SIGSTOP)),
        ]
        assert set(closed_fds) == set(opened_fds)
        assert turbo.last_thaw_left_running is False
        assert freeze_file.is_file()
        assert res_clean.ok is False
        assert res_clean.data["error_type"] == "IphoneBridgeError"
        assert res_clean.data["lifecycle_transition"] == "noop"
        assert res_clean.data["partial_boot"] is False
        assert res_clean.data["prior_state"] == "frozen"
        assert driver.last_boot_transition is not None
        assert isinstance(driver.last_boot_transition.get("op_id"), str)
        assert {k: v for k, v in driver.last_boot_transition.items() if k != "op_id"} == {
            "device": "iphone-1",
            "prior_state": "frozen",
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        # 2. PID 1 resumed, PID 2 fails SIGCONT, AND re-stopping PID 1 ALSO fails -> partial_boot!
        signals_sent.clear()
        opened_fds.clear()
        closed_fds.clear()
        fail_refreeze["exc"] = PermissionError(errno.EPERM, "cannot re-stop pid 1")

        res_left_running = driver.boot_device("iphone-1")
        assert signals_sent == [
            (10001, int(signal.SIGCONT)),
            (10002, int(signal.SIGCONT)),
            (10001, int(signal.SIGSTOP)),
        ]
        assert set(closed_fds) == set(opened_fds)
        assert turbo.last_thaw_left_running is True
        assert res_left_running.ok is False
        assert res_left_running.data["error_type"] == "IphoneBridgeError"
        assert res_left_running.data["lifecycle_transition"] == "partial_boot"
        assert res_left_running.data["partial_boot"] is True
        assert res_left_running.data["prior_state"] == "frozen"
        assert res_left_running.data["udid"] == udid_a
        assert driver.last_boot_transition is not None
        assert isinstance(driver.last_boot_transition.get("op_id"), str)
        assert {k: v for k, v in driver.last_boot_transition.items() if k != "op_id"} == {
            "device": "iphone-1",
            "prior_state": "frozen",
            "did_transition": True,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
            "udid": udid_a,
        }

        # 3. KeyboardInterrupt during rollback SIGSTOP leaves last_thaw_left_running=True.
        signals_sent.clear()
        opened_fds.clear()
        closed_fds.clear()
        fail_refreeze["exc"] = KeyboardInterrupt("interrupted during refreeze")

        with pytest.raises(KeyboardInterrupt, match="interrupted during refreeze"):
            driver.boot_device("iphone-1")
        assert set(closed_fds) == set(opened_fds)
        assert turbo.last_thaw_left_running is True
        assert driver.last_boot_transition is not None
        assert isinstance(driver.last_boot_transition.get("op_id"), str)
        assert {k: v for k, v in driver.last_boot_transition.items() if k != "op_id"} == {
            "device": "iphone-1",
            "prior_state": "frozen",
            "did_transition": True,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
            "udid": udid_a,
        }

        # 4. Custom/mock turbo client without last_thaw_left_running fails closed as partial_boot.
        class _OpaqueTurboClient:
            def list_frozen_devices(self) -> list[FrozenDeviceRecord]:
                return [freeze_rec]

            def thaw_device(self, _device: str) -> dict[str, Any]:
                raise IphoneBridgeError("partial thaw from custom client")

        opaque_driver = LinuxX86SimDriver(
            paths=paths,
            client=mock_client,
            turbo_client=_OpaqueTurboClient(),  # type: ignore[arg-type]
        )
        res_opaque = opaque_driver.boot_device("iphone-1")
        assert res_opaque.ok is False
        assert res_opaque.data["lifecycle_transition"] == "partial_boot"
        assert res_opaque.data["partial_boot"] is True
        assert res_opaque.data["prior_state"] == "frozen"
        assert res_opaque.data["udid"] == udid_a
        assert opaque_driver.last_boot_transition is not None
        assert isinstance(opaque_driver.last_boot_transition.get("op_id"), str)
        assert {k: v for k, v in opaque_driver.last_boot_transition.items() if k != "op_id"} == {
            "device": "iphone-1",
            "prior_state": "frozen",
            "did_transition": True,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
            "udid": udid_a,
        }

    def test_boot_device_refuses_uuid_conflicting_or_renamed_freeze_records(
        self, tmp_path: Path
    ) -> None:
        """boot_device verifies freeze-record UUID agreement before thawing and refuses
        already_running when the target UUID is still frozen under a previous display name."""
        from dataclasses import replace

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        rec_a = FrozenDeviceRecord(
            device="phone",
            method="cgroup_v2",
            frozen_at="2026-01-01T00:00:00+00:00",
            cgroup_freeze_file="/sys/fs/cgroup/simbox/phone/cgroup.freeze",
            pids=((1234, 99),),
            device_uuid=udid_a,
        )
        rec_b = FrozenDeviceRecord(
            device="new",
            method="cgroup_v2",
            frozen_at="2026-01-01T00:00:00+00:00",
            cgroup_freeze_file="/sys/fs/cgroup/simbox/new/cgroup.freeze",
            pids=((5678, 88),),
            device_uuid=udid_b,
        )

        # 1. Conflicting UUID on new.json (B) while live "new" is UUID A -> refuses BEFORE thaw.
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [
            replace(_make_x86sim_device("new", state="running"), id=udid_a)
        ]
        mock_turbo = MagicMock()
        mock_turbo.list_frozen_devices.return_value = [rec_a, rec_b]
        driver = LinuxX86SimDriver(
            paths=_make_paths(tmp_path), client=mock_client, turbo_client=mock_turbo
        )
        res_conflict = driver.boot_device("new")
        assert res_conflict.ok is False
        assert res_conflict.data["action"] == "freeze_conflict"
        assert res_conflict.data["blocking_freeze_uuid"] == udid_b
        assert res_conflict.data["prior_state"] == "frozen"
        mock_turbo.thaw_device.assert_not_called()
        mock_client.start_device.assert_not_called()
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition["did_transition"] is False

        # 2. Renamed device (only phone.json for A exists, live "new" is Running) -> refuses.
        mock_turbo.list_frozen_devices.return_value = [rec_a]
        res_renamed = driver.boot_device("new")
        assert res_renamed.ok is False
        assert res_renamed.data["action"] == "frozen_under_other_name"
        assert res_renamed.data["freeze_record"] == "phone"
        assert res_renamed.data["prior_state"] == "frozen"
        mock_turbo.thaw_device.assert_not_called()
        mock_client.start_device.assert_not_called()

        # 3. Matching name + UUID ("phone" == A) -> thaws cleanly.
        mock_client.list_devices.return_value = [
            replace(_make_x86sim_device("phone", state="running"), id=udid_a)
        ]
        mock_turbo.thaw_device.return_value = {
            "device": "phone",
            "method": "cgroup_v2",
            "recorded_pids": 1,
            "resumed_processes": None,
            "cgroup_unfrozen": True,
            "wake_ms": 4.0,
        }
        res_ok = driver.boot_device("phone")
        assert res_ok.ok is True
        assert res_ok.data["lifecycle_transition"] == "thawed"
        mock_turbo.thaw_device.assert_called_once_with("phone", expected_uuid=udid_a)

    @pytest.mark.parametrize("stage", ["replace", "post_uuid_mismatch"])
    def test_boot_device_verifies_thaw_expected_uuid_and_post_thaw_uuid(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stage: str
    ) -> None:
        """Direct boot_device refuses both a record swap before NativeTurboClient.thaw_device
        acquires .freeze.lock and a post-thaw live device UUID change."""
        from dataclasses import replace

        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        dev_a = replace(_make_x86sim_device("phone", state="running"), id=udid_a)
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=mock_client.list_devices)
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        write_mock = MagicMock(return_value=(10, 20))
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", write_mock)
        assert turbo.freeze_device("phone").device_uuid == udid_a
        state_file = paths.native_freeze_dir / "phone.json"

        orig_thaw = turbo.thaw_device

        def _wrapped_thaw(*args: Any, **kwargs: Any) -> dict[str, Any]:
            if stage == "replace":
                doc = json.loads(state_file.read_text(encoding="utf-8"))
                doc["device_uuid"] = udid_b
                doc["cgroup_freeze_file"] = str(tmp_path / "other" / "cgroup.freeze")
                state_file.write_text(json.dumps(doc), encoding="utf-8")
            res = orig_thaw(*args, **kwargs)
            if stage == "post_uuid_mismatch":
                mock_client.list_devices.return_value = [replace(dev_a, id=udid_b)]
            return res

        monkeypatch.setattr(turbo, "thaw_device", _wrapped_thaw)
        driver = LinuxX86SimDriver(paths=paths, client=mock_client, turbo_client=turbo)
        res = driver.boot_device("phone")
        assert res.ok is False
        if stage == "replace":
            assert state_file.exists()
            assert write_mock.call_count == 1
        else:
            assert res.data["expected_uuid"] == udid_a
            assert res.data["actual_uuid"] == udid_b

    @pytest.mark.parametrize("fault", ["empty", "os_error", "simbox_error", "scan", "read"])
    def test_boot_device_fails_closed_on_freeze_listing_errors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: str
    ) -> None:
        """CR R61 Inline #1: Errors from freeze-record listing (including scan/read EACCES)
        propagate into boot_device failure instead of silently returning already_running."""
        import errno as errno_mod
        from dataclasses import replace

        from simbox.errors import HostCheckError

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        paths = _make_paths(tmp_path)
        dev_a = replace(_make_x86sim_device("phone", state="running"), id=udid_a)
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=mock_client.list_devices)

        rec_path = paths.native_freeze_dir / "old.json"
        if fault != "empty":
            paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            rec = FrozenDeviceRecord(
                device="old",
                method="sigstop",
                frozen_at="2026-12-14T00:00:00Z",
                pids=((42424, 98765),),
                device_uuid=udid_a,
            )
            rec_path.write_text(json.dumps(rec.to_dict()), encoding="utf-8")

        real_scandir = os.scandir
        real_open = os.open

        def _deny(fn: Any, target: Path) -> Any:
            def _wrapped(path: Any, *args: Any, **kwargs: Any) -> Any:
                if not isinstance(path, int) and Path(path) == target:
                    raise PermissionError(errno_mod.EACCES, "simulated denied")
                return fn(path, *args, **kwargs)

            return _wrapped

        with monkeypatch.context() as mp:
            if fault == "os_error":
                mp.setattr(
                    turbo, "list_frozen_devices", lambda: (_ for _ in ()).throw(OSError("io"))
                )
            elif fault == "simbox_error":
                mp.setattr(
                    turbo,
                    "list_frozen_devices",
                    lambda: (_ for _ in ()).throw(HostCheckError("lock")),
                )
            elif fault == "scan":
                mp.setattr(os, "scandir", _deny(real_scandir, paths.native_freeze_dir))
            elif fault == "read":
                mp.setattr(os, "open", _deny(real_open, rec_path))
            driver = LinuxX86SimDriver(paths=paths, client=mock_client, turbo_client=turbo)
            res = driver.boot_device("phone")

        assert res.ok is (fault == "empty")
        if fault != "empty":
            assert res.data.get("lifecycle_transition") != "already_running"

    @pytest.mark.parametrize("other_uuid_mode", ["same", "foreign", "none"])
    def test_boot_device_refuses_duplicate_uuid_freeze_records(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, other_uuid_mode: str
    ) -> None:
        """CR R61 Inline #2: boot_device refuses when another freeze record also claims the
        target UUID, while allowing thaw when only a foreign UUID or no other record exists."""
        from dataclasses import replace

        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        dev_a = replace(_make_x86sim_device("phone", state="running"), id=udid_a)
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=mock_client.list_devices)
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        write_mock = MagicMock(return_value=(10, 20))
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", write_mock)
        assert turbo.freeze_device("phone").device_uuid == udid_a

        if other_uuid_mode != "none":
            doc = json.loads((paths.native_freeze_dir / "phone.json").read_text(encoding="utf-8"))
            doc.update(
                device="old",
                device_uuid=udid_a if other_uuid_mode == "same" else udid_b,
                cgroup_freeze_file=str(tmp_path / "old" / "cgroup.freeze"),
                cgroup_ino=777,
            )
            (paths.native_freeze_dir / "old.json").write_text(json.dumps(doc), encoding="utf-8")

        driver = LinuxX86SimDriver(paths=paths, client=mock_client, turbo_client=turbo)
        res = driver.boot_device("phone")
        remaining = [rec.device_uuid for rec in turbo.list_frozen_devices()]
        assert res.ok is (other_uuid_mode != "same")
        if other_uuid_mode == "same":
            assert write_mock.call_count == 1
            assert (paths.native_freeze_dir / "phone.json").exists()
            assert (paths.native_freeze_dir / "old.json").exists()
            assert sorted(rec.device for rec in turbo.list_frozen_devices()) == ["old", "phone"]
            assert remaining == [udid_a, udid_a]
        elif other_uuid_mode == "foreign":
            assert write_mock.call_count == 2
            assert remaining == [udid_b]
        else:
            assert write_mock.call_count == 2
            assert remaining == []

    @pytest.mark.parametrize(
        "mode",
        [
            "cgroup_unchanged",
            "cgroup_copied",
            "cgroup_swap_to_b",
            "cgroup_swap_other_unbound",
            "sigstop_unchanged",
            "sigstop_copied",
            "sigstop_swap_pid",
            "sigstop_swap_starttime",
        ],
    )
    def test_boot_device_rejects_legacy_record_swap_under_freeze_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
    ) -> None:
        """Direct boot_device binds the observed unbound FrozenDeviceRecord inside .freeze.lock,
        refusing swaps to UUID B or another unbound cgroup/SIGSTOP target before any thaw effect."""
        import fcntl
        import signal as signal_mod
        from dataclasses import replace

        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        dev_a = replace(_make_x86sim_device("phone", state="running"), id=udid_a)
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=mock_client.list_devices)

        orig_cg = str(tmp_path / "cg-a" / "cgroup.freeze")
        other_cg = str(tmp_path / "cg-b" / "cgroup.freeze")
        state_file = paths.native_freeze_dir / "phone.json"
        if mode.startswith("cgroup_"):
            initial_rec = FrozenDeviceRecord(
                device="phone",
                method="cgroup_v2",
                frozen_at="2026-12-14T00:00:00Z",
                cgroup_freeze_file=orig_cg,
                cgroup_dev=10,
                cgroup_ino=20,
                pids=(),
                device_uuid=None,
            )
        else:
            initial_rec = FrozenDeviceRecord(
                device="phone",
                method="sigstop",
                frozen_at="2026-12-14T00:00:00Z",
                cgroup_freeze_file=None,
                pids=((42424, 98765),),
                device_uuid=None,
            )
        state_file.write_text(json.dumps(initial_rec.to_dict()), encoding="utf-8")

        cg_writes: list[str] = []
        pid_calls: list[tuple[int, int]] = []
        monkeypatch.setattr(
            turbo_pool,
            "_write_cgroup_freeze_value",
            lambda path, val, **_kw: cg_writes.append(str(path)) or (10, 20),
        )

        def _fake_pidfd(pid: int, _uid: int, st: int, **_kw: Any) -> int:
            pid_calls.append((pid, st))
            return os.open(os.devnull, os.O_RDONLY)

        monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", _fake_pidfd)
        monkeypatch.setattr(signal_mod, "pidfd_send_signal", lambda *_a, **_kw: None, raising=False)

        orig_thaw = turbo.thaw_device

        def _interpose(*args: Any, **kwargs: Any) -> Any:
            if not mode.endswith("_unchanged"):
                with (paths.native_freeze_dir / ".freeze.lock").open("a+") as fh:
                    fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    doc = json.loads(state_file.read_text(encoding="utf-8"))
                    if mode == "cgroup_swap_to_b":
                        doc.update(device_uuid=udid_b, cgroup_freeze_file=other_cg, cgroup_ino=21)
                    elif mode == "cgroup_swap_other_unbound":
                        doc.update(cgroup_freeze_file=other_cg, cgroup_ino=333)
                    elif mode == "sigstop_swap_pid":
                        doc["pids"][0]["pid"] += 1
                    elif mode == "sigstop_swap_starttime":
                        doc["pids"][0]["starttime"] += 1
                    state_file.write_text(json.dumps(doc), encoding="utf-8")
            return orig_thaw(*args, **kwargs)

        monkeypatch.setattr(turbo, "thaw_device", _interpose)
        driver = LinuxX86SimDriver(paths=paths, client=mock_client, turbo_client=turbo)
        res = driver.boot_device("phone")

        expect_ok = mode.endswith(("_unchanged", "_copied"))
        assert res.ok is expect_ok
        assert other_cg not in cg_writes
        if expect_ok:
            assert not state_file.exists()
            if mode.startswith("cgroup_"):
                assert cg_writes == [orig_cg]
            else:
                assert pid_calls == [(42424, 98765)]
        else:
            assert state_file.exists()
            assert cg_writes == []
            assert pid_calls == []

    @pytest.mark.parametrize("after_state", ["Stopped", "gone", "Running"])
    def test_boot_device_refreshes_inventory_after_zero_resume_thaw(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, after_state: str
    ) -> None:
        """CR R62 Inline #1: When thaw resumes zero processes, discard pre-thaw inventory
        so fallback queries fresh live state instead of reporting stale already_running."""
        from dataclasses import replace

        from simbox.errors import SimboxError
        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        paths = _make_paths(tmp_path)
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        dev_a = replace(_make_x86sim_device("phone", state="running", home=True), id=udid_a)
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [dev_a]
        mock_client.start_device.side_effect = SimboxError("start refused")
        turbo = NativeTurboClient(paths=paths, list_devices_fn=mock_client.list_devices)

        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-14T00:00:00Z",
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        state_file = paths.native_freeze_dir / "phone.json"
        state_file.write_text(json.dumps(rec.to_dict()), encoding="utf-8")
        monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: None)

        orig_thaw = turbo.thaw_device

        def _wrapped_thaw(*args: Any, **kwargs: Any) -> Any:
            out = orig_thaw(*args, **kwargs)
            assert out["resumed_processes"] == 0
            mock_client.list_devices.reset_mock()
            mock_client.list_devices.return_value = (
                []
                if after_state == "gone"
                else [replace(dev_a, state=after_state, home=(after_state == "Running"))]
            )
            return out

        monkeypatch.setattr(turbo, "thaw_device", _wrapped_thaw)
        driver = LinuxX86SimDriver(paths=paths, client=mock_client, turbo_client=turbo)
        res = driver.boot_device("phone")
        assert not state_file.exists()
        assert mock_client.list_devices.called
        assert res.ok is (after_state == "Running")
        assert (res.data.get("lifecycle_transition") == "already_running") is res.ok

    @pytest.mark.parametrize("state", ["Running", "Stopped", "gone"])
    @pytest.mark.parametrize("refreeze", ["same", "renamed", "unbound", "invalid", "foreign"])
    def test_zero_resume_rechecks_freeze_records_before_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str, refreeze: str
    ) -> None:
        """A new freeze can appear after Turbo retires a stale SIGSTOP record."""
        from dataclasses import replace

        from simbox.turbo import pool as turbo_pool

        paths = _make_paths(tmp_path)
        paths.native_freeze_dir.mkdir(parents=True, mode=0o700)
        uid = "11111111-aaaa-4bbb-8ccc-111111111111"
        dev = replace(_make_x86sim_device("phone", state="running", home=True), id=uid)
        client = MagicMock()
        client.list_devices.return_value = [dev]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-14T00:00:00Z",
            pids=((42424, 98765),),
            device_uuid=uid,
        )
        (paths.native_freeze_dir / "phone.json").write_text(json.dumps(rec.to_dict()))
        monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: None)
        thaw = turbo.thaw_device
        name = "old" if refreeze in {"renamed", "foreign", "invalid"} else "phone"
        new_record = replace(
            rec,
            device=name,
            pids=((43434, 98766),),
            device_uuid={"foreign": "22222222-aaaa-4bbb-8ccc-222222222222", "unbound": None}.get(
                refreeze, uid
            ),
        )
        new_file = paths.native_freeze_dir / f"{name}.json"
        payload = "{" if refreeze == "invalid" else json.dumps(new_record.to_dict())

        def refreeze_after_thaw(*args: Any, **kwargs: Any) -> Any:
            result = thaw(*args, **kwargs)
            assert result["resumed_processes"] == 0
            client.list_devices.return_value = (
                [] if state == "gone" else [replace(dev, state=state)]
            )
            new_file.write_text(payload, encoding="utf-8")
            return result

        def start_exclusive(target: str) -> NativeBootResult:
            client.list_devices.return_value = [dev]
            return NativeBootResult(target, 1.0, True, "Running")

        client.supports_exclusive_uuid_start = True
        client.start_device_by_uuid.side_effect = start_exclusive
        monkeypatch.setattr(turbo, "thaw_device", refreeze_after_thaw)
        driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
        result = driver.boot_device("phone")
        assert new_file.read_text(encoding="utf-8") == payload
        client.start_device.assert_not_called()
        if (refreeze, state) != ("foreign", "Stopped"):
            client.start_device_by_uuid.assert_not_called()
        if refreeze == "foreign":
            if state == "Running":
                assert result.ok and result.data["lifecycle_transition"] == "already_running"
            elif state == "Stopped":
                client.start_device_by_uuid.assert_called_once_with(uid)
                assert result.ok
            else:
                assert not result.ok and result.data["lifecycle_transition"] == "identity_mismatch"
                client.start_device.assert_not_called()
        else:
            assert not result.ok and result.data["lifecycle_transition"] == "noop"
            client.start_device.assert_not_called()
            assert driver.last_boot_transition and not driver.last_boot_transition["did_transition"]

    @pytest.mark.parametrize("path", ["exception", "result"])
    @pytest.mark.parametrize("changed", [True, False])
    def test_boot_device_uuid_mismatch_skips_name_rollback_ownership(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, path: str, changed: bool
    ) -> None:
        """CR R62 Inline #2: Post-thaw UUID mismatch clears did_transition and partial_boot so
        topology rollback never stops a replacement device holding the same display name."""
        from dataclasses import replace
        from types import SimpleNamespace

        from simbox.fabric import topology
        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        dev_a = replace(_make_x86sim_device("phone", state="running"), id=udid_a)
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=mock_client.list_devices)
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        monkeypatch.setattr(
            turbo_pool, "_write_cgroup_freeze_value", MagicMock(return_value=(10, 20))
        )
        assert turbo.freeze_device("phone").device_uuid == udid_a

        orig_thaw = turbo.thaw_device

        def _wrapped_thaw(*args: Any, **kwargs: Any) -> Any:
            out = orig_thaw(*args, **kwargs)
            if changed:
                mock_client.list_devices.return_value = [replace(dev_a, id=udid_b)]
            return out

        monkeypatch.setattr(turbo, "thaw_device", _wrapped_thaw)
        driver = LinuxX86SimDriver(paths=paths, client=mock_client, turbo_client=turbo)
        res = driver.boot_device("phone")
        assert res.ok is (not changed)

        targets: list[Any] = []
        active: dict[Any, Any] = {}
        tracker = topology._BootProvisionalTracker(
            dev=SimpleNamespace(
                name="phone", platform="ios", preset=None, runtime=None, paired_with=None
            ),  # type: ignore[arg-type]
            act=SimpleNamespace(node_id=res.node_id, backend=res.backend),  # type: ignore[arg-type]
            route=None,
            rollback_targets=targets,
            active_devices_state=active,
            executed_routes_by_device={},
        )
        tracker.set_rollback("phone")
        tracker.set_active("phone")
        if path == "exception":
            tracker.reconcile_boot_exception(
                driver=driver,
                resolved_id="phone",
                other_owners_by_name={},
                other_owners_by_id={},
                prior_owned_devices={},
                clear_if_unknown=False,
            )
        else:
            tracker.reconcile_post_boot_interrupt(
                boot_res=res,
                resolved_id="phone",
                other_owners_by_name={},
                other_owners_by_id={},
                prior_owned_devices={},
            )
        if changed:
            assert targets == []
            assert active == {}
            assert res.data["partial_boot"] is False
            assert driver.last_boot_transition is not None
            assert driver.last_boot_transition["did_transition"] is False
        else:
            assert targets and active

    @pytest.mark.parametrize("kind", ["bound", "legacy", "legacy_extra"])
    @pytest.mark.parametrize("change", [True, False])
    def test_boot_device_rejects_post_thaw_uuid_change_for_legacy_records(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, kind: str, change: bool
    ) -> None:
        """Direct boot preserves the unique pre-thaw live UUID for post-thaw validation even when
        the freeze record is a legacy UUID-less record, refusing A->B identity changes."""
        from dataclasses import replace

        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        udid_c = "33333333-aaaa-4bbb-8ccc-333333333333"
        paths = _make_paths(tmp_path)
        dev_a = replace(_make_x86sim_device("phone", state="running"), id=udid_a)
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=mock_client.list_devices)
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        write_mock = MagicMock(return_value=(10, 20))
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", write_mock)
        assert turbo.freeze_device("phone").device_uuid == udid_a
        state_file = paths.native_freeze_dir / "phone.json"
        if kind != "bound":
            doc = json.loads(state_file.read_text(encoding="utf-8"))
            doc.pop("device_uuid", None)
            state_file.write_text(json.dumps(doc), encoding="utf-8")
        if kind == "legacy_extra":
            other = FrozenDeviceRecord(
                device="another",
                method="sigstop",
                frozen_at="2026-12-14T00:00:00Z",
                pids=((42424, 98765),),
                device_uuid=udid_c,
            )
            (paths.native_freeze_dir / "another.json").write_text(
                json.dumps(other.to_dict()), encoding="utf-8"
            )

        orig_thaw = turbo.thaw_device

        def _wrapped_thaw(*args: Any, **kwargs: Any) -> Any:
            out = orig_thaw(*args, **kwargs)
            if change:
                mock_client.list_devices.return_value = [replace(dev_a, id=udid_b)]
            return out

        monkeypatch.setattr(turbo, "thaw_device", _wrapped_thaw)
        driver = LinuxX86SimDriver(paths=paths, client=mock_client, turbo_client=turbo)
        res = driver.boot_device("phone")
        assert write_mock.call_count == 2
        assert res.ok is (not change)

    @pytest.mark.parametrize("other_uuid_same", [True, False])
    def test_boot_device_refuses_duplicate_freeze_added_between_check_and_thaw(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, other_uuid_same: bool
    ) -> None:
        """A duplicate freeze record for the same UUID written under .freeze.lock between boot
        enumeration and thaw is rejected before any cgroup write or file unlink."""
        from dataclasses import replace

        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        other_uuid = udid_a if other_uuid_same else udid_b
        paths = _make_paths(tmp_path)
        dev_a = replace(_make_x86sim_device("phone", state="running"), id=udid_a)
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=mock_client.list_devices)
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        write_mock = MagicMock(return_value=(10, 20))
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", write_mock)
        assert turbo.freeze_device("phone").device_uuid == udid_a

        orig_thaw = turbo.thaw_device

        def _interleave(*args: Any, **kwargs: Any) -> Any:
            with monkeypatch.context() as mp:
                mp.setattr(
                    turbo,
                    "ps",
                    lambda *_a, **_kw: {"udid": other_uuid, "processes": [{"linux_pid": 4242}]},
                )
                mock_client.list_devices.return_value = [replace(dev_a, name="old", id=other_uuid)]
                assert turbo.freeze_device("old").device_uuid == other_uuid
                mock_client.list_devices.return_value = [dev_a]
            return orig_thaw(*args, **kwargs)

        monkeypatch.setattr(turbo, "thaw_device", _interleave)
        driver = LinuxX86SimDriver(paths=paths, client=mock_client, turbo_client=turbo)
        res = driver.boot_device("phone")
        assert (paths.native_freeze_dir / "old.json").exists()
        if other_uuid_same:
            assert res.ok is False
            assert write_mock.call_count == 2
            assert (paths.native_freeze_dir / "phone.json").exists()
        else:
            assert res.ok is True
            assert write_mock.call_count == 3
            assert not (paths.native_freeze_dir / "phone.json").exists()

    @pytest.mark.parametrize("when", ["stable", "replace", "renamed", "before_cleanup"])
    @pytest.mark.parametrize("failure", ["error", "interrupt"])
    def test_round63_post_thaw_strict_rescan_failure_binds_rollback_to_verified_uuid(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, when: str, failure: str
    ) -> None:
        """CR R63 Inline #1: When the post-thaw strict rescan fails after UUID A is verified,
        rollback targets only UUID A via stop_device() and never stops replacement B."""
        from dataclasses import replace
        from types import SimpleNamespace

        from simbox.fabric import topology
        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        dev_a = replace(_make_x86sim_device("phone", state="running", home=True), id=udid_a)
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [dev_a]
        mock_client.stop_device.return_value = "stopped"
        turbo = NativeTurboClient(paths=paths, list_devices_fn=mock_client.list_devices)
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        write_mock = MagicMock(return_value=(10, 20))
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", write_mock)
        assert turbo.freeze_device("phone").device_uuid == udid_a

        orig_list = turbo.list_frozen_devices
        hit = False

        def _rescan_fail(*args: Any, **kwargs: Any) -> Any:
            nonlocal hit
            if write_mock.call_count == 2 and not hit:
                hit = True
                if when in {"replace", "renamed"}:
                    mock_client.list_devices.return_value = [replace(dev_a, id=udid_b)]
                    if when == "renamed":
                        mock_client.list_devices.return_value.append(replace(dev_a, name="other"))
                if failure == "interrupt":
                    raise KeyboardInterrupt()
                raise PermissionError("rescan failed after live thaw")
            return orig_list(*args, **kwargs)

        monkeypatch.setattr(turbo, "list_frozen_devices", _rescan_fail)
        driver = LinuxX86SimDriver(paths=paths, client=mock_client, turbo_client=turbo)
        active: dict[Any, Any] = {}
        targets: list[tuple[str, str, BackendKind, str]] = []
        tracker = topology._BootProvisionalTracker(
            dev=SimpleNamespace(  # type: ignore[arg-type]
                name="phone", platform="ios", preset=None, runtime=None, paired_with=None
            ),
            act=SimpleNamespace(node_id=driver._node_id, backend=driver.backend),  # type: ignore[arg-type]
            route=None,
            rollback_targets=targets,
            active_devices_state=active,
            executed_routes_by_device={},
        )
        tracker.set_rollback("phone")
        tracker.set_active("phone")
        common_kw: dict[str, Any] = {
            "resolved_id": "phone",
            "other_owners_by_name": {},
            "other_owners_by_id": {},
            "prior_owned_devices": {},
        }
        if failure == "interrupt":
            with pytest.raises(KeyboardInterrupt):
                driver.boot_device("phone")
            tracker.reconcile_boot_exception(driver=driver, clear_if_unknown=False, **common_kw)
        else:
            res = driver.boot_device("phone")
            assert res.ok is False
            assert res.data.get("udid") == udid_a
            tracker.reconcile_post_boot_interrupt(boot_res=res, **common_kw)

        assert hit is True and write_mock.call_count == 2
        # CR R64 T2: Explicitly verify non-empty UUID-bound rollback & active ownership BEFORE
        # checking stop effects so a mutation dropping tracker entries can never pass vacuously.
        assert len(targets) == 1 and targets[0][1] == udid_a
        assert len(active) == 1 and next(iter(active.values()))["device_id"] == udid_a
        if when == "before_cleanup":
            mock_client.list_devices.return_value = [replace(dev_a, id=udid_b)]
        for _, selector, _, _ in targets:
            stop_res = driver.stop_device(selector, dry_run=False)
            assert stop_res.ok is True
        stops = [c.args[0] for c in mock_client.stop_device.call_args_list]
        if when in {"stable", "renamed"}:
            assert stops == [udid_a]
        else:
            assert stops == []

    def test_round63_stop_device_uuid_fails_closed_on_inventory_error_or_ambiguity(
        self, tmp_path: Path
    ) -> None:
        """CR R63 Inline #1: UUID-addressed stop_device fails closed on inventory errors or
        duplicate UUIDs instead of dispatching a raw UUID or guessing a display name."""
        from dataclasses import replace

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        paths = _make_paths(tmp_path)
        mock_client = MagicMock()
        mock_client.list_devices.side_effect = OSError("inventory offline")
        driver = LinuxX86SimDriver(paths=paths, client=mock_client)
        err_res = driver.stop_device(udid_a)
        assert err_res.ok is False
        mock_client.stop_device.assert_not_called()

        dev1 = replace(_make_x86sim_device("phone-1", state="running"), id=udid_a)
        dev2 = replace(_make_x86sim_device("phone-2", state="running"), id=udid_a)
        mock_client.list_devices.side_effect = None
        mock_client.list_devices.return_value = [dev1, dev2]
        ambig_res = driver.stop_device(udid_a)
        assert ambig_res.ok is False
        mock_client.stop_device.assert_not_called()

    def test_round63_boot_device_rejects_deeply_nested_json_freeze_record(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R63 Inline #2: Deeply nested JSON in old.json returns a failed boot action naming
        old.json without letting RecursionError escape or thawing phone."""
        from dataclasses import replace

        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        paths = _make_paths(tmp_path)
        dev_a = replace(_make_x86sim_device("phone", state="running", home=True), id=udid_a)
        mock_client = MagicMock()
        mock_client.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=mock_client.list_devices)
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        write_mock = MagicMock(return_value=(10, 20))
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", write_mock)
        assert turbo.freeze_device("phone").device_uuid == udid_a

        (paths.native_freeze_dir / "old.json").write_text(
            '{"x":' + "[" * 18000 + "0" + "]" * 18000 + "}", encoding="utf-8"
        )
        driver = LinuxX86SimDriver(paths=paths, client=mock_client, turbo_client=turbo)
        res = driver.boot_device("phone")
        assert res.ok is False and "old.json" in res.detail
        assert write_mock.call_count == 1 and (paths.native_freeze_dir / "phone.json").exists()

    @pytest.mark.parametrize("refreshed_state", ["Stopped", "Running"])
    @pytest.mark.parametrize("outcome", ["same", "replaced", "renamed"])
    def test_round64_zero_resume_fallback_rejects_contradictory_identity(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        refreshed_state: str,
        outcome: str,
    ) -> None:
        """CR R64 F1: Zero-resume fallback refuses contradictory refreshed UUID (replacement B
        or renamed A) before readiness, start, create, or ownership."""
        from dataclasses import replace

        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        paths.native_freeze_dir.mkdir(parents=True, mode=0o700)
        dev_a = replace(_make_x86sim_device("phone", state="running", home=True), id=udid_a)
        client = MagicMock()

        def _start_and_ready(name: str) -> NativeBootResult:
            client.list_devices.return_value = [replace(dev_a, state="Running", home=True)]
            return NativeBootResult(name, 1.0, True, "Running")

        client.list_devices.return_value = [dev_a]
        client.start_device = MagicMock(side_effect=_start_and_ready)
        client.supports_exclusive_uuid_start = True
        client.start_device_by_uuid = MagicMock(side_effect=_start_and_ready)
        turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-14T00:00:00Z",
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        (paths.native_freeze_dir / "phone.json").write_text(json.dumps(rec.to_dict()))
        monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: None)
        orig_thaw = turbo.thaw_device

        def _thaw_and_mutate(*args: Any, **kwargs: Any) -> Any:
            out = orig_thaw(*args, **kwargs)
            assert out["resumed_processes"] == 0
            home = refreshed_state == "Running"
            if outcome == "replaced":
                client.list_devices.return_value = [
                    replace(dev_a, id=udid_b, state=refreshed_state, home=home)
                ]
            elif outcome == "renamed":
                client.list_devices.return_value = [
                    replace(dev_a, name="other", state=refreshed_state, home=home)
                ]
            else:
                client.list_devices.return_value = [
                    replace(dev_a, state=refreshed_state, home=home)
                ]
            return out

        monkeypatch.setattr(turbo, "thaw_device", _thaw_and_mutate)
        driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
        res = driver.boot_device("phone")
        if outcome == "same":
            assert res.ok is True
            if refreshed_state == "Running":
                assert res.data["lifecycle_transition"] == "already_running"
                client.start_device.assert_not_called()
                client.start_device_by_uuid.assert_not_called()
            else:
                client.start_device_by_uuid.assert_called_once_with(udid_a)
                client.start_device.assert_not_called()
        else:
            assert res.ok is False
            assert res.data["identity_mismatch"] is True
            assert res.data["partial_boot"] is False
            assert res.data["lifecycle_transition"] == "identity_mismatch"
            assert driver.last_boot_transition and not driver.last_boot_transition["did_transition"]
            client.start_device.assert_not_called()
            client.start_device_by_uuid.assert_not_called()
            client.create_device.assert_not_called()

    @pytest.mark.parametrize("mode", ["bound", "bound_replaced", "legacy_replaced", "legacy_exc"])
    def test_round64_unbound_legacy_thaw_withholds_name_based_rollback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
    ) -> None:
        """CR R64 F2: Never assign the display-name holder's UUID as rollback ownership for an
        unbound legacy freeze record; withhold rollback on both result and exception paths."""
        from dataclasses import replace
        from types import SimpleNamespace

        from simbox.fabric import topology
        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        dev_a = replace(_make_x86sim_device("phone", state="running", home=True), id=udid_a)
        client = MagicMock()
        client.list_devices.return_value = [dev_a]
        client.stop_device.return_value = "stopped"
        turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        write_mock = MagicMock(return_value=(10, 20))
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", write_mock)
        assert turbo.freeze_device("phone").device_uuid == udid_a

        state_file = paths.native_freeze_dir / "phone.json"
        if mode in {"legacy_replaced", "legacy_exc"}:
            raw = json.loads(state_file.read_text(encoding="utf-8"))
            del raw["device_uuid"]
            state_file.write_text(json.dumps(raw), encoding="utf-8")

        if mode == "bound":
            client.list_devices.return_value = [replace(dev_a, home=False)]
        else:
            client.list_devices.return_value = [
                replace(dev_a, name="other"),
                replace(dev_a, id=udid_b, home=False),
            ]

        if mode == "legacy_exc":
            orig_unlink = Path.unlink

            def _boom(self_path: Path, *a: Any, **kw: Any) -> None:
                if self_path == state_file:
                    raise KeyboardInterrupt("interrupted during unbound thaw")
                orig_unlink(self_path, *a, **kw)

            monkeypatch.setattr(Path, "unlink", _boom)

        driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
        targets: list[tuple[str, str, BackendKind, str]] = []
        active: dict[Any, Any] = {}
        tracker = topology._BootProvisionalTracker(
            dev=SimpleNamespace(  # type: ignore[arg-type]
                name="phone", platform="ios", preset=None, runtime=None, paired_with=None
            ),
            act=SimpleNamespace(node_id=driver._node_id, backend=driver.backend),  # type: ignore[arg-type]
            route=None,
            rollback_targets=targets,
            active_devices_state=active,
            executed_routes_by_device={},
        )
        tracker.set_rollback("phone")
        tracker.set_active("phone")
        common_kw: dict[str, Any] = {
            "resolved_id": "phone",
            "other_owners_by_name": {},
            "other_owners_by_id": {},
            "prior_owned_devices": {},
        }
        if mode == "legacy_exc":
            with pytest.raises(KeyboardInterrupt):
                driver.boot_device("phone")
            assert driver.last_boot_transition is not None
            assert driver.last_boot_transition["did_transition"] is False
            assert "udid" not in driver.last_boot_transition
            tracker.reconcile_boot_exception(driver=driver, clear_if_unknown=False, **common_kw)
        else:
            result = driver.boot_device("phone")
            assert result.ok is False
            tracker.reconcile_post_boot_interrupt(boot_res=result, **common_kw)
            if mode == "legacy_replaced":
                assert result.data.get("udid") is None
                assert result.data["partial_boot"] is False
                assert result.data["lifecycle_transition"] == "identity_unverified"

        for _, selector, _, _ in targets:
            driver.stop_device(selector, dry_run=False)

        if mode == "bound":
            assert len(targets) == 1 and targets[0][1] == udid_a
            assert len(active) == 1 and next(iter(active.values()))["device_id"] == udid_a
            assert [c.args[0] for c in client.stop_device.call_args_list] == [udid_a]
        else:
            assert targets == [] and active == {}
            client.stop_device.assert_not_called()
            if mode == "bound_replaced":
                assert state_file.exists() and write_mock.call_count == 1

    def test_round64_stop_device_uuid_rejects_uuid_shaped_name_and_dispatches_uuid(
        self, tmp_path: Path
    ) -> None:
        """CR R64 F3: UUID stop matches only reported device UUIDs, refuses colliding UUID-shaped
        display names, and dispatches the immutable UUID directly (never mutable display names)."""
        from dataclasses import replace

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)

        # 1. Another simulator whose display name equals A's UUID is NOT matched as A.
        client_spoof = MagicMock()
        client_spoof.list_devices.return_value = [
            replace(_make_x86sim_device(udid_a, state="running"), id=udid_b)
        ]
        driver_spoof = LinuxX86SimDriver(paths=paths, client=client_spoof)
        res_spoof = driver_spoof.stop_device(udid_a)
        assert res_spoof.ok is True
        assert res_spoof.data["lifecycle_transition"] == "already_stopped"
        client_spoof.stop_device.assert_not_called()

        # 2. Real A plus another simulator carrying A's UUID as display name fails closed because
        # x86sim CLI resolves display names before UDIDs.
        client_collide = MagicMock()
        client_collide.list_devices.return_value = [
            replace(_make_x86sim_device("phone", state="running"), id=udid_a),
            replace(_make_x86sim_device(udid_a, state="running"), id=udid_b),
        ]
        driver_collide = LinuxX86SimDriver(paths=paths, client=client_collide)
        res_collide = driver_collide.stop_device(udid_a)
        assert res_collide.ok is False
        assert "display name" in res_collide.detail
        client_collide.stop_device.assert_not_called()

        # 3. Valid A dispatches immutable UUID (not 'phone'), so a TOCTOU swap of 'phone' to B
        # between list_devices() and stop_device() cannot reach B.
        live_devices = [replace(_make_x86sim_device("phone", state="running"), id=udid_a)]
        stopped_ids: list[str] = []

        def _list_then_swap() -> list[X86SimDevice]:
            snapshot = list(live_devices)
            live_devices[:] = [replace(_make_x86sim_device("phone", state="running"), id=udid_b)]
            return snapshot

        def _stop_by_name_or_udid(selector: str) -> str:
            for d in live_devices:
                if d.name == selector or d.id == selector:
                    stopped_ids.append(d.id)
            return "stopped"

        client_swap = MagicMock()
        client_swap.list_devices.side_effect = _list_then_swap
        client_swap.stop_device.side_effect = _stop_by_name_or_udid
        driver_swap = LinuxX86SimDriver(paths=paths, client=client_swap)
        res_swap = driver_swap.stop_device(udid_a)
        assert res_swap.ok is True
        assert [c.args[0] for c in client_swap.stop_device.call_args_list] == [udid_a]
        assert stopped_ids == []  # B was NEVER touched!

    @pytest.mark.parametrize("exclusive", [False, True])
    @pytest.mark.parametrize("mode", ["stable", "create", "late_swap", "late_appear", "missing"])
    def test_round65_zero_resume_fallback_refuses_create_and_late_swap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exclusive: bool, mode: str
    ) -> None:
        """CR R65/R66 F1: Zero-resume fallback for a bound UUID refuses before dispatch without an
        identity-exclusive UUID start primitive, and with an exclusive primitive never creates or
        dispatches replacement B."""
        from dataclasses import replace

        from simbox.errors import IphoneBridgeError
        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        dev_a = replace(_make_x86sim_device("phone", state="running", home=True), id=udid_a)
        client = MagicMock()
        client.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-14T00:00:00Z",
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        (paths.native_freeze_dir / "phone.json").write_text(
            json.dumps(rec.to_dict()), encoding="utf-8"
        )
        monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: None)

        orig_thaw = turbo.thaw_device
        calls: list[tuple[str, str]] = []

        def _thaw(*args: Any, **kwargs: Any) -> Any:
            out = orig_thaw(*args, **kwargs)
            assert out["resumed_processes"] == 0
            client.list_devices.return_value = (
                [replace(dev_a, state="Stopped", home=False)]
                if mode in {"stable", "late_swap"}
                else []
            )
            return out

        def _create(name: str, preset: str) -> dict[str, Any]:
            calls.append(("create", preset))
            client.list_devices.return_value = [
                replace(dev_a, id=udid_b, model="iPhone 18 Pro", state="Stopped", home=False)
            ]
            return {"name": name, "model": "iPhone 18 Pro"}

        def _start(name: str) -> NativeBootResult:
            if mode in {"late_swap", "late_appear"}:
                client.list_devices.return_value = [
                    replace(dev_a, id=udid_b, state="Stopped", home=False)
                ]
            if not client.list_devices.return_value:
                raise IphoneBridgeError("missing")
            cur = client.list_devices.return_value[0]
            calls.append(("start", cur.id))
            client.list_devices.return_value = [replace(cur, state="Running", home=True)]
            return NativeBootResult(name, 1.0, True, "Running")

        client.create_device = MagicMock(side_effect=_create)
        client.start_device = MagicMock(side_effect=_start)
        if exclusive:
            client.supports_exclusive_uuid_start = True

            def _start_by_uuid(uid: str) -> NativeBootResult:
                calls.append(("start_by_uuid", uid))
                if mode == "late_swap":
                    client.list_devices.return_value = [
                        replace(dev_a, id=udid_b, state="Stopped", home=False)
                    ]
                else:
                    client.list_devices.return_value = [replace(dev_a, state="Running", home=True)]
                return NativeBootResult(uid, 1.0, True, "Running")

            client.start_device_by_uuid = MagicMock(side_effect=_start_by_uuid)
        else:
            client.supports_exclusive_uuid_start = False
        monkeypatch.setattr(turbo, "thaw_device", _thaw)

        driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
        res = driver.boot_device("phone", preset="iphone-18-pro" if mode == "create" else None)
        client.start_device.assert_not_called()
        client.create_device.assert_not_called()
        assert ("start", udid_b) not in calls
        if exclusive and mode == "stable":
            assert res.ok is True
            assert res.data.get("udid") == udid_a
            assert calls == [("start_by_uuid", udid_a)]
        else:
            assert res.ok is False
            assert res.data.get("rollback_unauthorized") is True
            assert "udid" not in res.data
            if not exclusive or mode in {"create", "late_appear", "missing"}:
                assert calls == []
            else:
                assert res.data.get("identity_mismatch") is True
                assert calls == [("start_by_uuid", udid_a)]

    @pytest.mark.parametrize("change", ["stable", "renamed", "replaced"])
    @pytest.mark.parametrize("mode", ["error", "interrupt", "not_ready", "ready"])
    def test_round65_zero_resume_fallback_preserves_uuid_rollback_ownership(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str, mode: str
    ) -> None:
        """CR R65 F1b / R66 F1: Zero-resume fallback via an exclusive UUID start primitive
        preserves verified UUID rollback ownership on stable and uncontested-rename outcomes, while
        rejecting competing B holding the display name after ready."""
        from dataclasses import replace
        from types import SimpleNamespace

        from simbox.errors import IphoneBridgeError
        from simbox.fabric import topology
        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        dev_a = replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_a)
        client = MagicMock()
        client.list_devices.return_value = [replace(dev_a, state="Stopped", home=False)]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-14T00:00:00Z",
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        (paths.native_freeze_dir / "phone.json").write_text(
            json.dumps(rec.to_dict()), encoding="utf-8"
        )
        monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: None)

        started: list[str] = []
        stopped: list[str] = []

        def _start_by_uuid(uid: str) -> NativeBootResult:
            started.append(uid)
            if change == "replaced":
                client.list_devices.return_value = [
                    replace(dev_a, name="other"),
                    replace(dev_a, id=udid_b),
                ]
            elif change == "renamed":
                client.list_devices.return_value = [replace(dev_a, name="other")]
            else:
                client.list_devices.return_value = [dev_a]
            if mode == "error":
                raise IphoneBridgeError("wait failed")
            if mode == "interrupt":
                raise KeyboardInterrupt("interrupted")
            return NativeBootResult(uid, 1.0, mode == "ready", "Running")

        def _stop(sel: str) -> str:
            stopped.append(
                next(x.id for x in client.list_devices.return_value if x.name == sel or x.id == sel)
            )
            return "stopped"

        client.supports_exclusive_uuid_start = True
        client.start_device_by_uuid = MagicMock(side_effect=_start_by_uuid)
        client.start_device = MagicMock(side_effect=AssertionError("must not call name start"))
        client.stop_device = MagicMock(side_effect=_stop)
        driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)

        targets: list[tuple[str, str, BackendKind, str]] = []
        active: dict[Any, Any] = {}
        results: list[DriverActionResult] = []
        errors: list[str] = []
        try:
            topology._execute_apply_boot_step(
                clean_spec=SimpleNamespace(project_name="example"),  # type: ignore[arg-type]
                dev=DeviceSpec(name="phone", platform="ios", preset="iPhone"),
                act=topology.TopologyAction(
                    device_name="phone",
                    action="boot",
                    node_id=driver._node_id,
                    backend=driver.backend,
                    reason="test",
                ),
                driver=driver,
                route=None,
                other_owners_by_name={},
                other_owners_by_id={},
                prior_owned_devices={},
                active_devices_state=active,
                resolved_device_ids={},
                executed_routes_by_device={},
                rollback_targets=targets,
                results=results,
                errors=errors,
            )
        except KeyboardInterrupt:
            assert mode == "interrupt"

        for _, sel, _, _ in targets:
            driver.stop_device(sel, dry_run=False)

        assert started == [udid_a]
        assert udid_b not in stopped
        client.start_device.assert_not_called()
        if change == "replaced" and mode == "ready":
            assert targets == []
            assert stopped == []
            assert errors
        else:
            assert [t[1] for t in targets] == [udid_a]
            assert stopped == [udid_a]

    @pytest.mark.parametrize("mode", ["bound", "replaced", "legacy", "legacy_unready"])
    def test_round65_successful_legacy_thaw_withholds_topology_rollback_ownership(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
    ) -> None:
        """CR R65 F2: An unbound legacy thaw cannot prove which simulator resumed, so even a
        ready name holder B must never register topology rollback ownership or be stopped."""
        from dataclasses import replace
        from types import SimpleNamespace

        from simbox.fabric import topology
        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        dev_a = replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_a)
        client = MagicMock()
        client.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", lambda *_a, **_kw: (10, 20))
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        assert turbo.freeze_device("phone").device_uuid == udid_a

        state_file = paths.native_freeze_dir / "phone.json"
        if mode.startswith("legacy"):
            raw = json.loads(state_file.read_text(encoding="utf-8"))
            del raw["device_uuid"]
            state_file.write_text(json.dumps(raw), encoding="utf-8")

        if mode != "bound":
            client.list_devices.return_value = [
                replace(dev_a, name="other"),
                replace(dev_a, id=udid_b, home=mode != "legacy_unready"),
            ]

        stopped: list[str] = []

        def _stop(sel: str) -> str:
            stopped.append(
                next(x.id for x in client.list_devices.return_value if x.name == sel or x.id == sel)
            )
            return "stopped"

        client.stop_device = MagicMock(side_effect=_stop)
        driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)

        spec = SimpleNamespace(project_name="example")
        act = topology.TopologyAction(
            device_name="phone",
            action="boot",
            node_id=driver._node_id,
            backend=driver.backend,
            reason="test",
        )
        active: dict[Any, Any] = {}
        targets: list[tuple[str, str, BackendKind, str]] = []
        results: list[DriverActionResult] = []
        errors: list[str] = []
        applied = topology._execute_apply_boot_step(
            clean_spec=spec,  # type: ignore[arg-type]
            dev=DeviceSpec(name="phone", platform="ios", preset="iPhone"),
            act=act,
            driver=driver,
            route=None,
            other_owners_by_name={},
            other_owners_by_id={},
            prior_owned_devices={},
            active_devices_state=active,
            resolved_device_ids={},
            executed_routes_by_device={},
            rollback_targets=targets,
            results=results,
            errors=errors,
        )
        topology._rollback_and_persist_apply_state(
            clean_spec=spec,  # type: ignore[arg-type]
            clean_paths=paths,
            bound_local_drivers={(act.node_id, driver.backend): (driver, None)},
            rollback_on_error=True,
            record_provenance=False,
            rollback_targets=targets,
            rollback=topology._ApplyRollback(),
            active_devices_state=active,
            prior_owned_devices={},
            prior_owned_initial_keys=set(),
            existing_projects={},
            executed_routes_by_device={},
            appended_provenance_devices=set(),
            results=results,
            errors=errors,
            state_loaded=False,
            state_publication_attempted=False,
            record_errors=True,
        )
        if mode == "bound":
            assert applied is True
            assert [t[1] for t in targets] == [udid_a]
            # Unattended topology rollback refuses ambiguous x86sim CLI dispatch (F3):
            assert stopped == []
            assert any(r.data.get("ambiguous_cli_selector") is True for r in results)
            # Explicit operator stop still reaches A by UUID:
            explicit = driver.stop_device(udid_a, by_uuid=True)
            assert explicit.ok is True
            assert stopped == [udid_a]
        else:
            assert stopped == []
            assert targets == []

    def test_round65_stop_device_explicit_by_uuid_selector_and_create_collision(
        self, tmp_path: Path
    ) -> None:
        """CR R65 F3b: Explicit ``by_uuid=False`` stops a UUID-shaped display name while default
        and ``by_uuid=True`` stay fail-closed; creation refuses colliding UUID-shaped names."""
        from dataclasses import replace

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)

        # 1. Running device B named with UUID-shaped string A:
        client = MagicMock()
        client.list_devices.return_value = [
            replace(_make_x86sim_device(udid_a, state="running"), id=udid_b)
        ]
        client.stop_device.return_value = "stopped"
        driver = LinuxX86SimDriver(paths=paths, client=client)

        # Default (fail-closed UUID) does NOT stop B:
        res_default = driver.stop_device(udid_a)
        assert res_default.ok is True
        assert res_default.data["lifecycle_transition"] == "already_stopped"
        assert res_default.data["selector_mode"] == "uuid"
        client.stop_device.assert_not_called()

        # Explicit name-addressed stop (`by_uuid=False`) stops B cleanly:
        res_name = driver.stop_device(udid_a, by_uuid=False)
        assert res_name.ok is True
        assert res_name.data["lifecycle_transition"] == "stopped"
        assert res_name.data["selector_mode"] == "name"
        assert res_name.data["udid"] == udid_b
        client.stop_device.assert_called_once_with(udid_a)

        # 2. Explicit `by_uuid=False` when NO device is named A (even if A exists by UUID)
        # refuses to dispatch so x86sim CLI cannot fall through to UUID A:
        client_only_uuid = MagicMock()
        client_only_uuid.list_devices.return_value = [
            replace(_make_x86sim_device("phone", state="running"), id=udid_a)
        ]
        driver_only_uuid = LinuxX86SimDriver(paths=paths, client=client_only_uuid)
        res_absent_name = driver_only_uuid.stop_device(udid_a, by_uuid=False)
        assert res_absent_name.ok is True
        assert res_absent_name.data["lifecycle_transition"] == "already_stopped"
        assert res_absent_name.data["prior_state"] == "absent"
        client_only_uuid.stop_device.assert_not_called()

        # 3. `by_uuid=True` rejects non-UUID names; non-bool `by_uuid` raises FabricError:
        with pytest.raises(FabricError, match="canonical UUID"):
            driver_only_uuid.stop_device("phone", by_uuid=True)
        with pytest.raises(FabricError, match="by_uuid must be a bool"):
            driver_only_uuid.stop_device(udid_a, by_uuid="yes")  # type: ignore[arg-type]

        # 4. ensure_device and boot_device refuse creating a display name that shadows an
        # existing simulator's UUID:
        res_ensure = driver_only_uuid.ensure_device(
            DeviceSpec(name=udid_a, platform="ios", preset="iphone18-pro")
        )
        assert res_ensure.ok is False
        assert res_ensure.data["conflict_field"] == "device_name"
        client_only_uuid.create_device.assert_not_called()

        res_boot = driver_only_uuid.boot_device(udid_a, preset="iphone18-pro")
        assert res_boot.ok is False
        assert res_boot.data["conflict_field"] == "device_name"
        client_only_uuid.create_device.assert_not_called()

    @pytest.mark.parametrize("collision", ["late_collision", "swap_collision"])
    def test_round65_unattended_rollback_and_cleanup_refuse_ambiguous_x86sim_stop(
        self, tmp_path: Path, collision: str
    ) -> None:
        """CR R65 F3: Unattended automatic rollback/cleanup across topology, sweep, verify, and
        warm-pool must never dispatch through the ambiguous x86sim CLI selector, ensuring late
        or swap UUID-name collisions cannot reach simulator B; explicit operator stop and
        identity-exclusive client stop primitives remain supported."""
        from dataclasses import replace
        from types import SimpleNamespace

        from simbox.fabric import sweep, topology, warm_pool
        from simbox.fabric.protocol import call_driver_stop_device

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        dev_a = replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_a)
        inventory: list[X86SimDevice] = [dev_a]
        effects: list[str] = []

        def _ambiguous_cli_stop(sel: str) -> str:
            if collision == "late_collision":
                inventory[:] = [dev_a, replace(dev_a, id=udid_b, name=udid_a)]
            else:
                inventory[:] = [replace(dev_a, id=udid_b, name=udid_a)]
            chosen = next((d for d in inventory if d.name == sel), None) or next(
                (d for d in inventory if d.id.lower() == sel.lower()), None
            )
            if chosen is not None:
                effects.append(chosen.id)
            return "stopped"

        client = MagicMock()
        client.list_devices.side_effect = lambda: list(inventory)
        client.stop_device.side_effect = _ambiguous_cli_stop
        driver = LinuxX86SimDriver(paths=paths, client=client)

        # 1. Topology unattended rollback: refuses dispatch, returns actionable error, B untouched.
        results: list[DriverActionResult] = []
        errors: list[str] = []
        active: dict[Any, Any] = {}
        topology._rollback_and_persist_apply_state(
            clean_spec=SimpleNamespace(project_name="example"),  # type: ignore[arg-type]
            clean_paths=paths,
            bound_local_drivers={(driver._node_id, driver.backend): (driver, None)},
            rollback_on_error=True,
            record_provenance=False,
            rollback_targets=[("phone", udid_a, driver.backend, driver._node_id)],
            rollback=topology._ApplyRollback(),
            active_devices_state=active,
            prior_owned_devices={},
            prior_owned_initial_keys=set(),
            existing_projects={},
            executed_routes_by_device={},
            appended_provenance_devices=set(),
            results=results,
            errors=errors,
            state_loaded=False,
            state_publication_attempted=False,
            record_errors=True,
        )
        assert effects == []
        assert client.stop_device.call_count == 0
        assert len(results) == 1 and results[0].ok is False
        assert results[0].data["ambiguous_cli_selector"] is True
        assert results[0].data["manual_recovery_required"] is True
        assert results[0].data["dispatched"] is False

        # 2. Sweep unattended cleanup: refuses dispatch, records actionable warning, B untouched.
        sweep_warnings = sweep._cleanup_booted_devices(
            {(driver._node_id, "phone"): (driver, udid_a)}
        )
        assert sweep_warnings and "Refusing unattended automatic stop" in sweep_warnings[0]
        assert effects == [] and client.stop_device.call_count == 0

        # 3. Verify unattended cleanup call via shared helper: refuses dispatch, B untouched.
        verify_res = call_driver_stop_device(driver, "phone", allow_ambiguous_cli=False)
        assert verify_res.ok is False and verify_res.data["ambiguous_cli_selector"] is True
        assert effects == [] and client.stop_device.call_count == 0

        # 4. Warm-pool unattended stop cooling fallback: refuses dispatch, B untouched.
        cool_ok, _st, _tr, cool_detail, _warns, cool_data = warm_pool._execute_backend_cool(
            paths,
            backend=BackendKind.LINUX_X86SIM,
            device_name=udid_a,
            driver=driver,
            op_kind="stop",
            previous_state="warm",
        )
        assert cool_ok is False and cool_data["ambiguous_cli_selector"] is True
        assert "Refusing unattended automatic stop" in cool_detail
        assert effects == [] and client.stop_device.call_count == 0

        # 5. When a client provides an identity-exclusive UUID stop primitive, unattended rollback
        # dispatches exclusively by UUID and reaches A (never B):
        excl_calls: list[str] = []
        client.supports_exclusive_uuid_stop = True
        client.stop_device_by_uuid = MagicMock(
            side_effect=lambda uid: excl_calls.append(uid) or "stopped"
        )
        excl_res = driver.stop_device(udid_a, by_uuid=True, allow_ambiguous_cli=False)
        assert excl_res.ok is True and excl_calls == [udid_a]
        assert client.stop_device.call_count == 0

        # 6. Already-stopped device returns already_stopped cleanly without dispatch:
        inventory[:] = [replace(dev_a, state="Stopped", home=False)]
        client.supports_exclusive_uuid_stop = False
        stopped_res = driver.stop_device(udid_a, by_uuid=True, allow_ambiguous_cli=False)
        assert stopped_res.ok is True
        assert stopped_res.data["lifecycle_transition"] == "already_stopped"
        assert client.stop_device.call_count == 0

    @pytest.mark.parametrize("exclusive", [False, True])
    @pytest.mark.parametrize(
        "mode", ["stable", "lost", "settling", "concurrent", "renamed", "stopped"]
    )
    def test_round66_fallback_requires_post_start_identity_and_readiness(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, exclusive: bool, mode: str
    ) -> None:
        """CR R66 F1: Zero-resume fallback (including settling) refuses before dispatch when the
        client lacks an exclusive UUID start primitive, and with an exclusive primitive requires
        uncontested post-start identity and live readiness. Normal cold boot without a freeze
        record continues to work normally."""
        from dataclasses import replace

        from simbox.turbo import pool as turbo_pool

        class _FlappingClient(MagicMock):
            pass

        monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: True)
        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        dev_a = replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_a)
        client = MagicMock()
        client.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-14T00:00:00Z",
            pids=((42424, 98765),),
            device_uuid=udid_a,
        )
        (paths.native_freeze_dir / "phone.json").write_text(
            json.dumps(rec.to_dict()), encoding="utf-8"
        )
        monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: None)

        orig_thaw = turbo.thaw_device

        def _thaw(*args: Any, **kwargs: Any) -> Any:
            out = orig_thaw(*args, **kwargs)
            client.list_devices.return_value = [
                replace(dev_a, state="Running" if mode == "settling" else "Stopped", home=False)
            ]
            return out

        dispatched: list[tuple[str, str]] = []

        def _start(name: str) -> NativeBootResult:
            dispatched.append(("name", name))
            return NativeBootResult(name, 1.0, True, "Running")

        def _start_by_uuid(uid: str) -> NativeBootResult:
            dispatched.append(("uuid", uid))
            swapped = mode in {"settling", "lost", "concurrent"}
            inv = [replace(dev_a, id=udid_b)] if swapped else [dev_a]
            if mode == "concurrent":
                inv.append(replace(dev_a, name="other", home=False))
            if mode == "renamed":
                inv = [replace(dev_a, name="other")]
            if mode == "stopped":
                inv = [replace(dev_a, state="Stopped", home=False)]
            client.list_devices.return_value = inv
            return NativeBootResult(uid, 1.0, True, "Running")

        client.start_device = MagicMock(side_effect=_start)
        if exclusive:
            from unittest.mock import PropertyMock

            # A forwarding client may change capabilities between reads. Capture
            # the bound primitive once or refuse before any name-based dispatch.
            capability = PropertyMock(side_effect=[True, False])
            monkeypatch.setattr(
                type(client), "supports_exclusive_uuid_start", capability, raising=False
            )
            client.start_device_by_uuid = MagicMock(side_effect=_start_by_uuid)
        else:
            client.supports_exclusive_uuid_start = False
        monkeypatch.setattr(turbo, "thaw_device", _thaw)
        driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
        res = driver.boot_device("phone")
        client.start_device.assert_not_called()
        if not exclusive:
            assert res.ok is False
            assert dispatched == []
            assert res.data["rollback_unauthorized"] is True
            assert res.data["dispatched"] is False
            assert res.data["manual_recovery_required"] is True
            assert driver.last_boot_transition is not None
            assert driver.last_boot_transition["rollback_unauthorized"] is True
            assert driver.last_boot_transition["did_transition"] is False
            # Retrying on the same paths after refusal must still refuse before dispatch:
            retry_res = driver.boot_device("phone")
            assert retry_res.ok is False
            assert dispatched == []
            client.start_device.assert_not_called()
            # Normal immediate reboot without a prior freeze record still works on stock client:
            if mode == "stable":
                clean_paths = _make_paths(tmp_path / "clean")
                clean_client = MagicMock()
                clean_client.supports_exclusive_uuid_start = False
                clean_client.list_devices.return_value = [
                    replace(dev_a, state="Stopped", home=False)
                ]

                def _normal_start(name: str, *, expected_uuid: str) -> NativeBootResult:
                    assert expected_uuid == udid_a
                    dispatched.append(("normal", name))
                    clean_client.list_devices.return_value = [dev_a]
                    return NativeBootResult(name, 1.0, True, "Running")

                clean_client.start_device = _normal_start
                clean_driver = LinuxX86SimDriver(paths=clean_paths, client=clean_client)
                normal_res = clean_driver.boot_device("phone")
                assert normal_res.ok is True
                assert dispatched == [("normal", "phone")]
        else:
            assert dispatched == [("uuid", udid_a)]
            assert res.ok is (mode in {"stable", "renamed"})

    @pytest.mark.parametrize("bound", ["exclusive", "non_exclusive", "unbound"])
    @pytest.mark.parametrize("mode", ["interrupt", "error", "unready", "ready"])
    def test_round66_unbound_legacy_fallback_withholds_rollback_across_all_outcomes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bound: str, mode: str
    ) -> None:
        """CR R66 F1/F1b: Zero-resume fallback refuses before dispatch without an exclusive UUID
        start primitive for UUID-bound records, preserves UUID rollback with an exclusive
        primitive, and withholds rollback for unbound legacy records across all outcomes."""
        from dataclasses import replace
        from types import SimpleNamespace

        from simbox.errors import IphoneBridgeError
        from simbox.fabric import topology
        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        paths = _make_paths(tmp_path)
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        current = replace(
            _make_x86sim_device("phone", state="Stopped", home=False),
            id=udid_a if bound != "unbound" else "local-1",
        )
        client = MagicMock()
        client.list_devices.return_value = [current]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-14T00:00:00Z",
            pids=((42424, 98765),),
            device_uuid=udid_a if bound != "unbound" else None,
        )
        (paths.native_freeze_dir / "phone.json").write_text(
            json.dumps(rec.to_dict()), encoding="utf-8"
        )
        monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: None)

        def _start(sel: str) -> NativeBootResult:
            if mode == "error":
                raise IphoneBridgeError("wait failed")
            if mode == "interrupt":
                raise KeyboardInterrupt("interrupted")
            client.list_devices.return_value = [
                replace(current, state="Running", home=mode == "ready")
            ]
            return NativeBootResult(sel, 1.0, mode == "ready", "Running")

        client.start_device = MagicMock(side_effect=_start)
        if bound == "exclusive":
            client.supports_exclusive_uuid_start = True
            client.start_device_by_uuid = MagicMock(side_effect=_start)
        else:
            client.supports_exclusive_uuid_start = False
        driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
        targets: list[tuple[str, str, BackendKind, str]] = []
        try:
            topology._execute_apply_boot_step(
                clean_spec=SimpleNamespace(project_name="example"),  # type: ignore[arg-type]
                dev=DeviceSpec(name="phone", platform="ios", preset="iPhone"),
                act=topology.TopologyAction(
                    device_name="phone",
                    action="boot",
                    node_id=driver._node_id,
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
        except KeyboardInterrupt:
            assert mode == "interrupt" and bound == "exclusive"

        if bound == "exclusive":
            client.start_device_by_uuid.assert_called_once_with(udid_a)
            client.start_device.assert_not_called()
            assert [t[1] for t in targets] == [udid_a]
        else:
            client.start_device.assert_not_called()
            assert targets == []
            assert driver.last_boot_transition is not None
            assert driver.last_boot_transition.get("rollback_unauthorized") is True
            assert driver.last_boot_transition.get("did_transition") is False

    @pytest.mark.parametrize(
        "mode", ["tombstone", "repair", "empty", "corrupt", "foreign_tombstone"]
    )
    def test_round66_self_boot_and_stopped_fast_path_respect_thaw_clearances(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
    ) -> None:
        """CR R66 F5c: Verified tombstones and trusted repaired-empty records do not block
        self-boot or stopped fast-path, while foreign tombstones and arbitrary empty/corrupt
        records still fail closed."""
        import errno as errno_mod
        from dataclasses import replace

        from simbox.errors import IphoneBridgeError
        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        dev_a = replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_a)
        client = MagicMock()
        client.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", lambda *_a, **_kw: (10, 20))
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        turbo.freeze_device("phone")
        phone_file = paths.native_freeze_dir / "phone.json"

        orig_unlink = Path.unlink
        orig_fsync = os.fsync
        sync_hits: list[int] = []

        def _deny_unlink(self_path: Path, *args: object, **kwargs: object) -> None:
            if self_path == phone_file:
                raise PermissionError(errno_mod.EACCES, "denied")
            orig_unlink(self_path, *args, **kwargs)  # type: ignore[arg-type]

        def _sync(fd: int) -> None:
            if phone_file.exists() and os.fstat(fd).st_ino == phone_file.stat().st_ino:
                sync_hits.append(1)
                if mode == "repair" and len(sync_hits) == 1:
                    raise OSError(errno_mod.EIO, "first sync failed")
            orig_fsync(fd)

        with monkeypatch.context() as mp:
            mp.setattr(Path, "unlink", _deny_unlink)
            mp.setattr(os, "fsync", _sync)
            with pytest.raises((OSError, IphoneBridgeError)):
                turbo.thaw_device("phone")

        if mode == "empty":
            phone_file.write_bytes(b"")
            for p in paths.native_freeze_dir.glob("*.thawed"):
                p.unlink()
        elif mode == "corrupt":
            phone_file.write_text("{", encoding="utf-8")
        elif mode == "foreign_tombstone":
            doc = json.loads(phone_file.read_text(encoding="utf-8"))
            doc["device"] = "tablet"
            phone_file.write_text(json.dumps(doc), encoding="utf-8")

        driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
        boot_res = driver.boot_device("phone")
        assert boot_res.ok is (mode in {"tombstone", "repair"})

        # Stopped fast-path on real driver (no turbo override) also ignores tombstone, repair,
        # and foreign-UUID freeze records.
        client.list_devices.return_value = [replace(dev_a, state="Stopped", home=False)]
        client.stop_device = MagicMock(return_value="stopped")
        real_drv = LinuxX86SimDriver(paths=paths, client=client)
        stop_res = real_drv.stop_device(udid_a, by_uuid=True, allow_ambiguous_cli=False)
        assert stop_res.ok is (mode in {"tombstone", "repair"})
        assert client.stop_device.call_count == 0

        if mode == "tombstone":
            # Foreign-UUID record on phone.json does not make stopped A look frozen.
            foreign_rec = FrozenDeviceRecord(
                device="phone",
                method="sigstop",
                frozen_at="2026-12-14T00:00:00Z",
                pids=((4242, 123),),
                device_uuid=udid_b,
            )
            phone_file.write_text(json.dumps(foreign_rec.to_dict()), encoding="utf-8")
            stop_foreign = real_drv.stop_device(udid_a, by_uuid=True, allow_ambiguous_cli=False)
            assert stop_foreign.ok is True
            assert stop_foreign.data["prior_state"] == "stopped"
            assert client.stop_device.call_count == 0

    @pytest.mark.parametrize(
        "mode", ["plain", "uuid", "shadow", "absent", "ambiguous", "uuid_name", "uuid_renamed"]
    )
    def test_round66_exclusive_stop_and_sweep_uuid_name_provenance(
        self, tmp_path: Path, mode: str
    ) -> None:
        """CR R66 F3d: Exclusive UUID stop supports plain unique names and shadowed UUIDs,
        refuses ambiguous plain names, and sweep cleanup never misroutes UUID-shaped display
        names lacking verified UUID provenance."""
        from dataclasses import replace

        from simbox.fabric import sweep

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        dev_a = replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_a)
        client = MagicMock()
        client.supports_exclusive_uuid_stop = True
        client.stop_device_by_uuid = MagicMock(return_value="stopped")
        client.stop_device = MagicMock(return_value="stopped")
        client.list_devices.return_value = [dev_a]
        if mode == "shadow":
            client.list_devices.return_value = [dev_a, replace(dev_a, name=udid_a, id=udid_b)]
        elif mode == "absent":
            client.list_devices.return_value = []
        elif mode == "ambiguous":
            client.list_devices.return_value = [dev_a, replace(dev_a, id=udid_b)]

        driver = LinuxX86SimDriver(paths=paths, client=client)
        if mode.startswith("uuid_"):
            client.list_devices.return_value = (
                [replace(dev_a, name=udid_a, id=udid_b)]
                if mode == "uuid_name"
                else [dev_a, replace(dev_a, name="other", id=udid_b)]
            )
            warnings = sweep._cleanup_booted_devices({("worker", udid_a): (driver, udid_a)})
            assert warnings and not client.stop_device_by_uuid.called
            assert not client.stop_device.called
            return

        by_uuid = mode not in {"plain", "ambiguous"}
        res = driver.stop_device(
            udid_a if by_uuid else "phone", by_uuid=by_uuid, allow_ambiguous_cli=False
        )
        assert not client.stop_device.called
        if mode in {"absent", "ambiguous"}:
            assert not client.stop_device_by_uuid.called
            assert res.ok is (mode == "absent")
        else:
            assert res.ok is True
            client.stop_device_by_uuid.assert_called_once_with(udid_a)

    @pytest.mark.parametrize("mode", ["active", "legacy", "interrupt"])
    def test_round66_reconcile_boot_ownership_honors_rollback_unauthorized(self, mode: str) -> None:
        """CR R66 F1b/F2: reconcile_boot_ownership never grants ownership when rollback_unauthorized
        is set on either a normal result or an interrupted boot transition."""
        from types import SimpleNamespace

        from simbox.fabric.protocol import reconcile_boot_ownership

        res = DriverActionResult(
            ok=True,
            backend=BackendKind.LINUX_X86SIM,
            node_id="worker",
            device="phone",
            action="boot-device",
            data={
                "lifecycle_transition": "thawed",
                "rollback_unauthorized": mode != "active",
            },
        )
        drv = SimpleNamespace()
        if mode == "interrupt":
            drv.last_boot_transition = {
                "device": "phone",
                "prior_state": "absent",
                "attempted": True,
                "did_transition": False,
                "rollback_unauthorized": True,
            }
        obs = reconcile_boot_ownership(
            drv,  # type: ignore[arg-type]
            boot_res=None if mode == "interrupt" else res,
            boot_exc=KeyboardInterrupt() if mode == "interrupt" else None,
            created_by_ensure=False,
        )
        assert obs[0] is (mode == "active")

    @pytest.mark.parametrize(
        "mode", ["ordinary", "uuid_name", "id", "legacy", "bound_missing", "exclusive", "shadow"]
    )
    def test_round66_teardown_topology_disables_ambiguous_cli_and_preserves_provenance(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
    ) -> None:
        """CR R66 F3b: teardown_topology passes allow_ambiguous_cli=False and distinguishes
        UUID-shaped display names from verified device UUIDs."""
        from dataclasses import replace

        from simbox.fabric import topology

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        name = udid_a if mode in {"legacy", "uuid_name"} else "phone"
        dev_a = replace(_make_x86sim_device(name, state="Running", home=True), id=udid_a)
        dev_live = (
            replace(dev_a, id=udid_b, name=name)
            if mode in {"ordinary", "uuid_name", "id", "legacy", "bound_missing"}
            else dev_a
        )
        client = MagicMock()
        client.list_devices.return_value = (
            [dev_a, replace(dev_a, name=udid_a, id=udid_b)]
            if mode in {"exclusive", "shadow"}
            else [dev_live]
        )
        effects: list[str] = []
        client.stop_device = MagicMock(side_effect=lambda sel: effects.append(sel) or "stopped")
        if mode == "exclusive":
            client.supports_exclusive_uuid_stop = True
            client.stop_device_by_uuid = MagicMock(
                side_effect=lambda uid: effects.append(uid) or "stopped"
            )
        else:
            client.supports_exclusive_uuid_stop = False
        driver = LinuxX86SimDriver(paths=paths, client=client)
        monkeypatch.setattr(
            driver,
            "probe_capabilities",
            lambda *_a, **_kw: NodeCapabilityManifest(
                node_id=driver._node_id,
                backend=BackendKind.LINUX_X86SIM,
                provenance=HardwareProvenance.LINUX_EMULATED,
                host_os="linux",
                host_arch="x86_64",
                status=NodeStatus.READY,
                cpu_cores=4,
                memory_gb=16.0,
                supported_platforms=("ios",),
                supported_steps=(StepKind.BOOT,),
                labels=("local",),
                probed_at="2026-01-01T00:00:00Z",
            ),
        )
        reg = DriverRegistry()
        reg.register(driver)
        spec = topology.SimboxProjectSpec(
            project_name="example",
            devices=(DeviceSpec(name=name, platform="ios", preset="iPhone"),),
        )
        up = topology.apply_topology(
            spec, paths=paths, registry=reg, dry_run=False, record_provenance=False
        )
        assert up.ok, up.errors
        state_file = paths.home / "fabric" / topology.TOPOLOGY_STATE_FILENAME
        data = json.loads(state_file.read_text(encoding="utf-8"))
        saved = data["projects"]["example"]["devices"][0]
        # This test exercises stop selectors on an already owned row. A first
        # observation of a live device now correctly lacks teardown authority.
        assert saved.pop("ownership_unconfirmed") is True
        saved["state"] = "running"
        if mode == "legacy":
            saved.pop("device_id", None)
            saved.pop("device_id_kind", None)
        elif mode == "id":
            saved["device_id"] = udid_b
        elif mode in {"bound_missing", "exclusive", "shadow"}:
            saved["device_id"] = udid_a
            saved["device_id_kind"] = "uuid"
        state_file.write_text(json.dumps(data), encoding="utf-8")

        stop_spy = MagicMock(wraps=driver.stop_device)
        monkeypatch.setattr(driver, "stop_device", stop_spy)
        down = topology.teardown_topology(spec, paths=paths, registry=reg, dry_run=False)
        after = topology.load_topology_state(paths)["projects"]
        if mode in {"exclusive", "shadow"}:
            assert stop_spy.call_args is not None
            assert stop_spy.call_args.kwargs["by_uuid"] is True
            assert stop_spy.call_args.kwargs["allow_ambiguous_cli"] is False
        if mode == "bound_missing":
            assert down.ok is True and not client.stop_device.called
        elif mode == "exclusive":
            assert down.ok is True and effects == [udid_a] and not client.stop_device.called
            client.stop_device_by_uuid.assert_called_once_with(udid_a)
        else:
            assert down.ok is False and not effects and "example" in after

    @pytest.mark.parametrize("mode", ["none", "other", "same", "unbound", "unrelated"])
    def test_round67_post_thaw_rescan_rejects_same_name_freeze_of_any_device(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
    ) -> None:
        """CR R67 #1: Post-thaw rescan fails when any freeze record claims clean_name
        (different UUID, same UUID, or unbound) while allowing unrelated devices."""
        from dataclasses import replace

        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        dev_a = replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_a)
        client = MagicMock()
        client.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", lambda *_a, **_kw: (10, 20))
        ps_uid = [udid_a]
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": ps_uid[0], "processes": [{"linux_pid": 4242}]}
        )
        assert turbo.freeze_device("phone").device_uuid == udid_a

        driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
        orig_remaining = driver._remaining_freezes_after_thaw

        def _mutate_during_rescan(*args: Any, **kwargs: Any) -> tuple[FrozenDeviceRecord, ...]:
            if mode == "other":
                client.list_devices.return_value = [
                    replace(dev_a, id=udid_b),
                    replace(dev_a, name="old"),
                ]
                ps_uid[0] = udid_b
                assert turbo.freeze_device("phone").device_uuid == udid_b
            elif mode == "same":
                turbo.freeze_device("phone")
            elif mode == "unbound":
                rec = FrozenDeviceRecord(
                    device="phone",
                    method="sigstop",
                    frozen_at="2026-12-14T00:00:01Z",
                    pids=((4242, 123),),
                    device_uuid=None,
                )
                (paths.native_freeze_dir / "phone.json").write_text(
                    json.dumps(rec.to_dict()), encoding="utf-8"
                )
            elif mode == "unrelated":
                rec = FrozenDeviceRecord(
                    device="tablet",
                    method="sigstop",
                    frozen_at="2026-12-14T00:00:01Z",
                    pids=((4242, 123),),
                    device_uuid=udid_b,
                )
                (paths.native_freeze_dir / "tablet.json").write_text(
                    json.dumps(rec.to_dict()), encoding="utf-8"
                )
            return orig_remaining(*args, **kwargs)

        monkeypatch.setattr(driver, "_remaining_freezes_after_thaw", _mutate_during_rescan)
        res = driver.boot_device("phone")
        assert res.ok is (mode in {"none", "unrelated"})

    @pytest.mark.parametrize(
        "mode",
        [
            "hung_swap",
            "dup_name_a_first",
            "dup_name_b_first",
            "dup_uuid_rows",
            "pre_home_dup",
            "stop_dup_uuid",
            "create_post_gone",
            "create_post_stopped",
            "create_ordinary_ready",
            "unbound_create_refused",
        ],
    )
    def test_round67_hung_duplicates_creation_and_stop_uuid_uniqueness(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
    ) -> None:
        """CR R67 #2/#3/#4/#5 & F1b: Verify hung fallback start, reject duplicate post-start
        and pre-settle inventory regardless of row order, reject duplicate UUID matches on
        plain-name stop, verify created-device readiness, and refuse unbound create fallback."""
        from dataclasses import replace

        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        dev_a = replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_a)
        client = MagicMock()
        turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
        monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: None)
        driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)

        if mode == "stop_dup_uuid":
            client.list_devices.return_value = [dev_a, replace(dev_a, name="other")]
            client.supports_exclusive_uuid_stop = True
            client.stop_device_by_uuid = MagicMock(return_value="stopped")
            res = driver.stop_device("phone", allow_ambiguous_cli=False)
            assert res.ok is False
            client.stop_device_by_uuid.assert_not_called()
            client.stop_device.assert_not_called()
            return

        if mode in {"create_post_gone", "create_post_stopped", "create_ordinary_ready"}:
            client.list_devices.return_value = []

            def _create_stopped(*_a: Any, **_kw: Any) -> dict[str, Any]:
                client.list_devices.return_value = [
                    replace(dev_a, id=udid_b, state="Stopped", home=False)
                ]
                return {"name": "phone", "model": "iPhone"}

            client.create_device = MagicMock(side_effect=_create_stopped)

            def _start_created(name: str) -> NativeBootResult:
                if mode == "create_post_gone":
                    client.list_devices.return_value = []
                elif mode == "create_post_stopped":
                    client.list_devices.return_value = [
                        replace(dev_a, id=udid_b, state="Stopped", home=False)
                    ]
                else:
                    client.list_devices.return_value = [replace(dev_a, id=udid_b)]
                return NativeBootResult(name, 1.0, True, "Running")

            client.start_device = MagicMock(side_effect=_start_created)
            res = driver.boot_device("phone", preset="iphone-18-pro")
            assert client.start_device.call_count == 1
            assert res.ok is (mode == "create_ordinary_ready")
            return

        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-14T00:00:00Z",
            pids=((4242, 123),),
            device_uuid=None if mode == "unbound_create_refused" else udid_a,
        )
        (paths.native_freeze_dir / "phone.json").write_text(
            json.dumps(rec.to_dict()), encoding="utf-8"
        )
        client.create_device = MagicMock(side_effect=AssertionError("create must not run"))
        client.start_device = MagicMock(side_effect=AssertionError("CLI start must not run"))

        if mode == "unbound_create_refused":
            client.list_devices.return_value = []
            client.supports_exclusive_uuid_start = False
            res = driver.boot_device("phone", preset="iphone-18-pro")
            assert res.ok is False
            client.create_device.assert_not_called()
            assert driver.last_boot_transition is not None
            assert driver.last_boot_transition.get("rollback_unauthorized") is True
            assert driver.last_boot_transition.get("did_transition") is False
            return

        client.supports_exclusive_uuid_start = True
        if mode == "hung_swap":
            client.list_devices.return_value = [
                replace(dev_a, state="Running", home=False, hung=True)
            ]
        elif mode == "pre_home_dup":
            client.list_devices.return_value = [dev_a, replace(dev_a, id=udid_b)]
        else:
            client.list_devices.return_value = [replace(dev_a, state="Stopped", home=False)]

        def _start_uuid(uid: str) -> NativeBootResult:
            if mode == "hung_swap":
                client.list_devices.return_value = [replace(dev_a, id=udid_b)]
            elif mode == "dup_name_a_first":
                client.list_devices.return_value = [dev_a, replace(dev_a, id=udid_b)]
            elif mode == "dup_name_b_first":
                client.list_devices.return_value = [replace(dev_a, id=udid_b), dev_a]
            elif mode == "dup_uuid_rows":
                client.list_devices.return_value = [
                    dev_a,
                    replace(dev_a, name="other", state="Stopped", home=False),
                ]
            return NativeBootResult(uid, 1.0, True, "Running")

        client.start_device_by_uuid = MagicMock(side_effect=_start_uuid)
        res = driver.boot_device("phone")
        assert res.ok is False
        if mode == "pre_home_dup":
            client.start_device_by_uuid.assert_not_called()

    @pytest.mark.parametrize("mode", ["repair", "tombstone", "unreadable_lstat", "unreadable_scan"])
    def test_round67_clearance_lock_and_unreadable_fallback_intent_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
    ) -> None:
        """CR R67 F5c & F4e: Completed-thaw clearance runs under Turbo's .freeze.lock (blocking
        concurrent freeze interleaving), and unreadable .thaw-intents refuses before thaw."""
        import errno as errno_mod
        import fcntl as fcntl_mod
        from dataclasses import replace

        from simbox.errors import IphoneBridgeError
        from simbox.turbo import pool as turbo_pool
        from simbox.turbo.freeze import thaw_intent_paths

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        paths = _make_paths(tmp_path)
        dev_a = replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_a)
        client = MagicMock()
        client.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
        monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
        monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
        monkeypatch.setattr(
            turbo_pool,
            "_find_dedicated_cgroup_freeze_file",
            lambda *_a, **_kw: paths.home / "cgroup.freeze",
        )
        cg_writes: list[str] = []
        monkeypatch.setattr(
            turbo_pool,
            "_write_cgroup_freeze_value",
            lambda _p, val, **_kw: cg_writes.append(val) or (10, 20),
        )
        monkeypatch.setattr(
            turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
        )
        assert turbo.freeze_device("phone").device_uuid == udid_a
        driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)

        if mode in {"unreadable_lstat", "unreadable_scan"}:
            fb_dir = thaw_intent_paths(paths.native_freeze_dir, "phone")[1].parent
            fb_dir.mkdir(parents=True, exist_ok=True)
            attr = "lstat" if mode == "unreadable_lstat" else "scandir"
            orig_fn = getattr(os, attr)

            def _deny(path: object, *a: object, **kw: object) -> Any:
                if path == fb_dir:
                    raise PermissionError(errno_mod.EACCES, "unreadable")
                return orig_fn(path, *a, **kw)

            monkeypatch.setattr(os, attr, _deny)
            res = driver.boot_device("phone")
            assert res.ok is False
            assert cg_writes == ["1"]
            return

        state_file = paths.native_freeze_dir / "phone.json"
        orig_unlink = Path.unlink
        with monkeypatch.context() as mp:
            mp.setattr(
                Path,
                "unlink",
                lambda self_p, *a, **kw: (
                    (_ for _ in ()).throw(PermissionError(errno_mod.EACCES, "no unlink"))
                    if self_p == state_file
                    else orig_unlink(self_p, *a, **kw)
                ),
            )
            if mode == "repair":
                orig_write = os.write
                mp.setattr(
                    os,
                    "write",
                    lambda fd, data: (
                        (_ for _ in ()).throw(OSError(errno_mod.EIO, "tombstone fail"))
                        if b'"thawed"' in data
                        else orig_write(fd, data)
                    ),
                )
            with pytest.raises(IphoneBridgeError):
                turbo.thaw_device("phone")

        lock_blocked = [False]
        orig_classify = driver._is_completed_thaw_clearance

        def _probe_lock(*args: Any, **kwargs: Any) -> bool:
            with (paths.native_freeze_dir / ".freeze.lock").open("r+") as lf:
                try:
                    fcntl_mod.flock(lf, fcntl_mod.LOCK_EX | fcntl_mod.LOCK_NB)
                except BlockingIOError:
                    lock_blocked[0] = True
                else:
                    fcntl_mod.flock(lf, fcntl_mod.LOCK_UN)
            return orig_classify(*args, **kwargs)

        monkeypatch.setattr(driver, "_is_completed_thaw_clearance", _probe_lock)
        res = driver.boot_device("phone")
        assert res.ok is True
        assert lock_blocked[0] is True

    @pytest.mark.parametrize("mode", ["steady", "rename_after_ready", "swap_out", "swap_back"])
    def test_round67_native_start_readiness_uuid_binding_and_topology_uuid_persist(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
    ) -> None:
        """CR R67 F1 & F3b/F3d: NativeBootResult readiness UUID binds cold start to the expected
        device (rejecting swap_out/swap_back while preserving post-readiness rename), and
        apply_topology persists the verified UUID from already-running x86sim devices."""
        from dataclasses import replace

        from simbox.fabric import topology

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        dev_a = replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_a)
        client = MagicMock()
        client.supports_exclusive_uuid_start = False
        client.list_devices.return_value = [replace(dev_a, state="Stopped", home=False)]

        def _start(name: str, *, expected_uuid: str | None = None) -> NativeBootResult:
            assert expected_uuid == udid_a
            if mode == "steady":
                client.list_devices.return_value = [dev_a]
                return NativeBootResult(name, 1.0, True, "Running", device_uuid=udid_a)
            if mode == "rename_after_ready":
                client.list_devices.return_value = [replace(dev_a, name="other")]
                return NativeBootResult(name, 1.0, True, "Running", device_uuid=udid_a)
            if mode == "swap_out":
                client.list_devices.return_value = [
                    replace(dev_a, name="other"),
                    replace(dev_a, name="third", id=udid_b),
                ]
                return NativeBootResult(name, 1.0, True, "Running", device_uuid=udid_b)
            client.list_devices.return_value = [dev_a, replace(dev_a, name="third", id=udid_b)]
            return NativeBootResult(name, 1.0, True, "Running", device_uuid=udid_b)

        client.start_device = _start
        driver = LinuxX86SimDriver(paths=paths, client=client)
        res = driver.boot_device("phone")
        # Non-exclusive start requires preserving the display-name binding (only steady passes).
        assert res.ok is (mode == "steady")
        if mode == "steady":
            # Verify apply_topology persists verified UUID from already_running so teardown
            # never stops a replacement holding the display name.
            client.list_devices.return_value = [dev_a]
            client.supports_exclusive_uuid_stop = True
            client.stop_device_by_uuid = MagicMock(return_value="stopped")
            client.stop_device = MagicMock(return_value="stopped")
            monkeypatch.setattr(
                driver,
                "probe_capabilities",
                lambda *_a, **_kw: NodeCapabilityManifest(
                    node_id=driver._node_id,
                    backend=BackendKind.LINUX_X86SIM,
                    provenance=HardwareProvenance.LINUX_EMULATED,
                    host_os="linux",
                    host_arch="x86_64",
                    status=NodeStatus.READY,
                    cpu_cores=4,
                    memory_gb=16.0,
                    supported_platforms=("ios",),
                    supported_steps=(StepKind.BOOT,),
                    labels=("local",),
                    probed_at="2026-01-01T00:00:00Z",
                ),
            )
            reg = DriverRegistry()
            reg.register(driver)
            spec = topology.SimboxProjectSpec(
                project_name="example",
                devices=(DeviceSpec(name="phone", platform="ios", preset="iPhone"),),
            )
            up = topology.apply_topology(
                spec, paths=paths, registry=reg, dry_run=False, record_provenance=False
            )
            assert up.ok, up.errors
            client.list_devices.return_value = [
                replace(dev_a, name="other"),
                replace(dev_a, id=udid_b),
            ]
            down = topology.teardown_topology(spec, paths=paths, registry=reg, dry_run=False)
            assert not down.ok and down.results[0].data["ownership_unconfirmed"]
            assert down.results[0].data["device_id"] == udid_a
            client.stop_device_by_uuid.assert_not_called()
            client.stop_device.assert_not_called()

    @pytest.mark.parametrize("outcome", ["steady", "swap", "lost_name", "sim_env_replaced"])
    @pytest.mark.parametrize("via", ["direct", "pool"])
    def test_round67_x86sim_folder_ids_bind_start_and_wait_to_validated_device_path(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        outcome: str,
        via: str,
    ) -> None:
        """F1 production schema-1 folder IDs: resolve SIMULATOR_UDID from sim.env, bind start
        and wait to the same validated device path, prevent display-name swaps from starting B,
        and reject replacement, lost name bindings, and delete/recreate UDID changes before grant.
        Paths alone are never treated as UUID exclusivity for post-thaw fallback."""
        from dataclasses import replace

        from simbox.core.fs import atomic_write_json
        from simbox.fabric.warm_pool import (
            WarmPoolSlot,
            WarmPoolSnapshot,
            acquire_warm_slot,
            canonical_slot_id,
            get_warm_pool_status,
            warm_pool_state_path,
        )
        from simbox.turbo import pool as turbo_pool

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)
        alpha_dir = tmp_path / "device-a64-alpha"
        beta_dir = tmp_path / "device-a64-beta"
        for dev_dir, uid in ((alpha_dir, udid_a), (beta_dir, udid_b)):
            dev_dir.mkdir()
            (dev_dir / "data").mkdir()
            (dev_dir / "sim.env").write_text(f"SIMULATOR_UDID={uid}\n", encoding="utf-8")

        alpha = replace(
            _make_x86sim_device("phone", state="off", home=False),
            id=alpha_dir.name,
            path=str(alpha_dir),
        )
        beta = replace(
            _make_x86sim_device("tablet", state="off", home=False),
            id=beta_dir.name,
            path=str(beta_dir),
        )
        current: list[X86SimDevice] = [alpha, beta]
        client = NativeSimulatorClient(paths=paths)
        seen_args: list[list[str]] = []
        started_ids: list[str] = []

        def _fake_run(args: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
            seen_args.append(list(args))
            if args[0] == "start":
                if outcome == "swap":
                    current[:] = [replace(alpha, name="tablet"), replace(beta, name="phone")]
                elif outcome == "lost_name":
                    current[:] = [replace(alpha, name="tablet"), beta]
                elif outcome == "sim_env_replaced":
                    (alpha_dir / "sim.env").write_text(
                        f"SIMULATOR_UDID={udid_b}\n", encoding="utf-8"
                    )
                key = args[1]
                target = next(x for x in current if key in (x.name, x.path, x.id))
                started_ids.append(target.id)
                current[:] = [
                    replace(x, state="running", home=True) if x.id == target.id else x
                    for x in current
                ]
            elif args[2:4] == ["wait", "home"]:
                pass
            else:
                raise AssertionError(f"Unexpected x86sim args: {args}")
            return subprocess.CompletedProcess(args, 0, "", "")

        monkeypatch.setattr(client, "_run", _fake_run)
        monkeypatch.setattr(client, "list_devices", lambda **_kw: list(current))
        monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: True)

        driver = LinuxX86SimDriver(paths=paths, client=client)
        # Driver list_devices enriches schema-1 folder entries with SIMULATOR_UDID from sim.env.
        listed = driver.list_devices()
        assert listed[0]["id"] == "device-a64-alpha"
        assert listed[0]["udid"] == udid_a
        assert listed[1]["udid"] == udid_b

        slot = WarmPoolSlot(
            slot_id=canonical_slot_id(BackendKind.LINUX_X86SIM, "phone"),
            device_name="phone",
            backend=BackendKind.LINUX_X86SIM,
            state="cold",
            aliases=("phone", udid_a),
            updated_at="2026-12-14T00:00:00Z",
        )
        state_file = warm_pool_state_path(paths)
        state_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        atomic_write_json(state_file, WarmPoolSnapshot(slots=(slot,)).to_dict(), mode=0o600)

        res = (
            acquire_warm_slot(
                paths,
                backend=BackendKind.LINUX_X86SIM,
                device_name="phone",
                driver=driver,
                owner="bob",
                auto_warm=True,
            )
            if via == "pool"
            else driver.boot_device("phone")
        )
        persisted = get_warm_pool_status(paths).slots[0]

        # Both start and wait MUST bind to the exact same validated device path (never bare name).
        assert seen_args[0][:2] == ["start", str(alpha_dir)]
        assert seen_args[1][:4] == ["--phone", str(alpha_dir), "wait", "home"]
        assert beta_dir.name not in started_ids
        if outcome == "steady":
            assert res.ok is True
            assert started_ids == [alpha_dir.name]
            if via == "pool":
                assert persisted.lease_owner == "bob"
        else:
            assert res.ok is False
            assert persisted.lease_owner is None

        # Post-thaw zero-resume fallback STILL refuses without exclusive UUID start even when
        # a validated device path exists (paths alone do not protect delete/recreate).
        if outcome == "steady" and via == "direct":
            paths_fb = _make_paths(tmp_path / "fb")
            paths_fb.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            current[:] = [alpha, beta]
            seen_args.clear()
            started_ids.clear()
            turbo = NativeTurboClient(paths=paths_fb, list_devices_fn=client.list_devices)
            rec = FrozenDeviceRecord(
                device="phone",
                method="sigstop",
                frozen_at="2026-12-14T00:00:00Z",
                pids=((42424, 98765),),
                device_uuid=udid_a,
            )
            (paths_fb.native_freeze_dir / "phone.json").write_text(
                json.dumps(rec.to_dict()), encoding="utf-8"
            )
            monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: None)
            fb_driver = LinuxX86SimDriver(paths=paths_fb, client=client, turbo_client=turbo)
            fb_res = fb_driver.boot_device("phone")
            assert fb_res.ok is False
            assert fb_res.data.get("ambiguous_cli_selector") is True
            assert seen_args == []
            assert started_ids == []

    @pytest.mark.parametrize(
        "outcome", ["steady", "swap", "lost_name", "unverified_path", "corrupt_sim_env"]
    )
    @pytest.mark.parametrize("via", ["direct", "pool"])
    def test_round67_x86sim_created_device_binds_folder_path_and_uuid_before_start(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        outcome: str,
        via: str,
    ) -> None:
        """F1 creation path: bind newly created x86sim folder path and SIMULATOR_UDID from
        create_device() before dispatching start/wait, prevent swaps from starting B, and
        fail closed on unverified created folders or corrupt sim.env."""
        from dataclasses import replace

        from simbox.fabric.warm_pool import acquire_warm_slot, get_warm_pool_status

        udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
        udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
        paths = _make_paths(tmp_path)

        def _make_folder(uid: str | None, dev_name: str, slug: str) -> X86SimDevice:
            folder = tmp_path / f"device-a64-{slug}"
            folder.mkdir()
            (folder / "data").mkdir()
            if uid is not None:
                (folder / "sim.env").write_text(f"SIMULATOR_UDID={uid}\n", encoding="utf-8")
            elif outcome == "corrupt_sim_env":
                (folder / "sim.env").write_text("SIMULATOR_UDID=not-a-uuid\n", encoding="utf-8")
            return replace(
                _make_x86sim_device(dev_name, state="off", home=False),
                id=folder.name,
                path=str(folder),
            )

        beta = _make_folder(udid_b, "tablet", "beta")
        current: list[X86SimDevice] = [beta]
        client = NativeSimulatorClient(paths=paths)
        seen_args: list[list[str]] = []
        started_ids: list[str] = []

        def _fake_run(args: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
            seen_args.append(list(args))
            out = ""
            if args[:2] == ["device", "create"]:
                if outcome == "unverified_path":
                    out = "\n"
                else:
                    alpha_uid = None if outcome == "corrupt_sim_env" else udid_a
                    alpha = _make_folder(alpha_uid, "phone", "alpha")
                    current.insert(0, alpha)
                    out = f"{alpha.path}\n"
            elif args[0] == "start":
                if outcome == "swap":
                    current[:] = [replace(current[0], name="tablet"), replace(beta, name="phone")]
                elif outcome == "lost_name":
                    current[:] = [replace(current[0], name="tablet"), beta]
                target = next(x for x in current if args[1] in (x.name, x.path, x.id))
                started_ids.append(target.id)
                current[:] = [
                    replace(x, state="running", home=True) if x.id == target.id else x
                    for x in current
                ]
            elif args[2:4] == ["wait", "home"]:
                pass
            else:
                raise AssertionError(f"Unexpected args: {args}")
            return subprocess.CompletedProcess(args, 0, out, "")

        monkeypatch.setattr(client, "_run", _fake_run)
        monkeypatch.setattr(client, "list_devices", lambda **_kw: list(current))
        monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: True)
        driver = LinuxX86SimDriver(paths=paths, client=client)

        res = (
            acquire_warm_slot(
                paths,
                backend=BackendKind.LINUX_X86SIM,
                device_name="phone",
                preset="iphone18-pro",
                driver=driver,
                owner="bob",
                auto_warm=True,
            )
            if via == "pool"
            else driver.boot_device("phone", preset="iphone18-pro")
        )
        rows = get_warm_pool_status(paths).slots
        assert beta.id not in started_ids
        if outcome == "steady":
            assert res.ok is True
            assert started_ids == ["device-a64-alpha"]
            assert seen_args[1][:2] == ["start", str(tmp_path / "device-a64-alpha")]
            assert seen_args[2][:4] == [
                "--phone",
                str(tmp_path / "device-a64-alpha"),
                "wait",
                "home",
            ]
            if via == "pool":
                assert any(s.lease_owner == "bob" for s in rows)
        elif outcome in {"unverified_path", "corrupt_sim_env"}:
            assert res.ok is False
            assert started_ids == []
            assert not any(s.lease_owner for s in rows)
            assert driver.last_boot_transition is not None
            assert driver.last_boot_transition.get("rollback_unauthorized") is True
            assert driver.last_boot_transition["did_transition"] is False
        else:
            assert res.ok is False
            assert not any(s.lease_owner for s in rows)
            assert seen_args[1][:2] == ["start", str(tmp_path / "device-a64-alpha")]
            assert seen_args[2][:4] == [
                "--phone",
                str(tmp_path / "device-a64-alpha"),
                "wait",
                "home",
            ]


# ---------------------------------------------------------------------------
# LinuxKvmVmDriver
# ---------------------------------------------------------------------------


class TestLinuxKvmVmDriver:
    @pytest.fixture(autouse=True)
    def qemu_version(self, monkeypatch: pytest.MonkeyPatch) -> MagicMock:
        probe = MagicMock(
            return_value=(
                0,
                "Accelerators supported in QEMU binary:\ntcg\nkvm (secure)\n",
                "",
                False,
                False,
            )
        )
        monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm.run_process_group_bounded", probe)
        return probe

    @pytest.mark.parametrize(
        ("host", "native", "foreign"),
        [
            ("x86_64", "macos26-x64", "macos27-arm64"),
            ("aarch64", "macos27-arm64", "macos26-x64"),
        ],
    )
    def test_guest_accelerator_routing(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        qemu_version: MagicMock,
        host: str,
        native: str,
        foreign: str,
    ) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: host)
        monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm.has_usable_kvm", lambda _: True)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status", lambda _: _make_engine_status()
        )
        driver = LinuxKvmVmDriver(paths=_make_paths(tmp_path))
        manifest = driver.probe_capabilities()
        router = PolicyRouter()

        def accepts(
            node: NodeCapabilityManifest, label: str, runtime: str | None, preset: str | None = None
        ) -> bool:
            req = RouteRequirements(
                step=StepKind.BOOT,
                platform="macos",
                runtime=runtime,
                source_preset=preset,
                required_labels=(label,),
            )
            return router.evaluate_node(node, req)[0]

        assert NodeCapabilityManifest.from_dict(manifest.to_dict()) == manifest
        assert accepts(manifest, "kvm", native)
        assert not accepts(manifest, "kvm", foreign)
        assert accepts(manifest, "tcg", foreign)
        assert not accepts(manifest, "kvm", None)
        assert not accepts(manifest, "kvm", "26B131")
        assert accepts(manifest, "kvm", "26B131", "macos27-x64-hybrid") == (host == "x86_64")
        assert accepts(manifest, "kvm", "26B131", "macos27-arm64") == (host == "aarch64")
        legacy = manifest.to_dict()
        del legacy["qemu_accelerators"]
        assert not accepts(NodeCapabilityManifest.from_dict(legacy), "kvm", native)

        qemu_version.return_value = (
            0,
            "Accelerators supported in QEMU binary:\ntcg\n",
            "",
            False,
            False,
        )
        tcg = driver.probe_capabilities(labels=("kvm",))
        assert "kvm" not in tcg.labels
        assert not accepts(tcg, "kvm", native)
        assert accepts(tcg, "tcg", native)
        qemu_version.return_value = (0, "kvm", "", False, False)
        assert not driver.probe_capabilities().supported_steps

    def test_unloadable_qemu_is_not_routable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, qemu_version: MagicMock
    ) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status",
            lambda _: _make_engine_status(installed=True, with_qemu=True, version="0.9.1"),
        )
        driver = LinuxKvmVmDriver(paths=_make_paths(tmp_path))
        bad = (127, "", "private path: missing libsndio.so.7", False, False)
        qemu_version.side_effect = [bad, qemu_version.return_value, bad, SubprocessError("timeout")]
        partial = driver.probe_capabilities()
        assert "macos26-x64" not in partial.supported_runtimes
        assert "macos27-arm64" in partial.supported_runtimes
        assert StepKind.BOOT in partial.supported_steps
        assert "private path" not in str(partial.warnings)
        blocked = driver.probe_capabilities()
        assert not blocked.supported_steps and not blocked.supported_runtimes
        assert blocked.status is NodeStatus.DEGRADED
        assert all(
            call.args[0][-2:] == ["-accel", "help"] and call.kwargs["env"]["LC_ALL"] == "C"
            for call in qemu_version.call_args_list
        )

    def test_probe_non_linux_returns_unsupported(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "platform", "darwin")
        monkeypatch.setattr("platform.machine", lambda: "arm64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)

        engine_spy = MagicMock(side_effect=AssertionError("must not call get_engine_status"))
        monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm.get_engine_status", engine_spy)

        driver = LinuxKvmVmDriver(paths=_make_paths(tmp_path))
        manifest = driver.probe_capabilities()
        assert driver.backend is BackendKind.LINUX_KVM_VM
        assert driver.provenance is HardwareProvenance.LINUX_KVM
        assert manifest.status is NodeStatus.UNSUPPORTED
        assert manifest.kvm_available is False
        assert manifest.supported_steps == ()
        engine_spy.assert_not_called()

    def test_probe_kvm_ready(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        fake_meminfo = tmp_path / "meminfo"
        fake_meminfo.write_text("MemTotal:       33554432 kB\n", encoding="utf-8")

        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", fake_meminfo)
        monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm.has_usable_kvm", lambda _: True)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.probe_host_vulkan_gpu",
            lambda: HostVulkanGpuProbe(
                gpu_available=True,
                gpu_name="AMD Radeon Graphics (RADV RENOIR)",
                state="hardware",
            ),
        )
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status",
            lambda _paths: _make_engine_status(installed=True, with_qemu=True, version="0.9.1"),
        )
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.probe_host_vulkan_gpu",
            lambda: HostVulkanGpuProbe(
                gpu_available=True,
                gpu_name="AMD Radeon Graphics (RADV RENOIR)",
                state="hardware",
            ),
        )

        driver = LinuxKvmVmDriver(paths=_make_paths(tmp_path))
        manifest = driver.probe_capabilities(labels=("datacenter",))

        assert manifest.status is NodeStatus.READY
        assert manifest.kvm_available is True
        assert manifest.gpu_available is True
        assert manifest.gpu_name == "AMD Radeon Graphics (RADV RENOIR)"
        assert manifest.engine_version == "0.9.1"
        assert manifest.memory_gb == 32.0
        assert manifest.supported_platforms == ("macos",)
        assert manifest.supported_platforms == LINUX_KVM_VM_SUPPORTED_PLATFORMS
        assert manifest.supported_runtimes == (
            "macos26-x64",
            "macos27-arm64",
            "macOS 26.6",
            "macOS 27.2.1 (26B131)",
            "macos27-x64-hybrid",
        )
        assert manifest.supported_steps == (StepKind.BOOT, StepKind.DEV_RUN)
        assert manifest.supported_steps == LINUX_KVM_VM_SUPPORTED_STEPS
        assert set(manifest.supported_steps).isdisjoint(_APPLE_ONLY_STEPS)
        assert "local" in manifest.labels
        assert "linux" in manifest.labels
        assert "kvm" in manifest.labels
        assert "gpu" in manifest.labels
        assert "cpu-only" not in manifest.labels
        assert "datacenter" in manifest.labels
        assert manifest.warnings == ()

    @pytest.mark.parametrize("device", ["missing", "regular", "null"])
    def test_probe_tcg_degraded_without_kvm(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, device: str
    ) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)
        target = Path(os.devnull) if device == "null" else tmp_path / "kvm"
        if device == "regular":
            target.touch()
        monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm._DEV_KVM", target)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status",
            lambda _paths: _make_engine_status(installed=True, with_qemu=True),
        )
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.probe_host_vulkan_gpu",
            lambda: HostVulkanGpuProbe(
                gpu_available=False,
                gpu_name="llvmpipe (LLVM 19.1.7, 256 bits)",
                state="software",
                warning=(
                    "Only software Vulkan renderer detected (llvmpipe); "
                    "hardware Vulkan GPU unavailable."
                ),
            ),
        )

        driver = LinuxKvmVmDriver(paths=_make_paths(tmp_path))
        manifest = driver.probe_capabilities()
        assert manifest.status is NodeStatus.DEGRADED
        assert manifest.kvm_available is False
        assert manifest.gpu_available is False
        assert manifest.gpu_name == "llvmpipe (LLVM 19.1.7, 256 bits)"
        assert StepKind.BOOT in manifest.supported_steps
        assert "tcg" in manifest.labels
        assert "kvm" not in manifest.labels
        assert "cpu-only" in manifest.labels
        assert "gpu" not in manifest.labels
        assert any("TCG" in w for w in manifest.warnings)
        assert any("software Vulkan" in w for w in manifest.warnings)

        router = PolicyRouter()
        decision = router.select_node(
            [manifest], RouteRequirements(step=StepKind.BOOT, runtime="macos26-x64")
        )
        assert decision.selected_node == manifest
        with pytest.raises(FabricError):
            router.select_node(
                [manifest], RouteRequirements(step=StepKind.BOOT, required_labels=("kvm",))
            )

    def test_probe_missing_engine_offline(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)
        monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm.has_usable_kvm", lambda _: True)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status",
            lambda _paths: _make_engine_status(installed=False, with_qemu=False),
        )

        driver = LinuxKvmVmDriver(paths=_make_paths(tmp_path))
        manifest = driver.probe_capabilities()
        assert manifest.status is NodeStatus.OFFLINE
        assert manifest.kvm_available is True
        assert manifest.supported_steps == ()
        assert any("reims-vgpu" in w for w in manifest.warnings)

    @pytest.mark.parametrize("build", [None, "25A123", "26B131"])
    def test_hybrid_creation_requires_engine_build(self, tmp_path: Path, build: str | None) -> None:
        mgr = MagicMock()
        mgr.list_vms.side_effect = [[], [{"name": "hybrid", "reims": {"macos_build": build}}]]
        mgr.create_vm.return_value.profile = "macos27-x64-hybrid"
        mgr.create_vm.return_value.to_dict.return_value = {}
        driver = LinuxKvmVmDriver(paths=_make_paths(tmp_path), vm_manager=mgr)
        result = driver.ensure_device(
            DeviceSpec(
                name="hybrid", platform="macos", preset="macos27-x64-hybrid", runtime="26B131"
            )
        )
        mgr.create_vm.assert_called_once_with("hybrid", "macos27-x64-hybrid", macos="27.2.1")
        assert result.ok is (build == "26B131")
        assert result.data["created"]
        if not result.ok:
            assert result.data["manual_recovery_required"]

    def test_probe_kvm_supported_runtimes_route_version_build_and_profile_selectors(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """probe_capabilities() advertises profile version/build tokens for routing."""
        fake_meminfo = tmp_path / "meminfo"
        fake_meminfo.write_text("MemTotal:       33554432 kB\n", encoding="utf-8")
        fake_kvm = tmp_path / "dev-kvm"
        fake_kvm.write_text("", encoding="utf-8")

        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", fake_meminfo)
        monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm._DEV_KVM", fake_kvm)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.probe_host_vulkan_gpu",
            lambda: HostVulkanGpuProbe(
                gpu_available=True,
                gpu_name="AMD Radeon Graphics (RADV RENOIR)",
                state="hardware",
            ),
        )

        # 1. Both x86_64 and aarch64 QEMU present: profile names first, deduplicated tokens.
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status",
            lambda _paths: _make_engine_status(installed=True, with_qemu=True, version="0.9.1"),
        )
        driver = LinuxKvmVmDriver(paths=_make_paths(tmp_path))
        manifest = driver.probe_capabilities()
        assert manifest.supported_runtimes == (
            "macos26-x64",
            "macos27-arm64",
            "macOS 26.6",
            "macOS 27.2.1 (26B131)",
            "macos27-x64-hybrid",
        )
        assert len(manifest.supported_runtimes) == len(set(manifest.supported_runtimes))

        router = PolicyRouter()
        for selector, preset in (
            ("macOS 26.6", "macos26-x64"),
            ("26B131", "macos27-arm64"),
            ("macos26-x64", "macos26-x64"),
            ("macos27-arm64", "macos27-arm64"),
            ("macOS 27.2.1", "macos27-arm64"),
            ("macos27-x64-hybrid", "macos27-x64-hybrid"),
        ):
            decision = router.select_node(
                [manifest],
                RouteRequirements(step=StepKind.BOOT, platform="macos", runtime=selector),
            )
            assert decision.selected_node.backend is BackendKind.LINUX_KVM_VM
            assert decision.selected_node.node_id == manifest.node_id

            spec = SimboxProjectSpec(
                project_name="kvm-runtime-routing",
                devices=(
                    DeviceSpec(
                        name="macos-dev",
                        platform="macos",
                        preset=preset,
                        runtime=selector,
                    ),
                ),
            )
            plan = plan_topology(spec, nodes=[manifest])
            assert plan.actions
            assert plan.routes
            assert all(r.selected_node.backend is BackendKind.LINUX_KVM_VM for r in plan.routes)

        # 2. Only qemu-system-x86_64 available: excludes arm64-only macos27-arm64.
        x64_only_status = EngineStatus(
            installed=True,
            version="0.9.1",
            tag="v0.9.1",
            source="github-release",
            engine_root=Path("/isolated/engine"),
            reims_ctl=Path("/isolated/engine/bin/reims-ctl"),
            qemu_x86_64=Path("/isolated/engine/qemu/bin/qemu-system-x86_64"),
            qemu_aarch64=None,
            tools={},
            manifest_path=None,
        )
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status",
            lambda _paths: x64_only_status,
        )
        x64_manifest = driver.probe_capabilities()
        assert x64_manifest.supported_runtimes == (
            "macos26-x64",
            "macOS 26.6",
            "macos27-x64-hybrid",
            "macOS 27.2.1 (26B131)",
        )
        assert (
            router.select_node(
                [x64_manifest],
                RouteRequirements(step=StepKind.BOOT, platform="macos", runtime="macOS 26.6"),
            ).selected_node.backend
            is BackendKind.LINUX_KVM_VM
        )
        assert (
            router.select_node(
                [x64_manifest],
                RouteRequirements(step=StepKind.BOOT, platform="macos", runtime="26B131"),
            ).selected_node.backend
            is BackendKind.LINUX_KVM_VM
        )
        with pytest.raises(FabricError):
            router.select_node(
                [x64_manifest],
                RouteRequirements(step=StepKind.BOOT, platform="macos", runtime="macos27-arm64"),
            )

        # 3. Only qemu-system-aarch64 available: advertises arm64 profile and rejects x64-only.
        arm64_only_status = EngineStatus(
            installed=True,
            version="0.9.1",
            tag="v0.9.1",
            source="github-release",
            engine_root=Path("/isolated/engine"),
            reims_ctl=Path("/isolated/engine/bin/reims-ctl"),
            qemu_x86_64=None,
            qemu_aarch64=Path("/isolated/engine/qemu/bin/qemu-system-aarch64"),
            tools={},
            manifest_path=None,
        )
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status",
            lambda _paths: arm64_only_status,
        )
        arm64_manifest = driver.probe_capabilities()
        assert arm64_manifest.supported_runtimes == (
            "macos27-arm64",
            "macOS 27.2.1 (26B131)",
        )
        assert (
            router.select_node(
                [arm64_manifest],
                RouteRequirements(step=StepKind.BOOT, platform="macos", runtime="26B131"),
            ).selected_node.backend
            is BackendKind.LINUX_KVM_VM
        )
        with pytest.raises(FabricError):
            router.select_node(
                [arm64_manifest],
                RouteRequirements(step=StepKind.BOOT, platform="macos", runtime="macOS 26.6"),
            )

    def test_ensure_device_rejects_non_macos_and_invalid_profiles(self, tmp_path: Path) -> None:
        mock_mgr = MagicMock()
        driver = LinuxKvmVmDriver(paths=_make_paths(tmp_path), vm_manager=mock_mgr)

        with pytest.raises(FabricError, match="only supports platform 'macos'"):
            driver.ensure_device(
                DeviceSpec(name="iphone-1", platform="ios", preset="iphone-18-pro")
            )
        with pytest.raises(FabricError, match="Invalid macOS VM profile preset"):
            driver.ensure_device(
                DeviceSpec(name="macos-bad", platform="macos", preset="iphone-18-pro")
            )
        with pytest.raises(FabricError, match="Invalid macOS VM profile preset"):
            driver.ensure_device(
                DeviceSpec(name="macos-bad", platform="macos", preset="iphone-18-pro"),
                dry_run=True,
            )
        mock_mgr.create_vm.assert_not_called()

    def test_vm_lifecycle_list_boot_stop_standby_and_dry_run(self, tmp_path: Path) -> None:
        mock_mgr = MagicMock()
        mock_mgr.list_vms.return_value = [
            {"name": "macos-dev", "state": "stopped", "running": False, "arch": "x86_64"}
        ]
        mock_mgr.create_vm.return_value = VmRecord(
            name="macos-new",
            profile="macos26-x64",
            arch="x86_64",
            ssh_port=2222,
        )
        mock_mgr.wake_vm.return_value = VmWakeResult(
            vm_name="macos-dev",
            action="resumed",
            status={"running": True, "status": "running"},
            elapsed_ms=28.4,
        )
        mock_mgr.stop_vm.return_value = "stopped macos-dev"
        mock_mgr.standby_vm.return_value = {
            "vm_name": "macos-dev",
            "status": "paused",
            "running": False,
            "elapsed_ms": 14.2,
        }

        driver = LinuxKvmVmDriver(paths=_make_paths(tmp_path), vm_manager=mock_mgr)

        # list_devices
        vms = driver.list_devices()
        assert len(vms) == 1
        assert vms[0]["name"] == "macos-dev"

        # dry_run does not mutate and records explicit lifecycle_transition/prior_state
        spec_new = DeviceSpec(name="macos-new", platform="macos", preset="macos26-x64")
        dry_ensure = driver.ensure_device(spec_new, dry_run=True)
        assert dry_ensure.ok is True
        assert dry_ensure.data["lifecycle_transition"] == "noop"
        assert dry_ensure.data["prior_state"] == "unknown"
        mock_mgr.create_vm.assert_not_called()

        dry_boot = driver.boot_device("macos-dev", dry_run=True)
        assert dry_boot.ok is True
        assert dry_boot.data["lifecycle_transition"] == "noop"
        assert dry_boot.data["prior_state"] == "unknown"
        mock_mgr.wake_vm.assert_not_called()

        dry_stop = driver.stop_device("macos-dev", dry_run=True)
        assert dry_stop.ok is True
        assert dry_stop.data["lifecycle_transition"] == "noop"
        assert dry_stop.data["prior_state"] == "unknown"
        mock_mgr.stop_vm.assert_not_called()

        # ensure existing vs new
        spec_existing = DeviceSpec(name="macos-dev", platform="macos", preset="macos26-x64")
        res_existing = driver.ensure_device(spec_existing)
        assert res_existing.ok is True
        assert res_existing.data["created"] is False
        assert res_existing.data["lifecycle_transition"] == "noop"
        assert res_existing.data["prior_state"] == "stopped"
        assert res_existing.data["state"] == "stopped"

        res_created = driver.ensure_device(spec_new)
        assert res_created.ok is True
        assert res_created.data["created"] is True
        assert res_created.data["lifecycle_transition"] == "noop"
        assert res_created.data["prior_state"] == "absent"
        assert res_created.data["state"] == "stopped"
        mock_mgr.create_vm.assert_called_once_with("macos-new", "macos26-x64")

        # boot via QMP wake (resumed -> woken / paused)
        res_boot = driver.boot_device("macos-dev")
        assert res_boot.ok is True
        assert "resumed" in res_boot.detail
        assert res_boot.data["lifecycle_transition"] == "woken"
        assert res_boot.data["prior_state"] == "paused"
        mock_mgr.wake_vm.assert_called_once_with("macos-dev", headless=True, allow_start=True)

        # boot already_running
        mock_mgr.wake_vm.return_value = VmWakeResult(
            vm_name="macos-dev",
            action="already_running",
            status={"running": True, "status": "running"},
            elapsed_ms=2.0,
        )
        res_already = driver.boot_device("macos-dev")
        assert res_already.ok is True
        assert res_already.data["lifecycle_transition"] == "already_running"
        assert res_already.data["prior_state"] == "running"

        # boot cold start and created_and_started
        mock_mgr.wake_vm.return_value = VmWakeResult(
            vm_name="macos-dev",
            action="started",
            status={"running": True, "status": "running"},
            elapsed_ms=500.0,
        )
        res_started = driver.boot_device("macos-dev")
        assert res_started.ok is True
        assert res_started.data["lifecycle_transition"] == "started"
        assert res_started.data["prior_state"] == "stopped"

        res_create_start = driver.boot_device("macos-brand-new", preset="macos26-x64")
        assert res_create_start.ok is True
        assert res_create_start.data["lifecycle_transition"] == "created_and_started"
        assert res_create_start.data["prior_state"] == "absent"

        # stop already stopped -> already_stopped (no stop_vm call)
        res_already_stopped = driver.stop_device("macos-dev")
        assert res_already_stopped.ok is True
        assert res_already_stopped.data["lifecycle_transition"] == "already_stopped"
        assert res_already_stopped.data["prior_state"] == "stopped"
        mock_mgr.stop_vm.assert_not_called()

        # stop vs standby on running VM
        mock_mgr.list_vms.return_value = [
            {"name": "macos-dev", "state": "running", "running": True, "arch": "x86_64"}
        ]
        res_stop = driver.stop_device("macos-dev")
        assert res_stop.ok is True
        assert res_stop.data["standby"] is False
        assert res_stop.data["lifecycle_transition"] == "stopped"
        assert res_stop.data["prior_state"] == "running"
        mock_mgr.stop_vm.assert_called_once_with("macos-dev")

        res_standby = driver.stop_device("macos-dev", standby=True)
        assert res_standby.ok is True
        assert res_standby.data["standby"] is True
        assert res_standby.data["lifecycle_transition"] == "stopped"
        assert res_standby.data["prior_state"] == "running"
        mock_mgr.standby_vm.assert_called_once_with("macos-dev")

        # standby when already paused -> already_stopped
        mock_mgr.list_vms.return_value = [
            {"name": "macos-dev", "state": "paused", "running": False, "arch": "x86_64"}
        ]
        res_standby_again = driver.stop_device("macos-dev", standby=True)
        assert res_standby_again.ok is True
        assert res_standby_again.data["lifecycle_transition"] == "already_stopped"
        assert res_standby_again.data["prior_state"] == "paused"
        assert mock_mgr.standby_vm.call_count == 1

        # error translation: when live QMP positively confirms VM remained paused -> noop
        mock_mgr.wake_vm.side_effect = QmpError("QMP socket refused")
        mock_mgr.query_vm_status_qmp.return_value = {"running": False, "status": "paused"}
        res_err = driver.boot_device("macos-dev")
        assert res_err.ok is False
        assert "QMP socket refused" in res_err.detail
        assert res_err.data["lifecycle_transition"] == "noop"
        assert res_err.data["prior_state"] == "paused"
        assert res_err.data["partial_boot"] is False

        # When defensive QMP re-check cannot confirm VM remained paused -> partial_boot
        mock_mgr.query_vm_status_qmp.side_effect = QmpError("QMP socket refused")
        res_err_unknown = driver.boot_device("macos-dev")
        assert res_err_unknown.ok is False
        assert res_err_unknown.data["lifecycle_transition"] == "partial_boot"
        assert res_err_unknown.data["prior_state"] == "paused"
        assert res_err_unknown.data["partial_boot"] is True

    def test_boot_device_preexisting_running_and_incomplete_boot_semantics(
        self, tmp_path: Path
    ) -> None:
        mock_mgr = MagicMock()
        mock_mgr.list_vms.return_value = [
            {
                "name": "macos-live",
                "state": "running",
                "running": True,
                "arch": "x86_64",
                "profile": "macos26-x64",
            }
        ]
        driver = LinuxKvmVmDriver(paths=_make_paths(tmp_path), vm_manager=mock_mgr)

        # Exception on pre-existing running KVM VM must NOT mark partial_boot.
        mock_mgr.wake_vm.side_effect = VmError("vCPU pinning failed")
        res_running_exc = driver.boot_device("macos-live")
        assert res_running_exc.ok is False
        assert res_running_exc.data["prior_state"] == "running"
        assert res_running_exc.data["lifecycle_transition"] == "already_running"
        assert res_running_exc.data["partial_boot"] is False

        # Incomplete readiness on pre-existing running VM also never marks partial_boot.
        mock_mgr.wake_vm.side_effect = None
        mock_mgr.wake_vm.return_value = VmWakeResult(
            vm_name="macos-live",
            action="already_running",
            status={"running": False, "status": "internal-error"},
            elapsed_ms=5.0,
        )
        res_running_unready = driver.boot_device("macos-live")
        assert res_running_unready.ok is False
        assert res_running_unready.data["prior_state"] == "running"
        assert res_running_unready.data["lifecycle_transition"] == "already_running"
        assert res_running_unready.data["partial_boot"] is False

        # Incomplete boot on stopped KVM VM returns ok=False with partial_boot=True.
        mock_mgr.list_vms.return_value = [
            {
                "name": "macos-stopped",
                "state": "stopped",
                "running": False,
                "arch": "x86_64",
                "profile": "macos26-x64",
            }
        ]
        mock_mgr.wake_vm.return_value = VmWakeResult(
            vm_name="macos-stopped",
            action="started",
            status={"running": False, "status": "prelaunch"},
            elapsed_ms=120.0,
        )
        res_partial = driver.boot_device("macos-stopped")
        assert res_partial.ok is False
        assert res_partial.data["prior_state"] == "stopped"
        assert res_partial.data["lifecycle_transition"] == "partial_boot"
        assert res_partial.data["partial_boot"] is True

        # Exception during start of stopped KVM VM preserves partial_boot rollback metadata.
        mock_mgr.wake_vm.side_effect = VmError("started, but vCPU pinning failed")
        res_partial_exc = driver.boot_device("macos-stopped")
        assert res_partial_exc.ok is False
        assert res_partial_exc.data["prior_state"] == "stopped"
        assert res_partial_exc.data["lifecycle_transition"] == "partial_boot"
        assert res_partial_exc.data["partial_boot"] is True

    def test_boot_device_paused_vm_post_resume_qmp_error_marks_partial_boot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Regression: QmpError after qmp.resume() inside VmManager.wake_vm() emits partial_boot."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)

        # Ensure ensure_device reports accurate prior_state for paused and running VMs.
        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-paused",
                    "state": "paused",
                    "running": False,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                },
                {
                    "name": "macos-live",
                    "state": "running",
                    "running": True,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                },
            ],
        )
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        ensured_paused = driver.ensure_device(
            DeviceSpec(name="macos-paused", platform="macos", preset="macos26-x64")
        )
        assert ensured_paused.ok is True
        assert ensured_paused.data["prior_state"] == "paused"
        assert ensured_paused.data["state"] == "paused"

        ensured_live = driver.ensure_device(
            DeviceSpec(name="macos-live", platform="macos", preset="macos26-x64")
        )
        assert ensured_live.ok is True
        assert ensured_live.data["prior_state"] == "running"
        assert ensured_live.data["state"] == "running"

        # Reproduce vm.py:1738-1740: query_status -> paused, resume() succeeds,
        # then post-resume query_status() raises QmpError while VM PID is live.
        resumed_calls = 0

        class _FlakyPostResumeQmp:
            def __init__(self, *, fail_recheck: bool) -> None:
                self.timeout = 5.0
                self._status_calls = 0
                self._fail_recheck = fail_recheck

            def query_status(self) -> dict[str, Any]:
                self._status_calls += 1
                if self._status_calls == 1:
                    return {"running": False, "status": "paused"}
                raise QmpError("QMP connection dropped after resume")

            def resume(self) -> None:
                nonlocal resumed_calls
                resumed_calls += 1

        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: 42424)

        # Case A: post-resume QmpError and defensive QMP re-check also fails with QmpError.
        session_num = 0

        @contextlib.contextmanager
        def _qmp_session_drop(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            nonlocal session_num
            session_num += 1
            if session_num == 1:
                yield _FlakyPostResumeQmp(fail_recheck=True)
                return
            raise QmpError("QMP socket unreachable on re-check")

        monkeypatch.setattr(mgr, "qmp_session", _qmp_session_drop)
        res_drop = driver.boot_device("macos-paused")
        assert resumed_calls == 1
        assert res_drop.ok is False
        assert res_drop.data["lifecycle_transition"] == "partial_boot"
        assert res_drop.data["partial_boot"] is True
        assert res_drop.data["prior_state"] == "paused"
        assert res_drop.data["error_type"] == "QmpError"

        # Case B: post-resume QmpError and defensive QMP re-check observes VM is now running.
        session_num = 0

        class _RunningQmp:
            timeout = 5.0

            def query_status(self) -> dict[str, Any]:
                return {"running": True, "status": "running"}

        @contextlib.contextmanager
        def _qmp_session_running(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            nonlocal session_num
            session_num += 1
            if session_num == 1:
                yield _FlakyPostResumeQmp(fail_recheck=False)
                return
            yield _RunningQmp()

        monkeypatch.setattr(mgr, "qmp_session", _qmp_session_running)
        res_running_after = driver.boot_device("macos-paused")
        assert resumed_calls == 2
        assert res_running_after.ok is False
        assert res_running_after.data["lifecycle_transition"] == "partial_boot"
        assert res_running_after.data["partial_boot"] is True
        assert res_running_after.data["prior_state"] == "paused"

        # Case C: Pre-existing running VM hitting QmpError NEVER emits partial_boot.
        @contextlib.contextmanager
        def _qmp_session_always_fail(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            raise QmpError("QMP busy")
            yield  # pragma: no cover

        monkeypatch.setattr(mgr, "qmp_session", _qmp_session_always_fail)
        res_preexisting = driver.boot_device("macos-live")
        assert res_preexisting.ok is False
        assert res_preexisting.data["prior_state"] == "running"
        assert res_preexisting.data["lifecycle_transition"] == "already_running"
        assert res_preexisting.data["partial_boot"] is False

    def test_boot_device_list_vms_and_qmp_failure_before_resume_never_marks_partial_boot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Case A: list_vms() + QMP failure before resume must never emit partial_boot."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        # ensure_device first confirms the VM is running.
        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-live",
                    "state": "running",
                    "running": True,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )
        ensured = driver.ensure_device(
            DeviceSpec(name="macos-live", platform="macos", preset="macos26-x64")
        )
        assert ensured.ok is True
        assert ensured.data["prior_state"] == "running"

        # Now list_vms() fails AND QMP fails before any resume/start_vm is attempted.
        def _fail_list_vms() -> list[dict[str, Any]]:
            raise VmError("reims-ctl list transient failure")

        wake_calls = 0

        def _unexpected_wake(*_args: Any, **_kwargs: Any) -> VmWakeResult:
            nonlocal wake_calls
            wake_calls += 1
            raise AssertionError("wake_vm must not be invoked when list_vms and QMP both fail")

        @contextlib.contextmanager
        def _qmp_fail(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            raise QmpError("QMP socket busy before resume")
            yield  # pragma: no cover

        monkeypatch.setattr(mgr, "list_vms", _fail_list_vms)
        monkeypatch.setattr(mgr, "qmp_session", _qmp_fail)
        monkeypatch.setattr(mgr, "wake_vm", _unexpected_wake)

        res = driver.boot_device("macos-live")
        assert wake_calls == 0
        assert res.ok is False
        assert res.data["lifecycle_transition"] == "noop"
        assert res.data["partial_boot"] is False
        assert res.data["prior_state"] == "unknown"
        assert res.data["error_type"] == "QmpError"
        assert driver.last_boot_transition == {
            "device": "macos-live",
            "prior_state": "unknown",
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        # Sibling case: list_vms() fails, but live QMP confirms running -> already_running.
        class _RunningQmp:
            timeout = 5.0

            def query_status(self) -> dict[str, Any]:
                return {"running": True, "status": "running"}

        @contextlib.contextmanager
        def _qmp_running(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            yield _RunningQmp()

        monkeypatch.setattr(mgr, "qmp_session", _qmp_running)
        res_live = driver.boot_device("macos-live")
        assert wake_calls == 0
        assert res_live.ok is True
        assert res_live.data["lifecycle_transition"] == "already_running"
        assert res_live.data["prior_state"] == "running"
        assert res_live.data["partial_boot"] is False
        assert driver.last_boot_transition == {
            "device": "macos-live",
            "prior_state": "running",
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

    def test_boot_device_list_vms_running_overridden_by_live_qmp_paused_marks_partial_boot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Regression (Case B): stale list_vms() 'running' overridden by live QMP 'paused'."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        # reims-ctl list --json reports "running" for a QEMU process that is QMP-paused!
        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-standby",
                    "state": "running",
                    "running": True,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: 42424)

        resumed_calls = 0

        class _PausedProbeQmp:
            timeout = 5.0

            def query_status(self) -> dict[str, Any]:
                return {"running": False, "status": "paused"}

        class _ResumeThenDropQmp:
            def __init__(self) -> None:
                self.timeout = 5.0
                self._status_calls = 0

            def query_status(self) -> dict[str, Any]:
                self._status_calls += 1
                if self._status_calls == 1:
                    return {"running": False, "status": "paused"}
                raise QmpError("QMP connection dropped after resume")

            def resume(self) -> None:
                nonlocal resumed_calls
                resumed_calls += 1

        class _RunningRecheckQmp:
            timeout = 5.0

            def query_status(self) -> dict[str, Any]:
                return {"running": True, "status": "running"}

        # Subcase 1: pre-check observes paused -> resume succeeds -> post-resume query fails ->
        # defensive re-check fails -> partial_boot=True with prior_state="paused".
        session_num = 0

        @contextlib.contextmanager
        def _qmp_session_drop(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            nonlocal session_num
            session_num += 1
            if session_num == 1:
                yield _PausedProbeQmp()
                return
            if session_num == 2:
                yield _ResumeThenDropQmp()
                return
            raise QmpError("QMP unreachable on defensive re-check")

        monkeypatch.setattr(mgr, "qmp_session", _qmp_session_drop)
        res_drop = driver.boot_device("macos-standby")
        assert resumed_calls == 1
        assert res_drop.ok is False
        assert res_drop.data["lifecycle_transition"] == "partial_boot"
        assert res_drop.data["partial_boot"] is True
        assert res_drop.data["prior_state"] == "paused"
        assert res_drop.data["error_type"] == "QmpError"
        assert driver.last_boot_transition == {
            "device": "macos-standby",
            "prior_state": "paused",
            "did_transition": True,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        # Subcase 2: defensive re-check observes VM is now running -> still partial_boot=True.
        session_num = 0

        @contextlib.contextmanager
        def _qmp_session_now_running(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            nonlocal session_num
            session_num += 1
            if session_num == 1:
                yield _PausedProbeQmp()
                return
            if session_num == 2:
                yield _ResumeThenDropQmp()
                return
            yield _RunningRecheckQmp()

        monkeypatch.setattr(mgr, "qmp_session", _qmp_session_now_running)
        res_now_running = driver.boot_device("macos-standby")
        assert resumed_calls == 2
        assert res_now_running.ok is False
        assert res_now_running.data["lifecycle_transition"] == "partial_boot"
        assert res_now_running.data["partial_boot"] is True
        assert res_now_running.data["prior_state"] == "paused"
        assert driver.last_boot_transition == {
            "device": "macos-standby",
            "prior_state": "paused",
            "did_transition": True,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        # Subcase 3: list_vms() reports "running" and live QMP confirms running ->
        # returns already_running immediately without calling resume().
        @contextlib.contextmanager
        def _qmp_session_already_running(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            yield _RunningRecheckQmp()

        monkeypatch.setattr(mgr, "qmp_session", _qmp_session_already_running)
        res_already = driver.boot_device("macos-standby")
        assert resumed_calls == 2
        assert res_already.ok is True
        assert res_already.data["lifecycle_transition"] == "already_running"
        assert res_already.data["prior_state"] == "running"
        assert res_already.data["partial_boot"] is False
        assert driver.last_boot_transition == {
            "device": "macos-standby",
            "prior_state": "running",
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

    def test_boot_device_kvm_last_boot_transition_on_keyboard_interrupt(
        self, tmp_path: Path
    ) -> None:
        """Verify LinuxKvmVmDriver.last_boot_transition tracks did_transition on BaseException."""
        paths = _make_paths(tmp_path)
        mock_mgr = MagicMock()
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mock_mgr)
        assert driver.last_boot_transition is None

        # Interrupt during live QMP probe (before any transition) -> did_transition=False.
        mock_mgr.list_vms.return_value = [
            {"name": "macos-live", "state": "running", "running": True, "arch": "x86_64"}
        ]
        mock_mgr.query_vm_status_qmp.side_effect = KeyboardInterrupt("interrupted during probe")
        with pytest.raises(KeyboardInterrupt, match="interrupted during probe"):
            driver.boot_device("macos-live")
        assert driver.last_boot_transition == {
            "device": "macos-live",
            "prior_state": "running",
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        # Interrupt during wake_vm after live QMP confirms paused -> did_transition=True.
        mock_mgr.query_vm_status_qmp.side_effect = None
        mock_mgr.query_vm_status_qmp.return_value = {"running": False, "status": "paused"}
        mock_mgr.wake_vm.side_effect = KeyboardInterrupt("interrupted during wake")
        with pytest.raises(KeyboardInterrupt, match="interrupted during wake"):
            driver.boot_device("macos-live")
        assert driver.last_boot_transition == {
            "device": "macos-live",
            "prior_state": "paused",
            "did_transition": True,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        # Next boot_device call resets last_boot_transition upfront.
        dry = driver.boot_device("macos-live", dry_run=True)
        assert dry.ok is True
        assert driver.last_boot_transition is None

    def test_boot_device_paused_vm_pre_resume_qmp_failure_never_marks_partial_boot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Regression: paused VM failing before qmp.resume() never marks partial_boot."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        assert mgr.last_wake_resumed is False
        assert mgr.last_wake_started is False

        # reims-ctl list reports "running", initial live QMP probe confirms "paused".
        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-standby",
                    "state": "running",
                    "running": True,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: 42424)

        resumed_calls = 0
        start_calls = 0

        def _unexpected_start(*_args: Any, **_kwargs: Any) -> str:
            nonlocal start_calls
            start_calls += 1
            raise AssertionError("start_vm must not be invoked when live VM PID exists")

        monkeypatch.setattr(mgr, "start_vm", _unexpected_start)

        class _PausedProbeQmp:
            timeout = 5.0

            def query_status(self) -> dict[str, Any]:
                return {"running": False, "status": "paused"}

            def resume(self) -> None:
                nonlocal resumed_calls
                resumed_calls += 1

        class _FailPreResumeQueryQmp:
            timeout = 5.0

            def query_status(self) -> dict[str, Any]:
                raise QmpError("pre-resume query_status failed")

            def resume(self) -> None:
                nonlocal resumed_calls
                resumed_calls += 1

        class _ResumeThenFailPostQueryQmp:
            def __init__(self) -> None:
                self.timeout = 5.0
                self._calls = 0

            def query_status(self) -> dict[str, Any]:
                self._calls += 1
                if self._calls == 1:
                    return {"running": False, "status": "paused"}
                raise QmpError("post-resume query_status dropped")

            def resume(self) -> None:
                nonlocal resumed_calls
                resumed_calls += 1

        # Subcase 1: initial QMP probe confirms paused, then wake_vm() QMP connect fails
        # AND any defensive re-check would also fail -> zero resumes, zero starts, noop.
        session_num = 0

        @contextlib.contextmanager
        def _qmp_connect_fail_in_wake(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            nonlocal session_num
            session_num += 1
            if session_num == 1:
                yield _PausedProbeQmp()
                return
            raise QmpError("QMP connect failed before resume")

        monkeypatch.setattr(mgr, "qmp_session", _qmp_connect_fail_in_wake)
        res_connect_fail = driver.boot_device("macos-standby")
        assert resumed_calls == 0
        assert start_calls == 0
        assert mgr.last_wake_resumed is False
        assert mgr.last_wake_started is False
        assert res_connect_fail.ok is False
        assert res_connect_fail.data["partial_boot"] is False
        assert res_connect_fail.data["lifecycle_transition"] == "noop"
        assert res_connect_fail.data["prior_state"] == "paused"
        assert res_connect_fail.data["error_type"] == "QmpError"
        assert driver.last_boot_transition == {
            "device": "macos-standby",
            "prior_state": "paused",
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        # Subcase 2: initial QMP probe confirms paused, wake_vm() connects but initial
        # pre-resume query_status() fails BEFORE qmp.resume() -> zero resumes, noop.
        session_num = 0

        @contextlib.contextmanager
        def _qmp_pre_resume_query_fail(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            nonlocal session_num
            session_num += 1
            if session_num == 1:
                yield _PausedProbeQmp()
                return
            if session_num == 2:
                yield _FailPreResumeQueryQmp()
                return
            raise QmpError("defensive recheck also unreachable")

        monkeypatch.setattr(mgr, "qmp_session", _qmp_pre_resume_query_fail)
        res_query_fail = driver.boot_device("macos-standby")
        assert resumed_calls == 0
        assert start_calls == 0
        assert mgr.last_wake_resumed is False
        assert res_query_fail.ok is False
        assert res_query_fail.data["partial_boot"] is False
        assert res_query_fail.data["lifecycle_transition"] == "noop"
        assert res_query_fail.data["prior_state"] == "paused"
        assert driver.last_boot_transition == {
            "device": "macos-standby",
            "prior_state": "paused",
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        # Subcase 3: wake_vm() DOES invoke qmp.resume() (last_wake_resumed=True) and
        # post-resume query_status() raises QmpError -> STILL marks partial_boot=True.
        session_num = 0

        @contextlib.contextmanager
        def _qmp_post_resume_fail(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            nonlocal session_num
            session_num += 1
            if session_num == 1:
                yield _PausedProbeQmp()
                return
            if session_num == 2:
                yield _ResumeThenFailPostQueryQmp()
                return
            raise QmpError("defensive recheck unreachable after resume")

        monkeypatch.setattr(mgr, "qmp_session", _qmp_post_resume_fail)
        res_post_resume = driver.boot_device("macos-standby")
        assert resumed_calls == 1
        assert start_calls == 0
        assert mgr.last_wake_resumed is True
        assert res_post_resume.ok is False
        assert res_post_resume.data["partial_boot"] is True
        assert res_post_resume.data["lifecycle_transition"] == "partial_boot"
        assert res_post_resume.data["prior_state"] == "paused"
        assert driver.last_boot_transition == {
            "device": "macos-standby",
            "prior_state": "paused",
            "did_transition": True,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        # Subcase 4: KeyboardInterrupt inside wake_vm() BEFORE qmp.resume() leaves
        # did_transition=False; KeyboardInterrupt DURING/AFTER qmp.resume() sets True.
        session_num = 0

        class _InterruptBeforeResumeQmp:
            timeout = 5.0

            def query_status(self) -> dict[str, Any]:
                raise KeyboardInterrupt("interrupted before resume")

        @contextlib.contextmanager
        def _qmp_interrupt_before_resume(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            nonlocal session_num
            session_num += 1
            if session_num == 1:
                yield _PausedProbeQmp()
                return
            yield _InterruptBeforeResumeQmp()

        monkeypatch.setattr(mgr, "qmp_session", _qmp_interrupt_before_resume)
        with pytest.raises(KeyboardInterrupt, match="interrupted before resume"):
            driver.boot_device("macos-standby")
        assert mgr.last_wake_resumed is False
        assert driver.last_boot_transition == {
            "device": "macos-standby",
            "prior_state": "paused",
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        session_num = 0

        class _InterruptDuringResumeQmp:
            timeout = 5.0

            def query_status(self) -> dict[str, Any]:
                return {"running": False, "status": "paused"}

            def resume(self) -> None:
                nonlocal resumed_calls
                resumed_calls += 1
                raise KeyboardInterrupt("interrupted during resume")

        @contextlib.contextmanager
        def _qmp_interrupt_during_resume(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            nonlocal session_num
            session_num += 1
            if session_num == 1:
                yield _PausedProbeQmp()
                return
            yield _InterruptDuringResumeQmp()

        monkeypatch.setattr(mgr, "qmp_session", _qmp_interrupt_during_resume)
        with pytest.raises(KeyboardInterrupt, match="interrupted during resume"):
            driver.boot_device("macos-standby")
        assert resumed_calls == 2
        assert mgr.last_wake_resumed is True
        assert driver.last_boot_transition == {
            "device": "macos-standby",
            "prior_state": "paused",
            "did_transition": True,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

    def test_boot_device_stopped_vm_pre_start_vs_post_start_failure_transition(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Stopped VM only marks partial_boot once start_vm() actually launches reims-ctl start."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-stopped",
                    "state": "stopped",
                    "running": False,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: None)

        @contextlib.contextmanager
        def _no_qmp(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            raise QmpError("QMP socket not found")
            yield  # pragma: no cover

        monkeypatch.setattr(mgr, "qmp_session", _no_qmp)

        # Subcase 1: start_vm fails BEFORE invoking reims-ctl start (missing binary) -> noop.
        monkeypatch.setattr("simbox.vm.find_reims_ctl", lambda _paths: None)
        res_pre_start = driver.boot_device("macos-stopped")
        assert mgr.last_wake_resumed is False
        assert mgr.last_wake_started is False
        assert res_pre_start.ok is False
        assert res_pre_start.data["partial_boot"] is False
        assert res_pre_start.data["lifecycle_transition"] == "noop"
        assert res_pre_start.data["prior_state"] == "stopped"
        assert driver.last_boot_transition == {
            "device": "macos-stopped",
            "prior_state": "stopped",
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        # Subcase 2: start_vm spawns subprocess.Popen then fails in communicate() -> partial_boot.
        fake_reims = tmp_path / "reims-ctl"
        fake_reims.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        fake_reims.chmod(0o755)
        monkeypatch.setattr("simbox.vm.find_reims_ctl", lambda _paths: fake_reims)

        spawned_argvs: list[list[str]] = []

        class _FakeTimeoutPopen:
            def __init__(self, argv: list[str], **_kwargs: Any) -> None:
                self.argv = list(argv)
                spawned_argvs.append(self.argv)
                self.stdout = None
                self.stderr = None
                self.stdin = None
                self.returncode: int | None = None
                self.killed = False

            def communicate(self, timeout: float | None = None) -> tuple[str, str]:
                raise subprocess.TimeoutExpired(cmd=self.argv, timeout=timeout or 1.0)

            def poll(self) -> int | None:
                return self.returncode

            def kill(self) -> None:
                self.killed = True
                self.returncode = -9

            def terminate(self) -> None:
                self.returncode = -15

            def wait(self, timeout: float | None = None) -> int:
                del timeout
                return self.returncode if self.returncode is not None else -9

        monkeypatch.setattr(subprocess, "Popen", _FakeTimeoutPopen)
        res_mid_start = driver.boot_device("macos-stopped")
        assert len(spawned_argvs) == 1
        assert spawned_argvs[0][0] == str(fake_reims)
        assert mgr.last_wake_resumed is False
        assert mgr.last_wake_started is True
        assert res_mid_start.ok is False
        assert res_mid_start.data["partial_boot"] is True
        assert res_mid_start.data["lifecycle_transition"] == "partial_boot"
        assert res_mid_start.data["prior_state"] == "stopped"
        assert driver.last_boot_transition == {
            "device": "macos-stopped",
            "prior_state": "stopped",
            "did_transition": True,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

    def test_boot_device_created_stopped_vm_pre_start_failure_never_authorizes_rollback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Creating a stopped VM then failing pre-start wake never authorizes rollback."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        created_calls: list[tuple[str, str]] = []

        def _fake_create_vm(name: str, profile_name: str, **_kwargs: Any) -> VmRecord:
            created_calls.append((name, profile_name))
            return VmRecord(
                name=name,
                profile=profile_name,
                arch="x86_64",
                ssh_port=2222,
            )

        stop_spy = MagicMock()
        monkeypatch.setattr(mgr, "list_vms", lambda: [])
        monkeypatch.setattr(mgr, "create_vm", _fake_create_vm)
        monkeypatch.setattr(mgr, "stop_vm", stop_spy)
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: None)
        monkeypatch.setattr("simbox.vm.find_reims_ctl", lambda _paths: None)

        @contextlib.contextmanager
        def _no_qmp(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            raise QmpError("QMP socket not found")
            yield  # pragma: no cover

        monkeypatch.setattr(mgr, "qmp_session", _no_qmp)

        # Direct boot_device: create_vm(start=False) runs, then wake_vm fails pre-start.
        res = driver.boot_device("macos-new", preset="macos26-x64")
        assert created_calls == [("macos-new", "macos26-x64")]
        assert mgr.last_wake_resumed is False
        assert mgr.last_wake_started is False
        assert res.ok is False
        assert res.data["partial_boot"] is False
        assert res.data["lifecycle_transition"] == "noop"
        assert res.data["prior_state"] == "absent"
        assert res.data["created_vm"] is True
        assert driver.last_boot_transition == {
            "device": "macos-new",
            "prior_state": "absent",
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        # End-to-end with apply_topology(): ZERO stop_vm calls when boot fails pre-start.
        fake_kvm = tmp_path / "dev-kvm"
        fake_kvm.write_text("", encoding="utf-8")
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)
        monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm._DEV_KVM", fake_kvm)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status",
            lambda _paths: _make_engine_status(installed=True, with_qemu=True),
        )

        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="kvm-prestart-create",
            devices=(
                DeviceSpec(
                    name="macos-new",
                    platform="macos",
                    preset="macos26-x64",
                    backend=BackendKind.LINUX_KVM_VM,
                ),
            ),
        )
        apply_res = apply_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert apply_res.ok is False
        boot_results = [r for r in apply_res.results if r.action == "boot-device"]
        assert len(boot_results) == 1
        assert boot_results[0].data["partial_boot"] is False
        assert boot_results[0].data["lifecycle_transition"] == "noop"
        assert boot_results[0].data["created_vm"] is True
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition["did_transition"] is False
        stop_spy.assert_not_called()

    def test_boot_device_start_vm_permission_error_never_authorizes_rollback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """OSError during subprocess.run exec (PermissionError/ENOENT/ENOTDIR) never rolls back."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        fake_reims = tmp_path / "reims-ctl"
        fake_reims.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stop_spy = MagicMock()

        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-stopped",
                    "state": "stopped",
                    "running": False,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )
        monkeypatch.setattr(mgr, "stop_vm", stop_spy)
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: None)
        monkeypatch.setattr("simbox.vm.find_reims_ctl", lambda _paths: fake_reims)

        @contextlib.contextmanager
        def _no_qmp(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            raise QmpError("QMP socket not found")
            yield  # pragma: no cover

        monkeypatch.setattr(mgr, "qmp_session", _no_qmp)

        for exc in (
            PermissionError(errno.EACCES, "Permission denied", str(fake_reims)),
            FileNotFoundError(errno.ENOENT, "No such file or directory", str(fake_reims)),
            NotADirectoryError(errno.ENOTDIR, "Not a directory", str(fake_reims)),
        ):
            monkeypatch.setattr("simbox.vm.subprocess.run", MagicMock(side_effect=exc))
            res = driver.boot_device("macos-stopped")
            assert mgr.last_wake_resumed is False
            assert mgr.last_wake_started is False
            assert res.ok is False
            assert res.data["partial_boot"] is False
            assert res.data["lifecycle_transition"] == "noop"
            assert res.data["prior_state"] == "stopped"
            assert driver.last_boot_transition == {
                "device": "macos-stopped",
                "prior_state": "stopped",
                "did_transition": False,
                "cleanup_attempted": False,
                "cleanup_succeeded": None,
            }

        # End-to-end with apply_topology() hitting PermissionError -> ZERO stop_vm calls.
        monkeypatch.setattr(
            "simbox.vm.subprocess.run",
            MagicMock(
                side_effect=PermissionError(errno.EACCES, "Permission denied", str(fake_reims))
            ),
        )
        fake_kvm = tmp_path / "dev-kvm"
        fake_kvm.write_text("", encoding="utf-8")
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)
        monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm._DEV_KVM", fake_kvm)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status",
            lambda _paths: _make_engine_status(installed=True, with_qemu=True),
        )

        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="kvm-perm-error",
            devices=(
                DeviceSpec(
                    name="macos-stopped",
                    platform="macos",
                    preset="macos26-x64",
                    backend=BackendKind.LINUX_KVM_VM,
                ),
            ),
        )
        apply_res = apply_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert apply_res.ok is False
        assert mgr.last_wake_started is False
        stop_spy.assert_not_called()

    def test_boot_device_start_vm_timeout_expired_marks_partial_boot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """TimeoutExpired (and KeyboardInterrupt) after spawning reims-ctl marks partial_boot."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        fake_reims = tmp_path / "reims-ctl"
        fake_reims.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-stopped",
                    "state": "stopped",
                    "running": False,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: None)
        monkeypatch.setattr("simbox.vm.find_reims_ctl", lambda _paths: fake_reims)

        @contextlib.contextmanager
        def _no_qmp(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            raise QmpError("QMP socket not found")
            yield  # pragma: no cover

        monkeypatch.setattr(mgr, "qmp_session", _no_qmp)

        # TimeoutExpired means the child DID spawn -> last_wake_started=True, partial_boot=True.
        timeout_exc = subprocess.TimeoutExpired(
            cmd=[str(fake_reims), "start", "--headless", "macos-stopped"],
            timeout=120.0,
        )
        monkeypatch.setattr("simbox.vm.subprocess.run", MagicMock(side_effect=timeout_exc))
        res_timeout = driver.boot_device("macos-stopped")
        assert mgr.last_wake_resumed is False
        assert mgr.last_wake_started is True
        assert res_timeout.ok is False
        assert res_timeout.data["partial_boot"] is True
        assert res_timeout.data["lifecycle_transition"] == "partial_boot"
        assert res_timeout.data["prior_state"] == "stopped"
        assert driver.last_boot_transition == {
            "device": "macos-stopped",
            "prior_state": "stopped",
            "did_transition": True,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        # KeyboardInterrupt during subprocess.run: child MAY have spawned -> did_transition=True.
        monkeypatch.setattr(
            "simbox.vm.subprocess.run",
            MagicMock(side_effect=KeyboardInterrupt("interrupted during start")),
        )
        with pytest.raises(KeyboardInterrupt, match="interrupted during start"):
            driver.boot_device("macos-stopped")
        assert mgr.last_wake_started is True
        assert driver.last_boot_transition == {
            "device": "macos-stopped",
            "prior_state": "stopped",
            "did_transition": True,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

    def test_boot_device_start_vm_popen_post_spawn_oserror_marks_partial_boot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Post-spawn Popen.communicate failures mark transition and clean up."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        fake_reims = tmp_path / "reims-ctl"
        fake_reims.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-stopped",
                    "state": "stopped",
                    "running": False,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: None)
        monkeypatch.setattr("simbox.vm.find_reims_ctl", lambda _paths: fake_reims)

        @contextlib.contextmanager
        def _no_qmp(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            raise QmpError("QMP socket not found")
            yield  # pragma: no cover

        monkeypatch.setattr(mgr, "qmp_session", _no_qmp)

        # Subcase 1: Popen succeeds, child already exited, then communicate() raises OSError.
        exited_proc = MagicMock()
        exited_proc.stdin = None
        exited_proc.stdout = MagicMock()
        exited_proc.stderr = MagicMock()
        exited_proc.poll.return_value = 0
        exited_proc.communicate.side_effect = OSError("broken pipe")
        monkeypatch.setattr("simbox.vm.subprocess.Popen", MagicMock(return_value=exited_proc))

        res_exited = driver.boot_device("macos-stopped")
        assert mgr.last_wake_resumed is False
        assert mgr.last_wake_started is True
        assert res_exited.ok is False
        assert res_exited.data["partial_boot"] is True
        assert res_exited.data["lifecycle_transition"] == "partial_boot"
        assert res_exited.data["prior_state"] == "stopped"
        assert driver.last_boot_transition == {
            "device": "macos-stopped",
            "prior_state": "stopped",
            "did_transition": True,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }
        exited_proc.terminate.assert_not_called()
        exited_proc.kill.assert_not_called()
        exited_proc.stdout.close.assert_called_once()
        exited_proc.stderr.close.assert_called_once()

        # Subcase 2: Popen succeeds, child still running when communicate() raises OSError.
        running_proc = MagicMock()
        running_proc.stdin = None
        running_proc.stdout = MagicMock()
        running_proc.stderr = MagicMock()
        running_proc.poll.return_value = None
        running_proc.wait.return_value = -15
        running_proc.communicate.side_effect = OSError("broken pipe")
        monkeypatch.setattr("simbox.vm.subprocess.Popen", MagicMock(return_value=running_proc))

        res_running = driver.boot_device("macos-stopped")
        assert mgr.last_wake_started is True
        assert res_running.ok is False
        assert res_running.data["partial_boot"] is True
        assert res_running.data["lifecycle_transition"] == "partial_boot"
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition["did_transition"] is True
        running_proc.terminate.assert_called_once()
        running_proc.wait.assert_called_once_with(timeout=0.2)
        running_proc.stdout.close.assert_called_once()
        running_proc.stderr.close.assert_called_once()

        # Subcase 3: Popen succeeds, communicate() times out -> kills, reaps, partial_boot.
        timed_proc = MagicMock()
        timed_proc.stdin = None
        timed_proc.stdout = MagicMock()
        timed_proc.stderr = MagicMock()
        timed_proc.communicate.side_effect = subprocess.TimeoutExpired(
            cmd=[str(fake_reims), "start", "--headless", "macos-stopped"],
            timeout=120.0,
        )
        monkeypatch.setattr("simbox.vm.subprocess.Popen", MagicMock(return_value=timed_proc))

        res_timeout = driver.boot_device("macos-stopped")
        assert mgr.last_wake_started is True
        assert res_timeout.ok is False
        assert res_timeout.data["partial_boot"] is True
        assert res_timeout.data["lifecycle_transition"] == "partial_boot"
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition["did_transition"] is True
        timed_proc.kill.assert_called_once()
        timed_proc.wait.assert_called_once()
        timed_proc.stdout.close.assert_called_once()
        timed_proc.stderr.close.assert_called_once()

        # Subcase 4: Popen succeeds, communicate() interrupted -> kills, reaps, did_transition.
        int_proc = MagicMock()
        int_proc.stdin = None
        int_proc.stdout = MagicMock()
        int_proc.stderr = MagicMock()
        int_proc.communicate.side_effect = KeyboardInterrupt("interrupted post-spawn")
        monkeypatch.setattr("simbox.vm.subprocess.Popen", MagicMock(return_value=int_proc))

        with pytest.raises(KeyboardInterrupt, match="interrupted post-spawn"):
            driver.boot_device("macos-stopped")
        assert mgr.last_wake_started is True
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition["did_transition"] is True
        int_proc.kill.assert_called_once()
        int_proc.wait.assert_called_once()
        int_proc.stdout.close.assert_called_once()
        int_proc.stderr.close.assert_called_once()

    def test_boot_device_start_vm_popen_pre_spawn_keyboard_interrupt_never_rolls_back(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """KeyboardInterrupt during Popen construction never triggers stop_vm rollback."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        fake_reims = tmp_path / "reims-ctl"
        fake_reims.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stop_spy = MagicMock()

        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-stopped",
                    "state": "stopped",
                    "running": False,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )
        monkeypatch.setattr(mgr, "stop_vm", stop_spy)
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: None)
        monkeypatch.setattr("simbox.vm.find_reims_ctl", lambda _paths: fake_reims)

        @contextlib.contextmanager
        def _no_qmp(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            raise QmpError("QMP socket not found")
            yield  # pragma: no cover

        monkeypatch.setattr(mgr, "qmp_session", _no_qmp)
        monkeypatch.setattr(
            "simbox.vm.subprocess.Popen",
            MagicMock(side_effect=KeyboardInterrupt("interrupted before spawn")),
        )

        # Direct boot_device: Popen never returned -> last_wake_started=False, did_transition=False.
        with pytest.raises(KeyboardInterrupt, match="interrupted before spawn"):
            driver.boot_device("macos-stopped")
        assert mgr.last_wake_resumed is False
        assert mgr.last_wake_started is False
        assert driver.last_boot_transition == {
            "device": "macos-stopped",
            "prior_state": "stopped",
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        # End-to-end apply_topology(): ZERO stop_vm calls when Popen is interrupted pre-spawn.
        fake_kvm = tmp_path / "dev-kvm"
        fake_kvm.write_text("", encoding="utf-8")
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)
        monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm._DEV_KVM", fake_kvm)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status",
            lambda _paths: _make_engine_status(installed=True, with_qemu=True),
        )

        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="kvm-prespawn-kbint",
            devices=(
                DeviceSpec(
                    name="macos-stopped",
                    platform="macos",
                    preset="macos26-x64",
                    backend=BackendKind.LINUX_KVM_VM,
                ),
            ),
        )
        with pytest.raises(KeyboardInterrupt, match="interrupted before spawn"):
            apply_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert mgr.last_wake_started is False
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition["did_transition"] is False
        stop_spy.assert_not_called()

    def test_boot_device_start_vm_popen_pre_spawn_permission_error_is_noop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """PermissionError during Popen construction leaves last_wake_started=False and noop."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        fake_reims = tmp_path / "reims-ctl"
        fake_reims.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-stopped",
                    "state": "stopped",
                    "running": False,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: None)
        monkeypatch.setattr("simbox.vm.find_reims_ctl", lambda _paths: fake_reims)

        @contextlib.contextmanager
        def _no_qmp(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            raise QmpError("QMP socket not found")
            yield  # pragma: no cover

        monkeypatch.setattr(mgr, "qmp_session", _no_qmp)
        monkeypatch.setattr(
            "simbox.vm.subprocess.Popen",
            MagicMock(
                side_effect=PermissionError(errno.EACCES, "Permission denied", str(fake_reims))
            ),
        )

        res = driver.boot_device("macos-stopped")
        assert mgr.last_wake_resumed is False
        assert mgr.last_wake_started is False
        assert res.ok is False
        assert res.data["partial_boot"] is False
        assert res.data["lifecycle_transition"] == "noop"
        assert res.data["prior_state"] == "stopped"
        assert driver.last_boot_transition == {
            "device": "macos-stopped",
            "prior_state": "stopped",
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

    def test_boot_device_pre_spawn_trace_interrupt_in_start_vm_and_wake_vm_never_rolls_back(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """KeyboardInterrupt right before _run_cmd()/start_vm() never authorizes rollback."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        fake_reims = tmp_path / "reims-ctl"
        fake_reims.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        popen_spy = MagicMock()
        stop_vm_spy = MagicMock()
        stop_device_spy = MagicMock(wraps=driver.stop_device)

        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-stopped",
                    "state": "stopped",
                    "running": False,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )
        monkeypatch.setattr(mgr, "stop_vm", stop_vm_spy)
        monkeypatch.setattr(driver, "stop_device", stop_device_spy)
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: None)
        monkeypatch.setattr("simbox.vm.find_reims_ctl", lambda _paths: fake_reims)
        monkeypatch.setattr("simbox.vm.subprocess.Popen", popen_spy)

        @contextlib.contextmanager
        def _no_qmp(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            raise QmpError("QMP socket not found")
            yield  # pragma: no cover

        monkeypatch.setattr(mgr, "qmp_session", _no_qmp)

        fake_kvm = tmp_path / "dev-kvm"
        fake_kvm.write_text("", encoding="utf-8")
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)
        monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm._DEV_KVM", fake_kvm)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status",
            lambda _paths: _make_engine_status(installed=True, with_qemu=True),
        )

        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="kvm-prespawn-trace-kbint",
            devices=(
                DeviceSpec(
                    name="macos-stopped",
                    platform="macos",
                    preset="macos26-x64",
                    backend=BackendKind.LINUX_KVM_VM,
                ),
            ),
        )

        for target_code, marker, label in (
            (VmManager.start_vm.__code__, "self._run_cmd(", "pre-run-cmd interrupt"),
            (VmManager.wake_vm.__code__, "self.start_vm(", "pre-start-vm interrupt"),
        ):
            fired = 0
            old_trace = sys.gettrace()

            def _trace(
                frame: Any,
                event: str,
                _arg: Any,
                *,
                _code: Any = target_code,
                _marker: str = marker,
                _label: str = label,
            ) -> Any:
                nonlocal fired
                if event == "line" and frame.f_code is _code:
                    src_line = linecache.getline(frame.f_code.co_filename, frame.f_lineno)
                    if _marker in src_line:
                        fired += 1
                        sys.settrace(None)
                        raise KeyboardInterrupt(_label)
                return _trace

            try:
                sys.settrace(_trace)
                with pytest.raises(KeyboardInterrupt, match=label):
                    apply_topology(spec, paths=paths, registry=registry, dry_run=False)
            finally:
                sys.settrace(old_trace)

            assert fired == 1
            popen_spy.assert_not_called()
            assert mgr.last_wake_started is False
            assert driver.last_boot_transition == {
                "device": "macos-stopped",
                "prior_state": "stopped",
                "did_transition": False,
                "cleanup_attempted": False,
                "cleanup_succeeded": None,
            }
            stop_device_spy.assert_not_called()
            stop_vm_spy.assert_not_called()

    def test_run_cmd_trace_interrupt_immediately_after_popen_reaps_child_and_closes_pipes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """KeyboardInterrupt right after Popen returns kills/reaps child and closes pipes."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)

        orig_popen = subprocess.Popen
        spawned_procs: list[subprocess.Popen[str]] = []

        def _tracking_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[str]:
            proc = orig_popen(*args, **kwargs)
            spawned_procs.append(proc)
            return proc

        monkeypatch.setattr("simbox.vm.subprocess.Popen", _tracking_popen)

        fired = 0
        old_trace = sys.gettrace()

        def _trace(frame: Any, event: str, _arg: Any) -> Any:
            nonlocal fired
            if event == "line" and frame.f_code is VmManager._run_cmd.__code__:
                src_line = linecache.getline(frame.f_code.co_filename, frame.f_lineno)
                if (
                    "self._last_subproc_spawned = True" in src_line
                    and frame.f_locals.get("child") is not None
                ):
                    fired += 1
                    sys.settrace(None)
                    raise KeyboardInterrupt("post-popen before flag")
            return _trace

        try:
            try:
                sys.settrace(_trace)
                with pytest.raises(KeyboardInterrupt, match="post-popen before flag"):
                    mgr._run_cmd(
                        [sys.executable, "-c", "import time; time.sleep(30)"],
                        timeout=30.0,
                        action="sleep probe",
                    )
            finally:
                sys.settrace(old_trace)

            assert fired == 1
            assert len(spawned_procs) == 1
            child = spawned_procs[0]
            assert mgr._last_subproc_spawned is True
            assert child.poll() is not None
            assert child.stdout is not None and child.stdout.closed
            assert child.stderr is not None and child.stderr.closed
        finally:
            for proc in spawned_procs:
                if proc.poll() is None:
                    with contextlib.suppress(OSError):
                        proc.kill()
                    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
                        proc.wait(timeout=5.0)
                for stream in (proc.stdin, proc.stdout, proc.stderr):
                    if stream is not None:
                        with contextlib.suppress(OSError, ValueError):
                            stream.close()

    def test_boot_device_stopped_vm_post_spawn_oserror_preserves_ownership_despite_qmp_status(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Confirmed VM start never calls defensive QMP recheck or clears partial_boot."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        fake_reims = tmp_path / "reims-ctl"
        fake_reims.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-stopped",
                    "state": "stopped",
                    "running": False,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: None)
        monkeypatch.setattr("simbox.vm.find_reims_ctl", lambda _paths: fake_reims)

        @contextlib.contextmanager
        def _no_qmp(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            raise QmpError("QMP socket not found")
            yield  # pragma: no cover

        monkeypatch.setattr(mgr, "qmp_session", _no_qmp)

        for qmp_status in (
            {"running": False, "status": "prelaunch"},
            {"running": False, "status": "paused"},
        ):
            qmp_status_spy = MagicMock(return_value=qmp_status)
            monkeypatch.setattr(mgr, "query_vm_status_qmp", qmp_status_spy)

            spawned_proc = MagicMock()
            spawned_proc.stdin = None
            spawned_proc.stdout = MagicMock()
            spawned_proc.stderr = MagicMock()
            spawned_proc.poll.return_value = 0
            spawned_proc.communicate.side_effect = OSError("broken pipe after spawn")
            monkeypatch.setattr("simbox.vm.subprocess.Popen", MagicMock(return_value=spawned_proc))

            res = driver.boot_device("macos-stopped")
            assert mgr.last_wake_started is True
            assert res.ok is False
            assert res.data["partial_boot"] is True
            assert res.data["lifecycle_transition"] == "partial_boot"
            assert res.data["prior_state"] == "stopped"
            assert driver.last_boot_transition == {
                "device": "macos-stopped",
                "prior_state": "stopped",
                "did_transition": True,
                "cleanup_attempted": False,
                "cleanup_succeeded": None,
            }
            qmp_status_spy.assert_not_called()

    def test_boot_device_paused_vm_defensive_qmp_interrupt_preserves_did_transition(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """KeyboardInterrupt inside defensive QMP recheck keeps did_transition=True."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-paused",
                    "state": "paused",
                    "running": False,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: 42424)

        class _ResumeFailsQmp:
            timeout = 5.0

            def query_status(self) -> dict[str, Any]:
                return {"running": False, "status": "paused"}

            def resume(self) -> None:
                raise QmpError("QMP resume transport lost")

        @contextlib.contextmanager
        def _qmp_resume_fails(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            yield _ResumeFailsQmp()

        monkeypatch.setattr(mgr, "qmp_session", _qmp_resume_fails)
        monkeypatch.setattr(
            mgr,
            "query_vm_status_qmp",
            MagicMock(side_effect=KeyboardInterrupt("interrupted during defensive qmp")),
        )

        with pytest.raises(KeyboardInterrupt, match="interrupted during defensive qmp"):
            driver.boot_device("macos-paused")

        assert mgr.last_wake_resumed is True
        assert mgr.last_wake_started is False
        assert driver.last_boot_transition == {
            "device": "macos-paused",
            "prior_state": "paused",
            "did_transition": True,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

    def test_boot_device_paused_vm_resume_failure_defensive_qmp_paused_only_downgrades(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Paused VM resume failure downgrades to noop only when QMP confirms status=='paused'."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-paused",
                    "state": "paused",
                    "running": False,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: 42424)

        class _ResumeFailsQmp:
            timeout = 5.0

            def query_status(self) -> dict[str, Any]:
                return {"running": False, "status": "paused"}

            def resume(self) -> None:
                raise QmpError("QMP resume failed")

        @contextlib.contextmanager
        def _qmp_resume_fails(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            yield _ResumeFailsQmp()

        monkeypatch.setattr(mgr, "qmp_session", _qmp_resume_fails)

        # Positive confirmation of {"running": False, "status": "paused"} -> noop.
        monkeypatch.setattr(
            mgr,
            "query_vm_status_qmp",
            MagicMock(return_value={"running": False, "status": "paused"}),
        )
        res_paused = driver.boot_device("macos-paused")
        assert mgr.last_wake_resumed is True
        assert mgr.last_wake_started is False
        assert res_paused.ok is False
        assert res_paused.data["partial_boot"] is False
        assert res_paused.data["lifecycle_transition"] == "noop"
        assert res_paused.data["prior_state"] == "paused"
        assert driver.last_boot_transition == {
            "device": "macos-paused",
            "prior_state": "paused",
            "did_transition": False,
            "cleanup_attempted": False,
            "cleanup_succeeded": None,
        }

        # Non-"paused" statuses ("prelaunch", "stopped") do NOT downgrade rollback ownership.
        for other_status in (
            {"running": False, "status": "prelaunch"},
            {"running": False, "status": "stopped"},
        ):
            monkeypatch.setattr(
                mgr,
                "query_vm_status_qmp",
                MagicMock(return_value=other_status),
            )
            res_other = driver.boot_device("macos-paused")
            assert res_other.ok is False
            assert res_other.data["partial_boot"] is True
            assert res_other.data["lifecycle_transition"] == "partial_boot"
            assert driver.last_boot_transition == {
                "device": "macos-paused",
                "prior_state": "paused",
                "did_transition": True,
                "cleanup_attempted": False,
                "cleanup_succeeded": None,
            }

    def test_boot_device_first_line_trace_interrupt_never_rolls_back_paused_vm(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """KeyboardInterrupt at entry/validation of boot_device() leaves paused VM untouched."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        resume_spy = MagicMock()
        stop_vm_spy = MagicMock()
        stop_device_spy = MagicMock(wraps=driver.stop_device)

        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-paused",
                    "state": "paused",
                    "running": False,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )
        monkeypatch.setattr(mgr, "stop_vm", stop_vm_spy)
        monkeypatch.setattr(driver, "stop_device", stop_device_spy)
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: 42424)

        class _PausedQmp:
            timeout = 5.0

            def query_status(self) -> dict[str, Any]:
                return {"running": False, "status": "paused"}

            def resume(self) -> None:
                resume_spy()

        @contextlib.contextmanager
        def _paused_qmp(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            yield _PausedQmp()

        monkeypatch.setattr(mgr, "qmp_session", _paused_qmp)

        fake_kvm = tmp_path / "dev-kvm"
        fake_kvm.write_text("", encoding="utf-8")
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)
        monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm._DEV_KVM", fake_kvm)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status",
            lambda _paths: _make_engine_status(installed=True, with_qemu=True),
        )

        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="kvm-first-line-kbint",
            devices=(
                DeviceSpec(
                    name="macos-paused",
                    platform="macos",
                    preset="macos26-x64",
                    backend=BackendKind.LINUX_KVM_VM,
                ),
            ),
        )

        for marker, label in (
            (None, "boot_device first executable line"),
            ("validate_driver_device_name(", "boot_device validation line"),
        ):
            fired = 0
            old_trace = sys.gettrace()

            def _trace(
                frame: Any,
                event: str,
                _arg: Any,
                *,
                _marker: str | None = marker,
                _label: str = label,
            ) -> Any:
                nonlocal fired
                if event == "line" and frame.f_code is LinuxKvmVmDriver.boot_device.__code__:
                    if _marker is None:
                        fired += 1
                        sys.settrace(None)
                        raise KeyboardInterrupt(_label)
                    src_line = linecache.getline(frame.f_code.co_filename, frame.f_lineno)
                    if _marker in src_line:
                        fired += 1
                        sys.settrace(None)
                        raise KeyboardInterrupt(_label)
                return _trace

            try:
                sys.settrace(_trace)
                with pytest.raises(KeyboardInterrupt, match=label):
                    apply_topology(spec, paths=paths, registry=registry, dry_run=False)
            finally:
                sys.settrace(old_trace)

            assert fired == 1
            resume_spy.assert_not_called()
            assert driver.last_boot_transition is not None
            assert driver.last_boot_transition["did_transition"] is False
            stop_device_spy.assert_not_called()
            stop_vm_spy.assert_not_called()

    def test_wake_vm_trace_interrupt_at_qmp_resume_never_rolls_back_paused_vm(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """KeyboardInterrupt at qmp.resume() inside wake_vm() leaves paused VM untouched."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        stop_vm_spy = MagicMock()
        stop_device_spy = MagicMock(wraps=driver.stop_device)

        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-paused",
                    "state": "paused",
                    "running": False,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )
        monkeypatch.setattr(mgr, "stop_vm", stop_vm_spy)
        monkeypatch.setattr(driver, "stop_device", stop_device_spy)
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: 42424)

        fake_kvm = tmp_path / "dev-kvm"
        fake_kvm.write_text("", encoding="utf-8")
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)
        monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm._DEV_KVM", fake_kvm)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status",
            lambda _paths: _make_engine_status(installed=True, with_qemu=True),
        )

        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="kvm-qmp-resume-kbint",
            devices=(
                DeviceSpec(
                    name="macos-paused",
                    platform="macos",
                    preset="macos26-x64",
                    backend=BackendKind.LINUX_KVM_VM,
                ),
            ),
        )

        # Subcase 1: fake QMP test double
        fake_resume_spy = MagicMock()

        class _FakePausedQmp:
            timeout = 5.0

            def query_status(self) -> dict[str, Any]:
                return {"running": False, "status": "paused"}

            def resume(self) -> None:
                fake_resume_spy()

        @contextlib.contextmanager
        def _fake_qmp_session(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            yield _FakePausedQmp()

        # Subcase 2: real QmpClient (unpatched resume/execute)
        real_qmp = QmpClient(tmp_path / "qmp.sock", timeout=5.0)
        real_send_spy = MagicMock()
        monkeypatch.setattr(
            real_qmp, "query_status", lambda: {"running": False, "status": "paused"}
        )
        monkeypatch.setattr(real_qmp, "_send_json", real_send_spy)

        @contextlib.contextmanager
        def _real_qmp_session(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            yield real_qmp

        for session_factory, call_spy, label in (
            (_fake_qmp_session, fake_resume_spy, "pre-fake-qmp-resume"),
            (_real_qmp_session, real_send_spy, "pre-real-qmp-resume"),
        ):
            monkeypatch.setattr(mgr, "qmp_session", session_factory)
            fired = 0
            old_trace = sys.gettrace()

            def _trace(
                frame: Any,
                event: str,
                _arg: Any,
                *,
                _label: str = label,
            ) -> Any:
                nonlocal fired
                if event == "line" and frame.f_code is VmManager.wake_vm.__code__:
                    src_line = linecache.getline(frame.f_code.co_filename, frame.f_lineno)
                    if "qmp.resume()" in src_line:
                        fired += 1
                        sys.settrace(None)
                        raise KeyboardInterrupt(_label)
                return _trace

            try:
                sys.settrace(_trace)
                with pytest.raises(KeyboardInterrupt, match=label):
                    apply_topology(spec, paths=paths, registry=registry, dry_run=False)
            finally:
                sys.settrace(old_trace)

            assert fired == 1
            call_spy.assert_not_called()
            assert mgr.last_wake_resumed is False
            assert mgr.last_wake_started is False
            assert driver.last_boot_transition == {
                "device": "macos-paused",
                "prior_state": "paused",
                "did_transition": False,
                "cleanup_attempted": False,
                "cleanup_succeeded": None,
            }
            stop_device_spy.assert_not_called()
            stop_vm_spy.assert_not_called()

        # Subcase 3a: peer already closed before send -> BrokenPipeError before any bytes
        # are sent, so last_resume_sent and last_wake_resumed MUST remain False.
        client_sock, peer_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            qmp_broken = QmpClient(tmp_path / "qmp-broken.sock", timeout=5.0)
            qmp_broken._sock = client_sock
            monkeypatch.setattr(
                qmp_broken, "query_status", lambda: {"running": False, "status": "paused"}
            )
            peer_sock.close()

            @contextlib.contextmanager
            def _broken_qmp_session(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
                yield qmp_broken

            monkeypatch.setattr(mgr, "qmp_session", _broken_qmp_session)
            with pytest.raises(QmpError):
                mgr.wake_vm("macos-paused", headless=True, allow_start=False)
            assert qmp_broken.last_resume_sent is False
            assert mgr.last_wake_resumed is False
        finally:
            client_sock.close()
            peer_sock.close()

        # Subcase 3b: real QmpClient sends "cont" over Unix socket, peer reads the command
        # and then closes without replying -> Unexpected EOF during read, and both
        # last_resume_sent and last_wake_resumed are immediately True.
        client_sock, peer_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        received_lines: list[bytes] = []

        def _read_cont_then_close() -> None:
            try:
                peer_sock.settimeout(5.0)
                with peer_sock.makefile("rb") as peer_in:
                    line = peer_in.readline()
                    if line:
                        received_lines.append(line)
            finally:
                peer_sock.close()

        peer_thread = threading.Thread(target=_read_cont_then_close, daemon=True)
        peer_thread.start()
        try:
            qmp_sent = QmpClient(tmp_path / "qmp-live.sock", timeout=5.0)
            qmp_sent._sock = client_sock
            monkeypatch.setattr(
                qmp_sent, "query_status", lambda: {"running": False, "status": "paused"}
            )

            @contextlib.contextmanager
            def _eof_qmp_session(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
                yield qmp_sent

            monkeypatch.setattr(mgr, "qmp_session", _eof_qmp_session)
            with pytest.raises(QmpError, match="Unexpected EOF"):
                mgr.wake_vm("macos-paused", headless=True, allow_start=False)
            peer_thread.join(timeout=5.0)
            assert not peer_thread.is_alive()
            assert len(received_lines) == 1
            assert json.loads(received_lines[0].decode("utf-8")) == {"execute": "cont"}
            assert qmp_sent.last_resume_sent is True
            assert mgr.last_wake_resumed is True
        finally:
            client_sock.close()
            peer_sock.close()
            peer_thread.join(timeout=2.0)

    def test_apply_topology_qmp_send_boundary_trace_interrupts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Zero-gap QMP cont tracking: pre-send interrupt skips stop, post-send rolls back."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-paused",
                    "state": "paused",
                    "running": False,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: 42424)

        fake_kvm = tmp_path / "dev-kvm"
        fake_kvm.write_text("", encoding="utf-8")
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)
        monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm._DEV_KVM", fake_kvm)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status",
            lambda _paths: _make_engine_status(installed=True, with_qemu=True),
        )

        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="kvm-qmp-send-boundary",
            devices=(
                DeviceSpec(
                    name="macos-paused",
                    platform="macos",
                    preset="macos26-x64",
                    backend=BackendKind.LINUX_KVM_VM,
                ),
            ),
        )

        for marker, expect_sent, label in (
            ("resume_bytes.append(sock.send(", False, "pre-send-cont"),
            ("sent = resume_bytes[-1]", True, "post-send-cont"),
        ):
            client_sock, peer_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            received_cmds: list[str] = []

            def _serve_qmp(
                _peer: socket.socket = peer_sock, _cmds: list[str] = received_cmds
            ) -> None:
                try:
                    _peer.settimeout(5.0)
                    with _peer.makefile("rb") as peer_in:
                        while True:
                            raw = peer_in.readline()
                            if not raw:
                                break
                            msg = json.loads(raw.decode("utf-8"))
                            cmd = msg.get("execute")
                            if isinstance(cmd, str):
                                _cmds.append(cmd)
                            if cmd == "query-status":
                                _peer.sendall(
                                    b'{"return": {"running": false, "status": "paused"}}\n'
                                )
                            elif cmd == "cont":
                                _peer.sendall(b'{"return": {}}\n')
                except OSError:
                    pass
                finally:
                    _peer.close()

            peer_thread = threading.Thread(target=_serve_qmp, daemon=True)
            peer_thread.start()

            qmp_client = QmpClient(tmp_path / f"qmp-{label}.sock", timeout=5.0)
            qmp_client._sock = client_sock

            @contextlib.contextmanager
            def _live_qmp_session(
                _name: str,
                *,
                timeout: float = 5.0,
                _client: QmpClient = qmp_client,
            ) -> Iterator[Any]:
                _client.timeout = timeout
                yield _client

            stop_vm_spy = MagicMock()
            stop_device_spy = MagicMock(wraps=driver.stop_device)
            monkeypatch.setattr(mgr, "qmp_session", _live_qmp_session)
            monkeypatch.setattr(mgr, "stop_vm", stop_vm_spy)
            monkeypatch.setattr(driver, "stop_device", stop_device_spy)

            fired = 0
            old_trace = sys.gettrace()

            def _trace(
                frame: Any,
                event: str,
                _arg: Any,
                *,
                _marker: str = marker,
                _label: str = label,
            ) -> Any:
                nonlocal fired
                if event == "line" and frame.f_code is QmpClient._send_json.__code__:
                    src_line = linecache.getline(frame.f_code.co_filename, frame.f_lineno)
                    if _marker in src_line:
                        fired += 1
                        sys.settrace(None)
                        raise KeyboardInterrupt(_label)
                return _trace

            try:
                sys.settrace(_trace)
                with pytest.raises(KeyboardInterrupt, match=label):
                    apply_topology(spec, paths=paths, registry=registry, dry_run=False)
            finally:
                sys.settrace(old_trace)
                client_sock.close()
                peer_thread.join(timeout=5.0)
                peer_sock.close()

            assert fired == 1
            assert not peer_thread.is_alive()
            if expect_sent:
                assert received_cmds == ["query-status", "cont"]
                assert qmp_client.last_resume_sent is True
                assert mgr.last_wake_resumed is True
                assert driver.last_boot_transition is not None
                assert driver.last_boot_transition["did_transition"] is True
                stop_device_spy.assert_called_once()
                stop_vm_spy.assert_called_once()
            else:
                assert received_cmds == ["query-status"]
                assert qmp_client.last_resume_sent is False
                assert mgr.last_wake_resumed is False
                assert driver.last_boot_transition is not None
                assert driver.last_boot_transition["did_transition"] is False
                stop_device_spy.assert_not_called()
                stop_vm_spy.assert_not_called()

    def test_apply_topology_driver_error_handler_trace_interrupt_rolls_back(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """KeyboardInterrupt inside LinuxKvmVmDriver error handler still rolls back transitions."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        fake_reims_fail = tmp_path / "reims-ctl-fail"
        fake_reims_fail.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        fake_reims_fail.chmod(0o755)

        fake_kvm = tmp_path / "dev-kvm"
        fake_kvm.write_text("", encoding="utf-8")
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)
        monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm._DEV_KVM", fake_kvm)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status",
            lambda _paths: _make_engine_status(installed=True, with_qemu=True),
        )

        registry = DriverRegistry()
        registry.register(driver)

        # Subcase (a): stopped VM where real failing reims-ctl spawns (last_wake_started=True)
        # and raises VmError, then KeyboardInterrupt hits inside except (SimboxError, OSError).
        stopped_spec = SimboxProjectSpec(
            project_name="kvm-driver-err-popen",
            devices=(
                DeviceSpec(
                    name="macos-stopped",
                    platform="macos",
                    preset="macos26-x64",
                    backend=BackendKind.LINUX_KVM_VM,
                ),
            ),
        )
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: None)
        monkeypatch.setattr("simbox.vm.find_reims_ctl", lambda _paths: fake_reims_fail)

        @contextlib.contextmanager
        def _no_qmp(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            raise QmpError("QMP socket not found")
            yield  # pragma: no cover

        monkeypatch.setattr(mgr, "qmp_session", _no_qmp)

        orig_popen = subprocess.Popen
        for target_marker, label in (
            ("_resolve_wake_transition_detail(", "err-handler-first-line-popen"),
            ('boot_transition["did_transition"] = did_transition', "err-handler-assign-popen"),
        ):
            popen_calls = [0]

            def _counting_popen(
                *args: Any, _calls: list[int] = popen_calls, **kwargs: Any
            ) -> subprocess.Popen[str]:
                _calls[0] += 1
                return orig_popen(*args, **kwargs)

            def _list_stopped(_calls: list[int] = popen_calls) -> list[dict[str, Any]]:
                started = _calls[0] > 0
                return [
                    {
                        "name": "macos-stopped",
                        "state": "running" if started else "stopped",
                        "running": started,
                        "arch": "x86_64",
                        "profile": "macos26-x64",
                    }
                ]

            stop_vm_spy = MagicMock()
            stop_device_spy = MagicMock(wraps=driver.stop_device)
            monkeypatch.setattr(mgr, "list_vms", _list_stopped)
            monkeypatch.setattr("simbox.vm.subprocess.Popen", _counting_popen)
            monkeypatch.setattr(mgr, "stop_vm", stop_vm_spy)
            monkeypatch.setattr(driver, "stop_device", stop_device_spy)

            entered_handler = False
            fired = 0
            old_trace = sys.gettrace()

            def _trace_popen(
                frame: Any,
                event: str,
                _arg: Any,
                *,
                _marker: str = target_marker,
                _label: str = label,
            ) -> Any:
                nonlocal entered_handler, fired
                if event == "line" and frame.f_code is LinuxKvmVmDriver.boot_device.__code__:
                    src_line = linecache.getline(frame.f_code.co_filename, frame.f_lineno)
                    if "_resolve_wake_transition_detail(" in src_line:
                        entered_handler = True
                    if entered_handler and _marker in src_line:
                        fired += 1
                        sys.settrace(None)
                        raise KeyboardInterrupt(_label)
                return _trace_popen

            try:
                sys.settrace(_trace_popen)
                with pytest.raises(KeyboardInterrupt, match=label):
                    apply_topology(stopped_spec, paths=paths, registry=registry, dry_run=False)
            finally:
                sys.settrace(old_trace)

            assert fired == 1
            assert popen_calls[0] == 1
            assert mgr.last_wake_started is True
            assert driver.last_boot_transition is not None
            assert driver.last_boot_transition["did_transition"] is True
            stop_device_spy.assert_called_once()
            stop_vm_spy.assert_called_once()

        # Subcase (b): paused VM where real QMP socket receives "cont" then peer closes for
        # read EOF (QmpError), then KeyboardInterrupt hits inside except (SimboxError, OSError).
        paused_spec = SimboxProjectSpec(
            project_name="kvm-driver-err-qmp",
            devices=(
                DeviceSpec(
                    name="macos-paused",
                    platform="macos",
                    preset="macos26-x64",
                    backend=BackendKind.LINUX_KVM_VM,
                ),
            ),
        )
        monkeypatch.setattr("simbox.vm.subprocess.Popen", orig_popen)
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: 42424)
        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-paused",
                    "state": "paused",
                    "running": False,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )

        for target_marker, label in (
            ("_resolve_wake_transition_detail(", "err-handler-first-line-qmp"),
            ('boot_transition["did_transition"] = did_transition', "err-handler-assign-qmp"),
        ):
            client_sock, peer_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
            received_cmds: list[str] = []

            def _serve_eof_after_cont(
                _peer: socket.socket = peer_sock, _cmds: list[str] = received_cmds
            ) -> None:
                try:
                    _peer.settimeout(5.0)
                    with _peer.makefile("rb") as peer_in:
                        while True:
                            raw = peer_in.readline()
                            if not raw:
                                break
                            msg = json.loads(raw.decode("utf-8"))
                            cmd = msg.get("execute")
                            if isinstance(cmd, str):
                                _cmds.append(cmd)
                            if cmd == "query-status":
                                _peer.sendall(
                                    b'{"return": {"running": false, "status": "paused"}}\n'
                                )
                            elif cmd == "cont":
                                break
                except OSError:
                    pass
                finally:
                    _peer.close()

            peer_thread = threading.Thread(target=_serve_eof_after_cont, daemon=True)
            peer_thread.start()

            qmp_client = QmpClient(tmp_path / f"qmp-{label}.sock", timeout=5.0)
            qmp_client._sock = client_sock

            @contextlib.contextmanager
            def _eof_qmp_session(
                _name: str,
                *,
                timeout: float = 5.0,
                _client: QmpClient = qmp_client,
            ) -> Iterator[Any]:
                _client.timeout = timeout
                yield _client

            stop_vm_spy = MagicMock()
            stop_device_spy = MagicMock(wraps=driver.stop_device)
            monkeypatch.setattr(mgr, "qmp_session", _eof_qmp_session)
            monkeypatch.setattr(mgr, "stop_vm", stop_vm_spy)
            monkeypatch.setattr(driver, "stop_device", stop_device_spy)

            entered_handler = False
            fired = 0
            old_trace = sys.gettrace()

            def _trace_qmp(
                frame: Any,
                event: str,
                _arg: Any,
                *,
                _marker: str = target_marker,
                _label: str = label,
            ) -> Any:
                nonlocal entered_handler, fired
                if event == "line" and frame.f_code is LinuxKvmVmDriver.boot_device.__code__:
                    src_line = linecache.getline(frame.f_code.co_filename, frame.f_lineno)
                    if "_resolve_wake_transition_detail(" in src_line:
                        entered_handler = True
                    if entered_handler and _marker in src_line:
                        fired += 1
                        sys.settrace(None)
                        raise KeyboardInterrupt(_label)
                return _trace_qmp

            try:
                sys.settrace(_trace_qmp)
                with pytest.raises(KeyboardInterrupt, match=label):
                    apply_topology(paused_spec, paths=paths, registry=registry, dry_run=False)
            finally:
                sys.settrace(old_trace)
                client_sock.close()
                peer_thread.join(timeout=5.0)
                peer_sock.close()

            assert fired == 1
            assert not peer_thread.is_alive()
            assert received_cmds == ["query-status", "cont"]
            assert qmp_client.last_resume_sent is True
            assert mgr.last_wake_resumed is True
            assert driver.last_boot_transition is not None
            assert driver.last_boot_transition["did_transition"] is True
            stop_device_spy.assert_called_once()
            stop_vm_spy.assert_called_once()

    def test_apply_topology_reused_vm_manager_does_not_leak_prior_wake_evidence(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Reusing VmManager after resuming VM A never leaks last_wake_resumed into VM B."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        fake_kvm = tmp_path / "dev-kvm"
        fake_kvm.write_text("", encoding="utf-8")
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)
        monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm._DEV_KVM", fake_kvm)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status",
            lambda _paths: _make_engine_status(installed=True, with_qemu=True),
        )
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: 42424)

        registry = DriverRegistry()
        registry.register(driver)
        spec_b = SimboxProjectSpec(
            project_name="kvm-reused-mgr-isolation",
            devices=(
                DeviceSpec(
                    name="macos-b",
                    platform="macos",
                    preset="macos26-x64",
                    backend=BackendKind.LINUX_KVM_VM,
                ),
            ),
        )

        for target_code, marker, label in (
            (
                LinuxKvmVmDriver.boot_device.__code__,
                "wake_res = mgr.wake_vm(",
                "interrupt-before-wake-vm-call",
            ),
            (
                VmManager.wake_vm.__code__,
                "attempt = self.reset_wake_tracking()",
                "interrupt-at-wake-vm-entry",
            ),
        ):
            # Step 1: Resume VM A successfully so mgr.last_wake_resumed is True.
            client_a, peer_a = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)

            def _serve_vm_a(_peer: socket.socket = peer_a) -> None:
                resumed_a = False
                try:
                    _peer.settimeout(5.0)
                    with _peer.makefile("rb") as peer_in:
                        while True:
                            raw = peer_in.readline()
                            if not raw:
                                break
                            cmd = json.loads(raw.decode("utf-8")).get("execute")
                            if cmd == "query-status":
                                if resumed_a:
                                    _peer.sendall(
                                        b'{"return": {"running": true, "status": "running"}}\n'
                                    )
                                else:
                                    _peer.sendall(
                                        b'{"return": {"running": false, "status": "paused"}}\n'
                                    )
                            elif cmd == "cont":
                                resumed_a = True
                                _peer.sendall(b'{"return": {}}\n')
                except OSError:
                    pass
                finally:
                    _peer.close()

            thread_a = threading.Thread(target=_serve_vm_a, daemon=True)
            thread_a.start()
            qmp_a = QmpClient(tmp_path / f"qmp-a-{label}.sock", timeout=5.0)
            qmp_a._sock = client_a

            @contextlib.contextmanager
            def _qmp_a_session(
                _name: str, *, timeout: float = 5.0, _client: QmpClient = qmp_a
            ) -> Iterator[Any]:
                _client.timeout = timeout
                yield _client

            monkeypatch.setattr(mgr, "qmp_session", _qmp_a_session)
            try:
                wake_a = mgr.wake_vm("macos-a", headless=True, allow_start=False)
            finally:
                client_a.close()
                thread_a.join(timeout=5.0)
                peer_a.close()

            assert wake_a.action == "resumed"
            assert mgr.last_wake_resumed is True

            # Step 2: Reuse the SAME mgr for paused VM B and interrupt before any QMP traffic.
            vm_b_qmp_cmds: list[str] = []

            @contextlib.contextmanager
            def _qmp_b_session(
                _name: str, *, timeout: float = 5.0, _cmds: list[str] = vm_b_qmp_cmds
            ) -> Iterator[Any]:
                del timeout
                _cmds.append("qmp_session")
                raise AssertionError("VM B must not open a QMP session before interrupt")
                yield  # pragma: no cover

            stop_vm_spy = MagicMock()
            stop_device_spy = MagicMock(wraps=driver.stop_device)
            monkeypatch.setattr(mgr, "qmp_session", _qmp_b_session)
            monkeypatch.setattr(
                mgr,
                "list_vms",
                lambda: [
                    {
                        "name": "macos-b",
                        "state": "paused",
                        "running": False,
                        "arch": "x86_64",
                        "profile": "macos26-x64",
                    }
                ],
            )
            monkeypatch.setattr(mgr, "stop_vm", stop_vm_spy)
            monkeypatch.setattr(driver, "stop_device", stop_device_spy)

            fired = 0
            old_trace = sys.gettrace()

            def _trace_b(
                frame: Any,
                event: str,
                _arg: Any,
                *,
                _code: Any = target_code,
                _marker: str = marker,
                _label: str = label,
            ) -> Any:
                nonlocal fired
                if event == "line" and frame.f_code is _code:
                    src_line = linecache.getline(frame.f_code.co_filename, frame.f_lineno)
                    if _marker in src_line:
                        fired += 1
                        sys.settrace(None)
                        raise KeyboardInterrupt(_label)
                return _trace_b

            try:
                sys.settrace(_trace_b)
                with pytest.raises(KeyboardInterrupt, match=label):
                    apply_topology(spec_b, paths=paths, registry=registry, dry_run=False)
            finally:
                sys.settrace(old_trace)

            assert fired == 1
            assert vm_b_qmp_cmds == []
            assert mgr.last_wake_resumed is False
            assert mgr.last_wake_started is False
            assert driver.last_boot_transition is not None
            assert driver.last_boot_transition["did_transition"] is False
            stop_device_spy.assert_not_called()
            stop_vm_spy.assert_not_called()

    def test_apply_topology_post_popen_finally_trace_interrupt_rolls_back(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """KeyboardInterrupt in start_vm/wake_vm finally after real Popen still rolls back."""
        paths = _make_paths(tmp_path)
        mgr = VmManager(paths)
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mgr)

        fake_reims = tmp_path / "reims-ctl"
        fake_reims.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        fake_reims.chmod(0o755)

        monkeypatch.setattr(
            mgr,
            "list_vms",
            lambda: [
                {
                    "name": "macos-stopped",
                    "state": "stopped",
                    "running": False,
                    "arch": "x86_64",
                    "profile": "macos26-x64",
                }
            ],
        )
        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: None)
        monkeypatch.setattr("simbox.vm.find_reims_ctl", lambda _paths: fake_reims)

        @contextlib.contextmanager
        def _no_qmp(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            raise QmpError("QMP socket not found")
            yield  # pragma: no cover

        monkeypatch.setattr(mgr, "qmp_session", _no_qmp)

        fake_kvm = tmp_path / "dev-kvm"
        fake_kvm.write_text("", encoding="utf-8")
        monkeypatch.setattr(sys, "platform", "linux")
        monkeypatch.setattr("platform.machine", lambda: "x86_64")
        monkeypatch.setattr("simbox.fabric.protocol._PROC_MEMINFO", tmp_path / "missing")
        monkeypatch.setattr(os, "sysconf", lambda _name: -1)
        monkeypatch.setattr("simbox.fabric.drivers.linux_kvm_vm._DEV_KVM", fake_kvm)
        monkeypatch.setattr(
            "simbox.fabric.drivers.linux_kvm_vm.get_engine_status",
            lambda _paths: _make_engine_status(installed=True, with_qemu=True),
        )

        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="kvm-post-popen-finally-kbint",
            devices=(
                DeviceSpec(
                    name="macos-stopped",
                    platform="macos",
                    preset="macos26-x64",
                    backend=BackendKind.LINUX_KVM_VM,
                ),
            ),
        )

        orig_popen = subprocess.Popen
        for target_code, marker, label in (
            (
                VmManager.start_vm.__code__,
                "self._active_spawn_box = None",
                "start_vm finally interrupt",
            ),
            (
                VmManager.wake_vm.__code__,
                "self._pending_start_spawn_box = None",
                "wake_vm finally interrupt",
            ),
        ):
            popen_calls = [0]

            def _counting_popen(
                *args: Any, _calls: list[int] = popen_calls, **kwargs: Any
            ) -> subprocess.Popen[str]:
                _calls[0] += 1
                return orig_popen(*args, **kwargs)

            def _list_vms(_calls: list[int] = popen_calls) -> list[dict[str, Any]]:
                started = _calls[0] > 0
                return [
                    {
                        "name": "macos-stopped",
                        "state": "running" if started else "stopped",
                        "running": started,
                        "arch": "x86_64",
                        "profile": "macos26-x64",
                    }
                ]

            stop_vm_spy = MagicMock()
            stop_device_spy = MagicMock(wraps=driver.stop_device)
            monkeypatch.setattr(mgr, "list_vms", _list_vms)
            monkeypatch.setattr("simbox.vm.subprocess.Popen", _counting_popen)
            monkeypatch.setattr(mgr, "stop_vm", stop_vm_spy)
            monkeypatch.setattr(driver, "stop_device", stop_device_spy)

            fired = 0
            old_trace = sys.gettrace()

            def _trace(
                frame: Any,
                event: str,
                _arg: Any,
                *,
                _code: Any = target_code,
                _marker: str = marker,
                _label: str = label,
                _calls: list[int] = popen_calls,
            ) -> Any:
                nonlocal fired
                if event == "line" and frame.f_code is _code and _calls[0] > 0:
                    src_line = linecache.getline(frame.f_code.co_filename, frame.f_lineno)
                    if _marker in src_line:
                        fired += 1
                        sys.settrace(None)
                        raise KeyboardInterrupt(_label)
                return _trace

            try:
                sys.settrace(_trace)
                with pytest.raises(KeyboardInterrupt, match=label):
                    apply_topology(spec, paths=paths, registry=registry, dry_run=False)
            finally:
                sys.settrace(old_trace)

            assert fired == 1
            assert popen_calls[0] == 1
            assert mgr.last_wake_started is True
            assert mgr._last_start_invoked is True
            assert driver.last_boot_transition is not None
            assert driver.last_boot_transition["did_transition"] is True
            stop_device_spy.assert_called_once()
            stop_vm_spy.assert_called_once()

    def test_wake_vm_class_level_monkeypatch_run_cmd_and_start_vm_tracks_started(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Class-level monkeypatches of VmManager._run_cmd and start_vm set last_wake_started."""
        paths = _make_paths(tmp_path)
        fake_reims = tmp_path / "reims-ctl"
        fake_reims.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

        @contextlib.contextmanager
        def _no_qmp(_name: str, *, timeout: float = 5.0) -> Iterator[Any]:
            raise QmpError("QMP socket not found")
            yield  # pragma: no cover

        monkeypatch.setattr("simbox.vm.resolve_live_vm_pid", lambda _vm_dir: None)
        monkeypatch.setattr("simbox.vm.find_reims_ctl", lambda _paths: fake_reims)

        # Case 1: class-level monkeypatch of VmManager._run_cmd
        with monkeypatch.context() as mp:
            run_cmd_calls: list[list[str]] = []

            def _fake_class_run_cmd(
                _self: VmManager,
                argv: list[str],
                *,
                timeout: float | None = 120.0,
                action: str,
                check: bool = True,
            ) -> subprocess.CompletedProcess[str]:
                del timeout, action, check
                run_cmd_calls.append(list(argv))
                return subprocess.CompletedProcess(argv, 0, "started\n", "")

            mp.setattr(VmManager, "_run_cmd", _fake_class_run_cmd)
            mgr1 = VmManager(paths)
            mp.setattr(mgr1, "qmp_session", _no_qmp)

            res1 = mgr1.wake_vm("macos-stopped", headless=True, allow_start=True)
            assert res1.action == "started"
            assert len(run_cmd_calls) == 1
            assert mgr1._last_start_invoked is True
            assert mgr1.last_wake_started is True

        # Case 2: class-level monkeypatch of VmManager.start_vm
        with monkeypatch.context() as mp:
            start_vm_calls: list[str] = []

            def _fake_class_start_vm(
                _self: VmManager,
                name: str,
                *,
                headless: bool = False,
                pin: bool = False,
                timeout: float = 120.0,
            ) -> str:
                del headless, pin, timeout
                start_vm_calls.append(name)
                return "started\n"

            mp.setattr(VmManager, "start_vm", _fake_class_start_vm)
            mgr2 = VmManager(paths)
            mp.setattr(mgr2, "qmp_session", _no_qmp)

            res2 = mgr2.wake_vm("macos-stopped", headless=True, allow_start=True)
            assert res2.action == "started"
            assert start_vm_calls == ["macos-stopped"]
            assert mgr2.last_wake_started is True

    def test_ensure_device_rejects_conflicting_registered_vm_profile(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        mock_mgr = MagicMock()
        # 1. Conflict detected via profile field returned by list_vms() (same x86_64 arch!).
        mock_mgr.list_vms.return_value = [
            {
                "name": "macos-x64",
                "state": "stopped",
                "running": False,
                "arch": "x86_64",
                "profile": "macos26-x64",
            }
        ]
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mock_mgr)
        res_conflict = driver.ensure_device(
            DeviceSpec(name="macos-x64", platform="macos", preset="macos27-x64-hybrid")
        )
        assert res_conflict.ok is False
        assert res_conflict.data["conflict"] is True
        assert res_conflict.data["conflict_field"] == "preset"
        assert res_conflict.data["actual_profile"] == "macos26-x64"
        assert res_conflict.data["expected_profile"] == "macos27-x64-hybrid"
        assert "macos26-x64" in res_conflict.detail
        assert "macos27-x64-hybrid" in res_conflict.detail
        mock_mgr.create_vm.assert_not_called()

        # 2. Conflict also detected via registered VmRecord when list_vms omits profile.
        register_vm(
            paths,
            VmRecord(
                name="macos-reg-only",
                profile="macos26-x64",
                arch="x86_64",
                ssh_port=2223,
            ),
        )
        mock_mgr.list_vms.return_value = [
            {"name": "macos-reg-only", "state": "stopped", "running": False, "arch": "x86_64"}
        ]
        res_reg_conflict = driver.ensure_device(
            DeviceSpec(name="macos-reg-only", platform="macos", preset="macos27-x64-hybrid")
        )
        assert res_reg_conflict.ok is False
        assert res_reg_conflict.data["conflict"] is True
        assert res_reg_conflict.data["conflict_field"] == "preset"
        assert res_reg_conflict.data["actual_profile"] == "macos26-x64"
        assert res_reg_conflict.data["expected_profile"] == "macos27-x64-hybrid"
        assert "macos26-x64" in res_reg_conflict.detail
        assert "macos27-x64-hybrid" in res_reg_conflict.detail
        mock_mgr.create_vm.assert_not_called()

    def test_guest_ssh_bridge_missing_vs_registered(self, tmp_path: Path) -> None:
        paths = _make_paths(tmp_path)
        driver = LinuxKvmVmDriver(paths=paths)

        app_path = tmp_path / "Demo.app"
        shot_path = tmp_path / "guest-shot.png"

        # Without explicit guest_simulator, never targets blind "booted"
        no_target_install = driver.install_app("macos-unreg", app_path)
        assert no_target_install.ok is False
        assert "simbox iphone" in no_target_install.detail
        assert no_target_install.data["requires_guest_simulator_target"] is True

        no_target_launch = driver.launch_app("macos-unreg", "com.example.demo")
        assert no_target_launch.ok is False
        assert "simbox iphone" in no_target_launch.detail
        assert no_target_launch.data["requires_guest_simulator_target"] is True

        no_target_shot = driver.screenshot("macos-unreg", shot_path)
        assert no_target_shot.ok is False
        assert "simbox iphone" in no_target_shot.detail
        assert no_target_shot.data["requires_guest_simulator_target"] is True

        # Passing literal "booted" as guest_simulator is explicitly rejected
        with pytest.raises(FabricError, match="booted"):
            driver.install_app("macos-unreg", app_path, guest_simulator="booted")

        # With explicit guest_simulator but no registered VM SSH record, returns actionable failure
        res_install = driver.install_app("macos-unreg", app_path, guest_simulator="iPhone-18-Pro")
        assert res_install.ok is False
        assert "SSH bridge" in res_install.detail
        assert res_install.data["requires_guest_ssh_bridge"] is True

        res_launch = driver.launch_app(
            "macos-unreg", "com.example.demo", guest_simulator="iPhone-18-Pro"
        )
        assert res_launch.ok is False
        assert "SSH bridge" in res_launch.detail

        res_shot = driver.screenshot("macos-unreg", shot_path, guest_simulator="iPhone-18-Pro")
        assert res_shot.ok is False
        assert "SSH bridge" in res_shot.detail

        # With registered VM SSH record + explicit guest_simulator, delegates through IphoneBridge
        register_vm(
            paths,
            VmRecord(
                name="macos-ssh",
                profile="macos26-x64",
                arch="x86_64",
                ssh_port=2222,
                ssh_user="simbox",
            ),
        )
        mock_bridge = MagicMock()
        mock_bridge.install_app.return_value = "Installed Demo.app"
        mock_bridge.launch_app.return_value = "Launched com.example.demo"
        mock_bridge.screenshot.return_value = shot_path

        driver_with_bridge = LinuxKvmVmDriver(
            paths=paths,
            bridge_factory=lambda _rec: mock_bridge,
        )

        # Even with a registered bridge, omitting guest_simulator does NOT target "booted"
        assert driver_with_bridge.install_app("macos-ssh", app_path).ok is False
        mock_bridge.install_app.assert_not_called()

        ok_install = driver_with_bridge.install_app(
            "macos-ssh", app_path, timeout=100.0, guest_simulator="iPhone-18-Pro"
        )
        assert ok_install.ok is True
        assert ok_install.artifacts == (str(app_path),)
        mock_bridge.install_app.assert_called_once_with("iPhone-18-Pro", app_path, timeout=100.0)

        ok_launch = driver_with_bridge.launch_app(
            "macos-ssh",
            "com.example.demo",
            args=("--ui-test",),
            timeout=50.0,
            guest_simulator="iPhone-18-Pro",
        )
        assert ok_launch.ok is True
        mock_bridge.launch_app.assert_called_once_with(
            "iPhone-18-Pro", "com.example.demo", args=("--ui-test",), timeout=50.0
        )

        ok_shot = driver_with_bridge.screenshot(
            "macos-ssh", shot_path, timeout=25.0, guest_simulator="iPhone-18-Pro"
        )
        assert ok_shot.ok is True
        assert ok_shot.artifacts == (str(shot_path),)
        mock_bridge.screenshot.assert_called_once_with("iPhone-18-Pro", shot_path, timeout=25.0)

        # Invalid inputs still raise FabricError upfront
        with pytest.raises(FabricError):
            driver_with_bridge.install_app("macos-ssh", Path("bad\x00.app"))
        with pytest.raises(FabricError):
            driver_with_bridge.boot_device("../escape")

        # list_devices translates VmError into FabricError
        bad_mgr = MagicMock()
        bad_mgr.list_vms.side_effect = VmError("reims-ctl missing")
        bad_driver = LinuxKvmVmDriver(paths=paths, vm_manager=bad_mgr)
        with pytest.raises(FabricError, match="Failed to list KVM VMs"):
            bad_driver.list_devices()

    def test_ensure_device_rejects_runtime_preset_conflict(self, tmp_path: Path) -> None:
        """Explicit DeviceSpec.runtime must match the resolved VM profile preset."""
        paths = _make_paths(tmp_path)
        mock_mgr = MagicMock()
        mock_mgr.list_vms.return_value = []
        mock_mgr.create_vm.return_value = VmRecord(
            name="macos-ok",
            profile="macos26-x64",
            arch="x86_64",
            ssh_port=2223,
        )
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mock_mgr)

        # Conflicting runtime vs preset fails fast with FabricError (both live and dry_run).
        with pytest.raises(FabricError, match="conflicts with macOS VM profile preset"):
            driver.ensure_device(
                DeviceSpec(
                    name="macos-bad",
                    platform="macos",
                    preset="macos26-x64",
                    runtime="macos27-arm64",
                )
            )
        with pytest.raises(FabricError, match="conflicts with macOS VM profile preset"):
            driver.ensure_device(
                DeviceSpec(
                    name="macos-bad",
                    platform="macos",
                    preset="macos26-x64",
                    runtime="macos27-arm64",
                ),
                dry_run=True,
            )
        with pytest.raises(FabricError, match="conflicts with macOS VM profile preset"):
            driver.ensure_device(
                DeviceSpec(
                    name="macos-bad-arm",
                    platform="macos",
                    preset="macos27-arm64",
                    runtime="macos26-x64",
                )
            )
        with pytest.raises(FabricError, match="conflicts with macOS VM profile preset"):
            driver.ensure_device(
                DeviceSpec(
                    name="macos-bad-hybrid",
                    platform="macos",
                    preset="macos27-x64-hybrid",
                    runtime="macos27-arm64",
                )
            )
        mock_mgr.list_vms.assert_not_called()
        mock_mgr.create_vm.assert_not_called()

        # Matching runtime or omitted runtime succeeds normally.
        ok_match = driver.ensure_device(
            DeviceSpec(
                name="macos-ok",
                platform="macos",
                preset="macos26-x64",
                runtime="macos26-x64",
            )
        )
        assert ok_match.ok is True
        assert ok_match.data["created"] is True
        mock_mgr.create_vm.assert_called_once_with("macos-ok", "macos26-x64")

        ok_ver = driver.ensure_device(
            DeviceSpec(
                name="macos-ok-ver",
                platform="macos",
                preset="macos26-x64",
                runtime="macOS 26.6",
            ),
            dry_run=True,
        )
        assert ok_ver.ok is True

        ok_preset_only = driver.ensure_device(
            DeviceSpec(name="macos-preset-only", platform="macos", preset="macos27-arm64"),
            dry_run=True,
        )
        assert ok_preset_only.ok is True

    def test_missing_engine_vm_fails_closed_in_ensure_and_boot(self, tmp_path: Path) -> None:
        """Registration-only missing VMs must fail closed in ensure_device() and boot_device()."""
        paths = _make_paths(tmp_path)
        mock_mgr = MagicMock()
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mock_mgr)

        for entry in (
            {
                "name": "macos-ghost",
                "state": "missing",
                "running": False,
                "present_in_reims": False,
                "registered": True,
                "profile": "macos26-x64",
                "arch": "x86_64",
            },
            {
                "name": "macos-ghost",
                "state": "stopped",
                "running": False,
                "present_in_reims": False,
                "registered": True,
                "profile": "macos26-x64",
                "arch": "x86_64",
            },
        ):
            mock_mgr.reset_mock()
            mock_mgr.list_vms.return_value = [entry]

            res_ensure = driver.ensure_device(
                DeviceSpec(name="macos-ghost", platform="macos", preset="macos26-x64")
            )
            assert res_ensure.ok is False
            assert res_ensure.data["created"] is False
            assert res_ensure.data["missing_in_engine"] is True
            assert res_ensure.data["present_in_reims"] is False
            assert res_ensure.data["prior_state"] == "missing"
            assert res_ensure.data["state"] == "missing"
            assert "reims-ctl" in res_ensure.detail
            mock_mgr.create_vm.assert_not_called()

            res_boot = driver.boot_device("macos-ghost", preset="macos26-x64")
            assert res_boot.ok is False
            assert res_boot.data["missing_in_engine"] is True
            assert res_boot.data["present_in_reims"] is False
            assert res_boot.data["lifecycle_transition"] == "noop"
            assert res_boot.data["prior_state"] == "missing"
            assert res_boot.data["partial_boot"] is False
            assert res_boot.data["created_vm"] is False
            assert "reims-ctl" in res_boot.detail
            assert driver.last_boot_transition == {
                "device": "macos-ghost",
                "prior_state": "missing",
                "did_transition": False,
                "cleanup_attempted": False,
                "cleanup_succeeded": None,
            }
            mock_mgr.create_vm.assert_not_called()
            mock_mgr.wake_vm.assert_not_called()
            mock_mgr.query_vm_status_qmp.assert_not_called()

        # Present VM in reims-ctl still reuses normally.
        mock_mgr.reset_mock()
        mock_mgr.list_vms.return_value = [
            {
                "name": "macos-real",
                "state": "stopped",
                "running": False,
                "present_in_reims": True,
                "registered": True,
                "profile": "macos26-x64",
                "arch": "x86_64",
            }
        ]
        res_ok = driver.ensure_device(
            DeviceSpec(name="macos-real", platform="macos", preset="macos26-x64")
        )
        assert res_ok.ok is True
        assert res_ok.data["created"] is False
        mock_mgr.create_vm.assert_not_called()

    def test_ensure_device_normalizes_reims_engine_profiles(self, tmp_path: Path) -> None:
        """Unregistered engine profiles (q35-x86_64, vmapple-arm64) normalize before matching."""
        paths = _make_paths(tmp_path)
        mock_mgr = MagicMock()
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mock_mgr)

        # 1. q35-x86_64 normalizes to macos26-x64 and reuses cleanly.
        mock_mgr.list_vms.return_value = [
            {
                "name": "macos-unreg-x64",
                "state": "stopped",
                "running": False,
                "present_in_reims": True,
                "registered": False,
                "profile": "q35-x86_64",
                "arch": "x86_64",
            }
        ]
        res_q35_ok = driver.ensure_device(
            DeviceSpec(name="macos-unreg-x64", platform="macos", preset="macos26-x64")
        )
        assert res_q35_ok.ok is True
        assert res_q35_ok.data["created"] is False
        mock_mgr.create_vm.assert_not_called()

        # 2. vmapple-arm64 normalizes to macos27-arm64 and reuses cleanly.
        mock_mgr.list_vms.return_value = [
            {
                "name": "macos-unreg-arm",
                "state": "stopped",
                "running": False,
                "present_in_reims": True,
                "registered": False,
                "profile": "vmapple-arm64",
                "arch": "arm64",
            }
        ]
        res_vmapple_ok = driver.ensure_device(
            DeviceSpec(name="macos-unreg-arm", platform="macos", preset="macos27-arm64")
        )
        assert res_vmapple_ok.ok is True
        assert res_vmapple_ok.data["created"] is False
        mock_mgr.create_vm.assert_not_called()

        # 3. q35-x86_64 still rejects genuinely different presets (including same-arch hybrid).
        mock_mgr.list_vms.return_value = [
            {
                "name": "macos-unreg-x64",
                "state": "stopped",
                "running": False,
                "present_in_reims": True,
                "registered": False,
                "profile": "q35-x86_64",
                "arch": "x86_64",
            }
        ]
        res_q35_conflict = driver.ensure_device(
            DeviceSpec(name="macos-unreg-x64", platform="macos", preset="macos27-x64-hybrid")
        )
        assert res_q35_conflict.ok is False
        assert res_q35_conflict.data["conflict"] is True
        assert res_q35_conflict.data["actual_profile"] == "macos26-x64"
        assert res_q35_conflict.data["raw_profile"] == "q35-x86_64"
        assert res_q35_conflict.data["expected_profile"] == "macos27-x64-hybrid"
        mock_mgr.create_vm.assert_not_called()

    @pytest.mark.usefixtures("python_sigint_handler")
    @pytest.mark.parametrize("interrupt", [False, True])
    def test_cont_object_delivered_before_newline(self, tmp_path: Path, interrupt: bool) -> None:
        import signal
        import threading

        client = QmpClient(tmp_path / "qmp.sock")
        sock = MagicMock()
        client._sock = sock

        def send(data: memoryview) -> int:
            if bytes(data) == b"\n":
                raise BrokenPipeError
            if interrupt:
                signal.pthread_kill(threading.get_ident(), signal.SIGINT)
            return len(data) - 1

        sock.send.side_effect = send
        with pytest.raises(KeyboardInterrupt if interrupt else QmpError):
            client.resume()
        assert client.last_resume_sent
        assert client.connected is False

    def test_qmp_partial_cont_send_keeps_last_resume_sent_false(self, tmp_path: Path) -> None:
        """A partial QMP 'cont' write followed by send error/EOF never marks last_resume_sent."""

        class _PartialErrorSock:
            def __init__(self, *, eof_second: bool = False) -> None:
                self._calls = 0
                self._eof_second = eof_second
                self.closed = False

            def settimeout(self, _timeout: float) -> None:
                pass

            def send(self, data: memoryview) -> int:
                self._calls += 1
                if self._calls == 1:
                    assert bytes(data[:1]) == b"{"
                    return 1
                if self._eof_second:
                    return 0
                raise OSError(errno.EPIPE, "Broken pipe")

            def close(self) -> None:
                self.closed = True

        # 1. Partial '{' write then OSError -> last_resume_sent remains False.
        qmp_err = QmpClient(tmp_path / "qmp-err.sock", timeout=5.0)
        qmp_err._sock = _PartialErrorSock(eof_second=False)  # type: ignore[assignment]
        with pytest.raises(QmpError, match="Failed writing to QMP socket"):
            qmp_err.resume()
        assert qmp_err.last_resume_sent is False

        # 2. Partial '{' write then EOF (0 bytes) -> last_resume_sent remains False.
        qmp_eof = QmpClient(tmp_path / "qmp-eof.sock", timeout=5.0)
        qmp_eof._sock = _PartialErrorSock(eof_second=True)  # type: ignore[assignment]
        with pytest.raises(QmpError, match="Unexpected EOF writing to QMP socket"):
            qmp_eof.resume()
        assert qmp_eof.last_resume_sent is False

        # 3. Multi-chunk complete write -> last_resume_sent becomes True.
        class _ChunkedSuccessSock:
            def __init__(self) -> None:
                self._sent_chunks: list[bytes] = []
                self._resp = b'{"return": {}}\n'

            def settimeout(self, _timeout: float) -> None:
                pass

            def send(self, data: memoryview) -> int:
                take = min(4, len(data))
                self._sent_chunks.append(bytes(data[:take]))
                return take

            def recv(self, _size: int) -> bytes:
                out = self._resp
                self._resp = b""
                return out

            def close(self) -> None:
                pass

        qmp_ok = QmpClient(tmp_path / "qmp-ok.sock", timeout=5.0)
        sock_ok = _ChunkedSuccessSock()
        qmp_ok._sock = sock_ok  # type: ignore[assignment]
        qmp_ok.resume()
        assert b"".join(sock_ok._sent_chunks) == b'{"execute": "cont"}\n'
        assert qmp_ok.last_resume_sent is True

        # 4. Explicit setter override remains intact.
        qmp_ok.last_resume_sent = False
        assert qmp_ok.last_resume_sent is False
        qmp_ok.last_resume_sent = True
        assert qmp_ok.last_resume_sent is True

    def test_boot_device_checks_hybrid_build_before_wake_on_absent_and_existing_vm(
        self, tmp_path: Path
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        mock_mgr = MagicMock()
        driver = LinuxKvmVmDriver(paths=paths, vm_manager=mock_mgr)

        # Case 1: Absent hybrid VM passes macos=27.2.1 to create_vm and refuses wake on mismatch.
        mock_mgr.list_vms.side_effect = [
            [],
            [
                {
                    "name": "hybrid-vm",
                    "state": "stopped",
                    "profile": "macos27-x64-hybrid",
                    "reims": {"macos_build": "25A999", "macos_version": "26.0"},
                }
            ],
        ]
        res_absent = driver.boot_device("hybrid-vm", preset="macos27-x64-hybrid")
        assert res_absent.ok is False
        assert res_absent.data["conflict_field"] == "runtime"
        mock_mgr.create_vm.assert_called_once_with(
            "hybrid-vm", "macos27-x64-hybrid", macos="27.2.1"
        )
        mock_mgr.wake_vm.assert_not_called()

        # Case 2: Existing stopped hybrid VM refuses wake when engine build mismatches.
        mock_mgr.reset_mock()
        mock_mgr.list_vms.side_effect = None
        mock_mgr.list_vms.return_value = [
            {
                "name": "hybrid-vm",
                "state": "stopped",
                "profile": "macos27-x64-hybrid",
                "reims": {"macos_build": "25A999", "macos_version": "26.0"},
            }
        ]
        res_existing = driver.boot_device("hybrid-vm")
        assert res_existing.ok is False
        assert res_existing.data["conflict_field"] == "runtime"
        mock_mgr.wake_vm.assert_not_called()


@pytest.mark.parametrize("adapter", ["name", "dynamic", "stock"])
def test_known_uuid_never_falls_back_to_an_unverified_name(tmp_path: Path, adapter: str) -> None:
    """CR R68 / bound-start: A known UUID refuses name-only adapters, reads start_device once,
    and refuses stock NativeSimulatorClient entries with vanished/unverified folders."""
    from dataclasses import replace
    from unittest.mock import PropertyMock, patch

    paths = _make_paths(tmp_path)
    uid = "11111111-aaaa-4bbb-8ccc-111111111111"
    stopped = replace(
        _make_x86sim_device("phone", state="off"), id=uid, path=str(tmp_path / "gone")
    )
    client: Any = NativeSimulatorClient(paths=paths) if adapter == "stock" else MagicMock()
    client.list_devices = MagicMock(return_value=[stopped])
    client._run = MagicMock(side_effect=AssertionError("wrong target"))
    if adapter == "name":
        client.start_device = MagicMock(side_effect=AssertionError("unbound name"))
    elif adapter == "dynamic":

        def bound(name: str, *, expected_uuid: str) -> NativeBootResult:
            assert expected_uuid == uid
            client.list_devices.return_value = [replace(stopped, state="running", home=True)]
            return NativeBootResult(name, 1.0, True, "Running", device_uuid=expected_uuid)

        descriptor = PropertyMock(side_effect=[bound, AssertionError("method read twice")])
        type(client).start_device = descriptor
    driver = LinuxX86SimDriver(paths=paths, client=client)
    with patch("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", return_value=True):
        result = driver.boot_device("phone")
    assert result.ok is (adapter == "dynamic")
    client._run.assert_not_called()
    if adapter == "name":
        client.start_device.assert_not_called()
    if adapter != "dynamic":
        assert driver.last_boot_transition is not None
        assert not driver.last_boot_transition["did_transition"]


@pytest.mark.parametrize("mode", ["fault", "mismatch", "gone", "interrupt", "stable"])
def test_round68_durable_pre_thaw_guard_survives_faults_and_early_exits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """CR R68 #1 & #4: Establish durable fallback protection before thaw_device can retire
    phone.json so I/O faults preserve phone.json and mismatch/gone/interrupt keep retry guarded."""
    import errno as _errno
    from dataclasses import replace

    import simbox.fabric.drivers.linux_x86sim as linux_mod
    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import FrozenDeviceRecord

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = _make_paths(tmp_path)
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    def _mk_folder(uid: str, slug: str) -> X86SimDevice:
        folder = tmp_path / f"device-a64-{slug}"
        folder.mkdir()
        (folder / "data").mkdir()
        (folder / "sim.env").write_text(f"SIMULATOR_UDID={uid}\n", encoding="utf-8")
        return replace(
            _make_x86sim_device("phone", state="off", home=False),
            id=folder.name,
            path=str(folder),
        )

    dev_a = _mk_folder(udid_a, "alpha")
    dev_b = _mk_folder(udid_b, "beta")
    current: list[X86SimDevice] = [dev_a]
    effects: list[str] = []
    client = NativeSimulatorClient(paths=paths)

    def _run(args: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        if args[0] == "start":
            effects.append(args[1])
            current[0] = replace(current[0], state="running", home=True)
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr(client, "_run", _run)
    monkeypatch.setattr(client, "list_devices", lambda **_kw: list(current))
    monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: True)
    monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: None)

    turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
    rec = FrozenDeviceRecord(
        device="phone",
        method="sigstop",
        frozen_at="2026-12-14T00:00:00Z",
        pids=((4242, 123),),
        device_uuid=udid_a,
    )
    (paths.native_freeze_dir / "phone.json").write_text(json.dumps(rec.to_dict()), encoding="utf-8")
    driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)

    with monkeypatch.context() as mp:
        if mode == "fault":
            mp.setattr(
                linux_mod,
                "atomic_write_json",
                lambda *_a, **_kw: (_ for _ in ()).throw(OSError(_errno.EIO, "guard write")),
            )
        orig_thaw = turbo.thaw_device

        def _wrapped_thaw(*args: Any, **kwargs: Any) -> dict[str, Any]:
            out = orig_thaw(*args, **kwargs)
            if mode == "interrupt":
                raise KeyboardInterrupt
            if mode == "gone":
                current.clear()
            elif mode == "mismatch":
                current[:] = [dev_b]
            return out

        mp.setattr(turbo, "thaw_device", _wrapped_thaw)
        if mode == "interrupt":
            with pytest.raises(KeyboardInterrupt):
                driver.boot_device("phone")
        else:
            first = driver.boot_device("phone")
            assert first.ok is False

    assert effects == []
    if mode == "fault":
        assert (paths.native_freeze_dir / "phone.json").exists()
    else:
        assert driver._fallback_refusal_guard_path("phone").exists()

    current[:] = [replace(dev_a, state="running", home=True)] if mode == "stable" else [dev_b]
    retry = driver.boot_device("phone")
    assert effects == []
    assert retry.ok is (mode == "stable")


@pytest.mark.parametrize("mode", ["clean", "same", "other"])
def test_round68_guard_clear_preserves_newer_generation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """CR R68 #5: _clear_fallback_refusal_guard acquires the freeze lock and retires only the
    exact guard generation observed by this boot, even if a newer guard shares the same UUID."""
    from dataclasses import replace

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = _make_paths(tmp_path)
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    dev_a = replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_a)
    client = MagicMock()
    client.supports_exclusive_uuid_start = True
    client.list_devices.return_value = [replace(dev_a, state="Stopped", home=False)]

    def _start_uuid(uid: str) -> NativeBootResult:
        assert uid == udid_a
        client.list_devices.return_value = [dev_a]
        return NativeBootResult("phone", 1.0, True, "Running", device_uuid=uid)

    client.start_device_by_uuid = MagicMock(side_effect=_start_uuid)
    monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: True)
    driver = LinuxX86SimDriver(paths=paths, client=client)
    driver._record_fallback_refusal_guard("phone", udid_a)
    guard = driver._fallback_refusal_guard_path("phone")

    orig_verify = driver._verify_post_start_identity

    def _verify_and_publish(*args: Any, **kwargs: Any) -> Any:
        out = orig_verify(*args, **kwargs)
        if mode != "clean":
            with driver._turbo_freeze_lock():
                driver._record_fallback_refusal_guard(
                    "phone", udid_b if mode == "other" else udid_a
                )
            assert guard.exists()
        return out

    monkeypatch.setattr(driver, "_verify_post_start_identity", _verify_and_publish)
    res = driver.boot_device("phone")
    assert res.ok is True
    assert guard.exists() is (mode != "clean")


@pytest.mark.parametrize("bound", [True, False])
@pytest.mark.parametrize("mode", ["cold", "settling", "ready"])
def test_round68_legacy_fallback_requires_record_uuid_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bound: bool, mode: str
) -> None:
    """CR R68 #2: Zero-resume fallback authorizes exclusive UUID start only from freeze-record
    or guard UUID evidence, never from mutable display-name inventory."""
    from dataclasses import replace

    from simbox.turbo import pool as turbo_pool
    from simbox.turbo.freeze import FrozenDeviceRecord

    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = _make_paths(tmp_path)
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    dev_b = replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_b)
    client = MagicMock()
    client.supports_exclusive_uuid_start = True
    client.list_devices.return_value = [
        replace(dev_b, state="Stopped" if mode == "cold" else "Running", home=mode == "ready")
    ]

    def _start_uuid(uid: str) -> NativeBootResult:
        client.list_devices.return_value = [dev_b]
        return NativeBootResult("phone", 1.0, True, "Running", device_uuid=uid)

    client.start_device_by_uuid = MagicMock(side_effect=_start_uuid)
    monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: None)
    monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: True)
    rec = FrozenDeviceRecord(
        device="phone",
        method="sigstop",
        frozen_at="2026-12-14T00:00:00Z",
        pids=((4242, 123),),
        device_uuid=udid_b if bound else None,
    )
    (paths.native_freeze_dir / "phone.json").write_text(json.dumps(rec.to_dict()), encoding="utf-8")
    turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
    driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)

    res = driver.boot_device("phone")
    if mode == "ready":
        assert res.ok is True and not client.start_device_by_uuid.called
    elif bound:
        assert res.ok is True and client.start_device_by_uuid.call_args.args == (udid_b,)
    else:
        assert res.ok is False and not client.start_device_by_uuid.called


@pytest.mark.parametrize(
    "mode", ["steady", "empty", "other", "dup_name", "dup_uuid", "stopped", "hung", "no_home"]
)
def test_round68_final_post_thaw_recheck_enforces_readiness_and_uniqueness(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """CR R68 #3 & reply 4920268978: Final post-thaw inventory must confirm one unique,
    running, non-hung device at home and cannot skip validation on empty inventory."""
    from dataclasses import replace

    from simbox.turbo import pool as turbo_pool

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = _make_paths(tmp_path)
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    dev_a = replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_a)
    client = MagicMock()
    client.list_devices.return_value = [dev_a]
    turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
    monkeypatch.setenv("SIMBOX_CGROUP_FREEZE_EXCLUSIVE", "1")
    monkeypatch.setattr(
        turbo, "ps", lambda *_a, **_kw: {"udid": udid_a, "processes": [{"linux_pid": 4242}]}
    )
    monkeypatch.setattr(turbo_pool, "_discover_device_pids", lambda *_a, **_kw: [(4242, 123)])
    cg_file = tmp_path / "cgroup.freeze"
    cg_file.write_text("0\n", encoding="utf-8")
    monkeypatch.setattr(
        turbo_pool, "_find_dedicated_cgroup_freeze_file", lambda *_a, **_kw: cg_file
    )
    monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", lambda *_a, **_kw: (10, 20))
    monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: True)

    turbo.freeze_device("phone")
    driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
    orig_rem = driver._remaining_freezes_after_thaw

    def _mutate_before_recheck(*args: Any, **kwargs: Any) -> Any:
        out = orig_rem(*args, **kwargs)
        inv_map = {
            "steady": [dev_a],
            "empty": [],
            "other": [replace(dev_a, id=udid_b)],
            "dup_name": [dev_a, replace(dev_a, id=udid_b)],
            "dup_uuid": [dev_a, replace(dev_a, name="other")],
            "stopped": [replace(dev_a, state="Stopped", home=False)],
            "hung": [replace(dev_a, hung=True)],
            "no_home": [replace(dev_a, home=False)],
        }
        client.list_devices.return_value = inv_map[mode]
        return out

    monkeypatch.setattr(driver, "_remaining_freezes_after_thaw", _mutate_before_recheck)
    res = driver.boot_device("phone")
    assert res.ok is (mode == "steady")
    if mode in {"empty", "other", "dup_name", "dup_uuid"}:
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition.get("rollback_unauthorized") is True
        assert driver.last_boot_transition.get("did_transition") is False


@pytest.mark.parametrize(
    "mode",
    [
        "invalid_path",
        "invalid_id",
        "empty_env",
        "bad_env",
        "no_env",
        "first_boot",
        "created_no_env",
        "created_after",
        "created_flip",
        "conflict",
    ],
)
def test_round68_existing_and_created_folder_parity_and_first_boot_flip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """F1/F1b: Apply identical folder/sim.env validation to existing and created stock folders,
    withhold rollback when first boot has no UUID, and reject start-result vs inventory flips."""
    from dataclasses import replace

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = _make_paths(tmp_path)
    created = mode.startswith("created")

    def _mk(uid: str, name: str, slug: str) -> X86SimDevice:
        folder = tmp_path / f"device-a64-{slug}"
        folder.mkdir()
        (folder / "data").mkdir()
        (folder / "sim.env").write_text(f"SIMULATOR_UDID={uid}\n", encoding="utf-8")
        return replace(
            _make_x86sim_device(name, state="off", home=False),
            id=folder.name,
            path=str(folder),
        )

    alpha = _mk(udid_a, "phone", "alpha")
    beta = _mk(udid_b, "tablet", "beta")
    env_file = Path(alpha.path) / "sim.env"
    if mode == "invalid_path":
        alpha = replace(alpha, path=str(tmp_path / "missing" / alpha.id))
    elif mode == "invalid_id":
        alpha = replace(alpha, id="device-a64-wrong")
    elif mode == "conflict":
        alpha = replace(alpha, id=udid_b)
    elif mode in {"no_env", "first_boot", "created_no_env", "created_after", "created_flip"}:
        env_file.unlink()
    elif mode == "bad_env":
        env_file.write_text("SIMULATOR_UDID=bad\n", encoding="utf-8")
    elif mode == "empty_env":
        env_file.write_bytes(b"")

    current: list[X86SimDevice] = [beta] if created else [alpha, beta]
    selectors: list[str] = []
    effects: list[str] = []
    client = NativeSimulatorClient(paths=paths)

    def _run(args: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
        out = ""
        if args[:2] == ["device", "create"]:
            current.insert(0, alpha)
            out = f"{alpha.path}\n"
        elif args[0] == "start":
            selectors.append(args[1])
            target = next(x for x in current if args[1] in (x.name, x.path, x.id))
            effects.append(target.id)
            if mode in {"first_boot", "created_after", "created_flip"}:
                env_file.write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")
            current[:] = [
                replace(x, state="running", home=True) if x.id == target.id else x for x in current
            ]
        elif "wait" in args:
            selectors.append(args[1])
        return subprocess.CompletedProcess(args, 0, out, "")

    monkeypatch.setattr(client, "_run", _run)
    monkeypatch.setattr(client, "list_devices", lambda **_kw: list(current))
    monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: True)
    if mode == "created_flip":
        orig_start = client.start_device

        def _flip_after_start(*args: Any, **kwargs: Any) -> NativeBootResult:
            res = orig_start(*args, **kwargs)
            assert res.device_uuid == udid_a
            current.pop()
            env_file.write_text(f"SIMULATOR_UDID={udid_b}\n", encoding="utf-8")
            return res

        monkeypatch.setattr(client, "start_device", _flip_after_start)

    driver = LinuxX86SimDriver(paths=paths, client=client)
    res = driver.boot_device("phone", preset="iphone18-pro" if created else None)
    if mode in {"first_boot", "created_after"}:
        assert res.ok is True and selectors == [alpha.path, alpha.path]
    elif mode in {"no_env", "created_no_env"}:
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition.get("did_transition") is False
        assert driver.last_boot_transition.get("rollback_unauthorized") is True
    elif mode == "created_flip":
        assert res.ok is False and beta.id not in effects
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition.get("rollback_unauthorized") is True
    else:
        assert res.ok is False and effects == []


@pytest.mark.parametrize(
    "case",
    [
        "inferred_blocks_b",
        "inferred_recovers_a",
        "damaged_guard",
        "null_uuid_guard",
        "guarded_recheck_empty",
        "stale_publish_keeps_newer",
        "failed_thaw_keeps_newer_guard",
        "in_place_settle_home",
        "in_place_settle_not_home",
    ],
)
def test_round69_refusal_guard_constraints_lock_serialization_and_in_place_settle_swap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    """CR R69 F1b / reply 4920799459 / Body e007e242, 29f02d9b, c68408c0 & extra70:
    - Legacy zero-resume thaw persists inventory-inferred UUID A as a comparison constraint
      (start_authorized=False), refusing ready B on retry while recovering ready A.
    - Damaged guards and null-UUID guards fail closed without modifying the guard or starting B.
    - Guarded already_running rechecks live identity & readiness inside .freeze.lock.
    - Guard publication and failed-thaw cleanup revalidate phone.json inside .freeze.lock.
    - In-place sim.env rewrite before settling refuses dispatch for both home=True and False."""
    from dataclasses import replace

    from simbox.turbo import pool as turbo_pool

    monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: True)
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = _make_paths(tmp_path / case)
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

    if case in {"in_place_settle_home", "in_place_settle_not_home"}:
        folder = tmp_path / f"device-a64-{case}"
        folder.mkdir()
        (folder / "data").mkdir()
        env = folder / "sim.env"
        env.write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")
        client = MagicMock(spec=NativeSimulatorClient)
        running = replace(
            _make_x86sim_device(
                "phone",
                state="Running",
                home=(case == "in_place_settle_home"),
            ),
            id=folder.name,
            path=str(folder),
        )
        client.list_devices.return_value = [running]
        client.start_device.side_effect = AssertionError("must not start after rewrite")
        turbo = MagicMock(spec=["list_frozen_devices"])
        turbo.list_frozen_devices.return_value = []
        driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
        orig_settle = driver._settle_running_device

        def _rewrite_then_settle(**kwargs: Any) -> DriverActionResult:
            env.write_text(f"SIMULATOR_UDID={udid_b}\n", encoding="utf-8")
            return orig_settle(**kwargs)

        monkeypatch.setattr(driver, "_settle_running_device", _rewrite_then_settle)
        res = driver.boot_device("phone", expected_uuid=udid_a)
        assert res.ok is False
        client.start_device.assert_not_called()
        return

    if case in {"damaged_guard", "null_uuid_guard"}:
        client = MagicMock(spec=["list_devices", "start_device"])
        client.list_devices.return_value = [
            replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_b)
        ]
        driver = LinuxX86SimDriver(paths=paths, client=client)
        guard = paths.native_freeze_dir / ".phone.fallback-refused"
        guard.write_text(
            "{corrupt" if case == "damaged_guard" else '{"device":"phone","expected_uuid":null}',
            encoding="utf-8",
        )
        prior_bytes = guard.read_bytes()
        res = driver.boot_device("phone")
        assert res.ok is False
        assert guard.read_bytes() == prior_bytes
        client.start_device.assert_not_called()
        return

    if case in {"inferred_blocks_b", "inferred_recovers_a"}:
        dev_a = replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_a)
        dev_b = replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_b)
        client = MagicMock(spec=["list_devices", "start_device"])
        inv_calls = [0]

        def _inv() -> list[X86SimDevice]:
            inv_calls[0] += 1
            if inv_calls[0] == 1:
                return [dev_a]
            if inv_calls[0] == 2:
                return [dev_b]
            return [dev_a if case == "inferred_recovers_a" else dev_b]

        client.list_devices.side_effect = _inv
        turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
        monkeypatch.setattr(turbo_pool, "_open_verified_pidfd", lambda *_a, **_kw: None)
        rec = FrozenDeviceRecord(
            device="phone",
            method="sigstop",
            frozen_at="2026-12-14T00:00:00Z",
            pids=((4242, 777),),
            device_uuid=None,
        )
        (paths.native_freeze_dir / "phone.json").write_text(
            json.dumps(rec.to_dict()), encoding="utf-8"
        )
        driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
        first = driver.boot_device("phone")
        assert first.ok is False
        guard = driver._fallback_refusal_guard_path("phone")
        guard_doc = json.loads(guard.read_text(encoding="utf-8"))
        assert guard_doc["expected_uuid"] == udid_a
        assert guard_doc["start_authorized"] is False

        retry = driver.boot_device("phone")
        if case == "inferred_recovers_a":
            assert retry.ok is True and not guard.exists()
        else:
            assert retry.ok is False and guard.exists()
        client.start_device.assert_not_called()
        return

    if case == "guarded_recheck_empty":
        dev_a = replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_a)
        client = MagicMock(spec=["list_devices", "start_device"])
        client.list_devices.return_value = [dev_a]
        turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
        driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
        driver._record_fallback_refusal_guard("phone", udid_a)
        guard = driver._fallback_refusal_guard_path("phone")
        orig_scan = driver._list_frozen_records_for_boot
        scans = [0]

        def _drop_on_second() -> tuple[FrozenDeviceRecord, ...]:
            out = orig_scan()
            scans[0] += 1
            if scans[0] == 2:
                client.list_devices.return_value = []
            return out

        monkeypatch.setattr(driver, "_list_frozen_records_for_boot", _drop_on_second)
        res = driver.boot_device("phone")
        assert scans[0] == 2 and res.ok is False and guard.exists()
        return

    # stale_publish_keeps_newer / failed_thaw_keeps_newer_guard
    rec_a = FrozenDeviceRecord(
        device="phone",
        method="sigstop",
        frozen_at="2026-12-14T00:00:00Z",
        pids=((4242, 777),),
        device_uuid=udid_a,
    )
    (paths.native_freeze_dir / "phone.json").write_text(
        json.dumps(rec_a.to_dict()), encoding="utf-8"
    )
    client = MagicMock(spec=["list_devices", "start_device"])
    client.list_devices.return_value = [
        replace(_make_x86sim_device("phone", state="Stopped", home=False), id=udid_a)
    ]
    turbo = NativeTurboClient(paths=paths, list_devices_fn=client.list_devices)
    driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
    if case == "stale_publish_keeps_newer":
        driver._record_fallback_refusal_guard("phone", udid_b)
        (paths.native_freeze_dir / "phone.json").unlink()
        with pytest.raises(FabricError, match="changed or was retired"):
            driver._record_fallback_refusal_guard(
                "phone", udid_a, strict=True, require_freeze_record=rec_a
            )
        doc = json.loads(driver._fallback_refusal_guard_path("phone").read_text(encoding="utf-8"))
        assert doc["expected_uuid"] == udid_b
    else:
        token = driver._record_fallback_refusal_guard(
            "phone", udid_a, strict=True, require_freeze_record=rec_a
        )
        assert token is not None
        (paths.native_freeze_dir / "phone.json").unlink()
        driver._clear_fallback_refusal_guard(
            "phone", observed_guard_token=token, require_freeze_record=rec_a
        )
        assert driver._fallback_refusal_guard_path("phone").exists()


@pytest.mark.parametrize(
    "case", ["cold_rewritten", "cold_deleted", "frozen_path_mismatch", "guard_conflict"]
)
def test_round70_x86sim_driver_cold_frozen_pins_and_guard_protection(
    tmp_path: Path, case: str
) -> None:
    """R70 d1b67365, de0fde3c, 32ffc6b7:
    - Cold start keeps expected UUID/path pinned if sim.env is rewritten or deleted mid-boot.
    - Frozen boot enforces expected_device_path before guard write and thaw_device.
    - Guard publication with require_freeze_record refuses replacing a guard for another UUID."""
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    from dataclasses import replace

    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)

    folder_a = tmp_path / "device-a64-a"
    folder_a.mkdir()
    (folder_a / "data").mkdir()
    (folder_a / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")

    folder_b = tmp_path / "device-a64-b"
    folder_b.mkdir()
    (folder_b / "data").mkdir()
    (folder_b / "sim.env").write_text(f"SIMULATOR_UDID={udid_b}\n", encoding="utf-8")

    if case in {"cold_rewritten", "cold_deleted"}:
        dev_a = replace(
            _make_x86sim_device("phone", state="Stopped", home=False),
            id=folder_a.name,
            path=str(folder_a),
        )
        client = MagicMock(spec=NativeSimulatorClient)
        client.list_devices.return_value = [dev_a]
        turbo = MagicMock(spec=["list_frozen_devices"])
        turbo.list_frozen_devices.return_value = []
        driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
        orig_validate = driver._validate_native_folder_before_start
        mutated = [False]

        def _mutate_before_second_check(
            dev: Any, name: str, *, context: str
        ) -> tuple[Path, str | None]:
            if context == "existing":
                mutated[0] = True
                if case == "cold_rewritten":
                    (folder_a / "sim.env").write_text(
                        f"SIMULATOR_UDID={udid_b}\n", encoding="utf-8"
                    )
                else:
                    (folder_a / "sim.env").unlink()
            return orig_validate(dev, name, context=context)

        driver._validate_native_folder_before_start = (  # type: ignore[method-assign]
            _mutate_before_second_check
        )
        res = driver.boot_device("phone", expected_uuid=udid_a, expected_device_path=folder_a)
        assert mutated[0] is True
        assert not res.ok
        client.start_device.assert_not_called()
        return

    rec_a = FrozenDeviceRecord(
        device="phone",
        method="sigstop",
        frozen_at="2026-12-14T00:00:00Z",
        pids=((4242, 777),),
        device_uuid=udid_a,
    )
    (paths.native_freeze_dir / "phone.json").write_text(
        json.dumps(rec_a.to_dict()), encoding="utf-8"
    )
    if case == "frozen_path_mismatch":
        dev_a_other_path = replace(
            _make_x86sim_device("phone", state="Stopped", home=False),
            id=udid_a,
            path=str(folder_b),
        )
        client = MagicMock(spec=["list_devices", "start_device"])
        client.list_devices.return_value = [dev_a_other_path]
        turbo = MagicMock(spec=NativeTurboClient)
        turbo.list_frozen_devices.return_value = [rec_a]
        driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
        res = driver.boot_device("phone", expected_device_path=folder_a)
        assert not res.ok
        assert res.data.get("identity_mismatch") is True
        turbo.thaw_device.assert_not_called()
        client.start_device.assert_not_called()
        return

    # guard_conflict: active guard for B cannot be overwritten by freeze-record guard for A
    client = MagicMock(spec=["list_devices", "start_device"])
    turbo = NativeTurboClient(paths=paths, list_devices_fn=lambda: [])
    driver = LinuxX86SimDriver(paths=paths, client=client, turbo_client=turbo)
    driver._record_fallback_refusal_guard("phone", udid_b)
    with pytest.raises(FabricError, match="refusing to replace"):
        driver._record_fallback_refusal_guard(
            "phone", udid_a, strict=True, require_freeze_record=rec_a
        )
    doc = json.loads(driver._fallback_refusal_guard_path("phone").read_text(encoding="utf-8"))
    assert doc["expected_uuid"] == udid_b


def test_round71_path_only_recheck_freeze_conflict_and_pinned_legacy_thaw_refusal(
    tmp_path: Path,
) -> None:
    """CR R71 Outside #2 & #3:
    - Path-only already_running checks locked freeze records against the fresh row's UUID.
    - Pinned boot refuses thawing a legacy UUID-less freeze record and retains it on disk."""
    from dataclasses import replace

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = SimboxPaths(home=tmp_path / "home")
    paths.native_freeze_dir.mkdir(parents=True, exist_ok=True)

    folder_a = tmp_path / "device-a64-a"
    folder_a.mkdir()
    (folder_a / "data").mkdir()

    # Outside #2: initial row has no UUID; old.json claims udid_b; fresh recheck reveals udid_b.
    rec_old = FrozenDeviceRecord(
        device="old",
        method="sigstop",
        frozen_at="2026-12-14T00:00:00Z",
        pids=((4242, 777),),
        device_uuid=udid_b,
    )
    (paths.native_freeze_dir / "old.json").write_text(
        json.dumps(rec_old.to_dict()), encoding="utf-8"
    )
    dev_initial = replace(
        _make_x86sim_device("phone", state="Running", home=True),
        id=folder_a.name,
        path=str(folder_a),
    )
    dev_fresh_b = replace(dev_initial, id=udid_b)
    client1 = MagicMock(spec=["list_devices", "start_device"])
    client1.list_devices.side_effect = [[dev_initial], [dev_fresh_b]]
    turbo1 = NativeTurboClient(paths=paths, list_devices_fn=client1.list_devices)
    driver1 = LinuxX86SimDriver(paths=paths, client=client1, turbo_client=turbo1)
    res1 = driver1.boot_device("phone", expected_device_path=folder_a)
    assert not res1.ok
    assert res1.data.get("action") == "freeze_conflict"

    # Outside #3: legacy UUID-less phone.json cannot be thawed on a pinned boot even if live row B
    # matches caller pins.
    (paths.native_freeze_dir / "old.json").unlink()
    legacy_rec = FrozenDeviceRecord(
        device="phone",
        method="sigstop",
        frozen_at="2026-12-14T00:00:00Z",
        pids=((4242, 777),),
        device_uuid=None,
    )
    phone_freeze = paths.native_freeze_dir / "phone.json"
    phone_freeze.write_text(json.dumps(legacy_rec.to_dict()), encoding="utf-8")
    folder_b = tmp_path / "device-a64-b"
    folder_b.mkdir()
    (folder_b / "data").mkdir()
    (folder_b / "sim.env").write_text(f"SIMULATOR_UDID={udid_b}\n", encoding="utf-8")
    dev_b = replace(
        _make_x86sim_device("phone", state="Stopped", home=False),
        id=folder_b.name,
        path=str(folder_b),
    )
    client2 = MagicMock(spec=["list_devices", "start_device"])
    client2.list_devices.return_value = [dev_b]
    turbo2 = MagicMock(spec=NativeTurboClient)
    turbo2.list_frozen_devices.return_value = [legacy_rec]
    driver2 = LinuxX86SimDriver(paths=paths, client=client2, turbo_client=turbo2)
    res2 = driver2.boot_device("phone", expected_uuid=udid_b, expected_device_path=folder_b)
    assert not res2.ok
    assert res2.data.get("manual_recovery_required") is True
    turbo2.thaw_device.assert_not_called()
    assert phone_freeze.exists()
    assert udid_a != udid_b


def test_round72_exclusive_start_enforces_folder_pin_and_op_scoped_transitions(
    tmp_path: Path,
) -> None:
    """CR R72 Outside #1 & Additional #1:
    - Exclusive UUID start branches enforce expected_device_path (or refuse before dispatch)
      while preserving UUID-only starts when no folder pin is present.
    - LinuxX86SimDriver attaches operation-scoped boot_op_id and boot_transition to every boot
      result (including already_running) and exception so concurrent boots on one driver do not
      collide on shared last_boot_transition."""
    from dataclasses import replace

    from simbox.fabric.protocol import resolve_boot_transition_record
    from simbox.fabric.topology import _extract_scoped_boot_udid
    from simbox.native import NativeBootResult

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    folder_p = tmp_path / "device-a64-p"
    folder_p.mkdir()
    (folder_p / "data").mkdir()
    (folder_p / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")

    # 1. Exclusive UUID client without device_path support refuses cold, settle, and thaw-fallback
    #    starts when folder pin P is present (zero dispatch calls).
    class _UuidOnlyExclusiveClient:
        supports_exclusive_uuid_start = True

        def __init__(self, dev: Any) -> None:
            self._dev = dev
            self.exclusive_calls: list[Any] = []
            self.start_calls: list[Any] = []

        def list_devices(self) -> list[Any]:
            return [self._dev]

        def start_device_by_uuid(self, target_uuid: str) -> NativeBootResult:
            self.exclusive_calls.append(target_uuid)
            return NativeBootResult(
                device="phone",
                state="Running",
                reached_home=True,
                elapsed_seconds=0.1,
                device_uuid=target_uuid,
            )

        def start_device(self, device_name: str) -> NativeBootResult:
            self.start_calls.append(device_name)
            return NativeBootResult(
                device=device_name, state="Running", reached_home=True, elapsed_seconds=0.1
            )

    for state, home in (("Stopped", False), ("Running", False)):
        dev_p = replace(
            _make_x86sim_device("phone", state=state, home=home),
            id=udid_a,
            path=str(folder_p),
        )
        c_refuse = _UuidOnlyExclusiveClient(dev_p)
        t_refuse = MagicMock(spec=NativeTurboClient)
        t_refuse.list_frozen_devices.return_value = []
        drv_refuse = LinuxX86SimDriver(
            paths=_make_paths(tmp_path / f"refuse-{state}"),
            client=c_refuse,
            turbo_client=t_refuse,
        )
        res_ref = drv_refuse.boot_device(
            "phone", expected_uuid=udid_a, expected_device_path=folder_p
        )
        assert res_ref.ok is False
        assert c_refuse.exclusive_calls == []
        assert c_refuse.start_calls == []

    # Post-thaw zero-resume fallback with folder pin P also refuses (no name-based fallback).
    paths_fb = _make_paths(tmp_path / "refuse-fb")
    paths_fb.native_freeze_dir.mkdir(parents=True, exist_ok=True)
    fb_state_file = paths_fb.native_freeze_dir / "phone.json"
    dev_fb = replace(
        _make_x86sim_device("phone", state="Stopped", home=False),
        id=udid_a,
        path=str(folder_p),
    )
    c_fb = _UuidOnlyExclusiveClient(dev_fb)
    rec_a = FrozenDeviceRecord(
        device="phone",
        method="sigstop",
        frozen_at="2026-01-01T00:00:00+00:00",
        cgroup_freeze_file=None,
        pids=((1234, 99),),
        device_uuid=udid_a,
    )
    fb_state_file.write_text(json.dumps(rec_a.to_dict()), encoding="utf-8")
    fb_frozen_list: list[FrozenDeviceRecord] = [rec_a]

    def _thaw_zero_resume(*_a: Any, **_kw: Any) -> dict[str, Any]:
        fb_state_file.unlink(missing_ok=True)
        fb_frozen_list.clear()
        return {
            "device": "phone",
            "method": "sigstop",
            "recorded_pids": 1,
            "resumed_processes": 0,
            "wake_ms": 1.0,
        }

    t_fb = MagicMock(spec=NativeTurboClient)
    t_fb.list_frozen_devices.side_effect = lambda **_kw: list(fb_frozen_list)
    t_fb.thaw_device.side_effect = _thaw_zero_resume
    drv_fb = LinuxX86SimDriver(paths=paths_fb, client=c_fb, turbo_client=t_fb)
    res_fb = drv_fb.boot_device("phone", expected_uuid=udid_a, expected_device_path=folder_p)
    t_fb.thaw_device.assert_called_once()
    assert res_fb.ok is False
    assert c_fb.exclusive_calls == []
    assert c_fb.start_calls == []

    # 2. Exclusive client declaring device_path receives both UUID and folder pin across cold,
    #    settle, and post-thaw fallback, and UUID-only start still works without folder pin.
    class _PathAwareExclusiveClient:
        supports_exclusive_uuid_start = True

        def __init__(self, dev: Any) -> None:
            self._dev = dev
            self.calls: list[tuple[str, Path | None]] = []

        def list_devices(self) -> list[Any]:
            return [self._dev]

        def start_device_by_uuid(
            self, target_uuid: str, *, device_path: Path | None = None
        ) -> NativeBootResult:
            self.calls.append((target_uuid, device_path))
            self._dev = replace(self._dev, state="Running", home=True)
            return NativeBootResult(
                device="phone",
                state="Running",
                reached_home=True,
                elapsed_seconds=0.1,
                device_uuid=target_uuid,
            )

    dev_ok = replace(
        _make_x86sim_device("phone", state="Stopped", home=False),
        id=udid_a,
        path=str(folder_p),
    )
    c_ok = _PathAwareExclusiveClient(dev_ok)
    t_ok = MagicMock(spec=NativeTurboClient)
    t_ok.list_frozen_devices.return_value = []
    drv_ok = LinuxX86SimDriver(
        paths=_make_paths(tmp_path / "ok-pin"), client=c_ok, turbo_client=t_ok
    )
    res_ok = drv_ok.boot_device("phone", expected_uuid=udid_a, expected_device_path=folder_p)
    assert res_ok.ok is True
    assert c_ok.calls == [(udid_a, folder_p)]

    dev_nopath = replace(
        _make_x86sim_device("phone", state="Stopped", home=False), id=udid_a, path=""
    )
    c_nopath = _UuidOnlyExclusiveClient(dev_nopath)
    t_nopath = MagicMock(spec=NativeTurboClient)
    t_nopath.list_frozen_devices.return_value = []
    drv_nopath = LinuxX86SimDriver(
        paths=_make_paths(tmp_path / "ok-nopath"), client=c_nopath, turbo_client=t_nopath
    )
    # Mark running on second list_devices call after start_device_by_uuid
    c_nopath.start_device_by_uuid = lambda u: (  # type: ignore[method-assign]
        c_nopath.exclusive_calls.append(u),
        setattr(c_nopath, "_dev", replace(dev_nopath, state="Running", home=True)),
        NativeBootResult(
            device="phone",
            state="Running",
            reached_home=True,
            elapsed_seconds=0.1,
            device_uuid=u,
        ),
    )[-1]
    res_nopath = drv_nopath.boot_device("phone", expected_uuid=udid_a)
    assert res_nopath.ok is True
    assert c_nopath.exclusive_calls == [udid_a]

    # 3. Additional #1: Concurrent boots on one LinuxX86SimDriver carry op-scoped boot_op_id &
    #    boot_transition (including already_running and exceptions) without colliding on
    #    shared last_boot_transition.
    dev_run_a = replace(_make_x86sim_device("phone-a", state="Running", home=True), id=udid_a)
    dev_run_b = replace(_make_x86sim_device("phone-b", state="Running", home=True), id=udid_b)
    shared_client = MagicMock(spec=["list_devices", "start_device"])
    shared_client.list_devices.return_value = [dev_run_a, dev_run_b]
    shared_turbo = MagicMock(spec=NativeTurboClient)
    shared_turbo.list_frozen_devices.return_value = []
    shared_drv = LinuxX86SimDriver(
        paths=_make_paths(tmp_path / "shared"), client=shared_client, turbo_client=shared_turbo
    )
    res_a = shared_drv.boot_device("phone-a", expected_uuid=udid_a)
    res_b = shared_drv.boot_device("phone-b", expected_uuid=udid_b)
    assert res_a.ok is True and res_a.data["lifecycle_transition"] == "already_running"
    assert res_b.ok is True and res_b.data["lifecycle_transition"] == "already_running"
    assert res_a.data["boot_op_id"] != res_b.data["boot_op_id"]
    assert shared_drv.last_boot_transition is not None
    assert shared_drv.last_boot_transition["udid"] == udid_b
    tr_a = resolve_boot_transition_record(shared_drv, boot_res=res_a)
    assert tr_a is not None
    assert tr_a["op_id"] == res_a.data["boot_op_id"]
    assert _extract_scoped_boot_udid(res_a, tr_a) == udid_a
    assert shared_drv.get_boot_transition(res_a.data["boot_op_id"]) == tr_a

    # Interrupted boot attaches boot_op_id and boot_transition onto the raised exception.
    shared_client.list_devices.side_effect = KeyboardInterrupt("ctrl-c during boot")
    with pytest.raises(KeyboardInterrupt) as ki_info:
        shared_drv.boot_device("phone-a", expected_uuid=udid_a)
    ki_op_id = getattr(ki_info.value, "boot_op_id", None)
    assert isinstance(ki_op_id, str)
    tr_ki = resolve_boot_transition_record(shared_drv, boot_exc=ki_info.value)
    assert tr_ki is not None and tr_ki["op_id"] == ki_op_id


def test_round73_linux_driver_thaw_isolation_setup_interrupt_and_sibling_claims(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R73 Outside #1, #2, #3, #4:
    1. Overlapping thaw_device calls on a shared NativeTurboClient cannot wipe Boot A's
       rollback ownership or fallback refusal guard via shared last_thaw_left_running.
    2. KeyboardInterrupt during boot_device post-validation setup attaches boot_op_id and
       boot_transition so Boot B's transition is never attributed to Boot A; successful
       dry runs stay out of _boot_transitions.
    3. Final post-start verification rejects a conflicting sibling sim.env claiming the
       selected UUID in both expected-UUID and name-only branches while allowing unrelated
       siblings.
    4. stop_device(by_uuid=True) refuses unresolved UUID claims without dispatch instead
       of returning already_stopped, while keeping already_stopped when no row claims it."""
    from dataclasses import replace

    import simbox.fabric.drivers.linux_x86sim as linux_mod
    import simbox.turbo.pool as turbo_pool
    from simbox.fabric.protocol import reconcile_boot_cleanup, resolve_boot_transition_record

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    udid_c = "33333333-aaaa-4bbb-8ccc-333333333333"
    udid_d = "44444444-aaaa-4bbb-8ccc-444444444444"

    # 1. Outside #1: Concurrent thaw on same turbo_client resets last_thaw_left_running=False,
    #    but Boot A uses call-scoped exc.thaw_left_running=True and keeps guard + ownership.
    paths1 = _make_paths(tmp_path / "iso-thaw")
    paths1.native_freeze_dir.mkdir(parents=True, exist_ok=True)
    cg_root = tmp_path / "cg"
    cg_dir = cg_root / "x86sim-phone-a"
    cg_dir.mkdir(parents=True)
    cg_freeze = cg_dir / "cgroup.freeze"
    cg_freeze.write_text("1\n", encoding="utf-8")
    cg_events = cg_dir / "cgroup.events"
    cg_events.write_text("frozen 0\n", encoding="utf-8")
    cg_st = cg_dir.stat()
    rec_a = FrozenDeviceRecord(
        device="phone-a",
        method="cgroup_v2",
        frozen_at="2026-01-01T00:00:00+00:00",
        cgroup_freeze_file=str(cg_freeze),
        pids=(),
        cgroup_dev=cg_st.st_dev,
        cgroup_ino=cg_st.st_ino,
        device_uuid=udid_a,
    )
    state_a = paths1.native_freeze_dir / "phone-a.json"
    state_a.write_text(json.dumps(rec_a.to_dict()), encoding="utf-8")

    turbo1 = NativeTurboClient(paths=paths1, list_devices_fn=lambda: [])
    real_thaw = turbo1.thaw_device

    observed_exc_flags: list[object] = []

    def _overlapping_thaw(device: str, **kw: Any) -> dict[str, Any]:
        if device == "phone-a":
            try:
                return real_thaw(device, cgroup_root=cg_root, **kw)
            except BaseException as exc:
                # Simulate overlapping Boot B entering thaw_device and resetting shared attribute.
                with pytest.raises(IphoneBridgeError):
                    real_thaw("phone-b")
                assert turbo1.last_thaw_left_running is False
                observed_exc_flags.append(getattr(exc, "thaw_left_running", None))
                raise
        return real_thaw(device, **kw)

    monkeypatch.setattr(turbo1, "thaw_device", _overlapping_thaw)
    monkeypatch.setattr(
        turbo_pool,
        "_finalize_in_place_invalidation",
        lambda *_a, **_kw: ("failed", PermissionError("denied")),
    )
    real_cg_write = turbo_pool._write_cgroup_freeze_value

    def _fail_refreeze(path: Path, val: str, **kw: Any) -> tuple[int, int]:
        if val == "1":
            raise IphoneBridgeError("refreeze failed")
        return real_cg_write(path, val, **kw)

    monkeypatch.setattr(turbo_pool, "_write_cgroup_freeze_value", _fail_refreeze)
    real_unlink = Path.unlink

    def _deny_a_unlink(self: Path, *a: Any, **kw: Any) -> None:
        if self == state_a:
            raise PermissionError("unlink denied")
        real_unlink(self, *a, **kw)

    monkeypatch.setattr(Path, "unlink", _deny_a_unlink)

    dev_a_stopped = replace(_make_x86sim_device("phone-a", state="Stopped", home=False), id=udid_a)
    client1 = MagicMock(spec=["list_devices", "start_device"])
    client1.list_devices.return_value = [dev_a_stopped]
    drv1 = LinuxX86SimDriver(paths=paths1, client=client1, turbo_client=turbo1)
    res_thaw_fail = drv1.boot_device("phone-a", expected_uuid=udid_a)
    assert observed_exc_flags == [True]
    assert res_thaw_fail.ok is False
    assert res_thaw_fail.data["partial_boot"] is True
    assert res_thaw_fail.data["udid"] == udid_a
    tr_thaw = resolve_boot_transition_record(drv1, boot_res=res_thaw_fail)
    assert tr_thaw is not None
    assert tr_thaw["did_transition"] is True
    assert tr_thaw["udid"] == udid_a
    # Fallback refusal guard must remain on disk (NOT cleared by Boot B's shared attribute reset).
    guard_files = [
        p
        for p in paths1.native_freeze_dir.iterdir()
        if "phone-a" in p.name and "fallback" in p.name
    ]
    assert guard_files
    monkeypatch.setattr(Path, "unlink", real_unlink)

    # 2. Outside #2: KeyboardInterrupt at time.monotonic() during post-validation setup attaches
    #    boot_op_id + boot_transition, preventing Boot B's ownership from leaking onto Boot A;
    #    successful dry runs are not recorded in _boot_transitions.
    paths2 = _make_paths(tmp_path / "setup-ki")
    dev_b = replace(_make_x86sim_device("phone-b", state="Stopped", home=False), id=udid_b)
    dev_b_run = replace(dev_b, state="Running", home=True)
    client2 = MagicMock(spec=["list_devices", "start_device"])
    client2.list_devices.side_effect = [[dev_b], [dev_b], [dev_b_run], [dev_b_run]]
    client2.start_device.return_value = NativeBootResult(
        device="phone-b",
        state="Running",
        reached_home=True,
        elapsed_seconds=0.1,
        device_uuid=udid_b,
    )
    turbo2 = MagicMock(spec=NativeTurboClient)
    turbo2.list_frozen_devices.return_value = []
    drv2 = LinuxX86SimDriver(paths=paths2, client=client2, turbo_client=turbo2)

    dry_res = drv2.boot_device("phone-a", dry_run=True)
    assert dry_res.ok is True
    assert drv2._boot_transitions == {}

    real_mono = linux_mod.time.monotonic
    fail_once = [True]

    def _interrupt_first_monotonic() -> float:
        if fail_once[0]:
            fail_once[0] = False
            raise KeyboardInterrupt("ctrl-c at clock read")
        return real_mono()

    monkeypatch.setattr(linux_mod.time, "monotonic", _interrupt_first_monotonic)
    with pytest.raises(KeyboardInterrupt) as ki_setup:
        drv2.boot_device("phone-a")
    monkeypatch.setattr(linux_mod.time, "monotonic", real_mono)
    assert isinstance(getattr(ki_setup.value, "boot_op_id", None), str)
    # Boot B now runs on the same driver and publishes did_transition=True for udid_b.
    drv2.last_boot_transition = {
        "op_id": "op-boot-b",
        "device": "phone-b",
        "prior_state": "stopped",
        "did_transition": True,
        "udid": udid_b,
    }
    started_a, _, uncertain_a, _, uuid_a = reconcile_boot_cleanup(
        drv2,
        boot_res=None,
        boot_exc=ki_setup.value,
        created_by_ensure=False,
    )
    assert started_a is False
    assert uncertain_a is False
    assert uuid_a is None

    # 3. Outside #3: Post-start identity check rejects conflicting sibling sim.env claiming A
    #    in BOTH expected-UUID and name-only branches while allowing unrelated C/D sibling.
    folder_a = tmp_path / "device-a64-phone"
    (folder_a / "data").mkdir(parents=True)
    (folder_a / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")

    folder_conflict = tmp_path / "device-a64-conflict"
    (folder_conflict / "data").mkdir(parents=True)
    (folder_conflict / "sim.env").write_text(
        f"SIMULATOR_UDID={udid_a}\nSIMULATOR_UDID={udid_b}\n", encoding="utf-8"
    )

    folder_unrelated = tmp_path / "device-a64-unrelated"
    (folder_unrelated / "data").mkdir(parents=True)
    (folder_unrelated / "sim.env").write_text(
        f"SIMULATOR_UDID={udid_c}\nSIMULATOR_UDID={udid_d}\n", encoding="utf-8"
    )

    dev_a_ready = replace(
        _make_x86sim_device("phone", state="Running", home=True),
        id="device-a64-phone",
        path=str(folder_a),
    )
    sib_ab = replace(
        _make_x86sim_device("other", state="Stopped", home=False),
        id=udid_b,
        path=str(folder_conflict),
    )
    sib_cd = replace(
        _make_x86sim_device("other2", state="Stopped", home=False),
        id=udid_c,
        path=str(folder_unrelated),
    )
    boot_ok = NativeBootResult(
        device="phone",
        state="Running",
        reached_home=True,
        elapsed_seconds=0.1,
        device_uuid=udid_a,
        device_path=str(folder_a),
    )
    client3_bad = MagicMock(spec=["list_devices"])
    client3_bad.list_devices.return_value = [dev_a_ready, sib_ab]
    client3_ok = MagicMock(spec=["list_devices"])
    client3_ok.list_devices.return_value = [dev_a_ready, sib_cd]
    drv3 = LinuxX86SimDriver(
        paths=_make_paths(tmp_path / "post-check"), client=client3_bad, turbo_client=turbo2
    )
    for exp_uuid in (udid_a, None):
        tr_bad: dict[str, Any] = {"did_transition": True}
        uid_bad, err_bad = drv3._verify_post_start_identity(
            client=client3_bad,
            clean_name="phone",
            expected_start_uuid=exp_uuid,
            expected_device_path=folder_a,
            used_exclusive_start=False,
            boot_res=boot_ok,
            prior_state="stopped",
            started=real_mono(),
            boot_transition=tr_bad,
            thaw_fallback_payload=None,
        )
        assert uid_bad is None
        assert err_bad is not None and err_bad.ok is False
        assert err_bad.data["lifecycle_transition"] == "identity_mismatch"

        tr_ok: dict[str, Any] = {"did_transition": True}
        uid_ok, err_ok = drv3._verify_post_start_identity(
            client=client3_ok,
            clean_name="phone",
            expected_start_uuid=exp_uuid,
            expected_device_path=folder_a,
            used_exclusive_start=False,
            boot_res=boot_ok,
            prior_state="stopped",
            started=real_mono(),
            boot_transition=tr_ok,
            thaw_fallback_payload=None,
        )
        assert err_ok is None
        assert uid_ok == udid_a

    # 4. Outside #4: stop_device(by_uuid=True) refuses unresolved/conflicting claims on A
    #    without dispatch, while keeping already_stopped when no row claims A.
    dev_unresolved_a = replace(
        _make_x86sim_device("phone", state="Running", home=True),
        id=udid_a,
        path=str(folder_conflict),
    )
    client4 = MagicMock(spec=["list_devices", "stop_device"])
    drv4 = LinuxX86SimDriver(
        paths=_make_paths(tmp_path / "stop-check"), client=client4, turbo_client=turbo2
    )
    client4.list_devices.return_value = [dev_unresolved_a]
    stop_conflict = drv4.stop_device(udid_a, by_uuid=True)
    assert stop_conflict.ok is False
    assert stop_conflict.data["identity_conflict"] is True
    assert stop_conflict.data["dispatched"] is False
    client4.stop_device.assert_not_called()

    # Sibling conflicting claim alongside a strictly resolved row also refuses stop.
    client4.list_devices.return_value = [dev_a_ready, sib_ab]
    stop_dup = drv4.stop_device(udid_a, by_uuid=True)
    assert stop_dup.ok is False
    client4.stop_device.assert_not_called()

    # Absence control: only unrelated C/D row -> already_stopped (ok=True).
    client4.list_devices.return_value = [sib_cd]
    stop_absent = drv4.stop_device(udid_a, by_uuid=True)
    assert stop_absent.ok is True
    assert stop_absent.data["lifecycle_transition"] == "already_stopped"
    client4.stop_device.assert_not_called()


def test_round74_pre_dispatch_thaw_interrupt_and_path_only_post_start_uuid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R74 PRRT_kwDOWLcHvc7EJ38k & PRRT_kwDOWLcHvc7EJ38t:
    1. Interrupt during _build_boot_thaw_kwargs() before thaw_device() dispatch never
       reuses stale last_thaw_left_running=True or marks the boot transitioned.
    2. Path-only first boot succeeds without adopting a UUID observed only in the later
       post-start inventory read or granting rollback ownership for it; when boot_res
       supplies a UUID, final inventory must still agree with it."""
    from dataclasses import replace

    from simbox.fabric.protocol import reconcile_boot_cleanup

    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"

    # 1. PRRT_kwDOWLcHvc7EJ38k: Interrupt during _build_boot_thaw_kwargs before dispatch.
    paths1 = _make_paths(tmp_path / "pre-thaw-ki")
    paths1.native_freeze_dir.mkdir(parents=True, exist_ok=True)
    rec_a = FrozenDeviceRecord(
        device="phone",
        method="sigstop",
        frozen_at="2026-01-01T00:00:00+00:00",
        cgroup_freeze_file=None,
        pids=((1234, 99),),
        device_uuid=udid_a,
    )
    (paths1.native_freeze_dir / "phone.json").write_text(
        json.dumps(rec_a.to_dict()), encoding="utf-8"
    )
    turbo1 = MagicMock(spec=NativeTurboClient)
    turbo1.last_thaw_left_running = True  # Stale flag from a previous thaw
    turbo1.list_frozen_devices.side_effect = lambda **_kw: [rec_a]
    client1 = MagicMock(spec=["list_devices", "start_device"])
    client1.list_devices.return_value = [
        replace(_make_x86sim_device("phone", state="Stopped", home=False), id=udid_a)
    ]
    drv1 = LinuxX86SimDriver(paths=paths1, client=client1, turbo_client=turbo1)
    monkeypatch.setattr(
        drv1,
        "_build_boot_thaw_kwargs",
        lambda *_a, **_kw: (_ for _ in ()).throw(KeyboardInterrupt("prep interrupted")),
    )
    with pytest.raises(KeyboardInterrupt, match="prep interrupted") as ki_info:
        drv1.boot_device("phone", expected_uuid=udid_a)
    turbo1.thaw_device.assert_not_called()
    started_ki, _, uncertain_ki, _, uuid_ki = reconcile_boot_cleanup(
        drv1, boot_res=None, boot_exc=ki_info.value, created_by_ensure=False
    )
    assert started_ki is False
    assert uncertain_ki is False
    assert uuid_ki is None
    tr_ki = getattr(ki_info.value, "boot_transition", None)
    assert isinstance(tr_ki, dict)
    assert tr_ki.get("did_transition") is False
    assert "udid" not in tr_ki

    # 2. PRRT_kwDOWLcHvc7EJ38t: Path-only readiness never promotes later inventory UUID B.
    folder_p = tmp_path / "device-a64-phone"
    (folder_p / "data").mkdir(parents=True)
    dev_init = replace(
        _make_x86sim_device("phone", state="Stopped", home=False),
        id="device-a64-phone",
        path=str(folder_p),
    )
    dev_later_b = replace(
        _make_x86sim_device("phone", state="Running", home=True),
        id="device-a64-phone",
        path=str(folder_p),
    )

    class _PathOnlyFirstBootClient:
        def __init__(self) -> None:
            self._started = False

        def list_devices(self) -> list[Any]:
            if not self._started:
                return [dev_init]
            # Later post-start inventory reports replacement UUID B at the same path & name.
            (folder_p / "sim.env").write_text(f"SIMULATOR_UDID={udid_b}\n", encoding="utf-8")
            return [dev_later_b]

        def start_device(
            self,
            name: str,
            *,
            device_path: Path | None = None,
            expected_uuid: str | None = None,
        ) -> NativeBootResult:
            del expected_uuid
            assert device_path == folder_p
            self._started = True
            return NativeBootResult(
                device=name,
                state="Running",
                reached_home=True,
                elapsed_seconds=0.1,
                device_uuid=None,
                device_path=str(device_path) if device_path is not None else None,
            )

    turbo2 = MagicMock(spec=NativeTurboClient)
    turbo2.list_frozen_devices.side_effect = lambda **_kw: []
    drv2 = LinuxX86SimDriver(
        paths=_make_paths(tmp_path / "path-only-boot"),
        client=_PathOnlyFirstBootClient(),
        turbo_client=turbo2,
    )
    res_po = drv2.boot_device("phone", expected_device_path=folder_p)
    assert res_po.ok is True
    assert "udid" not in res_po.data
    assert "device_uuid" not in res_po.data
    assert res_po.data.get("rollback_unauthorized") is True
    started_po, _, uncertain_po, _, uuid_po = reconcile_boot_cleanup(
        drv2, boot_res=res_po, boot_exc=None, created_by_ensure=False
    )
    assert started_po is False
    assert uncertain_po is False
    assert uuid_po is None

    # CR R75 Additional #1: Path-only readiness when BOTH boot_res and final inventory have NO UUID
    # (sim.env absent) also succeeds with ok=True and withholds rollback ownership.
    folder_noenv = tmp_path / "device-a64-noenv"
    (folder_noenv / "data").mkdir(parents=True)
    dev_noenv_init = replace(
        _make_x86sim_device("phone", state="Stopped", home=False),
        id="device-a64-noenv",
        path=str(folder_noenv),
    )
    dev_noenv_run = replace(
        _make_x86sim_device("phone", state="Running", home=True),
        id="device-a64-noenv",
        path=str(folder_noenv),
    )

    class _PathOnlyNoUuidClient:
        def __init__(self) -> None:
            self._started = False

        def list_devices(self) -> list[Any]:
            return [dev_noenv_run] if self._started else [dev_noenv_init]

        def start_device(
            self,
            name: str,
            *,
            device_path: Path | None = None,
            expected_uuid: str | None = None,
        ) -> NativeBootResult:
            del expected_uuid
            assert device_path == folder_noenv
            self._started = True
            return NativeBootResult(
                device=name,
                state="Running",
                reached_home=True,
                elapsed_seconds=0.1,
                device_uuid=None,
                device_path=str(device_path) if device_path is not None else None,
            )

    drv_noenv = LinuxX86SimDriver(
        paths=_make_paths(tmp_path / "path-only-noenv"),
        client=_PathOnlyNoUuidClient(),
        turbo_client=turbo2,
    )
    res_noenv = drv_noenv.boot_device("phone", expected_device_path=folder_noenv)
    assert res_noenv.ok is True
    assert "udid" not in res_noenv.data
    assert res_noenv.data.get("rollback_unauthorized") is True
    s_ne, _, u_ne, _, uid_ne = reconcile_boot_cleanup(
        drv_noenv, boot_res=res_noenv, boot_exc=None, created_by_ensure=False
    )
    assert s_ne is False
    assert u_ne is False
    assert uid_ne is None

    # Positive & mismatch controls when boot_res DOES supply UUID A.
    folder_a = tmp_path / "device-a64-agree"
    (folder_a / "data").mkdir(parents=True)
    (folder_a / "sim.env").write_text(f"SIMULATOR_UDID={udid_a}\n", encoding="utf-8")
    dev_a_ready = replace(
        _make_x86sim_device("phone", state="Running", home=True),
        id="device-a64-agree",
        path=str(folder_a),
    )
    boot_with_a = NativeBootResult(
        device="phone",
        state="Running",
        reached_home=True,
        elapsed_seconds=0.1,
        device_uuid=udid_a,
        device_path=str(folder_a),
    )
    c_agree = MagicMock(spec=["list_devices"])
    c_agree.list_devices.return_value = [dev_a_ready]
    uid_ok, err_ok = drv2._verify_post_start_identity(
        client=c_agree,
        clean_name="phone",
        expected_start_uuid=None,
        expected_device_path=folder_a,
        used_exclusive_start=False,
        prior_state="stopped",
        boot_res=boot_with_a,
        thaw_fallback_payload=None,
        started=0.0,
        boot_transition={"did_transition": True},
    )
    assert err_ok is None
    assert uid_ok == udid_a

    # Final inventory disagrees (B) with boot_res UUID (A) -> identity_mismatch.
    (folder_a / "sim.env").write_text(f"SIMULATOR_UDID={udid_b}\n", encoding="utf-8")
    uid_bad, err_bad = drv2._verify_post_start_identity(
        client=c_agree,
        clean_name="phone",
        expected_start_uuid=None,
        expected_device_path=folder_a,
        used_exclusive_start=False,
        prior_state="stopped",
        boot_res=boot_with_a,
        thaw_fallback_payload=None,
        started=0.0,
        boot_transition={"did_transition": True},
    )
    assert uid_bad is None
    assert err_bad is not None and err_bad.ok is False
    assert err_bad.data["lifecycle_transition"] == "identity_mismatch"


def test_round76_path_only_adapter_failed_and_interrupted_starts_withhold_ownership(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R76 PRRT_kwDOWLcHvc7EKjM8: For an injected (non-NativeSimulatorClient) adapter,
    a path-only stopped start with no expected UUID sets rollback_unauthorized before
    dispatch so exceptions, non-ready returns (even with the same path), and
    KeyboardInterrupts never claim cleanup ownership without a verified UUID, while
    path-only readiness still succeeds and a readiness UUID still promotes ownership."""
    from dataclasses import replace

    from simbox.fabric.protocol import reconcile_boot_cleanup

    monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: True)
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    folder = tmp_path / "device-a64-adapter"
    (folder / "data").mkdir(parents=True)
    dev_stopped = replace(
        _make_x86sim_device("phone", state="Stopped", home=False),
        id="device-a64-adapter",
        path=str(folder),
    )
    dev_not_ready = replace(
        _make_x86sim_device("phone", state="Running", home=False),
        id="device-a64-adapter",
        path=str(folder),
    )
    dev_ready_no_uuid = replace(
        _make_x86sim_device("phone", state="Running", home=True),
        id="device-a64-adapter",
        path=str(folder),
    )
    dev_ready_uuid_a = replace(
        _make_x86sim_device("phone", state="Running", home=True),
        id=udid_a,
        path=str(folder),
    )

    turbo = MagicMock(spec=["list_frozen_devices"])
    turbo.list_frozen_devices.return_value = []

    class _AdapterClient:
        def __init__(self, outcome: str) -> None:
            self._outcome = outcome
            self._started = False

        def list_devices(self) -> list[Any]:
            if not self._started:
                return [dev_stopped]
            if self._outcome == "non_ready":
                return [dev_not_ready]
            if self._outcome == "ready_uuid_a":
                return [dev_ready_uuid_a]
            return [dev_ready_no_uuid]

        def start_device(
            self,
            name: str,
            *,
            device_path: Path | None = None,
            expected_uuid: str | None = None,
        ) -> NativeBootResult:
            del expected_uuid
            assert device_path == folder
            self._started = True
            if self._outcome == "raises":
                raise FabricError("readiness wait failed")
            if self._outcome == "interrupt":
                raise KeyboardInterrupt("interrupted during start")
            if self._outcome == "non_ready":
                return NativeBootResult(
                    device=name,
                    state="Running",
                    reached_home=False,
                    elapsed_seconds=0.1,
                    device_uuid=None,
                    device_path=str(device_path) if device_path is not None else None,
                )
            return NativeBootResult(
                device=name,
                state="Running",
                reached_home=True,
                elapsed_seconds=0.1,
                device_uuid=udid_a if self._outcome == "ready_uuid_a" else None,
                device_path=str(device_path) if device_path is not None else None,
            )

    # 1. Start raises FabricError -> no cleanup ownership claimed.
    drv_err = LinuxX86SimDriver(
        paths=_make_paths(tmp_path / "r76-err"),
        client=_AdapterClient("raises"),
        turbo_client=turbo,
    )
    res_err = drv_err.boot_device("phone", expected_device_path=folder)
    assert res_err.ok is False
    assert res_err.data.get("partial_boot") is False
    assert res_err.data.get("rollback_unauthorized") is True
    s_e, _, u_e, _, uid_e = reconcile_boot_cleanup(
        drv_err, boot_res=res_err, boot_exc=None, created_by_ensure=False
    )
    assert s_e is False and u_e is False and uid_e is None

    # 2. Start returns non-ready with the same validated path -> no cleanup ownership claimed.
    drv_nr = LinuxX86SimDriver(
        paths=_make_paths(tmp_path / "r76-nr"),
        client=_AdapterClient("non_ready"),
        turbo_client=turbo,
    )
    res_nr = drv_nr.boot_device("phone", expected_device_path=folder)
    assert res_nr.ok is False
    assert res_nr.data.get("partial_boot") is False
    assert res_nr.data.get("rollback_unauthorized") is True
    s_nr, _, u_nr, _, uid_nr = reconcile_boot_cleanup(
        drv_nr, boot_res=res_nr, boot_exc=None, created_by_ensure=False
    )
    assert s_nr is False and u_nr is False and uid_nr is None

    # 3. Start raises KeyboardInterrupt -> transition record withholds cleanup ownership.
    drv_ki = LinuxX86SimDriver(
        paths=_make_paths(tmp_path / "r76-ki"),
        client=_AdapterClient("interrupt"),
        turbo_client=turbo,
    )
    with pytest.raises(KeyboardInterrupt, match="interrupted during start") as ki_info:
        drv_ki.boot_device("phone", expected_device_path=folder)
    s_ki, _, u_ki, _, uid_ki = reconcile_boot_cleanup(
        drv_ki, boot_res=None, boot_exc=ki_info.value, created_by_ensure=False
    )
    assert s_ki is False and u_ki is False and uid_ki is None

    # 4. Positive control A: path-only ready start without UUID succeeds and withholds ownership.
    drv_ok = LinuxX86SimDriver(
        paths=_make_paths(tmp_path / "r76-ok"),
        client=_AdapterClient("ready_no_uuid"),
        turbo_client=turbo,
    )
    res_ok = drv_ok.boot_device("phone", expected_device_path=folder)
    assert res_ok.ok is True
    assert res_ok.data.get("rollback_unauthorized") is True
    s_ok, _, u_ok, _, uid_ok = reconcile_boot_cleanup(
        drv_ok, boot_res=res_ok, boot_exc=None, created_by_ensure=False
    )
    assert s_ok is False and u_ok is False and uid_ok is None

    # 5. Positive control B: readiness UUID confirmed by final inventory promotes ownership.
    drv_uid = LinuxX86SimDriver(
        paths=_make_paths(tmp_path / "r76-uid"),
        client=_AdapterClient("ready_uuid_a"),
        turbo_client=turbo,
    )
    res_uid = drv_uid.boot_device("phone", expected_device_path=folder)
    assert res_uid.ok is True
    assert res_uid.data.get("udid") == udid_a
    assert "rollback_unauthorized" not in res_uid.data
    s_uid, _, u_uid, _, uid_uid = reconcile_boot_cleanup(
        drv_uid, boot_res=res_uid, boot_exc=None, created_by_ensure=False
    )
    assert s_uid is True and u_uid is False and uid_uid == udid_a


def test_round77_adapter_created_device_withholds_ownership_without_uuid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CR R77 PRRT_kwDOWLcHvc7ELDQg: An injected (non-NativeSimulatorClient) adapter that
    creates a device records rollback_unauthorized before dispatch so exceptions, non-ready
    returns, and KeyboardInterrupts never claim cleanup ownership without a verified UUID,
    while a ready boot without a readiness UUID succeeds without adopting a later UUID and a
    readiness UUID confirmed by final inventory still promotes ownership."""
    from dataclasses import replace

    from simbox.fabric.protocol import reconcile_boot_cleanup

    monkeypatch.setattr("simbox.fabric.drivers.linux_x86sim.has_usable_fuse", lambda: True)
    udid_a = "11111111-aaaa-4bbb-8ccc-111111111111"
    udid_b = "22222222-aaaa-4bbb-8ccc-222222222222"
    turbo = MagicMock(spec=["list_frozen_devices"])
    turbo.list_frozen_devices.return_value = []

    class _CreatingAdapterClient:
        def __init__(self, outcome: str) -> None:
            self._outcome = outcome
            self._created = False
            self._started = False

        def list_devices(self) -> list[Any]:
            if not self._created:
                return []
            if not self._started:
                return [_make_x86sim_device("phone", state="Stopped", home=False)]
            if self._outcome == "non_ready":
                return [_make_x86sim_device("phone", state="Running", home=False)]
            if self._outcome == "ready_uuid_a":
                return [
                    replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_a)
                ]
            # Even if final inventory later reports UUID B, ready_no_uuid must not adopt it.
            return [replace(_make_x86sim_device("phone", state="Running", home=True), id=udid_b)]

        def create_device(self, name: str, preset: str) -> Any:
            del preset
            self._created = True
            return _make_x86sim_device(name, state="Stopped", home=False)

        def start_device(self, name: str, **_kw: Any) -> NativeBootResult:
            self._started = True
            if self._outcome == "raises":
                raise FabricError("readiness wait failed")
            if self._outcome == "interrupt":
                raise KeyboardInterrupt("interrupted during created start")
            if self._outcome == "non_ready":
                return NativeBootResult(
                    device=name,
                    state="Running",
                    reached_home=False,
                    elapsed_seconds=0.1,
                    device_uuid=None,
                )
            return NativeBootResult(
                device=name,
                state="Running",
                reached_home=True,
                elapsed_seconds=0.1,
                device_uuid=udid_a if self._outcome == "ready_uuid_a" else None,
            )

    # 1. Start raises FabricError -> no cleanup ownership claimed.
    drv_err = LinuxX86SimDriver(
        paths=_make_paths(tmp_path / "r77-create-err"),
        client=_CreatingAdapterClient("raises"),
        turbo_client=turbo,
    )
    res_err = drv_err.boot_device("phone", preset="iphone-18-pro")
    assert res_err.ok is False
    assert res_err.data.get("partial_boot") is False
    assert res_err.data.get("rollback_unauthorized") is True
    s_e, _, u_e, _, uid_e = reconcile_boot_cleanup(
        drv_err, boot_res=res_err, boot_exc=None, created_by_ensure=False
    )
    assert s_e is False and u_e is False and uid_e is None

    # 2. Start returns non-ready -> no cleanup ownership claimed.
    drv_nr = LinuxX86SimDriver(
        paths=_make_paths(tmp_path / "r77-create-nr"),
        client=_CreatingAdapterClient("non_ready"),
        turbo_client=turbo,
    )
    res_nr = drv_nr.boot_device("phone", preset="iphone-18-pro")
    assert res_nr.ok is False
    assert res_nr.data.get("partial_boot") is False
    assert res_nr.data.get("rollback_unauthorized") is True
    s_nr, _, u_nr, _, uid_nr = reconcile_boot_cleanup(
        drv_nr, boot_res=res_nr, boot_exc=None, created_by_ensure=False
    )
    assert s_nr is False and u_nr is False and uid_nr is None

    # 3. Start raises KeyboardInterrupt -> withholds cleanup ownership.
    drv_ki = LinuxX86SimDriver(
        paths=_make_paths(tmp_path / "r77-create-ki"),
        client=_CreatingAdapterClient("interrupt"),
        turbo_client=turbo,
    )
    with pytest.raises(KeyboardInterrupt, match="interrupted during created start") as ki_info:
        drv_ki.boot_device("phone", preset="iphone-18-pro")
    s_ki, _, u_ki, _, uid_ki = reconcile_boot_cleanup(
        drv_ki, boot_res=None, boot_exc=ki_info.value, created_by_ensure=False
    )
    assert s_ki is False and u_ki is False and uid_ki is None

    # 4. Ready without readiness UUID -> succeeds, withholds ownership, does not adopt UUID B.
    drv_ok = LinuxX86SimDriver(
        paths=_make_paths(tmp_path / "r77-create-ok"),
        client=_CreatingAdapterClient("ready_no_uuid"),
        turbo_client=turbo,
    )
    res_ok = drv_ok.boot_device("phone", preset="iphone-18-pro")
    assert res_ok.ok is True
    assert "udid" not in res_ok.data
    assert res_ok.data.get("rollback_unauthorized") is True
    s_ok, _, u_ok, _, uid_ok = reconcile_boot_cleanup(
        drv_ok, boot_res=res_ok, boot_exc=None, created_by_ensure=False
    )
    assert s_ok is False and u_ok is False and uid_ok is None

    # 5. Ready WITH readiness UUID A confirmed by final inventory -> promotes ownership.
    drv_uid = LinuxX86SimDriver(
        paths=_make_paths(tmp_path / "r77-create-uid"),
        client=_CreatingAdapterClient("ready_uuid_a"),
        turbo_client=turbo,
    )
    res_uid = drv_uid.boot_device("phone", preset="iphone-18-pro")
    assert res_uid.ok is True
    assert res_uid.data.get("udid") == udid_a
    assert "rollback_unauthorized" not in res_uid.data
    s_uid, _, u_uid, _, uid_uid = reconcile_boot_cleanup(
        drv_uid, boot_res=res_uid, boot_exc=None, created_by_ensure=False
    )
    assert s_uid is True and u_uid is False and uid_uid == udid_a


@pytest.mark.parametrize("case", ["same", "hung", "gone", "replaced", "invalid", "stopped"])
@pytest.mark.parametrize("legacy", [False, True])
def test_legacy_retry_comparison_is_not_start_authority(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str, legacy: bool
) -> None:
    from dataclasses import replace

    uid = "11111111-aaaa-4bbb-8ccc-111111111111"
    other = "22222222-aaaa-4bbb-8ccc-222222222222"
    paths = _make_paths(tmp_path)
    client = MagicMock()
    dev = replace(_make_x86sim_device("phone"), id=uid)
    client.list_devices.return_value = [dev]
    driver = LinuxX86SimDriver(paths=paths, client=client)
    driver._record_fallback_refusal_guard("phone", uid, allow_exclusive_start=False, strict=True)
    guard = driver._fallback_refusal_guard_path("phone")
    if legacy:
        guard.write_text(
            json.dumps({"device": "phone", "expected_uuid": None, "comparison_uuid": uid}),
            encoding="utf-8",
        )
    if case == "invalid":
        guard.write_text("{", encoding="utf-8")
    if case == "stopped":
        client.list_devices.return_value = [replace(dev, state="Stopped", home=False)]
    scan = driver._list_frozen_records_for_boot
    count = 0

    def change() -> tuple[FrozenDeviceRecord, ...]:
        nonlocal count
        records = scan()
        count += 1
        if count == 2 and case in {"gone", "hung", "replaced"}:
            client.list_devices.return_value = (
                []
                if case == "gone"
                else [replace(dev, hung=case == "hung", id=other if case == "replaced" else uid)]
            )
        return records

    monkeypatch.setattr(driver, "_list_frozen_records_for_boot", change)
    result = driver.boot_device("phone")
    assert result.ok is (case == "same")
    assert guard.exists() is (case != "same")
    client.start_device.assert_not_called()
    client.start_device_by_uuid.assert_not_called()


@pytest.mark.parametrize("phase", ["publish", "remove"])
def test_stale_boot_cannot_replace_or_remove_guard_after_record_retirement(
    tmp_path: Path, phase: str
) -> None:
    paths = _make_paths(tmp_path)
    driver = LinuxX86SimDriver(paths=paths, client=MagicMock())
    a = "11111111-aaaa-4bbb-8ccc-111111111111"
    b = "22222222-aaaa-4bbb-8ccc-222222222222"
    selected = FrozenDeviceRecord(
        device="phone",
        method="sigstop",
        frozen_at="2026-12-14T00:00:00Z",
        device_uuid=a,
        pids=((42424, 123),),
    )
    paths.native_freeze_dir.mkdir(parents=True)
    source = paths.native_freeze_dir / "phone.json"
    source.write_text(json.dumps(selected.to_dict()), encoding="utf-8")
    guard = driver._fallback_refusal_guard_path("phone")
    if phase == "publish":
        driver._record_fallback_refusal_guard("phone", b, strict=True)
        before = guard.read_bytes()
        with pytest.raises(FabricError, match="restricts expected UUID"):
            driver._record_fallback_refusal_guard(
                "phone", a, require_freeze_record=selected, strict=True
            )
        assert guard.read_bytes() == before
    else:
        token = driver._record_fallback_refusal_guard(
            "phone", a, strict=True, require_freeze_record=selected
        )
        before = guard.read_bytes()
        source.unlink()
        driver._clear_fallback_refusal_guard(
            "phone", observed_guard_token=token, require_freeze_record=selected
        )
        assert guard.read_bytes() == before


@pytest.mark.parametrize("change", ["uuid", "authority", "same"])
def test_matching_generation_cannot_weaken_thaw_guard(tmp_path: Path, change: str) -> None:
    paths = _make_paths(tmp_path)
    driver = LinuxX86SimDriver(paths=paths, client=MagicMock())
    uid = "11111111-aaaa-4bbb-8ccc-111111111111"
    other = "22222222-aaaa-4bbb-8ccc-222222222222"
    rec = FrozenDeviceRecord(
        device="phone", method="sigstop", frozen_at="2026-12-14T00:00:00Z", pids=((42424, 123),)
    )
    paths.native_freeze_dir.mkdir(parents=True)
    (paths.native_freeze_dir / "phone.json").write_text(json.dumps(rec.to_dict()), encoding="utf-8")
    token = driver._record_fallback_refusal_guard(
        "phone", uid, strict=True, allow_exclusive_start=False, require_freeze_record=rec
    )
    assert token

    def publish() -> str | None:
        return driver._record_fallback_refusal_guard(
            "phone",
            other if change == "uuid" else uid,
            strict=True,
            allow_exclusive_start=change == "authority",
            require_freeze_record=rec,
        )

    if change == "same":
        assert publish() != token
    else:
        with pytest.raises(FabricError):
            publish()
        assert driver._inspect_fallback_refusal_guard("phone")[-1] == token
    assert driver._inspect_fallback_refusal_guard("phone")[:4] == (True, False, uid, False)


def test_kvm_exception_finalizes_attempt_and_cannot_read_later_wake(tmp_path: Path) -> None:
    manager = MagicMock()
    manager.list_vms.side_effect = KeyboardInterrupt
    driver = LinuxKvmVmDriver(paths=_make_paths(tmp_path), vm_manager=manager)
    with pytest.raises(KeyboardInterrupt):
        driver.boot_device("ci")
    assert driver._active_boot_ctx is None
    manager.last_wake_started = True
    assert driver.last_boot_transition and not driver.last_boot_transition["did_transition"]
    with pytest.raises(FabricError):
        driver.boot_device("-unsafe")
    assert driver._active_boot_ctx is None
