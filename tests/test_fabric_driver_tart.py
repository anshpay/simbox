"""Isolated unit tests for the Bare-Metal Apple Silicon Tart VM Fabric Driver."""

from __future__ import annotations

import errno
import fcntl
import json
import os
import stat
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from simbox.errors import FabricError
from simbox.fabric.drivers import mac_tart_vm
from simbox.fabric.drivers.mac_tart_vm import (
    MAC_TART_VM_SUPPORTED_PLATFORMS,
    MAC_TART_VM_SUPPORTED_STEPS,
    MAX_CONCURRENT_TART_VMS,
    TART_SUPPORTED_OCI_MACOS_RUNTIMES,
    MacTartVmDriver,
    derive_tart_runtimes,
    parse_tart_list_json,
    parse_tart_version,
)
from simbox.fabric.models import (
    BackendKind,
    DeviceSpec,
    HardwareProvenance,
    NodeStatus,
    RouteRequirements,
    SimboxProjectSpec,
    StepKind,
)
from simbox.fabric.protocol import (
    DriverRegistry,
    SimboxDriver,
    reconcile_boot_ownership,
)
from simbox.fabric.router import PolicyRouter
from simbox.fabric.topology import apply_topology
from simbox.paths import SimboxPaths


def _completed(
    argv: list[str],
    *,
    returncode: int = 0,
    stdout: str = "",
    stderr: str = "",
) -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(argv, returncode, stdout, stderr)


def _sysctl_response(
    argv: list[str],
    *,
    hv_vmm_present: str = "0",
    hw_model: str = "Mac15,6",
    cpu_brand: str = "Apple M3 Max",
    mem_bytes: int | None = 64 * 1024**3,
) -> subprocess.CompletedProcess[str] | None:
    if len(argv) == 3 and argv[0] == "/usr/sbin/sysctl" and argv[1] == "-n":
        key = argv[2]
        if key == "kern.hv_vmm_present":
            return _completed(argv, stdout=f"{hv_vmm_present}\n")
        if key == "hw.model":
            return _completed(argv, stdout=f"{hw_model}\n")
        if key == "machdep.cpu.brand_string":
            return _completed(argv, stdout=f"{cpu_brand}\n")
        if key == "hw.memsize" and mem_bytes is not None:
            return _completed(argv, stdout=f"{mem_bytes}\n")
    return None


def _tart_list_payload(entries: list[dict[str, Any]]) -> str:
    return json.dumps(entries)


class _FakePopen:
    """Host-isolated fake Popen process for testing detached ``tart run`` lifecycles."""

    def __init__(
        self,
        argv: list[str],
        *,
        pid: int = 424242,
        poll_sequence: list[int | None] | None = None,
        exit_on_terminate: bool = True,
    ) -> None:
        self.argv = list(argv)
        self.pid = pid
        self._poll_sequence = list(poll_sequence) if poll_sequence is not None else []
        self._exit_on_terminate = exit_on_terminate
        self._returncode: int | None = None
        self.terminated = False
        self.killed = False
        self.wait_calls: list[float | None] = []

    def poll(self) -> int | None:
        if self._returncode is not None:
            return self._returncode
        if self._poll_sequence:
            val = self._poll_sequence.pop(0)
            if val is not None:
                self._returncode = val
            return val
        return None

    def terminate(self) -> None:
        self.terminated = True
        if self._exit_on_terminate:
            self._returncode = -15

    def kill(self) -> None:
        self.killed = True
        self._returncode = -9

    def wait(self, timeout: float | None = None) -> int:
        self.wait_calls.append(timeout)
        if self._returncode is None:
            raise subprocess.TimeoutExpired(self.argv, timeout or 0.0)
        return self._returncode


def _write_sla_ledger(paths: SimboxPaths, reservations: dict[str, dict[str, Any]]) -> Path:
    ledger_path = paths.home / "fabric" / "tart-sla.json"
    ledger_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    ledger_path.write_text(
        json.dumps({"schema_version": 1, "reservations": reservations}, indent=2) + "\n",
        encoding="utf-8",
    )
    os.chmod(ledger_path, 0o600)
    return ledger_path


def _read_sla_ledger(paths: SimboxPaths) -> dict[str, Any]:
    ledger_path = paths.home / "fabric" / "tart-sla.json"
    if not ledger_path.exists():
        return {"schema_version": 1, "reservations": {}}
    return json.loads(ledger_path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Protocol, defaults & properties
# ---------------------------------------------------------------------------


class TestMacTartVmDriverProtocolAndProperties:
    def test_protocol_conformance_and_registry(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mac_tart_vm.sys, "platform", "linux")
        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        assert isinstance(driver, SimboxDriver)
        assert driver.backend is BackendKind.MAC_TART_VM
        assert driver.node_id == "local-mac-tart-vm"
        assert driver.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert MAX_CONCURRENT_TART_VMS == 2

        registry = DriverRegistry()
        registry.register(driver)
        assert registry.get(BackendKind.MAC_TART_VM) is driver

    def test_constructor_validation(self, tmp_path: Path) -> None:
        with pytest.raises(FabricError, match="paths must be a SimboxPaths"):
            MacTartVmDriver(paths="not-a-paths")  # type: ignore[arg-type]
        with pytest.raises(FabricError):
            MacTartVmDriver(node_id="-bad-node")
        with pytest.raises(FabricError):
            MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "h"), tart_timeout=True)  # type: ignore[arg-type]
        with pytest.raises(FabricError):
            MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "h"), poll_interval=0.0)

    def test_provenance_property_never_spawns_subprocesses_and_reflects_probe_result(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mac_tart_vm.sys, "platform", "darwin")
        monkeypatch.setattr("simbox.fabric.protocol.platform.machine", lambda: "arm64")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: {
                "sysctl": "/usr/sbin/sysctl",
                "tart": "/opt/homebrew/bin/tart",
            }.get(name),
        )

        # Before probe_capabilities(), `.provenance` MUST NOT run sysctl or any subprocess!
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: (_ for _ in ()).throw(
                AssertionError(f".provenance must never spawn subprocess: {argv}")
            ),
        )
        bm_driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "h1"))
        assert bm_driver.provenance is HardwareProvenance.EXTERNAL_PROVIDER

        # Registering on Darwin must also never run sysctl!
        reg = DriverRegistry()
        reg.register(bm_driver)
        assert bm_driver.provenance is HardwareProvenance.EXTERNAL_PROVIDER

        # Bare-metal Apple Silicon probe -> caches APPLE_HARDWARE.
        def _run_bare_metal(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            if argv[1] == "--version":
                return _completed(argv, stdout="2.24.0\n")
            if argv[1] == "list":
                return _completed(argv, stdout="[]")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _run_bare_metal)
        bm_manifest = bm_driver.probe_capabilities()
        assert bm_manifest.provenance is HardwareProvenance.APPLE_HARDWARE
        assert bm_driver.provenance is HardwareProvenance.APPLE_HARDWARE

        # Nested VirtualMac2,1 -> EXTERNAL_PROVIDER (fail closed!)
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: (
                _sysctl_response(
                    argv,
                    hv_vmm_present="1",
                    hw_model="VirtualMac2,1",
                    cpu_brand="Apple Virtualization Generic CPU",
                )
                or _completed(argv, returncode=1)
            ),
        )
        nested_driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "h2"))
        assert nested_driver.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert nested_driver.probe_capabilities().provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert nested_driver.provenance is HardwareProvenance.EXTERNAL_PROVIDER

        # Bare-metal Intel Mac -> EXTERNAL_PROVIDER (fail closed!)
        monkeypatch.setattr("simbox.fabric.protocol.platform.machine", lambda: "x86_64")
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: (
                _sysctl_response(
                    argv,
                    hv_vmm_present="0",
                    hw_model="MacBookPro16,1",
                    cpu_brand="Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz",
                )
                or _completed(argv, returncode=1)
            ),
        )
        intel_driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "h3"))
        assert intel_driver.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert intel_driver.probe_capabilities().provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert intel_driver.provenance is HardwareProvenance.EXTERNAL_PROVIDER


# ---------------------------------------------------------------------------
# Upstream Tart JSON & version parsers
# ---------------------------------------------------------------------------


class TestTartParsersAndRuntimes:
    def test_parse_tart_version_strict_ascii(self) -> None:
        assert parse_tart_version("2.24.0-43b9ab2\n") == "2.24.0-43b9ab2"
        assert parse_tart_version("2.24.0\n") == "2.24.0"
        assert parse_tart_version("tart 2.25.1\r\n") == "2.25.1"
        assert parse_tart_version("2.24.0abc\n") is None
        assert parse_tart_version("\u0662.\u0662\u0664.\u0660\n") is None
        assert parse_tart_version("") is None
        assert parse_tart_version("error: tart failed\n") is None

    def test_parse_tart_list_json_capitalized_and_precedence(self) -> None:
        raw = _tart_list_payload(
            [
                {
                    "Source": "local",
                    "Name": "macos-27-golden",
                    "Disk": 80,
                    "Size": 42,
                    "State": "running",
                    "Running": True,
                },
                {
                    "Source": "local",
                    "Name": "macos-26-tahoe",
                    "Disk": 50,
                    "Size": 25.5,
                    "State": "suspended",
                    "Running": False,
                    # Lowercase conflicting keys MUST lose to capitalized upstream keys!
                    "running": True,
                    "state": "running",
                    "name": "wrong-name",
                },
                {
                    # Lowercase-only fallback
                    "source": "local",
                    "name": "macos-15-sequoia",
                    "disk": 40,
                    "size": 19,
                    "state": "stopped",
                    "running": False,
                },
            ]
        )
        parsed = parse_tart_list_json(raw)
        assert [vm["name"] for vm in parsed] == [
            "macos-15-sequoia",
            "macos-26-tahoe",
            "macos-27-golden",
        ]
        by_name = {vm["name"]: vm for vm in parsed}

        assert by_name["macos-27-golden"] == {
            "name": "macos-27-golden",
            "device_id": "macos-27-golden",
            "source": "local",
            "state": "running",
            "running": True,
            "disk": 80,
            "size": 42,
            "platform": "macos",
        }
        assert by_name["macos-26-tahoe"] == {
            "name": "macos-26-tahoe",
            "device_id": "macos-26-tahoe",
            "source": "local",
            "state": "suspended",
            "running": False,
            "disk": 50,
            "size": 25.5,
            "platform": "macos",
        }
        assert by_name["macos-15-sequoia"]["state"] == "stopped"
        assert by_name["macos-15-sequoia"]["running"] is False

    def test_parse_tart_list_json_rejects_malformed_and_truncated(self) -> None:
        with pytest.raises(FabricError, match="Empty JSON"):
            parse_tart_list_json("   ")
        with pytest.raises(FabricError, match="Truncated JSON"):
            parse_tart_list_json("[output truncated]\n[]")
        with pytest.raises(FabricError, match="Malformed JSON"):
            parse_tart_list_json('[{"Name": "a", "Disk": NaN}]')
        with pytest.raises(FabricError, match="expected a JSON array"):
            parse_tart_list_json('{"vms": []}')

    def test_derive_tart_runtimes_and_router_matching(self) -> None:
        vms = [
            {"name": "macos-26-tahoe"},
            {"name": "macos-27.2-dev"},
            {"name": "ghcr.io/cirruslabs/macos-sequoia-xcode:latest"},
            {"name": "custom-ci-box"},
        ]
        runtimes = derive_tart_runtimes(vms)
        assert "macos" in runtimes
        assert "macos-26-tahoe" in runtimes
        assert "macos-26" in runtimes
        assert "macos-27.2-dev" in runtimes
        assert "macos-27.2" in runtimes
        assert "macos-27" in runtimes
        assert "macos-15" in runtimes
        assert "custom-ci-box" in runtimes
        # Unsafe OCI ref with '/' must not leak into NodeCapabilityManifest.supported_runtimes
        assert all("/" not in token for token in runtimes)


# ---------------------------------------------------------------------------
# Capability probing & bare-metal Apple Silicon gate
# ---------------------------------------------------------------------------


class TestProbeCapabilities:
    def test_non_darwin_short_circuits_with_zero_subprocesses(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mac_tart_vm.sys, "platform", "linux")
        calls: list[list[str]] = []

        def _forbid_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(argv))
            raise AssertionError(f"Unexpected subprocess on non-Darwin: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _forbid_run)
        monkeypatch.setattr("simbox.fabric.darwin_host.run_bounded", _forbid_run)

        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        manifest = driver.probe_capabilities(
            node_id="tart-linux-check",
            labels=("ci",),
            deadline=time.monotonic() + 10.0,
        )
        assert calls == []
        assert manifest.status is NodeStatus.UNSUPPORTED
        assert manifest.backend is BackendKind.MAC_TART_VM
        assert manifest.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert driver.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert manifest.supported_steps == ()
        assert manifest.supported_platforms == ()
        assert manifest.supported_runtimes == ()
        assert manifest.labels == ("local", "ci")
        assert any("darwin" in w.lower() for w in manifest.warnings)

    def test_darwin_intel_mac_rejected_without_invoking_tart(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mac_tart_vm.sys, "platform", "darwin")
        monkeypatch.setattr("simbox.fabric.protocol.platform.machine", lambda: "x86_64")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: {
                "sysctl": "/usr/sbin/sysctl",
                "tart": "/opt/homebrew/bin/tart",
            }.get(name),
        )
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            resp = _sysctl_response(
                argv,
                hv_vmm_present="0",
                hw_model="MacBookPro16,1",
                cpu_brand="Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz",
            )
            if resp is not None:
                return resp
            raise AssertionError(f"Should not invoke non-sysctl tool on Intel Mac: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        manifest = driver.probe_capabilities()

        assert manifest.status is NodeStatus.UNSUPPORTED
        assert manifest.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert driver.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert manifest.supported_steps == ()
        assert manifest.supported_platforms == ()
        assert manifest.supported_runtimes == ()
        assert "apple-hardware" not in manifest.labels
        assert "tart" not in manifest.labels
        assert any("intel" in w.lower() for w in manifest.warnings)
        assert all("tart" not in cmd[0] for cmd in seen_cmds)

    def test_darwin_nested_virtual_mac_rejected_without_invoking_tart(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mac_tart_vm.sys, "platform", "darwin")
        monkeypatch.setattr("simbox.fabric.protocol.platform.machine", lambda: "arm64")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: {
                "sysctl": "/usr/sbin/sysctl",
                "tart": "/opt/homebrew/bin/tart",
            }.get(name),
        )
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            resp = _sysctl_response(
                argv,
                hv_vmm_present="1",
                hw_model="VirtualMac2,1",
                cpu_brand="Apple Virtualization Generic CPU",
            )
            if resp is not None:
                return resp
            raise AssertionError(f"Should not invoke non-sysctl tool inside VirtualMac: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        manifest = driver.probe_capabilities()

        assert manifest.status is NodeStatus.UNSUPPORTED
        assert manifest.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert driver.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert manifest.supported_steps == ()
        assert manifest.supported_platforms == ()
        assert any("nested" in w.lower() or "virtualmac" in w.lower() for w in manifest.warnings)
        assert all("tart" not in cmd[0] for cmd in seen_cmds)

    def test_darwin_bare_metal_apple_silicon_ready_and_step_boundaries(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mac_tart_vm.sys, "platform", "darwin")
        monkeypatch.setattr("simbox.fabric.protocol.platform.machine", lambda: "arm64")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: {
                "sysctl": "/usr/sbin/sysctl",
                "tart": "/opt/homebrew/bin/tart",
            }.get(name),
        )

        vms_json = _tart_list_payload(
            [
                {
                    "Source": "local",
                    "Name": "macos-26-tahoe",
                    "Disk": 50,
                    "Size": 22,
                    "State": "stopped",
                    "Running": False,
                },
                {
                    "Source": "local",
                    "Name": "macos-27-ci",
                    "Disk": 60,
                    "Size": 30,
                    "State": "running",
                    "Running": True,
                },
            ]
        )

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv, mem_bytes=64 * 1024**3)
            if resp is not None:
                return resp
            if argv == ["/opt/homebrew/bin/tart", "--version"]:
                return _completed(argv, stdout="2.24.0-43b9ab2\n")
            if argv == ["/opt/homebrew/bin/tart", "list", "--source", "local", "--format", "json"]:
                return _completed(argv, stdout=vms_json)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        manifest = driver.probe_capabilities(labels=("studio-m3",))

        assert manifest.status is NodeStatus.READY
        assert manifest.backend is BackendKind.MAC_TART_VM
        assert manifest.provenance is HardwareProvenance.APPLE_HARDWARE
        assert driver.provenance is HardwareProvenance.APPLE_HARDWARE
        assert manifest.host_os == "darwin"
        assert manifest.host_arch == "arm64"
        assert manifest.memory_gb == 64.0
        assert manifest.gpu_available is True
        assert manifest.gpu_name == "Apple Silicon Metal"
        assert manifest.kvm_available is False
        assert manifest.xcode_version is None
        assert manifest.engine_version == "tart-2.24.0-43b9ab2"
        assert manifest.supported_platforms == MAC_TART_VM_SUPPORTED_PLATFORMS == ("macos",)
        assert (
            manifest.supported_steps
            == MAC_TART_VM_SUPPORTED_STEPS
            == (
                StepKind.BOOT,
                StepKind.DEV_RUN,
            )
        )
        assert manifest.labels == (
            "local",
            "macos",
            "apple-hardware",
            "apple-silicon",
            "tart",
            "studio-m3",
        )
        assert "macos" in manifest.supported_runtimes
        assert "macos-26" in manifest.supported_runtimes
        assert "macos-27" in manifest.supported_runtimes
        assert "macos-26-tahoe" in manifest.supported_runtimes
        assert any("SIMBOX_HOME" in w and "out-of-band" in w for w in manifest.warnings)

        # NEVER advertise host-executed build/sign/test/sweep/verify steps!
        forbidden_steps = (
            StepKind.VERIFY,
            StepKind.BUILD,
            StepKind.SIGN,
            StepKind.ARCHIVE,
            StepKind.RELEASE,
            StepKind.KMP_LINK,
            StepKind.XCODE_ASSET,
            StepKind.XCTEST,
            StepKind.TEST,
            StepKind.SWEEP,
        )
        for step in forbidden_steps:
            assert step not in manifest.supported_steps

        # PolicyRouter integration: matches allowed macOS steps, rejects forbidden steps & iOS.
        router = PolicyRouter()
        assert router.explain_route(
            [manifest], RouteRequirements(step=StepKind.BOOT, platform="macos", runtime="macos-26")
        )["matched"]
        assert router.explain_route(
            [manifest],
            RouteRequirements(step=StepKind.DEV_RUN, platform="macos", runtime="macos-27"),
        )["matched"]
        assert not router.explain_route(
            [manifest],
            RouteRequirements(step=StepKind.VERIFY, platform="macos", runtime="macos-27"),
        )["matched"]
        assert not router.explain_route(
            [manifest], RouteRequirements(step=StepKind.SIGN, platform="macos")
        )["matched"]
        assert not router.explain_route(
            [manifest], RouteRequirements(step=StepKind.BUILD, platform="macos")
        )["matched"]
        assert not router.explain_route(
            [manifest], RouteRequirements(step=StepKind.BOOT, platform="ios")
        )["matched"]

        # DriverRegistry.probe_all passes deadline cleanly.
        reg = DriverRegistry()
        reg.register(driver)
        manifests = reg.probe_all(timeout=5.0)
        assert len(manifests) == 1
        assert manifests[0].status is NodeStatus.READY

    def test_darwin_bare_metal_missing_tart_is_offline(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mac_tart_vm.sys, "platform", "darwin")
        monkeypatch.setattr("simbox.fabric.protocol.platform.machine", lambda: "arm64")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/usr/sbin/sysctl" if name == "sysctl" else None,
        )
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: _sysctl_response(argv) or _completed(argv, returncode=1),
        )

        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        manifest = driver.probe_capabilities()
        assert manifest.status is NodeStatus.OFFLINE
        assert manifest.provenance is HardwareProvenance.APPLE_HARDWARE
        assert manifest.supported_steps == ()
        assert manifest.supported_platforms == ()
        assert any("tart cli not found" in w.lower() for w in manifest.warnings)

    def test_darwin_kvm_spoof_rejected_with_linux_kvm_provenance(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mac_tart_vm.sys, "platform", "darwin")
        monkeypatch.setattr("simbox.fabric.protocol.platform.machine", lambda: "arm64")
        monkeypatch.setattr(
            "simbox.fabric.darwin_host.shutil.which",
            lambda name: "/usr/sbin/sysctl" if name == "sysctl" else None,
        )
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: (
                _sysctl_response(
                    argv,
                    hv_vmm_present="1",
                    hw_model="VirtualMac2,1",
                    cpu_brand="QEMU Virtual CPU",
                )
                or _completed(argv, returncode=1)
            ),
        )
        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        manifest = driver.probe_capabilities()
        assert manifest.status is NodeStatus.UNSUPPORTED
        assert manifest.provenance is HardwareProvenance.LINUX_KVM
        assert driver.provenance is HardwareProvenance.LINUX_KVM
        assert manifest.supported_steps == ()

    def test_darwin_bare_metal_tart_list_failure_is_degraded_with_no_steps(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mac_tart_vm.sys, "platform", "darwin")
        monkeypatch.setattr("simbox.fabric.protocol.platform.machine", lambda: "arm64")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: {
                "sysctl": "/usr/sbin/sysctl",
                "tart": "/opt/homebrew/bin/tart",
            }.get(name),
        )

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            if argv == ["/opt/homebrew/bin/tart", "--version"]:
                return _completed(argv, stdout="2.24.0\n")
            if argv == ["/opt/homebrew/bin/tart", "list", "--source", "local", "--format", "json"]:
                return _completed(argv, returncode=1, stderr="Virtualization framework error")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        manifest = driver.probe_capabilities()
        assert manifest.status is NodeStatus.DEGRADED
        assert manifest.supported_steps == ()
        assert manifest.supported_platforms == ()
        assert manifest.engine_version == "tart-2.24.0"

    def test_inconclusive_sysctl_timeout_does_not_overwrite_verified_provenance_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mac_tart_vm.sys, "platform", "darwin")
        monkeypatch.setattr("simbox.fabric.protocol.platform.machine", lambda: "arm64")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: {
                "sysctl": "/usr/sbin/sysctl",
                "tart": "/opt/homebrew/bin/tart",
            }.get(name),
        )

        # 1. Verified bare-metal Apple Silicon probe caches APPLE_HARDWARE.
        def _run_ready(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            if argv[1] == "--version":
                return _completed(argv, stdout="2.24.0\n")
            if argv[1] == "list":
                return _completed(argv, stdout="[]")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _run_ready)
        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        first = driver.probe_capabilities()
        assert first.status is NodeStatus.READY
        assert first.provenance is HardwareProvenance.APPLE_HARDWARE
        assert driver.provenance is HardwareProvenance.APPLE_HARDWARE

        # 2. Bounded probe timing out in sysctl returns non-operational manifest
        #    WITHOUT overwriting the verified APPLE_HARDWARE provenance cache.
        def _run_timeout(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            raise subprocess.TimeoutExpired(argv, 0.01)

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _run_timeout)
        timed_out = driver.probe_capabilities(deadline=time.monotonic() + 0.5)
        assert timed_out.status is NodeStatus.UNSUPPORTED
        assert timed_out.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert timed_out.supported_steps == ()
        assert driver.provenance is HardwareProvenance.APPLE_HARDWARE

        # 3. A conclusive negative classification MUST replace the cached positive result.
        monkeypatch.setattr("simbox.fabric.protocol.platform.machine", lambda: "x86_64")
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: (
                _sysctl_response(
                    argv,
                    hv_vmm_present="0",
                    hw_model="MacBookPro16,1",
                    cpu_brand="Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz",
                )
                or _completed(argv, returncode=1)
            ),
        )
        intel = driver.probe_capabilities()
        assert intel.status is NodeStatus.UNSUPPORTED
        assert intel.provenance is HardwareProvenance.EXTERNAL_PROVIDER
        assert driver.provenance is HardwareProvenance.EXTERNAL_PROVIDER

    def test_memory_probe_failure_reports_unknown_zero_gb_and_warns(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(mac_tart_vm.sys, "platform", "darwin")
        monkeypatch.setattr("simbox.fabric.protocol.platform.machine", lambda: "arm64")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: {
                "sysctl": "/usr/sbin/sysctl",
                "tart": "/opt/homebrew/bin/tart",
            }.get(name),
        )

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv == ["/usr/sbin/sysctl", "-n", "hw.memsize"]:
                return _completed(argv, returncode=1, stderr="sysctl: hw.memsize unavailable")
            resp = _sysctl_response(argv, mem_bytes=None)
            if resp is not None:
                return resp
            if argv[1] == "--version":
                return _completed(argv, stdout="2.24.0\n")
            if argv[1] == "list":
                return _completed(argv, stdout="[]")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        manifest = driver.probe_capabilities()
        assert manifest.status is NodeStatus.READY
        assert manifest.memory_gb == 0.0
        assert any("hw.memsize" in w and "memory_gb=0.0" in w for w in manifest.warnings)

    def test_fresh_tart_host_with_zero_local_vms_routes_documented_oci_runtime_to_ensure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R2 #1: fresh Tart host (0 local VMs) must route OCI runtime into ensure_device."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(mac_tart_vm.sys, "platform", "darwin")
        monkeypatch.setattr("simbox.fabric.protocol.platform.machine", lambda: "arm64")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: {
                "sysctl": "/usr/sbin/sysctl",
                "tart": "/opt/homebrew/bin/tart",
            }.get(name),
        )

        oci_ref = "ghcr.io/cirruslabs/macos-tahoe-base:latest"
        cloned = False
        running = False
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal cloned, running
            seen_cmds.append(list(argv))
            resp = _sysctl_response(argv)
            if resp is not None:
                return resp
            if argv[1] == "--version":
                return _completed(argv, stdout="2.24.0\n")
            if argv[1] == "list":
                entries = (
                    [
                        {
                            "Source": "local",
                            "Name": "macos-26-oci",
                            "State": "running" if running else "stopped",
                            "Running": running,
                        }
                    ]
                    if cloned
                    else []
                )
                return _completed(argv, stdout=_tart_list_payload(entries))
            if argv[1] == "clone":
                cloned = True
                return _completed(argv, returncode=0)
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.88\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal running
            running = True
            return _FakePopen(argv)

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        manifest = driver.probe_capabilities()
        assert manifest.status is NodeStatus.READY
        for expected_rt in TART_SUPPORTED_OCI_MACOS_RUNTIMES:
            assert expected_rt in manifest.supported_runtimes

        registry = DriverRegistry()
        registry.register(driver)
        spec = SimboxProjectSpec(
            project_name="fresh-tart",
            devices=(
                DeviceSpec(
                    name="macos-26-oci",
                    platform="macos",
                    preset=oci_ref,
                    runtime="macos-26",
                    backend=BackendKind.MAC_TART_VM,
                ),
            ),
        )
        apply_res = apply_topology(spec, paths=paths, registry=registry, dry_run=False)
        assert apply_res.ok is True, apply_res.errors
        assert ["/opt/homebrew/bin/tart", "clone", oci_ref, "macos-26-oci"] in seen_cmds

        # Mismatched OCI source runtime MUST still fail closed inside ensure_device().
        bad_spec = DeviceSpec(
            name="macos-26-bad",
            platform="macos",
            preset="ghcr.io/cirruslabs/macos-sequoia-base:latest",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        with pytest.raises(FabricError, match="does not match Tart clone source"):
            driver.ensure_device(bad_spec)


# ---------------------------------------------------------------------------
# list_devices & ensure_device
# ---------------------------------------------------------------------------


class TestListAndEnsureDevice:
    def test_list_devices_returns_structured_dicts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        raw = _tart_list_payload(
            [
                {
                    "Source": "local",
                    "Name": "ci-mac-1",
                    "Disk": 50,
                    "Size": 28,
                    "State": "running",
                    "Running": True,
                }
            ]
        )
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: _completed(argv, stdout=raw),
        )
        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        devices = driver.list_devices()
        assert devices == [
            {
                "name": "ci-mac-1",
                "device_id": "ci-mac-1",
                "source": "local",
                "state": "running",
                "running": True,
                "disk": 50,
                "size": 28,
                "platform": "macos",
            }
        ]

    def test_ensure_device_existing_vm_not_modified(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            return _completed(
                argv,
                stdout=_tart_list_payload(
                    [
                        {
                            "Source": "local",
                            "Name": "dev-mac",
                            "Disk": 50,
                            "Size": 20,
                            "State": "stopped",
                            "Running": False,
                        }
                    ]
                ),
            )

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        spec = DeviceSpec(name="dev-mac", platform="macos", preset="macos-26-base")
        res = driver.ensure_device(spec)

        assert res.ok is True
        assert res.action == "ensure-device"
        assert res.data["action"] == "exists"
        assert res.data["created"] is False
        assert res.data["device_id"] == "dev-mac"
        assert len(seen_cmds) == 1
        assert seen_cmds[0] == [
            "/opt/homebrew/bin/tart",
            "list",
            "--source",
            "local",
            "--format",
            "json",
        ]

    def test_ensure_device_clones_when_absent_and_never_deletes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(argv, stdout="[]")
            if argv[1] == "clone":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected tart command: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        spec = DeviceSpec(name="ci-runner-1", platform="macos", preset="macos-26-template")
        res = driver.ensure_device(spec)

        assert res.ok is True
        assert res.data["action"] == "cloned"
        assert res.data["created"] is True
        assert seen_cmds == [
            ["/opt/homebrew/bin/tart", "list", "--source", "local", "--format", "json"],
            ["/opt/homebrew/bin/tart", "clone", "macos-26-template", "ci-runner-1"],
        ]
        assert all("delete" not in cmd for cmd in seen_cmds)

    def test_ensure_device_rejects_non_macos_and_invalid_inputs(self, tmp_path: Path) -> None:
        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        ios_spec = DeviceSpec(name="iphone-1", platform="ios", preset="iPhone 18 Pro")
        with pytest.raises(FabricError, match="only supports platform 'macos'"):
            driver.ensure_device(ios_spec)

        dry = driver.ensure_device(
            DeviceSpec(name="mac-dry", platform="macos", preset="macos-26-base"),
            dry_run=True,
        )
        assert dry.ok is True
        assert dry.data["dry_run"] is True

    def test_ensure_device_accepts_oci_source_end_to_end(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        oci_ref = "ghcr.io/cirruslabs/macos-tahoe-base:latest"
        spec = DeviceSpec(
            name="macos-26-oci",
            platform="macos",
            preset=oci_ref,
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        spec_from_dict = DeviceSpec.from_dict(
            {
                "name": "macos-26-oci",
                "platform": "macos",
                "preset": oci_ref,
                "runtime": "macos-26",
                "backend": "mac-tart-vm",
            }
        )
        assert spec_from_dict == spec

        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(argv, stdout="[]")
            if argv[1] == "clone":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        res = driver.ensure_device(spec)
        assert res.ok is True
        assert res.data["action"] == "cloned"
        assert res.data["source"] == oci_ref
        assert ["/opt/homebrew/bin/tart", "clone", oci_ref, "macos-26-oci"] in seen_cmds

    def test_ensure_device_validates_runtime_against_source_and_existing_vm(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        driver = MacTartVmDriver(paths=paths)
        seen_cmds: list[list[str]] = []
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # 1. Source mismatch rejected BEFORE dry-run or cloning.
        mismatch_source = DeviceSpec(
            name="ci-mac",
            platform="macos",
            preset="macos-15-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        with pytest.raises(FabricError, match="does not match Tart clone source"):
            driver.ensure_device(mismatch_source, dry_run=True)
        with pytest.raises(FabricError, match="does not match Tart clone source"):
            driver.ensure_device(mismatch_source, dry_run=False)

        oci_mismatch = DeviceSpec(
            name="ci-mac",
            platform="macos",
            preset="ghcr.io/cirruslabs/macos-sequoia-base:latest",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        with pytest.raises(FabricError, match="does not match Tart clone source"):
            driver.ensure_device(oci_mismatch, dry_run=True)

        # 2. Existing VM mismatch rejected WITHOUT modifying or cloning the VM.
        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "macos-15-dev",
                                "State": "stopped",
                                "Running": False,
                            },
                            {
                                "Source": "local",
                                "Name": "macos-26-dev",
                                "State": "stopped",
                                "Running": False,
                            },
                        ]
                    ),
                )
            raise AssertionError(f"Must not mutate existing VM: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        existing_mismatch = DeviceSpec(
            name="macos-15-dev",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        with pytest.raises(FabricError, match="does not match existing Tart VM"):
            driver.ensure_device(existing_mismatch)
        assert all(cmd[1] != "clone" for cmd in seen_cmds)

        # 3. Matching existing VM succeeds cleanly.
        existing_match = DeviceSpec(
            name="macos-26-dev",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        ok_res = driver.ensure_device(existing_match)
        assert ok_res.ok is True
        assert ok_res.data["action"] == "exists"

    def test_ensure_device_records_clone_provenance_for_unversioned_destination_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R2 #2: re-ensuring a cloned VM with unversioned name accepts the same runtime."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        local_vms: list[dict[str, Any]] = [
            {
                "Source": "local",
                "Name": "preexisting-runner",
                "State": "stopped",
                "Running": False,
            }
        ]
        clone_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(local_vms))
            if argv[1] == "clone":
                clone_cmds.append(list(argv))
                local_vms.append(
                    {
                        "Source": "local",
                        "Name": argv[3],
                        "State": "stopped",
                        "Running": False,
                    }
                )
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths)

        # 1. Clone macos-26-base -> ci-runner (unversioned destination) with runtime=macos-26.
        spec = DeviceSpec(
            name="ci-runner",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        first = driver.ensure_device(spec)
        assert first.ok is True
        assert first.data["action"] == "cloned"
        assert len(clone_cmds) == 1

        meta_path = paths.home / "fabric" / "tart-vm-meta.json"
        assert meta_path.is_file()
        assert stat.S_IMODE(meta_path.stat().st_mode) == 0o600

        # 2. Re-ensuring the exact same spec succeeds using recorded clone provenance!
        second = driver.ensure_device(spec)
        assert second.ok is True
        assert second.data["action"] == "exists"
        assert second.data["recorded_source"] == "macos-26-base"
        assert len(clone_cmds) == 1

        # 3. Requesting a conflicting runtime for ci-runner fails closed without modifying it.
        conflict_spec = DeviceSpec(
            name="ci-runner",
            platform="macos",
            preset="macos-15-base",
            runtime="macos-15",
            backend=BackendKind.MAC_TART_VM,
        )
        with pytest.raises(FabricError, match="does not match existing Tart VM"):
            driver.ensure_device(conflict_spec)

        # 4. Pre-existing VM WITHOUT clone provenance record MUST still fail closed!
        preexisting_spec = DeviceSpec(
            name="preexisting-runner",
            platform="macos",
            preset="macos-26-base",
            runtime="macos-26",
            backend=BackendKind.MAC_TART_VM,
        )
        with pytest.raises(FabricError, match="does not match existing Tart VM"):
            driver.ensure_device(preexisting_spec)

        # 5. Cloned minor-version provenance (macos-26.2) is surfaced by probe_capabilities
        #    ONLY while that VM remains in live local inventory.
        minor_spec = DeviceSpec(
            name="minor-runner",
            platform="macos",
            preset="macos-26.2-base",
            runtime="macos-26.2",
            backend=BackendKind.MAC_TART_VM,
        )
        minor_res = driver.ensure_device(minor_spec)
        assert minor_res.ok is True
        assert minor_res.data["action"] == "cloned"

        monkeypatch.setattr(mac_tart_vm.sys, "platform", "darwin")
        monkeypatch.setattr(mac_tart_vm, "normalize_host_arch", lambda: "arm64")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: {
                "sysctl": "/usr/sbin/sysctl",
                "tart": "/opt/homebrew/bin/tart",
            }.get(name),
        )

        def _fake_probe_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            sys_res = _sysctl_response(argv)
            if sys_res is not None:
                return sys_res
            if argv == ["/opt/homebrew/bin/tart", "--version"]:
                return _completed(argv, stdout="2.24.0\n")
            if argv[1] == "list":
                return _completed(argv, stdout=_tart_list_payload(local_vms))
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_probe_run)

        manifest_with_minor = driver.probe_capabilities()
        assert manifest_with_minor.status is NodeStatus.READY
        assert "macos-26.2" in manifest_with_minor.supported_runtimes

        # Remove minor-runner from live inventory: stale metadata entry must NOT be advertised.
        local_vms[:] = [vm for vm in local_vms if vm["Name"] != "minor-runner"]
        manifest_after_delete = driver.probe_capabilities()
        assert "macos-26.2" not in manifest_after_delete.supported_runtimes

    def test_ensure_device_serializes_concurrent_clones_with_ensure_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R2 test 1075: verify lock held in both list & clone via deterministic events."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        clone_started = threading.Event()
        second_blocked_on_lock = threading.Event()
        allow_clone_finish = threading.Event()
        clone_count = 0
        cloned_exists = False
        list_lock_verified_count = 0
        clone_lock_verified = False
        list_calls_while_clone_active = 0
        clone_active = False

        def _assert_ensure_lock_held() -> None:
            lock_path = paths.home / "fabric" / "tart-ensure.lock"
            assert stat.S_IMODE(lock_path.stat().st_mode) == 0o600
            probe_fd = os.open(lock_path, os.O_RDWR)
            try:
                with pytest.raises(BlockingIOError):
                    real_flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(probe_fd)

        real_flock = fcntl.flock

        def _spy_flock(fd: int, op: int) -> None:
            try:
                real_flock(fd, op)
            except BlockingIOError:
                if clone_active:
                    second_blocked_on_lock.set()
                raise

        monkeypatch.setattr(mac_tart_vm.fcntl, "flock", _spy_flock)

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal clone_count, cloned_exists, list_lock_verified_count
            nonlocal clone_lock_verified, list_calls_while_clone_active, clone_active
            if argv[1] == "list":
                if clone_active:
                    list_calls_while_clone_active += 1
                _assert_ensure_lock_held()
                list_lock_verified_count += 1
                entries = (
                    [
                        {
                            "Source": "local",
                            "Name": "shared-vm",
                            "State": "stopped",
                            "Running": False,
                        }
                    ]
                    if cloned_exists
                    else []
                )
                return _completed(argv, stdout=_tart_list_payload(entries))
            if argv[1] == "clone":
                _assert_ensure_lock_held()
                clone_lock_verified = True
                clone_count += 1
                clone_active = True
                clone_started.set()
                assert allow_clone_finish.wait(timeout=5.0)
                cloned_exists = True
                clone_active = False
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, clone_timeout=10.0)
        spec = DeviceSpec(name="shared-vm", platform="macos", preset="macos-26-base")
        results: list[Any] = []
        errors: list[BaseException] = []

        def _worker() -> None:
            try:
                results.append(driver.ensure_device(spec))
            except BaseException as exc:
                errors.append(exc)

        t1 = threading.Thread(target=_worker)
        t1.start()
        assert clone_started.wait(timeout=5.0)

        t2 = threading.Thread(target=_worker)
        t2.start()
        # Deterministic event synchronization: confirm t2 actually hit lock contention
        # before releasing t1's clone, with zero inventory reads during the active clone!
        assert second_blocked_on_lock.wait(timeout=5.0)
        assert list_calls_while_clone_active == 0
        allow_clone_finish.set()
        t1.join(timeout=5.0)
        t2.join(timeout=5.0)

        assert errors == []
        assert list_lock_verified_count == 2
        assert clone_lock_verified is True
        assert list_calls_while_clone_active == 0
        assert clone_count == 1
        assert sorted(r.data["action"] for r in results) == ["cloned", "exists"]

        # Symlinked tart-ensure.lock fails closed.
        paths2 = SimboxPaths(home=tmp_path / "home-symlink")
        (paths2.home / "fabric").mkdir(mode=0o700, parents=True)
        outside = tmp_path / "outside-ensure"
        outside.write_text("x", encoding="utf-8")
        os.symlink(outside, paths2.home / "fabric" / "tart-ensure.lock")
        driver2 = MacTartVmDriver(paths=paths2)
        with pytest.raises(FabricError, match="Tart ensure lock"):
            driver2.ensure_device(spec)


# ---------------------------------------------------------------------------
# Apple 2-VM-per-host SLA admission control
# ---------------------------------------------------------------------------


class TestTartSlaAdmissionControl:
    def test_rejects_third_vm_when_two_live_vms_running(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        vms_json = _tart_list_payload(
            [
                {"Source": "local", "Name": "vm-alpha", "State": "running", "Running": True},
                {"Source": "local", "Name": "vm-beta", "State": "running", "Running": True},
                {"Source": "local", "Name": "vm-gamma", "State": "stopped", "Running": False},
            ]
        )
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: _completed(argv, stdout=vms_json),
        )
        spawn_called = False

        def _forbid_spawn(*_args: Any, **_kwargs: Any) -> Any:
            nonlocal spawn_called
            spawn_called = True
            raise AssertionError("tart run must not be spawned when SLA cap is reached")

        driver = MacTartVmDriver(paths=paths, poll_interval=0.01)
        monkeypatch.setattr(driver, "_spawn_tart_run", _forbid_spawn)

        with pytest.raises(FabricError) as exc_info:
            driver.boot_device("vm-gamma")
        err_msg = str(exc_info.value)
        assert "2" in err_msg and "SLA" in err_msg
        assert "vm-alpha" in err_msg and "vm-beta" in err_msg
        assert spawn_called is False
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition["did_transition"] is False
        assert driver.last_boot_transition["partial_boot"] is False

    def test_rejects_third_vm_combining_live_running_and_live_reservation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        _write_sla_ledger(
            paths,
            {
                "vm-reserved": {
                    "vm_name": "vm-reserved",
                    "pid": os.getpid(),
                    "token": "live-token",
                    "acquired_at": time.time(),
                    "expires_at": time.time() + 120.0,
                }
            },
        )
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        vms_json = _tart_list_payload(
            [
                {"Source": "local", "Name": "vm-running", "State": "running", "Running": True},
                {"Source": "local", "Name": "vm-reserved", "State": "stopped", "Running": False},
                {"Source": "local", "Name": "vm-third", "State": "stopped", "Running": False},
            ]
        )
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: _completed(argv, stdout=vms_json),
        )
        driver = MacTartVmDriver(paths=paths, poll_interval=0.01)
        with pytest.raises(FabricError) as exc_info:
            driver.boot_device("vm-third")
        msg = str(exc_info.value)
        assert "vm-running" in msg and "vm-reserved" in msg

    def test_eperm_pid_liveness_treated_as_alive(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        other_pid = 987654
        _write_sla_ledger(
            paths,
            {
                "vm-other-user": {
                    "vm_name": "vm-other-user",
                    "pid": other_pid,
                    "token": "other-tok",
                    "acquired_at": time.time(),
                    "expires_at": time.time() + 120.0,
                }
            },
        )

        def _fake_kill(pid: int, sig: int) -> None:
            if pid == other_pid and sig == 0:
                raise PermissionError(errno.EPERM, "Operation not permitted")
            raise ProcessLookupError(errno.ESRCH, "No such process")

        monkeypatch.setattr(mac_tart_vm.os, "kill", _fake_kill)
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        vms_json = _tart_list_payload(
            [
                {"Source": "local", "Name": "vm-running", "State": "running", "Running": True},
                {"Source": "local", "Name": "vm-third", "State": "stopped", "Running": False},
            ]
        )
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: _completed(argv, stdout=vms_json),
        )

        driver = MacTartVmDriver(paths=paths, poll_interval=0.01)
        with pytest.raises(FabricError, match="vm-other-user"):
            driver.boot_device("vm-third")

    def test_reconciles_dead_pid_and_expired_reservations_and_persists_before_spawn(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        dead_pid = 876543
        _write_sla_ledger(
            paths,
            {
                "vm-dead": {
                    "vm_name": "vm-dead",
                    "pid": dead_pid,
                    "token": "dead-tok",
                    "acquired_at": time.time() - 10.0,
                    "expires_at": time.time() + 120.0,
                },
                "vm-expired": {
                    "vm_name": "vm-expired",
                    "pid": os.getpid(),
                    "token": "exp-tok",
                    "acquired_at": time.time() - 300.0,
                    "expires_at": time.time() - 1.0,
                },
            },
        )

        real_kill = os.kill

        def _fake_kill(pid: int, sig: int) -> None:
            if pid == dead_pid and sig == 0:
                raise ProcessLookupError(errno.ESRCH, "No such process")
            real_kill(pid, sig)

        monkeypatch.setattr(mac_tart_vm.os, "kill", _fake_kill)
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        list_calls = 0

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls
            if argv[1] == "list":
                list_calls += 1
                # Call 1 (admission): vm-new stopped; Call 2 (poll): vm-new running.
                is_running = list_calls >= 2
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-one",
                                "State": "running",
                                "Running": True,
                            },
                            {
                                "Source": "local",
                                "Name": "vm-new",
                                "State": "running" if is_running else "stopped",
                                "Running": is_running,
                            },
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.9\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        ledger_at_spawn: dict[str, Any] = {}
        lock_mode_at_spawn: int | None = None
        ledger_mode_at_spawn: int | None = None

        driver = MacTartVmDriver(paths=paths, poll_interval=0.01)

        def _fake_spawn(argv: list[str], *, log_fd: int) -> _FakePopen:
            nonlocal ledger_at_spawn, lock_mode_at_spawn, ledger_mode_at_spawn
            assert log_fd >= 0
            ledger_at_spawn = _read_sla_ledger(paths)
            lock_mode_at_spawn = stat.S_IMODE(
                os.stat(paths.home / "fabric" / "tart-sla.lock").st_mode
            )
            ledger_mode_at_spawn = stat.S_IMODE(
                os.stat(paths.home / "fabric" / "tart-sla.json").st_mode
            )
            return _FakePopen(argv)

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        res = driver.boot_device("vm-new", boot_timeout=10.0)
        assert res.ok is True
        # Stale reservations pruned AND vm-new persisted BEFORE tart run spawned!
        assert set(ledger_at_spawn["reservations"].keys()) == {"vm-new"}
        assert lock_mode_at_spawn == 0o600
        assert ledger_mode_at_spawn == 0o600
        # Reservation released once tart list confirmed Running: true!
        assert _read_sla_ledger(paths)["reservations"] == {}

    def test_symlinked_sla_lock_fails_closed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        fabric_dir = paths.home / "fabric"
        fabric_dir.mkdir(mode=0o700, parents=True)
        outside = tmp_path / "outside.txt"
        outside.write_text("nope", encoding="utf-8")
        os.symlink(outside, fabric_dir / "tart-sla.lock")

        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        driver = MacTartVmDriver(paths=paths, poll_interval=0.01)
        with pytest.raises(FabricError, match="Tart SLA lock"):
            driver.boot_device("vm-1")

    def test_two_live_reservations_block_third_and_duplicate_vm_blocked(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        _write_sla_ledger(
            paths,
            {
                "vm-a": {
                    "vm_name": "vm-a",
                    "pid": os.getpid(),
                    "token": "tok-a",
                    "acquired_at": time.time(),
                    "expires_at": time.time() + 120.0,
                },
                "vm-b": {
                    "vm_name": "vm-b",
                    "pid": os.getpid(),
                    "token": "tok-b",
                    "acquired_at": time.time(),
                    "expires_at": time.time() + 120.0,
                },
            },
        )
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        vms_json = _tart_list_payload(
            [
                {"Source": "local", "Name": "vm-a", "State": "stopped", "Running": False},
                {"Source": "local", "Name": "vm-b", "State": "stopped", "Running": False},
                {"Source": "local", "Name": "vm-c", "State": "stopped", "Running": False},
            ]
        )
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: _completed(argv, stdout=vms_json),
        )
        driver = MacTartVmDriver(paths=paths, poll_interval=0.01)
        with pytest.raises(FabricError, match="vm-a, vm-b"):
            driver.boot_device("vm-c")
        with pytest.raises(FabricError, match="already has an active startup reservation"):
            driver.boot_device("vm-a")

    def test_corrupt_sla_ledger_fails_closed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        ledger_path = paths.home / "fabric" / "tart-sla.json"
        ledger_path.parent.mkdir(mode=0o700, parents=True)
        ledger_path.write_text("{corrupt-json", encoding="utf-8")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        vms_json = _tart_list_payload(
            [{"Source": "local", "Name": "vm-1", "State": "stopped", "Running": False}]
        )
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: _completed(argv, stdout=vms_json),
        )
        driver = MacTartVmDriver(paths=paths, poll_interval=0.01)
        with pytest.raises(FabricError, match="Corrupt Tart SLA ledger"):
            driver.boot_device("vm-1")

    def test_concurrent_stop_never_removes_another_boots_active_reservation_3vm_race(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Astra P1 #1 / CR 1916: stop_device on VM B must not clear Boot B's live SLA token."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # State: VM A is running; VM B and VM C are stopped.
        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-a",
                                "State": "running",
                                "Running": True,
                            },
                            {
                                "Source": "local",
                                "Name": "vm-b",
                                "State": "stopped",
                                "Running": False,
                            },
                            {
                                "Source": "local",
                                "Name": "vm-c",
                                "State": "stopped",
                                "Running": False,
                            },
                        ]
                    ),
                )
            if argv[1] == "stop":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.01)

        boot_b_reserved = threading.Event()
        allow_boot_b_continue = threading.Event()
        real_open_log = driver._open_vm_log_fd

        def _hook_open_log(vm_name: str) -> tuple[int, Path]:
            if vm_name == "vm-b":
                boot_b_reserved.set()
                assert allow_boot_b_continue.wait(timeout=5.0)
            return real_open_log(vm_name)

        monkeypatch.setattr(driver, "_open_vm_log_fd", _hook_open_log)
        monkeypatch.setattr(
            driver,
            "_spawn_tart_run",
            lambda argv, **_kw: _FakePopen(argv, poll_sequence=[1]),
        )

        boot_b_results: list[Any] = []
        t_boot_b = threading.Thread(
            target=lambda: boot_b_results.append(driver.boot_device("vm-b", boot_timeout=5.0))
        )
        t_boot_b.start()
        assert boot_b_reserved.wait(timeout=5.0)

        # Boot B has persisted its reservation token before spawning `tart run`.
        before_stop = _read_sla_ledger(paths)["reservations"]
        assert "vm-b" in before_stop
        token_b = before_stop["vm-b"]["token"]
        assert token_b

        # Concurrent stop_device("vm-b") sees vm-b as stopped — MUST NOT remove token_b!
        stop_res = driver.stop_device("vm-b")
        assert stop_res.ok is True
        after_stop = _read_sla_ledger(paths)["reservations"]
        assert "vm-b" in after_stop
        assert after_stop["vm-b"]["token"] == token_b

        # Attempting to boot VM C while VM A is running and VM B holds its reservation
        # MUST fail closed under the 2-VM Apple SLA cap!
        with pytest.raises(FabricError) as exc_info:
            driver.boot_device("vm-c", boot_timeout=5.0)
        assert "vm-a" in str(exc_info.value) and "vm-b" in str(exc_info.value)

        allow_boot_b_continue.set()
        t_boot_b.join(timeout=5.0)
        assert len(boot_b_results) == 1
        assert _read_sla_ledger(paths)["reservations"] == {}

    def test_save_sla_ledger_post_replace_failure_recovers_only_own_token(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR 1469: failure after atomic_write_json publishes ledger cleans up own token only."""
        paths = SimboxPaths(home=tmp_path / "home")
        _write_sla_ledger(
            paths,
            {
                "vm-other": {
                    "vm_name": "vm-other",
                    "pid": os.getpid(),
                    "token": "other-live-token",
                    "acquired_at": time.time(),
                    "expires_at": time.time() + 120.0,
                }
            },
        )
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        list_calls = 0

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls
            if argv[1] == "list":
                list_calls += 1
                running = list_calls >= 3
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-retry",
                                "State": "running" if running else "stopped",
                                "Running": running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.33\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)

        fail_fsync = True
        real_fsync_dir = mac_tart_vm.fsync_dir

        def _flaky_fsync(directory: Path) -> None:
            if fail_fsync:
                raise OSError(errno.EIO, "simulated post-replace dir fsync failure")
            real_fsync_dir(directory)

        monkeypatch.setattr(mac_tart_vm, "fsync_dir", _flaky_fsync)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        monkeypatch.setattr(driver, "_spawn_tart_run", lambda argv, **_kw: _FakePopen(argv))

        with pytest.raises(FabricError, match="Failed to persist Tart SLA ledger"):
            driver.boot_device("vm-retry", boot_timeout=5.0)

        # Own token was recovered and removed; vm-other's token remained intact!
        ledger = _read_sla_ledger(paths)["reservations"]
        assert "vm-retry" not in ledger
        assert ledger["vm-other"]["token"] == "other-live-token"

        # Immediate retry succeeds once fsync recovers.
        fail_fsync = False
        retry_res = driver.boot_device("vm-retry", boot_timeout=5.0)
        assert retry_res.ok is True
        assert retry_res.data["ip"] == "192.168.64.33"
        assert _read_sla_ledger(paths)["reservations"]["vm-other"]["token"] == "other-live-token"


# ---------------------------------------------------------------------------
# Tart lifecycle: boot, rollback, suspend, stop
# ---------------------------------------------------------------------------


class TestTartLifecycleAndRollback:
    def test_boot_device_already_running_is_noop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        vms_json = _tart_list_payload(
            [{"Source": "local", "Name": "vm-live", "State": "running", "Running": True}]
        )
        monkeypatch.setattr(
            mac_tart_vm,
            "run_bounded",
            lambda argv, **_kw: _completed(argv, stdout=vms_json),
        )
        driver = MacTartVmDriver(paths=paths, poll_interval=0.01)
        monkeypatch.setattr(
            driver,
            "_spawn_tart_run",
            lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("must not spawn")),
        )

        res = driver.boot_device("vm-live")
        assert res.ok is True
        assert res.data["prior_state"] == "running"
        assert res.data["lifecycle_transition"] == "already_running"
        assert res.data["did_transition"] is False
        assert res.data["partial_boot"] is False
        assert res.data["guest_exec_ready"] is False

        started_by_us, already_booted, uncertain, unknown = reconcile_boot_ownership(
            driver,
            boot_res=res,
            boot_exc=None,
            created_by_ensure=False,
        )
        assert (started_by_us, already_booted, uncertain, unknown) == (False, True, False, False)

    def test_boot_device_happy_path_sets_guest_exec_ready_false_and_private_log(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        seen_cmds: list[list[str]] = []
        list_count = 0

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_count
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                list_count += 1
                running = list_count >= 3
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "mac-26",
                                "State": "running" if running else "suspended",
                                "Running": running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.12\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        spawned_argvs: list[list[str]] = []

        def _fake_popen(argv: list[str], **kwargs: Any) -> _FakePopen:
            spawned_argvs.append(list(argv))
            assert kwargs["stdin"] == subprocess.DEVNULL
            assert kwargs["start_new_session"] is True
            assert kwargs["stderr"] == subprocess.STDOUT
            assert isinstance(kwargs["stdout"], int) and kwargs["stdout"] >= 0
            return _FakePopen(argv, pid=5150)

        monkeypatch.setattr(mac_tart_vm.subprocess, "Popen", _fake_popen)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        res = driver.boot_device("mac-26", suspendable=True, boot_timeout=15.0)

        assert res.ok is True
        assert res.data["ip"] == "192.168.64.12"
        assert res.data["guest_exec_ready"] is False
        assert "guest_exec_warning" in res.data
        assert res.data["prior_state"] == "suspended"
        assert res.data["lifecycle_transition"] == "woken"
        assert res.data["did_transition"] is True
        assert res.data["partial_boot"] is False
        assert spawned_argvs == [
            ["/opt/homebrew/bin/tart", "run", "--no-graphics", "--suspendable", "mac-26"]
        ]
        log_path = paths.home / "tart" / "logs" / "mac-26.log"
        assert log_path.is_file()
        assert stat.S_IMODE(log_path.stat().st_mode) == 0o600
        assert any(cmd[:3] == ["/opt/homebrew/bin/tart", "ip", "--wait"] for cmd in seen_cmds)
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition["did_transition"] is True
        assert driver.last_boot_transition["partial_boot"] is False

    def test_boot_device_early_exit_rolls_back_and_releases_reservation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-crash",
                                "State": "stopped",
                                "Running": False,
                            }
                        ]
                    ),
                )
            if argv[1] == "stop":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        fake_proc = _FakePopen(["tart", "run", "vm-crash"], poll_sequence=[1])
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        monkeypatch.setattr(driver, "_spawn_tart_run", lambda _argv, **_kw: fake_proc)

        res = driver.boot_device("vm-crash", boot_timeout=10.0)
        assert res.ok is False
        assert "exited prematurely with status 1" in res.detail
        assert res.data["partial_boot"] is True
        assert res.data["did_transition"] is True
        assert res.data["cleanup_attempted"] is True
        assert ["/opt/homebrew/bin/tart", "stop", "vm-crash"] in seen_cmds
        assert _read_sla_ledger(paths)["reservations"] == {}
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition["partial_boot"] is True
        assert driver.last_boot_transition["did_transition"] is True

    def test_boot_device_timeout_rolls_back_terminates_kills_and_resets_ledger(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-slow",
                                "State": "stopped",
                                "Running": False,
                            }
                        ]
                    ),
                )
            if argv[1] == "stop":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        fake_proc = _FakePopen(["tart", "run", "vm-slow"], exit_on_terminate=False)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        monkeypatch.setattr(driver, "_spawn_tart_run", lambda _argv, **_kw: fake_proc)

        res = driver.boot_device("vm-slow", boot_timeout=0.03)
        assert res.ok is False
        assert "Timed out" in res.detail
        assert res.data["partial_boot"] is True
        assert res.data["did_transition"] is True
        assert fake_proc.terminated is True
        assert fake_proc.killed is True
        assert ["/opt/homebrew/bin/tart", "stop", "vm-slow"] in seen_cmds
        assert _read_sla_ledger(paths)["reservations"] == {}
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition["partial_boot"] is True

        # Subsequent boot_device call resets last_boot_transition cleanly!
        dry = driver.boot_device("vm-slow", dry_run=True, suspendable=False)
        assert dry.ok is True
        assert dry.data["argv"] == ["tart", "run", "--no-graphics", "vm-slow"]
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition["partial_boot"] is False
        assert driver.last_boot_transition["did_transition"] is False

    def test_boot_device_invalid_ip_rolls_back_vm(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        seen_cmds: list[list[str]] = []
        list_count = 0

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_count
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                list_count += 1
                running = list_count == 2
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-badip",
                                "State": "running" if running else "stopped",
                                "Running": running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="not-a-valid-ip\n")
            if argv[1] == "stop":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        fake_proc = _FakePopen(["tart", "run", "vm-badip"])
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        monkeypatch.setattr(driver, "_spawn_tart_run", lambda _argv, **_kw: fake_proc)

        res = driver.boot_device("vm-badip", boot_timeout=10.0)
        assert res.ok is False
        assert "invalid IP address" in res.detail
        assert res.data["partial_boot"] is True
        assert res.data["did_transition"] is True
        assert fake_proc.terminated is True
        assert ["/opt/homebrew/bin/tart", "stop", "vm-badip"] in seen_cmds
        assert _read_sla_ledger(paths)["reservations"] == {}

    def test_boot_device_keyboard_interrupt_rolls_back_and_reraises(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        seen_cmds: list[list[str]] = []
        list_count = 0

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_count
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                list_count += 1
                if list_count == 2:
                    raise KeyboardInterrupt("user cancelled")
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-sigint",
                                "State": "stopped",
                                "Running": False,
                            }
                        ]
                    ),
                )
            if argv[1] == "stop":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        fake_proc = _FakePopen(["tart", "run", "vm-sigint"])
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        monkeypatch.setattr(driver, "_spawn_tart_run", lambda _argv, **_kw: fake_proc)

        with pytest.raises(KeyboardInterrupt):
            driver.boot_device("vm-sigint", boot_timeout=10.0)

        assert fake_proc.terminated is True
        assert ["/opt/homebrew/bin/tart", "stop", "vm-sigint"] in seen_cmds
        assert _read_sla_ledger(paths)["reservations"] == {}
        assert driver.last_boot_transition is not None
        assert driver.last_boot_transition["partial_boot"] is True
        assert driver.last_boot_transition["did_transition"] is True
        assert driver.last_boot_transition["cleanup_attempted"] is True

    def test_failed_resume_of_suspended_vm_never_calls_tart_stop(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Astra P1 #2: failed resume before Running:true MUST preserve suspended VM state."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-saved",
                                "State": "suspended",
                                "Running": False,
                            }
                        ]
                    ),
                )
            if argv[1] == "stop":
                raise AssertionError(
                    "tart stop MUST NOT be invoked on a suspended VM whose resume failed"
                )
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        monkeypatch.setattr(
            driver,
            "_spawn_tart_run",
            lambda argv, **_kw: _FakePopen(argv, poll_sequence=[1]),
        )

        res = driver.boot_device("vm-saved", boot_timeout=5.0)
        assert res.ok is False
        assert "exited prematurely with status 1" in res.detail
        assert res.data["prior_state"] == "suspended"
        assert res.data["partial_boot"] is True
        assert res.data["cleanup_succeeded"] is True
        assert all(cmd[1] != "stop" for cmd in seen_cmds)
        assert _read_sla_ledger(paths)["reservations"] == {}

        # Reconcile ownership reports started_by_us=False so outer rollback won't call stop_device!
        started_by_us, already_booted, uncertain, unknown = reconcile_boot_ownership(
            driver,
            boot_res=res,
            boot_exc=None,
            created_by_ensure=False,
        )
        assert (started_by_us, already_booted, uncertain, unknown) == (False, False, False, False)

    def test_boot_device_post_ip_child_exit_routes_to_failure_rollback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR 1579: child exiting after tart ip returns must never report ok=True."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        seen_cmds: list[list[str]] = []
        list_count = 0
        # poll() returns None during wait loop, then 1 right after `tart ip` succeeds!
        fake_proc = _FakePopen(["tart", "run", "vm-postip"], poll_sequence=[None, 1])

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal list_count
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                list_count += 1
                running = list_count == 2
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-postip",
                                "State": "running" if running else "stopped",
                                "Running": running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                return _completed(argv, stdout="192.168.64.22\n")
            if argv[1] == "stop":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        monkeypatch.setattr(driver, "_spawn_tart_run", lambda _argv, **_kw: fake_proc)

        res = driver.boot_device("vm-postip", boot_timeout=10.0)
        assert res.ok is False
        assert "exited with status 1 after IP lease" in res.detail
        assert res.data["partial_boot"] is True
        assert res.data["did_transition"] is True
        assert ["/opt/homebrew/bin/tart", "stop", "vm-postip"] in seen_cmds

    def test_concurrent_boot_transition_records_are_operation_scoped(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR 550-552: Boot A completing must not corrupt concurrent no-op Boot B's ownership."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        vm_a_running = False
        boot_a_in_ip = threading.Event()
        allow_boot_a_ip_return = threading.Event()

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-a",
                                "State": "running" if vm_a_running else "stopped",
                                "Running": vm_a_running,
                            },
                            {
                                "Source": "local",
                                "Name": "vm-b",
                                "State": "running",
                                "Running": True,
                            },
                        ]
                    ),
                )
            if argv[1] == "ip" and argv[-1] == "vm-a":
                boot_a_in_ip.set()
                assert allow_boot_a_ip_return.wait(timeout=5.0)
                return _completed(argv, stdout="192.168.64.50\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_a_running
            vm_a_running = True
            return _FakePopen(argv)

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        res_a_holder: list[Any] = []
        t_a = threading.Thread(
            target=lambda: res_a_holder.append(driver.boot_device("vm-a", boot_timeout=10.0))
        )
        t_a.start()
        assert boot_a_in_ip.wait(timeout=5.0)

        # Boot B runs as a no-op (already running) while Boot A is paused inside `tart ip`.
        res_b = driver.boot_device("vm-b", boot_timeout=10.0)
        assert res_b.ok is True
        assert res_b.data["did_transition"] is False
        assert res_b.data["prior_state"] == "running"

        # Now Boot A finishes `tart ip` BEFORE Boot B reconciles ownership!
        allow_boot_a_ip_return.set()
        t_a.join(timeout=5.0)
        res_a = res_a_holder[0]
        assert res_a.ok is True
        assert res_a.data["did_transition"] is True

        op_a = res_a.data["boot_op_id"]
        op_b = res_b.data["boot_op_id"]
        assert op_a != op_b

        rec_a = driver.get_boot_transition(op_a)
        rec_b = driver.get_boot_transition(op_b)
        assert rec_a is not None and rec_a["did_transition"] is True and rec_a["device"] == "vm-a"
        assert (
            rec_b is not None
            and rec_b["did_transition"] is False
            and rec_b["prior_state"] == "running"
            and rec_b["device"] == "vm-b"
        )

        # Reconciling Boot B MUST STILL report already_booted=True, started_by_us=False!
        started_by_us, already_booted, uncertain, unknown = reconcile_boot_ownership(
            driver,
            boot_res=res_b,
            boot_exc=None,
            created_by_ensure=False,
        )
        assert (started_by_us, already_booted, uncertain, unknown) == (False, True, False, False)

    def test_boot_device_shares_single_startup_deadline_with_separate_rollback_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR 1481: admission time is deducted from one boot_timeout; rollback gets own budget."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        clock = {"now": 1000.0}
        monkeypatch.setattr(mac_tart_vm.time, "monotonic", lambda: clock["now"])
        monkeypatch.setattr(
            mac_tart_vm.time, "sleep", lambda s: clock.__setitem__("now", clock["now"] + s)
        )

        recorded_timeouts: list[tuple[str, float]] = []
        list_calls = 0

        def _fake_run(
            argv: list[str], *, timeout: float, **_kw: Any
        ) -> subprocess.CompletedProcess[str]:
            nonlocal list_calls
            recorded_timeouts.append((argv[1], timeout))
            if argv[1] == "list":
                list_calls += 1
                if list_calls == 1:
                    # Admission list takes 3.0s of the 5.0s boot_timeout budget!
                    clock["now"] += 3.0
                elif list_calls == 2:
                    # Polling takes remaining 2.5s -> exceeds the shared 5.0s startup deadline!
                    clock["now"] += 2.5
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-budget",
                                "State": "stopped",
                                "Running": False,
                            }
                        ]
                    ),
                )
            if argv[1] == "stop":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, tart_timeout=60.0, poll_interval=0.1)
        monkeypatch.setattr(driver, "_spawn_tart_run", lambda argv, **_kw: _FakePopen(argv))

        res = driver.boot_device("vm-budget", boot_timeout=5.0)
        assert res.ok is False
        assert "Timed out after 5s" in res.detail

        # Call 1 (admission list) got <= 5.0s; Call 2 (poll list) got ONLY remaining 2.0s!
        list_timeouts = [t for cmd, t in recorded_timeouts if cmd == "list"]
        assert list_timeouts[0] == pytest.approx(5.0)
        assert list_timeouts[1] == pytest.approx(2.0)

        # Rollback `tart stop` STILL ran with its own positive cleanup budget (30.0s)!
        stop_timeouts = [t for cmd, t in recorded_timeouts if cmd == "stop"]
        assert len(stop_timeouts) == 1
        assert stop_timeouts[0] > 0.0

    def test_boot_device_accepts_validated_oci_preset_and_rejects_bad_oci_preset(
        self, tmp_path: Path
    ) -> None:
        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        oci_ref = "ghcr.io/cirruslabs/macos-tahoe-base:latest"
        res = driver.boot_device("macos-26-oci", preset=oci_ref, dry_run=True)
        assert res.ok is True
        assert res.data["preset"] == oci_ref

        with pytest.raises(FabricError):
            driver.boot_device(
                "macos-26-oci",
                preset="https://ghcr.io/cirruslabs/macos-tahoe-base:latest",
                dry_run=True,
            )

    def test_failed_boot_cleanup_fenced_against_stopping_replacement_boot(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R2 #3: reservation held through IP wait AND cleanup fenced by token ownership."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        # Part A: While Boot A waits on `tart ip` and its child exits, Boot A STILL holds its
        # reservation token so Boot B cannot start a replacement VM before cleanup finishes!
        vm_running = False
        boot_a_in_ip = threading.Event()
        allow_ip_return = threading.Event()
        stop_calls: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal vm_running
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-fence",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                vm_running = False  # Simulate Boot A's VM dying mid-IP wait!
                boot_a_in_ip.set()
                assert allow_ip_return.wait(timeout=5.0)
                return _completed(argv, stdout="192.168.64.44\n")
            if argv[1] == "stop":
                stop_calls.append(list(argv))
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        proc_a = _FakePopen(["tart", "run", "vm-fence"], poll_sequence=[None, 1])

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return proc_a

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        res_a_holder: list[Any] = []
        t_a = threading.Thread(
            target=lambda: res_a_holder.append(driver.boot_device("vm-fence", boot_timeout=10.0))
        )
        t_a.start()
        assert boot_a_in_ip.wait(timeout=5.0)

        # Boot B tries to start vm-fence while Boot A is in `tart ip` -> BLOCKED by Boot A's token!
        with pytest.raises(FabricError, match="already has an active startup reservation"):
            driver.boot_device("vm-fence", boot_timeout=5.0)

        allow_ip_return.set()
        t_a.join(timeout=5.0)
        assert res_a_holder[0].ok is False
        assert _read_sla_ledger(paths)["reservations"] == {}

        # Part B (defense-in-depth): Even if a replacement boot's token is present in
        # tart-sla.json (e.g. after extreme stall/expiry), _cleanup_failed_boot MUST NOT
        # invoke `tart stop <vm_name>`!
        stop_calls.clear()
        _write_sla_ledger(
            paths,
            {
                "vm-fence": {
                    "vm_name": "vm-fence",
                    "pid": os.getpid(),
                    "token": "replacement-boot-token-B",
                    "acquired_at": time.time(),
                    "expires_at": time.time() + 120.0,
                }
            },
        )
        stale_owner_id = "old-boot-id-A"
        stale_proc = _FakePopen(["tart", "run", "vm-fence"])
        reaped = driver._cleanup_failed_boot(
            "/opt/homebrew/bin/tart",
            "vm-fence",
            stale_proc,
            prior_state="stopped",
            running_confirmed=True,
            reservation_token=stale_owner_id,
        )
        assert reaped is True
        assert stale_proc.terminated is True
        assert stop_calls == []
        assert (
            _read_sla_ledger(paths)["reservations"]["vm-fence"]["token"]
            == "replacement-boot-token-B"
        )

        # Part C: When this boot DOES own a near-expiry reservation, _cleanup_failed_boot
        # extends its lease before issuing `tart stop` so no replacement boot can evict it.
        stop_calls.clear()
        owner_id = "active-owner-id-C"
        near_expiry = time.time() + 1.0
        _write_sla_ledger(
            paths,
            {
                "vm-fence": {
                    "vm_name": "vm-fence",
                    "pid": os.getpid(),
                    "token": owner_id,
                    "acquired_at": time.time(),
                    "expires_at": near_expiry,
                }
            },
        )
        owned_proc = _FakePopen(["tart", "run", "vm-fence"])
        reaped_owned = driver._cleanup_failed_boot(
            "/opt/homebrew/bin/tart",
            "vm-fence",
            owned_proc,
            prior_state="stopped",
            running_confirmed=True,
            reservation_token=owner_id,
        )
        assert reaped_owned is True
        assert stop_calls == [["/opt/homebrew/bin/tart", "stop", "vm-fence"]]
        extended_expiry = _read_sla_ledger(paths)["reservations"]["vm-fence"]["expires_at"]
        assert extended_expiry > near_expiry + 20.0

    def test_active_boot_record_survives_128_plus_concurrent_dry_run_evictions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R2 body 620-623: history eviction applies only to completed records."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        vm_running = False
        boot_in_ip = threading.Event()
        allow_ip_return = threading.Event()

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-active",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                boot_in_ip.set()
                assert allow_ip_return.wait(timeout=5.0)
                return _completed(argv, stdout="192.168.64.66\n")
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return _FakePopen(argv)

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        res_holder: list[Any] = []
        t = threading.Thread(
            target=lambda: res_holder.append(driver.boot_device("vm-active", boot_timeout=10.0))
        )
        t.start()
        assert boot_in_ip.wait(timeout=5.0)

        # Flood 150 dry-run boots (> _MAX_TRACKED_BOOT_OPS = 128) while vm-active waits for IP!
        for idx in range(150):
            dry = driver.boot_device(f"dry-{idx}", dry_run=True)
            assert dry.ok is True

        allow_ip_return.set()
        t.join(timeout=5.0)
        res = res_holder[0]
        assert res.ok is True
        tr = res.data["boot_transition"]
        assert tr["device"] == "vm-active"
        assert tr["prior_state"] == "stopped"
        assert tr["did_transition"] is True
        assert tr["partial_boot"] is False
        stored = driver.get_boot_transition(res.data["boot_op_id"])
        assert stored == tr

    def test_startup_reservation_release_uses_remaining_budget_and_defers_to_cleanup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR R2 body 1834: release lock uses remaining startup budget, not default 30s."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        vm_running = False
        ip_done = threading.Event()
        holder_has_lock = threading.Event()
        release_holder = threading.Event()
        seen_cmds: list[list[str]] = []

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-rel",
                                "State": "running" if vm_running else "stopped",
                                "Running": vm_running,
                            }
                        ]
                    ),
                )
            if argv[1] == "ip":
                ip_done.set()
                assert holder_has_lock.wait(timeout=5.0)
                return _completed(argv, stdout="192.168.64.77\n")
            if argv[1] == "stop":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        # Default sla_lock_timeout is large (30s), while boot_timeout is tiny (0.12s).
        driver = MacTartVmDriver(paths=paths, sla_lock_timeout=30.0, poll_interval=0.005)
        fake_proc = _FakePopen(["tart", "run", "vm-rel"])

        def _fake_spawn(argv: list[str], **_kw: Any) -> _FakePopen:
            nonlocal vm_running
            vm_running = True
            return fake_proc

        monkeypatch.setattr(driver, "_spawn_tart_run", _fake_spawn)

        def _lock_holder() -> None:
            assert ip_done.wait(timeout=5.0)
            lock_path = paths.home / "fabric" / "tart-sla.lock"
            fd = os.open(lock_path, os.O_RDWR)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                holder_has_lock.set()
                # Hold slightly past boot_timeout (0.12s), well below sla_lock_timeout (30s).
                time.sleep(0.22)
            finally:
                fcntl.flock(fd, fcntl.LOCK_UN)
                os.close(fd)
                release_holder.set()

        t_holder = threading.Thread(target=_lock_holder)
        t_holder.start()
        t0 = time.monotonic()
        res = driver.boot_device("vm-rel", boot_timeout=0.12)
        elapsed = time.monotonic() - t0
        t_holder.join(timeout=5.0)

        # Failed promptly under the 0.12s startup budget (did NOT wait 30s default SLA timeout!),
        # deferred cleanup ran once lock cleared, stopped VM, and released reservation cleanly!
        assert elapsed < 3.0
        assert res.ok is False
        assert "Timed out" in res.detail
        assert res.data["partial_boot"] is True
        assert ["/opt/homebrew/bin/tart", "stop", "vm-rel"] in seen_cmds
        assert _read_sla_ledger(paths)["reservations"] == {}

    def test_suspend_device_confirms_async_suspended_state(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        seen_cmds: list[list[str]] = []
        poll_states = [
            {"Source": "local", "Name": "vm-susp", "State": "running", "Running": True},
            {"Source": "local", "Name": "vm-susp", "State": "running", "Running": True},
            {"Source": "local", "Name": "vm-susp", "State": "suspended", "Running": False},
        ]

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                current = poll_states.pop(0) if len(poll_states) > 1 else poll_states[0]
                return _completed(argv, stdout=_tart_list_payload([current]))
            if argv[1] == "suspend":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        res = driver.suspend_device("vm-susp", timeout=5.0)

        assert res.ok is True
        assert res.action == "suspend-device"
        assert res.data["prior_state"] == "running"
        assert res.data["state"] == "suspended"
        assert res.data["running"] is False
        assert res.data["lifecycle_transition"] == "suspended"
        assert ["/opt/homebrew/bin/tart", "suspend", "vm-susp"] in seen_cmds
        assert all("delete" not in cmd for cmd in seen_cmds)

    def test_suspend_device_timeout_returns_structured_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-stuck",
                                "State": "running",
                                "Running": True,
                            }
                        ]
                    ),
                )
            if argv[1] == "suspend":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        res = driver.suspend_device("vm-stuck", timeout=0.03)
        assert res.ok is False
        assert res.data["timed_out"] is True
        assert res.data["running"] is True

    def test_stop_device_clears_suspended_state_and_prunes_only_stale_reservations(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        dead_pid = 876541
        _write_sla_ledger(
            paths,
            {
                "vm-dead-stale": {
                    "vm_name": "vm-dead-stale",
                    "pid": dead_pid,
                    "token": "stale-tok",
                    "acquired_at": time.time() - 30.0,
                    "expires_at": time.time() + 120.0,
                },
                "vm-other-live": {
                    "vm_name": "vm-other-live",
                    "pid": os.getpid(),
                    "token": "other-live-tok",
                    "acquired_at": time.time(),
                    "expires_at": time.time() + 120.0,
                },
            },
        )
        real_kill = os.kill

        def _fake_kill(pid: int, sig: int) -> None:
            if pid == dead_pid and sig == 0:
                raise ProcessLookupError(errno.ESRCH, "No such process")
            real_kill(pid, sig)

        monkeypatch.setattr(mac_tart_vm.os, "kill", _fake_kill)
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        seen_cmds: list[list[str]] = []
        stopped_called = False

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal stopped_called
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                state = "stopped" if stopped_called else "suspended"
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-susp-stop",
                                "State": state,
                                "Running": False,
                            }
                        ]
                    ),
                )
            if argv[1] == "stop":
                stopped_called = True
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        res = driver.stop_device("vm-susp-stop")

        assert res.ok is True
        assert res.action == "stop-device"
        assert res.data["prior_state"] == "suspended"
        assert res.data["state"] == "stopped"
        assert res.data["running"] is False
        assert res.data["cleared_suspended_state"] is True
        assert ["/opt/homebrew/bin/tart", "stop", "vm-susp-stop"] in seen_cmds
        assert all("delete" not in cmd for cmd in seen_cmds)
        # Dead-PID stale reservation pruned; live reservation untouched!
        remaining = _read_sla_ledger(paths)["reservations"]
        assert "vm-dead-stale" not in remaining
        assert remaining["vm-other-live"]["token"] == "other-live-tok"

    def test_stop_device_fails_when_tart_stop_leaves_vm_suspended(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """CR 1981 / test 1555: tart stop exiting 0 while VM stays suspended must fail."""
        paths = SimboxPaths(home=tmp_path / "home")
        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-stuck-susp",
                                "State": "suspended",
                                "Running": False,
                            }
                        ]
                    ),
                )
            if argv[1] == "stop":
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        driver = MacTartVmDriver(paths=paths, tart_timeout=0.04, poll_interval=0.005)
        res = driver.stop_device("vm-stuck-susp")

        assert res.ok is False
        assert res.data["state"] == "suspended"
        assert res.data["running"] is False
        assert res.data["cleared_suspended_state"] is False
        assert "saved suspend state was not cleared" in res.detail

    def test_stop_device_running_and_already_stopped_and_dry_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        paths = SimboxPaths(home=tmp_path / "home")
        driver = MacTartVmDriver(paths=paths, poll_interval=0.005)
        dry = driver.stop_device("vm-run", dry_run=True)
        assert dry.ok is True
        assert dry.data["dry_run"] is True
        assert dry.data["argv"] == ["tart", "stop", "vm-run"]

        monkeypatch.setattr(
            mac_tart_vm.shutil,
            "which",
            lambda name: "/opt/homebrew/bin/tart" if name == "tart" else None,
        )
        seen_cmds: list[list[str]] = []
        is_stopped = False

        def _fake_run(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal is_stopped
            seen_cmds.append(list(argv))
            if argv[1] == "list":
                return _completed(
                    argv,
                    stdout=_tart_list_payload(
                        [
                            {
                                "Source": "local",
                                "Name": "vm-run",
                                "State": "stopped" if is_stopped else "running",
                                "Running": not is_stopped,
                            }
                        ]
                    ),
                )
            if argv[1] == "stop":
                is_stopped = True
                return _completed(argv, returncode=0)
            raise AssertionError(f"Unexpected cmd: {argv}")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _fake_run)
        res = driver.stop_device("vm-run")
        assert res.ok is True
        assert res.data["prior_state"] == "running"
        assert res.data["running"] is False
        assert res.data["lifecycle_transition"] == "stopped"
        assert res.data["cleared_suspended_state"] is False
        assert ["/opt/homebrew/bin/tart", "stop", "vm-run"] in seen_cmds
        assert all("delete" not in cmd for cmd in seen_cmds)

        # Calling stop_device again when already stopped does not invoke tart stop or delete.
        seen_cmds.clear()
        res2 = driver.stop_device("vm-run")
        assert res2.ok is True
        assert res2.data["already_stopped"] is True
        assert res2.data["lifecycle_transition"] == "already_stopped"
        assert len(seen_cmds) == 1 and seen_cmds[0][1] == "list"


# ---------------------------------------------------------------------------
# Fail-closed host isolation for guest operations
# ---------------------------------------------------------------------------


class TestGuestOpsFailClosed:
    def test_install_launch_screenshot_fail_closed_without_touching_host_or_output(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls: list[list[str]] = []

        def _forbid(*args: Any, **kwargs: Any) -> Any:
            calls.append([str(args), str(kwargs)])
            raise AssertionError("Guest ops must never execute host subprocesses")

        monkeypatch.setattr(mac_tart_vm, "run_bounded", _forbid)
        monkeypatch.setattr(mac_tart_vm.subprocess, "Popen", _forbid)

        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        app_path = tmp_path / "Demo.app"
        shot_dir = tmp_path / "untouched-shots"
        shot_path = shot_dir / "screen.png"

        inst = driver.install_app("mac-26", app_path)
        assert inst.ok is False
        assert inst.action == "install-app"
        assert inst.data["supported"] is False
        assert "guest SSH session" in inst.detail
        assert "host-side execution is disabled for mac-tart-vm" in inst.detail

        lnch = driver.launch_app("mac-26", "com.example.demo", args=("--test",))
        assert lnch.ok is False
        assert lnch.action == "launch-app"
        assert lnch.data["supported"] is False
        assert "guest SSH session" in lnch.detail
        assert "host-side execution is disabled for mac-tart-vm" in lnch.detail

        shot = driver.screenshot("mac-26", shot_path)
        assert shot.ok is False
        assert shot.action == "screenshot"
        assert shot.data["supported"] is False
        assert "guest SSH session" in shot.detail
        assert "host-side execution is disabled for mac-tart-vm" in shot.detail

        assert calls == []
        assert not shot_path.exists()
        assert not shot_dir.exists()
        assert not app_path.exists()

    def test_guest_ops_still_validate_inputs(self, tmp_path: Path) -> None:
        driver = MacTartVmDriver(paths=SimboxPaths(home=tmp_path / "home"))
        with pytest.raises(FabricError):
            driver.install_app("-bad", tmp_path / "Demo.app")
        with pytest.raises(FabricError):
            driver.install_app("mac-26", "bad\x00path")  # type: ignore[arg-type]
        with pytest.raises(FabricError):
            driver.launch_app("mac-26", "-bad-bundle")
        with pytest.raises(FabricError):
            driver.screenshot("mac-26", tmp_path / "out.png", timeout=True)  # type: ignore[arg-type]
